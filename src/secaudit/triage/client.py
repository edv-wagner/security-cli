"""Anthropic SDK wrapper: structured outputs, prompt caching, refusal/fallback handling, typed error chain."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any

from secaudit.config.models import TriageConfig
from secaudit.logging import Output
from secaudit.triage.prompts import SYSTEM_PROMPT
from secaudit.triage.schemas import TriageBatchResult

FALLBACK_BETA = "server-side-fallback-2026-07-01"
MAX_OUTPUT_TOKENS = 16000   # non-streaming ceiling accepted by the SDK; groups are sized to fit
TOKENS_PER_FINDING = 1800    # result JSON + adaptive thinking headroom


def max_tokens_for(n_findings: int) -> int:
    return min(MAX_OUTPUT_TOKENS, max(4000, TOKENS_PER_FINDING * n_findings))


class TriageAuthError(Exception):
    """No/invalid credentials — the whole triage is skipped, scan results stay intact."""


@dataclass
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0
    cache_creation_tokens: int = 0
    cache_read_tokens: int = 0
    requests: int = 0

    def add(self, u: Any) -> None:
        self.input_tokens += getattr(u, "input_tokens", 0) or 0
        self.output_tokens += getattr(u, "output_tokens", 0) or 0
        self.cache_creation_tokens += getattr(u, "cache_creation_input_tokens", 0) or 0
        self.cache_read_tokens += getattr(u, "cache_read_input_tokens", 0) or 0
        self.requests += 1

    def merge(self, o: Usage) -> None:
        for f in ("input_tokens", "output_tokens", "cache_creation_tokens", "cache_read_tokens", "requests"):
            setattr(self, f, getattr(self, f) + getattr(o, f))


@dataclass
class CallResult:
    parsed: TriageBatchResult | None
    usage: Usage
    refused: bool = False
    note: str = ""
    fallback_used: bool = False
    errors: list[str] = field(default_factory=list)


def system_blocks(app_context: str) -> list[dict[str, Any]]:
    """Stable prefix (instructions + app context) with a cache breakpoint on its last block."""
    return [{"type": "text", "text": SYSTEM_PROMPT},
            {"type": "text", "text": app_context, "cache_control": {"type": "ephemeral"}}]


def user_message(findings_xml: list[str]) -> dict[str, Any]:
    body = "Triage the following findings. Return exactly one result per finding.\n\n" + "\n\n".join(findings_xml)
    return {"role": "user", "content": body}


class TriageClient:
    def __init__(self, cfg: TriageConfig, out: Output, sdk: Any | None = None, api_key: str | None = None) -> None:
        self.cfg, self.out = cfg, out
        self._sdk = sdk
        self._api_key = api_key         # None: the SDK resolves credentials itself (env, profiles)
        self._use_fallbacks = cfg.fallbacks
        self.usage = Usage()
        self._sem = asyncio.Semaphore(cfg.concurrency)

    @property
    def sdk(self) -> Any:
        if self._sdk is None:
            try:
                import anthropic
            except ImportError as e:      # pragma: no cover
                raise TriageAuthError("anthropic SDK not installed") from e
            self._sdk = anthropic.AsyncAnthropic(api_key=self._api_key, max_retries=3, timeout=600.0)
        return self._sdk

    def _kwargs(self, app_context: str, xml: list[str]) -> dict[str, Any]:
        kw: dict[str, Any] = {
            "model": self.cfg.model, "max_tokens": max_tokens_for(len(xml)),
            "system": system_blocks(app_context), "messages": [user_message(xml)],
            "output_format": TriageBatchResult,
            "output_config": {"effort": self.cfg.effort},
            "thinking": {"type": "adaptive"},
        }
        if self._use_fallbacks:
            kw.update(betas=[FALLBACK_BETA], fallbacks="default")
        return kw

    async def count_tokens(self, app_context: str, xml: list[str]) -> int | None:
        """Exact input-token count; None when unavailable (caller falls back to a heuristic)."""
        try:
            r = await self.sdk.messages.count_tokens(model=self.cfg.model, system=system_blocks(app_context),
                                                     messages=[user_message(xml)])
            return int(r.input_tokens)
        except Exception as e:  # noqa: BLE001 - estimation is best-effort
            self.out.debug(f"count_tokens unavailable: {type(e).__name__}")
            return None

    async def triage_group(self, app_context: str, xml: list[str]) -> CallResult:
        import anthropic
        res = CallResult(None, Usage())
        async with self._sem:
            for attempt in range(2):
                try:
                    msg = await self.sdk.beta.messages.parse(**self._kwargs(app_context, xml)) if self._use_fallbacks \
                        else await self.sdk.messages.parse(**self._kwargs(app_context, xml))
                except TypeError as e:          # the SDK raises TypeError when no credentials can be resolved
                    if "authentication" in str(e).lower():
                        raise TriageAuthError("no Anthropic credentials found (set ANTHROPIC_API_KEY)") from e
                    raise
                except anthropic.AuthenticationError as e:
                    raise TriageAuthError(str(e)) from e
                except anthropic.PermissionDeniedError as e:
                    raise TriageAuthError(str(e)) from e
                except anthropic.BadRequestError as e:
                    if self._use_fallbacks and "fallback" in str(e).lower() and attempt == 0:
                        self.out.warn("server-side fallbacks rejected by the API — retrying without them")
                        self._use_fallbacks = False
                        continue
                    res.errors.append(f"bad request: {str(e)[:200]}")
                    return res
                except anthropic.RateLimitError as e:
                    res.errors.append(f"rate limited: {str(e)[:120]}")
                    return res
                except (anthropic.APIConnectionError, anthropic.APIStatusError) as e:
                    res.errors.append(f"{type(e).__name__}: {str(e)[:160]}")
                    return res
                res.usage.add(msg.usage)
                if getattr(msg, "stop_reason", None) == "refusal":
                    d = getattr(msg, "stop_details", None)
                    res.refused = True
                    res.note = f"refusal ({getattr(d, 'category', None) or 'unspecified'})"
                    return res
                if any(getattr(b, "type", "") == "fallback" for b in (msg.content or [])):
                    res.fallback_used = True
                if getattr(msg, "stop_reason", None) == "max_tokens":
                    res.errors.append("output truncated (max_tokens)")
                parsed = getattr(msg, "parsed_output", None)
                if parsed is None:
                    res.errors.append("no parsable structured output")
                    return res
                res.parsed = parsed
                return res
        return res
