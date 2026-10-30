"""Triage orchestration: select -> cache -> group -> filter -> (dry-run | budget gate -> call -> validate)."""

from __future__ import annotations

import asyncio
import hashlib
import json
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from secaudit.config.models import GlobalConfig, TargetConfig, TriageConfig
from secaudit.findings.models import SEVERITY_ORDER, Finding
from secaudit.logging import Output
from secaudit.store.db import Store
from secaudit.triage import context_builder as cb
from secaudit.triage.client import TriageAuthError, TriageClient, Usage
from secaudit.triage.prompts import PROMPT_VERSION, SYSTEM_PROMPT
from secaudit.triage.schemas import Fix, Risk, TriageRecord, TriageResult

OUT_TOKENS_PER_FINDING = 900      # result JSON + adaptive thinking, conservative
CHARS_PER_TOKEN = 3.0


@dataclass
class TriageOutcome:
    triaged: int = 0
    from_cache: int = 0
    fallback: int = 0
    usage: Usage = field(default_factory=Usage)
    cost_usd: float = 0.0
    est_cost_usd: float | None = None
    skipped: str | None = None
    notes: list[str] = field(default_factory=list)
    injection_suspected: int = 0


def cost_of(u: Usage, c: TriageConfig, batch: bool = False) -> float:
    d = c.batch_discount if batch else 1.0
    return d * (u.input_tokens * c.price_input + u.cache_creation_tokens * c.price_cache_write
                + u.cache_read_tokens * c.price_cache_read + u.output_tokens * c.price_output) / 1e6


def select(findings: list[Finding], c: TriageConfig) -> list[Finding]:
    floor = SEVERITY_ORDER[c.min_severity]
    cand = [f for f in findings if f.status == "open" and f.sev_rank >= floor]
    return sorted(cand, key=lambda f: (-f.sev_rank, f.fingerprint))[: c.max_findings]


def cache_key(f: Finding, ev_json: str, c: TriageConfig) -> str:
    h = hashlib.sha256(ev_json.encode()).hexdigest()
    return hashlib.sha256(f"{f.fingerprint}|{h}|{PROMPT_VERSION}|{c.model}|{c.effort}".encode()).hexdigest()


def groups_of(items: list[tuple[Finding, str]], size: int) -> list[list[tuple[Finding, str]]]:
    by: dict[tuple[str, str], list[tuple[Finding, str]]] = defaultdict(list)
    for it in items:
        by[(it[0].category, it[0].sources[0].rule_id)].append(it)
    out: list[list[tuple[Finding, str]]] = []
    for g in by.values():
        out += [g[i:i + size] for i in range(0, len(g), size)]
    return out


def fallback_record(f: Finding, note: str, c: TriageConfig) -> TriageRecord:
    res = TriageResult(
        fingerprint=f.fingerprint, verdict="needs_review", confidence="low", adjusted_severity=f.severity,
        severity_rationale="Keine automatische Bewertung möglich; Scanner-Severity unverändert.",
        risk=Risk(preconditions="", attack_surface="none", auth_required=False, impact=""),
        reachability="unknown", root_cause="", fix=Fix(summary="", steps=[], patch_suggestion=None, effort="M"),
        duplicates_of=[], injection_suspected=False, reviewer_notes=note)
    return TriageRecord(result=res, source="fallback", model=c.model, prompt_version=PROMPT_VERSION)


def estimate_cost(ctx: str, xml_groups: list[list[str]], n_findings: int, c: TriageConfig, batch: bool) -> float:
    prefix = (len(SYSTEM_PROMPT) + len(ctx)) / CHARS_PER_TOKEN
    u = Usage(output_tokens=n_findings * OUT_TOKENS_PER_FINDING)
    for i, g in enumerate(xml_groups):
        if i == 0:
            u.cache_creation_tokens += int(prefix)
        else:
            u.cache_read_tokens += int(prefix)
        u.input_tokens += int(sum(len(x) for x in g) / CHARS_PER_TOKEN)
    return cost_of(u, c, batch)


def apply_overrides(findings: list[Finding], store: Store, app_id: str) -> None:
    from secaudit.triage.schemas import ManualOverride
    ov = store.overrides_for(app_id)
    for f in findings:
        if f.fingerprint in ov:
            f.override = ManualOverride.model_validate_json(ov[f.fingerprint])


async def run_triage(
    findings: list[Finding], t: TargetConfig, cfg: GlobalConfig, out: Output, store: Store, *,
    dry_run_dir: Path | None = None, confirm: Callable[[float], bool] | None = None,
    client: TriageClient | None = None, yes: bool = False, api_key: str | None = None,
) -> TriageOutcome:
    c = cfg.triage
    res = TriageOutcome()
    cand = select(findings, c)
    if not cand:
        res.skipped = "no findings to triage"
        return res
    ctx = cb.build_app_context(t, c, cfg.report.language)

    todo: list[tuple[Finding, str]] = []
    keys: dict[str, str] = {}
    for f in cand:
        ev = cb.evidence_for(f, t, c)
        rel = cb.related(findings, f)
        if rel:
            ev["related_findings_in_this_request"] = rel
        ev_json = json.dumps(ev, sort_keys=True, default=str)
        key = cache_key(f, ev_json, c)
        hit = store.cache_get(key)
        if hit:
            f.triage = TriageRecord.model_validate_json(hit).model_copy(update={"source": "cache"})
            res.from_cache += 1
            continue
        keys[f.fingerprint] = key
        todo.append((f, cb.render_finding(ev)))
    if not todo:
        out.info(f"  triage: all {res.from_cache} findings served from cache")
        return res

    groups = groups_of(todo, c.group_size)
    xml_groups = [[x for _, x in g] for g in groups]
    res.est_cost_usd = estimate_cost(ctx, xml_groups, len(todo), c, batch=False)

    if dry_run_dir is not None:
        dry_run_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        (dry_run_dir / "system_prompt.md").write_text(SYSTEM_PROMPT)
        (dry_run_dir / "app_context.md").write_text(ctx)
        for i, g in enumerate(xml_groups):
            (dry_run_dir / f"group_{i:03d}.md").write_text("\n\n".join(g))
        res.skipped = f"dry-run: {len(todo)} findings in {len(groups)} requests written to {dry_run_dir}"
        return res

    out.info(f"  triage: {len(todo)} findings → {len(groups)} requests, estimated cost ≈ ${res.est_cost_usd:.2f}"
             f" (budget ${c.max_cost_usd:.2f}; {res.from_cache} cached)")
    if res.est_cost_usd > c.max_cost_usd:
        if not (confirm and confirm(res.est_cost_usd)):
            res.skipped = (f"estimated cost ${res.est_cost_usd:.2f} exceeds max_cost_usd ${c.max_cost_usd:.2f} — "
                           "triage skipped (raise triage.max_cost_usd, lower max_findings, or use batch mode)")
            return res
    cl = client or TriageClient(c, out, api_key=api_key)
    try:
        # First request alone: it writes the prompt cache; the rest then run in parallel and read from it.
        await _one_group(cl, ctx, groups[0], c, out, res, store, keys)
        await asyncio.gather(*(_one_group(cl, ctx, g, c, out, res, store, keys) for g in groups[1:]))
    except TriageAuthError as e:
        res.skipped = f"no usable Anthropic credentials ({str(e)[:100]}) — triage skipped"
        return res
    res.usage = cl.usage
    res.cost_usd = cost_of(cl.usage, c)
    for f in findings:
        if f.triage and f.triage.result.injection_suspected:
            res.injection_suspected += 1
    return res


async def _one_group(cl: TriageClient, ctx: str, group: list[tuple[Finding, str]], c: TriageConfig,
                     out: Output, res: TriageOutcome, store: Store, keys: dict[str, str]) -> None:
    pending = {f.fingerprint: (f, xml) for f, xml in group}
    for _attempt in range(2):              # second pass re-asks only for the findings that are still missing
        if not pending:
            break
        call = await cl.triage_group(ctx, [x for _, x in pending.values()])
        cl.usage.merge(call.usage)
        res.notes += call.errors
        if call.refused:
            out.warn(f"triage request refused by safety classifier: {call.note}")
            res.notes.append(call.note)
            break
        if call.fallback_used:
            res.notes.append("server-side fallback model was used for some requests")
        if call.parsed is None:
            continue
        for r in call.parsed.results:
            if r.fingerprint in pending:
                f, _xml = pending.pop(r.fingerprint)
                f.triage = TriageRecord(result=r, source="llm", model=c.model, prompt_version=PROMPT_VERSION)
                store.cache_put(keys[f.fingerprint], f.triage.model_dump_json())
                res.triaged += 1
    for f, _xml in pending.values():
        f.triage = fallback_record(f, "LLM-Triage lieferte kein Ergebnis für dieses Finding "
                                      "(Ablehnung, Fehler oder unvollständige Antwort).", c)
        res.fallback += 1
