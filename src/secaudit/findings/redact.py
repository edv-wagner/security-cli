"""Redaction for evidence/snippets/reports. Secrets never reach disk or the LLM in clear text."""

from __future__ import annotations

import re

from secaudit.masking import mask

MAX_EVIDENCE = 2048
_ENV_ASSIGN = re.compile(r"(?im)^(\s*(?:export\s+)?[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY)[A-Z0-9_]*\s*=\s*)(.+)$")


def redact_secret(text: str, secret: str | None, label: str = "REDACTED") -> str:
    if secret and len(secret) >= 4:
        text = text.replace(secret, f"[{label}]")
    return text


def redact_text(text: str | None, secrets: tuple[str, ...] = (), limit: int = MAX_EVIDENCE) -> str | None:
    if text is None:
        return None
    for s in secrets:
        text = redact_secret(text, s)
    text = _ENV_ASSIGN.sub(r"\1[REDACTED]", text)
    text = mask(text)
    if len(text) > limit:
        text = text[:limit] + " …[truncated]"
    return text
