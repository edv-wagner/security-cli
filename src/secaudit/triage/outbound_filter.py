"""Last line of defence before anything leaves the machine: mask secrets and high-entropy tokens."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field

from secaudit.findings.redact import redact_text
from secaudit.masking import mask

_FP = re.compile(r"v1:[0-9a-f]{16}")
_TOKENISH = re.compile(r"[A-Za-z0-9+/_=\-]{32,}")
_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_COOKIE_HDR = re.compile(r"(?im)^\s*(cookie|set-cookie|authorization|proxy-authorization)\s*:.*$")


def entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


@dataclass
class FilterResult:
    text: str
    hits: list[str] = field(default_factory=list)


def filter_text(text: str, min_entropy: float = 4.0) -> FilterResult:
    """Fingerprints are protected from the entropy heuristic (they are our own identifiers)."""
    hits: list[str] = []
    protected: dict[str, str] = {}

    def protect(m: re.Match[str]) -> str:
        key = f"\x00FP{len(protected)}\x00"
        protected[key] = m.group(0)
        return key

    t = _FP.sub(protect, text)
    if _PRIVATE_KEY.search(t):
        hits.append("private-key")
    if _COOKIE_HDR.search(t):
        hits.append("auth-header")
        t = _COOKIE_HDR.sub(lambda m: f"{m.group(1)}: [REDACTED]", t)
    masked = mask(t)
    if masked != t:
        hits.append("secret-pattern")
    t = redact_text(masked, limit=10**9) or ""

    def _ent(m: re.Match[str]) -> str:
        if entropy(m.group(0)) >= min_entropy:
            hits.append("high-entropy-token")
            return "[HIGH-ENTROPY-REDACTED]"
        return m.group(0)

    t = _TOKENISH.sub(_ent, t)
    for key, val in protected.items():
        t = t.replace(key, val)
    return FilterResult(t, hits)
