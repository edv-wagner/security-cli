"""Secret masking applied to every log line, command line and console message."""

from __future__ import annotations

import functools
import re

_MASK = "***"
_PATTERNS = [
    re.compile(r"(?i)\b(authorization|proxy-authorization|cookie|set-cookie|x-api-key)\s*[:=]\s*[^\r\n]+"),
    re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key)\b([\"']?\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,}\]]+)"),
    re.compile(r"(?i)(--?(?:password|token|secret|api-key|header)[= ])(\S+)"),
    re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{8,}"),
    re.compile(r"\b(?:ghp|gho|ghs|github_pat)_[A-Za-z0-9_]{16,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=\-]{8,}"),
]


def _sub(pat: re.Pattern[str], m: re.Match[str]) -> str:
    n = pat.groups
    if n == 0:
        return _MASK
    if n == 1:
        return f"{m.group(1)}: {_MASK}"
    if n == 2:
        return f"{m.group(1)}{_MASK}"
    return f"{m.group(1)}{m.group(2)}{_MASK}"


_REGISTERED: set[str] = set()


def register_secrets(*values: str) -> None:
    """Values (session cookies, tokens, passwords) that must never be printed or logged anywhere."""
    _REGISTERED.update(v for v in values if v and len(v) >= 4)


def mask(text: str, extra_secrets: tuple[str, ...] = ()) -> str:
    for pat in _PATTERNS:
        text = pat.sub(functools.partial(_sub, pat), text)
    for s in (*extra_secrets, *_REGISTERED):
        if len(s) >= 4:
            text = text.replace(s, _MASK)
    return text


def mask_argv(argv: list[str]) -> str:
    return mask(" ".join(argv))
