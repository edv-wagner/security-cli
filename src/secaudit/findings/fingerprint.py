"""Stable fingerprints (PLAN §5.4), prefix 'v1:'. Line numbers never enter the hash."""

from __future__ import annotations

import hashlib
import hmac
import re
from urllib.parse import urlsplit

PREFIX = "v1:"
_WS = re.compile(r"\s+")
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_NUM = re.compile(r"^\d+$")


def _h(*parts: str) -> str:
    return PREFIX + hashlib.sha256("\x1f".join(parts).encode()).hexdigest()[:16]


def normalize_snippet(s: str | None) -> str:
    return _WS.sub(" ", (s or "").strip())


def normalize_path(url: str) -> str:
    """Path with ids collapsed so /orders/17 and /orders/18 fingerprint the same."""
    segs = []
    for seg in urlsplit(url).path.split("/"):
        if _UUID.fullmatch(seg):
            segs.append("{uuid}")
        elif _NUM.match(seg):
            segs.append("{n}")
        else:
            segs.append(seg)
    return "/".join(segs) or "/"


def sast(rule_id: str, path: str, snippet: str | None) -> str:
    return _h("sast", rule_id, path, normalize_snippet(snippet))


def iac(rule_id: str, path: str, context: str | None) -> str:
    return _h("iac", rule_id, path, normalize_snippet(context))


def secret(rule_id: str, path: str, secret_value: str, key: bytes) -> str:
    mac = hmac.new(key, secret_value.encode(), hashlib.sha256).hexdigest()[:24]
    return _h("secret", rule_id, path, mac)


def dependency(ecosystem: str, package: str, version: str, vuln_id: str, manifest: str) -> str:
    return _h("dep", ecosystem, package, version, vuln_id, manifest)


def container(image: str, package: str, version: str, vuln_id: str) -> str:
    name = image.split("@")[0].rsplit(":", 1)[0] if ":" in image.rsplit("/", 1)[-1] else image
    return _h("ctr", name, package, version, vuln_id)


def dast(rule: str, method: str, host: str, norm_path: str, param: str | None) -> str:
    return _h("dast", rule, method.upper(), host.lower(), norm_path, param or "")


def tls(host: str, port: int, test_id: str) -> str:
    return _h("tls", host.lower(), str(port), test_id)
