"""Builds the ZAP Automation Framework plan for one web target."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

import yaml

from secaudit.config.models import WebConfig, ZapConfig
from secaudit.scope.gates import Profile

CONTEXT = "target"


def include_regex(base_url: str) -> str:
    """Anchored include: scheme + host + port only (no sibling hosts, no open redirects out of scope)."""
    p = urlsplit(base_url)
    port = p.port or (443 if p.scheme == "https" else 80)
    default_port = (p.scheme == "https" and port == 443) or (p.scheme == "http" and port == 80)
    port_part = rf"(:{port})?" if default_port else rf":{port}"
    return rf"^{re.escape(p.scheme)}://{re.escape(p.hostname or '')}{port_part}(/.*)?$"


def build_plan(web: WebConfig, z: ZapConfig, profile: Profile, headers: dict[str, str],
               report_dir: str = "/zap/wrk") -> dict[str, Any]:
    base = web.base_url
    excl = [rf"^{re.escape(urlsplit(base).scheme)}://{re.escape(urlsplit(base).netloc)}{e}.*" if e.startswith("/")
            else e for e in web.exclude_paths]
    ctx: dict[str, Any] = {"name": CONTEXT, "urls": [base], "includePaths": [include_regex(base)],
                           "excludePaths": excl}
    jobs: list[dict[str, Any]] = []
    if headers:
        jobs.append({"type": "replacer", "name": "auth-headers", "parameters": {"deleteAllRules": True},
                     "rules": [{"description": f"auth-{k}", "matchType": "req_header", "matchString": k,
                                "matchRegex": False, "replacementString": v, "tokenProcessing": False}
                               for k, v in headers.items()]})
    if web.openapi:
        api = web.openapi if "://" in web.openapi else base.rstrip("/") + "/" + web.openapi.lstrip("/")
        jobs.append({"type": "openapi", "parameters": {"apiUrl": api, "targetUrl": base, "context": CONTEXT}})
    jobs.append({"type": "spider", "parameters": {"context": CONTEXT, "url": base,
                                                  "maxDuration": z.spider_minutes, "maxDepth": 5}})
    if web.spa:
        jobs.append({"type": "spiderAjax", "parameters": {"context": CONTEXT, "url": base,
                                                          "maxDuration": z.ajax_minutes, "browserId": "firefox-headless"}})
    jobs.append({"type": "passiveScan-wait", "parameters": {"maxDuration": z.passive_wait_minutes}})
    if profile == "active":
        jobs.append({"type": "activeScan", "parameters": {"context": CONTEXT, "maxScanDurationInMins": z.active_minutes,
                                                          "maxRuleDurationInMins": 5}})
    jobs.append({"type": "report", "parameters": {"template": "traditional-json", "reportDir": report_dir,
                                                  "reportFile": "zap-report", "reportTitle": "secaudit"}})
    return {"env": {"contexts": [ctx], "parameters": {"failOnError": False, "failOnWarning": False,
                                                      "progressToStdout": True}},
            "jobs": jobs}


def dump(plan: dict[str, Any]) -> str:
    return yaml.safe_dump(plan, sort_keys=False)
