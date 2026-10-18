"""Execution plan for one target (used by `scan --dry-run`; the orchestrator reuses it later)."""

from __future__ import annotations

from dataclasses import dataclass

from secaudit.config.models import GlobalConfig, TargetConfig
from secaudit.runner.tooling import ToolStatus
from secaudit.scope.gates import Profile

STAGES = ("sast", "dast")


@dataclass
class Step:
    stage: str
    tool: str
    what: str
    cmd: str            # illustrative, masked; final flags are set by the adapters
    available: bool
    note: str = ""


def build_plan(cfg: GlobalConfig, t: TargetConfig, profile: Profile, stages: set[str],
               tools: dict[str, ToolStatus]) -> list[Step]:
    def st(name: str) -> tuple[bool, str]:
        s = tools.get(name)
        ok = bool(s and s.mode != "missing")
        return ok, "" if ok else (s.note if s else "unknown tool")

    steps: list[Step] = []
    if "sast" in stages:
        if t.repo:
            repo = str(t.repo.path)
            ok, n = st("semgrep")
            cfgs = " ".join(f"--config {c}" for c in cfg.tools.semgrep.configs)
            steps.append(Step("sast", "semgrep", "static analysis", f"semgrep scan {cfgs} --json --metrics=off {repo}", ok, n))
            ok, n = st("gitleaks")
            steps.append(Step("sast", "gitleaks", "secrets (working tree)", f"gitleaks dir {repo} --report-format json", ok, n))
            if t.repo.history:
                steps.append(Step("sast", "gitleaks", "secrets (git history)", f"gitleaks git {repo} --report-format json", ok, n))
            ok, n = st("trivy")
            steps.append(Step("sast", "trivy", "dependencies + misconfig", f"trivy fs --scanners vuln,misconfig --format json {repo}", ok, n))
            gok, gn = st("grype")
            if gok:
                steps.append(Step("sast", "grype", "dependencies (cross-check)", f"grype dir:{repo} -o json", gok, gn))
        for img in t.images:
            ok, n = st("trivy")
            steps.append(Step("sast", "trivy", f"image {img}", f"trivy image --format json {img}", ok, n))
    if "dast" in stages and (t.web is not None or t.tls.endpoints):
        px = "<egress-proxy>"
        for ep in t.tls.endpoints:
            ok, n = st("testssl")
            hostport, _, proto = ep.partition("/")
            starttls = f" --starttls {proto}" if proto else f" --proxy {px}"
            steps.append(Step("dast", "testssl", f"TLS {hostport}", f"testssl.sh --jsonfile …{starttls} {hostport}", ok, n))
        if t.web:
            rps = t.web.rate_limit_rps
            excl = ",".join(cfg.tools.nuclei.exclude_tags_passive)
            ok, n = st("nuclei")
            steps.append(Step("dast", "nuclei", f"templates vs {t.web.base_url}",
                              f"nuclei -u {t.web.base_url} -jsonl -rl {rps} -ni -duc -etags {excl} -proxy {px}", ok, n))
            ok, n = st("zap")
            what = "spider" + (" + ajax" if t.web.spa else "") + " + passive scan"
            if profile == "active":
                what += " + ACTIVE scan"
            steps.append(Step("dast", "zap", what, f"zap.sh -cmd -autorun plan.yaml (upstream proxy {px})", ok, n))
    return steps
