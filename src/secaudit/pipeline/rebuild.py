"""Reconstruct a finished run from the store (for `triage run`, `report`, `runs diff`)."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from secaudit.config.loader import ConfigError, load_target, load_targets
from secaudit.config.models import GlobalConfig, TargetConfig
from secaudit.pipeline.orchestrator import RunOutcome
from secaudit.scanners.base import ScannerResult
from secaudit.store.db import Store
from secaudit.triage.client import Usage
from secaudit.triage.pipeline import TriageOutcome


def find_target(cfg: GlobalConfig, app_id: str) -> TargetConfig:
    errors: list[str] = []
    for f in load_targets(cfg).values():
        try:
            t, _ = load_target(f, allow_missing_env=True)
        except ConfigError as e:
            errors.append(str(e).splitlines()[-1])
            continue
        if t.id == app_id:
            return t
    raise ConfigError(f"target {app_id!r} not found in {cfg.targets_dir}" + (f" (unreadable: {'; '.join(errors)})" if errors else ""))


def find_run(store: Store, run_ref: str, app: str | None = None) -> str:
    """'latest' (per app) or a run id / unique prefix."""
    if run_ref == "latest":
        if not app:
            raise ConfigError("'latest' needs an app id")
        rid = store.latest_run(app)
        if rid is None:
            raise ConfigError(f"no completed run for {app}")
        return rid
    rows = [r for r in store.list_runs(app) if r[0].startswith(run_ref)]
    if len(rows) != 1:
        exact = [r for r in rows if r[0] == run_ref]
        if len(exact) == 1:
            return exact[0][0]
        raise ConfigError(f"run {run_ref!r} not found" + (f" for app {app!r}" if app else "") if not rows
                          else f"run prefix {run_ref!r} is ambiguous")
    return rows[0][0]


def load_outcome(cfg: GlobalConfig, store: Store, run_id: str) -> tuple[RunOutcome, TargetConfig, str]:
    info = store.run_info(run_id)
    t = find_target(cfg, info["app_id"])
    findings = store.findings_of(run_id)
    manifest = info["manifest"]
    results = [ScannerResult(s["name"], s["status"], [], s.get("detail", ""), s.get("duration_s", 0.0), s.get("version"))
               for s in manifest.get("scanners", [])]
    diff = store.diff(info["app_id"], run_id, findings, info["covered"])
    run_dir = Path(cfg.workspace) / "runs" / info["app_id"] / run_id
    o = RunOutcome(run_id, run_dir, results, findings, diff,
                   warnings=list(manifest.get("warnings", [])), proxy_stats=dict(manifest.get("proxy") or {}),
                   auth=dict(manifest.get("auth") or {}), triage=_triage_from_manifest(manifest.get("triage")),
                   started=datetime.fromisoformat(info["started"]) if info["started"] else None,
                   finished=datetime.fromisoformat(info["finished"]) if info["finished"] else None)
    return o, t, info["profile"] or "passive"


def _triage_from_manifest(m: dict | None) -> TriageOutcome | None:  # type: ignore[type-arg]
    if not m:
        return None
    tokens = {k: v for k, v in (m.get("tokens") or {}).items() if k in Usage.__dataclass_fields__}
    return TriageOutcome(triaged=m.get("triaged", 0), from_cache=m.get("cached", 0), fallback=m.get("fallback", 0),
                         usage=Usage(**tokens), cost_usd=m.get("cost_usd", 0.0), skipped=m.get("skipped"))
