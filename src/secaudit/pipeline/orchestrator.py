"""Runs one target through the pipeline. Stage 1 (SAST/SCA/secrets) is implemented; DAST arrives in M3."""

from __future__ import annotations

import asyncio
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from secaudit.auth.manager import AuthSession, authenticate
from secaudit.config.models import GlobalConfig, TargetConfig
from secaudit.findings import suppress
from secaudit.findings.dedupe import merge
from secaudit.findings.models import SEVERITY_ORDER, Finding
from secaudit.logging import Output
from secaudit.masking import register_secrets
from secaudit.runner.docker import kill_run_containers
from secaudit.runner.process import RunnerState
from secaudit.runner.tooling import ToolStatus
from secaudit.scanners.base import DastEnv, ScanContext, Scanner, ScannerResult
from secaudit.scanners.registry import dast_scanners, sast_scanners
from secaudit.scope.guard import ScopeGuard
from secaudit.scope.proxy import EgressProxy
from secaudit.store.db import (
    STALE_GRACE_MINUTES,
    Diff,
    Store,
    ensure_workspace,
    load_or_create_key,
    private_mkdir,
    sweep_stale_secrets,
)
from secaudit.triage.batch import submit as submit_batch
from secaudit.triage.pipeline import TriageOutcome, apply_overrides, run_triage

CATEGORIES_BY_SCANNER = {"semgrep": {"sast"}, "gitleaks": {"secret"},
                         "trivy": {"dependency", "container", "iac"},
                         "testssl": {"tls"}, "nuclei": {"dast"}, "zap": {"dast"}}


@dataclass
class RunOutcome:
    run_id: str
    run_dir: Path
    results: list[ScannerResult]
    findings: list[Finding]
    diff: Diff
    warnings: list[str] = field(default_factory=list)
    proxy_stats: dict[str, object] = field(default_factory=dict)
    triage: TriageOutcome | None = None
    auth: dict[str, object] = field(default_factory=dict)
    started: datetime | None = None
    finished: datetime | None = None
    exit_code: int = 0


def new_run_id() -> str:
    return datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(2)


async def _guarded(s: Scanner, ctx: ScanContext) -> ScannerResult:
    """A scanner crash/timeout must never abort the run — it becomes a visible coverage gap."""
    reason = s.skip_reason(ctx)
    if reason:
        ctx.out.verbose(f"{s.name}: skipped ({reason})")
        return ScannerResult(s.name, "skipped", detail=reason)
    if ctx.budget_exhausted():
        return ScannerResult(s.name, "skipped", detail=f"total time budget of {ctx.cfg.max_run_minutes} min exhausted")
    ctx.out.info(f"  running {s.name} …")
    ctx.out.audit("scanner_start", scanner=s.name, stage=s.stage)
    start = time.monotonic()
    try:
        res = await s.run(ctx)
    except asyncio.CancelledError:
        raise
    except Exception as e:  # noqa: BLE001 - isolation boundary
        ctx.out.debug(f"{s.name} crashed: {e!r}")
        return ScannerResult(s.name, "failed", detail=f"internal error: {type(e).__name__}: {e}",
                             duration_s=time.monotonic() - start)
    ctx.out.info(f"  {s.name}: {res.status} — {res.detail}")
    ctx.out.audit("scanner_done", scanner=s.name, status=res.status, detail=res.detail,
                  duration_s=round(res.duration_s, 2))
    return res


async def _run_dast(ctx: ScanContext, cfg: GlobalConfig, t: TargetConfig, out: Output,
                    scanners: list[Scanner], require_auth: bool) -> tuple[list[ScannerResult], dict[str, object], dict[str, object]]:
    """Stage 2. All traffic goes through scope-enforcing proxies; a failed login degrades to unauthenticated."""
    guard = ScopeGuard(cfg.scope)
    # One scope-enforcing proxy for every tool. No proxy credentials: several scanners (testssl.sh, parts
    # of nuclei) cannot send them, and the proxy only *restricts* traffic, it grants no extra access.
    tok = open_ = EgressProxy(guard, out, require_token=False)
    await tok.start()
    results: list[ScannerResult] = []
    auth_info: dict[str, object] = {}
    try:
        session = AuthSession("none", True, "no web target")
        if t.web:
            out.info("stage 2: authentication")
            out.audit("phase", phase="auth")
            session = await authenticate(t.web, tok.url())
            register_secrets(*session.secret_values())
            auth_info = {"method": session.method, "ok": session.ok, "detail": session.detail}
            out.info(f"  login ({session.method}): {'ok' if session.ok else 'FAILED'} — {session.detail}")
            if not session.ok and session.method != "none":
                if require_auth:
                    raise RuntimeError(f"authentication failed and --require-auth set: {session.detail}")
                out.warn("authentication failed — DAST continues UNAUTHENTICATED (results cover public pages only)")
                session = AuthSession(session.method, False, session.detail)
        ctx.dast = DastEnv(tok.url(), tok.url("host.docker.internal"), open_.url(),
                           f"host.docker.internal:{open_.port}", session, tok.port,
                           lambda: tok.stats.allowed + tok.stats.blocked + tok.stats.errors)
        out.info("stage 2: DAST")
        out.audit("stage_start", stage="dast", scanners=[s.name for s in scanners])
        for s in scanners:                         # sequential: one target, bounded load
            results.append(await _guarded(s, ctx))
    finally:
        await tok.stop()
        await kill_run_containers(ctx.run_id, out)      # a timed-out `docker run` CLI leaves its container running
    stats = {"allowed": tok.stats.allowed, "blocked": tok.stats.blocked, "errors": tok.stats.errors,
             "blocked_hosts": dict(tok.stats.blocked_hosts), "circuit_breaker_tripped": tok.tripped}
    return results, stats, auth_info


def gate_severity(f: Finding, gate_uses: str) -> int:
    """raw: scanner severity, but a human override always counts. triaged: LLM-adjusted severity too."""
    if f.override and f.override.verdict == "false_positive":
        return -1
    if f.override and f.override.severity:
        return SEVERITY_ORDER[f.override.severity]
    return SEVERITY_ORDER[f.effective_severity] if gate_uses == "triaged" else f.sev_rank


def exceeds_gate(findings: list[Finding], fail_on: str, gate_uses: str = "raw", only: set[str] | None = None) -> bool:
    """only: restrict the gate to these fingerprints (CI with --baseline: fail on NEW findings only)."""
    if fail_on == "none":
        return False
    limit = SEVERITY_ORDER[fail_on]
    return any(f.status == "open" and gate_severity(f, gate_uses) >= limit
               for f in findings if only is None or f.fingerprint in only)


async def run_target(cfg: GlobalConfig, t: TargetConfig, profile: str, stages: set[str], out: Output,
                     tools: dict[str, ToolStatus], config_dir: Path,
                     scanners: list[Scanner] | None = None, dast: list[Scanner] | None = None,
                     require_auth: bool = False, triage: str | None = None, confirm: Callable[[float], bool] | None = None,
                     triage_client: object | None = None, baseline: str | None = None,
                     api_key: str | None = None) -> RunOutcome:
    ws = ensure_workspace(cfg.workspace)
    run_id = new_run_id()
    run_dir = ws / "runs" / t.id / run_id
    store = Store(ws)
    try:
        return await _run_target(store, ws, run_id, run_dir, cfg, t, profile, stages, out, tools, config_dir, scanners,
                                 dast, require_auth, triage, confirm, triage_client, baseline, api_key)
    except BaseException:
        # Whatever went wrong (cancel, require-auth failure, OSError, bug): the run must not stay 'running'.
        if run_id in store.running_run_ids():
            store.finish_run(run_id, "aborted", set(), {})
        raise
    finally:
        store.close()


async def _run_target(store: Store, ws: Path, run_id: str, run_dir: Path, cfg: GlobalConfig, t: TargetConfig,
                      profile: str, stages: set[str], out: Output, tools: dict[str, ToolStatus], config_dir: Path,
                      scanners: list[Scanner] | None, dast: list[Scanner] | None, require_auth: bool,
                      triage: str | None, confirm: Callable[[float], bool] | None, triage_client: object | None,
                      baseline: str | None, api_key: str | None = None) -> RunOutcome:
    stale_min = cfg.max_run_minutes + STALE_GRACE_MINUTES
    # leftovers of killed runs are removed, but never the files of a run that is still in progress (parallel scans)
    swept = sweep_stale_secrets(ws, store.active_run_ids(stale_min))
    private_mkdir(run_dir, ws)
    if swept:
        out.warn(f"removed {swept} leftover credential file(s) of an earlier aborted run")
    out.attach_audit_log(run_dir / "audit.log.jsonl")
    out.audit("run_start", run_id=run_id, app=t.id, profile=profile, stages=sorted(stages))

    store.start_run(run_id, t.id, profile, stale_min)
    state = RunnerState()
    ctx = ScanContext(t, cfg, out, run_id, run_dir, state, load_or_create_key(ws), tools, profile=profile,
                      deadline=time.monotonic() + cfg.max_run_minutes * 60)
    started = datetime.now(UTC)
    results: list[ScannerResult] = []
    findings: list[Finding] = []
    proxy_stats: dict[str, object] = {}
    auth_info: dict[str, object] = {}
    try:
        if "sast" in stages:
            out.info("stage 1: SAST / dependencies / secrets")
            sast = scanners or sast_scanners()
            out.audit("stage_start", stage="sast", scanners=[s.name for s in sast])
            results += await asyncio.gather(*(_guarded(s, ctx) for s in sast))
        if "dast" in stages and (t.web or t.tls.endpoints):
            dres, proxy_stats, auth_info = await _run_dast(ctx, cfg, t, out, dast or dast_scanners(), require_auth)
            results += dres
    except asyncio.CancelledError:
        state.kill_all()
        if t.web or t.tls.endpoints:
            await kill_run_containers(run_id, out)
        raise
    for r in results:
        findings += r.findings

    out.audit("phase", phase="postprocess")
    findings = merge(findings)
    rules: list[suppress.SuppressionRule] = []
    warnings: list[str] = []
    for f in (config_dir / "secaudit.ignore.yaml", cfg.targets_dir / f"{t.id}.ignore.yaml"):
        try:
            rules += suppress.load_file(f)
        except suppress.SuppressionError as e:
            warnings.append(f"ignored invalid suppression file: {e}")
    findings, w = suppress.apply(findings, rules)
    warnings += w
    apply_overrides(findings, store, t.id)
    triage_out: TriageOutcome | None = None
    if triage:
        out.info("stage 4: LLM triage" + (" (dry-run, nothing is sent)" if triage == "dry-run" else f" ({cfg.triage.model})"))
        out.audit("phase", phase="triage", mode=triage)
        try:
            if triage == "batch":
                triage_out = await submit_batch(findings, t, cfg, out, store, run_dir, api_key=api_key)
            else:
                triage_out = await run_triage(findings, t, cfg, out, store, confirm=confirm,
                                              dry_run_dir=run_dir / "triage" / "payloads" if triage == "dry-run" else None,
                                              client=triage_client, api_key=api_key)  # type: ignore[arg-type]
        except Exception as e:  # noqa: BLE001 - triage must never fail the scan
            triage_out = TriageOutcome(skipped=f"triage failed: {type(e).__name__}: {str(e)[:150]}")
        if triage_out.skipped:
            out.warn(triage_out.skipped)

    covered: set[str] = set()
    for r in results:
        if r.status == "ok":
            covered |= CATEGORIES_BY_SCANNER.get(r.name, set())
    out.audit("phase", phase="gate")
    store.record(run_id, t.id, findings)
    diff = store.diff(t.id, run_id, findings, covered, previous=baseline)
    finished = datetime.now(UTC)
    outcome = RunOutcome(run_id, run_dir, results, findings, diff, warnings, proxy_stats, triage_out, auth_info, started, finished)
    outcome.exit_code = 1 if exceeds_gate(findings, cfg.fail_on, cfg.gate_uses,
                                          set(diff.new) if baseline else None) else 0
    store.finish_run(run_id, "completed", covered, {
        "app": t.id, "profile": profile, "stages": sorted(stages),
        "scanners": [{"name": r.name, "status": r.status, "detail": r.detail, "version": r.version,
                      "duration_s": round(r.duration_s, 2)} for r in results],
        "proxy": proxy_stats, "auth": auth_info, "warnings": warnings,
        "triage": None if triage_out is None else {"triaged": triage_out.triaged, "cached": triage_out.from_cache,
                                                   "fallback": triage_out.fallback, "cost_usd": round(triage_out.cost_usd, 4),
                                                   "skipped": triage_out.skipped, "tokens": triage_out.usage.__dict__}, "counts": {"findings": len(findings)}})
    out.audit("run_done", run_id=run_id, findings=len(findings), exit_code=outcome.exit_code)
    return outcome
