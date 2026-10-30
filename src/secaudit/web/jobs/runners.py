"""The work behind each job kind. Every runner returns (exit_code, result) with the CLI's exit-code semantics:
0 ok · 1 gate violated · 2 error/rejected (nothing scanned) · 130 cancelled (set by the manager)."""

from __future__ import annotations

import asyncio
from typing import Any

from secaudit.config.loader import ConfigError
from secaudit.services import reports as reports_svc
from secaudit.services import runs as runs_svc
from secaudit.services import scans as scans_svc
from secaudit.services import system as sys_svc
from secaudit.services import triage as triage_svc
from secaudit.services.errors import ServiceError
from secaudit.store.db import Store
from secaudit.web.jobs.manager import JobHandle


def scan_options(p: dict[str, Any]) -> scans_svc.ScanOptions:
    return scans_svc.ScanOptions(
        app=p.get("app"), all_targets=bool(p.get("all_targets")), profile=p.get("profile", "passive"),
        stages=p.get("stages", ["sast", "dast"]), triage=bool(p.get("triage")), triage_dry_run=bool(p.get("triage_dry_run")),
        triage_mode=p.get("triage_mode", "sync"), baseline=p.get("baseline"), require_auth=bool(p.get("require_auth")))


def _scan_summary(res: scans_svc.ScanResult) -> dict[str, Any]:
    d = res.data
    return {"exit": res.exit_code, "run_id": res.outcome.run_id, "counts": d["counts"],
            "diff": {k: d["diff"][k] for k in ("new", "fixed", "unchanged", "previous_run")},
            "gaps": d["gaps"], "reports": [f.name for f in res.files], "warnings": res.outcome.warnings}


async def run_scan(h: JobHandle) -> tuple[int, dict[str, Any]]:
    p = h.params
    opts = scan_options(p)
    norm = scans_svc.normalize(opts)
    names = scans_svc.resolve_names(h.ctx, opts)
    base_id, info = scans_svc.resolve_baseline(h.ctx, opts)
    if info:
        h.out.info(info)
    sarif_out = None
    if p.get("sarif_export"):                       # relative name below <workspace>/exports (validated by the API)
        sarif_out = h.ctx.workspace / "exports" / p["sarif_export"]
    results: dict[str, Any] = {}
    tools = await scans_svc.probe_all(h.out, h.ctx.cfg.tools)
    for name in names:
        h.out.info(f"=== {name} ===" if len(names) > 1 else f"target: {name}")
        try:
            prepared = await scans_svc.prepare(h.ctx, name, opts.profile, norm.wanted, h.out, tools)
            for w in prepared.warnings:
                h.out.warn(w)
            if not prepared.gate.ok:
                h.out.error(f"target {name} rejected — nothing was scanned")
                results[name] = {"exit": 2, "error": "rejected", "reasons": prepared.gate.reasons}
                continue
            if prepared.missing_tools:
                h.out.warn(f"tools missing, these scanners will be skipped: {', '.join(prepared.missing_tools)}")
            if not scans_svc.check_active_confirmation(prepared, norm.wanted, p.get("confirm_target_id")):
                h.out.error("confirmation failed — nothing was scanned")
                results[name] = {"exit": 2, "error": "active scan not confirmed"}
                continue
            res = await scans_svc.execute(h.ctx, prepared, norm.wanted, opts.profile, h.out, triage=norm.triage,
                                          baseline=base_id, require_auth=opts.require_auth, sarif_out=sarif_out,
                                          confirm=h.confirm, scanners=h.mgr.hooks.get("scanners"),
                                          dast=h.mgr.hooks.get("dast"), triage_client=h.mgr.hooks.get("triage_client"))
            results[name] = _scan_summary(res)
        except RuntimeError as e:
            h.out.error(str(e))
            results[name] = {"exit": 2, "error": str(e)}
        except (ConfigError, ServiceError) as e:
            h.out.error(str(e))
            results[name] = {"exit": 2, "error": str(e)}
    codes = [r["exit"] for r in results.values()]
    code = 2 if 2 in codes else (1 if 1 in codes else 0)
    return code, {"targets": results, "run_ids": [r["run_id"] for r in results.values() if "run_id" in r]}


def _triage_result(tr: triage_svc.TriageRun) -> dict[str, Any]:
    r = tr.result
    return {"run_id": tr.run_id, "triaged": r.triaged, "cached": r.from_cache, "fallback": r.fallback,
            "cost_usd": round(r.cost_usd, 4), "est_cost_usd": r.est_cost_usd, "skipped": r.skipped,
            "notes": sorted(set(r.notes)), "persisted": tr.persisted, "dry_run": tr.payload_dir is not None,
            "tokens": r.usage.__dict__}


async def run_triage_job(h: JobHandle) -> tuple[int, dict[str, Any]]:
    p = h.params
    store = Store(h.ctx.cfg.workspace)
    try:
        tr = await triage_svc.run(h.ctx, store, p["run"], p.get("app"), h.out, dry_run=bool(p.get("dry_run")),
                                  mode=p.get("mode", "sync"), confirm=h.confirm)
    finally:
        store.close()
    if tr.result.skipped:
        h.out.warn(tr.result.skipped)
    return 0, _triage_result(tr)


async def run_collect(h: JobHandle) -> tuple[int, dict[str, Any]]:
    p = h.params
    store = Store(h.ctx.cfg.workspace)
    try:
        tr = await triage_svc.collect(h.ctx, store, p["run"], p.get("app"), h.out)
    finally:
        store.close()
    if tr.result.skipped:
        h.out.warn(tr.result.skipped)
    return 0, _triage_result(tr)


async def run_report(h: JobHandle) -> tuple[int, dict[str, Any]]:
    p = h.params
    store = Store(h.ctx.cfg.workspace)
    try:
        rid, files, data = await reports_svc.generate(h.ctx, store, p["run"], p.get("app"),
                                                      reports_svc.parse_formats(p.get("formats")), h.out)
    finally:
        store.close()
    for n in data.get("notes", []):
        h.out.info(n)
    return 0, {"run_id": rid, "files": [f.name for f in files]}


async def run_index(h: JobHandle) -> tuple[int, dict[str, Any]]:
    store = Store(h.ctx.cfg.workspace)
    try:
        path = runs_svc.write_index(h.ctx, store)
    finally:
        store.close()
    return 0, {"path": str(path)}


async def run_prune(h: JobHandle) -> tuple[int, dict[str, Any]]:
    p = h.params
    def work() -> runs_svc.PruneResult:
        store = Store(h.ctx.cfg.workspace)            # sqlite connections must be used in the thread that opened them
        try:
            return runs_svc.prune(h.ctx, store, int(p.get("raw_older_than", 30)), p.get("keep"), bool(p.get("dry_run")))
        finally:
            store.close()
    res = await asyncio.to_thread(work)
    for a in res.actions:
        h.out.info(a)
    return 0, {"removed_runs": res.removed_runs, "removed_raw": res.removed_raw, "freed_bytes": res.freed_bytes,
               "actions": res.actions, "dry_run": bool(p.get("dry_run"))}


def _rows(rows: list[sys_svc.Row]) -> list[dict[str, Any]]:
    return [{"name": r.name, "installed": r.installed, "latest": r.latest, "state": r.state, "action": r.action}
            for r in rows]


async def run_update_check(h: JobHandle) -> tuple[int, dict[str, Any]]:
    rows, _ = await sys_svc.update_check(h.out, h.ctx.cfg.tools)
    return 0, {"rows": _rows(rows), "outdated": sum(r.state == "outdated" for r in rows)}


async def run_update_apply(h: JobHandle) -> tuple[int, dict[str, Any]]:
    rows, outdated = await sys_svc.update_check(h.out, h.ctx.cfg.tools)
    failed = await sys_svc.update_apply(rows, outdated, h.out)
    return (2 if failed else 0), {"rows": _rows(rows), "failed_steps": failed}


RUNNERS = {"scan": run_scan, "triage": run_triage_job, "triage_collect": run_collect, "report": run_report,
           "portfolio_index": run_index, "prune": run_prune, "update_check": run_update_check,
           "update_apply": run_update_apply}
