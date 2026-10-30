"""Background jobs for the web UI.

Each job runs in its own thread with its own asyncio loop, so blocking sync code (reports, PDF) never stalls the
server and a job can be cancelled with task.cancel() (the orchestrator's normal cleanup path)."""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import threading
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from secaudit.logging import Output, Verbosity
from secaudit.masking import mask
from secaudit.runner.docker import kill_all_secaudit_containers, kill_run_containers
from secaudit.services.context import Ctx
from secaudit.store.db import Store, sweep_stale_secrets

MAX_EVENTS = 20_000          # per job in memory; the full stream is always in <ws>/jobs/<id>.events.jsonl
TERMINAL = {"succeeded", "failed", "cancelled", "aborted"}


def now() -> str:
    return datetime.now(UTC).isoformat()


def new_job_id() -> str:
    return datetime.now(UTC).strftime("%Y%m%dT%H%M%S") + "-" + secrets.token_hex(3)


@dataclass
class Job:
    id: str
    kind: str
    params: dict[str, Any]
    targets: set[str]
    runner: Callable[[JobHandle], Awaitable[tuple[int, dict[str, Any]]]]
    status: str = "queued"
    created: str = field(default_factory=now)
    started: str | None = None
    finished: str | None = None
    exit_code: int | None = None
    result: dict[str, Any] | None = None
    error: str | None = None
    events: list[dict[str, Any]] = field(default_factory=list)
    seq: int = 0
    dropped: int = 0
    cancel_requested: bool = False
    loop: asyncio.AbstractEventLoop | None = None
    task: asyncio.Task[Any] | None = None
    thread: threading.Thread | None = None
    confirm_event: threading.Event = field(default_factory=threading.Event)
    confirm_decision: bool = False
    pending_confirmation: dict[str, Any] | None = None
    proxy_allowed: int = 0
    proxy_blocked: int = 0
    proxy_flushed_at: float = 0.0
    events_file: Path | None = None
    lock: threading.Lock = field(default_factory=threading.Lock)

    def public(self) -> dict[str, Any]:
        return {"job_id": self.id, "kind": self.kind, "status": self.status, "created": self.created,
                "started": self.started, "finished": self.finished, "exit_code": self.exit_code,
                "params": self.params, "result": self.result, "error": self.error,
                "pending_confirmation": self.pending_confirmation, "targets": sorted(self.targets)}


class JobHandle:
    """What a runner sees: its config snapshot, a silent Output wired to the event stream, the confirm hook."""

    def __init__(self, mgr: JobManager, job: Job, ctx: Ctx, out: Output) -> None:
        self.mgr, self.job, self.ctx, self.out = mgr, job, ctx, out

    @property
    def params(self) -> dict[str, Any]:
        return self.job.params

    def confirm(self, est: float) -> bool:
        """Triage cost above budget: pause the job until the user decides (blocks the job's own loop only)."""
        return self.mgr.ask_confirmation(self.job, {"kind": "triage_cost", "estimated_cost_usd": round(est, 4),
                                                    "max_cost_usd": self.ctx.cfg.triage.max_cost_usd})


class JobManager:
    def __init__(self, config_path: Path | str | None, max_jobs: int = 1, confirm_timeout_s: float = 900.0,
                 ws_fn: Callable[[], Path] | None = None) -> None:
        self.config_path = config_path
        self.max_jobs = max_jobs
        self.confirm_timeout_s = confirm_timeout_s
        self._ws_fn = ws_fn
        self.hooks: dict[str, Any] = {}      # tests: scanners / dast / triage_client injected into run_target
        self._jobs: dict[str, Job] = {}
        self._lock = threading.RLock()
        self._shutting_down = False

    # -- workspace / persistence ------------------------------------------------------------------------------
    def workspace(self) -> Path:
        if self._ws_fn:
            return self._ws_fn()
        return Ctx.load(self.config_path).workspace

    def _store(self) -> Store:
        return Store(self.workspace())

    def _persist(self, job: Job, insert: bool = False) -> None:
        try:
            store = self._store()
            try:
                if insert:
                    store.job_insert(job.id, job.kind, json.dumps(job.params, default=str))
                else:
                    store.job_update(job.id, status=job.status, started=job.started, finished=job.finished,
                                     exit_code=job.exit_code, result=json.dumps(job.result, default=str),
                                     error=job.error)
            finally:
                store.close()
        except Exception:  # noqa: BLE001, S110 - persistence problems must not kill the job
            pass

    # -- events -------------------------------------------------------------------------------------------------
    def emit(self, job: Job, ev: dict[str, Any]) -> None:
        with job.lock:
            job.seq += 1
            rec = {"id": job.seq, "ts": now(), **ev}
            job.events.append(rec)
            if len(job.events) > MAX_EVENTS:
                cut = MAX_EVENTS // 10
                del job.events[:cut]
                job.dropped += cut
            f = job.events_file
        if f is not None:
            try:
                new = not f.exists()
                with f.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(rec, default=str, ensure_ascii=False) + "\n")
                if new:
                    os.chmod(f, 0o600)
            except OSError:
                pass

    def _sink(self, job: Job) -> Callable[[dict[str, Any]], None]:
        def sink(rec: dict[str, Any]) -> None:
            if rec.get("type") == "audit":
                ev = rec.get("event")
                if ev == "proxy_allow":                 # one per connection: aggregate to one event per second
                    job.proxy_allowed += 1
                    self._flush_proxy(job)
                    return
                if ev == "proxy_block":
                    job.proxy_blocked += 1
            self.emit(job, {k: v for k, v in rec.items() if k != "ts"})
        return sink

    def _flush_proxy(self, job: Job, force: bool = False) -> None:
        t = time.monotonic()
        if force or t - job.proxy_flushed_at >= 1.0:
            job.proxy_flushed_at = t
            if job.proxy_allowed or job.proxy_blocked:
                self.emit(job, {"type": "proxy", "allowed": job.proxy_allowed, "blocked": job.proxy_blocked})

    def events_after(self, job_id: str, after: int = 0, limit: int = 2000) -> list[dict[str, Any]]:
        job = self._jobs.get(job_id)
        if job is not None:
            with job.lock:
                if after >= job.dropped:
                    out = [e for e in job.events if e["id"] > after]
                    return out[:limit]
        f = self.workspace() / "jobs" / f"{job_id}.events.jsonl"
        if not f.is_file():
            return []
        res: list[dict[str, Any]] = []
        with f.open(encoding="utf-8") as fh:
            for line in fh:
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                if e.get("id", 0) > after:
                    res.append(e)
                    if len(res) >= limit:
                        break
        return res

    def _state(self, job: Job, status: str) -> None:
        with job.lock:
            if job.status in TERMINAL:              # a finished job never goes back (e.g. cancel racing a confirmation)
                return
            job.status = status
        self.emit(job, {"type": "state", "status": status, "exit_code": job.exit_code})
        self._persist(job)

    # -- submit / schedule ----------------------------------------------------------------------------------
    def submit(self, kind: str, params: dict[str, Any], targets: set[str],
               runner: Callable[[JobHandle], Awaitable[tuple[int, dict[str, Any]]]]) -> Job:
        if self._shutting_down:
            raise RuntimeError("server is shutting down")
        job = Job(new_job_id(), kind, params, targets, runner)
        ws = self.workspace()
        (ws / "jobs").mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(ws / "jobs", 0o700)
        job.events_file = ws / "jobs" / f"{job.id}.events.jsonl"
        with self._lock:
            self._jobs[job.id] = job
        self._persist(job, insert=True)
        self.emit(job, {"type": "state", "status": "queued", "exit_code": None})
        self._pump()
        return job

    def _active(self) -> list[Job]:
        return [j for j in self._jobs.values() if j.status in ("running", "waiting_confirmation")]

    def _pump(self) -> None:
        with self._lock:
            if self._shutting_down:
                return
            active = self._active()
            busy: set[str] = set().union(*(j.targets for j in active)) if active else set()
            for job in sorted((j for j in self._jobs.values() if j.status == "queued"), key=lambda j: j.created):
                if len(active) >= self.max_jobs:
                    break
                if job.targets & busy or ("*" in job.targets and active) or "*" in busy:
                    continue          # same target already busy; "*" (maintenance) runs alone
                job.status = "running"                    # claimed; the thread reports the real start
                job.started = now()
                active.append(job)
                busy |= job.targets
                job.thread = threading.Thread(target=self._thread_main, args=(job,), name=f"job-{job.id}", daemon=True)
                job.thread.start()

    # -- execution ----------------------------------------------------------------------------------------------
    def _thread_main(self, job: Job) -> None:
        try:
            asyncio.run(self._run(job))
        except BaseException as e:  # noqa: BLE001
            if job.status not in TERMINAL:
                job.error = f"{type(e).__name__}: {e}"
                job.exit_code, job.finished = 2, now()
                self._state(job, "failed")
        finally:
            if job.proxy_allowed:
                self._flush_proxy(job, force=True)
            self._pump()

    async def _run(self, job: Job) -> None:
        job.loop, job.task = asyncio.get_running_loop(), asyncio.current_task()
        self._state(job, "running")
        if job.cancel_requested:                       # cancelled between scheduling and start
            job.task.cancel()                          # type: ignore[union-attr]
        out = Output(Verbosity.DEBUG, silent=True)
        out.add_sink(self._sink(job))
        try:
            ctx = Ctx.load(self.config_path)           # config snapshot: edits during the job do not affect it
            code, result = await job.runner(JobHandle(self, job, ctx, out))
            job.exit_code, job.result = code, result
            final = "succeeded" if code in (0, 1) else "failed"
        except asyncio.CancelledError:
            job.exit_code, final = 130, "cancelled"
            job.error = "cancelled by user"
        except Exception as e:  # noqa: BLE001 - job boundary
            job.exit_code, final = 2, "failed"
            job.error = mask(f"{type(e).__name__}: {e}")
            out.error(job.error)
        job.finished = now()
        self._flush_proxy(job, force=True)
        self._state(job, final)

    def ask_confirmation(self, job: Job, question: dict[str, Any]) -> bool:
        job.confirm_event.clear()
        job.confirm_decision = False
        job.pending_confirmation = question
        self.emit(job, {"type": "confirm", **question})
        self._state(job, "waiting_confirmation")
        answered = job.confirm_event.wait(self.confirm_timeout_s)
        job.pending_confirmation = None
        decision = answered and job.confirm_decision and not job.cancel_requested
        self.emit(job, {"type": "confirm_result", "accepted": decision, "timeout": not answered})
        self._state(job, "running")
        return decision

    def answer(self, job_id: str, accept: bool) -> Job:
        job = self.get(job_id)
        if job.pending_confirmation is None:
            raise KeyError("no confirmation pending")
        job.confirm_decision = accept
        job.confirm_event.set()
        return job

    # -- control ------------------------------------------------------------------------------------------------
    def get(self, job_id: str) -> Job:
        job = self._jobs.get(job_id)
        if job is None:
            raise KeyError(job_id)
        return job

    def cancel(self, job_id: str) -> Job:
        job = self.get(job_id)
        job.cancel_requested = True
        with self._lock:
            if job.status == "queued":
                job.status, job.finished, job.exit_code, job.error = "cancelled", now(), 130, "cancelled before start"
                self.emit(job, {"type": "state", "status": "cancelled", "exit_code": 130})
                self._persist(job)
                return job
        job.confirm_event.set()                           # unblock a pending cost question (decision = no)
        if job.loop and job.task and not job.task.done():
            job.loop.call_soon_threadsafe(job.task.cancel)
        return job

    def cancel_all(self, kill_containers: bool = True) -> list[str]:
        ids = [j.id for j in self._jobs.values() if j.status in ("queued", "running", "waiting_confirmation")]
        for i in ids:
            self.cancel(i)
        if kill_containers:
            try:
                asyncio.run(kill_all_secaudit_containers(Output(silent=True)))
            except Exception:  # noqa: BLE001, S110
                pass
        return ids

    def list(self, limit: int = 100, status: str | None = None) -> list[dict[str, Any]]:
        mem = {j.id: j.public() for j in self._jobs.values()}
        try:
            store = self._store()
            try:
                for row in store.job_list(limit, status):
                    rec = {k: v for k, v in row.items()}
                    mem.setdefault(rec["job_id"], {**rec, "pending_confirmation": None, "targets": []})
            finally:
                store.close()
        except Exception:  # noqa: BLE001, S110
            pass
        rows = [r for r in mem.values() if not status or r["status"] == status]
        return sorted(rows, key=lambda r: r["created"], reverse=True)[:limit]

    def public(self, job_id: str) -> dict[str, Any]:
        if job_id in self._jobs:
            return self._jobs[job_id].public()
        store = self._store()
        try:
            row = store.job_get(job_id)
        finally:
            store.close()
        if row is None:
            raise KeyError(job_id)
        return {**row, "pending_confirmation": None, "targets": []}

    # -- lifecycle ------------------------------------------------------------------------------------------------
    def recover(self) -> dict[str, Any]:
        """After a restart: jobs/runs that were in flight are marked aborted, their containers removed,
        leftover credential files swept."""
        info: dict[str, Any] = {"jobs": [], "runs": []}
        try:
            store = self._store()
        except Exception:  # noqa: BLE001 - no config yet
            return info
        try:
            info["jobs"] = store.job_mark_interrupted()
            runs = store.running_run_ids()
            store.mark_runs_aborted(runs)
            info["runs"] = runs
            ws = self.workspace()
        finally:
            store.close()
        for rid in runs:
            try:
                asyncio.run(kill_run_containers(rid, Output(silent=True)))
            except Exception:  # noqa: BLE001, S110
                pass
        sweep_stale_secrets(ws)
        return info

    def shutdown(self, timeout: float = 20.0) -> None:
        self._shutting_down = True
        self.cancel_all(kill_containers=False)
        deadline = time.monotonic() + timeout
        for j in list(self._jobs.values()):
            if j.thread and j.thread.is_alive():
                j.thread.join(max(0.1, deadline - time.monotonic()))
