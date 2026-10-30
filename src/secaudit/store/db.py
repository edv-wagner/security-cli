"""SQLite workspace: runs, findings per run, first/last seen, and new/fixed/unchanged diffs."""

from __future__ import annotations

import json
import os
import secrets
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from secaudit.findings.models import Finding

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs(
  run_id TEXT PRIMARY KEY, app_id TEXT NOT NULL, profile TEXT, started TEXT, finished TEXT,
  status TEXT, covered TEXT, manifest TEXT);
CREATE TABLE IF NOT EXISTS findings(
  run_id TEXT NOT NULL, fingerprint TEXT NOT NULL, category TEXT, severity TEXT, status TEXT, data TEXT,
  PRIMARY KEY(run_id, fingerprint));
CREATE TABLE IF NOT EXISTS seen(
  app_id TEXT NOT NULL, fingerprint TEXT NOT NULL, first_seen TEXT, last_seen TEXT, first_run TEXT,
  PRIMARY KEY(app_id, fingerprint));
CREATE TABLE IF NOT EXISTS triage_cache(key TEXT PRIMARY KEY, result TEXT, created TEXT);
CREATE TABLE IF NOT EXISTS overrides(app_id TEXT, fingerprint TEXT, data TEXT, created TEXT, PRIMARY KEY(app_id, fingerprint));
CREATE INDEX IF NOT EXISTS idx_runs_app ON runs(app_id, started);
CREATE TABLE IF NOT EXISTS jobs(
  job_id TEXT PRIMARY KEY, kind TEXT NOT NULL, status TEXT NOT NULL, created TEXT, started TEXT, finished TEXT,
  exit_code INTEGER, params TEXT, result TEXT, error TEXT);
CREATE INDEX IF NOT EXISTS idx_jobs_created ON jobs(created);
"""

# a run that is still 'running' after this long (on top of max_run_minutes) was killed hard
STALE_GRACE_MINUTES = 30
DEFAULT_STALE_MINUTES = 120 + STALE_GRACE_MINUTES


def _job_row(r: tuple) -> dict:  # type: ignore[type-arg]
    return {"job_id": r[0], "kind": r[1], "status": r[2], "created": r[3], "started": r[4], "finished": r[5],
            "exit_code": r[6], "params": json.loads(r[7] or "{}"), "result": json.loads(r[8] or "null"), "error": r[9]}


@dataclass
class Diff:
    new: list[str]
    fixed: list[Finding]
    unchanged: list[str]
    previous_run: str | None


def _now() -> str:
    return datetime.now(UTC).isoformat()


def ensure_workspace(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    return root


def private_mkdir(path: Path, stop_at: Path) -> None:
    """mkdir -p where every directory created below stop_at is 0700 (Path.mkdir only applies mode to the leaf)."""
    missing = []
    p = path
    while not p.exists() and p != stop_at.parent:
        missing.append(p)
        p = p.parent
    for d in reversed(missing):
        d.mkdir(mode=0o700, exist_ok=True)
        os.chmod(d, 0o700)


_STALE_SECRET_GLOBS = ("raw/nuclei-secrets.yaml", "raw/zap/plan.yaml", "raw/gl-*/report.json", "raw/gl-*/gitleaks.toml")


def sweep_stale_secrets(workspace: Path, active_runs: frozenset[str] | set[str] = frozenset()) -> int:
    """Files that carry credentials/raw secrets are deleted right after use. A hard kill (SIGKILL, power loss)
    skips that cleanup, so every new run removes leftovers of earlier runs. Runs that are still in progress
    (active_runs, e.g. a parallel scan started from the web UI) are never touched."""
    n = 0
    for pattern in _STALE_SECRET_GLOBS:
        for p in (workspace / "runs").glob(f"*/*/{pattern}"):
            if p.relative_to(workspace / "runs").parts[1] in active_runs:
                continue
            p.unlink(missing_ok=True)
            n += 1
    return n


def load_or_create_key(workspace: Path) -> bytes:
    """Per-workspace HMAC key for secret fingerprints."""
    ensure_workspace(workspace)
    kf = workspace / "secret.key"
    if not kf.exists():
        fd = os.open(kf, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(secrets.token_bytes(32))
    return kf.read_bytes()


class Store:
    def __init__(self, workspace: Path) -> None:
        ensure_workspace(workspace)
        path = workspace / "secaudit.db"
        new = not path.exists()
        self.db = sqlite3.connect(path, timeout=30, check_same_thread=False)  # one request/job at a time per Store
        if new:
            os.chmod(path, 0o600)
        self.db.execute("PRAGMA busy_timeout=30000")
        self.db.execute("PRAGMA journal_mode=WAL")   # readers (web UI) never block the scan's writes
        self.db.executescript(SCHEMA)

    def close(self) -> None:
        self.db.close()

    def active_run_ids(self, stale_after_minutes: int = DEFAULT_STALE_MINUTES) -> set[str]:
        """Runs that are really in progress: status 'running' and younger than the stale limit."""
        cutoff = (datetime.now(UTC) - timedelta(minutes=stale_after_minutes)).isoformat()
        rows = self.db.execute("SELECT run_id FROM runs WHERE status='running' AND started >= ?", (cutoff,)).fetchall()
        return {r[0] for r in rows}

    def start_run(self, run_id: str, app_id: str, profile: str,
                  stale_after_minutes: int = DEFAULT_STALE_MINUTES) -> None:
        # runs killed hard (SIGKILL, crash) never reach finish_run; don't leave them 'running' forever.
        # The limit follows max_run_minutes, so a legitimately long run is not marked aborted by a newer one.
        self.db.execute("UPDATE runs SET status='aborted' WHERE status='running' AND started < ?",
                        ((datetime.now(UTC) - timedelta(minutes=stale_after_minutes)).isoformat(),))
        self.db.execute("INSERT INTO runs(run_id, app_id, profile, started, status) VALUES(?,?,?,?,?)",
                        (run_id, app_id, profile, _now(), "running"))
        self.db.commit()

    def previous_run(self, app_id: str, before_run: str) -> str | None:
        row = self.db.execute(
            "SELECT run_id FROM runs WHERE app_id=? AND run_id<>? AND status='completed' "
            "AND started < (SELECT started FROM runs WHERE run_id=?) ORDER BY started DESC LIMIT 1",
            (app_id, before_run, before_run)).fetchone()
        return row[0] if row else None

    def findings_of(self, run_id: str) -> list[Finding]:
        rows = self.db.execute("SELECT data FROM findings WHERE run_id=?", (run_id,)).fetchall()
        return [Finding.model_validate_json(r[0]) for r in rows]

    def record(self, run_id: str, app_id: str, findings: list[Finding]) -> None:
        """Persist findings; fills first_seen/last_seen from the seen table."""
        now = _now()
        for f in findings:
            row = self.db.execute("SELECT first_seen FROM seen WHERE app_id=? AND fingerprint=?",
                                  (app_id, f.fingerprint)).fetchone()
            first = row[0] if row else now
            self.db.execute(
                "INSERT INTO seen(app_id, fingerprint, first_seen, last_seen, first_run) VALUES(?,?,?,?,?) "
                "ON CONFLICT(app_id, fingerprint) DO UPDATE SET last_seen=excluded.last_seen",
                (app_id, f.fingerprint, first, now, run_id))
            f.first_seen, f.last_seen = datetime.fromisoformat(first), datetime.fromisoformat(now)
            self.db.execute("INSERT OR REPLACE INTO findings VALUES(?,?,?,?,?,?)",
                            (run_id, f.fingerprint, f.category, f.severity, f.status, f.model_dump_json()))
        self.db.commit()

    # -- triage cache / overrides / run lookup -------------------------------
    def cache_get(self, key: str) -> str | None:
        row = self.db.execute("SELECT result FROM triage_cache WHERE key=?", (key,)).fetchone()
        return row[0] if row else None

    def cache_put(self, key: str, result_json: str) -> None:
        self.db.execute("INSERT OR REPLACE INTO triage_cache VALUES(?,?,?)", (key, result_json, _now()))
        self.db.commit()

    def set_override(self, app_id: str, fingerprint: str, data_json: str) -> None:
        self.db.execute("INSERT OR REPLACE INTO overrides VALUES(?,?,?,?)", (app_id, fingerprint, data_json, _now()))
        self.db.commit()

    def overrides_for(self, app_id: str) -> dict[str, str]:
        rows = self.db.execute("SELECT fingerprint, data FROM overrides WHERE app_id=?", (app_id,)).fetchall()
        return {r[0]: r[1] for r in rows}

    def run_info(self, run_id: str) -> dict:  # type: ignore[type-arg]
        row = self.db.execute("SELECT app_id, profile, started, finished, status, covered, manifest FROM runs WHERE run_id=?",
                              (run_id,)).fetchone()
        if not row:
            raise KeyError(run_id)
        return {"app_id": row[0], "profile": row[1], "started": row[2], "finished": row[3], "status": row[4],
                "covered": set(json.loads(row[5] or "[]")), "manifest": json.loads(row[6] or "{}")}

    def latest_run(self, app_id: str) -> str | None:
        row = self.db.execute("SELECT run_id FROM runs WHERE app_id=? AND status='completed' ORDER BY started DESC LIMIT 1",
                              (app_id,)).fetchone()
        return row[0] if row else None

    def list_runs(self, app_id: str | None = None) -> list[tuple[str, str, str, str, int]]:
        if app_id:
            rows = self.db.execute(
                "SELECT r.run_id, r.app_id, r.started, r.status, (SELECT COUNT(*) FROM findings f WHERE f.run_id=r.run_id) "
                "FROM runs r WHERE r.app_id=? ORDER BY r.started DESC", (app_id,)).fetchall()
        else:
            rows = self.db.execute(
                "SELECT r.run_id, r.app_id, r.started, r.status, (SELECT COUNT(*) FROM findings f WHERE f.run_id=r.run_id) "
                "FROM runs r ORDER BY r.started DESC").fetchall()
        return [tuple(r) for r in rows]

    def replace_findings(self, run_id: str, findings: list[Finding]) -> None:
        for f in findings:
            self.db.execute("INSERT OR REPLACE INTO findings VALUES(?,?,?,?,?,?)",
                            (run_id, f.fingerprint, f.category, f.severity, f.status, f.model_dump_json()))
        self.db.commit()

    def finish_run(self, run_id: str, status: str, covered: set[str], manifest: dict) -> None:  # type: ignore[type-arg]
        self.db.execute("UPDATE runs SET finished=?, status=?, covered=?, manifest=? WHERE run_id=?",
                        (_now(), status, json.dumps(sorted(covered)), json.dumps(manifest, default=str), run_id))
        self.db.commit()


    # -- web UI / maintenance queries ----------------------------------------
    def delete_override(self, app_id: str, fingerprint: str) -> bool:
        cur = self.db.execute("DELETE FROM overrides WHERE app_id=? AND fingerprint=?", (app_id, fingerprint))
        self.db.commit()
        return cur.rowcount > 0

    def list_overrides(self, app_id: str | None = None) -> list[tuple[str, str, str, str]]:
        """(app_id, fingerprint, data_json, created)"""
        if app_id:
            rows = self.db.execute("SELECT app_id, fingerprint, data, created FROM overrides WHERE app_id=? "
                                   "ORDER BY created DESC", (app_id,)).fetchall()
        else:
            rows = self.db.execute("SELECT app_id, fingerprint, data, created FROM overrides ORDER BY created DESC").fetchall()
        return [tuple(r) for r in rows]

    def apps_of_fingerprint(self, fingerprint: str) -> list[str]:
        rows = self.db.execute("SELECT DISTINCT app_id FROM seen WHERE fingerprint=?", (fingerprint,)).fetchall()
        return [r[0] for r in rows]

    def finding_history(self, app_id: str, fingerprint: str) -> list[dict]:  # type: ignore[type-arg]
        """Every run of the app that contained the finding (newest first) with its status/severity at that time."""
        rows = self.db.execute(
            "SELECT r.run_id, r.started, r.status, f.severity, f.status FROM findings f JOIN runs r ON r.run_id=f.run_id "
            "WHERE r.app_id=? AND f.fingerprint=? ORDER BY r.started DESC", (app_id, fingerprint)).fetchall()
        seen = self.db.execute("SELECT first_seen, last_seen, first_run FROM seen WHERE app_id=? AND fingerprint=?",
                               (app_id, fingerprint)).fetchone()
        hist = [{"run_id": r[0], "started": r[1], "run_status": r[2], "severity": r[3], "status": r[4]} for r in rows]
        return [{"first_seen": seen[0] if seen else None, "last_seen": seen[1] if seen else None,
                 "first_run": seen[2] if seen else None, "runs": hist}]

    def count_runs(self, app_id: str | None = None, status: str | None = None) -> int:
        q, args = "SELECT COUNT(*) FROM runs WHERE 1=1", []
        if app_id:
            q += " AND app_id=?"
            args.append(app_id)
        if status:
            q += " AND status=?"
            args.append(status)
        return int(self.db.execute(q, args).fetchone()[0])

    def query_runs(self, app_id: str | None = None, status: str | None = None, limit: int = 50,
                   offset: int = 0) -> list[tuple[str, str, str, str, int]]:
        q = ("SELECT r.run_id, r.app_id, r.started, r.status, "
             "(SELECT COUNT(*) FROM findings f WHERE f.run_id=r.run_id) FROM runs r WHERE 1=1")
        args: list[object] = []
        if app_id:
            q += " AND r.app_id=?"
            args.append(app_id)
        if status:
            q += " AND r.status=?"
            args.append(status)
        q += " ORDER BY r.started DESC LIMIT ? OFFSET ?"
        args += [limit, offset]
        return [tuple(r) for r in self.db.execute(q, args).fetchall()]

    def run_ids_of_app(self, app_id: str) -> list[tuple[str, str, str]]:
        """(run_id, started, status), oldest first."""
        rows = self.db.execute("SELECT run_id, started, status FROM runs WHERE app_id=? ORDER BY started", (app_id,)).fetchall()
        return [tuple(r) for r in rows]

    def delete_run(self, run_id: str) -> None:
        self.db.execute("DELETE FROM findings WHERE run_id=?", (run_id,))
        self.db.execute("DELETE FROM runs WHERE run_id=?", (run_id,))
        self.db.commit()

    # -- jobs (web UI) ---------------------------------------------------------
    def job_insert(self, job_id: str, kind: str, params_json: str) -> None:
        self.db.execute("INSERT INTO jobs(job_id, kind, status, created, params) VALUES(?,?,?,?,?)",
                        (job_id, kind, "queued", _now(), params_json))
        self.db.commit()

    def job_update(self, job_id: str, **fields: object) -> None:
        allowed = {"status", "started", "finished", "exit_code", "result", "error"}
        bad = set(fields) - allowed
        if bad:
            raise ValueError(f"unknown job fields: {sorted(bad)}")
        if not fields:
            return
        sets = ", ".join(f"{k}=?" for k in fields)
        self.db.execute(f"UPDATE jobs SET {sets} WHERE job_id=?", (*fields.values(), job_id))  # noqa: S608 - keys whitelisted
        self.db.commit()

    def job_get(self, job_id: str) -> dict | None:  # type: ignore[type-arg]
        row = self.db.execute("SELECT job_id, kind, status, created, started, finished, exit_code, params, result, error "
                              "FROM jobs WHERE job_id=?", (job_id,)).fetchone()
        return _job_row(row) if row else None

    def job_list(self, limit: int = 100, status: str | None = None) -> list[dict]:  # type: ignore[type-arg]
        q = "SELECT job_id, kind, status, created, started, finished, exit_code, params, result, error FROM jobs"
        args: list[object] = []
        if status:
            q += " WHERE status=?"
            args.append(status)
        q += " ORDER BY created DESC LIMIT ?"
        args.append(limit)
        return [_job_row(r) for r in self.db.execute(q, args).fetchall()]

    def job_mark_interrupted(self) -> list[str]:
        """Jobs left 'running'/'queued' by a crashed or stopped server."""
        ids = [r[0] for r in self.db.execute("SELECT job_id FROM jobs WHERE status IN ('running','queued',"
                                             "'waiting_confirmation')").fetchall()]
        if ids:
            self.db.execute("UPDATE jobs SET status='aborted', finished=?, error='server restarted' "
                            "WHERE status IN ('running','queued','waiting_confirmation')", (_now(),))
            self.db.commit()
        return ids

    def running_run_ids(self) -> list[str]:
        return [r[0] for r in self.db.execute("SELECT run_id FROM runs WHERE status='running'").fetchall()]

    def mark_runs_aborted(self, run_ids: list[str]) -> None:
        for rid in run_ids:
            self.db.execute("UPDATE runs SET status='aborted', finished=? WHERE run_id=? AND status='running'", (_now(), rid))
        self.db.commit()

    def update_manifest(self, run_id: str, patch: dict) -> None:  # type: ignore[type-arg]
        """Merge top-level keys into the run manifest (e.g. the triage section after a later triage run)."""
        row = self.db.execute("SELECT manifest FROM runs WHERE run_id=?", (run_id,)).fetchone()
        if row is None:
            raise KeyError(run_id)
        m = json.loads(row[0] or "{}")
        m.update(patch)
        self.db.execute("UPDATE runs SET manifest=? WHERE run_id=?", (json.dumps(m, default=str), run_id))
        self.db.commit()

    def diff(self, app_id: str, run_id: str, current: list[Finding], covered: set[str],
             previous: str | None = None) -> Diff:
        """new / unchanged vs. the previous completed run. 'fixed' only counts categories that were
        actually covered in this run — a failed scanner must not turn its findings into 'fixed'."""
        prev = previous or self.previous_run(app_id, run_id)
        if prev is None:
            return Diff([f.fingerprint for f in current], [], [], None)
        before = {f.fingerprint: f for f in self.findings_of(prev)}
        now_fp = {f.fingerprint for f in current}
        return Diff(
            new=[fp for fp in now_fp if fp not in before],
            fixed=[f for fp, f in before.items() if fp not in now_fp and f.category in covered],
            unchanged=[fp for fp in now_fp if fp in before],
            previous_run=prev,
        )
