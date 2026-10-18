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
"""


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


def sweep_stale_secrets(workspace: Path) -> int:
    """Files that carry credentials/raw secrets are deleted right after use. A hard kill (SIGKILL, power loss)
    skips that cleanup, so every new run removes leftovers of earlier runs."""
    n = 0
    for pattern in _STALE_SECRET_GLOBS:
        for p in (workspace / "runs").glob(f"*/*/{pattern}"):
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
        self.db = sqlite3.connect(path)
        if new:
            os.chmod(path, 0o600)
        self.db.executescript(SCHEMA)

    def close(self) -> None:
        self.db.close()

    def start_run(self, run_id: str, app_id: str, profile: str) -> None:
        # runs killed hard (SIGKILL, crash) never reach finish_run; don't leave them 'running' forever
        self.db.execute("UPDATE runs SET status='aborted' WHERE app_id=? AND status='running' AND started < ?",
                        (app_id, (datetime.now(UTC) - timedelta(hours=6)).isoformat()))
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
