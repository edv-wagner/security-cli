"""Core hardening needed for parallel scans / the web UI: sweep safety, run status on failure, store queries."""

import asyncio
import json
from datetime import UTC, datetime, timedelta

import pytest

from secaudit.logging import Output
from secaudit.pipeline.orchestrator import run_target
from secaudit.store.db import Store, ensure_workspace, sweep_stale_secrets
from tests.unit.test_orchestrator import Fake, mk_finding, setup


def _secret_file(ws, app, run, rel="raw/nuclei-secrets.yaml"):
    p = ws / "runs" / app / run / rel
    p.parent.mkdir(parents=True)
    p.write_text("token: x")
    return p


def test_sweep_skips_active_runs(tmp_path):
    ws = ensure_workspace(tmp_path / "ws")
    live = _secret_file(ws, "a", "run-live")
    dead = _secret_file(ws, "a", "run-dead")
    assert sweep_stale_secrets(ws, {"run-live"}) == 1
    assert live.exists() and not dead.exists()


def test_parallel_run_keeps_secret_files_of_running_scan(tmp_path):
    cfg, t = setup(tmp_path)
    store = Store(cfg.workspace)
    store.start_run("run-other", "other", "passive")          # still in progress
    live = _secret_file(cfg.workspace, "other", "run-other")
    store.close()
    asyncio.run(run_target(cfg, t, "passive", {"sast"}, Output(), {}, tmp_path, [Fake([mk_finding("a")])]))
    assert live.exists()


def test_stale_running_row_is_aborted_and_swept(tmp_path):
    cfg, t = setup(tmp_path)
    store = Store(cfg.workspace)
    store.start_run("run-old", "other", "passive")
    store.db.execute("UPDATE runs SET started=? WHERE run_id='run-old'",
                     ((datetime.now(UTC) - timedelta(hours=30)).isoformat(),))
    store.db.commit()
    dead = _secret_file(cfg.workspace, "other", "run-old")
    store.close()
    asyncio.run(run_target(cfg, t, "passive", {"sast"}, Output(), {}, tmp_path, [Fake()]))
    s = Store(cfg.workspace)
    assert s.run_info("run-old")["status"] == "aborted" and not dead.exists()


def test_long_run_is_not_marked_stale_by_a_newer_one(tmp_path):
    cfg, t = setup(tmp_path)
    cfg.max_run_minutes = 1440                                # 24 h budget
    store = Store(cfg.workspace)
    store.start_run("run-long", "shop", "passive")
    store.db.execute("UPDATE runs SET started=? WHERE run_id='run-long'",
                     ((datetime.now(UTC) - timedelta(hours=10)).isoformat(),))
    store.db.commit()
    store.close()
    asyncio.run(run_target(cfg, t, "passive", {"sast"}, Output(), {}, tmp_path, [Fake()]))
    assert Store(cfg.workspace).run_info("run-long")["status"] == "running"


class Boom(Fake):
    async def run(self, ctx):
        raise asyncio.CancelledError


def test_cancelled_run_is_marked_aborted_and_store_closed(tmp_path):
    cfg, t = setup(tmp_path)
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(run_target(cfg, t, "passive", {"sast"}, Output(), {}, tmp_path, [Boom()]))
    s = Store(cfg.workspace)
    runs = s.list_runs("shop")
    assert len(runs) == 1 and runs[0][3] == "aborted"


def test_unexpected_exception_does_not_leave_run_running(tmp_path, monkeypatch):
    cfg, t = setup(tmp_path)

    def explode(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr("secaudit.pipeline.orchestrator.merge", explode)
    with pytest.raises(OSError):
        asyncio.run(run_target(cfg, t, "passive", {"sast"}, Output(), {}, tmp_path, [Fake([mk_finding("a")])]))
    assert Store(cfg.workspace).list_runs("shop")[0][3] == "aborted"


def test_structured_events_in_audit_log(tmp_path):
    cfg, t = setup(tmp_path)
    o = asyncio.run(run_target(cfg, t, "passive", {"sast"}, Output(), {}, tmp_path, [Fake()]))
    events = [json.loads(line)["event"] for line in (o.run_dir / "audit.log.jsonl").read_text().splitlines()]
    assert events[0] == "run_start" and events[-1] == "run_done"
    for e in ("stage_start", "scanner_start", "scanner_done", "phase"):
        assert e in events


def test_store_wal_and_queries(tmp_path):
    cfg, t = setup(tmp_path)
    asyncio.run(run_target(cfg, t, "passive", {"sast"}, Output(), {}, tmp_path, [Fake([mk_finding("a")])]))
    asyncio.run(run_target(cfg, t, "passive", {"sast"}, Output(), {}, tmp_path, [Fake([mk_finding("a")])]))
    s = Store(cfg.workspace)
    assert s.db.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    fp = mk_finding("a").fingerprint
    assert s.apps_of_fingerprint(fp) == ["shop"]
    hist = s.finding_history("shop", fp)[0]
    assert len(hist["runs"]) == 2 and hist["first_run"]
    assert s.count_runs("shop") == 2 and len(s.query_runs("shop", limit=1)) == 1
    assert len(s.query_runs("shop", limit=5, offset=1)) == 1


def test_override_delete_and_list(tmp_path):
    s = Store(tmp_path / "ws")
    s.set_override("shop", "v1:x", '{"reason": "r"}')
    assert [o[1] for o in s.list_overrides("shop")] == ["v1:x"]
    assert s.delete_override("shop", "v1:x") and not s.delete_override("shop", "v1:x")
    assert s.list_overrides() == []


def test_jobs_table_roundtrip_and_interrupt(tmp_path):
    s = Store(tmp_path / "ws")
    s.job_insert("j1", "scan", json.dumps({"app": "shop"}))
    s.job_update("j1", status="running")
    assert s.job_get("j1")["params"] == {"app": "shop"}
    with pytest.raises(ValueError):
        s.job_update("j1", params="x")
    assert s.job_mark_interrupted() == ["j1"]
    assert s.job_get("j1")["status"] == "aborted"
    assert s.job_list(status="aborted")[0]["job_id"] == "j1"


def test_output_sinks_get_everything_masked_even_when_quiet(capsys):
    from secaudit.logging import Verbosity
    o = Output(Verbosity.QUIET, silent=True)
    got: list[dict] = []
    o.add_sink(got.append)
    o.info("hello")
    o.debug("deep")
    o.warn("careful")
    o.audit("custom", n=1, header="Authorization: Bearer abcdefghijklmnop1234567890")
    assert [g["level"] for g in got if g["type"] == "log"] == ["info", "debug", "warn"]
    assert got[-1]["type"] == "audit" and got[-1]["event"] == "custom" and "abcdefghijklmnop1234567890" not in str(got[-1])
    assert capsys.readouterr() == ("", "")


def test_broken_sink_never_breaks_output():
    o = Output()
    def bad(rec):
        raise RuntimeError("x")
    o.add_sink(bad)
    o.info("still works")
