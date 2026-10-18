import asyncio
import json
from datetime import date, timedelta
from types import SimpleNamespace

import yaml
from typer.testing import CliRunner

from secaudit.cli.app import app
from secaudit.findings.models import Finding
from secaudit.logging import Output
from secaudit.pipeline.orchestrator import exceeds_gate, run_target
from secaudit.store.db import Store
from secaudit.triage import batch as batch_mod
from secaudit.triage.client import TriageClient
from secaudit.triage.pipeline import apply_overrides
from secaudit.triage.schemas import ManualOverride, TriageBatchResult, TriageRecord
from tests.unit.test_orchestrator import Fake, mk_finding, setup
from tests.unit.test_triage import FakeSDK, fps_in, ok_handler, result_for, usage


def with_triage(f: Finding, sev: str, verdict="likely_false_positive") -> Finding:
    f.triage = TriageRecord(result=result_for(f.fingerprint, verdict, sev))
    return f


# ----------------------------------------------------------------- gate semantics
def test_gate_raw_vs_triaged_and_overrides():
    f = with_triage(mk_finding("a", "high"), "low")
    assert exceeds_gate([f], "high", "raw") and not exceeds_gate([f], "high", "triaged")
    f.override = ManualOverride(severity="critical", reason="we know better")
    assert exceeds_gate([f], "critical", "raw") and exceeds_gate([f], "critical", "triaged")   # human wins in both
    g = mk_finding("b", "critical")
    g.override = ManualOverride(verdict="false_positive", reason="checked manually")
    assert not exceeds_gate([g], "low", "raw")


def test_overrides_persist_and_apply(tmp_path):
    s = Store(tmp_path / "ws")
    f = mk_finding("a")
    s.set_override("shop", f.fingerprint, ManualOverride(severity="low", reason="accepted").model_dump_json())
    apply_overrides([f], s, "shop")
    assert f.override and f.effective_severity == "low"


# ----------------------------------------------------------------- orchestrator
def run(tmp_path, scanners, triage, client=None, confirm=None):
    cfg, t = setup(tmp_path)
    cfg.triage.group_size = 2
    return cfg, t, asyncio.run(run_target(cfg, t, "passive", {"sast"}, Output(), {}, tmp_path, scanners,
                                          triage=triage, triage_client=client, confirm=confirm))


def test_orchestrator_triage_sync_is_stored_and_reported(tmp_path):
    cfg, t = setup(tmp_path)
    cfg.triage.group_size = 2
    client = TriageClient(cfg.triage, Output(), FakeSDK(ok_handler))
    o = asyncio.run(run_target(cfg, t, "passive", {"sast"}, Output(), {}, tmp_path,
                               [Fake([mk_finding("a", "high"), mk_finding("b", "medium")])], triage="sync",
                               triage_client=client))
    assert o.triage and o.triage.triaged == 2 and all(f.triage for f in o.findings)
    stored = Store(cfg.workspace).findings_of(o.run_id)
    assert all(f.triage and f.triage.source == "llm" for f in stored)
    assert "triage" in json.loads(json.dumps(Store(cfg.workspace).run_info(o.run_id)["manifest"], default=str))


def test_triage_crash_never_fails_the_scan(tmp_path):
    cfg, t = setup(tmp_path)

    class Exploding:
        def __getattr__(self, name):
            raise RuntimeError("sdk exploded")
    client = TriageClient(cfg.triage, Output(), Exploding())
    o = asyncio.run(run_target(cfg, t, "passive", {"sast"}, Output(), {}, tmp_path, [Fake([mk_finding("a", "high")])],
                               triage="sync", triage_client=client))
    assert o.exit_code == 1 and len(o.findings) == 1                       # scan result intact, gate still works
    assert o.triage and (o.triage.skipped or o.triage.fallback)


def test_dry_run_writes_payloads_into_run_dir(tmp_path):
    cfg, t = setup(tmp_path)
    o = asyncio.run(run_target(cfg, t, "passive", {"sast"}, Output(), {}, tmp_path, [Fake([mk_finding("a", "high")])],
                               triage="dry-run"))
    assert (o.run_dir / "triage" / "payloads" / "group_000.md").exists() and o.findings[0].triage is None


# ----------------------------------------------------------------- batch mode
class FakeBatches:
    def __init__(self):
        self.created = None

    async def create(self, requests):
        self.created = requests
        return SimpleNamespace(id="msgbatch_1")

    async def retrieve(self, bid):
        return SimpleNamespace(processing_status="ended")

    async def results(self, bid):
        async def gen():
            for r in self.created:
                fps = fps_in({"messages": r["params"]["messages"]})
                text = TriageBatchResult(results=[result_for(fp) for fp in fps[:1]]).model_dump_json()   # answers only the first
                yield SimpleNamespace(custom_id=r["custom_id"], result=SimpleNamespace(
                    type="succeeded", message=SimpleNamespace(stop_reason="end_turn", usage=usage(),
                                                              content=[SimpleNamespace(type="text", text=text)])))
        return gen()


def test_batch_submit_and_collect(tmp_path):
    cfg, t = setup(tmp_path)
    cfg.triage.group_size = 5
    store = Store(cfg.workspace)
    fs = [mk_finding("a", "high"), mk_finding("b", "high")]
    sdk = SimpleNamespace(messages=SimpleNamespace(batches=FakeBatches()))
    run_dir = tmp_path / "run"
    res = asyncio.run(batch_mod.submit(fs, t, cfg, Output(), store, run_dir, sdk))
    assert "msgbatch_1" in res.skipped
    p = sdk.messages.batches.created[0]["params"]
    assert "fallbacks" not in p and p["output_config"]["format"]["type"] == "json_schema"      # batches: no fallbacks
    assert p["system"][-1]["cache_control"] == {"type": "ephemeral"}
    out = asyncio.run(batch_mod.collect(fs, cfg, Output(), store, run_dir, sdk))
    sources = sorted(f.triage.source for f in fs)
    assert out.triaged == 2 and sources == ["llm", "llm"] and out.fallback == 0
    assert (run_dir / "triage" / "batch.collected.json").exists()
    assert out.cost_usd >= 0


# ----------------------------------------------------------------- CLI accept / override
def test_cli_accept_and_override(tmp_path):
    cfg_file = tmp_path / "secaudit.yaml"
    cfg_file.write_text("version: 1\nscope:\n  allow:\n    - host: localhost\nworkspace: ws\ntargets_dir: targets\n")
    (tmp_path / "targets").mkdir()
    until = (date.today() + timedelta(days=30)).isoformat()
    (tmp_path / "targets" / "shop.yaml").write_text(
        f"id: shop\nname: Shop\nenvironment: local\nauthorization:\n  statement: mine\n  valid_until: {until}\n"
        f"repo:\n  path: {tmp_path}\n")
    store = Store(tmp_path / "ws")
    f = mk_finding("a", "high")
    store.start_run("20260101T000000Z-aaaa", "shop", "passive")
    store.record("20260101T000000Z-aaaa", "shop", [f])
    store.close()
    r = CliRunner()
    base = ["--config", str(cfg_file), "triage"]
    res = r.invoke(app, [*base, "accept", f.fingerprint, "--reason", "known and fine", "--days", "30"])
    assert res.exit_code == 0, res.output
    doc = yaml.safe_load((tmp_path / "targets" / "shop.ignore.yaml").read_text())
    assert doc["suppressions"][0]["fingerprint"] == f.fingerprint
    assert r.invoke(app, [*base, "accept", f.fingerprint, "--reason", "x", "--days", "999"]).exit_code == 2
    assert r.invoke(app, [*base, "accept", "v1:doesnotexist0000", "--reason", "known and fine"]).exit_code == 2
    ov = r.invoke(app, [*base, "override", f.fingerprint, "--severity", "low", "--reason", "behind VPN"])
    assert ov.exit_code == 0, ov.output
    s2 = Store(tmp_path / "ws")
    assert json.loads(s2.overrides_for("shop")[f.fingerprint])["severity"] == "low"
    assert r.invoke(app, [*base, "override", f.fingerprint, "--reason", "nothing given"]).exit_code == 2
    assert r.invoke(app, [*base, "override", f.fingerprint, "--severity", "bogus", "--reason", "x"]).exit_code == 2
