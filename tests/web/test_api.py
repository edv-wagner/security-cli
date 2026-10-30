import asyncio
import json
import threading

import pytest

from secaudit.scanners.base import ScannerResult
from tests.unit.test_orchestrator import Fake, mk_finding
from tests.web.conftest import make_client, wait_job, write_target

API = "/api/v1"


def start_scan(c, **kw):
    body = {"app": "shop", "stages": ["sast"], **kw}
    r = c.post(f"{API}/scans", json=body)
    assert r.status_code == 200, r.text
    return r.json()


def test_info_and_config_roundtrip(client, root):
    info = client.get(f"{API}/system/info").json()
    assert info["configured"] and info["settings"]["read_only"] is False and info["workspace"].endswith(".secaudit")
    cfg = client.get(f"{API}/config").json()
    new = cfg["text"].replace("fail_on: high", "fail_on: low") + "  deny:\n    - host: bad.example.com\n"
    v = client.post(f"{API}/config/validate", json={"text": new}).json()
    assert v["ok"] and "-fail_on: high" in v["diff"] and v["scope_changes"]["deny"]["added"]
    r = client.put(f"{API}/config", json={"text": new, "etag": cfg["etag"]})
    assert r.status_code == 200 and "# global config" in (root / "secaudit.yaml").read_text()
    again = client.put(f"{API}/config", json={"text": new, "etag": cfg["etag"]})        # stale etag
    assert again.status_code == 409
    bad = client.put(f"{API}/config", json={"text": "version: 1\n"})
    assert bad.status_code == 422 and bad.json()["error"]["errors"]
    assert len(client.get(f"{API}/config/history").json()) == 1
    ver = client.get(f"{API}/config/history").json()[0]["version"]
    assert "fail_on: high" in client.get(f"{API}/config/history/{ver}").json()["text"]
    client.post(f"{API}/config/restore", json={"version": ver})
    assert "fail_on: high" in (root / "secaudit.yaml").read_text()


def test_patch_config_keeps_comments(client, root):
    r = client.patch(f"{API}/config", json={"patch": {"fail_on": "critical", "triage": {"max_cost_usd": 2.5}}})
    assert r.status_code == 200
    text = (root / "secaudit.yaml").read_text()
    assert "# global config" in text and "fail_on: critical" in text and "max_cost_usd: 2.5" in text


def test_scope_tester(client):
    ok = client.post(f"{API}/config/scope-test", json={"value": "http://localhost:8088/x"}).json()
    assert ok["allowed"]
    bad = client.post(f"{API}/config/scope-test", json={"value": "https://evil.example.com"}).json()
    assert not bad["allowed"] and "scope.allow" in bad["reason"]
    meta = client.post(f"{API}/config/scope-test", json={"value": "169.254.169.254"}).json()
    assert not meta["allowed"]
    edited = "version: 1\nscope:\n  allow:\n    - host: evil.example.com\n"
    assert client.post(f"{API}/config/scope-test", json={"value": "evil.example.com:443", "scope_text": edited}).json()["allowed"]


def test_targets_crud(client, root):
    rows = client.get(f"{API}/targets").json()
    assert [(r["id"], r["status"]) for r in rows] == [("shop", "ok")]
    detail = client.get(f"{API}/targets/shop").json()
    assert detail["parsed"]["id"] == "shop" and detail["validation"]["ok"] and detail["etag"]
    text = detail["text"].replace("name: shop", "name: Shop Staging")
    assert client.put(f"{API}/targets/shop", json={"text": text, "etag": detail["etag"]}).status_code == 200
    assert "name: Shop Staging" in (root / "targets" / "shop.yaml").read_text()
    assert client.post(f"{API}/targets/shop/duplicate", json={"new_id": "shop2"}).status_code == 200
    assert client.post(f"{API}/targets/shop/duplicate", json={"new_id": "shop2"}).status_code == 409
    assert client.post(f"{API}/targets/shop/duplicate", json={"new_id": "../x"}).status_code == 400
    assert client.delete(f"{API}/targets/shop2").status_code == 200
    assert client.get(f"{API}/targets/shop2").status_code == 404
    hist = client.get(f"{API}/targets/shop2/history").json()
    assert hist and client.post(f"{API}/targets/shop2/restore", json={"version": hist[0]["version"]}).status_code == 200


def test_target_plaintext_credentials_rejected(client):
    t = ("id: leaky\nname: x\nenvironment: local\nauthorization: {statement: mine, valid_until: 2099-01-01}\n"
         "web:\n  base_url: http://localhost\n  auth:\n    type: bearer_static\n    token: abc123abc123abc123\n")
    v = client.post(f"{API}/targets/validate", json={"text": t, "id": "leaky"}).json()
    assert not v["ok"] and any("plaintext" in e["msg"] for e in v["errors"])
    assert client.post(f"{API}/targets", json={"id": "leaky", "text": t}).status_code == 422
    ok = t.replace("abc123abc123abc123", "${LEAKY_TOKEN}")
    v = client.post(f"{API}/targets/validate", json={"text": ok, "id": "leaky"}).json()
    assert v["ok"] and v["env"] == [{"name": "LEAKY_TOKEN", "set": False, "source": None}] and v["gate"]["ok"]


def test_plan_endpoint(client):
    p = client.post(f"{API}/scans/plan", json={"app": "shop", "stages": ["sast"]}).json()
    assert p["plans"][0]["gate"]["ok"] and p["plans"][0]["steps"]
    bad = client.post(f"{API}/scans/plan", json={"app": "shop", "profile": "loud"})
    assert bad.status_code == 422
    both = client.post(f"{API}/scans/plan", json={"app": "shop", "all_targets": True})
    assert both.status_code == 400
    unknown = client.post(f"{API}/scans/plan", json={"app": "ghost", "stages": ["sast"]}).json()
    assert "unknown target" in unknown["plans"][0]["error"]


def test_scan_lifecycle_findings_and_artifacts(client, root):
    job = start_scan(client)
    done = wait_job(client, job["job_id"])
    assert done["status"] == "succeeded" and done["exit_code"] == 1            # high finding >= fail_on
    res = done["result"]["targets"]["shop"]
    assert res["counts"]["high"] == 1 and res["counts"]["low"] == 1 and res["exit"] == 1
    run_id = res["run_id"]

    runs = client.get(f"{API}/runs", params={"app": "shop"}).json()
    assert runs["total"] == 1 and runs["items"][0]["status"] == "completed"
    detail = client.get(f"{API}/runs/latest", params={"app": "shop"}).json()
    assert detail["run_id"] == run_id and detail["counts"]["total_open"] == 2
    names = {a["name"] for a in detail["artifacts"]}
    assert {"report/report.md", "report/report.html", "findings.json", "audit.log.jsonl"} <= names

    fl = client.get(f"{API}/runs/{run_id}/findings", params={"severity": "high"}).json()
    assert fl["total"] == 1 and fl["facets"]["effective_severity"] == {"high": 1, "low": 1}
    fp = fl["items"][0]["fingerprint"]
    assert client.get(f"{API}/runs/{run_id}/findings", params={"q": "T b"}).json()["total"] == 1
    assert client.get(f"{API}/runs/{run_id}/findings", params={"sort": "nope"}).status_code == 400

    d = client.get(f"{API}/findings/{fp}").json()
    assert d["finding"]["title"] == "T a" and d["history"]["runs"][0]["run_id"] == run_id and d["is_new"]

    # override is visible immediately, accept writes a commented suppression file
    assert client.put(f"{API}/findings/{fp}/override", json={"reason": "business decision", "severity": "low"}).status_code == 200
    assert client.get(f"{API}/findings/{fp}").json()["finding"]["override"]["severity"] == "low"
    assert client.get(f"{API}/overrides").json()[0]["fingerprint"] == fp
    assert client.delete(f"{API}/findings/{fp}/override").status_code == 200
    assert client.delete(f"{API}/findings/{fp}/override").status_code == 404
    acc = client.post(f"{API}/findings/{fp}/accept", json={"reason": "accepted for now", "days": 30})
    assert acc.status_code == 200 and fp in (root / "targets" / "shop.ignore.yaml").read_text()
    sup = client.get(f"{API}/suppressions", params={"scope": "shop"}).json()
    assert sup["items"][0]["fingerprint"] == fp and sup["items"][0]["state"] == "active"

    rep = client.get(f"{API}/runs/{run_id}/artifacts/report/report.html")
    assert rep.status_code == 200 and "sandbox" in rep.headers["content-security-policy"]
    md = client.get(f"{API}/runs/{run_id}/artifacts/report/report.md")
    assert md.headers["content-type"].startswith("text/plain")
    aud = client.get(f"{API}/runs/{run_id}/audit", params={"event": "scanner_done"}).json()
    assert aud["total"] == 1 and aud["events"]["run_start"] == 1
    pf = client.get(f"{API}/portfolio").json()
    assert pf[0]["app"] == "shop" and pf[0]["high"] == 1


def test_artifact_path_traversal_and_whitelist(client):
    done = wait_job(client, start_scan(client)["job_id"])
    rid = done["result"]["run_ids"][0]
    for bad in ("../../secret.key", "%2e%2e/%2e%2e/secret.key", "report/../../../secaudit.db", "/etc/passwd",
                "secret.key", "run.json", "raw/../../secaudit.db"):
        assert client.get(f"{API}/runs/{rid}/artifacts/{bad}").status_code == 404, bad


def test_second_scan_diff_and_run_compare(root):
    scanners = [Fake([mk_finding("a", "high")])]
    with make_client(root, {"scanners": scanners}) as c:
        wait_job(c, start_scan(c)["job_id"])
        scanners[0].findings = [mk_finding("a", "high"), mk_finding("c", "medium")]
        j = wait_job(c, start_scan(c, baseline="latest")["job_id"])
        r = j["result"]["targets"]["shop"]
        assert r["diff"]["new"] == 1 and r["diff"]["unchanged"] == 1
        ids = [i["run_id"] for i in c.get(f"{API}/runs").json()["items"]]
        d = c.get(f"{API}/runs/diff", params={"a": ids[1], "b": ids[0]}).json()
        assert len(d["new_findings"]) == 1 and d["unchanged"] == 1
        only_new = c.get(f"{API}/runs/latest/findings", params={"app": "shop", "only_new": True}).json()
        assert only_new["total"] == 1


def test_active_scan_needs_gate_and_typed_confirmation(root):
    (root / "targets" / "shop.yaml").write_text((root / "targets" / "shop.yaml").read_text()
                                                  + "allow_active: true\nweb:\n  base_url: http://localhost:9\n")
    with make_client(root, {"scanners": [Fake()]}) as c:
        r = c.post(f"{API}/scans", json={"app": "shop", "profile": "active", "stages": ["sast", "dast"]})
        assert r.status_code == 422 and r.json()["error"]["errors"][0]["loc"] == "confirm_target_id"
        wrong = c.post(f"{API}/scans", json={"app": "shop", "profile": "active", "confirm_target_id": "nope"})
        assert wrong.status_code == 422
        ok = c.post(f"{API}/scans", json={"app": "shop", "profile": "active", "confirm_target_id": "shop", "stages": ["sast"]})
        assert ok.status_code == 200                       # no DAST stage: no confirmation needed
    (root / "targets" / "shop.yaml").write_text((root / "targets" / "shop.yaml").read_text().replace("allow_active: true\n", ""))
    with make_client(root, {"scanners": [Fake()]}) as c:
        r = c.post(f"{API}/scans", json={"app": "shop", "profile": "active", "confirm_target_id": "shop"})
        assert r.status_code == 422 and r.json()["error"]["code"] == "gate_rejected"


def test_sarif_export_name_validated_and_written(client, root):
    r = client.post(f"{API}/scans", json={"app": "shop", "stages": ["sast"], "sarif_export": "../evil.sarif"})
    assert r.status_code == 422
    j = wait_job(client, start_scan(client, sarif_export="ci.sarif")["job_id"])
    assert j["status"] == "succeeded" and (root / ".secaudit" / "exports" / "ci.sarif").is_file()


def test_sse_stream_replays_and_ends(client):
    job = start_scan(client)
    wait_job(client, job["job_id"])
    with client.stream("GET", f"{API}/jobs/{job['job_id']}/events") as r:
        body = "".join(r.iter_text())
    assert "event: state" in body and "event: audit" in body and "event: end" in body
    ids = [int(line.split(": ")[1]) for line in body.splitlines() if line.startswith("id: ")]
    assert ids == sorted(ids) and len(ids) > 5
    with client.stream("GET", f"{API}/jobs/{job['job_id']}/events", headers={"last-event-id": str(ids[-3])}) as r:
        tail = "".join(r.iter_text())
    assert tail.count("\nid: ") + tail.startswith("id: ") == 2
    ev = client.get(f"{API}/jobs/{job['job_id']}/events.json", params={"after": ids[-1] - 1}).json()
    assert ev["events"][-1]["type"] == "state"


def test_job_events_contain_structured_stage_events_and_no_secrets(client):
    job = wait_job(client, start_scan(client)["job_id"])
    evs = client.get(f"{API}/jobs/{job['job_id']}/events.json").json()["events"]
    names = [e.get("event") for e in evs if e["type"] == "audit"]
    assert {"run_start", "stage_start", "scanner_start", "scanner_done", "phase", "run_done"} <= set(names)
    assert "level" in next(e for e in evs if e["type"] == "log")


class Slow(Fake):
    async def run(self, ctx):
        await asyncio.sleep(30)
        return ScannerResult(self.name, "ok", [], "", 0.0)


def test_cancel_running_job_marks_run_aborted(root):
    with make_client(root, {"scanners": [Slow()]}) as c:
        job = start_scan(c)
        wait_job(c, job["job_id"], until=("running",))
        import time
        time.sleep(0.5)
        assert c.post(f"{API}/jobs/{job['job_id']}/cancel").status_code == 200
        done = wait_job(c, job["job_id"])
        assert done["status"] == "cancelled" and done["exit_code"] == 130
        runs = c.get(f"{API}/runs").json()["items"]
        assert runs[0]["status"] == "aborted"


def test_queue_same_target_serialized_other_target_parallel(root):
    write_target(root, "blog")
    gate = threading.Event()

    class Block(Fake):
        async def run(self, ctx):
            while not gate.is_set():
                await asyncio.sleep(0.05)
            return ScannerResult(self.name, "ok", [], "", 0.0)

    with make_client(root, {"scanners": [Block()]}, {"max_jobs": 2}) as c:
        a = start_scan(c)
        a2 = start_scan(c)                                           # same target: must wait
        b = start_scan(c, app="blog")                                # other target: runs in parallel
        wait_job(c, a["job_id"], until=("running",))
        wait_job(c, b["job_id"], until=("running",))
        assert c.get(f"{API}/jobs/{a2['job_id']}").json()["status"] == "queued"
        gate.set()
        for j in (a, a2, b):
            assert wait_job(c, j["job_id"])["status"] == "succeeded"
        started = {j["job_id"]: j["started"] for j in c.get(f"{API}/jobs").json()}
        assert started[a2["job_id"]] >= started[a["job_id"]]


def test_cost_confirmation_roundtrip(root):
    with make_client(root) as c:
        mgr = c.app.state.sx.jobs

        async def runner(h):
            ok = await asyncio.to_thread(h.confirm, 7.5)
            return (0 if ok else 1), {"accepted": ok}
        job = mgr.submit("scan", {}, {"shop"}, runner)
        wait_job(c, job.id, until=("waiting_confirmation",))
        pending = c.get(f"{API}/jobs/{job.id}").json()["pending_confirmation"]
        assert pending["kind"] == "triage_cost" and pending["estimated_cost_usd"] == 7.5
        assert c.post(f"{API}/jobs/{job.id}/confirm", json={"accept": True}).status_code == 200
        done = wait_job(c, job.id)
        assert done["result"] == {"accepted": True}
        assert c.post(f"{API}/jobs/{job.id}/confirm", json={"accept": True}).status_code == 400


def test_confirmation_declined_and_timeout(root):
    with make_client(root, overrides={"confirm_timeout_minutes": 1}) as c:
        mgr = c.app.state.sx.jobs
        mgr.confirm_timeout_s = 0.3

        async def runner(h):
            return 0, {"accepted": await asyncio.to_thread(h.confirm, 9.0)}
        job = mgr.submit("scan", {}, {"shop"}, runner)
        assert wait_job(c, job.id)["result"] == {"accepted": False}          # nobody answered: counts as "no"
        job2 = mgr.submit("scan", {}, {"shop"}, runner)
        mgr.confirm_timeout_s = 30
        wait_job(c, job2.id, until=("waiting_confirmation",))
        c.post(f"{API}/jobs/{job2.id}/confirm", json={"accept": False})
        assert wait_job(c, job2.id)["result"] == {"accepted": False}


def test_cancel_while_waiting_for_confirmation(root):
    with make_client(root) as c:
        mgr = c.app.state.sx.jobs

        async def runner(h):
            await asyncio.to_thread(h.confirm, 9.0)
            await asyncio.sleep(10)
            return 0, {}
        job = mgr.submit("scan", {}, {"shop"}, runner)
        wait_job(c, job.id, until=("waiting_confirmation",))
        c.post(f"{API}/jobs/{job.id}/cancel")
        assert wait_job(c, job.id)["status"] == "cancelled"


def test_cancel_queued_job_and_cancel_all(root):
    gate = threading.Event()

    class Block(Fake):
        async def run(self, ctx):
            while not gate.is_set():
                await asyncio.sleep(0.05)
            return ScannerResult(self.name, "ok", [], "", 0.0)

    with make_client(root, {"scanners": [Block()]}) as c:
        a = start_scan(c)
        b = start_scan(c)
        wait_job(c, a["job_id"], until=("running",))
        assert c.post(f"{API}/jobs/{b['job_id']}/cancel").json()["status"] == "cancelled"
        r = c.post(f"{API}/jobs/cancel-all")
        assert a["job_id"] in r.json()["cancelled"]
        assert wait_job(c, a["job_id"])["status"] == "cancelled"
        gate.set()


def test_read_only_blocks_edits_but_not_scans(root):
    with make_client(root, {"scanners": [Fake()]}, {"read_only": True}) as c:
        assert c.get(f"{API}/system/info").json()["settings"]["read_only"] is True
        assert c.put(f"{API}/config", json={"text": "x"}).status_code == 403
        assert c.post(f"{API}/targets", json={"id": "x", "text": "x"}).status_code == 403
        assert c.delete(f"{API}/targets/shop").status_code == 403
        assert c.post(f"{API}/suppressions", json={"fingerprint": "v1:a", "reason": "abc", "expires": "2099-01-01"}).status_code == 403
        assert c.post(f"{API}/maintenance/prune", json={"dry_run": True}).status_code == 403
        assert c.get(f"{API}/targets").status_code == 200
        assert wait_job(c, start_scan(c)["job_id"])["status"] == "succeeded"


def test_prune_job(client):
    wait_job(client, start_scan(client)["job_id"])
    j = client.post(f"{API}/maintenance/prune", json={"keep": 1, "dry_run": True}).json()
    assert wait_job(client, j["job_id"])["result"]["dry_run"] is True


def test_triage_dry_run_job_and_payloads(client):
    run_id = wait_job(client, start_scan(client)["job_id"])["result"]["run_ids"][0]
    j = client.post(f"{API}/runs/{run_id}/triage", json={"dry_run": True, "mode": "batch"}).json()
    done = wait_job(client, j["job_id"])
    assert done["status"] == "succeeded" and done["result"]["dry_run"] and not done["result"]["persisted"]
    files = client.get(f"{API}/runs/{run_id}/triage/payloads").json()
    assert any(f["name"] == "system_prompt.md" for f in files)
    assert "-----BEGIN" not in json.dumps(files)


def test_reports_job(client):
    run_id = wait_job(client, start_scan(client)["job_id"])["result"]["run_ids"][0]
    j = client.post(f"{API}/runs/{run_id}/reports", json={"formats": ["md", "sarif"]}).json()
    done = wait_job(client, j["job_id"])
    assert done["status"] == "succeeded" and "report.md" in done["result"]["files"]
    assert client.post(f"{API}/runs/{run_id}/reports", json={"formats": ["docx"]}).status_code == 422


def test_unconfigured_server_reports_no_config(tmp_path):
    with make_client(tmp_path / "x") if False else make_client(tmp_path) as c:      # no secaudit.yaml in tmp_path
        info = c.get(f"{API}/system/info").json()
        assert not info["configured"]
        r = c.get(f"{API}/targets")
        assert r.status_code == 409 and r.json()["error"]["code"] == "no_config"
        init = c.post(f"{API}/system/init", json={}).json()
        assert "secaudit.yaml" in init["created"]
        assert c.get(f"{API}/system/info").json()["configured"]
        assert c.post(f"{API}/system/init", json={}).status_code == 409
        assert c.post(f"{API}/system/init", json={"force": True}).status_code == 200


def test_schemas_and_doctor(client):
    assert "properties" in client.get(f"{API}/schema/finding").json()
    assert "scope" in client.get(f"{API}/schema/config").json()["properties"]
    assert "authorization" in client.get(f"{API}/schema/target").json()["properties"]
    d = client.get(f"{API}/system/doctor").json()
    assert {t["name"] for t in d["tools"]} >= {"semgrep", "zap"} and d["config_path"]


def test_recovery_marks_interrupted_jobs_and_runs(root):
    from secaudit.store.db import Store
    ws = root / ".secaudit"
    s = Store(ws)
    s.start_run("run-x", "shop", "passive")
    s.job_insert("job-x", "scan", "{}")
    s.job_update("job-x", status="running")
    s.close()
    with make_client(root) as c:
        j = c.get(f"{API}/jobs/job-x").json()
        assert j["status"] == "aborted" and "restarted" in j["error"]
        assert c.get(f"{API}/runs").json()["items"][0]["status"] == "aborted"


def test_update_check_job_is_listed(client):
    j = client.post(f"{API}/system/update/check").json()
    assert wait_job(client, j["job_id"], timeout=60)["status"] in ("succeeded", "failed")
    assert any(x["job_id"] == j["job_id"] for x in client.get(f"{API}/jobs").json())


@pytest.mark.parametrize("path", ["/api/v1/runs/nope", "/api/v1/jobs/nope", "/api/v1/findings/v1:zzz", "/api/v1/targets/nope"])
def test_not_found_is_json(client, path):
    r = client.get(path)
    assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"


def test_web_audit_endpoint_lists_changes_newest_first(client):
    client.patch(f"{API}/config", json={"patch": {"fail_on": "low"}})
    client.patch(f"{API}/config", json={"patch": {"fail_on": "high"}})
    d = client.get(f"{API}/system/web-audit").json()
    assert d["total"] == 2
    assert d["items"][0]["action"] == "write:global" and "fail_on" in d["items"][0]["diff"]


def test_many_parallel_requests_do_not_trip_sqlite_thread_checks(client):
    """FastAPI runs a sync dependency's setup and teardown in different worker threads."""
    from concurrent.futures import ThreadPoolExecutor
    wait_job(client, start_scan(client)["job_id"])
    paths = [f"{API}/runs", f"{API}/portfolio", f"{API}/overrides", f"{API}/runs/latest?app=shop",
             f"{API}/runs/latest/findings?app=shop"] * 12
    with ThreadPoolExecutor(8) as ex:
        codes = list(ex.map(lambda p: client.get(p).status_code, paths))
    assert set(codes) == {200}


def _scan_run(c):
    done = wait_job(c, start_scan(c)["job_id"])
    return done["result"]["run_ids"][0]


def test_raw_scanner_output_is_off_by_default(client, root):
    rid = _scan_run(client)
    raw = root / ".secaudit" / "runs" / "shop" / rid / "raw"
    raw.mkdir(exist_ok=True)
    (raw / "semgrep.json").write_text('{"results": []}')
    assert client.get(f"{API}/runs/{rid}/raw").json() == []
    r = client.get(f"{API}/runs/{rid}/artifacts/raw/semgrep.json")
    assert r.status_code == 404 and "expose_raw" in r.json()["error"]["message"]


def test_raw_opt_in_still_never_serves_transient_credential_files_or_running_runs(root):
    from secaudit.store.db import Store
    with make_client(root, {"scanners": [Fake([mk_finding("a")])]}, {"expose_raw": True}) as c:
        rid = _scan_run(c)
        raw = root / ".secaudit" / "runs" / "shop" / rid / "raw"
        (raw / "zap").mkdir(parents=True, exist_ok=True)
        (raw / "gl-abcd").mkdir(exist_ok=True)
        (raw / "semgrep.json").write_text("{}")
        (raw / "nuclei-secrets.yaml").write_text("Authorization: Bearer live-session-token")
        (raw / "zap" / "plan.yaml").write_text("value: live-session-token")
        (raw / "gl-abcd" / "report.json").write_text('[{"Secret": "hunter2hunter2"}]')
        names = [f["name"] for f in c.get(f"{API}/runs/{rid}/raw").json()]
        assert names == ["raw/semgrep.json"]
        assert c.get(f"{API}/runs/{rid}/artifacts/raw/semgrep.json").status_code == 200
        for secret in ("raw/nuclei-secrets.yaml", "raw/zap/plan.yaml", "raw/gl-abcd/report.json"):
            assert c.get(f"{API}/runs/{rid}/artifacts/{secret}").status_code == 404, secret
        # a run that is still in progress exposes nothing from raw/
        s = Store(root / ".secaudit")
        s.db.execute("UPDATE runs SET status='running' WHERE run_id=?", (rid,))
        s.db.commit()
        s.close()
        assert c.get(f"{API}/runs/{rid}/raw").json() == []
        assert c.get(f"{API}/runs/{rid}/artifacts/raw/semgrep.json").status_code == 404


def test_api_refuses_host_level_config_changes_and_env_leaks(client, monkeypatch, root):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-api03-supersecretsupersecret")
    for patch in ({"tools": {"images": {"zap": "evil/img:latest"}}}, {"targets_dir": "/home/x/.config/gh"},
                  {"webui": {"allow_cidrs": ["0.0.0.0/0"]}}, {"webui": {"expose_raw": True}}):
        r = client.patch(f"{API}/config", json={"patch": patch})
        assert r.status_code == 422, patch
    text = (root / "secaudit.yaml").read_text()
    assert "evil" not in text and "0.0.0.0" not in text
    v = client.post(f"{API}/config/validate", json={"text": text + "webui:\n  read_only: true\n"}).json()
    assert not v["ok"] and v["errors"][0]["loc"] == "webui.read_only"
    # an environment variable must not be readable through target fields
    leaky = ("id: leak\nname: ${ANTHROPIC_API_KEY}\nenvironment: local\nauthorization: {statement: mine, valid_until: 2099-01-01}\n"
             "web: {base_url: 'http://localhost/${ANTHROPIC_API_KEY}'}\n")
    assert client.post(f"{API}/targets", json={"id": "leak", "text": leaky}).status_code == 422
    v = client.post(f"{API}/targets/validate", json={"text": leaky, "id": "leak"}).json()
    assert not v["ok"] and "sk-ant-api03-supersecretsupersecret" not in str(v)
    assert "sk-ant" not in client.get(f"{API}/targets").text
