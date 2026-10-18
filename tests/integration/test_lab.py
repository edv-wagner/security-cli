"""DAST integration tests against the local lab (./lab/up.sh). Skipped when Docker or the lab is down."""

import asyncio
import shutil
import socket
import subprocess
from datetime import date, timedelta

import pytest

from secaudit.config.models import GlobalConfig, TargetConfig
from secaudit.logging import Output
from secaudit.pipeline.orchestrator import run_target
from secaudit.runner.tooling import REGISTRY, docker_running, probe
from secaudit.scanners.nuclei import NucleiScanner
from secaudit.scanners.testssl import TestsslScanner
from secaudit.scope.guard import ScopeGuard
from secaudit.scope.proxy import EgressProxy

pytestmark = pytest.mark.integration


def _lab_up() -> bool:
    try:
        socket.create_connection(("127.0.0.1", 8088), timeout=1).close()
        return True
    except OSError:
        return False


needs_lab = pytest.mark.skipif(not _lab_up(), reason="lab not running (./lab/up.sh)")
needs_docker = pytest.mark.skipif(shutil.which("docker") is None, reason="docker missing")


def _cfg(tmp_path):
    return GlobalConfig.model_validate({
        "scope": {"allow": [{"host": "localhost", "ports": [8088, 8443]}, {"host": "127.0.0.1", "ports": [8088, 8443]}]},
        "workspace": str(tmp_path / "ws"), "targets_dir": str(tmp_path / "t"), "fail_on": "none"})


def _target(**kw):
    base = {"id": "lab", "name": "Lab", "environment": "local",
            "authorization": {"statement": "local lab", "valid_until": date.today() + timedelta(days=5)},
            "web": {"base_url": "http://localhost:8088", "rate_limit_rps": 50,
                    "auth": {"type": "form_login", "login_url": "/login", "username": "demo", "password": "demo-pass",
                             "csrf_field": "_csrf_token", "verify_path": "/account", "logged_in_indicator": "/logout"}},
            "tls": {"endpoints": ["localhost:8443"]}}
    base.update(kw)
    return TargetConfig.model_validate(base)


async def _tools(cfg, out):
    ok = await docker_running(out)
    return {n: await probe(s, cfg.tools, out, ok) for n, s in REGISTRY.items()}


@needs_docker
def test_docker_container_cannot_leave_scope_through_proxy(tmp_path):
    """Out-of-scope is blocked at the proxy even for tools running in containers."""
    async def main():
        cfg = _cfg(tmp_path)
        p = EgressProxy(ScopeGuard(cfg.scope), Output(), require_token=False)
        await p.start()
        proxy = f"http://host.docker.internal:{p.port}"
        def curl(url):
            r = subprocess.run(["docker", "run", "--rm", "--add-host", "host.docker.internal:host-gateway",
                                "curlimages/curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-m", "20", "-x", proxy, url],
                               capture_output=True, text=True, timeout=120, check=False)
            return r.stdout.strip()
        res = await asyncio.get_running_loop().run_in_executor(None, lambda: (curl("http://example.com/"),
                                                                              curl("http://169.254.169.254/")))
        await p.stop()
        return p, res
    p, (external, metadata) = asyncio.run(main())
    assert external == "403" and metadata == "403"
    assert p.stats.blocked >= 2 and "example.com" in p.stats.blocked_hosts


@needs_lab
@needs_docker
def test_authenticated_nuclei_and_testssl_against_lab(tmp_path):
    cfg, t, out = _cfg(tmp_path), _target(), Output()
    tools = asyncio.run(_tools(cfg, out))
    o = asyncio.run(run_target(cfg, t, "passive", {"dast"}, out, tools, tmp_path,
                               scanners=[], dast=[TestsslScanner(), NucleiScanner()]))
    res = {r.name: r for r in o.results}
    assert res["nuclei"].status == "ok" and "authenticated" in res["nuclei"].detail
    assert res["testssl"].status == "ok" and any(f.category == "tls" for f in o.findings)
    assert any(f.category == "dast" and ".env" in f.location.url for f in o.findings)
    assert o.auth["ok"] is True
    log = next((tmp_path / "ws" / "runs" / "lab").iterdir()) / "audit.log.jsonl"
    text = log.read_text()
    assert "demo-pass" not in text
    assert "PHPSESSID" not in text


@needs_lab
def test_failed_login_degrades_to_unauthenticated(tmp_path):
    cfg = _cfg(tmp_path)
    t = _target(web={"base_url": "http://localhost:8088", "rate_limit_rps": 50,
                     "auth": {"type": "form_login", "login_url": "/login", "username": "demo", "password": "WRONG",
                              "csrf_field": "_csrf_token", "verify_path": "/account"}}, tls={"endpoints": []})
    out = Output()
    tools = asyncio.run(_tools(cfg, out))
    o = asyncio.run(run_target(cfg, t, "passive", {"dast"}, out, tools, tmp_path, scanners=[], dast=[NucleiScanner()]))
    assert o.auth["ok"] is False
    assert "unauthenticated" in {r.name: r for r in o.results}["nuclei"].detail
    with pytest.raises(RuntimeError, match="require-auth"):
        asyncio.run(run_target(cfg, t, "passive", {"dast"}, out, tools, tmp_path, scanners=[], dast=[NucleiScanner()],
                               require_auth=True))
