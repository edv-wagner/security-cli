import time
from datetime import date, timedelta
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from secaudit.web.app import create_app
from tests.unit.test_orchestrator import Fake, mk_finding  # noqa: F401  (re-exported for tests)

NO_STATIC = Path("/nonexistent-secaudit-static")   # tests run without the built SPA

GLOBAL = """# global config
version: 1
workspace: ./.secaudit
targets_dir: ./targets
fail_on: high
scope:
  allow:
    - host: localhost
"""

TARGET = """# {name} target
id: {name}
name: {name}
environment: local
authorization:
  statement: mine
  valid_until: {until}
repo:
  path: {repo}
"""


def write_target(root, name):
    until = (date.today() + timedelta(days=30)).isoformat()
    (root / "targets" / f"{name}.yaml").write_text(TARGET.format(name=name, until=until, repo=root))


@pytest.fixture
def root(tmp_path):
    (tmp_path / "targets").mkdir()
    (tmp_path / "secaudit.yaml").write_text(GLOBAL)
    write_target(tmp_path, "shop")
    return tmp_path


def make_client(root, hooks=None, overrides=None):
    app = create_app(root / "secaudit.yaml", overrides, static_dir=NO_STATIC, hooks=hooks)
    return TestClient(app, base_url="http://localhost", client=("127.0.0.1", 50000),
                      headers={"x-secaudit-csrf": "1"})


@pytest.fixture
def client(root):
    with make_client(root, {"scanners": [Fake([mk_finding("a", "high"), mk_finding("b", "low")])]}) as c:
        yield c


def wait_job(c, job_id, timeout=20.0, until=("succeeded", "failed", "cancelled", "aborted")):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        j = c.get(f"/api/v1/jobs/{job_id}").json()
        if j["status"] in until:
            return j
        time.sleep(0.05)
    raise AssertionError(f"job {job_id} did not finish: {j}")
