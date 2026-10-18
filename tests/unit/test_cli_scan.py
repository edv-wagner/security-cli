from datetime import date, timedelta

import pytest
from typer.testing import CliRunner

from secaudit.cli.app import app

runner = CliRunner()
UNTIL = (date.today() + timedelta(days=30)).isoformat()


def _target(id_, base_url, env="staging", extra=""):
    return (f"id: {id_}\nname: T\nenvironment: {env}\nauthorization:\n  statement: mine\n"
            f"  valid_until: {UNTIL}\nweb:\n  base_url: {base_url}\n{extra}")


@pytest.fixture
def ws(tmp_path):
    (tmp_path / "targets").mkdir()
    (tmp_path / "secaudit.yaml").write_text("version: 1\nscope:\n  allow:\n    - host: localhost\n")
    (tmp_path / "targets" / "good.yaml").write_text(_target("good", "http://localhost:8000"))
    (tmp_path / "targets" / "bad.yaml").write_text(_target("bad", "https://evil.example.com"))
    return tmp_path


def inv(ws, *args):
    return runner.invoke(app, ["--config", str(ws / "secaudit.yaml"), *args])


def test_dry_run_good_target(ws):
    r = inv(ws, "scan", "good", "--stages", "dast", "--dry-run")
    assert r.exit_code == 0, r.output
    assert "dry-run" in r.output and "nuclei" in r.output


def test_out_of_scope_target_rejected_before_anything(ws):
    r = inv(ws, "scan", "bad", "--dry-run")
    assert r.exit_code == 2
    assert "not in scope.allow" in r.output and "nothing was scanned" in r.output


def test_web_only_target_sast_stage_is_a_noop_with_gaps(ws):
    r = inv(ws, "scan", "good", "--stages", "sast")
    assert r.exit_code == 0, r.output
    assert "coverage gaps" in r.output


def test_active_without_gate_rejected(ws):
    r = inv(ws, "scan", "good", "--profile", "active", "--dry-run")
    assert r.exit_code == 2 and "allow_active" in r.output


def test_unknown_target_and_bad_stage(ws):
    assert inv(ws, "scan", "nope", "--dry-run").exit_code == 2
    assert inv(ws, "scan", "good", "--stages", "bogus", "--dry-run").exit_code == 2


def test_targets_validate(ws):
    assert inv(ws, "targets", "validate", "good").exit_code == 0
    r = inv(ws, "targets", "validate")
    assert r.exit_code == 2 and "REJECTED" in r.output


def test_targets_show_masks_credentials(ws):
    extra = "  auth:\n    type: bearer_static\n    token: ${T_TOKEN}\n"
    (ws / "targets" / "auth.yaml").write_text(_target("auth", "http://localhost:1", extra=extra))
    r = runner.invoke(app, ["--config", str(ws / "secaudit.yaml"), "targets", "show", "auth"],
                      env={"T_TOKEN": "supersecrettoken123"})
    assert r.exit_code == 0 and "supersecrettoken123" not in r.output


def test_quiet_verbose_conflict(ws):
    assert inv(ws, "-q", "-v", "targets", "list").exit_code == 2
