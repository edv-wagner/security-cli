import json

import pytest

from secaudit import vault as v
from secaudit.config.loader import ConfigError, load_target
from secaudit.logging import Output
from secaudit.services import config_files as cf
from secaudit.services import secrets as svc
from secaudit.services import targets as targets_svc
from secaudit.services.context import triage_api_key
from secaudit.services.errors import Conflict, NotFound, ValidationFailed

SECRET = "correct-horse-battery-staple"
ACTOR = {"ip": "127.0.0.1", "user": None}


def row(ctx, name):
    return next(r for r in svc.list_secrets(ctx)["items"] if r["name"] == name)


def test_references_from_targets_are_listed_even_when_nothing_is_stored(ws):
    out = svc.list_secrets(ws)
    assert out["vault"]["exists"] is False and out["vault"]["count"] == 0 and out["vault"]["error"] is None
    assert {r["name"] for r in out["items"]} == {"SHOP_USER", "SHOP_PASS", "ANTHROPIC_API_KEY"}
    shop = row(ws, "SHOP_PASS")
    assert shop["source"] is None and shop["referenced_by"] == ["shop"] and shop["settable"] is True
    assert row(ws, "ANTHROPIC_API_KEY")["referenced_by"] == ["triage"]


def test_set_makes_the_variable_resolve_and_the_target_valid(ws):
    assert targets_svc.list_targets(ws)[0].status == "INVALID"
    svc.set_secret(ws, "SHOP_USER", "admin", ACTOR)
    r = svc.set_secret(ws, "SHOP_PASS", SECRET, ACTOR)
    assert r["source"] == "vault" and r["in_vault"] and not r["shadowed"] and r["updated"]
    assert targets_svc.list_targets(ws)[0].status == "ok"
    t, _ = load_target(ws.config_dir / "targets" / "shop.yaml", lookup=ws.env_lookup())
    assert t.web is not None and t.web.auth.password == SECRET
    with pytest.raises(ConfigError, match="unset environment variables"):       # no lookup: the old, env-only behaviour
        load_target(ws.config_dir / "targets" / "shop.yaml")


def test_environment_shadows_the_vault_and_the_row_says_so(ws, monkeypatch):
    svc.set_secret(ws, "SHOP_USER", "admin", ACTOR)
    svc.set_secret(ws, "SHOP_PASS", SECRET, ACTOR)
    monkeypatch.setenv("SHOP_PASS", "from-the-environment")
    r = row(ws, "SHOP_PASS")
    assert r["source"] == "env" and r["in_vault"] and r["shadowed"]
    t, _ = load_target(ws.config_dir / "targets" / "shop.yaml", lookup=ws.env_lookup())
    assert t.web.auth.password == "from-the-environment"       # type: ignore[union-attr]


def test_env_status_reports_the_source_without_values(ws, target_text, monkeypatch):
    svc.set_secret(ws, "SHOP_USER", "admin", ACTOR)
    monkeypatch.setenv("SHOP_PASS", "x")
    status = {e["name"]: e for e in cf.env_status(target_text, ws)}
    assert status["SHOP_USER"] == {"name": "SHOP_USER", "set": True, "source": "vault"}
    assert status["SHOP_PASS"] == {"name": "SHOP_PASS", "set": True, "source": "env"}
    assert {e["name"]: e["source"] for e in cf.env_status(target_text)} == {"SHOP_PASS": "env", "SHOP_USER": None}   # no ctx: env only
    v_ = cf.validate_target(ws, target_text, "shop")
    assert v_.ok and not v_.warnings
    assert {e["name"]: e["source"] for e in v_.extra["env"]} == {"SHOP_USER": "vault", "SHOP_PASS": "env"}


def test_unset_warning_names_both_places(ws, target_text):
    v_ = cf.validate_target(ws, target_text, "shop")
    assert any("SHOP_PASS" in w and "vault" in w for w in v_.warnings)


@pytest.mark.parametrize("name", ["lower", "A-B", "", "9X"])
def test_invalid_names_are_validation_errors(ws, name):
    with pytest.raises(ValidationFailed) as e:
        svc.set_secret(ws, name, "x", ACTOR)
    assert e.value.errors[0]["loc"] == "name"


@pytest.mark.parametrize("name", ["AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "PATH", "SECAUDIT_MASTER_KEY_FILE", "LD_PRELOAD"])
def test_host_variables_cannot_be_stored(ws, name):
    with pytest.raises(ValidationFailed) as e:
        svc.set_secret(ws, name, "x", ACTOR)
    assert "reserved for the host environment" in e.value.errors[0]["msg"]
    assert not ws.vault.exists()


def test_the_anthropic_key_is_the_one_infra_name_that_can_be_stored(ws, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    svc.set_secret(ws, "ANTHROPIC_API_KEY", "sk-ant-api03-abcdefgh", ACTOR)
    assert row(ws, "ANTHROPIC_API_KEY")["source"] == "vault"
    assert ws.anthropic_api_key() == "sk-ant-api03-abcdefgh"
    assert ws.env_lookup()("ANTHROPIC_API_KEY") is None        # …and still not readable through a target's ${…}


def test_env_allowlist_limits_what_can_be_stored(ws):
    ws.cfg.webui.env_allowlist = ["SHOP_USER", "SHOP_PASS"]
    svc.set_secret(ws, "SHOP_USER", "admin", ACTOR)
    with pytest.raises(ValidationFailed) as e:
        svc.set_secret(ws, "OTHER_THING", "x", ACTOR)
    assert "env_allowlist" in e.value.errors[0]["msg"]
    assert row(ws, "SHOP_USER")["settable"] is True


@pytest.mark.parametrize("value", ["", "a\nb", "x" * 9000])
def test_invalid_values_are_validation_errors(ws, value):
    with pytest.raises(ValidationFailed) as e:
        svc.set_secret(ws, "SHOP_PASS", value, ACTOR)
    assert e.value.errors[0]["loc"] == "value"
    if value:
        assert value not in json.dumps(e.value.errors)          # the message never repeats the value


def test_delete(ws):
    svc.set_secret(ws, "SHOP_PASS", SECRET, ACTOR)
    r = svc.delete_secret(ws, "SHOP_PASS", ACTOR)
    assert r["source"] is None and not r["in_vault"]
    with pytest.raises(NotFound):
        svc.delete_secret(ws, "SHOP_PASS", ACTOR)
    with pytest.raises(ValidationFailed):
        svc.delete_secret(ws, "bad name", ACTOR)


def test_audit_log_records_the_action_but_never_the_value(ws):
    svc.set_secret(ws, "SHOP_PASS", SECRET, ACTOR)
    svc.set_secret(ws, "SHOP_PASS", SECRET + "2", ACTOR)
    svc.delete_secret(ws, "SHOP_PASS", ACTOR)
    log = (ws.workspace / "web-audit.log.jsonl").read_text()
    assert [json.loads(line)["action"] for line in log.splitlines()] == ["secret.create", "secret.update", "secret.delete"]
    assert "SHOP_PASS" in log and SECRET not in log


def test_the_service_hands_the_audit_log_a_name_and_nothing_else(ws, monkeypatch):
    calls: list[tuple] = []
    monkeypatch.setattr(svc, "web_audit", lambda *a, **kw: calls.append((a, kw)))
    svc.set_secret(ws, "SHOP_PASS", SECRET, ACTOR)      # mask() would catch the value later; this checks the first layer
    svc.delete_secret(ws, "SHOP_PASS", ACTOR)
    assert [set(kw) for _, kw in calls] == [{"name"}, {"name"}]
    assert SECRET not in repr(calls)


def test_broken_vault_is_reported_not_swallowed(ws):
    svc.set_secret(ws, "SHOP_PASS", SECRET, ACTOR)
    ws.vault.key_file.unlink()
    v._cache.clear()
    out = svc.list_secrets(ws)
    assert "is missing" in out["vault"]["error"]
    with pytest.raises(Conflict, match="is missing"):
        svc.set_secret(ws, "SHOP_USER", "admin", ACTOR)
    row_ = targets_svc.list_targets(ws)[0]                      # the target says why it is invalid
    assert row_.status == "INVALID" and "vault:" in (row_.error or "")


def test_triage_key_helper_degrades_to_a_warning(ws, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    warnings: list[str] = []
    out = Output(silent=True)
    out.warn = warnings.append                                  # type: ignore[method-assign]
    assert triage_api_key(ws, out) is None and not warnings
    svc.set_secret(ws, "ANTHROPIC_API_KEY", "sk-ant-api03-abcdefgh", ACTOR)
    assert triage_api_key(ws, out) == "sk-ant-api03-abcdefgh"
    ws.vault.key_file.unlink()
    v._cache.clear()
    assert triage_api_key(ws, out) is None and "vault unreadable" in warnings[0]


def test_triage_client_hands_the_key_to_the_sdk(monkeypatch):
    import anthropic

    from secaudit.config.models import TriageConfig
    from secaudit.triage.client import TriageClient
    seen: dict = {}

    class FakeSdk:
        def __init__(self, **kw):
            seen.update(kw)

    monkeypatch.setattr(anthropic, "AsyncAnthropic", FakeSdk)
    assert isinstance(TriageClient(TriageConfig(), Output(silent=True), api_key="sk-ant-api03-abcdefgh").sdk, FakeSdk)
    assert seen["api_key"] == "sk-ant-api03-abcdefgh"
    seen.clear()
    assert isinstance(TriageClient(TriageConfig(), Output(silent=True)).sdk, FakeSdk)
    assert seen["api_key"] is None                              # no stored key: the SDK resolves credentials itself
