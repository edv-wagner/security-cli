from datetime import date, timedelta

import pytest

from secaudit.config.loader import (
    ConfigError,
    load_global,
    load_target,
    plaintext_credential_warnings,
)

GOOD_GLOBAL = "version: 1\nscope:\n  allow:\n    - host: localhost\n"
auth_until = (date.today() + timedelta(days=30)).isoformat()


def write(p, name, text):
    f = p / name
    f.write_text(text)
    return f


def target(extra=""):
    return (f"id: shop\nname: Shop\nenvironment: staging\nauthorization:\n"
            f"  statement: eigene App\n  valid_until: {auth_until}\n"
            f"web:\n  base_url: https://shop.example.test\n{extra}")


def test_global_ok(tmp_path):
    cfg, _ = load_global(write(tmp_path, "secaudit.yaml", GOOD_GLOBAL))
    assert cfg.scope.allow[0].host == "localhost"
    assert cfg.workspace == tmp_path / ".secaudit"


def test_empty_allowlist_rejected(tmp_path):
    with pytest.raises(ConfigError, match="allowlist"):
        load_global(write(tmp_path, "c.yaml", "scope:\n  allow: []\n"))


def test_scope_in_target_rejected(tmp_path):
    f = write(tmp_path, "t.yaml", target("scope:\n  allow: []\n"))
    with pytest.raises(ConfigError, match="scope"):
        load_target(f)


def test_error_has_field_path(tmp_path):
    f = write(tmp_path, "t.yaml", target().replace("staging", "bogus"))
    with pytest.raises(ConfigError, match="environment"):
        load_target(f)


def test_valid_until_required(tmp_path):
    txt = target().replace(f"  valid_until: {auth_until}\n", "")
    with pytest.raises(ConfigError, match="valid_until"):
        load_target(write(tmp_path, "t.yaml", txt))


def test_active_on_production_rejected(tmp_path):
    txt = target("allow_active: true\n").replace("staging", "production")
    with pytest.raises(ConfigError, match="production"):
        load_target(write(tmp_path, "t.yaml", txt))


def test_env_expansion_and_missing(tmp_path, monkeypatch):
    extra = "  auth:\n    type: bearer_static\n    token: ${SHOP_TOKEN}\n"
    f = write(tmp_path, "t.yaml", target(extra))
    monkeypatch.delenv("SHOP_TOKEN", raising=False)
    with pytest.raises(ConfigError, match="SHOP_TOKEN"):
        load_target(f)
    monkeypatch.setenv("SHOP_TOKEN", "abc123abc")
    t, warns = load_target(f)
    assert t.web.auth.token == "abc123abc" and warns == []


def test_plaintext_credential_warning():
    assert plaintext_credential_warnings({"web": {"auth": {"password": "hunter2"}}})
    assert not plaintext_credential_warnings({"web": {"auth": {"password": "${PW}"}}})


def test_local_semgrep_rules_resolved_relative_to_config(tmp_path):
    (tmp_path / "rules").mkdir()
    f = write(tmp_path, "c.yaml", GOOD_GLOBAL + "tools:\n  semgrep:\n    configs: [p/php, ./rules]\n")
    cfg, _ = load_global(f)
    assert cfg.tools.semgrep.configs == ["p/php", str((tmp_path / "rules").resolve())]


def test_allow_missing_env_for_report_commands(tmp_path, monkeypatch):
    monkeypatch.delenv("SHOP_TOKEN", raising=False)
    f = write(tmp_path, "t.yaml", target("  auth:\n    type: bearer_static\n    token: ${SHOP_TOKEN}\n"))
    t, _ = load_target(f, allow_missing_env=True)
    assert t.web.auth.token == "<unset>"
    with pytest.raises(ConfigError):
        load_target(f)
