import json
import os
import stat

import pytest

from secaudit.services import config_files as cf
from secaudit.services import suppressions as sup
from secaudit.services.context import Ctx
from secaudit.services.errors import BadRequest, Conflict, NotFound, ValidationFailed


def test_global_roundtrip_keeps_comments_and_writes_history(ws):
    g = cf.read_global(ws)
    new = cf.patch_text(g["text"], {"fail_on": "low", "scope": {"dns_check_resolved_ips": False}})
    res = cf.write_global(ws, new, g["etag"], {"ip": "127.0.0.1"})
    text = ws.cfg_path.read_text()
    assert "# global config" in text and "# keep me" in text and "fail_on: low" in text
    assert "-fail_on: high" in res["diff"] and res["changed"]
    hist = cf.list_history(ws, "global")
    assert len(hist) == 1 and "fail_on: high" in cf.read_history(ws, "global", "", hist[0]["version"])
    assert Ctx.load(ws.cfg_path).cfg.fail_on == "low"
    audit = [json.loads(line) for line in (ws.workspace / "web-audit.log.jsonl").read_text().splitlines()]
    assert audit[-1]["action"] == "write:global" and audit[-1]["actor"] == {"ip": "127.0.0.1"}
    assert stat.S_IMODE(os.stat(ws.workspace / "web-audit.log.jsonl").st_mode) == 0o600


def test_global_validation_errors_and_scope_checks(ws):
    bad = cf.validate_global("version: 1\nscope:\n  allow: []\n")
    assert not bad.ok and any("scope.allow" in e["loc"] for e in bad.errors)
    bad = cf.validate_global("version: 1\nscope:\n  allow:\n    - cidr: 10.0.0.0/33\n")
    assert not bad.ok and any("cidr" in e["loc"] for e in bad.errors)
    wide = cf.validate_global("version: 1\nscope:\n  allow:\n    - cidr: 10.0.0.0/8\n")
    assert wide.ok and any("very broad" in w for w in wide.warnings)
    assert not cf.validate_global("scope: [unclosed").ok
    assert not cf.validate_global("version: 1\nscope:\n  allow:\n    - host: a\nbogus: 1\n").ok   # extra=forbid


def test_write_global_rejects_invalid_and_stale_etag(ws):
    g = cf.read_global(ws)
    with pytest.raises(ValidationFailed):
        cf.write_global(ws, "version: 1\n", g["etag"], None)
    ws.cfg_path.write_text(g["text"] + "# external edit\n")
    with pytest.raises(Conflict):
        cf.write_global(ws, g["text"], g["etag"], None)


def test_scope_changes_reported(ws):
    old = ws.cfg_path.read_text()
    new = cf.patch_text(old, {"scope": {"allow": [{"host": "localhost"}, {"host": "*.staging.example.com"}]}})
    ch = cf.scope_changes(old, new)
    assert len(ch["allow"]["added"]) == 1 and ch["allow"]["removed"] == []


def test_target_read_redacts_plaintext_and_rejects_saving_it(ws):
    p = ws.config_dir / "targets" / "shop.yaml"
    p.write_text(p.read_text().replace("${SHOP_PASS}", "hunter2hunter2"))
    r = cf.read_target(ws, "shop")
    assert r["has_plaintext_credentials"] and "hunter2" not in r["text"] and cf.REDACTED in r["text"]
    with pytest.raises(ValidationFailed) as e:
        cf.write_target(ws, "shop", r["text"], r["etag"], None)
    assert any("credential" in x["msg"] or "marker" in x["msg"] for x in e.value.errors)
    v = cf.validate_target(ws, p.read_text())
    assert not v.ok and any("plaintext" in x["msg"] for x in v.errors)


def test_target_validation_env_and_gate(ws, target_text, monkeypatch):
    v = cf.validate_target(ws, target_text, "shop")
    assert v.ok and {e["name"]: e["set"] for e in v.extra["env"]} == {"SHOP_USER": False, "SHOP_PASS": False}
    assert any("SHOP_USER" in w for w in v.warnings) and v.extra["gate"]["ok"]
    monkeypatch.setenv("SHOP_USER", "u")
    env = {e["name"]: e["set"] for e in cf.validate_target(ws, target_text, "shop").extra["env"]}
    assert env == {"SHOP_USER": True, "SHOP_PASS": False}
    out_of_scope = target_text.replace("http://localhost:8088", "http://evil.example.com")
    g = cf.validate_target(ws, out_of_scope, "shop")
    assert g.ok and not g.extra["gate"]["ok"] and "evil.example.com" in " ".join(g.extra["gate"]["reasons"])


def test_target_id_must_match_filename_and_be_safe(ws, target_text):
    assert not cf.validate_target(ws, target_text.replace("id: shop", "id: other"), "shop").ok
    for bad in ("../x", "A b", "", "a/b"):
        with pytest.raises(BadRequest):
            cf.check_id(bad)
    with pytest.raises(BadRequest):
        cf.read_target(ws, "../secaudit")


def test_create_duplicate_delete_target(ws, target_text):
    d = cf.duplicate_target(ws, "shop", "shop2", None)
    assert (ws.config_dir / "targets" / "shop2.yaml").is_file() and "id: shop2" in (ws.config_dir / "targets" / "shop2.yaml").read_text()
    assert "# shop target" in (ws.config_dir / "targets" / "shop2.yaml").read_text() and d["changed"]
    with pytest.raises(Conflict):
        cf.duplicate_target(ws, "shop", "shop2", None)
    cf.delete_target(ws, "shop2", None)
    assert not (ws.config_dir / "targets" / "shop2.yaml").exists()
    h = cf.list_history(ws, "target", "shop2")
    assert h and h[0]["deleted"] == "True"
    cf.restore(ws, "target", "shop2", h[0]["version"], None)
    assert (ws.config_dir / "targets" / "shop2.yaml").is_file()
    with pytest.raises(NotFound):
        cf.delete_target(ws, "nope", None)


def test_history_path_traversal_blocked(ws):
    with pytest.raises(NotFound):
        cf.read_history(ws, "global", "", "../../secaudit.yaml")


def test_suppression_crud_keeps_comments(ws):
    p = ws.config_dir / "targets" / "shop.ignore.yaml"
    p.write_text("# why we ignore\nsuppressions: []\n")
    from datetime import date, timedelta
    exp = (date.today() + timedelta(days=30)).isoformat()
    sup.add_suppression(ws, "shop", {"rule_id": "x.y", "path_glob": "src/*", "reason": "legacy code", "expires": exp}, None)
    sup.accept_fingerprint(ws, "shop", "v1:abc", "accepted risk", 20)
    items = sup.list_suppressions(ws, "shop")["items"]
    assert len(items) == 2 and items[0]["state"] == "active" and "# why we ignore" in p.read_text()
    sup.update_suppression(ws, "shop", 0, {"rule_id": "x.y", "path_glob": "app/*", "reason": "moved", "expires": exp}, None)
    assert sup.list_suppressions(ws, "shop")["items"][0]["path_glob"] == "app/*"
    sup.delete_suppression(ws, "shop", 0, None)
    assert len(sup.list_suppressions(ws, "shop")["items"]) == 1
    with pytest.raises(NotFound):
        sup.delete_suppression(ws, "shop", 5, None)


def test_suppression_validation(ws):
    from datetime import date, timedelta
    far = (date.today() + timedelta(days=400)).isoformat()
    with pytest.raises(ValidationFailed):
        sup.add_suppression(ws, "shop", {"fingerprint": "v1:a", "reason": "ok ok", "expires": far}, None)
    with pytest.raises(ValidationFailed):
        sup.add_suppression(ws, "shop", {"reason": "no matcher", "expires": "2099-01-01"}, None)
    with pytest.raises(BadRequest):
        sup.accept_fingerprint(ws, "shop", "v1:a", "x", 90)
    with pytest.raises(BadRequest):
        sup.accept_fingerprint(ws, "shop", "v1:a", "fine reason", 400)


def test_suppression_states(ws):
    from datetime import date, timedelta
    p = ws.config_dir / "secaudit.ignore.yaml"
    p.write_text("suppressions:\n  - {fingerprint: 'v1:a', reason: old one, expires: 2020-01-01}\n")
    assert sup.list_suppressions(ws, "global")["items"][0]["state"] == "expired"
    assert sup.list_suppressions(ws, "global", today=date(2019, 12, 25))["items"][0]["state"] == "expiring"
    assert sup.list_suppressions(ws, "global", today=date.today() - timedelta(days=3000))["items"][0]["state"] == "active"


def test_env_references_only_in_credential_fields_and_never_infrastructure_secrets(ws, target_text, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-api03-supersecretsupersecret")
    leak = target_text.replace("name: Shop", "name: ${ANTHROPIC_API_KEY}")
    v = cf.validate_target(ws, leak, "shop")
    assert not v.ok and any(e["loc"] == "name" for e in v.errors)
    with pytest.raises(ValidationFailed):
        cf.write_target(ws, "shop", leak, None, None)
    # context_notes / base_url are no places for secrets either
    notes = target_text + "context_notes: ${SHOP_PASS}\n"
    assert not cf.validate_target(ws, notes, "shop").ok
    # in a credential field it works for the operator's own variables ...
    assert cf.validate_target(ws, target_text, "shop").ok
    # ... but not for infrastructure secrets
    bad = target_text.replace("${SHOP_PASS}", "${ANTHROPIC_API_KEY}")
    v = cf.validate_target(ws, bad, "shop")
    assert not v.ok and any("may not be referenced" in e["msg"] for e in v.errors)
    for name in ("AWS_SECRET_ACCESS_KEY", "SECAUDIT_CONFIG", "GITHUB_TOKEN", "HOME"):
        assert not cf.validate_target(ws, target_text.replace("${SHOP_PASS}", f"${{{name}}}"), "shop").ok


def test_targets_listing_never_contains_expanded_infra_secrets(ws, monkeypatch):
    """Even a file that was edited on the server (not via the UI) must not leak through masked rows."""
    from secaudit.services import targets as targets_svc
    monkeypatch.setenv("SHOP_USER", "u")
    monkeypatch.setenv("SHOP_PASS", "p")
    d = targets_svc.show_target_masked(ws, "shop")
    assert d["web"]["auth"]["password"] == "***"


DIGEST = "a" * 64


def _try(ws, patch):
    g = cf.read_global(ws)
    return cf.write_global(ws, cf.patch_text(g["text"], patch), g["etag"], None)


def test_host_level_settings_cannot_be_changed_through_the_ui(ws):
    # docker images: unpinned / attacker images are refused, a digest-pinned one is fine
    with pytest.raises(ValidationFailed) as e:
        _try(ws, {"tools": {"images": {"zap": "evil/miner:latest"}}})
    assert e.value.errors[0]["loc"] == "tools.images.zap"
    with pytest.raises(ValidationFailed):
        _try(ws, {"tools": {"images": {"zap": "--privileged"}}})                 # also invalid for the CLI model
    _try(ws, {"tools": {"images": {"zap": f"ghcr.io/zaproxy/zaproxy:stable@sha256:{DIGEST}"}}})
    # paths must stay below the config directory
    for key, val in (("targets_dir", "/home/someone/.config/gh"), ("workspace", "../../elsewhere"), ("targets_dir", "~/.ssh")):
        with pytest.raises(ValidationFailed) as e:
            _try(ws, {key: val})
        assert e.value.errors[0]["loc"] == key
    _try(ws, {"targets_dir": "./more-targets"})
    # who can reach the UI is decided on the server
    for key, val in (("allow_cidrs", ["0.0.0.0/0"]), ("allowed_hosts", ["evil.example.com"]), ("host", "0.0.0.0"),
                     ("port", 9999), ("read_only", True), ("expose_raw", True), ("env_allowlist", ["X"])):
        with pytest.raises(ValidationFailed) as e:
            _try(ws, {"webui": {key: val}})
        assert e.value.errors[0]["loc"] == f"webui.{key}", key
    _try(ws, {"webui": {"max_jobs": 3}})                                          # not an access control: allowed
    _try(ws, {"webui": {"read_only": False}})                                     # writing the default is no change


def test_restore_cannot_reintroduce_a_locked_change(ws):
    g = cf.read_global(ws)
    ws.cfg_path.write_text(g["text"] + "webui:\n  allow_cidrs: [0.0.0.0/0]\n")    # edited on the server: trusted
    ctx = type(ws).load(ws.cfg_path)
    _try(ctx, {"fail_on": "low"})                                                 # unchanged webui section is fine
    hist = cf.list_history(ctx, "global")
    assert hist
    # a version with a different allowlist than the current file cannot be restored through the UI
    older = cf.read_history(ctx, "global", "", hist[0]["version"])
    assert "0.0.0.0/0" in older and "allow_cidrs" in older
    (ctx.workspace / "config-history" / "global" / "20200101T000000000000Z.yaml").write_text(
        older.replace("0.0.0.0/0", "10.0.0.0/8"))
    with pytest.raises(ValidationFailed):
        cf.restore(ctx, "global", "", "20200101T000000000000Z.yaml", None)


def test_env_allowlist_limits_credential_references(ws, target_text):
    ws.cfg.webui.env_allowlist = ["SHOP_USER", "SHOP_PASS"]
    assert cf.validate_target(ws, target_text, "shop").ok
    other = target_text.replace("${SHOP_PASS}", "${DB_PASSWORD}")
    v = cf.validate_target(ws, other, "shop")
    assert not v.ok and any("env_allowlist" in e["msg"] for e in v.errors)
