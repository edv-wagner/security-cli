import json
from datetime import date, timedelta

import pytest
from starlette.testclient import TestClient

from secaudit.web.app import create_app
from tests.web.conftest import NO_STATIC, make_client

API = "/api/v1"
SECRET = "Sup3r-S3cret-Value-0xDEADBEEF"

TARGET_WITH_AUTH = """id: shop
name: shop
environment: local
authorization: {{statement: mine, valid_until: {until}}}
web:
  base_url: http://localhost:8088
  auth:
    type: json_login
    login_url: /login
    username: ${{SHOP_USER}}
    password: ${{SHOP_PASS}}
"""


@pytest.fixture
def root(tmp_path):
    from tests.web.conftest import GLOBAL
    (tmp_path / "targets").mkdir()
    (tmp_path / "secaudit.yaml").write_text(GLOBAL)
    until = (date.today() + timedelta(days=30)).isoformat()
    (tmp_path / "targets" / "shop.yaml").write_text(TARGET_WITH_AUTH.format(until=until))
    return tmp_path


@pytest.fixture
def c(root, monkeypatch):
    monkeypatch.delenv("SHOP_USER", raising=False)
    monkeypatch.delenv("SHOP_PASS", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    with make_client(root) as client:
        yield client


def remote_client(root, **overrides):
    app = create_app(root / "secaudit.yaml", {"allow_cidrs": ["10.20.0.0/24"], **overrides}, static_dir=NO_STATIC)
    return TestClient(app, base_url="http://localhost", client=("10.20.0.7", 1), headers={"x-secaudit-csrf": "1"})


def items(client):
    return {i["name"]: i for i in client.get(f"{API}/secrets").json()["items"]}


# -- the flow ---------------------------------------------------------------------------------------------------
def test_set_makes_the_target_usable_and_delete_takes_it_away(c):
    first = c.get(f"{API}/secrets").json()
    assert first["can_write"] is True and first["write_blocked"] is None and first["vault"]["exists"] is False
    assert items(c)["SHOP_PASS"]["source"] is None and items(c)["SHOP_PASS"]["referenced_by"] == ["shop"]
    assert c.get(f"{API}/targets").json()[0]["status"] == "INVALID"

    assert c.put(f"{API}/secrets/SHOP_USER", json={"value": "admin"}).status_code == 200
    r = c.put(f"{API}/secrets/SHOP_PASS", json={"value": SECRET})
    assert r.status_code == 200 and r.json()["source"] == "vault" and r.json()["in_vault"] is True
    assert c.get(f"{API}/targets").json()[0]["status"] == "ok"
    env = {e["name"]: e["source"] for e in c.get(f"{API}/targets/shop").json()["env"]}
    assert env == {"SHOP_USER": "vault", "SHOP_PASS": "vault"}

    assert c.delete(f"{API}/secrets/SHOP_PASS").json()["source"] is None
    assert c.get(f"{API}/targets").json()[0]["status"] == "INVALID"
    assert c.delete(f"{API}/secrets/SHOP_PASS").status_code == 404


def test_overwrite_changes_the_updated_stamp_and_keeps_one_entry(c):
    c.put(f"{API}/secrets/SHOP_PASS", json={"value": "one"})
    c.put(f"{API}/secrets/SHOP_PASS", json={"value": "two"})
    assert c.get(f"{API}/secrets").json()["vault"]["count"] == 1


# -- values never come back ----------------------------------------------------------------------------------------
def test_no_response_ever_contains_a_value(c, root):
    seen: list[str] = []

    def grab(r):
        seen.append(r.text)
        return r

    grab(c.put(f"{API}/secrets/SHOP_USER", json={"value": "admin-user-name"}))
    grab(c.put(f"{API}/secrets/SHOP_PASS", json={"value": SECRET}))
    grab(c.put(f"{API}/secrets/ANTHROPIC_API_KEY", json={"value": "sk-ant-api03-" + SECRET}))
    # error paths echo nothing either
    grab(c.put(f"{API}/secrets/bad name", json={"value": SECRET}))
    grab(c.put(f"{API}/secrets/AWS_SECRET_ACCESS_KEY", json={"value": SECRET}))
    grab(c.put(f"{API}/secrets/SHOP_PASS", json={"value": SECRET + "\n"}))
    grab(c.put(f"{API}/secrets/SHOP_PASS", json={"wrong_field": SECRET}))
    grab(c.put(f"{API}/secrets/SHOP_PASS", json={"value": SECRET * 400}))
    # …and neither do the pages that show the same variables
    for path in ("/secrets", "/targets", "/targets/shop", "/system/info", "/system/doctor", "/config"):
        grab(c.get(f"{API}{path}"))
    blob = "\n".join(seen)
    assert SECRET not in blob and "admin-user-name" not in blob and "sk-ant-api03" not in blob
    # nor on disk, in the audit log or the vault file
    for f in (root / ".secaudit").rglob("*"):
        if f.is_file():
            assert SECRET.encode() not in f.read_bytes(), f


def test_audit_log_has_names_and_actors_only(c, root):
    c.put(f"{API}/secrets/SHOP_PASS", json={"value": SECRET})
    c.delete(f"{API}/secrets/SHOP_PASS")
    recs = [json.loads(x) for x in (root / ".secaudit" / "web-audit.log.jsonl").read_text().splitlines()]
    assert [(r["action"], r["name"]) for r in recs] == [("secret.create", "SHOP_PASS"), ("secret.delete", "SHOP_PASS")]
    assert recs[0]["actor"]["ip"] == "127.0.0.1"
    assert SECRET not in json.dumps(recs)


def test_secret_endpoints_are_not_cacheable(c):
    assert c.get(f"{API}/secrets").headers["cache-control"] == "no-store"
    assert c.put(f"{API}/secrets/SHOP_PASS", json={"value": SECRET}).headers["cache-control"] == "no-store"


# -- who may write ------------------------------------------------------------------------------------------------------
def test_csrf_and_origin_protect_the_write_endpoints(root):
    app = create_app(root / "secaudit.yaml", static_dir=NO_STATIC)
    with TestClient(app, base_url="http://localhost", client=("127.0.0.1", 1)) as bare:     # no CSRF header
        r = bare.put(f"{API}/secrets/SHOP_PASS", json={"value": SECRET})
        assert r.status_code == 403 and r.json()["error"]["code"] == "csrf"
        assert bare.delete(f"{API}/secrets/SHOP_PASS").json()["error"]["code"] == "csrf"
    with make_client(root) as ok:
        r = ok.put(f"{API}/secrets/SHOP_PASS", json={"value": SECRET}, headers={"origin": "http://evil.example.com"})
        assert r.status_code == 403 and r.json()["error"]["code"] == "origin"
        r = ok.put(f"{API}/secrets/SHOP_PASS", content=f"value={SECRET}", headers={"content-type": "text/plain"})
        assert r.status_code == 415
        assert not (root / ".secaudit" / "secrets.enc").exists()


def test_read_only_mode_blocks_writes_but_not_the_status(root):
    with make_client(root, overrides={"read_only": True}) as ro:
        s = ro.get(f"{API}/secrets").json()
        assert s["can_write"] is False and s["write_blocked"] == "read_only"
        r = ro.put(f"{API}/secrets/SHOP_PASS", json={"value": SECRET})
        assert r.status_code == 403 and r.json()["error"]["code"] == "read_only"
        assert ro.delete(f"{API}/secrets/SHOP_PASS").status_code == 403


def test_a_remote_client_may_look_but_not_touch(root):
    with remote_client(root) as remote:
        s = remote.get(f"{API}/secrets").json()
        assert s["can_write"] is False and s["write_blocked"] == "local_only"
        r = remote.put(f"{API}/secrets/SHOP_PASS", json={"value": SECRET})
        assert r.status_code == 403 and r.json()["error"]["code"] == "forbidden"
        assert remote.delete(f"{API}/secrets/SHOP_PASS").json()["error"]["code"] == "forbidden"
        assert not (root / ".secaudit" / "secrets.enc").exists()


def test_remote_writes_need_the_explicit_setting(root):
    with remote_client(root, secrets_remote_write=True) as remote:
        assert remote.get(f"{API}/secrets").json()["can_write"] is True
        assert remote.put(f"{API}/secrets/SHOP_PASS", json={"value": SECRET}).status_code == 200


def test_ipv4_mapped_loopback_counts_as_local():
    from secaudit.web.routers.secrets import is_loopback
    assert is_loopback("127.0.0.1") and is_loopback("::1") and is_loopback("::ffff:127.0.0.1")
    assert not is_loopback("10.20.0.7") and not is_loopback("::ffff:10.20.0.7")
    assert not is_loopback(None) and not is_loopback("not-an-ip")


def test_the_setting_cannot_be_flipped_through_the_ui(c):
    cur = c.get(f"{API}/config").json()
    r = c.patch(f"{API}/config", json={"patch": {"webui": {"secrets_remote_write": True}}, "etag": cur["etag"]})
    assert r.status_code == 422
    assert "secrets_remote_write" in json.dumps(r.json())


def test_info_tells_the_ui_about_the_setting(root):
    with make_client(root) as c1:
        assert c1.get(f"{API}/system/info").json()["settings"]["secrets_remote_write"] is False
    with make_client(root, overrides={"secrets_remote_write": True}) as c2:
        assert c2.get(f"{API}/system/info").json()["settings"]["secrets_remote_write"] is True


# -- names and values ---------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("name", ["lower", "A-B", "9X", "A" * 65])
def test_invalid_names_are_422(c, name):
    r = c.put(f"{API}/secrets/{name}", json={"value": "x"})
    assert r.status_code == 422 and r.json()["error"]["errors"][0]["loc"] == "name"


@pytest.mark.parametrize("name", ["AWS_SECRET_ACCESS_KEY", "PATH", "SECAUDIT_MASTER_KEY_FILE", "GITHUB_TOKEN"])
def test_host_variables_are_refused(c, name):
    r = c.put(f"{API}/secrets/{name}", json={"value": "x"})
    assert r.status_code == 422 and "reserved" in r.json()["error"]["errors"][0]["msg"]


@pytest.mark.parametrize("body", [{"value": ""}, {"value": "a\nb"}, {}, {"value": 12}, {"value": None}])
def test_invalid_values_are_422(c, body):
    assert c.put(f"{API}/secrets/SHOP_PASS", json=body).status_code == 422


def test_environment_overrides_are_visible_as_shadowing(c, monkeypatch):
    c.put(f"{API}/secrets/SHOP_PASS", json={"value": SECRET})
    monkeypatch.setenv("SHOP_PASS", "from-env")
    row = items(c)["SHOP_PASS"]
    assert row["source"] == "env" and row["shadowed"] is True and row["in_vault"] is True


def test_a_broken_vault_is_reported_with_a_reason(c, root):
    c.put(f"{API}/secrets/SHOP_PASS", json={"value": SECRET})
    from secaudit import vault
    from secaudit.vault import default_key_file
    default_key_file().unlink()
    vault._cache.clear()
    s = c.get(f"{API}/secrets").json()
    assert "is missing" in s["vault"]["error"] and s["vault"]["key_exists"] is False
    r = c.put(f"{API}/secrets/SHOP_USER", json={"value": "x"})
    assert r.status_code == 409 and "is missing" in r.json()["error"]["message"]
    assert c.get(f"{API}/targets").json()[0]["status"] == "INVALID"      # and the page still loads


def test_doctor_counts_a_stored_anthropic_key(c):
    assert c.get(f"{API}/system/doctor").json()["anthropic_credentials"] is False
    c.put(f"{API}/secrets/ANTHROPIC_API_KEY", json={"value": "sk-ant-api03-abcdefghij"})
    assert c.get(f"{API}/system/doctor").json()["anthropic_credentials"] is True
