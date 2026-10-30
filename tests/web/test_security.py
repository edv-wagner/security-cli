from starlette.testclient import TestClient

from secaudit.web.app import create_app
from tests.web.conftest import NO_STATIC, make_client


def test_health_and_headers(client):
    r = client.get("/api/v1/health")
    assert r.status_code == 200
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY" and r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["cache-control"] == "no-store"


def test_client_outside_allowlist_is_refused(root):
    app = create_app(root / "secaudit.yaml", static_dir=NO_STATIC)
    with TestClient(app, base_url="http://localhost", client=("203.0.113.9", 1)) as c:
        r = c.get("/api/v1/health")
        assert r.status_code == 403 and r.json()["error"]["code"] == "client_not_allowed"


def test_allow_cidr_override(root):
    app = create_app(root / "secaudit.yaml", {"allow_cidrs": ["10.20.0.0/24"]}, static_dir=NO_STATIC)
    with TestClient(app, base_url="http://localhost", client=("10.20.0.7", 1)) as c:
        assert c.get("/api/v1/health").status_code == 200
    with TestClient(app, base_url="http://localhost", client=("127.0.0.1", 1)) as c:
        assert c.get("/api/v1/health").status_code == 403


def test_dns_rebinding_host_header(client):
    r = client.get("/api/v1/health", headers={"host": "evil.example.com"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "host_not_allowed"
    assert client.get("/api/v1/health", headers={"host": "localhost:8765"}).status_code == 200


def test_allowed_host_from_settings(root):
    with make_client(root, overrides={"allowed_hosts": ["secaudit.intern"]}) as c:
        assert c.get("/api/v1/health", headers={"host": "secaudit.intern"}).status_code == 200


def test_csrf_header_required_for_writes(root):
    app = create_app(root / "secaudit.yaml", static_dir=NO_STATIC)
    with TestClient(app, base_url="http://localhost", client=("127.0.0.1", 1)) as c:      # no CSRF header
        r = c.post("/api/v1/scans/plan", json={"app": "shop"})
        assert r.status_code == 403 and r.json()["error"]["code"] == "csrf"
        assert c.get("/api/v1/health").status_code == 200                                    # reads are fine


def test_cross_origin_post_refused_even_with_header(client):
    r = client.post("/api/v1/scans/plan", json={"app": "shop"}, headers={"origin": "http://evil.example.com"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "origin"
    ok = client.post("/api/v1/scans/plan", json={"app": "shop", "stages": ["sast"]}, headers={"origin": "http://localhost"})
    assert ok.status_code == 200


def test_form_content_type_refused(client):
    r = client.post("/api/v1/scans/plan", content="app=shop", headers={"content-type": "application/x-www-form-urlencoded"})
    assert r.status_code == 415


def test_options_preflight_never_succeeds(client):
    r = client.options("/api/v1/scans", headers={"origin": "http://evil.example.com",
                                                 "access-control-request-method": "POST"})
    assert r.status_code == 403 and "access-control-allow-origin" not in r.headers


def test_unknown_api_path_is_json_404(client):
    r = client.get("/api/v1/nope")
    assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"


def test_spa_fallback_message_when_not_built(client):
    r = client.get("/")
    assert r.status_code == 200 and "web UI assets are not built" in r.text
