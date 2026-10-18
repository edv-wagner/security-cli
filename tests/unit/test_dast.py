import asyncio
import json
from pathlib import Path

import yaml

from secaudit.auth.manager import authenticate
from secaudit.config.models import AuthConfig, WebConfig, ZapConfig
from secaudit.scanners import nuclei, testssl
from secaudit.scanners.zap import adapter as zap
from secaudit.scanners.zap.plan_builder import build_plan, dump, include_regex

RAW = Path(__file__).parent.parent / "fixtures" / "raw"


# --------------------------------------------------------------------------- nuclei
def test_nuclei_parse_real_output():
    fs = nuclei.parse((RAW / "nuclei_lab.jsonl").read_text().splitlines(), "lab", "r1", "3.11.1")
    assert len(fs) == 3 and all(f.category == "dast" and f.severity == "high" for f in fs)
    f = fs[0]
    assert f.location.url == "http://localhost:8088/.env" and "exposure" in f.tags
    assert len({x.fingerprint for x in fs}) == 3          # different templates -> different fingerprints


def test_nuclei_parse_ignores_garbage_lines():
    assert nuclei.parse(["", "[INF] banner", "{not json"]) == []


def test_nuclei_argv_is_conservative():
    argv = nuclei.build_argv("http://x:1", Path("o"), 7, ["high"], ["exposure"], ["dos", "intrusive"],
                             "http://127.0.0.1:9", Path("s.yaml"))
    s = " ".join(argv)
    assert "-ni" in argv and "-duc" in argv and "-pt http" in s and "-or" in argv       # no OAST, no update check, http only
    assert "-etags dos,intrusive" in s and "-proxy http://127.0.0.1:9" in s and "-sf s.yaml" in s
    assert "-rl 7" in s and "-fr" not in argv                           # redirects are not followed
    assert not any("Bearer" in a or "Cookie" in a for a in argv)         # credentials never on the command line


def test_nuclei_secret_file_format():
    doc = yaml.safe_load(nuclei.secret_file_content("localhost", {"Authorization": "Bearer x"}))
    assert doc["static"][0]["domains"] == ["localhost"]
    assert doc["static"][0]["headers"] == [{"key": "Authorization", "value": "Bearer x"}]


# --------------------------------------------------------------------------- ZAP
def test_zap_parse_real_output():
    fs = zap.parse(json.loads((RAW / "zap_lab.json").read_text()), "lab", "r1", "2.17.0")
    by_rule = {f.sources[0].rule_id: f for f in fs}
    assert len(fs) == 5
    csp = by_rule["10038"]
    assert csp.severity == "medium" and csp.occurrences == 5 and csp.location.kind == "http"
    assert "<p>" not in csp.description and csp.cwe == ["CWE-693"]
    assert by_rule["10111"].severity == "info"


def test_zap_fingerprint_is_per_alert_type_and_host():
    data = json.loads((RAW / "zap_lab.json").read_text())
    a = {f.fingerprint for f in zap.parse(data)}
    b = {f.fingerprint for f in zap.parse(data)}
    assert a == b and len(a) == 5


def test_zap_plan_scope_and_passive_vs_active():
    web = WebConfig(base_url="http://localhost:8088", exclude_paths=["/logout"], spa=True, openapi="/openapi.json")
    p = build_plan(web, ZapConfig(), "passive", {"Authorization": "Bearer abc123"})
    types = [j["type"] for j in p["jobs"]]
    assert types[0] == "replacer" and "spiderAjax" in types and "openapi" in types
    assert "activeScan" not in types and types[-1] == "report"
    ctx = p["env"]["contexts"][0]
    assert ctx["includePaths"] == [include_regex("http://localhost:8088")]
    assert ctx["excludePaths"] and ctx["excludePaths"][0].endswith("/logout.*")
    act = build_plan(web, ZapConfig(), "active", {})
    assert "activeScan" in [j["type"] for j in act["jobs"]] and act["jobs"][0]["type"] != "replacer"
    assert yaml.safe_load(dump(p))["jobs"]


def test_zap_include_regex_anchored():
    import re
    rx = re.compile(include_regex("https://shop.example.com"))
    assert rx.match("https://shop.example.com/a/b") and rx.match("https://shop.example.com:443/x")
    assert not rx.match("https://shop.example.com.evil.com/") and not rx.match("http://shop.example.com/")
    rx2 = re.compile(include_regex("http://localhost:8088"))
    assert rx2.match("http://localhost:8088/x") and not rx2.match("http://localhost:9999/x")


# --------------------------------------------------------------------------- testssl
def test_testssl_parse_filters_noise():
    entries = [{"id": "cipherlist_NULL", "severity": "OK", "finding": "not offered"},
               {"id": "TLS1", "severity": "LOW", "finding": "offered (deprecated)"},
               {"id": "BEAST", "severity": "MEDIUM", "finding": "vulnerable", "cve": "CVE-2011-3389 CVE-2011-3389", "cwe": "CWE-20"},
               {"id": "scanTime", "severity": "INFO", "finding": "12"},
               {"id": "x", "severity": "FATAL", "finding": "boom"}]
    fs = testssl.parse(entries, "localhost", 8443)
    assert [f.title for f in fs] == ["TLS: TLS1", "TLS: BEAST"]
    assert fs[1].vuln_ids[0] == "CVE-2011-3389" and fs[1].location.port == 8443
    assert len(testssl.parse(entries, "localhost", 8443, include_info=True)) == 3


def test_testssl_args():
    assert testssl.build_args("db", 5432, "postgres", "/o.json", "h:1")[-3:] == ["--starttls", "postgres", "db:5432"]
    assert "--proxy" in testssl.build_args("web", 443, None, "/o.json", "h:1")
    assert testssl.split_endpoint("db.example:5432/postgres") == ("db.example", 5432, "postgres")


# --------------------------------------------------------------------------- auth manager
async def _login_server():
    state = {"csrf": "tok123"}

    async def handle(r, w):
        head = (await r.readuntil(b"\r\n\r\n")).decode()
        line = head.split("\r\n")[0]
        hdrs = {k.lower(): v for k, _, v in (h.partition(": ") for h in head.split("\r\n")[1:] if ": " in h)}
        body = b""
        n = int(hdrs.get("content-length", 0))
        if n:
            body = await r.readexactly(n)
        resp = ("404 Not Found", {}, "nope")
        if line.startswith("GET /login"):
            resp = ("200 OK", {"Set-Cookie": "sid=anon"},
                    f"<form><input type='hidden' name='_csrf_token' value='{state['csrf']}'></form>")
        elif line.startswith("POST /login"):
            ok = b"_password=pw" in body and f"_csrf_token={state['csrf']}".encode() in body
            resp = ("302 Found", {"Set-Cookie": "sid=session-secret-99", "Location": "/account"}, "") if ok \
                else ("401 Unauthorized", {}, "no")
        elif line.startswith("GET /account"):
            ok = "sid=session-secret-99" in hdrs.get("cookie", "")
            resp = ("200 OK", {}, "<a href='/logout'>logout</a>") if ok else ("302 Found", {"Location": "/login"}, "")
        elif line.startswith("POST /api/login"):
            resp = ("200 OK", {"Content-Type": "application/json"}, '{"access_token": "jwt-abcdef-123"}')
        elif line.startswith("GET /api/me"):
            ok = hdrs.get("authorization") == "Bearer jwt-abcdef-123"
            resp = ("200 OK", {}, "{}") if ok else ("401 Unauthorized", {}, "")
        status, h, b = resp
        extra = "".join(f"{k}: {v}\r\n" for k, v in h.items())
        w.write(f"HTTP/1.1 {status}\r\n{extra}Content-Length: {len(b)}\r\nConnection: close\r\n\r\n{b}".encode())
        await w.drain()
        w.close()

    srv = await asyncio.start_server(handle, "127.0.0.1", 0)
    return srv, srv.sockets[0].getsockname()[1]


def test_form_login_with_csrf_success_and_failure():
    async def main():
        srv, port = await _login_server()
        base = f"http://127.0.0.1:{port}"
        good = WebConfig(base_url=base, auth=AuthConfig(type="form_login", login_url="/login", username="u", password="pw",
                                                        csrf_field="_csrf_token", verify_path="/account",
                                                        logged_in_indicator="/logout"))
        bad = good.model_copy(deep=True)
        bad.auth.password = "wrong"
        missing_csrf = good.model_copy(deep=True)
        missing_csrf.auth.csrf_field = "nonexistent"
        out = [await authenticate(w, None) for w in (good, bad, missing_csrf)]
        srv.close()
        return out
    ok, bad, nocsrf = asyncio.run(main())
    assert ok.ok and ok.authenticated and ok.cookies["sid"] == "session-secret-99"
    assert "session-secret-99" in ok.secret_values()
    assert not bad.ok and "401" in bad.detail
    assert not nocsrf.ok and "CSRF" in nocsrf.detail


def test_json_login_token_and_static_bearer():
    async def main():
        srv, port = await _login_server()
        base = f"http://127.0.0.1:{port}"
        jl = WebConfig(base_url=base, auth=AuthConfig(type="json_login", login_url="/api/login", username="u", password="p",
                                                      username_field="username", password_field="password",
                                                      verify_path="/api/me"))
        sb = WebConfig(base_url=base, auth=AuthConfig(type="bearer_static", token="jwt-abcdef-123", verify_path="/api/me"))
        sb_bad = WebConfig(base_url=base, auth=AuthConfig(type="bearer_static", token="wrong", verify_path="/api/me"))
        res = [await authenticate(w, None) for w in (jl, sb, sb_bad)]
        srv.close()
        return res
    jl, sb, bad = asyncio.run(main())
    assert jl.ok and jl.headers["Authorization"] == "Bearer jwt-abcdef-123"
    assert sb.ok and not bad.ok


def test_auth_none_and_unreachable():
    assert asyncio.run(authenticate(WebConfig(base_url="http://x"), None)).authenticated is False
    r = asyncio.run(authenticate(WebConfig(base_url="http://127.0.0.1:1", auth=AuthConfig(
        type="bearer_static", token="t", verify_path="/")), None))
    assert not r.ok and "failed" in r.detail


def test_testssl_parse_real_output():
    raw = json.loads((RAW / "testssl_lab.json").read_text())
    entries = raw if isinstance(raw, list) else raw["scanResult"]
    fs = testssl.parse(entries, "localhost", 8443, None, False, "lab", "r1", "3.2.4")
    assert fs and all(f.category == "tls" and f.location.port == 8443 for f in fs)
    assert any(f.severity in ("high", "critical") for f in fs)             # self-signed lab cert
    assert len({f.fingerprint for f in fs}) == len(fs)
