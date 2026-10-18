import asyncio
from datetime import date, timedelta

import pytest

from secaudit.config.models import ScopeConfig, ScopeEntry, TargetConfig
from secaudit.scope.gates import confirm_active, evaluate_gates
from secaudit.scope.guard import ScopeGuard

E = ScopeEntry


def guard(allow=None, deny=None, resolver=None):
    cfg = ScopeConfig(allow=allow or [E(host="localhost"), E(host="127.0.0.1"),
                                      E(host="*.staging.example.com", ports=[443]),
                                      E(cidr="10.20.0.0/24")],
                      deny=deny or [E(host="shop.staging.example.com")])
    if resolver:
        return ScopeGuard(cfg, resolver)
    return ScopeGuard(cfg)


@pytest.mark.parametrize("url", [
    "http://localhost:8000/x", "http://LOCALHOST./", "https://api.staging.example.com/",
    "http://127.0.0.1/", "http://10.20.0.7:8080/", "http://[::ffff:127.0.0.1]/",
    "http://2130706433/", "http://0x7f.1/", "http://0177.0.0.1/", "http://127.1/",
])
def test_allowed(url):
    d = guard().check_url(url)
    assert d.allowed, d.reason


@pytest.mark.parametrize("url", [
    "https://evil.com/", "https://staging.example.com/",             # wildcard excludes apex
    "https://api.staging.example.com:8443/",                          # port restricted
    "https://shop.staging.example.com/",                              # deny wins over wildcard
    "http://localhost@evil.com/", "http://evil.com#@localhost/",     # userinfo / fragment trick
    "http://evil.com\\@localhost/", "ftp://localhost/", "http://169.254.169.254/latest/meta-data/",
    "http://[fe80::1]/", "http://0.0.0.0/", "http://10.20.1.5/", "http:///nohost",
    "http://localhost.evil.com/", "http://notlocalhost/", "http://[::ffff:169.254.169.254]/",
    "http://2852039166/",                                              # decimal 169.254.169.254
])
def test_blocked(url):
    assert not guard().check_url(url).allowed


def test_builtin_deny_beats_allow_cidr():
    g = guard(allow=[E(cidr="169.254.0.0/16")], deny=[])
    assert not g.check_url("http://169.254.169.254/").allowed


def test_endpoint():
    g = guard()
    assert g.check_endpoint("api.staging.example.com:443/postgres").allowed
    assert not g.check_endpoint("api.staging.example.com:5432").allowed
    assert not g.check_endpoint("nonsense").allowed


def test_dns_rebinding_blocked():
    async def rebind(_h): return ["169.254.169.254"]
    d = asyncio.run(guard(resolver=rebind).resolve_and_check("localhost", 80))
    assert not d.allowed and "blocked" in d.reason


def test_dns_denied_cidr_and_ok():
    async def bad(_h): return ["10.20.0.9"]
    g = guard(deny=[E(cidr="10.20.0.0/24")], resolver=bad)
    assert not asyncio.run(g.resolve_and_check("localhost", 80)).allowed
    async def good(_h): return ["127.0.0.1"]
    assert asyncio.run(guard(resolver=good).resolve_and_check("localhost", 80)).allowed


def mk_target(**kw):
    base = dict(id="shop", name="Shop", environment="staging",
                authorization={"statement": "mine", "valid_until": date.today() + timedelta(days=5)},
                web={"base_url": "https://api.staging.example.com"})
    base.update(kw)
    return TargetConfig.model_validate(base)


def test_gate_ok_and_expired():
    assert evaluate_gates(mk_target(), guard(), "passive").ok
    t = mk_target(authorization={"statement": "mine", "valid_until": date.today() - timedelta(days=1)})
    r = evaluate_gates(t, guard(), "passive")
    assert not r.ok and "expired" in r.reasons[0]


def test_gate_one_bad_address_rejects_target():
    t = mk_target(tls={"endpoints": ["evil.com:443"]})
    r = evaluate_gates(t, guard(), "passive")
    assert not r.ok and any("tls.endpoints[0]" in x for x in r.reasons)


def test_gate_login_url_checked():
    t = mk_target(web={"base_url": "https://api.staging.example.com",
                       "auth": {"type": "form_login", "login_url": "https://evil.com/login",
                                "username": "u", "password": "p"}})
    assert not evaluate_gates(t, guard(), "passive").ok


def test_gate_production_rules():
    t = mk_target(environment="production")
    assert not evaluate_gates(t, guard(), "passive").ok
    t2 = mk_target(environment="production", allow_production_passive=True)
    assert evaluate_gates(t2, guard(), "passive").ok
    assert not evaluate_gates(t2, guard(), "active").ok


def test_active_double_gate():
    assert not evaluate_gates(mk_target(), guard(), "active").ok
    r = evaluate_gates(mk_target(allow_active=True), guard(), "active")
    assert r.ok and r.needs_confirmation
    assert confirm_active(mk_target(), "shop") and not confirm_active(mk_target(), "yes")
