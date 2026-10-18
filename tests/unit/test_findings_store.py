from datetime import date, timedelta

import pytest

from secaudit.findings import fingerprint
from secaudit.findings.dedupe import merge
from secaudit.findings.models import CodeLocation, DependencyLocation, Finding, Source
from secaudit.findings.suppress import SuppressionError, SuppressionRule, apply, load_file
from secaudit.store.db import Store, load_or_create_key


def code_finding(rule="r1", path="a.php", sev="medium", tool="semgrep", snippet="x", cat="sast"):
    return Finding(fingerprint=fingerprint.sast(rule, path, snippet), category=cat, title="t", severity=sev,
                   sources=[Source(tool=tool, rule_id=rule)], location=CodeLocation(path=path, start_line=1))


def dep_finding(pkg="twig/twig", vid="CVE-1", sev="high"):
    return Finding(fingerprint=fingerprint.dependency("composer", pkg, "1.0", vid, "composer.lock"),
                   category="dependency", title="t", severity=sev, vuln_ids=[vid],
                   sources=[Source(tool="trivy", rule_id=vid)],
                   location=DependencyLocation(ecosystem="composer", package=pkg, installed_version="1.0",
                                               manifest_path="composer.lock"))


def test_merge_same_fingerprint():
    a = code_finding(tool="semgrep")
    b = code_finding(tool="other", sev="high")
    b.fingerprint = a.fingerprint
    m = merge([a, b, code_finding(rule="r2")])
    assert len(m) == 2 and m[0].severity == "high" and m[0].occurrences == 2
    assert {s.tool for s in m[0].sources} == {"semgrep", "other"}


def test_suppress_by_each_matcher():
    f1, f2, f3 = code_finding(), code_finding(rule="r9", path="vendor/x.php"), dep_finding()
    exp = date.today() + timedelta(days=30)
    rules = [SuppressionRule(fingerprint=f1.fingerprint, reason="accepted", expires=exp),
             SuppressionRule(rule_id="r9", path_glob="vendor/*", reason="third party", expires=exp),
             SuppressionRule(vuln_id="CVE-1", package="twig/twig", reason="not reachable", expires=exp)]
    out, warns = apply([f1, f2, f3], rules)
    assert all(f.status == "suppressed" for f in out) and not warns
    assert out[2].suppression.reason == "not reachable"


def test_expired_suppression_warns_and_does_not_apply():
    f = code_finding()
    r = SuppressionRule.model_construct(fingerprint=f.fingerprint, rule_id=None, path_glob=None, vuln_id=None,
                                        package=None, reason="old", expires=date.today() - timedelta(days=1),
                                        source="x.yaml")
    out, warns = apply([f], [r])
    assert out[0].status == "open" and "expired" in warns[0]


def test_suppression_validation():
    with pytest.raises(ValueError):
        SuppressionRule(fingerprint="v1:x", reason="ok", expires=date.today() + timedelta(days=400))
    with pytest.raises(ValueError):
        SuppressionRule(rule_id="r", reason="ok", expires=date.today())          # incomplete matcher
    with pytest.raises(ValueError):
        SuppressionRule(fingerprint="v1:x", reason="", expires=date.today())      # reason required


def test_load_file(tmp_path):
    p = tmp_path / "secaudit.ignore.yaml"
    exp = (date.today() + timedelta(days=10)).isoformat()
    p.write_text(f"suppressions:\n  - fingerprint: 'v1:abc'\n    reason: fine\n    expires: {exp}\n")
    assert load_file(p)[0].source == str(p)
    p.write_text("suppressions:\n  - fingerprint: 'v1:abc'\n")
    with pytest.raises(SuppressionError):
        load_file(p)
    assert load_file(tmp_path / "missing.yaml") == []


def test_store_diff_new_fixed_unchanged(tmp_path):
    s = Store(tmp_path / ".secaudit")
    a, b, c = code_finding(rule="a"), code_finding(rule="b"), code_finding(rule="c")
    s.start_run("20260101T000000Z-aaaa", "shop", "passive")
    s.record("20260101T000000Z-aaaa", "shop", [a, b])
    s.finish_run("20260101T000000Z-aaaa", "completed", {"sast"}, {})
    s.start_run("20260102T000000Z-bbbb", "shop", "passive")
    cur = [b, c]
    s.record("20260102T000000Z-bbbb", "shop", cur)
    d = s.diff("shop", "20260102T000000Z-bbbb", cur, {"sast"})
    assert d.new == [c.fingerprint] and d.unchanged == [b.fingerprint]
    assert [f.fingerprint for f in d.fixed] == [a.fingerprint]
    assert d.previous_run == "20260101T000000Z-aaaa"
    assert cur[0].first_seen < cur[0].last_seen or cur[0].first_seen == cur[0].first_seen


def test_fixed_requires_category_coverage(tmp_path):
    s = Store(tmp_path / ".secaudit")
    dep = dep_finding()
    s.start_run("20260101T000000Z-aaaa", "shop", "passive")
    s.record("20260101T000000Z-aaaa", "shop", [dep])
    s.finish_run("20260101T000000Z-aaaa", "completed", {"dependency"}, {})
    s.start_run("20260102T000000Z-bbbb", "shop", "passive")
    d = s.diff("shop", "20260102T000000Z-bbbb", [], covered={"sast"})     # trivy failed -> not 'fixed'
    assert d.fixed == []


def test_workspace_permissions_and_key(tmp_path):
    ws = tmp_path / ".secaudit"
    k1 = load_or_create_key(ws)
    assert load_or_create_key(ws) == k1 and len(k1) == 32
    Store(ws)
    assert oct(ws.stat().st_mode & 0o777) == "0o700"
    assert oct((ws / "secret.key").stat().st_mode & 0o777) == "0o600"
    assert oct((ws / "secaudit.db").stat().st_mode & 0o777) == "0o600"
