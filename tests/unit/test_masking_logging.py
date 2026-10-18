import json

import pytest

from secaudit.logging import Output, Verbosity, resolve_verbosity
from secaudit.masking import mask, mask_argv


@pytest.mark.parametrize("raw,leak", [
    ("Authorization: Bearer abcdef123456", "abcdef123456"),
    ("Cookie: session=topsecretvalue", "topsecretvalue"),
    ("password=hunter2hunter2", "hunter2hunter2"),
    ("export ANTHROPIC=sk-ant-api03-ABCDEFGHIJKL", "ABCDEFGHIJKL"),
    ("key AKIAABCDEFGHIJKLMNOP end", "AKIAABCDEFGHIJKLMNOP"),
    ("-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----", "MIIabc"),
])
def test_mask_hides_secret(raw, leak):
    assert leak not in mask(raw)


def test_mask_argv_flag_value():
    assert "s3cr3tvalue" not in mask_argv(["tool", "--token", "s3cr3tvalue"])


def test_mask_extra_secret():
    assert "myPass99" not in mask("login with myPass99 ok", ("myPass99",))


def test_verbosity_levels(monkeypatch):
    monkeypatch.delenv("SECAUDIT_VERBOSITY", raising=False)
    assert resolve_verbosity(True, 0) is Verbosity.QUIET
    assert resolve_verbosity(False, 1) is Verbosity.VERBOSE
    assert resolve_verbosity(False, 2) is Verbosity.DEBUG
    assert resolve_verbosity(False, 0) is Verbosity.NORMAL
    monkeypatch.setenv("SECAUDIT_VERBOSITY", "debug")
    assert resolve_verbosity(False, 0) is Verbosity.DEBUG
    with pytest.raises(ValueError):
        resolve_verbosity(True, 1)


def test_audit_log_always_full_and_masked(tmp_path, capsys):
    out = Output(Verbosity.QUIET)
    out.attach_audit_log(tmp_path / "audit.log.jsonl")
    out.audit("cmd", argv="tool password=hunter2hunter2")
    out.verbose("hidden at quiet")
    rec = json.loads((tmp_path / "audit.log.jsonl").read_text())
    assert "hunter2hunter2" not in json.dumps(rec)
    assert "hidden" not in capsys.readouterr().out
    assert oct((tmp_path / "audit.log.jsonl").stat().st_mode & 0o777) == "0o600"


def test_mask_json_style_values():
    out = mask('{"auth": {"token": "supersecrettoken123", "password": "pw-value-1"}, "x": 1}')
    assert "supersecrettoken123" not in out and "pw-value-1" not in out and '"x": 1' in out
