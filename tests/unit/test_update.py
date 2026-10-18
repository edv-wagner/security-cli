from secaudit.cli.commands.update import _row, is_newer, parse_brew_outdated


def test_is_newer_compares_numerically():
    assert is_newer("1.10.0", "1.9.9")
    assert not is_newer("3.2.4", "3.2.4")
    assert not is_newer("3.2", "3.2.1")


def test_parse_brew_outdated():
    raw = '{"formulae":[{"name":"semgrep","current_version":"1.180.0"}],"casks":[]}'
    assert parse_brew_outdated(raw) == {"semgrep": "1.180.0"}
    assert parse_brew_outdated("not json") == {}


def test_row_states():
    assert _row("x", "1.0.0", "1.1.0", "a").state == "outdated"
    assert _row("x", "1.1.0", "1.1.0", "a").state == "current"
    assert _row("x", "1.0.0", None, "a").state == "unknown"
    assert _row("x", None, "1.0.0", "a").state == "missing"
