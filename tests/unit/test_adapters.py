import json
from pathlib import Path

from secaudit.findings import fingerprint
from secaudit.scanners import gitleaks, semgrep, trivy

FX = Path(__file__).parent.parent / "fixtures"
RAW = FX / "raw"
APP = FX / "sample_app"
KEY = b"k" * 32
SECRET = "sk_live_4eC39HqLyjWDarjtT1zdp7dc"


def test_semgrep_parse():
    fs = semgrep.parse(json.loads((RAW / "semgrep.json").read_text()), APP, "shop", "r1", "1.179.0")
    assert len(fs) == 1
    f = fs[0]
    assert f.category == "sast" and f.severity == "high" and "CWE-89" in f.cwe
    assert f.location.path == "src/OrderRepository.php" and f.location.start_line == 9
    assert "_GET" in (f.location.snippet or "") and f.fingerprint.startswith("v1:")
    assert f.confidence == "medium" and f.sources[0].tool_version == "1.179.0"


def test_semgrep_fingerprint_stable_when_line_moves(tmp_path):
    data = json.loads((RAW / "semgrep.json").read_text())
    base = semgrep.parse(data, APP)[0].fingerprint
    src = (APP / "src/OrderRepository.php").read_text()
    moved = tmp_path / "src"
    moved.mkdir()
    (moved / "OrderRepository.php").write_text("<?php\n// c1\n// c2\n" + src.split("<?php\n", 1)[1])
    data["results"][0]["start"]["line"] += 2
    data["results"][0]["end"]["line"] += 2
    assert semgrep.parse(data, tmp_path)[0].fingerprint == base


def test_semgrep_argv():
    argv = semgrep.build_argv(["p/php"], ["vendor/"], Path("/x/out.json"))
    assert "--metrics=off" in argv and argv[argv.index("--exclude") + 1] == "vendor" and argv[-1] == "."


def test_gitleaks_parse_never_contains_secret():
    leaks = json.loads((RAW / "gitleaks.json").read_text())
    fs = gitleaks.parse(leaks, KEY, "dir", "shop", "r1")
    assert len(fs) == 1 and fs[0].category == "secret" and fs[0].severity == "critical"
    assert SECRET not in fs[0].model_dump_json()
    assert fs[0].fingerprint != gitleaks.parse(leaks, b"other" * 8, "dir")[0].fingerprint  # HMAC keyed


def test_gitleaks_history_has_commit_and_tag():
    leaks = json.loads((RAW / "gitleaks_git.json").read_text())
    f = gitleaks.parse(leaks, KEY, "git")[0]
    assert f.location.commit and "history" in f.tags and SECRET not in f.model_dump_json()


def test_gitleaks_config_allowlists_excludes():
    cfg = gitleaks.build_config(["vendor/", "node_modules/"])
    assert "useDefault = true" in cfg and "vendor" in cfg and "node_modules" in cfg


def test_trivy_fs_parse():
    fs = trivy.parse(json.loads((RAW / "trivy_fs.json").read_text()), None, "shop", "r1", "0.75.0")
    deps = [f for f in fs if f.category == "dependency"]
    iac = [f for f in fs if f.category == "iac"]
    assert deps and iac
    twig = next(f for f in deps if f.location.package == "twig/twig")
    assert twig.location.manifest_path == "composer.lock" and twig.location.fixed_versions
    assert twig.vuln_ids and twig.severity in ("low", "medium", "high", "critical")
    assert all(f.status == "open" for f in fs)
    root = next(f for f in iac if f.sources[0].rule_id == "DS-0002")
    assert root.location.path == "Dockerfile" and root.location.start_line == 2 and "USER root" in root.location.snippet


def test_trivy_image_mode_uses_container_category():
    fs = trivy.parse(json.loads((RAW / "trivy_fs.json").read_text()), "shop-php:latest")
    assert all(f.category in ("container", "iac") for f in fs)
    assert fs[0].fingerprint == fingerprint.container("shop-php:latest", fs[0].location.package,
                                                      fs[0].location.installed_version, fs[0].vuln_ids[0])


def test_gitleaks_scans_relative_root():
    argv = gitleaks.build_argv("dir", Path("/x/r.json"), Path("/x/c.toml"))
    assert argv[:3] == ["gitleaks", "dir", "."]          # regression: absolute paths broke 'var/' excludes


def test_tools_get_their_own_verbose_flags():
    from secaudit.scanners import nuclei, trivy
    assert "--quiet" in semgrep.build_argv([], [], Path("o"))
    assert "--verbose" in semgrep.build_argv([], [], Path("o"), 1) and "--debug" in semgrep.build_argv([], [], Path("o"), 2)
    assert "--quiet" in trivy.build_argv_fs(Path("r"), [], Path("o")) and "--quiet" not in trivy.build_argv_fs(Path("r"), [], Path("o"), 1)
    assert gitleaks.build_argv("dir", Path("r"), Path("c"), 1)[-1] == "info"
    n = nuclei.build_argv("http://x", Path("o"), 5, ["high"], [], [], "http://p", None, 1)
    assert "-silent" not in n and "-v" in n and "-debug" not in n            # -debug would dump raw responses
    assert "-silent" in nuclei.build_argv("http://x", Path("o"), 5, ["high"], [], [], "http://p", None, 0)
