import asyncio
import sys

from secaudit.config.models import ToolsConfig
from secaudit.logging import Output
from secaudit.runner.docker import build_docker_argv
from secaudit.runner.process import run, scrubbed_env
from secaudit.runner.tooling import REGISTRY, pick_mode


def test_ok_and_output():
    r = asyncio.run(run([sys.executable, "-c", "print('hi')"], out=Output(), timeout_s=10))
    assert r.ok and r.stdout.strip() == "hi"


def test_nonzero_and_ok_codes():
    argv = [sys.executable, "-c", "import sys; sys.exit(1)"]
    assert not asyncio.run(run(argv, out=Output(), timeout_s=10)).ok
    assert asyncio.run(run(argv, out=Output(), timeout_s=10, ok_codes=(0, 1))).error is None


def test_timeout_kills_group():
    code = "import subprocess,time; subprocess.Popen(['sleep','60']); time.sleep(60)"
    r = asyncio.run(run([sys.executable, "-c", code], out=Output(), timeout_s=1))
    assert r.timed_out and r.duration_s < 10


def test_missing_binary():
    r = asyncio.run(run(["definitely-not-a-binary"], out=Output(), timeout_s=5))
    assert r.error and "cannot start" in r.error


def test_env_scrubbed(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-xxxxxxxxxxxx")
    assert "ANTHROPIC_API_KEY" not in scrubbed_env()
    r = asyncio.run(run([sys.executable, "-c", "import os;print(os.environ.get('ANTHROPIC_API_KEY'))"],
                        out=Output(), timeout_s=10))
    assert r.stdout.strip() == "None"


def test_pick_mode():
    cfg = ToolsConfig()
    assert pick_mode(REGISTRY["zap"], cfg, False, True) == "docker"
    assert pick_mode(REGISTRY["zap"], cfg, True, True) == "native"
    assert pick_mode(REGISTRY["semgrep"], cfg, False, True) == "missing"
    assert pick_mode(REGISTRY["zap"], ToolsConfig(prefer="docker"), True, True) == "docker"


def test_docker_argv_hardening(tmp_path):
    argv, name = build_docker_argv("img:1", ["x"], run_id="r1", ro_mounts={tmp_path: "/src"})
    s = " ".join(argv)
    assert "--cap-drop ALL" in s and f"{tmp_path.resolve()}:/src:ro" in s and "secaudit.run=r1" in s
    assert name.startswith("secaudit-r1-")


def test_parse_version_ignores_noise():
    from secaudit.runner.tooling import parse_version
    noisy = "WARNING: sonic only supports go1.17~1.26\n[\x1b[34mINF\x1b[0m] Nuclei Engine Version: v3.11.1"
    assert parse_version(noisy) == "3.11.1"
    assert parse_version("semgrep 1.179.0") == "1.179.0"
    assert parse_version("testssl 3.2") == "3.2"


def test_stdin_is_not_inherited():
    """Regression: nuclei hung forever reading targets from an inherited, open stdin."""
    r = asyncio.run(run([sys.executable, "-c", "import sys; print(repr(sys.stdin.read()))"], out=Output(), timeout_s=10))
    assert r.ok and r.stdout.strip() == "''" and not r.timed_out


def test_idle_watchdog_stops_stalled_tool_and_counts_as_ok():
    """Tool 'finishes' then stalls; no external activity -> watchdog kills it, result is not a failure."""
    r = asyncio.run(run([sys.executable, "-c", "import time; print('done', flush=True); time.sleep(60)"],
                        out=Output(), timeout_s=30, activity=lambda: 0, idle_s=3))
    assert r.idle_stopped and r.ok and r.duration_s < 20


def test_idle_watchdog_lets_active_tool_run():
    counter = {"n": 0}

    def act():
        counter["n"] += 1          # always changing = always active
        return counter["n"]
    r = asyncio.run(run([sys.executable, "-c", "import time; time.sleep(6)"], out=Output(), timeout_s=30,
                        activity=act, idle_s=3))
    assert not r.idle_stopped and r.ok


def test_tool_output_is_streamed_at_dash_v(capsys):
    from secaudit.logging import Verbosity
    code = "import sys; print('to-stdout'); print('to-stderr', file=sys.stderr)"
    asyncio.run(run([sys.executable, "-c", code], out=Output(Verbosity.VERBOSE), timeout_s=10))
    shown = capsys.readouterr().out
    assert "to-stdout" in shown and "to-stderr" in shown
    asyncio.run(run([sys.executable, "-c", code], out=Output(Verbosity.NORMAL), timeout_s=10))
    assert "to-stdout" not in capsys.readouterr().out
