"""Async subprocess runner: timeout, process-group kill, output cap, env scrubbing, masked logging."""

from __future__ import annotations

import asyncio
import contextlib
import os
import signal
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from secaudit.logging import Output, Verbosity
from secaudit.masking import mask, mask_argv

# Only these variables are passed through to scanners; everything else (API keys etc.) is dropped.
_ENV_ALLOW = {"PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "USER", "SHELL", "TERM",
              "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "SSL_CERT_FILE", "DOCKER_HOST"}
MAX_OUTPUT_BYTES = 20 * 1024 * 1024


@dataclass
class ProcResult:
    argv: list[str]
    returncode: int | None
    stdout: str = ""
    stderr: str = ""
    duration_s: float = 0.0
    timed_out: bool = False
    truncated: bool = False
    idle_stopped: bool = False
    error: str | None = None

    @property
    def ok(self) -> bool:
        return (self.returncode == 0 or self.idle_stopped) and not self.timed_out and self.error is None


@dataclass
class RunnerState:
    """Tracks live process groups so Ctrl-C can kill everything."""
    pgids: set[int] = field(default_factory=set)
    docker_labels: set[str] = field(default_factory=set)

    def kill_all(self) -> None:
        for pgid in list(self.pgids):
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(pgid, signal.SIGKILL)
        self.pgids.clear()


def scrubbed_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k in _ENV_ALLOW}
    env.update(extra or {})
    return env


async def _drain(stream: asyncio.StreamReader | None, limit: int, on_line: Callable[[str], None] | None = None) -> tuple[bytes, bool]:
    buf = bytearray()
    truncated = False
    if stream is None:
        return b"", False
    while chunk := await stream.readline():
        if on_line:
            on_line(chunk.decode("utf-8", "replace").rstrip("\n"))
        if len(buf) < limit:
            buf += chunk
        else:
            truncated = True
    return bytes(buf), truncated


async def run(
    argv: list[str],
    *,
    out: Output,
    timeout_s: int,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    state: RunnerState | None = None,
    stream_stderr: bool = False,
    ok_codes: tuple[int, ...] = (0,),
    secrets: tuple[str, ...] = (),
    activity: Callable[[], int] | None = None,
    idle_s: int = 0,
) -> ProcResult:
    """Run a command. Never raises for tool failures; returns ProcResult."""
    shown = mask_argv(argv)
    for s in secrets:
        shown = shown.replace(s, "***")
    out.verbose(f"$ {shown}")
    out.audit("exec", argv=shown, cwd=str(cwd) if cwd else None, timeout_s=timeout_s)
    loop = asyncio.get_running_loop()
    start = loop.time()
    try:
        proc = await asyncio.create_subprocess_exec(
            *argv, cwd=cwd, env=scrubbed_env(env),
            stdin=asyncio.subprocess.DEVNULL,   # tools like nuclei read targets from an inherited stdin and hang
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )
    except (FileNotFoundError, PermissionError) as e:
        return ProcResult(argv, None, error=f"cannot start: {e}")
    pgid = proc.pid
    if state:
        state.pgids.add(pgid)

    tool = Path(argv[0]).name if argv[0] != "docker" else "docker"
    live = out.has_sinks or out.verbosity >= Verbosity.VERBOSE or stream_stderr and out.verbosity >= Verbosity.DEBUG

    def on_line(line: str) -> None:
        if line.strip():
            out.verbose(f"[{tool}] {mask(line)}")

    timed_out = False
    idle_stopped = False

    async def watchdog(probe: Callable[[], int]) -> None:
        """Kill the tool when external activity (e.g. proxy traffic) stops for idle_s seconds.
        Some scanners (nuclei) finish their work and then stall forever on shutdown."""
        nonlocal idle_stopped
        last, last_t = probe(), loop.time()
        while True:
            await asyncio.sleep(2)
            cur = probe()
            if cur != last:
                last, last_t = cur, loop.time()
            elif loop.time() - last_t >= idle_s:
                idle_stopped = True
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    os.killpg(pgid, signal.SIGKILL)
                return

    wd = asyncio.create_task(watchdog(activity)) if activity and idle_s else None
    try:
        (so, t1), (se, t2) = await asyncio.wait_for(
            asyncio.gather(_drain(proc.stdout, MAX_OUTPUT_BYTES, on_line if live else None),
                           _drain(proc.stderr, MAX_OUTPUT_BYTES, on_line if live else None)),
            timeout=timeout_s)
        await proc.wait()
    except TimeoutError:
        timed_out = True
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(pgid, signal.SIGKILL)
        await proc.wait()
        so, se, t1, t2 = b"", b"", False, False
    except asyncio.CancelledError:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(pgid, signal.SIGKILL)
        raise
    finally:
        if wd:
            wd.cancel()
        if state:
            state.pgids.discard(pgid)
    dur = loop.time() - start
    rc = proc.returncode
    res = ProcResult(argv, rc, so.decode("utf-8", "replace"), se.decode("utf-8", "replace"),
                     dur, timed_out, t1 or t2)
    res.idle_stopped = idle_stopped
    if timed_out:
        res.error = f"timeout after {timeout_s}s"
    elif idle_stopped:
        res.error = None            # intentional stop, not a tool failure
    elif rc not in ok_codes:
        res.error = f"exit code {rc}"
    out.audit("exec_done", argv=shown, rc=rc, duration_s=round(dur, 2), timed_out=timed_out,
              stderr_tail=res.stderr[-500:])
    return res
