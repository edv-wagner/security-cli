"""docker run argv construction: labelled, read-only mounts, cleanup on abort."""

from __future__ import annotations

import uuid
from pathlib import Path

from secaudit.logging import Output
from secaudit.runner.process import RunnerState, run

LABEL = "secaudit.run"


def build_docker_argv(
    image: str, cmd: list[str], *, run_id: str,
    ro_mounts: dict[Path, str] | None = None, rw_mounts: dict[Path, str] | None = None,
    network: str = "bridge", add_host_gateway: bool = False,
) -> tuple[list[str], str]:
    """Return (argv, container_name). Mounts are host->container; repos should be read-only."""
    name = f"secaudit-{run_id}-{uuid.uuid4().hex[:6]}"
    argv = ["docker", "run", "--rm", "--name", name, "--label", f"{LABEL}={run_id}",
            "--network", network, "--cap-drop", "ALL", "--security-opt", "no-new-privileges"]
    if add_host_gateway:
        argv += ["--add-host", "host.docker.internal:host-gateway"]
    for host, ctr in (ro_mounts or {}).items():
        argv += ["-v", f"{host.resolve()}:{ctr}:ro"]
    for host, ctr in (rw_mounts or {}).items():
        argv += ["-v", f"{host.resolve()}:{ctr}"]
    return [*argv, image, *cmd], name


async def kill_run_containers(run_id: str, out: Output) -> None:
    r = await run(["docker", "ps", "-q", "--filter", f"label={LABEL}={run_id}"], out=out, timeout_s=15)
    ids = r.stdout.split()
    if ids:
        await run(["docker", "kill", *ids], out=out, timeout_s=30)




async def kill_all_secaudit_containers(out: Output) -> None:
    """After Ctrl-C: stop every container this tool started (label secaudit.run), whatever the run id."""
    r = await run(["docker", "ps", "-q", "--filter", LABEL], out=out, timeout_s=15)
    ids = r.stdout.split()
    if ids:
        await run(["docker", "kill", *ids], out=out, timeout_s=30)

__all__ = ["RunnerState", "build_docker_argv", "kill_all_secaudit_containers", "kill_run_containers"]
