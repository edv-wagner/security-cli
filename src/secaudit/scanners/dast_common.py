from __future__ import annotations

from pathlib import Path
from urllib.parse import urlsplit

from secaudit.runner.docker import build_docker_argv
from secaudit.scanners.base import ScanContext


def hostport(url: str) -> tuple[str, int]:
    p = urlsplit(url)
    return p.hostname or "", p.port or (443 if p.scheme == "https" else 80)


def docker_image(ctx: ScanContext, key: str) -> str:
    return ctx.cfg.tools.images[key]


def docker_argv(ctx: ScanContext, key: str, cmd: list[str], work: Path, mount_at: str) -> tuple[list[str], str]:
    work.mkdir(parents=True, exist_ok=True)
    work.chmod(0o777)   # container user differs from host user; dir is inside the 0700 run dir
    return build_docker_argv(docker_image(ctx, key), cmd, run_id=ctx.run_id, rw_mounts={work: mount_at},
                             add_host_gateway=True)
