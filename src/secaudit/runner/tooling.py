"""Tool registry: native-vs-docker detection and version probing."""

from __future__ import annotations

import re
import shutil
from dataclasses import dataclass
from typing import Literal

from secaudit.config.models import ToolsConfig
from secaudit.logging import Output
from secaudit.runner.process import run

Mode = Literal["native", "docker", "missing"]
# Versions of the digest-pinned default images (update together with the digests in config/models.py)
PINNED_VERSIONS = {"zap": "2.17.0", "testssl": "3.2.4"}


@dataclass(frozen=True)
class ToolSpec:
    name: str
    binary: str
    version_args: tuple[str, ...]
    docker_image_key: str | None = None   # key in tools.images; None = native only
    required: bool = True                  # False = optional adapter (grype)
    install_hint: str = ""


REGISTRY: dict[str, ToolSpec] = {s.name: s for s in [
    ToolSpec("semgrep", "semgrep", ("--version",), install_hint="brew install semgrep"),
    ToolSpec("gitleaks", "gitleaks", ("version",), install_hint="brew install gitleaks"),
    ToolSpec("trivy", "trivy", ("--version",), install_hint="brew install trivy"),
    ToolSpec("grype", "grype", ("version",), required=False, install_hint="brew install grype"),
    ToolSpec("nuclei", "nuclei", ("-version",), install_hint="brew install nuclei"),
    ToolSpec("testssl", "testssl.sh", ("--version",), docker_image_key="testssl",
             install_hint="brew install testssl (or use Docker image)"),
    ToolSpec("zap", "zap.sh", ("-version",), docker_image_key="zap",
             install_hint="brew install --cask zap (or use Docker image)"),
]}


@dataclass
class ToolStatus:
    name: str
    mode: Mode
    version: str | None
    image: str | None
    note: str
    required: bool


_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_VER3 = re.compile(r"(?<![\w.])v?(\d+\.\d+\.\d+)")
_VER2 = re.compile(r"(?<![\w.])v?(\d+\.\d+)(?![\w.])")


def parse_version(text: str) -> str | None:
    """First 3-part version in the text (skips noise like 'go1.17'); 2-part as fallback."""
    text = _ANSI.sub("", text)
    m = _VER3.search(text) or _VER2.search(text)
    return m.group(1) if m else None


def docker_available() -> bool:
    return shutil.which("docker") is not None


async def docker_running(out: Output) -> bool:
    if not docker_available():
        return False
    r = await run(["docker", "info", "--format", "{{.ServerVersion}}"], out=out, timeout_s=15)
    return r.ok


def pick_mode(spec: ToolSpec, cfg: ToolsConfig, have_native: bool, have_docker: bool) -> Mode:
    can_docker = spec.docker_image_key is not None and have_docker
    if cfg.prefer == "docker" and can_docker:
        return "docker"
    if have_native:
        return "native"
    return "docker" if can_docker else "missing"


async def probe(spec: ToolSpec, cfg: ToolsConfig, out: Output, docker_ok: bool) -> ToolStatus:
    native = shutil.which(spec.binary)
    mode = pick_mode(spec, cfg, native is not None, docker_ok)
    image = cfg.images.get(spec.docker_image_key) if spec.docker_image_key else None
    if mode == "missing":
        return ToolStatus(spec.name, mode, None, None, spec.install_hint, spec.required)
    if mode == "native":
        r = await run([spec.binary, *spec.version_args], out=out, timeout_s=30)
        return ToolStatus(spec.name, mode, parse_version(r.stdout + r.stderr) or "?", None,
                          "" if r.returncode is not None else r.error or "", spec.required)
    pinned = bool(image and "@sha256:" in image)
    note = "docker image" + ("" if pinned else " (not digest-pinned!)")
    return ToolStatus(spec.name, mode, PINNED_VERSIONS.get(spec.name) if pinned else None, image, note, spec.required)
