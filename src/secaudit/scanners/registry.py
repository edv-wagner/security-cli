from __future__ import annotations

from secaudit.scanners.base import Scanner
from secaudit.scanners.gitleaks import GitleaksScanner
from secaudit.scanners.nuclei import NucleiScanner
from secaudit.scanners.semgrep import SemgrepScanner
from secaudit.scanners.testssl import TestsslScanner
from secaudit.scanners.trivy import TrivyScanner
from secaudit.scanners.zap.adapter import ZapScanner


def dast_scanners() -> list[Scanner]:
    return [TestsslScanner(), NucleiScanner(), ZapScanner()]


def sast_scanners() -> list[Scanner]:
    return [SemgrepScanner(), GitleaksScanner(), TrivyScanner()]
