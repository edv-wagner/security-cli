"""HTML -> PDF. Engines in order: WeasyPrint (needs pango), headless Chrome/Chromium. Falls back to 'no PDF' + hint."""

from __future__ import annotations

import contextlib
import functools
import importlib
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

_CHROME = ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
           "/Applications/Chromium.app/Contents/MacOS/Chromium", "google-chrome", "chromium", "chromium-browser"]


def _chrome() -> str | None:
    for c in _CHROME:
        if Path(c).exists() or shutil.which(c):
            return c if Path(c).exists() else shutil.which(c)
    return None


def _importable(code: str) -> bool:
    """Run `code` in a throw-away interpreter. WeasyPrint without pango can SEGFAULT on import (cffi dlopen),
    which would take this whole process down, so it is never probed in-process."""
    try:
        r = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, timeout=60, check=False,
                           stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0


@functools.lru_cache(maxsize=1)
def available_engine() -> str | None:
    if _importable("import weasyprint"):
        return "weasyprint"
    return "chrome" if _chrome() else None


def html_to_pdf(html_path: Path, pdf_path: Path) -> tuple[bool, str]:
    engine = available_engine()
    if engine == "weasyprint":
        weasyprint = importlib.import_module("weasyprint")
        weasyprint.HTML(filename=str(html_path)).write_pdf(str(pdf_path))
        return True, "weasyprint"
    if engine == "chrome":
        return _chrome_pdf(html_path, pdf_path)
    return False, "no PDF engine (pip install 'secaudit[pdf]' + brew install pango, or install Chrome)"


def _chrome_pdf(html_path: Path, pdf_path: Path, timeout_s: int = 90) -> tuple[bool, str]:
    """Chrome sometimes keeps running after printing, so watch the output file instead of waiting for exit."""
    pdf_path.unlink(missing_ok=True)
    with tempfile.TemporaryDirectory(prefix="secaudit-chrome-") as profile:
        proc = subprocess.Popen(  # noqa: S603
            [_chrome() or "", "--headless=new", "--disable-gpu", "--no-sandbox", "--hide-scrollbars",
             f"--user-data-dir={profile}", "--no-pdf-header-footer", f"--print-to-pdf={pdf_path}",
             html_path.resolve().as_uri()],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        try:
            last, stable, deadline = -1, 0, time.monotonic() + timeout_s
            while time.monotonic() < deadline:
                time.sleep(1)
                size = pdf_path.stat().st_size if pdf_path.exists() else -1
                stable = stable + 1 if size == last and size > 1000 else 0
                last = size
                if stable >= 2 or (proc.poll() is not None and size > 1000):
                    return True, "chrome"
                if proc.poll() is not None and size <= 1000:
                    return False, "chrome exited without producing a PDF"
            return False, f"chrome timed out after {timeout_s}s"
        finally:
            if proc.poll() is None:
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    os.killpg(proc.pid, signal.SIGKILL)
