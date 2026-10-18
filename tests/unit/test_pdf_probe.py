import secaudit.report.pdf as pdf


def test_probe_survives_a_segfaulting_import():
    """Regression: importing WeasyPrint without pango segfaults; the probe must contain that in a subprocess."""
    assert pdf._importable("import json") is True
    assert pdf._importable("import os, signal; os.kill(os.getpid(), signal.SIGSEGV)") is False
    assert pdf._importable("raise SystemExit(3)") is False


def test_engine_probe_is_cached_and_never_crashes(monkeypatch):
    pdf.available_engine.cache_clear()
    calls = []
    monkeypatch.setattr(pdf, "_importable", lambda code: calls.append(code) or False)
    monkeypatch.setattr(pdf, "_chrome", lambda: None)
    assert pdf.available_engine() is None and pdf.available_engine() is None
    assert len(calls) == 1
    pdf.available_engine.cache_clear()
