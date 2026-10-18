import pytest

from secaudit.report.pdf import available_engine, html_to_pdf

pytestmark = pytest.mark.integration


@pytest.mark.skipif(available_engine() is None, reason="no PDF engine (WeasyPrint+pango or Chrome)")
def test_html_becomes_a_real_pdf(tmp_path):
    h = tmp_path / "r.html"
    h.write_text("<!doctype html><html><body><h1>secaudit</h1><p>hello</p></body></html>")
    ok, how = html_to_pdf(h, tmp_path / "r.pdf")
    assert ok, how
    assert (tmp_path / "r.pdf").read_bytes()[:5] == b"%PDF-"
