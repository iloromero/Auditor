"""Generated scans exercise real OCR and the missing-tool coverage paths."""
import io
import shutil
from zipfile import ZipFile

import pytest
from PIL import Image, ImageDraw, ImageFont

from auditor import extract
from auditor.config import Limits
from test_export_coverage import parts


def scan(label):
    page = Image.new("RGB", (1000, 700), "white")
    ImageDraw.Draw(page).text((80, 150), label, fill="black", font=ImageFont.truetype("DejaVuSans.ttf", 54))
    return page


def encoded(page, fmt, **options):
    output = io.BytesIO()
    page.save(output, fmt, **options)
    return output.getvalue()


@pytest.mark.parametrize("fmt", ["PDF", "TIFF"])
def test_scanned_pages(fmt):
    data = encoded(scan("FIRST INVOICE 842351"), fmt, save_all=True, append_images=[scan("SECOND INVOICE 761843")])
    pages = {p.member: p.text for p in parts("scan." + fmt.lower(), data) if p.kind == "Image OCR"}
    assert "842351" in pages["Page 1"]
    assert "761843" in pages["Page 2"]


def test_word_embedded_scan():
    data = io.BytesIO()
    with ZipFile(data, "w") as archive:
        archive.writestr("word/media/image1.png", encoded(scan("INVOICE 842351"), "PNG"))
    part, = parts("scan.docx", data.getvalue())
    assert part.member == "word/media/image1.png"
    assert "842351" in part.text


def test_mixed_page(monkeypatch):
    data = encoded(scan("INVOICE 842351"), "PDF")
    # Simulate a PDF text extractor returning only a footer. Use real image detection and rendering.
    monkeypatch.setattr(extract, "pdf_text", lambda *_: [b"Footer"])
    page, image, _ = parts("mixed.pdf", data)
    assert page.text == "Footer"
    assert image.member == page.member and "842351" in image.text


@pytest.mark.parametrize("missing", ["tesseract", "pdftoppm"])
def test_missing_tool(monkeypatch, missing):
    which = shutil.which
    monkeypatch.setattr(shutil, "which", lambda name: None if name == missing else which(name))
    result = extract.scanned_pdf_page("Page 1", b"", 1, Limits())
    assert result.skipped and missing in result.reason


def test_failure_on_one_page_does_not_hide_next(monkeypatch):
    monkeypatch.setattr(extract, "pdf_text", lambda *_: [b"", b"", b"text layer"])
    monkeypatch.setattr(extract, "scan_pages", lambda *_: set())
    monkeypatch.setattr(shutil, "which", lambda name: name)

    def fake_tool(name, args, *_):
        if name == "pdftoppm" and args[1] == "1":
            raise extract.Bounded("output limit")
        return 0, b"second page"

    monkeypatch.setattr(extract, "external", fake_tool)
    first, second, third, _ = parts("pages.pdf", b"")
    assert first.skipped and second.text == "second page" and third.text == "text layer"
