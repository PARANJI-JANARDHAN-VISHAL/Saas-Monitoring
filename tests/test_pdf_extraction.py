import warnings
import pymupdf
import pytest
from io import BytesIO
from PIL import Image
from app.privacy import ocr
from app.privacy.ocr import extract_document_text, OCRInputError
from app.privacy.extractors import extract_file_content
import zipfile


def test_pdf_extraction_with_pymupdf_no_deprecation_warning():
    """Verify PDF extraction uses modern pymupdf API without issuing fitz deprecation warnings."""
    doc = pymupdf.open()
    page = doc.new_page()
    page.insert_text((50, 50), "Confidential Strategic Planning Document 2026. Internal use only.")
    pdf_bytes = doc.tobytes()
    doc.close()

    with warnings.catch_warnings(record=True) as recorded_warnings:
        warnings.simplefilter("always")
        result = extract_document_text(pdf_bytes, "plan.pdf")

        # Verify no PyMuPDF / fitz deprecation warning was emitted
        deprecations = [
            str(w.message) for w in recorded_warnings
            if "fitz" in str(w.message).lower() or "deprecated" in str(w.message).lower()
        ]
        assert not deprecations, f"Unexpected deprecation warnings: {deprecations}"

    assert result.page_count == 1
    assert "Confidential Strategic Planning" in result.text


def test_pdf_extraction_handles_empty_or_corrupt_files():
    """Verify corrupted PDF handling raises clean OCRInputError."""
    with pytest.raises(OCRInputError, match="corrupted or cannot be read"):
        extract_document_text(b"%PDF-invalid-bytes", "corrupt.pdf")

    with pytest.raises(OCRInputError, match="file is empty"):
        extract_document_text(b"", "empty.pdf")


def test_extensionless_google_docs_export_uses_pdf_extractor():
    """Drive native Docs exports can have neither a .pdf name nor PDF MIME."""
    doc = pymupdf.open()
    page = doc.new_page()
    page.insert_text((50, 50), "Synthetic employee email alex@example.com")
    payload = doc.tobytes()
    doc.close()

    text, engine, pages = extract_file_content(
        payload,
        "Cross-Account Monitoring Test 20261215",
        "application/vnd.google-apps.document",
    )

    assert "alex@example.com" in text
    assert engine in {"pymupdf", "tesseract"}
    assert pages == 1


def test_extensionless_google_sheets_export_uses_xlsx_extractor():
    """Drive native Sheets exports retain readable values without extensions."""
    payload = BytesIO()
    with zipfile.ZipFile(payload, "w") as archive:
        archive.writestr(
            "xl/sharedStrings.xml",
            '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<si><t>finance-report@example.com</t></si></sst>',
        )

    text, engine, items = extract_file_content(
        payload.getvalue(),
        "Synthetic Finance Sheet",
        "application/vnd.google-apps.spreadsheet",
    )

    assert "finance-report@example.com" in text
    assert engine == "xlsx_extractor"
    assert items == 1


def test_hybrid_pdf_inspects_large_image_alongside_native_text(monkeypatch):
    image = BytesIO()
    Image.new("RGB", (300, 300), "white").save(image, format="PNG")
    with pymupdf.open() as doc:
        page = doc.new_page(width=600, height=800)
        page.insert_text((30, 40), "Document header with native text")
        page.insert_image(pymupdf.Rect(50, 100, 550, 600), stream=image.getvalue())
        payload = doc.tobytes()
    monkeypatch.setattr(ocr, "get_ocr_status", lambda: {"available": True})
    monkeypatch.setattr(ocr, "_configure_pytesseract", lambda _: None)
    monkeypatch.setattr(ocr, "_ocr_image", lambda *args: "Synthetic image email test@example.com")
    result = extract_document_text(payload, "hybrid.pdf")
    assert "Document header" in result.text
    assert "test@example.com" in result.text


def test_missing_ocr_engine_reports_unavailable_for_scanned_pdf(monkeypatch):
    with pymupdf.open() as doc:
        doc.new_page()
        payload = doc.tobytes()
    monkeypatch.setattr(ocr, "get_ocr_status", lambda: {"available": False, "reason": "OCR unavailable"})
    with pytest.raises(ocr.OCRUnavailableError):
        extract_document_text(payload, "scan.pdf")


def test_sparse_pdf_ocr_failure_cannot_report_partial_success(monkeypatch):
    with pymupdf.open() as doc:
        page = doc.new_page()
        page.insert_text((40, 40), "Header")
        payload = doc.tobytes()
    monkeypatch.setattr(ocr, "get_ocr_status", lambda: {"available": True})
    monkeypatch.setattr(ocr, "_configure_pytesseract", lambda _: None)
    def fail_ocr(*args):
        raise OCRInputError("OCR timed out")
    monkeypatch.setattr(ocr, "_ocr_image", fail_ocr)
    with pytest.raises(OCRInputError, match="timed out"):
        extract_document_text(payload, "scan.pdf")


def test_multipage_tiff_scans_all_frames(monkeypatch):
    payload = BytesIO()
    Image.new("RGB", (60, 60), "white").save(payload, format="TIFF", save_all=True,
                                              append_images=[Image.new("RGB", (60, 60), "black")])
    monkeypatch.setattr(ocr, "get_ocr_status", lambda: {"available": True})
    monkeypatch.setattr(ocr, "_configure_pytesseract", lambda _: None)
    monkeypatch.setattr(ocr, "_ocr_image", lambda image, _: "first" if image.getpixel((0, 0)) == (255, 255, 255) else "second")
    result = extract_document_text(payload.getvalue(), "scan.tiff")
    assert result.page_count == 2
    assert result.text == "first\nsecond"
