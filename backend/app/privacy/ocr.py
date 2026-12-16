"""Local OCR for user-initiated image and scanned-PDF privacy scans.

Uploads and extracted text are used in memory for one request. This module
never writes either to the application database or to log messages.
"""

from __future__ import annotations

from dataclasses import dataclass
from io import BytesIO
import logging
import os
from pathlib import Path
import shutil
import threading
from typing import Any

from app.core.config import settings
from app.core.memory import release_temporary_memory

logger = logging.getLogger(__name__)

SUPPORTED_FILE_TYPES = {".pdf", ".png", ".jpg", ".jpeg", ".tif", ".tiff", ".bmp", ".webp"}
MAX_OCR_IMAGE_PIXELS = 25_000_000
MAX_OCR_PAGE_EDGE = 1_800
_document_scan_lock = threading.Lock()
# Tesseract's OpenMP workers can exhaust CPU quotas on small hosted instances.
# Limit the child process by default while respecting an operator override.
os.environ.setdefault("OMP_THREAD_LIMIT", "1")

def _resolve_tesseract_cmd() -> str | None:
    if settings.TESSERACT_CMD.strip() and Path(settings.TESSERACT_CMD.strip()).exists():
        return settings.TESSERACT_CMD.strip()
    which = shutil.which("tesseract")
    if which:
        return which

    backend_dir = Path(__file__).resolve().parents[2]
    candidates = [
        Path("/usr/bin/tesseract"),
        Path("/usr/local/bin/tesseract"),
        backend_dir / ".tesseract" / "squashfs-root" / "AppRun",
        backend_dir / ".tesseract" / "squashfs-root" / "usr" / "bin" / "tesseract",
        Path("/tmp/.tesseract/squashfs-root/AppRun"),
        Path(os.path.expandvars(r"%LOCALAPPDATA%\Programs\Tesseract-OCR\tesseract.exe")),
        Path(r"C:\Program Files\Tesseract-OCR\tesseract.exe"),
        Path(r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe"),
    ]
    for c in candidates:
        if c.is_file():
            return str(c)


    return settings.TESSERACT_CMD.strip() or None


def _configure_pytesseract(pytesseract) -> None:
    cmd = _resolve_tesseract_cmd()
    if cmd:
        pytesseract.pytesseract.tesseract_cmd = cmd
        cmd_path = Path(cmd)
        candidates_tessdata = [
            cmd_path.parent / "tessdata",
            cmd_path.parent / "usr" / "share" / "tesseract-ocr" / "5" / "tessdata",
            cmd_path.parent.parent / "share" / "tesseract-ocr" / "5" / "tessdata",
            Path("/usr/share/tesseract-ocr/5/tessdata"),
            Path("/usr/share/tesseract-ocr/4.00/tessdata"),
            Path("/usr/share/tessdata"),
        ]
        for td in candidates_tessdata:
            if td.is_dir() and "TESSDATA_PREFIX" not in os.environ:
                os.environ["TESSDATA_PREFIX"] = str(td)
                break


class OCRUnavailableError(RuntimeError):
    """Raised when the Python OCR packages or Tesseract executable are absent."""


class OCRInputError(ValueError):
    """Raised when a document cannot be safely or completely analysed."""


@dataclass(frozen=True)
class OCRExtraction:
    text: str
    page_count: int
    engine: str = "tesseract"


def get_ocr_status() -> dict[str, Any]:
    """Return measured OCR readiness without exposing system paths."""
    limits = {
        "max_file_bytes": settings.OCR_MAX_FILE_BYTES,
        "max_pdf_pages": settings.OCR_MAX_PAGES,
        "max_text_length": settings.PII_MAX_TEXT_LENGTH,
    }
    try:
        import pymupdf  # noqa: F401
        import pytesseract
        from PIL import Image  # noqa: F401

        _configure_pytesseract(pytesseract)
        version = str(pytesseract.get_tesseract_version()).split()[0]
    except Exception:
        return {
            **limits,
            "available": False,
            "engine": "tesseract",
            "reason": "Install the optional OCR dependencies and Tesseract executable.",
        }
    return {**limits, "available": True, "engine": "tesseract", "version": version}


def _ocr_image(image, pytesseract, timeout: int = 45) -> str:
    try:
        from PIL import Image

        # Small screenshots and generated scans often have text too tiny for
        # Tesseract at native resolution. Upscale only modest-sized inputs;
        # larger inputs are already legible and must stay within memory caps.
        ocr_image = image
        if max(image.size) < 1_000:
            scale = min(2, MAX_OCR_PAGE_EDGE // max(image.size))
            if scale > 1:
                ocr_image = image.resize(
                    (image.width * scale, image.height * scale),
                    resample=Image.Resampling.LANCZOS,
                )
        # PSM 6 performed slightly better on the project scan corpus.
        return pytesseract.image_to_string(ocr_image, lang="eng", config="--psm 6", timeout=timeout)
    except Exception as exc:
        err_msg = str(exc).lower()
        if "timed out" in err_msg or "timeout" in err_msg:
            raise OCRInputError("OCR processing timed out. Please upload a smaller or clearer document.") from exc
        raise OCRInputError("OCR could not read this image. Check that it is clear and not corrupted.") from exc


def extract_document_text(payload: bytes, filename: str | None) -> OCRExtraction:
    # PDF rasterization and Tesseract can each allocate large buffers. Serialize
    # scans across uploads and cloud analysis in the web process.
    with _document_scan_lock:
        try:
            return _extract_document_text(payload, filename)
        finally:
            release_temporary_memory()


def _extract_document_text(payload: bytes, filename: str | None) -> OCRExtraction:
    """Extract text from a supported image or PDF, supporting both native text and scanned pages."""
    if not payload:
        raise OCRInputError("The uploaded file is empty.")
    if len(payload) > settings.OCR_MAX_FILE_BYTES:
        raise OCRInputError("The uploaded file exceeds the configured size limit.")

    extension = Path(filename or "").suffix.lower()
    if extension not in SUPPORTED_FILE_TYPES:
        raise OCRInputError("Choose a PDF, PNG, JPEG, TIFF, BMP or WebP file.")

    import pymupdf

    def require_ocr():
        """Load OCR dependencies only when an image must be read.

        Digital PDFs can safely be analysed with embedded text even when the
        optional local Tesseract executable is unavailable. Parsing occurs
        first so corrupt PDFs return an input error rather than a misleading
        service-unavailable response.
        """
        status = get_ocr_status()
        if not status.get("available"):
            raise OCRUnavailableError(status["reason"])
        import pytesseract
        from PIL import Image

        _configure_pytesseract(pytesseract)
        return pytesseract, Image

    extracted: list[str] = []
    page_count = 1
    try:
        if extension == ".pdf":
            try:
                document = pymupdf.open(stream=payload, filetype="pdf")
            except Exception as exc:
                raise OCRInputError("The PDF file is corrupted or cannot be read.") from exc

            with document:
                if document.needs_pass:
                    raise OCRInputError("Password-protected PDFs are not supported.")
                page_count = len(document)
                if page_count < 1:
                    raise OCRInputError("The PDF contains no pages.")
                if page_count > settings.OCR_MAX_PAGES:
                    raise OCRInputError(
                        f"The PDF exceeds the configured {settings.OCR_MAX_PAGES}-page limit."
                    )
                for page_idx, page in enumerate(document):
                    # 1. Attempt native embedded text extraction first (fast & exact)
                    embedded_text = ""
                    try:
                        embedded_text = page.get_text("text").strip()
                    except Exception:
                        embedded_text = ""

                    # If page contains sufficient native text (e.g. digital resume, report), use it directly
                    if len(embedded_text) >= 20:
                        extracted.append(embedded_text)
                        # A digital page may also contain a scanned form or screenshot.
                        # Inspect substantial raster regions that native text extraction misses.
                        page_area = float(page.rect.get_area())
                        seen_regions = set()
                        for image_info in page.get_image_info():
                            region = pymupdf.Rect(image_info["bbox"]) & page.rect
                            region_key = tuple(round(v, 2) for v in region)
                            if (region.is_empty or page_area <= 0 or region.get_area() < page_area * 0.10
                                    or region_key in seen_regions):
                                continue
                            seen_regions.add(region_key)
                            pytesseract, Image = require_ocr()
                            scale = min(150 / 72, MAX_OCR_PAGE_EDGE / max(region.width, region.height))
                            pixmap = page.get_pixmap(matrix=pymupdf.Matrix(scale, scale), clip=region, alpha=False)
                            with Image.open(BytesIO(pixmap.tobytes("png"))) as image:
                                image_text = _ocr_image(image, pytesseract).strip()
                            if image_text:
                                extracted.append(image_text)
                    else:
                        pytesseract, Image = require_ocr()
                        # 2. Fall back to OCR for scanned, image-only, or sparse pages
                        rect = page.rect
                        longest_edge = max(float(rect.width), float(rect.height))
                        if longest_edge <= 0:
                            raise OCRInputError(f"Page {page_idx + 1} has invalid dimensions.")
                        scale = min(150 / 72, MAX_OCR_PAGE_EDGE / longest_edge)
                        try:
                            pixmap = page.get_pixmap(matrix=pymupdf.Matrix(scale, scale), alpha=False)
                            with Image.open(BytesIO(pixmap.tobytes("png"))) as image:
                                ocr_text = _ocr_image(image, pytesseract)
                                if ocr_text.strip():
                                    extracted.append(ocr_text.strip())
                                elif embedded_text:
                                    extracted.append(embedded_text)
                        except OCRInputError:
                            # A short text layer can be only a header. Never report
                            # a successful scan when the image pass failed.
                            raise
                        except Exception as exc:
                            raise OCRInputError(f"Could not render page {page_idx + 1} for OCR scanning.") from exc

                    if sum(map(len, extracted)) > settings.PII_MAX_TEXT_LENGTH:
                        raise OCRInputError("Extracted text exceeds the configured analysis limit.")
        else:
            pytesseract, Image = require_ocr()
            with Image.open(BytesIO(payload)) as image:
                page_count = getattr(image, "n_frames", 1) if extension in {".tif", ".tiff"} else 1
                if page_count > settings.OCR_MAX_PAGES:
                    raise OCRInputError(f"The image exceeds the configured {settings.OCR_MAX_PAGES}-page limit.")
                for frame in range(page_count):
                    image.seek(frame)
                    if image.width * image.height > MAX_OCR_IMAGE_PIXELS:
                        raise OCRInputError("The image exceeds the configured pixel limit.")
                    image.load()
                    if max(image.size) > MAX_OCR_PAGE_EDGE:
                        with image.copy() as resized:
                            resized.thumbnail((MAX_OCR_PAGE_EDGE, MAX_OCR_PAGE_EDGE))
                            extracted.append(_ocr_image(resized, pytesseract))
                    else:
                        extracted.append(_ocr_image(image, pytesseract))
                    if sum(map(len, extracted)) > settings.PII_MAX_TEXT_LENGTH:
                        raise OCRInputError("Extracted text exceeds the configured analysis limit.")
    except (OCRInputError, OCRUnavailableError):
        raise
    except Exception as exc:
        raise OCRInputError("The uploaded file is invalid or could not be decoded.") from exc

    text = "\n".join(part.strip() for part in extracted if part and part.strip())
    if not text.strip():
        raise OCRInputError("No readable text was found in the uploaded document.")
    if len(text) > settings.PII_MAX_TEXT_LENGTH:
        raise OCRInputError("Extracted text exceeds the configured analysis limit.")
    return OCRExtraction(text=text, page_count=page_count)
