"""Create a small, labeled OCR fixture set from synthetic text only."""

from __future__ import annotations

import json
from pathlib import Path
import textwrap

import pymupdf as fitz
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "experiments" / "datasets"
OUTPUT_DIR = DATA_DIR / "ocr_synthetic_scans"
PUBLIC_INPUT = DATA_DIR / "openpii_english_sample_1000.jsonl"


def load_public_positive_rows(limit: int = 50) -> list[dict]:
    supported = {"GIVENNAME", "SURNAME", "EMAIL", "TELEPHONENUM", "DATE", "CREDITCARDNUMBER"}
    selected = []
    with PUBLIC_INPUT.open(encoding="utf-8") as stream:
        for line in stream:
            row = json.loads(line)
            if any(entity["entity_type"] in supported for entity in row["entities"]):
                selected.append(row)
                if len(selected) == limit:
                    break
    if len(selected) != limit:
        raise RuntimeError(f"Expected {limit} public synthetic positives, found {len(selected)}")
    return selected


def font(size: int) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    candidates = [Path(r"C:\Windows\Fonts\arial.ttf"), Path(r"C:\Windows\Fonts\segoeui.ttf")]
    for candidate in candidates:
        if candidate.exists():
            return ImageFont.truetype(str(candidate), size=size)
    return ImageFont.load_default()


def render_page(sample_id: str, content: str, index: int) -> Image.Image:
    lines = []
    for paragraph in content.splitlines():
        lines.extend(textwrap.wrap(paragraph, width=74, break_long_words=True, break_on_hyphens=False) or [""])
        lines.append("")
    width = 1800
    height = max(2600, 450 + len(lines) * 42)
    image = Image.new("RGB", (width, height), "white")
    draw = ImageDraw.Draw(image)
    draw.text((110, 90), "SYNTHETIC OCR EVALUATION", fill="#23395d", font=font(42))
    draw.text((110, 160), f"Sample {sample_id} | generated test fixture", fill="#444444", font=font(25))
    body_font = font(34)
    y = 280
    for line in lines:
        draw.text((110, y), line, fill="#101820", font=body_font)
        y += 42
        if y > height - 150:
            raise ValueError(f"Text does not fit on one page: {sample_id}")
    # Every fifth page is grayscale; every tenth is slightly rotated to cover scan variation.
    if index % 5 == 0:
        image = image.convert("L").convert("RGB")
    if index % 10 == 0:
        image = image.rotate(1, resample=Image.Resampling.BICUBIC, fillcolor="white")
    return image


def main() -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    public_rows = load_public_positive_rows()
    manifest_path = OUTPUT_DIR / "manifest.jsonl"
    with manifest_path.open("w", encoding="utf-8", newline="\n") as manifest:
        for index, source in enumerate(public_rows):
            sample_id = f"OCR-POS-{index + 1:03d}"
            text = source["text"]
            entities = source["entities"]
            source_info = {
                "dataset": "ai4privacy/pii-masking-openpii-1m",
                "source_uid": source["source_uid"],
                "license": "CC-BY-4.0",
                "attribution": "Ai4Privacy / Ai Suisse SA",
            }
            records = [(sample_id, text, entities, True, source_info)]
            negative_id = f"OCR-NEG-{index + 1:03d}"
            negative = (
                f"Build verification batch {index + 1:03d} completed. "
                "The deployment pipeline validates container health, schema migrations, "
                "retry behavior, and aggregate monitoring before release."
            )
            records.append((negative_id, negative, [], False, {"dataset": "project_generated_synthetic_negative"}))
            for record_id, content, labels, is_sensitive, provenance in records:
                page_image = render_page(record_id, content, index)
                image_name = f"{record_id}.png"
                pdf_name = f"{record_id}.pdf"
                image_path = OUTPUT_DIR / image_name
                page_image.save(image_path, format="PNG", dpi=(220, 220), optimize=True)
                pdf_path = OUTPUT_DIR / pdf_name
                document = fitz.open()
                page = document.new_page(width=612, height=page_image.height * 612 / page_image.width)
                page.insert_image(page.rect, filename=str(image_path))
                document.save(pdf_path, garbage=4, deflate=True)
                document.close()
                manifest.write(json.dumps({
                    "sample_id": record_id,
                    "image_file": image_name,
                    "scanned_pdf_file": pdf_name,
                    "expected_text": content,
                    "entities": labels,
                    "expected_entity_types": sorted({entity["entity_type"] for entity in labels}),
                    "is_sensitive": is_sensitive,
                    "provenance": provenance,
                    "source": "synthetic_ocr_fixture",
                }, ensure_ascii=False) + "\n")
    print(f"Created 100 synthetic scan samples (50 positive, 50 negative), each as PNG and image-only PDF.")
    print(f"Manifest: {manifest_path}")


if __name__ == "__main__":
    main()
