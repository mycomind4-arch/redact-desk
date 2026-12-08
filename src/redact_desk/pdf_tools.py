import math
import os
from collections import defaultdict
from hashlib import sha256
from pathlib import Path

import pdfplumber
import pypdfium2 as pdfium
from PIL import ImageDraw

from .detector import Detector
from .models import BoundingBox, Candidate, DecisionAction


def file_sha256(path: Path) -> str:
    digest = sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_pdf(
    path: Path,
    *,
    max_pages: int,
    render_scale: float,
    max_render_pixels: int,
) -> int:
    """Parse a PDF and enforce page and rasterization resource limits."""
    document = pdfium.PdfDocument(path)
    try:
        page_count = len(document)
        if page_count < 1:
            raise ValueError("The PDF contains no pages.")
        if page_count > max_pages:
            raise ValueError(f"PDF exceeds the {max_pages}-page limit.")

        total_pixels = 0
        for index in range(page_count):
            page = document[index]
            try:
                width, height = page.get_size()
            finally:
                page.close()
            if not math.isfinite(width) or not math.isfinite(height) or width <= 0 or height <= 0:
                raise ValueError(f"PDF page {index + 1} has invalid dimensions.")
            page_pixels = math.ceil(width * render_scale) * math.ceil(height * render_scale)
            if page_pixels > max_render_pixels:
                raise ValueError(f"PDF page {index + 1} exceeds the rasterization pixel limit.")
            total_pixels += page_pixels
            if total_pixels > max_render_pixels:
                raise ValueError("PDF exceeds the total rasterization pixel budget.")
        return page_count
    finally:
        document.close()


def _page_text_map(words: list[dict]) -> tuple[str, list[tuple[int, int, dict]]]:
    parts: list[str] = []
    mapping: list[tuple[int, int, dict]] = []
    cursor = 0
    for word in words:
        value = str(word.get("text", "")).strip()
        if not value:
            continue
        if parts:
            parts.append(" ")
            cursor += 1
        start = cursor
        parts.append(value)
        cursor += len(value)
        mapping.append((start, cursor, word))
    return "".join(parts), mapping


def analyze_pdf(
    path: Path,
    organization_id: str,
    document_id: str,
    detector: Detector,
) -> tuple[int, list[Candidate]]:
    candidates: list[Candidate] = []
    with pdfplumber.open(path) as pdf:
        page_count = len(pdf.pages)
        for page_index, page in enumerate(pdf.pages):
            words = page.extract_words(
                x_tolerance=2,
                y_tolerance=2,
                keep_blank_chars=False,
                use_text_flow=True,
            )
            text, mapping = _page_text_map(words)
            for detection in detector.detect(text):
                matched_words = [
                    word
                    for start, end, word in mapping
                    if start < detection.end and end > detection.start
                ]
                if not matched_words:
                    continue
                boxes = [
                    BoundingBox(
                        x0=float(word["x0"]),
                        top=float(word["top"]),
                        x1=float(word["x1"]),
                        bottom=float(word["bottom"]),
                    )
                    for word in matched_words
                ]
                identity = sha256(
                    (
                        f"{organization_id}|{document_id}|{page_index + 1}|{detection.start}|"
                        f"{detection.end}|{detection.entity_type}"
                    ).encode()
                ).hexdigest()[:24]
                raw = text[detection.start : detection.end]
                preview = raw[:2] + ("*" * max(3, len(raw) - 2))
                candidates.append(
                    Candidate(
                        id=identity,
                        organization_id=organization_id,
                        document_id=document_id,
                        page_number=page_index + 1,
                        entity_type=detection.entity_type,
                        text_preview=preview,
                        score=round(detection.score, 3),
                        boxes=boxes,
                    )
                )
    return page_count, candidates


def render_release(
    original_path: Path,
    output_path: Path,
    candidates: list[Candidate],
    scale: float,
    *,
    max_pages: int = 250,
    max_render_pixels: int = 100_000_000,
) -> None:
    validate_pdf(
        original_path,
        max_pages=max_pages,
        render_scale=scale,
        max_render_pixels=max_render_pixels,
    )
    redactions_by_page: dict[int, list[BoundingBox]] = defaultdict(list)
    for candidate in candidates:
        if candidate.decision == DecisionAction.REDACT:
            redactions_by_page[candidate.page_number].extend(candidate.boxes)

    document = pdfium.PdfDocument(original_path)
    images = []
    temporary_path = output_path.with_name(f".{output_path.name}.tmp")
    try:
        for page_index in range(len(document)):
            page = document[page_index]
            try:
                rendered = page.render(scale=scale).to_pil()
            finally:
                page.close()
            try:
                image = rendered.convert("RGB")
            finally:
                rendered.close()
            draw = ImageDraw.Draw(image)
            padding = max(2, int(scale))
            for box in redactions_by_page.get(page_index + 1, []):
                coordinates = (
                    max(0, int(box.x0 * scale) - padding),
                    max(0, int(box.top * scale) - padding),
                    min(image.width, int(box.x1 * scale) + padding),
                    min(image.height, int(box.bottom * scale) + padding),
                )
                if coordinates[2] > coordinates[0] and coordinates[3] > coordinates[1]:
                    draw.rectangle(coordinates, fill="black")
            images.append(image)

        if not images:
            raise ValueError("The PDF contained no renderable pages.")

        output_path.parent.mkdir(parents=True, exist_ok=True)
        first, *rest = images
        first.save(
            temporary_path,
            "PDF",
            save_all=True,
            append_images=rest,
            resolution=72 * scale,
        )
        if os.name == "posix":
            os.chmod(temporary_path, 0o600)
        os.replace(temporary_path, output_path)
    finally:
        document.close()
        for image in images:
            image.close()
        temporary_path.unlink(missing_ok=True)
