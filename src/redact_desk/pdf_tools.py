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
                    ).encode("utf-8")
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
) -> None:
    redactions_by_page: dict[int, list[BoundingBox]] = defaultdict(list)
    for candidate in candidates:
        if candidate.decision == DecisionAction.REDACT:
            redactions_by_page[candidate.page_number].extend(candidate.boxes)

    document = pdfium.PdfDocument(original_path)
    images = []
    try:
        for page_index in range(len(document)):
            page = document[page_index]
            image = page.render(scale=scale).to_pil().convert("RGB")
            draw = ImageDraw.Draw(image)
            for box in redactions_by_page.get(page_index + 1, []):
                padding = max(2, int(scale))
                coordinates = (
                    int(box.x0 * scale) - padding,
                    int(box.top * scale) - padding,
                    int(box.x1 * scale) + padding,
                    int(box.bottom * scale) + padding,
                )
                draw.rectangle(coordinates, fill="black")
            images.append(image)
    finally:
        document.close()

    if not images:
        raise ValueError("The PDF contained no renderable pages.")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    first, *rest = images
    first.save(
        output_path,
        "PDF",
        save_all=True,
        append_images=rest,
        resolution=72 * scale,
    )
    for image in images:
        image.close()
