from io import BytesIO

import pytest
from PIL import Image

from redact_desk.pdf_tools import _page_text_map, validate_pdf


def test_page_text_map_preserves_word_offsets() -> None:
    words = [
        {"text": "Email", "x0": 0, "x1": 20, "top": 0, "bottom": 10},
        {"text": "person@example.com", "x0": 25, "x1": 80, "top": 0, "bottom": 10},
    ]

    text, mapping = _page_text_map(words)

    assert text == "Email person@example.com"
    assert text[mapping[1][0] : mapping[1][1]] == "person@example.com"


def _pdf_bytes(page_count: int = 1, size: tuple[int, int] = (120, 120)) -> bytes:
    pages = [Image.new("RGB", size, "white") for _ in range(page_count)]
    buffer = BytesIO()
    pages[0].save(buffer, format="PDF", save_all=True, append_images=pages[1:])
    for page in pages:
        page.close()
    return buffer.getvalue()


def test_validate_pdf_returns_page_count(tmp_path) -> None:
    path = tmp_path / "valid.pdf"
    path.write_bytes(_pdf_bytes(2))

    assert validate_pdf(
        path, max_pages=2, render_scale=1.0, max_render_pixels=1_000_000
    ) == 2


def test_validate_pdf_rejects_page_count_over_limit(tmp_path) -> None:
    path = tmp_path / "too-many-pages.pdf"
    path.write_bytes(_pdf_bytes(2))

    with pytest.raises(ValueError, match="1-page limit"):
        validate_pdf(
            path, max_pages=1, render_scale=1.0, max_render_pixels=1_000_000
        )


def test_validate_pdf_rejects_excessive_render_budget(tmp_path) -> None:
    path = tmp_path / "too-large.pdf"
    path.write_bytes(_pdf_bytes(size=(1200, 1200)))

    with pytest.raises(ValueError, match="pixel limit"):
        validate_pdf(
            path, max_pages=1, render_scale=2.0, max_render_pixels=1_000_000
        )


def test_release_is_rasterized_and_redaction_pixels_are_burned_in(tmp_path) -> None:
    import pdfplumber
    import pypdfium2 as pdfium

    from redact_desk.models import BoundingBox, Candidate, DecisionAction
    from redact_desk.pdf_tools import render_release

    source = tmp_path / "source.pdf"
    output = tmp_path / "release.pdf"
    page = Image.new("RGB", (300, 100), "white")
    from PIL import ImageDraw

    ImageDraw.Draw(page).text((20, 30), "SECRET IDENTIFIER", fill="black")
    page.save(source, format="PDF", resolution=72)
    page.close()

    candidate = Candidate(
        id="candidate-1",
        organization_id="org_test",
        document_id="doc_test",
        page_number=1,
        entity_type="TEST_SECRET",
        text_preview="SE********",
        score=1.0,
        boxes=[BoundingBox(x0=15, top=20, x1=180, bottom=55)],
        decision=DecisionAction.REDACT,
        reason_code="TEST-SECRET",
        reviewer="Test Reviewer",
    )
    render_release(source, output, [candidate], 1.0)

    import os
    import stat
    if os.name == "posix":
        assert stat.S_IMODE(output.stat().st_mode) == 0o600

    with pdfplumber.open(output) as pdf:
        assert pdf.pages[0].extract_text() in (None, "")

    rendered_pdf = pdfium.PdfDocument(output)
    try:
        rendered_page = rendered_pdf[0]
        try:
            rendered = rendered_page.render(scale=1.0).to_pil().convert("RGB")
        finally:
            rendered_page.close()
        try:
            assert rendered.getpixel((50, 40)) == (0, 0, 0)
        finally:
            rendered.close()
    finally:
        rendered_pdf.close()
