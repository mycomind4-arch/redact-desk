from redact_desk.pdf_tools import _page_text_map


def test_page_text_map_preserves_word_offsets() -> None:
    words = [
        {"text": "Email", "x0": 0, "x1": 20, "top": 0, "bottom": 10},
        {"text": "person@example.com", "x0": 25, "x1": 80, "top": 0, "bottom": 10},
    ]

    text, mapping = _page_text_map(words)

    assert text == "Email person@example.com"
    assert text[mapping[1][0] : mapping[1][1]] == "person@example.com"
