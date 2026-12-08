import importlib.util
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Detection:
    entity_type: str
    start: int
    end: int
    score: float


PATTERNS: dict[str, re.Pattern[str]] = {
    "US_SSN": re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)"),
    "EMAIL_ADDRESS": re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE),
    "PHONE_NUMBER": re.compile(
        r"(?<!\d)(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}(?!\d)"
    ),
    "CREDIT_CARD": re.compile(r"(?<!\d)(?:\d[ -]*?){13,19}(?!\d)"),
    "DATE_TIME": re.compile(
        r"\b(?:0?[1-9]|1[0-2])[/-](?:0?[1-9]|[12]\d|3[01])[/-](?:19|20)\d{2}\b"
    ),
}


def engine_availability() -> dict[str, bool]:
    return {
        "presidio": importlib.util.find_spec("presidio_analyzer") is not None,
        "docling": importlib.util.find_spec("docling") is not None,
        "paddleocr": importlib.util.find_spec("paddleocr") is not None,
    }


def _luhn_valid(value: str) -> bool:
    digits = [int(char) for char in value if char.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    checksum = 0
    parity = len(digits) % 2
    for index, digit in enumerate(digits):
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


class Detector:
    def __init__(self) -> None:
        self._analyzer = None
        if engine_availability()["presidio"]:
            try:
                from presidio_analyzer import AnalyzerEngine

                self._analyzer = AnalyzerEngine()
            except Exception:  # noqa: BLE001 - optional engine failure falls back to deterministic detection.
                self._analyzer = None

    @property
    def name(self) -> str:
        return "presidio" if self._analyzer is not None else "deterministic-fallback"

    def detect(self, text: str) -> list[Detection]:
        if self._analyzer is not None:
            results = self._analyzer.analyze(text=text, language="en")
            return [
                Detection(
                    entity_type=item.entity_type,
                    start=item.start,
                    end=item.end,
                    score=float(item.score),
                )
                for item in results
            ]

        detections: list[Detection] = []
        for entity_type, pattern in PATTERNS.items():
            for match in pattern.finditer(text):
                if entity_type == "CREDIT_CARD" and not _luhn_valid(match.group()):
                    continue
                detections.append(
                    Detection(
                        entity_type=entity_type,
                        start=match.start(),
                        end=match.end(),
                        score=0.85 if entity_type != "DATE_TIME" else 0.55,
                    )
                )
        return sorted(detections, key=lambda item: (item.start, item.end, item.entity_type))
