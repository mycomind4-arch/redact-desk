from redact_desk.detector import Detector


def test_fallback_detects_common_identifiers() -> None:
    detector = Detector()
    detector._analyzer = None

    results = detector.detect(
        "Contact person@example.com or 707-555-1212. SSN 123-45-6789."
    )
    types = {item.entity_type for item in results}

    assert "EMAIL_ADDRESS" in types
    assert "PHONE_NUMBER" in types
    assert "US_SSN" in types


def test_invalid_card_number_is_not_reported() -> None:
    detector = Detector()
    detector._analyzer = None

    results = detector.detect("Reference 1234 5678 9012 3456 is not a valid card.")

    assert all(item.entity_type != "CREDIT_CARD" for item in results)
