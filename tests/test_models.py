from redact_desk.models import DecisionAction, ReviewDecision, ReviewRequest


def test_review_requires_named_reviewer_and_attestation() -> None:
    request = ReviewRequest(
        reviewer="Records Officer",
        attestation="I reviewed the complete document and every proposed candidate.",
        decisions=[
            ReviewDecision(
                candidate_id="candidate-1",
                action=DecisionAction.REDACT,
                reason_code="PII-SSN",
            )
        ],
    )

    assert request.reviewer == "Records Officer"
    assert request.decisions[0].action == DecisionAction.REDACT


def test_zero_candidate_document_can_be_attested() -> None:
    request = ReviewRequest(
        reviewer="Records Officer",
        attestation="I inspected every page and found no required redactions.",
        decisions=[],
    )

    assert request.decisions == []
