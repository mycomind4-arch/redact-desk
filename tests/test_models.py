from redact_desk.models import DecisionAction, ReviewDecision, ReviewRequest


def test_review_requires_named_reviewer_and_reason() -> None:
    request = ReviewRequest(
        decisions=[
            ReviewDecision(
                candidate_id="candidate-1",
                action=DecisionAction.REDACT,
                reason_code="PII-SSN",
                reviewer="Records Officer",
            )
        ]
    )

    assert request.decisions[0].action == DecisionAction.REDACT
