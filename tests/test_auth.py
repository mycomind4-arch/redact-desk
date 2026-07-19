import pytest
from pydantic import ValidationError

from redact_desk.config import Settings
from redact_desk.models import AuthMode, AuthRole, Principal, ReviewRequest


def test_local_auth_is_rejected_in_production(tmp_path) -> None:
    settings = Settings(
        env="production",
        auth_mode=AuthMode.LOCAL,
        database_path=str(tmp_path / "redact.db"),
        storage_root=str(tmp_path / "files"),
    )

    with pytest.raises(ValueError, match="api_key"):
        settings.validate_security_boundary()


def test_api_key_mode_requires_pepper(tmp_path) -> None:
    settings = Settings(
        env="production",
        auth_mode=AuthMode.API_KEY,
        database_path=str(tmp_path / "redact.db"),
        storage_root=str(tmp_path / "files"),
    )

    with pytest.raises(ValueError, match="pepper"):
        settings.validate_security_boundary()


def test_api_key_mode_rejects_blank_pepper(tmp_path) -> None:
    settings = Settings(
        env="production",
        auth_mode=AuthMode.API_KEY,
        api_key_pepper="   ",
        database_path=str(tmp_path / "redact.db"),
        storage_root=str(tmp_path / "files"),
    )

    with pytest.raises(ValueError, match="pepper"):
        settings.validate_security_boundary()


def test_principal_carries_server_derived_identity() -> None:
    principal = Principal(
        organization_id="org-1",
        organization_slug="records",
        actor="Records Reviewer",
        role=AuthRole.REVIEWER,
        credential_id="key-1",
        auth_mode=AuthMode.API_KEY,
    )

    assert principal.organization_id == "org-1"
    assert principal.role is AuthRole.REVIEWER


def test_review_request_rejects_reviewer_override() -> None:
    with pytest.raises(ValidationError):
        ReviewRequest.model_validate(
            {
                "reviewer": "Caller Controlled",
                "attestation": "I reviewed the complete document and every candidate.",
                "decisions": [],
            }
        )
