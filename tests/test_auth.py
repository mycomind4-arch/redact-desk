import pytest
from pydantic import ValidationError

from redact_desk.auth import authenticate_credential, generate_credential, split_credential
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


def test_malformed_credentials_are_rejected() -> None:
    assert split_credential("missing-separator") is None
    assert split_credential("short.secret") is None


@pytest.mark.asyncio
async def test_generated_credential_is_stored_only_as_digest(store, pepper) -> None:
    organization = await store.create_organization("records", "Records Office")
    generated = await generate_credential(
        store,
        organization,
        AuthRole.REVIEWER,
        "Records Reviewer",
        pepper,
    )

    stored = await store.get_api_key_by_prefix(generated.record.key_prefix)
    assert stored is not None
    assert stored.key_digest != generated.plaintext
    assert generated.plaintext not in repr(stored)
    assert generated.plaintext not in repr(generated)
    assert generated.record.key_digest not in repr(stored)


@pytest.mark.asyncio
async def test_authentication_returns_principal_and_revocation_blocks_it(
    store, pepper
) -> None:
    organization = await store.create_organization("records", "Records Office")
    generated = await generate_credential(
        store,
        organization,
        AuthRole.RELEASE_MANAGER,
        "Release Officer",
        pepper,
    )

    principal = await authenticate_credential(store, generated.plaintext, pepper)
    assert principal is not None
    assert principal.organization_id == organization.id
    assert principal.role is AuthRole.RELEASE_MANAGER

    used = await store.get_api_key_by_prefix(generated.record.key_prefix)
    assert used is not None
    assert used.last_used_at is not None

    assert await store.revoke_api_key(generated.record.key_prefix) is True
    first_revocation = await store.get_api_key_by_prefix(generated.record.key_prefix)
    assert first_revocation is not None
    assert first_revocation.revoked_at is not None

    assert await store.revoke_api_key(generated.record.key_prefix) is True
    second_revocation = await store.get_api_key_by_prefix(generated.record.key_prefix)
    assert second_revocation is not None
    assert second_revocation.revoked_at == first_revocation.revoked_at
    assert await authenticate_credential(store, generated.plaintext, pepper) is None


@pytest.mark.asyncio
async def test_database_file_is_owner_only_on_posix(tmp_path) -> None:
    import os
    import stat

    from redact_desk.store import Store

    path = tmp_path / "private.db"
    store = Store(str(path))
    await store.initialize()

    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
