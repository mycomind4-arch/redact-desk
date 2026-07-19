import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from uuid import uuid4

from .models import (
    ApiKeyRecord,
    AuthMode,
    AuthRole,
    OrganizationRecord,
    Principal,
)
from .store import Store


@dataclass(frozen=True, repr=False)
class GeneratedCredential:
    plaintext: str
    record: ApiKeyRecord

    def __repr__(self) -> str:
        return f"GeneratedCredential(plaintext=<redacted>, key_prefix={self.record.key_prefix!r})"


def credential_digest(secret: str, pepper: str) -> str:
    return hmac.new(pepper.encode(), secret.encode(), hashlib.sha256).hexdigest()


def split_credential(value: str) -> tuple[str, str] | None:
    try:
        prefix, secret = value.split(".", 1)
    except ValueError:
        return None
    if len(prefix) != 12 or not prefix.isalnum() or len(secret) < 32:
        return None
    return prefix, secret


async def generate_credential(
    store: Store,
    organization: OrganizationRecord,
    role: AuthRole,
    actor: str,
    pepper: str,
) -> GeneratedCredential:
    if not organization.active:
        raise ValueError("Credentials cannot be created for an inactive organization.")
    if not actor.strip():
        raise ValueError("Credential actor label is required.")
    if not pepper.strip():
        raise ValueError("A non-empty credential pepper is required.")

    prefix = secrets.token_hex(6)
    secret = secrets.token_urlsafe(32)
    record = ApiKeyRecord(
        id=f"key_{uuid4().hex}",
        organization_id=organization.id,
        key_prefix=prefix,
        key_digest=credential_digest(secret, pepper),
        role=role,
        actor_label=actor.strip(),
        active=True,
        created_at=datetime.now(timezone.utc),
    )
    await store.create_api_key(record)
    return GeneratedCredential(plaintext=f"{prefix}.{secret}", record=record)


async def authenticate_credential(
    store: Store, plaintext: str, pepper: str
) -> Principal | None:
    parsed = split_credential(plaintext)
    if parsed is None or not pepper.strip():
        return None
    prefix, secret = parsed
    record = await store.get_api_key_by_prefix(prefix)
    if record is None or not record.active or record.revoked_at is not None:
        return None

    actual = credential_digest(secret, pepper)
    if not hmac.compare_digest(record.key_digest, actual):
        return None

    organization = await store.get_organization(record.organization_id)
    if organization is None or not organization.active:
        return None

    await store.mark_api_key_used(record.id)
    return Principal(
        organization_id=organization.id,
        organization_slug=organization.slug,
        actor=record.actor_label,
        role=record.role,
        credential_id=record.id,
        auth_mode=AuthMode.API_KEY,
    )


def role_allows(principal: Principal, required: AuthRole) -> bool:
    if required is AuthRole.REVIEWER:
        return principal.role in {AuthRole.REVIEWER, AuthRole.RELEASE_MANAGER}
    return principal.role is AuthRole.RELEASE_MANAGER
