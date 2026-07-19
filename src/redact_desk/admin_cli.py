import argparse
import asyncio
import json
import re
import sys
from typing import Any

from .auth import generate_credential
from .config import Settings, get_settings
from .models import ApiKeyRecord, AuthRole, OrganizationRecord
from .store import Store

_SLUG_PATTERN = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")


def _slug(value: str) -> str:
    if not _SLUG_PATTERN.fullmatch(value):
        raise argparse.ArgumentTypeError(
            "Slug must be 2-63 lowercase letters, digits, or hyphens and start alphanumeric."
        )
    return value


def _prefix(value: str) -> str:
    if len(value) != 12 or not value.isalnum():
        raise argparse.ArgumentTypeError("Credential prefix must be 12 alphanumeric characters.")
    return value


def _pepper(settings: Settings) -> str:
    if settings.api_key_pepper is None:
        raise ValueError("Credential operations require REDACT_DESK_API_KEY_PEPPER.")
    value = settings.api_key_pepper.get_secret_value().strip()
    if not value:
        raise ValueError("Credential operations require a non-empty pepper.")
    return value


def _organization_json(record: OrganizationRecord) -> dict[str, Any]:
    return {
        "id": record.id,
        "slug": record.slug,
        "display_name": record.display_name,
        "active": record.active,
        "created_at": record.created_at.isoformat(),
    }


def _credential_json(record: ApiKeyRecord) -> dict[str, Any]:
    return {
        "id": record.id,
        "organization_id": record.organization_id,
        "prefix": record.key_prefix,
        "role": record.role.value,
        "actor": record.actor_label,
        "active": record.active,
        "created_at": record.created_at.isoformat(),
        "last_used_at": record.last_used_at.isoformat() if record.last_used_at else None,
        "revoked_at": record.revoked_at.isoformat() if record.revoked_at else None,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="redact-desk-admin")
    groups = parser.add_subparsers(dest="group", required=True)

    organization = groups.add_parser("organization")
    organization_commands = organization.add_subparsers(dest="command", required=True)
    organization_create = organization_commands.add_parser("create")
    organization_create.add_argument("--slug", type=_slug, required=True)
    organization_create.add_argument("--name", required=True)
    organization_commands.add_parser("list")

    credential = groups.add_parser("credential")
    credential_commands = credential.add_subparsers(dest="command", required=True)
    credential_create = credential_commands.add_parser("create")
    credential_create.add_argument("--organization", type=_slug, required=True)
    credential_create.add_argument(
        "--role",
        choices=[role.value for role in AuthRole],
        required=True,
    )
    credential_create.add_argument("--actor", required=True)
    credential_list = credential_commands.add_parser("list")
    credential_list.add_argument("--organization", type=_slug)
    credential_revoke = credential_commands.add_parser("revoke")
    credential_revoke.add_argument("--prefix", type=_prefix, required=True)
    return parser


async def _run(args: argparse.Namespace) -> Any:
    settings = get_settings()
    settings.validate_security_boundary()
    store = Store(settings.database_path)
    await store.initialize()

    if args.group == "organization" and args.command == "create":
        name = args.name.strip()
        if not name:
            raise ValueError("Organization display name is required.")
        return _organization_json(await store.create_organization(args.slug, name))

    if args.group == "organization" and args.command == "list":
        return [_organization_json(item) for item in await store.list_organizations()]

    if args.group == "credential" and args.command == "create":
        organization = await store.get_organization_by_slug(args.organization)
        if organization is None or not organization.active:
            raise ValueError("Organization was not found or is inactive.")
        generated = await generate_credential(
            store,
            organization,
            AuthRole(args.role),
            args.actor,
            _pepper(settings),
        )
        result = _credential_json(generated.record)
        result["plaintext"] = generated.plaintext
        return result

    if args.group == "credential" and args.command == "list":
        organization_id = None
        if args.organization:
            organization = await store.get_organization_by_slug(args.organization)
            if organization is None:
                raise ValueError("Organization was not found.")
            organization_id = organization.id
        return [
            _credential_json(item)
            for item in await store.list_api_keys(organization_id)
        ]

    if args.group == "credential" and args.command == "revoke":
        if not await store.revoke_api_key(args.prefix):
            raise ValueError("Credential prefix was not found.")
        return {"prefix": args.prefix, "revoked": True}

    raise ValueError("Unsupported administration command.")


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    try:
        result = asyncio.run(_run(args))
    except Exception as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        raise SystemExit(1) from exc
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
