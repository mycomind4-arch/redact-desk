import json
import os
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from redact_desk.auth import authenticate_credential
from redact_desk.store import Store


def _environment(tmp_path: Path, pepper: str) -> dict[str, str]:
    environment = os.environ.copy()
    environment.update(
        {
            "REDACT_DESK_ENV": "test",
            "REDACT_DESK_AUTH_MODE": "api_key",
            "REDACT_DESK_API_KEY_PEPPER": pepper,
            "REDACT_DESK_DATABASE_PATH": str(tmp_path / "redact-desk.db"),
            "REDACT_DESK_STORAGE_ROOT": str(tmp_path / "files"),
        }
    )
    return environment


def _run_cli(tmp_path: Path, pepper: str, *arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "redact_desk.admin_cli", *arguments],
        check=False,
        capture_output=True,
        text=True,
        env=_environment(tmp_path, pepper),
    )


def test_admin_cli_is_registered_as_project_script() -> None:
    project = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))

    assert project["project"]["scripts"]["redact-desk-admin"] == "redact_desk.admin_cli:main"


@pytest.mark.asyncio
async def test_cli_emits_plaintext_once_and_revocation_blocks_authentication(
    tmp_path, pepper
) -> None:
    created_org = _run_cli(
        tmp_path,
        pepper,
        "organization",
        "create",
        "--slug",
        "records",
        "--name",
        "Records Office",
    )
    assert created_org.returncode == 0, created_org.stderr

    created_key = _run_cli(
        tmp_path,
        pepper,
        "credential",
        "create",
        "--organization",
        "records",
        "--role",
        "reviewer",
        "--actor",
        "Records Reviewer",
    )
    assert created_key.returncode == 0, created_key.stderr
    created = json.loads(created_key.stdout)
    plaintext = created["plaintext"]
    prefix = created["prefix"]
    assert plaintext.startswith(f"{prefix}.")
    assert created_key.stdout.count(plaintext) == 1

    listed = _run_cli(
        tmp_path,
        pepper,
        "credential",
        "list",
        "--organization",
        "records",
    )
    assert listed.returncode == 0, listed.stderr
    listed_payload = json.loads(listed.stdout)
    assert listed_payload == [
        {
            "active": True,
            "actor": "Records Reviewer",
            "created_at": created["created_at"],
            "id": created["id"],
            "last_used_at": None,
            "organization_id": created["organization_id"],
            "prefix": prefix,
            "revoked_at": None,
            "role": "reviewer",
        }
    ]
    assert plaintext not in listed.stdout
    assert "key_digest" not in listed.stdout

    store = Store(str(tmp_path / "redact-desk.db"))
    authenticated = await authenticate_credential(store, plaintext, pepper)
    assert authenticated is not None
    assert authenticated.actor == "Records Reviewer"

    revoked = _run_cli(
        tmp_path,
        pepper,
        "credential",
        "revoke",
        "--prefix",
        prefix,
    )
    assert revoked.returncode == 0, revoked.stderr
    assert json.loads(revoked.stdout) == {"prefix": prefix, "revoked": True}
    assert await authenticate_credential(store, plaintext, pepper) is None


def test_cli_list_never_serializes_stored_digest(tmp_path, pepper) -> None:
    assert _run_cli(
        tmp_path,
        pepper,
        "organization",
        "create",
        "--slug",
        "legal",
        "--name",
        "Legal Office",
    ).returncode == 0
    created = _run_cli(
        tmp_path,
        pepper,
        "credential",
        "create",
        "--organization",
        "legal",
        "--role",
        "release_manager",
        "--actor",
        "Release Officer",
    )
    assert created.returncode == 0, created.stderr

    listed = _run_cli(tmp_path, pepper, "credential", "list")
    assert listed.returncode == 0, listed.stderr
    assert "digest" not in listed.stdout.lower()
    assert "plaintext" not in listed.stdout.lower()
