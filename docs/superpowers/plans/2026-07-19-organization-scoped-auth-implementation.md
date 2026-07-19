# RedactDesk Organization-Scoped Authentication Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add fail-closed organization-scoped authentication, reviewer/release-manager authorization, tenant-isolated metadata and files, and safe legacy migration without changing RedactDesk's permanent-redaction guarantees.

**Architecture:** Introduce one authenticated `Principal` abstraction used by both local development mode and organization-scoped API credentials. Add a versioned SQLite migration that backfills existing rows to a seeded local organization, require `organization_id` in every document query, move files into organization directories, and make FastAPI dependencies enforce authentication and role requirements before service calls. Keep operator provisioning in a CLI rather than an HTTP administration API.

**Tech Stack:** Python 3.11+, FastAPI, Pydantic 2, pydantic-settings, aiosqlite, standard-library `hashlib`/`hmac`/`secrets`, pytest, pytest-asyncio, httpx/TestClient, SQLite, Docker Compose.

## Global Constraints

- `GET /health` remains public; every `/v1` route requires a verified principal.
- `REDACT_DESK_AUTH_MODE=local` is allowed only when `REDACT_DESK_ENV` is `development` or `test`.
- Non-development environments must use `REDACT_DESK_AUTH_MODE=api_key` and a configured server-side pepper.
- Plaintext credentials are emitted once by the operator CLI and are never persisted, logged, audited, returned by list operations, or committed in tests.
- Reviewer identity and organization identity come only from authentication, never request bodies.
- Cross-organization resource access returns `404`, not `403`.
- Reviewers may upload, inspect, analyze, list candidates, and submit decisions; only release managers may render or download releases/manifests.
- Every document, candidate, and audit query is scoped by both `organization_id` and resource ID.
- Existing rows and files migrate to the seeded `local` organization without changing IDs, hashes, decisions, timestamps, or audit order.
- Existing permanent-rendering, manifest, upload, analysis, review, and hash-integrity tests remain mandatory.
- This tranche does not claim distributed rate limiting, verified infrastructure encryption, automated retention, OIDC, billing, dual review, or OCR controls.

---

## File Structure

### New files

- `src/redact_desk/auth.py` — roles, principals, credential parsing, digesting, verification, and FastAPI-independent authorization helpers.
- `src/redact_desk/migrations.py` — schema versioning, legacy table rebuild, backfill, and migration verification.
- `src/redact_desk/storage.py` — organization-scoped path construction and idempotent legacy file migration.
- `src/redact_desk/admin_cli.py` — create/list organizations, create/list/revoke credentials.
- `tests/conftest.py` — isolated settings, database, storage, app, organization, and runtime-generated credential fixtures.
- `tests/test_auth.py` — credential digest, parsing, revocation, role, and startup-mode tests.
- `tests/test_migrations.py` — legacy schema/data migration and idempotency tests.
- `tests/test_store_isolation.py` — mandatory organization scope on every persistence operation.
- `tests/test_storage.py` — path isolation and legacy file movement tests.
- `tests/test_api_security.py` — health/authentication/authorization/cross-organization API tests.
- `tests/test_admin_cli.py` — operator provisioning and one-time credential display tests.

### Modified files

- `src/redact_desk/config.py` — auth mode, pepper, production-path checks, and startup validation.
- `src/redact_desk/models.py` — roles, principal, organization/credential records, `organization_id`, and reviewer-field removal.
- `src/redact_desk/store.py` — versioned initialization, organization/credential operations, and organization-scoped document methods.
- `src/redact_desk/service.py` — principal-aware workflow and organization-scoped storage/audit operations.
- `src/redact_desk/api.py` — app factory, authentication dependency, role gates, and public health boundary.
- `pyproject.toml` — admin CLI entry point and direct test dependency on httpx.
- `.env.example` — explicit local-mode development configuration and production-required variables.
- `docker-compose.yml` — auth settings passed into the container and local-only defaults made explicit.
- `README.md` — operator workflow and controlled-pilot deployment boundary.
- `.github/workflows/ci.yml` — run the complete security suite under explicit test/local settings.
- `tests/test_models.py` — reject caller-controlled reviewer identity.

---

### Task 1: Authentication Configuration and Domain Models

**Files:**
- Modify: `src/redact_desk/config.py`
- Modify: `src/redact_desk/models.py`
- Modify: `tests/test_models.py`
- Create: `tests/test_auth.py`

**Interfaces:**
- Produces: `AuthMode`, `AuthRole`, `Principal`, `OrganizationRecord`, `ApiKeyRecord`.
- Produces: `Settings.validate_security_boundary() -> None`.
- Consumed by: migration, store, authentication, service, API, and CLI tasks.

- [ ] **Step 1: Write failing model and startup-boundary tests**

Add to `tests/test_auth.py`:

```python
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
```

Replace `tests/test_models.py` construction with:

```python
request = ReviewRequest(
    attestation="I reviewed the complete document and every proposed candidate.",
    decisions=[
        ReviewDecision(
            candidate_id="candidate-1",
            action=DecisionAction.REDACT,
            reason_code="PII-SSN",
        )
    ],
)
assert request.decisions[0].action == DecisionAction.REDACT
```

- [ ] **Step 2: Run tests and verify the expected failures**

Run:

```bash
pytest tests/test_models.py tests/test_auth.py -q
```

Expected: collection/import failures for undefined auth types and a model failure because `ReviewRequest` still accepts/requires `reviewer`.

- [ ] **Step 3: Add the auth/domain models**

Add to `src/redact_desk/models.py`:

```python
from pydantic import BaseModel, ConfigDict, Field


class AuthMode(StrEnum):
    LOCAL = "local"
    API_KEY = "api_key"


class AuthRole(StrEnum):
    REVIEWER = "reviewer"
    RELEASE_MANAGER = "release_manager"


class Principal(BaseModel):
    model_config = ConfigDict(frozen=True)

    organization_id: str
    organization_slug: str
    actor: str
    role: AuthRole
    credential_id: str | None
    auth_mode: AuthMode


class OrganizationRecord(BaseModel):
    id: str
    slug: str
    display_name: str
    active: bool
    created_at: datetime


class ApiKeyRecord(BaseModel):
    id: str
    organization_id: str
    key_prefix: str
    key_digest: str
    role: AuthRole
    actor_label: str
    active: bool
    created_at: datetime
    last_used_at: datetime | None = None
    revoked_at: datetime | None = None
```

Update `DocumentRecord` and `Candidate` with non-null `organization_id: str`. Replace `ReviewRequest` with:

```python
class ReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    attestation: str = Field(min_length=10, max_length=500)
    decisions: list[ReviewDecision] = Field(default_factory=list, max_length=1000)
```

- [ ] **Step 4: Add settings and fail-closed validation**

Update `src/redact_desk/config.py`:

```python
from pydantic import Field, SecretStr

from .models import AuthMode


class Settings(BaseSettings):
    # existing model_config and fields remain
    auth_mode: AuthMode = AuthMode.LOCAL
    api_key_pepper: SecretStr | None = None

    def validate_security_boundary(self) -> None:
        normalized_env = self.env.strip().lower()
        if normalized_env not in {"development", "test"} and self.auth_mode is not AuthMode.API_KEY:
            raise ValueError("Non-development environments require auth_mode=api_key.")
        if self.auth_mode is AuthMode.API_KEY and self.api_key_pepper is None:
            raise ValueError("API-key mode requires REDACT_DESK_API_KEY_PEPPER.")
        if normalized_env not in {"development", "test"}:
            if Path(self.database_path) == Path("./data/redact-desk.db"):
                raise ValueError("Production must configure an explicit database path.")
            if Path(self.storage_root) == Path("./data/files"):
                raise ValueError("Production must configure an explicit storage root.")
```

- [ ] **Step 5: Run focused tests**

Run:

```bash
pytest tests/test_models.py tests/test_auth.py -q
```

Expected: all tests pass.

- [ ] **Step 6: Commit**

```bash
git add src/redact_desk/config.py src/redact_desk/models.py tests/test_models.py tests/test_auth.py
git commit -m "feat: define RedactDesk authentication boundary"
```

---

### Task 2: Versioned SQLite Migration and Legacy Backfill

**Files:**
- Create: `src/redact_desk/migrations.py`
- Modify: `src/redact_desk/store.py`
- Create: `tests/test_migrations.py`

**Interfaces:**
- Consumes: `AuthRole`, `OrganizationRecord`, `ApiKeyRecord` from Task 1.
- Produces: `LATEST_SCHEMA_VERSION = 1`.
- Produces: `async migrate_database(database_path: str) -> None`.
- Produces schema tables `schema_meta`, `organizations`, `api_keys`, and organization-scoped workflow tables.

- [ ] **Step 1: Write a legacy-database migration test**

Create `tests/test_migrations.py` with a helper that creates the current pre-auth schema and inserts one document, candidate, and audit event. Add:

```python
@pytest.mark.asyncio
async def test_migration_backfills_legacy_rows_to_local_org(tmp_path) -> None:
    database_path = tmp_path / "legacy.db"
    await create_legacy_database(database_path)

    await migrate_database(str(database_path))

    async with aiosqlite.connect(database_path) as db:
        db.row_factory = aiosqlite.Row
        org = await (await db.execute(
            "SELECT id, slug, active FROM organizations WHERE slug = 'local'"
        )).fetchone()
        document = await (await db.execute(
            "SELECT id, organization_id, original_sha256 FROM documents WHERE id = 'doc-1'"
        )).fetchone()
        candidate = await (await db.execute(
            "SELECT id, organization_id, reviewer FROM candidates WHERE id = 'candidate-1'"
        )).fetchone()
        audit = await (await db.execute(
            "SELECT sequence, organization_id, actor FROM audit_events WHERE sequence = 1"
        )).fetchone()
        version = await (await db.execute(
            "SELECT version FROM schema_meta WHERE singleton = 1"
        )).fetchone()

    assert org["slug"] == "local"
    assert document["organization_id"] == org["id"]
    assert candidate["organization_id"] == org["id"]
    assert audit["organization_id"] == org["id"]
    assert document["original_sha256"] == "original-hash"
    assert candidate["reviewer"] == "Historical Reviewer"
    assert audit["sequence"] == 1
    assert version["version"] == LATEST_SCHEMA_VERSION
```

Add a second test calling `migrate_database` twice and asserting counts and audit sequence remain unchanged.

- [ ] **Step 2: Run migration tests and verify failure**

```bash
pytest tests/test_migrations.py -q
```

Expected: import failure because `redact_desk.migrations` does not exist.

- [ ] **Step 3: Implement the versioned migration**

Create `src/redact_desk/migrations.py` with these public constants/functions:

```python
LATEST_SCHEMA_VERSION = 1
LOCAL_ORGANIZATION_ID = "org_local"


async def migrate_database(database_path: str) -> None:
    async with aiosqlite.connect(database_path) as database:
        await database.execute("PRAGMA foreign_keys = ON")
        await database.execute("BEGIN IMMEDIATE")
        try:
            current = await _schema_version(database)
            if current < 1:
                await _migrate_to_v1(database)
            await _verify_schema(database)
            await database.commit()
        except Exception:
            await database.rollback()
            raise
```

`_migrate_to_v1` must:

1. create `schema_meta`, `organizations`, and `api_keys`;
2. insert `org_local` with slug `local` using `INSERT OR IGNORE`;
3. rename legacy workflow tables;
4. create replacement tables with non-null organization foreign keys;
5. copy rows while preserving all existing columns and audit `sequence` values;
6. drop legacy tables;
7. create indexes;
8. set schema version to 1.

Use these constraints in the new schema:

```sql
FOREIGN KEY(organization_id) REFERENCES organizations(id),
UNIQUE(organization_id, id)
```

`api_keys.key_prefix` is globally unique. `_verify_schema` must verify `PRAGMA foreign_keys = 1`, version equals `LATEST_SCHEMA_VERSION`, `local` exists, and no workflow row has a null/unknown organization.

- [ ] **Step 4: Route Store initialization through migrations**

Replace the schema-creation body of `Store.initialize()` with:

```python
from .migrations import migrate_database


async def initialize(self) -> None:
    Path(self.database_path).parent.mkdir(parents=True, exist_ok=True)
    await migrate_database(self.database_path)
```

- [ ] **Step 5: Run focused migration and existing tests**

```bash
pytest tests/test_migrations.py tests/test_models.py -q
```

Expected: pass, including repeat migration.

- [ ] **Step 6: Commit**

```bash
git add src/redact_desk/migrations.py src/redact_desk/store.py tests/test_migrations.py
git commit -m "feat: migrate RedactDesk data to organizations"
```

---

### Task 3: Organization-Scoped Persistence API

**Files:**
- Modify: `src/redact_desk/store.py`
- Create: `tests/test_store_isolation.py`

**Interfaces:**
- Produces organization methods:
  - `create_organization(slug: str, display_name: str) -> OrganizationRecord`
  - `get_organization_by_slug(slug: str) -> OrganizationRecord | None`
- Produces credential methods used in Task 4.
- Changes every workflow method to require `organization_id` as its first resource-scope argument.

- [ ] **Step 1: Write failing isolation tests**

Create `tests/test_store_isolation.py`:

```python
@pytest.mark.asyncio
async def test_document_lookup_requires_matching_organization(store) -> None:
    first = await store.create_organization("first", "First Agency")
    second = await store.create_organization("second", "Second Agency")
    record = document_record(organization_id=first.id, document_id="doc-1")
    await store.create_document(first.id, record)

    assert await store.get_document(first.id, "doc-1") == record
    assert await store.get_document(second.id, "doc-1") is None


@pytest.mark.asyncio
async def test_candidate_and_audit_queries_are_org_scoped(store) -> None:
    first = await store.create_organization("first", "First Agency")
    second = await store.create_organization("second", "Second Agency")
    await seed_document_with_candidate_and_audit(store, first.id, "doc-1")

    assert len(await store.list_candidates(first.id, "doc-1")) == 1
    assert await store.list_candidates(second.id, "doc-1") == []
    assert len(await store.list_audit(first.id, "doc-1")) == 1
    assert await store.list_audit(second.id, "doc-1") == []
```

Add a test proving `update_document(second.id, "doc-1", ...)` raises `KeyError` and does not mutate the first organization's row.

- [ ] **Step 2: Run and verify signature failures**

```bash
pytest tests/test_store_isolation.py -q
```

Expected: failures because current Store methods are unscoped and organization methods do not exist.

- [ ] **Step 3: Implement organization operations**

Add:

```python
async def create_organization(self, slug: str, display_name: str) -> OrganizationRecord:
    record = OrganizationRecord(
        id=f"org_{uuid4().hex}",
        slug=slug,
        display_name=display_name,
        active=True,
        created_at=datetime.now(timezone.utc),
    )
    # INSERT and return record


async def get_organization_by_slug(self, slug: str) -> OrganizationRecord | None:
    # SELECT exact slug and validate into OrganizationRecord
```

Validate slugs in the CLI/task boundary with `^[a-z0-9][a-z0-9-]{1,62}$`.

- [ ] **Step 4: Scope every workflow method**

Change signatures and SQL predicates:

```python
async def create_document(self, organization_id: str, record: DocumentRecord) -> None
async def get_document(self, organization_id: str, document_id: str) -> DocumentRecord | None
async def update_document(self, organization_id: str, document_id: str, ...) -> DocumentRecord
async def replace_candidates(self, organization_id: str, document_id: str, candidates: list[Candidate]) -> None
async def list_candidates(self, organization_id: str, document_id: str) -> list[Candidate]
async def apply_decisions(self, organization_id: str, document_id: str, decisions: list[ReviewDecision], reviewer: str) -> None
async def append_audit(self, organization_id: str, document_id: str, event_type: str, actor: str, payload: dict, credential_id: str | None) -> None
async def list_audit(self, organization_id: str, document_id: str) -> list[dict]
```

Every read/update/delete predicate must include both columns:

```sql
WHERE organization_id = ? AND id = ?
```

Candidate inserts must copy the authenticated organization ID rather than trusting each candidate object independently. `append_audit` must store `organization_id` and optional `credential_id`.

- [ ] **Step 5: Run store and migration tests**

```bash
pytest tests/test_store_isolation.py tests/test_migrations.py -q
```

Expected: pass.

- [ ] **Step 6: Commit**

```bash
git add src/redact_desk/store.py tests/test_store_isolation.py
git commit -m "feat: scope RedactDesk persistence by organization"
```

---

### Task 4: Credential Lifecycle and Operator CLI

**Files:**
- Create: `src/redact_desk/auth.py`
- Create: `src/redact_desk/admin_cli.py`
- Modify: `src/redact_desk/store.py`
- Modify: `pyproject.toml`
- Extend: `tests/test_auth.py`
- Create: `tests/test_admin_cli.py`

**Interfaces:**
- Produces: `GeneratedCredential(plaintext: str, record: ApiKeyRecord)`.
- Produces: `generate_credential(store, organization, role, actor, pepper) -> GeneratedCredential`.
- Produces: `authenticate_credential(store, plaintext, pepper) -> Principal | None`.
- Produces CLI command `redact-desk-admin`.

- [ ] **Step 1: Write credential tests**

Add to `tests/test_auth.py`:

```python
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


@pytest.mark.asyncio
async def test_authentication_returns_principal_and_revocation_blocks_it(store, pepper) -> None:
    organization = await store.create_organization("records", "Records Office")
    generated = await generate_credential(
        store, organization, AuthRole.RELEASE_MANAGER, "Release Officer", pepper
    )

    principal = await authenticate_credential(store, generated.plaintext, pepper)
    assert principal is not None
    assert principal.organization_id == organization.id
    assert principal.role is AuthRole.RELEASE_MANAGER

    await store.revoke_api_key(generated.record.key_prefix)
    assert await authenticate_credential(store, generated.plaintext, pepper) is None
```

- [ ] **Step 2: Run and verify failures**

```bash
pytest tests/test_auth.py -q
```

Expected: failures for missing auth module and credential store methods.

- [ ] **Step 3: Implement digesting and authentication**

Create `src/redact_desk/auth.py`:

```python
import hashlib
import hmac
import secrets
from dataclasses import dataclass


@dataclass(frozen=True)
class GeneratedCredential:
    plaintext: str
    record: ApiKeyRecord


def credential_digest(secret: str, pepper: str) -> str:
    return hmac.new(pepper.encode(), secret.encode(), hashlib.sha256).hexdigest()


def split_credential(value: str) -> tuple[str, str] | None:
    try:
        prefix, secret = value.split(".", 1)
    except ValueError:
        return None
    if len(prefix) != 12 or len(secret) < 32:
        return None
    return prefix, secret
```

`generate_credential` must generate a 12-character public prefix and at least 32 bytes of URL-safe random secret, store only `credential_digest(secret, pepper)`, and return plaintext once. `authenticate_credential` must load by prefix, reject inactive/revoked credentials or inactive organizations, compare digests with `hmac.compare_digest`, update `last_used_at`, and return `Principal`.

- [ ] **Step 4: Implement credential Store methods**

Add:

```python
async def create_api_key(self, record: ApiKeyRecord) -> None
async def get_api_key_by_prefix(self, prefix: str) -> ApiKeyRecord | None
async def mark_api_key_used(self, key_id: str) -> None
async def list_api_keys(self, organization_id: str | None = None) -> list[ApiKeyRecord]
async def revoke_api_key(self, prefix: str) -> bool
```

`revoke_api_key` sets `active = 0` and `revoked_at` and returns `False` only when no matching prefix exists; a second call remains successful and does not change the original revocation timestamp.

- [ ] **Step 5: Implement and test the operator CLI**

Create `src/redact_desk/admin_cli.py` with commands:

```text
organization create --slug <slug> --name <display name>
organization list
credential create --organization <slug> --role reviewer|release_manager --actor <label>
credential list [--organization <slug>]
credential revoke --prefix <prefix>
```

Use `get_settings()`, call `validate_security_boundary()`, initialize the Store, and print JSON for list commands. Only `credential create` prints plaintext, once, to stdout. Add to `pyproject.toml`:

```toml
[project.scripts]
redact-desk-admin = "redact_desk.admin_cli:main"
```

Create `tests/test_admin_cli.py` using a subprocess with a temporary database/storage configuration. Assert create output contains one plaintext value, list output contains prefix/actor/role but not plaintext or digest, and revoke makes authentication fail.

- [ ] **Step 6: Run auth and CLI tests**

```bash
pytest tests/test_auth.py tests/test_admin_cli.py -q
```

Expected: pass.

- [ ] **Step 7: Commit**

```bash
git add src/redact_desk/auth.py src/redact_desk/admin_cli.py src/redact_desk/store.py pyproject.toml tests/test_auth.py tests/test_admin_cli.py
git commit -m "feat: add RedactDesk credential lifecycle"
```

---

### Task 5: Organization-Scoped Storage and Legacy File Migration

**Files:**
- Create: `src/redact_desk/storage.py`
- Modify: `src/redact_desk/config.py`
- Modify: `src/redact_desk/service.py`
- Create: `tests/test_storage.py`

**Interfaces:**
- Produces: `StorageLayout(settings)`.
- Produces methods `original_path(org_id, document_id)`, `release_path(...)`, `manifest_path(...)`.
- Produces: `migrate_legacy_files(document_ids: list[str]) -> None`.

- [ ] **Step 1: Write failing path and migration tests**

Create `tests/test_storage.py`:

```python
def test_paths_are_partitioned_by_organization(settings) -> None:
    layout = StorageLayout(settings)

    first = layout.original_path("org-first", "doc-1")
    second = layout.original_path("org-second", "doc-1")

    assert first != second
    assert first == settings.originals_dir / "org-first" / "doc-1.pdf"


def test_legacy_files_move_to_local_and_migration_is_idempotent(settings) -> None:
    settings.ensure_directories()
    legacy = settings.originals_dir / "doc-1.pdf"
    legacy.write_bytes(b"%PDF-legacy")
    layout = StorageLayout(settings)

    layout.migrate_legacy_files(["doc-1"])
    layout.migrate_legacy_files(["doc-1"])

    destination = layout.original_path(LOCAL_ORGANIZATION_ID, "doc-1")
    assert destination.read_bytes() == b"%PDF-legacy"
    assert not legacy.exists()
```

Add a conflict test: when both legacy and destination exist with different bytes, migration raises `RuntimeError` and does not delete either file.

- [ ] **Step 2: Run and verify import failure**

```bash
pytest tests/test_storage.py -q
```

Expected: import failure because `StorageLayout` is undefined.

- [ ] **Step 3: Implement StorageLayout**

Create `src/redact_desk/storage.py`:

```python
class StorageLayout:
    def __init__(self, settings: Settings):
        self.settings = settings

    @staticmethod
    def _safe_component(value: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9_-]+", value):
            raise ValueError("Invalid storage path component.")
        return value

    def original_path(self, organization_id: str, document_id: str) -> Path:
        return self.settings.originals_dir / self._safe_component(organization_id) / f"{self._safe_component(document_id)}.pdf"
```

Implement corresponding release/manifest methods. Each method creates only its organization parent directory when writing. `migrate_legacy_files` checks originals, releases, and manifests. Use `os.replace` only when destination is absent. If both paths exist, compare SHA-256; delete the legacy copy only when hashes match, otherwise fail closed.

- [ ] **Step 4: Route service path helpers through StorageLayout**

In `RedactionService.__init__`:

```python
self.storage = StorageLayout(settings)
```

Replace flat helper signatures with organization-aware versions:

```python
def original_path(self, organization_id: str, document_id: str) -> Path:
    return self.storage.original_path(organization_id, document_id)
```

Do not yet change workflow signatures; Task 6 completes that change.

- [ ] **Step 5: Run storage tests**

```bash
pytest tests/test_storage.py -q
```

Expected: pass.

- [ ] **Step 6: Commit**

```bash
git add src/redact_desk/storage.py src/redact_desk/service.py tests/test_storage.py
git commit -m "feat: isolate RedactDesk files by organization"
```

---

### Task 6: Principal-Aware Service Workflow and Audit Identity

**Files:**
- Modify: `src/redact_desk/service.py`
- Modify: `src/redact_desk/models.py`
- Create: `tests/test_service_security.py`

**Interfaces:**
- Consumes: `Principal`, organization-scoped Store, and `StorageLayout`.
- Changes service signatures to take `principal` first.
- Produces user-initiated audit events with authenticated actor and credential ID.

- [ ] **Step 1: Write failing service tests**

Create `tests/test_service_security.py` with synthetic PDF fixtures and two principals. Add:

```python
@pytest.mark.asyncio
async def test_upload_uses_principal_organization_and_actor(service, reviewer_principal, pdf_upload) -> None:
    record = await service.upload(reviewer_principal, pdf_upload)

    assert record.organization_id == reviewer_principal.organization_id
    assert service.original_path(reviewer_principal.organization_id, record.id).exists()
    audit = await service.store.list_audit(reviewer_principal.organization_id, record.id)
    assert audit[0]["actor"] == reviewer_principal.actor
    assert audit[0]["credential_id"] == reviewer_principal.credential_id


@pytest.mark.asyncio
async def test_require_document_hides_other_organization(service, reviewer_principal, other_principal, pdf_upload) -> None:
    record = await service.upload(reviewer_principal, pdf_upload)

    with pytest.raises(KeyError):
        await service.require_document(other_principal, record.id)
```

Add a review test proving candidate rows use the principal actor, not any request field.

- [ ] **Step 2: Run and verify signature failures**

```bash
pytest tests/test_service_security.py -q
```

Expected: failures because service methods do not accept principals.

- [ ] **Step 3: Update all service signatures**

Use:

```python
async def upload(self, principal: Principal, upload: UploadFile) -> DocumentRecord
async def analyze(self, principal: Principal, document_id: str) -> AnalysisResponse
async def review(self, principal: Principal, document_id: str, request: ReviewRequest) -> list[Candidate]
async def render(self, principal: Principal, document_id: str) -> RenderResponse
async def require_document(self, principal: Principal, document_id: str) -> DocumentRecord
```

Create documents with `organization_id=principal.organization_id`. Pass the organization ID to every Store and StorageLayout call. For all user-initiated workflow audit events use:

```python
await self.store.append_audit(
    principal.organization_id,
    document_id,
    event_type,
    principal.actor,
    payload,
    principal.credential_id,
)
```

`review()` passes `principal.actor` into `apply_decisions`. `render()` loads audit only within the principal organization and writes the organization ID into the release manifest.

- [ ] **Step 4: Preserve upload rollback behavior**

If metadata or audit persistence fails after writing the original, delete the organization-scoped original before re-raising. If rendering or manifest persistence fails, do not mark the document rendered; delete incomplete release/manifest outputs. Add focused failure-injection tests for both cases.

- [ ] **Step 5: Run service, store, and rendering tests**

```bash
pytest tests/test_service_security.py tests/test_store_isolation.py tests/test_pdf_tools.py -q
```

Expected: pass.

- [ ] **Step 6: Commit**

```bash
git add src/redact_desk/service.py src/redact_desk/models.py tests/test_service_security.py
git commit -m "feat: enforce principal scope in redaction workflow"
```

---

### Task 7: FastAPI Authentication, Role Gates, and App Factory

**Files:**
- Modify: `src/redact_desk/api.py`
- Extend: `src/redact_desk/auth.py`
- Create: `tests/conftest.py`
- Create: `tests/test_api_security.py`
- Modify: `pyproject.toml`

**Interfaces:**
- Produces: `create_app(settings: Settings | None = None, store: Store | None = None) -> FastAPI`.
- Produces dependency `current_principal(...) -> Principal`.
- Produces `require_release_manager(principal) -> Principal`.

- [ ] **Step 1: Add direct test dependency and fixtures**

Add `httpx>=0.28,<1` to the `dev` optional dependency list in `pyproject.toml`.

Create `tests/conftest.py` fixtures that build test settings with `env="test"`, temporary database/storage, explicit `auth_mode`, runtime-generated credentials, Store, `create_app`, and `TestClient`. Do not place a reusable plaintext credential literal in the repository.

- [ ] **Step 2: Write failing API boundary tests**

Create `tests/test_api_security.py`:

```python
def test_health_is_public(client) -> None:
    response = client.get("/health")
    assert response.status_code == 200


def test_every_v1_route_rejects_missing_credentials(api_key_client) -> None:
    requests = [
        ("post", "/v1/documents"),
        ("get", "/v1/documents/missing"),
        ("post", "/v1/documents/missing/analyze"),
        ("get", "/v1/documents/missing/candidates"),
        ("post", "/v1/documents/missing/review"),
        ("post", "/v1/documents/missing/render"),
        ("get", "/v1/documents/missing/release"),
        ("get", "/v1/documents/missing/manifest"),
    ]
    for method, path in requests:
        response = getattr(api_key_client, method)(path)
        assert response.status_code == 401, (method, path, response.text)


def test_reviewer_cannot_render_or_download(reviewer_client, reviewed_document_id) -> None:
    assert reviewer_client.post(f"/v1/documents/{reviewed_document_id}/render").status_code == 403
    assert reviewer_client.get(f"/v1/documents/{reviewed_document_id}/release").status_code == 403
    assert reviewer_client.get(f"/v1/documents/{reviewed_document_id}/manifest").status_code == 403
```

Add invalid/revoked credential tests and release-manager success tests.

- [ ] **Step 3: Refactor API construction**

Replace module-global setup with:

```python
def create_app(settings: Settings | None = None, store: Store | None = None) -> FastAPI:
    resolved_settings = settings or get_settings()
    resolved_store = store or Store(resolved_settings.database_path)
    resolved_service = RedactionService(resolved_settings, resolved_store)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        resolved_settings.validate_security_boundary()
        resolved_settings.ensure_directories()
        await resolved_store.initialize()
        await migrate_storage_for_existing_documents(resolved_store, resolved_service.storage)
        yield

    app = FastAPI(..., lifespan=lifespan)
    app.state.settings = resolved_settings
    app.state.store = resolved_store
    app.state.service = resolved_service
    register_routes(app)
    return app


app = create_app()
```

- [ ] **Step 4: Implement FastAPI credential dependency**

Use `HTTPBearer(auto_error=False)`. In local mode return a frozen local release-manager principal. In API-key mode, missing/malformed/invalid/revoked credentials raise:

```python
HTTPException(status_code=401, detail="Authentication required.")
```

Do not include credential prefixes or lookup outcomes in the response.

Add:

```python
def require_release_manager(principal: Principal = Depends(current_principal)) -> Principal:
    if principal.role is not AuthRole.RELEASE_MANAGER:
        raise HTTPException(status_code=403, detail="Insufficient permission.")
    return principal
```

- [ ] **Step 5: Protect and scope routes**

Every `/v1` route receives `principal: Principal = Depends(current_principal)`. Render/release/manifest use `Depends(require_release_manager)`. Pass principal into every service call. Candidate listing calls scoped Store methods. Keep `/health` free of auth dependencies.

- [ ] **Step 6: Run API security tests**

```bash
pytest tests/test_api_security.py tests/test_auth.py -q
```

Expected: pass.

- [ ] **Step 7: Commit**

```bash
git add src/redact_desk/api.py src/redact_desk/auth.py tests/conftest.py tests/test_api_security.py pyproject.toml
git commit -m "feat: protect RedactDesk API by role"
```

---

### Task 8: End-to-End Organization Isolation and Migration Startup

**Files:**
- Extend: `tests/test_api_security.py`
- Extend: `tests/test_migrations.py`
- Extend: `tests/test_storage.py`
- Modify: `src/redact_desk/api.py`
- Modify: `src/redact_desk/store.py`

**Interfaces:**
- Verifies the complete boundary across API, service, database, files, and audit manifests.

- [ ] **Step 1: Add a two-organization workflow test**

Add:

```python
def test_second_organization_cannot_observe_or_mutate_first_org_document(
    first_client,
    second_client,
    synthetic_pdf_bytes,
) -> None:
    upload = first_client.post(
        "/v1/documents",
        files={"file": ("records.pdf", synthetic_pdf_bytes, "application/pdf")},
    )
    assert upload.status_code == 200
    document_id = upload.json()["id"]

    attempts = [
        second_client.get(f"/v1/documents/{document_id}"),
        second_client.post(f"/v1/documents/{document_id}/analyze"),
        second_client.get(f"/v1/documents/{document_id}/candidates"),
        second_client.post(
            f"/v1/documents/{document_id}/review",
            json={"attestation": "I reviewed every page and candidate.", "decisions": []},
        ),
        second_client.post(f"/v1/documents/{document_id}/render"),
        second_client.get(f"/v1/documents/{document_id}/release"),
        second_client.get(f"/v1/documents/{document_id}/manifest"),
    ]

    assert {response.status_code for response in attempts} == {404}
```

After attempts, assert database rows, files, and audit count remain owned by the first organization.

- [ ] **Step 2: Add startup migration tests**

Build a complete legacy database and flat files, start `TestClient(create_app(...))`, and assert:

- data is available through the local principal;
- files moved to `org_local` paths;
- flat paths no longer exist;
- second startup succeeds without duplicate rows or file movement;
- a conflicting destination causes startup failure before any `/v1` request is accepted.

- [ ] **Step 3: Add explicit store enumeration for startup migration**

Add:

```python
async def list_document_ids(self, organization_id: str) -> list[str]:
    # scoped ordered SELECT
```

At startup, retrieve local document IDs after database migration and call `StorageLayout.migrate_legacy_files`. Do not scan arbitrary filenames as source-of-truth.

- [ ] **Step 4: Run the complete security slice**

```bash
pytest \
  tests/test_auth.py \
  tests/test_admin_cli.py \
  tests/test_migrations.py \
  tests/test_store_isolation.py \
  tests/test_storage.py \
  tests/test_service_security.py \
  tests/test_api_security.py \
  -q
```

Expected: pass.

- [ ] **Step 5: Commit**

```bash
git add src/redact_desk/api.py src/redact_desk/store.py tests/test_api_security.py tests/test_migrations.py tests/test_storage.py
git commit -m "test: prove RedactDesk organization isolation"
```

---

### Task 9: Deployment Configuration, Documentation, and Full Assurance

**Files:**
- Modify: `.env.example`
- Modify: `docker-compose.yml`
- Modify: `README.md`
- Modify: `.github/workflows/ci.yml`
- Modify: `pyproject.toml`
- Test: complete repository suite

**Interfaces:**
- Makes local mode explicit for development.
- Documents production-required API-key mode and encrypted-volume responsibility.
- Keeps remaining public-launch blockers visible.

- [ ] **Step 1: Update environment and Compose defaults**

Set `.env.example`:

```dotenv
REDACT_DESK_ENV=development
REDACT_DESK_AUTH_MODE=local
REDACT_DESK_API_KEY_PEPPER=
REDACT_DESK_DATABASE_PATH=/data/redact-desk.db
REDACT_DESK_STORAGE_ROOT=/data/files
REDACT_DESK_MAX_UPLOAD_MB=50
REDACT_DESK_RENDER_SCALE=2.0
REDACT_DESK_LOG_LEVEL=INFO
```

Pass `REDACT_DESK_AUTH_MODE` and `REDACT_DESK_API_KEY_PEPPER` through `docker-compose.yml`. Keep the default `development/local`; do not provide a default pepper.

- [ ] **Step 2: Update operator and deployment documentation**

README must include exact controlled-pilot sequence:

```bash
export REDACT_DESK_ENV=production
export REDACT_DESK_AUTH_MODE=api_key
export REDACT_DESK_API_KEY_PEPPER="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
export REDACT_DESK_DATABASE_PATH=/encrypted-data/redact-desk.db
export REDACT_DESK_STORAGE_ROOT=/encrypted-data/files
redact-desk-admin organization create --slug records --name "Records Office"
redact-desk-admin credential create --organization records --role release_manager --actor "Release Officer"
uvicorn redact_desk.api:app --host 127.0.0.1 --port 8000
```

State that the plaintext credential is shown once and should be stored in the pilot's approved secret manager. State that the API should still sit behind a private network/reverse proxy and rate limiter. List remaining blockers verbatim from the design.

- [ ] **Step 3: Make CI run explicit test settings and complete suite**

Update `.github/workflows/ci.yml` job environment:

```yaml
env:
  REDACT_DESK_ENV: test
  REDACT_DESK_AUTH_MODE: local
```

Keep read-only permissions. Run:

```yaml
- name: Lint
  run: ruff check src tests
- name: Test
  run: pytest -q
```

- [ ] **Step 4: Run local repository assurance**

```bash
python -m pip install -e ".[dev]"
ruff check src tests
pytest -q
```

Expected: lint passes and the complete suite passes.

- [ ] **Step 5: Verify production fails closed**

Run:

```bash
REDACT_DESK_ENV=production \
REDACT_DESK_AUTH_MODE=local \
REDACT_DESK_DATABASE_PATH=/tmp/redact-desk.db \
REDACT_DESK_STORAGE_ROOT=/tmp/redact-desk-files \
python -c "from redact_desk.config import get_settings; get_settings().validate_security_boundary()"
```

Expected: non-zero exit with a message requiring `api_key` mode.

Run:

```bash
REDACT_DESK_ENV=production \
REDACT_DESK_AUTH_MODE=api_key \
REDACT_DESK_DATABASE_PATH=/tmp/redact-desk.db \
REDACT_DESK_STORAGE_ROOT=/tmp/redact-desk-files \
python -c "from redact_desk.config import get_settings; get_settings().validate_security_boundary()"
```

Expected: non-zero exit because the pepper is missing.

- [ ] **Step 6: Commit**

```bash
git add .env.example docker-compose.yml README.md .github/workflows/ci.yml pyproject.toml
git commit -m "docs: define controlled RedactDesk pilot deployment"
```

- [ ] **Step 7: Open implementation PR and require green CI**

The implementation PR body must state:

- controlled private-pilot readiness only;
- organization/role guarantees delivered;
- migration and cross-organization test evidence;
- no claim of public-internet readiness;
- remaining encryption, retention, rate-limit, OIDC, dual-review, and OCR blockers.

Do not merge until lint and the complete test suite pass and there are no unresolved review threads.

---

## Plan Self-Review Results

- **Spec coverage:** Every design acceptance criterion maps to Tasks 1-9. Credential revocation and one-time display are Task 4; organization-scoped metadata is Tasks 2-3; file migration is Task 5 and startup verification is Task 8; authenticated identity and roles are Tasks 6-7; deployment boundaries are Task 9.
- **Placeholder scan:** No `TBD`, `TODO`, implied test step, or undefined "similar to" instruction remains.
- **Type consistency:** `AuthMode`, `AuthRole`, `Principal`, `OrganizationRecord`, `ApiKeyRecord`, `StorageLayout`, scoped Store signatures, and principal-aware Service signatures are introduced before downstream consumption.
- **Scope check:** The plan deliberately excludes infrastructure encryption verification, retention automation, distributed throttling, OIDC, billing, dual-review release authorization, and OCR. Those remain separate future plans.
