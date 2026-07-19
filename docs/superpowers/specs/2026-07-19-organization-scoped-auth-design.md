# RedactDesk Organization-Scoped Authentication Design

**Date:** 2026-07-19
**Status:** Approved design, pending implementation plan

## Objective

Add a fail-closed authentication and organization-isolation boundary to RedactDesk without changing its evidence-first redaction workflow.

This tranche will require authentication for every `/v1` route, derive organization and actor identity from verified credentials, prevent cross-organization access, remove caller-controlled reviewer identity, and separate review work from release authority.

It will not claim that cloud storage encryption, automated retention, named-user OIDC, billing, or dual-review approval are complete.

## Chosen approach

Use organization-scoped, role-bearing API credentials as the first production boundary.

Reverse-proxy-only authentication is insufficient because RedactDesk itself must enforce ownership and permissions. Immediate OIDC would add provider setup, user provisioning, recovery, and token lifecycle work before the isolation model is proven. The internal principal is designed so OIDC can replace API credentials later without rewriting authorization rules.

## Authentication modes

### Local mode

`REDACT_DESK_AUTH_MODE=local` preserves the current single-user development workflow.

- Allowed only in `development` and `test`.
- Uses a seeded `local` organization.
- Grants release-manager capability for complete local testing.
- Production startup fails if local mode is selected.

### API-credential mode

`REDACT_DESK_AUTH_MODE=api_key` requires a bearer credential for every `/v1` request.

- `/health` remains public.
- Missing, malformed, unknown, or revoked credentials return `401`.
- Valid credentials with insufficient role return `403`.
- Cross-organization resources return `404` to avoid leaking existence.
- Production environments require this mode.

Credentials are generated with strong randomness. The plaintext value is displayed once by an operator CLI. The database stores only a public lookup prefix and a peppered digest. Verification uses constant-time comparison. Plaintext credentials must never appear in logs, audit payloads, committed fixtures, or API responses.

## Roles

### Reviewer

May upload, inspect, analyze, list candidates, and submit decisions and attestations.

May not render or download a release or manifest.

### Release manager

Includes reviewer permissions and may render a fully reviewed document and download its release PDF and manifest.

Dual-review approval remains a later tranche.

## Authenticated principal

Authentication produces one internal principal:

- organization ID and slug;
- actor label;
- role;
- credential record ID when applicable;
- authentication mode.

Routes pass this principal into the service layer. Organization IDs and actor identities are never accepted from request bodies. The local principal has no credential-record ID.

## Data model

Add `organizations` and `api_keys` tables.

Organizations contain an opaque ID, unique slug, display name, active state, and creation time.

Credential records contain an opaque ID, organization ID, public prefix, digest, role, actor label, active state, creation time, last-used time, and revocation time.

Add non-null `organization_id` ownership to:

- documents;
- candidates;
- audit events.

Organization IDs are repeated on child and audit rows so every query can scope directly without trusting a document ID alone.

Required indexes cover organization/document lookups, organization/candidate lookups, organization/audit ordering, unique organization slugs, and unique credential prefixes.

## Migration

Existing local data is preserved through a versioned SQLite migration.

1. Create the seeded `local` organization.
2. Rebuild early tables with organization foreign keys.
3. Backfill all existing documents, candidates, and audit events to `local`.
4. Preserve IDs, hashes, decisions, reviewer history, timestamps, and audit sequence ordering.
5. Enable and verify SQLite foreign-key enforcement.
6. Record the schema version so migration is not rerun blindly.

Historical reviewer strings remain evidence. New review activity derives actor identity from authentication.

## Organization-scoped files

Move from flat directories to:

- `originals/<organization-id>/<document-id>.pdf`
- `releases/<organization-id>/<document-id>-release.pdf`
- `manifests/<organization-id>/<document-id>-manifest.json`

All path construction occurs in one component that receives stored organization and document IDs. Existing files move into the `local` organization directory. Migration is idempotent and fails startup if file movement is incomplete. The application never falls back to a shared legacy path after migration.

The deployment volume remains responsible for encryption at rest. Production documentation must require encrypted storage, but this tranche does not claim to verify infrastructure encryption.

## API changes

`GET /health` remains public. Every existing `/v1` route requires a principal.

The review request contains only:

- attestation;
- decisions.

It no longer accepts `reviewer`. Request models reject extra fields so an old client cannot override authenticated identity.

Audit events record organization ID, authenticated actor, credential-record ID when applicable, and event-specific data. User-initiated upload, analysis, review, and render events use the initiating principal as the audit actor. Purely internal maintenance events may use a system actor but must still carry organization scope and, when triggered by a request, the initiating credential-record ID. Audit rows never record plaintext credentials or digests.

## Store and service boundaries

Every document-oriented store method requires organization ID as a mandatory argument, for example:

- `get_document(organization_id, document_id)`
- `list_candidates(organization_id, document_id)`
- `append_audit(organization_id, document_id, ...)`

No unscoped document lookup remains available. Updates include both organization ID and document ID. A zero-row scoped lookup is treated as not found. Only health and startup code may operate without an authenticated principal.

## Operator CLI

Add a server-side CLI, not an HTTP administration API.

Required operations:

- create organization;
- create credential for an organization and role;
- list credential prefixes, actors, roles, states, and timestamps;
- revoke a credential by prefix.

The generated plaintext value is shown only once. Listing never exposes plaintext or stored digests. Revocation is idempotent. Credentials cannot be created for inactive organizations.

## Error handling and logs

Authentication failures use generic messages and do not reveal whether a prefix, organization, or record exists.

Logs may include request ID, route, status, organization ID after successful authentication, and credential-record ID after successful authentication.

Logs must not include authorization headers, plaintext credentials, digests, candidate text previews, or document contents.

Distributed throttling remains a deployment requirement and is not represented as complete by this tranche.

## Startup validation

Startup fails when:

- a non-development environment is not using API-credential mode;
- API-credential mode lacks its server-side pepper;
- database or file migration is incomplete;
- foreign-key enforcement cannot be verified;
- production still uses repository-default development storage paths.

Startup does not require an active credential because operators may provision one through the CLI. A deployment with none is inaccessible by design.

## Testing

Authentication tests prove health remains public; every `/v1` route rejects missing credentials; invalid and revoked credentials return `401`; plaintext credential material is absent from persistence and responses; and local mode is rejected in production. Tests generate temporary synthetic credentials at runtime and do not commit reusable credential values.

Authorization tests prove reviewers can perform review work but cannot render or download releases, while release managers can complete the workflow. Caller-supplied reviewer identity must be rejected.

Isolation tests create two synthetic organizations and prove that one receives `404` for every document, candidate, review, render, release, and manifest operation belonging to the other. Files and audit rows must remain under the correct organization.

Migration tests prove legacy rows and files move to `local` without changing IDs, hashes, decisions, timestamps, or audit order. Repeated startup must not duplicate data, and interrupted file migration must fail closed and resume safely.

All existing permanent-rendering, manifest, hash-integrity, upload, analysis, and review tests remain mandatory.

## Post-tranche deployment boundary

After implementation, RedactDesk will be suitable for a controlled private-network or tightly restricted pilot deployment.

It will not yet be approved for unrestricted public-internet use. Remaining blockers include distributed rate limiting, verified encrypted storage, configurable retention and secure deletion, backups, named-user OIDC, dual-review release authorization, and scanned-PDF OCR evidence controls.

## Acceptance criteria

The tranche is complete only when:

1. every `/v1` route requires a verified principal;
2. production fails outside API-credential mode;
3. credential values are stored only as peppered digests and can be revoked;
4. one organization cannot observe or mutate another organization's records or files;
5. reviewer identity comes only from authentication;
6. reviewer and release-manager permissions are enforced;
7. legacy metadata and files migrate safely to `local`;
8. the operator CLI provisions and revokes credentials without exposing stored secrets;
9. existing redaction and manifest behavior remains green;
10. CI passes lint and the complete security and workflow test suite.
