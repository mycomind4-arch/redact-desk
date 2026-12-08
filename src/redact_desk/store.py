import json
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import aiosqlite

from .migrations import migrate_database
from .models import (
    ApiKeyRecord,
    Candidate,
    DocumentRecord,
    DocumentStatus,
    OrganizationRecord,
    ReviewDecision,
)


def utc_now() -> str:
    return datetime.now(UTC).isoformat()


class Store:
    def __init__(self, database_path: str):
        self.database_path = database_path

    @asynccontextmanager
    async def _connect(self) -> AsyncIterator[aiosqlite.Connection]:
        async with aiosqlite.connect(self.database_path) as database:
            database.row_factory = aiosqlite.Row
            await database.execute("PRAGMA foreign_keys = ON")
            yield database

    async def initialize(self) -> None:
        database_path = Path(self.database_path)
        parent = database_path.parent
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name == "posix" and parent not in {Path("."), Path("/"), Path("/tmp"), Path("/var/tmp")}:
            os.chmod(parent, 0o700)
        if os.name == "posix":
            descriptor = os.open(database_path, os.O_CREAT | os.O_RDWR, 0o600)
            os.close(descriptor)
            os.chmod(database_path, 0o600)
        await migrate_database(self.database_path)
        if os.name == "posix":
            os.chmod(database_path, 0o600)
            for suffix in ("-wal", "-shm"):
                sidecar = Path(f"{self.database_path}{suffix}")
                if sidecar.exists():
                    os.chmod(sidecar, 0o600)

    async def create_organization(self, slug: str, display_name: str) -> OrganizationRecord:
        record = OrganizationRecord(
            id=f"org_{uuid4().hex}",
            slug=slug,
            display_name=display_name,
            active=True,
            created_at=datetime.now(UTC),
        )
        async with self._connect() as database:
            await database.execute(
                """
                INSERT INTO organizations(id, slug, display_name, active, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    record.id,
                    record.slug,
                    record.display_name,
                    int(record.active),
                    record.created_at.isoformat(),
                ),
            )
            await database.commit()
        return record

    async def get_organization_by_slug(self, slug: str) -> OrganizationRecord | None:
        async with self._connect() as database:
            row = await (
                await database.execute(
                    "SELECT id, slug, display_name, active, created_at "
                    "FROM organizations WHERE slug = ?",
                    (slug,),
                )
            ).fetchone()
        return OrganizationRecord.model_validate(dict(row)) if row else None

    async def get_organization(self, organization_id: str) -> OrganizationRecord | None:
        async with self._connect() as database:
            row = await (
                await database.execute(
                    "SELECT id, slug, display_name, active, created_at "
                    "FROM organizations WHERE id = ?",
                    (organization_id,),
                )
            ).fetchone()
        return OrganizationRecord.model_validate(dict(row)) if row else None

    async def list_organizations(self) -> list[OrganizationRecord]:
        async with self._connect() as database:
            rows = await (
                await database.execute(
                    """
                    SELECT id, slug, display_name, active, created_at
                    FROM organizations ORDER BY slug
                    """
                )
            ).fetchall()
        return [OrganizationRecord.model_validate(dict(row)) for row in rows]

    async def create_api_key(self, record: ApiKeyRecord) -> None:
        organization = await self.get_organization(record.organization_id)
        if organization is None or not organization.active:
            raise ValueError("Credentials require an active organization.")
        async with self._connect() as database:
            await database.execute(
                """
                INSERT INTO api_keys(
                    id, organization_id, key_prefix, key_digest, role, actor_label,
                    active, created_at, last_used_at, revoked_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.id,
                    record.organization_id,
                    record.key_prefix,
                    record.key_digest,
                    record.role.value,
                    record.actor_label,
                    int(record.active),
                    record.created_at.isoformat(),
                    record.last_used_at.isoformat() if record.last_used_at else None,
                    record.revoked_at.isoformat() if record.revoked_at else None,
                ),
            )
            await database.commit()

    async def get_api_key_by_prefix(self, prefix: str) -> ApiKeyRecord | None:
        async with self._connect() as database:
            row = await (
                await database.execute(
                    "SELECT * FROM api_keys WHERE key_prefix = ?",
                    (prefix,),
                )
            ).fetchone()
        return ApiKeyRecord.model_validate(dict(row)) if row else None

    async def mark_api_key_used(self, key_id: str) -> None:
        async with self._connect() as database:
            await database.execute(
                "UPDATE api_keys SET last_used_at = ? WHERE id = ?",
                (utc_now(), key_id),
            )
            await database.commit()

    async def list_api_keys(
        self, organization_id: str | None = None
    ) -> list[ApiKeyRecord]:
        async with self._connect() as database:
            if organization_id is None:
                rows = await (
                    await database.execute("SELECT * FROM api_keys ORDER BY created_at, id")
                ).fetchall()
            else:
                rows = await (
                    await database.execute(
                        """
                        SELECT * FROM api_keys
                        WHERE organization_id = ? ORDER BY created_at, id
                        """,
                        (organization_id,),
                    )
                ).fetchall()
        return [ApiKeyRecord.model_validate(dict(row)) for row in rows]

    async def revoke_api_key(self, prefix: str) -> bool:
        async with self._connect() as database:
            row = await (
                await database.execute(
                    "SELECT id, revoked_at FROM api_keys WHERE key_prefix = ?",
                    (prefix,),
                )
            ).fetchone()
            if row is None:
                return False
            if row["revoked_at"] is None:
                await database.execute(
                    """
                    UPDATE api_keys SET active = 0, revoked_at = ?
                    WHERE key_prefix = ?
                    """,
                    (utc_now(), prefix),
                )
                await database.commit()
            return True

    async def create_document(self, organization_id: str, record: DocumentRecord) -> None:
        if record.organization_id != organization_id:
            raise ValueError("Document organization does not match the authenticated scope.")
        async with self._connect() as database:
            await database.execute(
                """
                INSERT INTO documents(
                    id, organization_id, original_filename, original_sha256, status,
                    page_count, output_sha256, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.id,
                    organization_id,
                    record.original_filename,
                    record.original_sha256,
                    record.status.value,
                    record.page_count,
                    record.output_sha256,
                    record.created_at.isoformat(),
                    record.updated_at.isoformat(),
                ),
            )
            await database.commit()

    async def list_documents(self, organization_id: str) -> list[DocumentRecord]:
        async with self._connect() as database:
            rows = await (
                await database.execute(
                    """
                    SELECT * FROM documents
                    WHERE organization_id = ? ORDER BY created_at, id
                    """,
                    (organization_id,),
                )
            ).fetchall()
        return [DocumentRecord.model_validate(dict(row)) for row in rows]

    async def get_document(
        self, organization_id: str, document_id: str
    ) -> DocumentRecord | None:
        async with self._connect() as database:
            row = await (
                await database.execute(
                    "SELECT * FROM documents WHERE organization_id = ? AND id = ?",
                    (organization_id, document_id),
                )
            ).fetchone()
        return DocumentRecord.model_validate(dict(row)) if row else None

    async def delete_document(self, organization_id: str, document_id: str) -> bool:
        async with self._connect() as database:
            await database.execute("BEGIN IMMEDIATE")
            try:
                audit = await (
                    await database.execute(
                        "SELECT 1 FROM audit_events WHERE organization_id = ? AND document_id = ? LIMIT 1",
                        (organization_id, document_id),
                    )
                ).fetchone()
                if audit is not None:
                    raise ValueError("Documents with audit history cannot be deleted.")
                await database.execute(
                    "DELETE FROM candidates WHERE organization_id = ? AND document_id = ?",
                    (organization_id, document_id),
                )
                await database.execute(
                    "DELETE FROM documents WHERE organization_id = ? AND id = ?",
                    (organization_id, document_id),
                )
                changed = await (await database.execute("SELECT changes()" )).fetchone()
                await database.commit()
            except Exception:
                await database.rollback()
                raise
        return bool(changed and changed[0])

    async def update_document(
        self,
        organization_id: str,
        document_id: str,
        *,
        status: DocumentStatus,
        page_count: int | None = None,
        output_sha256: str | None = None,
    ) -> DocumentRecord:
        now = utc_now()
        async with self._connect() as database:
            await database.execute(
                """
                UPDATE documents SET
                    status = ?,
                    page_count = COALESCE(?, page_count),
                    output_sha256 = COALESCE(?, output_sha256),
                    updated_at = ?
                WHERE organization_id = ? AND id = ?
                """,
                (
                    status.value,
                    page_count,
                    output_sha256,
                    now,
                    organization_id,
                    document_id,
                ),
            )
            changed = await (await database.execute("SELECT changes()" )).fetchone()
            if changed is None or changed[0] == 0:
                await database.rollback()
                raise KeyError(document_id)
            await database.commit()
        record = await self.get_document(organization_id, document_id)
        if record is None:
            raise KeyError(document_id)
        return record

    async def finalize_analysis(
        self,
        organization_id: str,
        document_id: str,
        page_count: int,
        candidates: list[Candidate],
        actor: str,
        payload: dict,
        credential_id: str | None,
    ) -> tuple[DocumentRecord, list[Candidate]]:
        async with self._connect() as database:
            await database.execute("BEGIN IMMEDIATE")
            try:
                await self._validate_credential_scope(database, organization_id, credential_id)
                document = await (
                    await database.execute(
                        "SELECT status FROM documents WHERE organization_id = ? AND id = ?",
                        (organization_id, document_id),
                    )
                ).fetchone()
                if document is None:
                    raise KeyError(document_id)
                if document["status"] == DocumentStatus.RENDERED.value:
                    raise ValueError("Rendered records cannot be reanalyzed.")
                if any(
                    item.organization_id != organization_id or item.document_id != document_id
                    for item in candidates
                ):
                    raise ValueError("Analysis candidates do not match the document scope.")

                await database.execute(
                    "DELETE FROM candidates WHERE organization_id = ? AND document_id = ?",
                    (organization_id, document_id),
                )
                if candidates:
                    await database.executemany(
                        """
                        INSERT INTO candidates(
                            id, organization_id, document_id, page_number, entity_type,
                            text_preview, score, boxes_json, decision, reason_code,
                            reviewer, reviewed_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        [
                            (
                                item.id, organization_id, document_id, item.page_number,
                                item.entity_type, item.text_preview, item.score,
                                json.dumps([box.model_dump() for box in item.boxes]),
                                item.decision.value if item.decision else None,
                                item.reason_code, item.reviewer,
                                item.reviewed_at.isoformat() if item.reviewed_at else None,
                            )
                            for item in candidates
                        ],
                    )
                await database.execute(
                    """
                    UPDATE documents SET status = ?, page_count = ?, updated_at = ?
                    WHERE organization_id = ? AND id = ?
                    """,
                    (DocumentStatus.ANALYZED.value, page_count, utc_now(), organization_id, document_id),
                )
                await database.execute(
                    """
                    INSERT INTO audit_events(
                        organization_id, document_id, event_type, actor,
                        credential_id, payload_json, created_at
                    ) VALUES (?, ?, 'document.analyzed', ?, ?, ?, ?)
                    """,
                    (organization_id, document_id, actor, credential_id, json.dumps(payload, sort_keys=True), utc_now()),
                )
                await database.commit()
            except Exception:
                await database.rollback()
                raise
        record = await self.get_document(organization_id, document_id)
        if record is None:
            raise KeyError(document_id)
        return record, await self.list_candidates(organization_id, document_id)

    async def finalize_review(
        self,
        organization_id: str,
        document_id: str,
        decisions: list[ReviewDecision],
        reviewer: str,
        actor: str,
        payload: dict,
        credential_id: str | None,
    ) -> list[Candidate]:
        decision_ids = [item.candidate_id for item in decisions]
        if len(decision_ids) != len(set(decision_ids)):
            raise ValueError("A candidate may only receive one decision per review submission.")

        async with self._connect() as database:
            await database.execute("BEGIN IMMEDIATE")
            try:
                await self._validate_credential_scope(database, organization_id, credential_id)
                document = await (
                    await database.execute(
                        "SELECT status FROM documents WHERE organization_id = ? AND id = ?",
                        (organization_id, document_id),
                    )
                ).fetchone()
                if document is None:
                    raise KeyError(document_id)
                if document["status"] not in {DocumentStatus.ANALYZED.value, DocumentStatus.REVIEWED.value}:
                    raise ValueError("Document must be analyzed before review.")

                known_rows = await (
                    await database.execute(
                        "SELECT id FROM candidates WHERE organization_id = ? AND document_id = ?",
                        (organization_id, document_id),
                    )
                ).fetchall()
                known = {row["id"] for row in known_rows}
                unknown = [item.candidate_id for item in decisions if item.candidate_id not in known]
                if unknown:
                    raise ValueError(f"Unknown candidate IDs: {', '.join(unknown)}")

                for item in decisions:
                    await database.execute(
                        """
                        UPDATE candidates SET
                            decision = ?, reason_code = ?, reviewer = ?, reviewed_at = ?
                        WHERE organization_id = ? AND document_id = ? AND id = ?
                        """,
                        (item.action.value, item.reason_code, reviewer, utc_now(), organization_id, document_id, item.candidate_id),
                    )
                pending_row = await (
                    await database.execute(
                        "SELECT COUNT(*) FROM candidates WHERE organization_id = ? AND document_id = ? AND decision IS NULL",
                        (organization_id, document_id),
                    )
                ).fetchone()
                pending_count = int(pending_row[0]) if pending_row else 0
                status = DocumentStatus.REVIEWED if pending_count == 0 else DocumentStatus.ANALYZED
                await database.execute(
                    "UPDATE documents SET status = ?, updated_at = ? WHERE organization_id = ? AND id = ?",
                    (status.value, utc_now(), organization_id, document_id),
                )
                audit_payload = {**payload, "pending_count": pending_count}
                await database.execute(
                    """
                    INSERT INTO audit_events(
                        organization_id, document_id, event_type, actor,
                        credential_id, payload_json, created_at
                    ) VALUES (?, ?, 'document.review_attested', ?, ?, ?, ?)
                    """,
                    (organization_id, document_id, actor, credential_id, json.dumps(audit_payload, sort_keys=True), utc_now()),
                )
                await database.commit()
            except Exception:
                await database.rollback()
                raise
        return await self.list_candidates(organization_id, document_id)

    async def replace_candidates(
        self,
        organization_id: str,
        document_id: str,
        candidates: list[Candidate],
    ) -> None:
        async with self._connect() as database:
            await database.execute(
                "DELETE FROM candidates WHERE organization_id = ? AND document_id = ?",
                (organization_id, document_id),
            )
            if candidates:
                await database.executemany(
                    """
                    INSERT INTO candidates(
                        id, organization_id, document_id, page_number, entity_type,
                        text_preview, score, boxes_json, decision, reason_code,
                        reviewer, reviewed_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            item.id,
                            organization_id,
                            document_id,
                            item.page_number,
                            item.entity_type,
                            item.text_preview,
                            item.score,
                            json.dumps([box.model_dump() for box in item.boxes]),
                            item.decision.value if item.decision else None,
                            item.reason_code,
                            item.reviewer,
                            item.reviewed_at.isoformat() if item.reviewed_at else None,
                        )
                        for item in candidates
                    ],
                )
            await database.commit()

    async def list_candidates(
        self, organization_id: str, document_id: str
    ) -> list[Candidate]:
        async with self._connect() as database:
            rows = await (
                await database.execute(
                    """
                    SELECT * FROM candidates
                    WHERE organization_id = ? AND document_id = ?
                    ORDER BY page_number, id
                    """,
                    (organization_id, document_id),
                )
            ).fetchall()
        results = []
        for row in rows:
            data = dict(row)
            data["boxes"] = json.loads(data.pop("boxes_json"))
            results.append(Candidate.model_validate(data))
        return results

    async def apply_decisions(
        self,
        organization_id: str,
        document_id: str,
        decisions: list[ReviewDecision],
        reviewer: str,
    ) -> None:
        known = {
            candidate.id
            for candidate in await self.list_candidates(organization_id, document_id)
        }
        unknown = [item.candidate_id for item in decisions if item.candidate_id not in known]
        if unknown:
            raise ValueError(f"Unknown candidate IDs: {', '.join(unknown)}")

        async with self._connect() as database:
            for item in decisions:
                await database.execute(
                    """
                    UPDATE candidates SET
                        decision = ?, reason_code = ?, reviewer = ?, reviewed_at = ?
                    WHERE organization_id = ? AND document_id = ? AND id = ?
                    """,
                    (
                        item.action.value,
                        item.reason_code,
                        reviewer,
                        utc_now(),
                        organization_id,
                        document_id,
                        item.candidate_id,
                    ),
                )
            await database.commit()

    async def _validate_credential_scope(
        self,
        database: aiosqlite.Connection,
        organization_id: str,
        credential_id: str | None,
    ) -> None:
        if credential_id is None:
            return
        key = await (
            await database.execute(
                """
                SELECT 1 FROM api_keys
                WHERE organization_id = ? AND id = ?
                """,
                (organization_id, credential_id),
            )
        ).fetchone()
        if key is None:
            raise ValueError("Audit credential does not belong to the organization.")

    async def append_audit(
        self,
        organization_id: str,
        document_id: str,
        event_type: str,
        actor: str,
        payload: dict,
        credential_id: str | None,
    ) -> None:
        async with self._connect() as database:
            await self._validate_credential_scope(database, organization_id, credential_id)
            await database.execute(
                """
                INSERT INTO audit_events(
                    organization_id, document_id, event_type, actor,
                    credential_id, payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    organization_id,
                    document_id,
                    event_type,
                    actor,
                    credential_id,
                    json.dumps(payload, sort_keys=True),
                    utc_now(),
                ),
            )
            await database.commit()

    async def finalize_render(
        self,
        organization_id: str,
        document_id: str,
        output_sha256: str,
        actor: str,
        payload: dict,
        credential_id: str | None,
    ) -> tuple[DocumentRecord, int]:
        async with self._connect() as database:
            await database.execute("BEGIN IMMEDIATE")
            try:
                await self._validate_credential_scope(
                    database, organization_id, credential_id
                )
                await database.execute(
                    """
                    UPDATE documents SET
                        status = ?, output_sha256 = ?, updated_at = ?
                    WHERE organization_id = ? AND id = ? AND status = ?
                    """,
                    (
                        DocumentStatus.RENDERED.value,
                        output_sha256,
                        utc_now(),
                        organization_id,
                        document_id,
                        DocumentStatus.REVIEWED.value,
                    ),
                )
                changed = await (await database.execute("SELECT changes()" )).fetchone()
                if changed is None or changed[0] == 0:
                    raise KeyError(document_id)
                cursor = await database.execute(
                    """
                    INSERT INTO audit_events(
                        organization_id, document_id, event_type, actor,
                        credential_id, payload_json, created_at
                    ) VALUES (?, ?, 'release.rendered', ?, ?, ?, ?)
                    """,
                    (
                        organization_id,
                        document_id,
                        actor,
                        credential_id,
                        json.dumps(payload, sort_keys=True),
                        utc_now(),
                    ),
                )
                sequence = int(cursor.lastrowid)
                await database.commit()
            except Exception:
                await database.rollback()
                raise
        record = await self.get_document(organization_id, document_id)
        if record is None:
            raise KeyError(document_id)
        return record, sequence

    async def rollback_render(
        self, organization_id: str, document_id: str, audit_sequence: int
    ) -> None:
        async with self._connect() as database:
            await database.execute("BEGIN IMMEDIATE")
            try:
                rendered_event = await (
                    await database.execute(
                        """
                        SELECT actor, credential_id FROM audit_events
                        WHERE sequence = ? AND organization_id = ? AND document_id = ?
                          AND event_type = 'release.rendered'
                        """,
                        (audit_sequence, organization_id, document_id),
                    )
                ).fetchone()
                if rendered_event is None:
                    raise KeyError(audit_sequence)

                await database.execute(
                    """
                    UPDATE documents SET
                        status = ?, output_sha256 = NULL, updated_at = ?
                    WHERE organization_id = ? AND id = ? AND status = ?
                    """,
                    (
                        DocumentStatus.REVIEWED.value,
                        utc_now(),
                        organization_id,
                        document_id,
                        DocumentStatus.RENDERED.value,
                    ),
                )
                changed = await (await database.execute("SELECT changes()")).fetchone()
                if changed is None or changed[0] == 0:
                    raise KeyError(document_id)

                await database.execute(
                    """
                    INSERT INTO audit_events(
                        organization_id, document_id, event_type, actor,
                        credential_id, payload_json, created_at
                    ) VALUES (?, ?, 'release.render_rolled_back', ?, ?, ?, ?)
                    """,
                    (
                        organization_id,
                        document_id,
                        "system:render-rollback",
                        rendered_event["credential_id"],
                        json.dumps({"rolled_back_event_sequence": audit_sequence}, sort_keys=True),
                        utc_now(),
                    ),
                )
                await database.commit()
            except Exception:
                await database.rollback()
                raise

    async def list_audit(self, organization_id: str, document_id: str) -> list[dict]:
        async with self._connect() as database:
            rows = await (
                await database.execute(
                    """
                    SELECT sequence, organization_id, document_id, event_type, actor,
                           credential_id, payload_json, created_at
                    FROM audit_events
                    WHERE organization_id = ? AND document_id = ?
                    ORDER BY sequence
                    """,
                    (organization_id, document_id),
                )
            ).fetchall()
        return [dict(row) for row in rows]
