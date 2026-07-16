import json
from datetime import datetime, timezone
from pathlib import Path

import aiosqlite

from .models import Candidate, DocumentRecord, DocumentStatus, ReviewDecision


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Store:
    def __init__(self, database_path: str):
        self.database_path = database_path

    async def initialize(self) -> None:
        Path(self.database_path).parent.mkdir(parents=True, exist_ok=True)
        async with aiosqlite.connect(self.database_path) as database:
            await database.executescript(
                """
                CREATE TABLE IF NOT EXISTS documents (
                    id TEXT PRIMARY KEY,
                    original_filename TEXT NOT NULL,
                    original_sha256 TEXT NOT NULL,
                    status TEXT NOT NULL,
                    page_count INTEGER,
                    output_sha256 TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS candidates (
                    id TEXT PRIMARY KEY,
                    document_id TEXT NOT NULL,
                    page_number INTEGER NOT NULL,
                    entity_type TEXT NOT NULL,
                    text_preview TEXT NOT NULL,
                    score REAL NOT NULL,
                    boxes_json TEXT NOT NULL,
                    decision TEXT,
                    reason_code TEXT,
                    reviewer TEXT,
                    reviewed_at TEXT,
                    FOREIGN KEY(document_id) REFERENCES documents(id)
                );

                CREATE TABLE IF NOT EXISTS audit_events (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    document_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_candidates_document
                    ON candidates(document_id);
                CREATE INDEX IF NOT EXISTS idx_audit_document
                    ON audit_events(document_id, sequence);
                """
            )
            await database.commit()

    async def create_document(self, record: DocumentRecord) -> None:
        async with aiosqlite.connect(self.database_path) as database:
            await database.execute(
                """
                INSERT INTO documents(
                    id, original_filename, original_sha256, status,
                    page_count, output_sha256, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.id,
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

    async def get_document(self, document_id: str) -> DocumentRecord | None:
        async with aiosqlite.connect(self.database_path) as database:
            database.row_factory = aiosqlite.Row
            cursor = await database.execute(
                "SELECT * FROM documents WHERE id = ?",
                (document_id,),
            )
            row = await cursor.fetchone()
            return DocumentRecord.model_validate(dict(row)) if row else None

    async def update_document(
        self,
        document_id: str,
        *,
        status: DocumentStatus,
        page_count: int | None = None,
        output_sha256: str | None = None,
    ) -> DocumentRecord:
        now = utc_now()
        async with aiosqlite.connect(self.database_path) as database:
            await database.execute(
                """
                UPDATE documents SET
                    status = ?,
                    page_count = COALESCE(?, page_count),
                    output_sha256 = COALESCE(?, output_sha256),
                    updated_at = ?
                WHERE id = ?
                """,
                (status.value, page_count, output_sha256, now, document_id),
            )
            await database.commit()
        record = await self.get_document(document_id)
        if record is None:
            raise KeyError(document_id)
        return record

    async def replace_candidates(self, document_id: str, candidates: list[Candidate]) -> None:
        async with aiosqlite.connect(self.database_path) as database:
            await database.execute("DELETE FROM candidates WHERE document_id = ?", (document_id,))
            await database.executemany(
                """
                INSERT INTO candidates(
                    id, document_id, page_number, entity_type, text_preview,
                    score, boxes_json, decision, reason_code, reviewer, reviewed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL)
                """,
                [
                    (
                        item.id,
                        item.document_id,
                        item.page_number,
                        item.entity_type,
                        item.text_preview,
                        item.score,
                        json.dumps([box.model_dump() for box in item.boxes]),
                    )
                    for item in candidates
                ],
            )
            await database.commit()

    async def list_candidates(self, document_id: str) -> list[Candidate]:
        async with aiosqlite.connect(self.database_path) as database:
            database.row_factory = aiosqlite.Row
            cursor = await database.execute(
                "SELECT * FROM candidates WHERE document_id = ? ORDER BY page_number, id",
                (document_id,),
            )
            rows = await cursor.fetchall()
        results = []
        for row in rows:
            data = dict(row)
            data["boxes"] = json.loads(data.pop("boxes_json"))
            results.append(Candidate.model_validate(data))
        return results

    async def apply_decisions(
        self,
        document_id: str,
        decisions: list[ReviewDecision],
        reviewer: str,
    ) -> None:
        known = {candidate.id for candidate in await self.list_candidates(document_id)}
        unknown = [item.candidate_id for item in decisions if item.candidate_id not in known]
        if unknown:
            raise ValueError(f"Unknown candidate IDs: {', '.join(unknown)}")

        async with aiosqlite.connect(self.database_path) as database:
            for item in decisions:
                reviewed_at = utc_now()
                await database.execute(
                    """
                    UPDATE candidates SET
                        decision = ?, reason_code = ?, reviewer = ?, reviewed_at = ?
                    WHERE id = ? AND document_id = ?
                    """,
                    (
                        item.action.value,
                        item.reason_code,
                        reviewer,
                        reviewed_at,
                        item.candidate_id,
                        document_id,
                    ),
                )
            await database.commit()

    async def append_audit(
        self,
        document_id: str,
        event_type: str,
        actor: str,
        payload: dict,
    ) -> None:
        async with aiosqlite.connect(self.database_path) as database:
            await database.execute(
                """
                INSERT INTO audit_events(document_id, event_type, actor, payload_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (document_id, event_type, actor, json.dumps(payload), utc_now()),
            )
            await database.commit()

    async def list_audit(self, document_id: str) -> list[dict]:
        async with aiosqlite.connect(self.database_path) as database:
            database.row_factory = aiosqlite.Row
            cursor = await database.execute(
                """
                SELECT sequence, event_type, actor, payload_json, created_at
                FROM audit_events WHERE document_id = ? ORDER BY sequence
                """,
                (document_id,),
            )
            return [dict(row) for row in await cursor.fetchall()]
