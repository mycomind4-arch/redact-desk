from pathlib import Path

import aiosqlite
import pytest

from redact_desk.migrations import LATEST_SCHEMA_VERSION, migrate_database


async def create_legacy_database(database_path: Path) -> None:
    async with aiosqlite.connect(database_path) as database:
        await database.executescript(
            """
            CREATE TABLE documents (
                id TEXT PRIMARY KEY,
                original_filename TEXT NOT NULL,
                original_sha256 TEXT NOT NULL,
                status TEXT NOT NULL,
                page_count INTEGER,
                output_sha256 TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE candidates (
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

            CREATE TABLE audit_events (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                document_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                actor TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            """
        )
        await database.execute(
            """
            INSERT INTO documents(
                id, original_filename, original_sha256, status,
                page_count, output_sha256, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "doc-1",
                "source.pdf",
                "original-hash",
                "reviewed",
                1,
                None,
                "2026-01-01T00:00:00+00:00",
                "2026-01-02T00:00:00+00:00",
            ),
        )
        await database.execute(
            """
            INSERT INTO candidates(
                id, document_id, page_number, entity_type, text_preview,
                score, boxes_json, decision, reason_code, reviewer, reviewed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "candidate-1",
                "doc-1",
                1,
                "US_SSN",
                "***-**-6789",
                0.99,
                "[]",
                "redact",
                "PII-SSN",
                "Historical Reviewer",
                "2026-01-02T00:00:00+00:00",
            ),
        )
        await database.execute(
            """
            INSERT INTO audit_events(
                sequence, document_id, event_type, actor, payload_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                1,
                "doc-1",
                "document.review_attested",
                "Historical Reviewer",
                "{}",
                "2026-01-02T00:00:00+00:00",
            ),
        )
        await database.commit()


@pytest.mark.asyncio
async def test_migration_backfills_legacy_rows_to_local_org(tmp_path) -> None:
    database_path = tmp_path / "legacy.db"
    await create_legacy_database(database_path)

    await migrate_database(str(database_path))

    async with aiosqlite.connect(database_path) as database:
        database.row_factory = aiosqlite.Row
        org = await (
            await database.execute(
                "SELECT id, slug, active FROM organizations WHERE slug = 'local'"
            )
        ).fetchone()
        document = await (
            await database.execute(
                "SELECT id, organization_id, original_sha256 FROM documents WHERE id = 'doc-1'"
            )
        ).fetchone()
        candidate = await (
            await database.execute(
                "SELECT id, organization_id, reviewer FROM candidates WHERE id = 'candidate-1'"
            )
        ).fetchone()
        audit = await (
            await database.execute(
                "SELECT sequence, organization_id, actor FROM audit_events WHERE sequence = 1"
            )
        ).fetchone()
        version = await (
            await database.execute("SELECT version FROM schema_meta WHERE singleton = 1")
        ).fetchone()
        foreign_keys = await (await database.execute("PRAGMA foreign_keys")).fetchone()

    assert org is not None
    assert document is not None
    assert candidate is not None
    assert audit is not None
    assert version is not None
    assert org["slug"] == "local"
    assert document["organization_id"] == org["id"]
    assert candidate["organization_id"] == org["id"]
    assert audit["organization_id"] == org["id"]
    assert document["original_sha256"] == "original-hash"
    assert candidate["reviewer"] == "Historical Reviewer"
    assert audit["sequence"] == 1
    assert version["version"] == LATEST_SCHEMA_VERSION
    assert foreign_keys[0] == 1


@pytest.mark.asyncio
async def test_migration_is_idempotent_and_preserves_audit_sequence(tmp_path) -> None:
    database_path = tmp_path / "legacy.db"
    await create_legacy_database(database_path)

    await migrate_database(str(database_path))
    await migrate_database(str(database_path))

    async with aiosqlite.connect(database_path) as database:
        document_count = await (await database.execute("SELECT COUNT(*) FROM documents")).fetchone()
        candidate_count = await (
            await database.execute("SELECT COUNT(*) FROM candidates")
        ).fetchone()
        audit_rows = await (
            await database.execute("SELECT sequence FROM audit_events ORDER BY sequence")
        ).fetchall()
        organization_count = await (
            await database.execute("SELECT COUNT(*) FROM organizations WHERE slug = 'local'")
        ).fetchone()

    assert document_count[0] == 1
    assert candidate_count[0] == 1
    assert [row[0] for row in audit_rows] == [1]
    assert organization_count[0] == 1


@pytest.mark.asyncio
async def test_migration_creates_fresh_schema(tmp_path) -> None:
    database_path = tmp_path / "fresh.db"

    await migrate_database(str(database_path))

    async with aiosqlite.connect(database_path) as database:
        version = await (
            await database.execute("SELECT version FROM schema_meta WHERE singleton = 1")
        ).fetchone()
        local = await (
            await database.execute("SELECT id FROM organizations WHERE slug = 'local'")
        ).fetchone()

    assert version[0] == LATEST_SCHEMA_VERSION
    assert local is not None
