from datetime import UTC, datetime

import aiosqlite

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
            await _create_audit_triggers(database)
            await _verify_schema(database)
            await database.commit()
        except Exception:
            await database.rollback()
            raise


async def _schema_version(database: aiosqlite.Connection) -> int:
    if not await _table_exists(database, "schema_meta"):
        return 0
    row = await (
        await database.execute("SELECT version FROM schema_meta WHERE singleton = 1")
    ).fetchone()
    return int(row[0]) if row else 0


async def _table_exists(database: aiosqlite.Connection, table_name: str) -> bool:
    row = await (
        await database.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
            (table_name,),
        )
    ).fetchone()
    return row is not None


async def _migrate_to_v1(database: aiosqlite.Connection) -> None:
    await _create_identity_tables(database)
    await database.execute(
        """
        INSERT OR IGNORE INTO organizations(id, slug, display_name, active, created_at)
        VALUES (?, 'local', 'Local Development', 1, ?)
        """,
        (LOCAL_ORGANIZATION_ID, datetime.now(UTC).isoformat()),
    )

    legacy_candidates = await _table_exists(database, "candidates")
    legacy_audit = await _table_exists(database, "audit_events")
    legacy_documents = await _table_exists(database, "documents")

    if legacy_candidates:
        await database.execute("ALTER TABLE candidates RENAME TO candidates_legacy_v0")
    if legacy_audit:
        await database.execute("ALTER TABLE audit_events RENAME TO audit_events_legacy_v0")
    if legacy_documents:
        await database.execute("ALTER TABLE documents RENAME TO documents_legacy_v0")

    await _create_workflow_tables(database)

    if legacy_documents:
        await database.execute(
            """
            INSERT INTO documents(
                id, organization_id, original_filename, original_sha256, status,
                page_count, output_sha256, created_at, updated_at
            )
            SELECT
                id, ?, original_filename, original_sha256, status,
                page_count, output_sha256, created_at, updated_at
            FROM documents_legacy_v0
            """,
            (LOCAL_ORGANIZATION_ID,),
        )

    if legacy_candidates:
        await database.execute(
            """
            INSERT INTO candidates(
                id, organization_id, document_id, page_number, entity_type, text_preview,
                score, boxes_json, decision, reason_code, reviewer, reviewed_at
            )
            SELECT
                id, ?, document_id, page_number, entity_type, text_preview,
                score, boxes_json, decision, reason_code, reviewer, reviewed_at
            FROM candidates_legacy_v0
            """,
            (LOCAL_ORGANIZATION_ID,),
        )

    if legacy_audit:
        await database.execute(
            """
            INSERT INTO audit_events(
                sequence, organization_id, document_id, event_type, actor,
                credential_id, payload_json, created_at
            )
            SELECT
                sequence, ?, document_id, event_type, actor,
                NULL, payload_json, created_at
            FROM audit_events_legacy_v0
            ORDER BY sequence
            """,
            (LOCAL_ORGANIZATION_ID,),
        )

    if legacy_candidates:
        await database.execute("DROP TABLE candidates_legacy_v0")
    if legacy_audit:
        await database.execute("DROP TABLE audit_events_legacy_v0")
    if legacy_documents:
        await database.execute("DROP TABLE documents_legacy_v0")

    await _create_indexes(database)
    await database.execute(
        """
        INSERT INTO schema_meta(singleton, version)
        VALUES (1, ?)
        ON CONFLICT(singleton) DO UPDATE SET version = excluded.version
        """,
        (LATEST_SCHEMA_VERSION,),
    )


async def _create_identity_tables(database: aiosqlite.Connection) -> None:
    await database.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_meta (
            singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
            version INTEGER NOT NULL
        )
        """
    )
    await database.execute(
        """
        CREATE TABLE IF NOT EXISTS organizations (
            id TEXT PRIMARY KEY,
            slug TEXT NOT NULL UNIQUE,
            display_name TEXT NOT NULL,
            active INTEGER NOT NULL CHECK(active IN (0, 1)),
            created_at TEXT NOT NULL
        )
        """
    )
    await database.execute(
        """
        CREATE TABLE IF NOT EXISTS api_keys (
            id TEXT PRIMARY KEY,
            organization_id TEXT NOT NULL,
            key_prefix TEXT NOT NULL UNIQUE,
            key_digest TEXT NOT NULL,
            role TEXT NOT NULL,
            actor_label TEXT NOT NULL,
            active INTEGER NOT NULL CHECK(active IN (0, 1)),
            created_at TEXT NOT NULL,
            last_used_at TEXT,
            revoked_at TEXT,
            FOREIGN KEY(organization_id) REFERENCES organizations(id)
        )
        """
    )


async def _create_workflow_tables(database: aiosqlite.Connection) -> None:
    await database.execute(
        """
        CREATE TABLE documents (
            id TEXT PRIMARY KEY,
            organization_id TEXT NOT NULL,
            original_filename TEXT NOT NULL,
            original_sha256 TEXT NOT NULL,
            status TEXT NOT NULL,
            page_count INTEGER,
            output_sha256 TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY(organization_id) REFERENCES organizations(id),
            UNIQUE(organization_id, id)
        )
        """
    )
    await database.execute(
        """
        CREATE TABLE candidates (
            id TEXT PRIMARY KEY,
            organization_id TEXT NOT NULL,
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
            FOREIGN KEY(organization_id) REFERENCES organizations(id),
            FOREIGN KEY(organization_id, document_id)
                REFERENCES documents(organization_id, id),
            UNIQUE(organization_id, id)
        )
        """
    )
    await database.execute(
        """
        CREATE TABLE audit_events (
            sequence INTEGER PRIMARY KEY AUTOINCREMENT,
            organization_id TEXT NOT NULL,
            document_id TEXT NOT NULL,
            event_type TEXT NOT NULL,
            actor TEXT NOT NULL,
            credential_id TEXT,
            payload_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(organization_id) REFERENCES organizations(id),
            FOREIGN KEY(organization_id, document_id)
                REFERENCES documents(organization_id, id),
            FOREIGN KEY(credential_id) REFERENCES api_keys(id)
        )
        """
    )


async def _create_indexes(database: aiosqlite.Connection) -> None:
    statements = (
        "CREATE INDEX IF NOT EXISTS idx_documents_org_id ON documents(organization_id, id)",
        "CREATE INDEX IF NOT EXISTS idx_candidates_org_document ON candidates(organization_id, document_id)",
        "CREATE INDEX IF NOT EXISTS idx_audit_org_document ON audit_events(organization_id, document_id, sequence)",
        "CREATE INDEX IF NOT EXISTS idx_api_keys_org ON api_keys(organization_id, active)",
    )
    for statement in statements:
        await database.execute(statement)


async def _create_audit_triggers(database: aiosqlite.Connection) -> None:
    await database.execute(
        """
        CREATE TRIGGER IF NOT EXISTS audit_events_no_update
        BEFORE UPDATE ON audit_events
        BEGIN
            SELECT RAISE(ABORT, 'audit_events is append-only');
        END
        """
    )
    await database.execute(
        """
        CREATE TRIGGER IF NOT EXISTS audit_events_no_delete
        BEFORE DELETE ON audit_events
        BEGIN
            SELECT RAISE(ABORT, 'audit_events is append-only');
        END
        """
    )


async def _verify_schema(database: aiosqlite.Connection) -> None:
    foreign_keys = await (await database.execute("PRAGMA foreign_keys")).fetchone()
    if foreign_keys is None or foreign_keys[0] != 1:
        raise RuntimeError("SQLite foreign-key enforcement is not enabled.")

    version = await _schema_version(database)
    if version != LATEST_SCHEMA_VERSION:
        raise RuntimeError(
            f"Schema version {version} does not match {LATEST_SCHEMA_VERSION}."
        )

    local = await (
        await database.execute(
            "SELECT id FROM organizations WHERE id = ? AND slug = 'local' AND active = 1",
            (LOCAL_ORGANIZATION_ID,),
        )
    ).fetchone()
    if local is None:
        raise RuntimeError("The seeded local organization is missing or inactive.")

    for table_name in ("documents", "candidates", "audit_events"):
        row = await (
            await database.execute(
                f"""
                SELECT COUNT(*)
                FROM {table_name} AS scoped
                LEFT JOIN organizations AS organization
                    ON organization.id = scoped.organization_id
                WHERE scoped.organization_id IS NULL OR organization.id IS NULL
                """
            )
        ).fetchone()
        if row and row[0]:
            raise RuntimeError(f"{table_name} contains rows without a valid organization.")

    for table_name in ("candidates", "audit_events"):
        row = await (
            await database.execute(
                f"""
                SELECT COUNT(*)
                FROM {table_name} AS child
                LEFT JOIN documents AS document
                    ON document.organization_id = child.organization_id
                   AND document.id = child.document_id
                WHERE document.id IS NULL
                """
            )
        ).fetchone()
        if row and row[0]:
            raise RuntimeError(f"{table_name} contains rows without a scoped document.")
