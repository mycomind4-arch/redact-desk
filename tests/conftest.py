from datetime import datetime, timezone

import pytest
import pytest_asyncio

from redact_desk.config import Settings
from redact_desk.models import (
    AuthMode,
    BoundingBox,
    Candidate,
    DocumentRecord,
    DocumentStatus,
)
from redact_desk.store import Store


@pytest.fixture
def settings(tmp_path) -> Settings:
    return Settings(
        env="test",
        auth_mode=AuthMode.LOCAL,
        database_path=str(tmp_path / "redact-desk.db"),
        storage_root=str(tmp_path / "files"),
    )


@pytest.fixture
def pepper() -> str:
    return "unit-test-pepper-not-a-credential"


@pytest_asyncio.fixture
async def store(settings: Settings) -> Store:
    instance = Store(settings.database_path)
    await instance.initialize()
    return instance


@pytest.fixture
def document_record():
    def factory(*, organization_id: str, document_id: str) -> DocumentRecord:
        now = datetime.now(timezone.utc)
        return DocumentRecord(
            id=document_id,
            organization_id=organization_id,
            original_filename="source.pdf",
            original_sha256=f"hash-{document_id}",
            status=DocumentStatus.UPLOADED,
            created_at=now,
            updated_at=now,
        )

    return factory


@pytest.fixture
def candidate_record():
    def factory(*, organization_id: str, document_id: str, candidate_id: str) -> Candidate:
        return Candidate(
            id=candidate_id,
            organization_id=organization_id,
            document_id=document_id,
            page_number=1,
            entity_type="EMAIL_ADDRESS",
            text_preview="person@example.com",
            score=0.99,
            boxes=[BoundingBox(x0=1, top=1, x1=10, bottom=10)],
        )

    return factory


@pytest.fixture
def seed_document_with_candidate_and_audit(document_record, candidate_record):
    async def seed(instance: Store, organization_id: str, document_id: str) -> None:
        await instance.create_document(
            organization_id,
            document_record(organization_id=organization_id, document_id=document_id),
        )
        await instance.replace_candidates(
            organization_id,
            document_id,
            [
                candidate_record(
                    organization_id=organization_id,
                    document_id=document_id,
                    candidate_id=f"candidate-{document_id}",
                )
            ],
        )
        await instance.append_audit(
            organization_id,
            document_id,
            "document.uploaded",
            "Fixture Actor",
            {},
            None,
        )

    return seed
