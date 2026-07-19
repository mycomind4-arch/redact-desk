from datetime import datetime, timezone
from io import BytesIO

import pytest
import pytest_asyncio
from fastapi import UploadFile
from starlette.datastructures import Headers

from redact_desk.config import Settings
from redact_desk.models import (
    AuthMode,
    AuthRole,
    BoundingBox,
    Candidate,
    DocumentRecord,
    DocumentStatus,
    Principal,
)
from redact_desk.service import RedactionService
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
def service(settings: Settings, store: Store) -> RedactionService:
    settings.ensure_directories()
    return RedactionService(settings, store)


@pytest.fixture
def reviewer_principal() -> Principal:
    return Principal(
        organization_id="org_local",
        organization_slug="local",
        actor="Records Reviewer",
        role=AuthRole.REVIEWER,
        credential_id=None,
        auth_mode=AuthMode.LOCAL,
    )


@pytest.fixture
def release_manager_principal() -> Principal:
    return Principal(
        organization_id="org_local",
        organization_slug="local",
        actor="Release Manager",
        role=AuthRole.RELEASE_MANAGER,
        credential_id=None,
        auth_mode=AuthMode.LOCAL,
    )


@pytest.fixture
def other_principal() -> Principal:
    return Principal(
        organization_id="org_other",
        organization_slug="other",
        actor="Other Reviewer",
        role=AuthRole.REVIEWER,
        credential_id=None,
        auth_mode=AuthMode.LOCAL,
    )


@pytest.fixture
def pdf_upload():
    def factory(content: bytes = b"%PDF-1.4\n% synthetic test\n") -> UploadFile:
        return UploadFile(
            file=BytesIO(content),
            filename="source.pdf",
            headers=Headers({"content-type": "application/pdf"}),
        )

    return factory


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
