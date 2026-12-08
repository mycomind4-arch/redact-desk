from datetime import datetime, timezone
from hashlib import sha256
from io import BytesIO

import pytest
import pytest_asyncio
from fastapi import UploadFile
from fastapi.testclient import TestClient
from starlette.datastructures import Headers
from PIL import Image

from redact_desk.api import create_app
from redact_desk.auth import generate_credential
from redact_desk.config import Settings
from redact_desk.models import (
    AuthMode,
    AuthRole,
    BoundingBox,
    Candidate,
    DecisionAction,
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
    def factory(content: bytes | None = None) -> UploadFile:
        if content is None:
            image = Image.new("RGB", (120, 120), "white")
            buffer = BytesIO()
            image.save(buffer, format="PDF")
            image.close()
            content = buffer.getvalue()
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
            original_sha256=sha256(b"%PDF-1.4\n").hexdigest(),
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


@pytest.fixture
def api_settings(tmp_path, pepper) -> Settings:
    return Settings(
        env="test",
        auth_mode=AuthMode.API_KEY,
        api_key_pepper=pepper,
        database_path=str(tmp_path / "api-redact-desk.db"),
        storage_root=str(tmp_path / "api-files"),
    )


@pytest_asyncio.fixture
async def api_store(api_settings: Settings) -> Store:
    instance = Store(api_settings.database_path)
    await instance.initialize()
    return instance


@pytest_asyncio.fixture
async def api_context(api_store: Store, pepper: str):
    first = await api_store.create_organization("first", "First Agency")
    second = await api_store.create_organization("second", "Second Agency")
    reviewer = await generate_credential(
        api_store, first, AuthRole.REVIEWER, "First Reviewer", pepper
    )
    release_manager = await generate_credential(
        api_store, first, AuthRole.RELEASE_MANAGER, "First Release Manager", pepper
    )
    second_manager = await generate_credential(
        api_store, second, AuthRole.RELEASE_MANAGER, "Second Release Manager", pepper
    )
    return {
        "first": first,
        "second": second,
        "reviewer": reviewer,
        "release_manager": release_manager,
        "second_manager": second_manager,
    }


@pytest.fixture
def api_app(api_settings: Settings, api_store: Store):
    return create_app(api_settings, api_store)


@pytest.fixture
def api_key_client(api_app):
    with TestClient(api_app) as client:
        yield client


@pytest.fixture
def reviewer_client(api_app, api_context):
    with TestClient(
        api_app,
        headers={"Authorization": f"Bearer {api_context['reviewer'].plaintext}"},
    ) as client:
        yield client


@pytest.fixture
def release_manager_client(api_app, api_context):
    with TestClient(
        api_app,
        headers={"Authorization": f"Bearer {api_context['release_manager'].plaintext}"},
    ) as client:
        yield client


@pytest.fixture
def second_client(api_app, api_context):
    with TestClient(
        api_app,
        headers={"Authorization": f"Bearer {api_context['second_manager'].plaintext}"},
    ) as client:
        yield client


@pytest_asyncio.fixture
async def reviewed_document_id(
    api_store: Store,
    api_context,
    document_record,
    candidate_record,
) -> str:
    organization_id = api_context["first"].id
    record = document_record(
        organization_id=organization_id,
        document_id="reviewed-api-document",
    ).model_copy(update={"status": DocumentStatus.REVIEWED})
    await api_store.create_document(organization_id, record)
    candidate = candidate_record(
        organization_id=organization_id,
        document_id=record.id,
        candidate_id="reviewed-api-candidate",
    ).model_copy(
        update={
            "decision": DecisionAction.KEEP,
            "reason_code": "PUBLIC",
            "reviewer": "First Reviewer",
        }
    )
    await api_store.replace_candidates(organization_id, record.id, [candidate])
    return record.id
