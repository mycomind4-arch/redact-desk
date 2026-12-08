import json
from pathlib import Path

import pytest

import redact_desk.service as service_module
from redact_desk.models import (
    Candidate,
    DecisionAction,
    DocumentStatus,
    ReviewDecision,
    ReviewRequest,
)


@pytest.mark.asyncio
async def test_upload_uses_principal_organization_and_actor(
    service, reviewer_principal, pdf_upload
) -> None:
    record = await service.upload(reviewer_principal, pdf_upload())

    assert record.organization_id == reviewer_principal.organization_id
    assert service.original_path(reviewer_principal.organization_id, record.id).exists()
    audit = await service.store.list_audit(reviewer_principal.organization_id, record.id)
    assert audit[0]["actor"] == reviewer_principal.actor
    assert audit[0]["credential_id"] == reviewer_principal.credential_id


@pytest.mark.asyncio
async def test_require_document_hides_other_organization(
    service, reviewer_principal, other_principal, pdf_upload
) -> None:
    record = await service.upload(reviewer_principal, pdf_upload())

    with pytest.raises(KeyError):
        await service.require_document(other_principal, record.id)


@pytest.mark.asyncio
async def test_analyze_assigns_authenticated_organization_to_candidates(
    service, reviewer_principal, pdf_upload, monkeypatch, candidate_record
) -> None:
    record = await service.upload(reviewer_principal, pdf_upload())

    def fake_analyze(path, organization_id, document_id, detector):
        assert path == service.original_path(organization_id, document_id)
        return 1, [
            candidate_record(
                organization_id=organization_id,
                document_id=document_id,
                candidate_id="candidate-1",
            )
        ]

    monkeypatch.setattr(service_module, "analyze_pdf", fake_analyze)
    result = await service.analyze(reviewer_principal, record.id)

    assert result.candidates[0].organization_id == reviewer_principal.organization_id
    assert result.document.status is DocumentStatus.ANALYZED


@pytest.mark.asyncio
async def test_review_identity_comes_from_principal(
    service, reviewer_principal, document_record, candidate_record
) -> None:
    record = document_record(
        organization_id=reviewer_principal.organization_id,
        document_id="doc-review",
    ).model_copy(update={"status": DocumentStatus.ANALYZED})
    await service.store.create_document(reviewer_principal.organization_id, record)
    await service.store.replace_candidates(
        reviewer_principal.organization_id,
        record.id,
        [
            candidate_record(
                organization_id=reviewer_principal.organization_id,
                document_id=record.id,
                candidate_id="candidate-review",
            )
        ],
    )

    reviewed = await service.review(
        reviewer_principal,
        record.id,
        ReviewRequest(
            attestation="I reviewed every page and every candidate in this document.",
            decisions=[
                ReviewDecision(
                    candidate_id="candidate-review",
                    action=DecisionAction.REDACT,
                    reason_code="PII-EMAIL",
                )
            ],
        ),
    )

    assert reviewed[0].reviewer == reviewer_principal.actor
    audit = await service.store.list_audit(reviewer_principal.organization_id, record.id)
    assert audit[-1]["actor"] == reviewer_principal.actor


@pytest.mark.asyncio
async def test_upload_rolls_back_file_and_metadata_when_audit_fails(
    service, reviewer_principal, pdf_upload, monkeypatch
) -> None:
    async def fail_audit(*args, **kwargs):
        raise RuntimeError("audit unavailable")

    monkeypatch.setattr(service.store, "append_audit", fail_audit)

    with pytest.raises(RuntimeError, match="audit unavailable"):
        await service.upload(reviewer_principal, pdf_upload())

    assert list(service.settings.originals_dir.rglob("*.pdf")) == []
    assert await service.store.list_documents(reviewer_principal.organization_id) == []


@pytest.mark.asyncio
async def test_upload_file_cleanup_runs_even_if_metadata_rollback_fails(
    service, reviewer_principal, pdf_upload, monkeypatch
) -> None:
    async def fail_audit(*args, **kwargs):
        raise RuntimeError("audit unavailable")

    async def fail_delete(*args, **kwargs):
        raise RuntimeError("metadata rollback unavailable")

    monkeypatch.setattr(service.store, "append_audit", fail_audit)
    monkeypatch.setattr(service.store, "delete_document", fail_delete)

    with pytest.raises(RuntimeError, match="metadata rollback unavailable"):
        await service.upload(reviewer_principal, pdf_upload())

    assert list(service.settings.originals_dir.rglob("*.pdf")) == []


@pytest.mark.asyncio
async def test_manifest_failure_restores_reviewed_state_and_removes_outputs(
    service,
    release_manager_principal,
    document_record,
    candidate_record,
    monkeypatch,
) -> None:
    organization_id = release_manager_principal.organization_id
    record = document_record(
        organization_id=organization_id,
        document_id="doc-render",
    ).model_copy(update={"status": DocumentStatus.REVIEWED})
    await service.store.create_document(organization_id, record)
    candidate: Candidate = candidate_record(
        organization_id=organization_id,
        document_id=record.id,
        candidate_id="candidate-render",
    ).model_copy(
        update={
            "decision": DecisionAction.KEEP,
            "reason_code": "PUBLIC",
            "reviewer": "Records Reviewer",
        }
    )
    await service.store.replace_candidates(organization_id, record.id, [candidate])
    original = service.original_path(organization_id, record.id)
    original.parent.mkdir(parents=True, exist_ok=True)
    original.write_bytes(b"%PDF-1.4\n")

    def fake_render_release(original_path: Path, output_path: Path, candidates, scale, **kwargs) -> None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_bytes(b"%PDF-rendered")

    def fail_manifest(path: Path, content: str) -> None:
        raise OSError("manifest unavailable")

    monkeypatch.setattr(service_module, "render_release", fake_render_release)
    monkeypatch.setattr(service, "_write_manifest", fail_manifest)

    with pytest.raises(OSError, match="manifest unavailable"):
        await service.render(release_manager_principal, record.id)

    restored = await service.store.get_document(organization_id, record.id)
    assert restored is not None
    assert restored.status is DocumentStatus.REVIEWED
    assert restored.output_sha256 is None
    assert not service.release_path(organization_id, record.id).exists()
    assert not service.manifest_path(organization_id, record.id).exists()
    audit = await service.store.list_audit(organization_id, record.id)
    assert [item["event_type"] for item in audit] == [
        "release.rendered",
        "release.render_rolled_back",
    ]
    assert json.loads(audit[1]["payload_json"])["rolled_back_event_sequence"] == audit[0]["sequence"]


@pytest.mark.asyncio
async def test_render_files_are_removed_even_if_database_rollback_fails(
    service,
    release_manager_principal,
    document_record,
    candidate_record,
    monkeypatch,
) -> None:
    organization_id = release_manager_principal.organization_id
    record = document_record(
        organization_id=organization_id,
        document_id="doc-render-rollback",
    ).model_copy(update={"status": DocumentStatus.REVIEWED})
    await service.store.create_document(organization_id, record)
    candidate = candidate_record(
        organization_id=organization_id,
        document_id=record.id,
        candidate_id="candidate-render-rollback",
    ).model_copy(
        update={
            "decision": DecisionAction.KEEP,
            "reason_code": "PUBLIC",
            "reviewer": "Records Reviewer",
        }
    )
    await service.store.replace_candidates(organization_id, record.id, [candidate])
    original = service.original_path(organization_id, record.id)
    original.parent.mkdir(parents=True, exist_ok=True)
    original.write_bytes(b"%PDF-1.4\n")

    def fake_render_release(original_path: Path, output_path: Path, candidates, scale, **kwargs) -> None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_bytes(b"%PDF-rendered")

    def fail_manifest(path: Path, content: str) -> None:
        raise OSError("manifest unavailable")

    async def fail_rollback(*args, **kwargs):
        raise RuntimeError("database rollback unavailable")

    monkeypatch.setattr(service_module, "render_release", fake_render_release)
    monkeypatch.setattr(service, "_write_manifest", fail_manifest)
    monkeypatch.setattr(service.store, "rollback_render", fail_rollback)

    with pytest.raises(RuntimeError, match="database rollback unavailable"):
        await service.render(release_manager_principal, record.id)

    assert not service.release_path(organization_id, record.id).exists()
    assert not service.manifest_path(organization_id, record.id).exists()


@pytest.mark.asyncio
async def test_upload_validates_pdf_structure_and_cleans_rejected_file(
    service, reviewer_principal, pdf_upload
) -> None:
    with pytest.raises(Exception, match="invalid, encrypted, or exceeds"):
        await service.upload(reviewer_principal, pdf_upload(b"%PDF-1.4\nnot a real PDF"))

    assert list(service.settings.originals_dir.rglob("*.pdf")) == []
    assert await service.store.list_documents(reviewer_principal.organization_id) == []


@pytest.mark.asyncio
async def test_upload_persists_page_count_after_pdf_preflight(
    service, reviewer_principal, pdf_upload
) -> None:
    record = await service.upload(reviewer_principal, pdf_upload())

    assert record.page_count == 1
    assert service.original_path(reviewer_principal.organization_id, record.id).exists()


@pytest.mark.asyncio
async def test_analyze_stops_if_original_file_changes_after_upload(
    service, reviewer_principal, pdf_upload
) -> None:
    record = await service.upload(reviewer_principal, pdf_upload())
    original = service.original_path(reviewer_principal.organization_id, record.id)
    original.write_bytes(original.read_bytes() + b"tampered")

    with pytest.raises(Exception, match="integrity check failed"):
        await service.analyze(reviewer_principal, record.id)


@pytest.mark.asyncio
async def test_uploaded_original_is_owner_only_on_posix(
    service, reviewer_principal, pdf_upload
) -> None:
    import os
    import stat

    record = await service.upload(reviewer_principal, pdf_upload())
    path = service.original_path(reviewer_principal.organization_id, record.id)

    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_manifest_file_is_owner_only_on_posix(service) -> None:
    import os
    import stat

    path = service.manifest_path("org_local", "doc-private")
    service._write_manifest(path, "{}")

    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


@pytest.mark.asyncio
async def test_analysis_changes_roll_back_when_audit_insert_fails(
    service, reviewer_principal, pdf_upload
) -> None:
    import aiosqlite

    record = await service.upload(reviewer_principal, pdf_upload())
    async with service.store._connect() as database:
        await database.execute(
            """
            CREATE TRIGGER fail_analysis_audit BEFORE INSERT ON audit_events
            WHEN NEW.event_type = 'document.analyzed'
            BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END
            """
        )

    with pytest.raises(aiosqlite.IntegrityError, match="audit unavailable"):
        await service.analyze(reviewer_principal, record.id)

    unchanged = await service.store.get_document(reviewer_principal.organization_id, record.id)
    assert unchanged is not None and unchanged.status is DocumentStatus.UPLOADED
    assert await service.store.list_candidates(reviewer_principal.organization_id, record.id) == []
    audit = await service.store.list_audit(reviewer_principal.organization_id, record.id)
    assert [item["event_type"] for item in audit] == ["document.uploaded"]


@pytest.mark.asyncio
async def test_review_changes_roll_back_when_audit_insert_fails(
    service, release_manager_principal, document_record, candidate_record
) -> None:
    import aiosqlite

    from redact_desk.models import ReviewDecision, ReviewRequest

    organization_id = release_manager_principal.organization_id
    record = document_record(
        organization_id=organization_id, document_id="doc-review-atomic"
    ).model_copy(update={"status": DocumentStatus.ANALYZED})
    await service.store.create_document(organization_id, record)
    candidate = candidate_record(
        organization_id=organization_id,
        document_id=record.id,
        candidate_id="candidate-review-atomic",
    )
    await service.store.replace_candidates(organization_id, record.id, [candidate])
    async with service.store._connect() as database:
        await database.execute(
            """
            CREATE TRIGGER fail_review_audit BEFORE INSERT ON audit_events
            WHEN NEW.event_type = 'document.review_attested'
            BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END
            """
        )

    request = ReviewRequest(
        attestation="I reviewed the candidate and confirm the decision.",
        decisions=[
            ReviewDecision(
                candidate_id=candidate.id, action=DecisionAction.KEEP, reason_code="PUBLIC"
            )
        ],
    )
    with pytest.raises(aiosqlite.IntegrityError, match="audit unavailable"):
        await service.review(release_manager_principal, record.id, request)

    unchanged = await service.store.get_document(organization_id, record.id)
    candidates = await service.store.list_candidates(organization_id, record.id)
    assert unchanged is not None and unchanged.status is DocumentStatus.ANALYZED
    assert candidates[0].decision is None
    assert await service.store.list_audit(organization_id, record.id) == []
