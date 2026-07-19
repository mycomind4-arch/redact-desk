import pytest

from redact_desk.models import DocumentStatus


@pytest.mark.asyncio
async def test_document_lookup_requires_matching_organization(store, document_record) -> None:
    first = await store.create_organization("first", "First Agency")
    second = await store.create_organization("second", "Second Agency")
    record = document_record(organization_id=first.id, document_id="doc-1")
    await store.create_document(first.id, record)

    assert await store.get_document(first.id, "doc-1") == record
    assert await store.get_document(second.id, "doc-1") is None


@pytest.mark.asyncio
async def test_candidate_and_audit_queries_are_org_scoped(
    store, seed_document_with_candidate_and_audit
) -> None:
    first = await store.create_organization("first", "First Agency")
    second = await store.create_organization("second", "Second Agency")
    await seed_document_with_candidate_and_audit(store, first.id, "doc-1")

    assert len(await store.list_candidates(first.id, "doc-1")) == 1
    assert await store.list_candidates(second.id, "doc-1") == []
    assert len(await store.list_audit(first.id, "doc-1")) == 1
    assert await store.list_audit(second.id, "doc-1") == []


@pytest.mark.asyncio
async def test_cross_organization_update_raises_without_mutating_owner(
    store, document_record
) -> None:
    first = await store.create_organization("first", "First Agency")
    second = await store.create_organization("second", "Second Agency")
    record = document_record(organization_id=first.id, document_id="doc-1")
    await store.create_document(first.id, record)

    with pytest.raises(KeyError):
        await store.update_document(
            second.id,
            "doc-1",
            status=DocumentStatus.RENDERED,
        )

    unchanged = await store.get_document(first.id, "doc-1")
    assert unchanged is not None
    assert unchanged.status is DocumentStatus.UPLOADED


@pytest.mark.asyncio
async def test_document_insert_rejects_scope_mismatch(store, document_record) -> None:
    first = await store.create_organization("first", "First Agency")
    second = await store.create_organization("second", "Second Agency")
    record = document_record(organization_id=first.id, document_id="doc-1")

    with pytest.raises(ValueError, match="organization"):
        await store.create_document(second.id, record)
