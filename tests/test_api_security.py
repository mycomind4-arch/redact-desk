from pathlib import Path

from fastapi.testclient import TestClient

import redact_desk.service as service_module


def test_health_is_public(api_key_client) -> None:
    response = api_key_client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_every_v1_route_rejects_missing_credentials(api_key_client) -> None:
    requests = [
        api_key_client.post(
            "/v1/documents",
            files={"file": ("test.pdf", b"%PDF-1.4\n", "application/pdf")},
        ),
        api_key_client.get("/v1/documents/missing"),
        api_key_client.post("/v1/documents/missing/analyze"),
        api_key_client.get("/v1/documents/missing/candidates"),
        api_key_client.post(
            "/v1/documents/missing/review",
            json={
                "attestation": "I reviewed every page and every candidate.",
                "decisions": [],
            },
        ),
        api_key_client.post("/v1/documents/missing/render"),
        api_key_client.get("/v1/documents/missing/release"),
        api_key_client.get("/v1/documents/missing/manifest"),
    ]

    assert {response.status_code for response in requests} == {401}
    assert {response.json()["detail"] for response in requests} == {
        "Authentication required."
    }


def test_invalid_credential_returns_generic_401(api_app) -> None:
    with TestClient(
        api_app,
        headers={"Authorization": "Bearer invalid.invalid-invalid-invalid-invalid"},
    ) as client:
        response = client.get("/v1/documents/missing")

    assert response.status_code == 401
    assert response.json() == {"detail": "Authentication required."}


def test_revoked_credential_returns_401(api_app, api_store, api_context) -> None:
    generated = api_context["reviewer"]
    assert generated.record.active is True

    import asyncio

    asyncio.run(api_store.revoke_api_key(generated.record.key_prefix))
    with TestClient(
        api_app,
        headers={"Authorization": f"Bearer {generated.plaintext}"},
    ) as client:
        response = client.get("/v1/documents/missing")

    assert response.status_code == 401
    assert response.json() == {"detail": "Authentication required."}


def test_reviewer_cannot_render_or_download(reviewer_client, reviewed_document_id) -> None:
    assert (
        reviewer_client.post(f"/v1/documents/{reviewed_document_id}/render").status_code
        == 403
    )
    assert (
        reviewer_client.get(f"/v1/documents/{reviewed_document_id}/release").status_code
        == 403
    )
    assert (
        reviewer_client.get(f"/v1/documents/{reviewed_document_id}/manifest").status_code
        == 403
    )


def test_release_manager_can_render_and_download(
    release_manager_client,
    api_app,
    api_context,
    reviewed_document_id,
    monkeypatch,
) -> None:
    service = api_app.state.service
    organization_id = api_context["first"].id
    original = service.original_path(organization_id, reviewed_document_id)
    original.parent.mkdir(parents=True, exist_ok=True)
    original.write_bytes(b"%PDF-1.4\n")

    def fake_render_release(
        original_path: Path, output_path: Path, candidates, scale, **kwargs
    ) -> None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_bytes(b"%PDF-rendered")

    monkeypatch.setattr(service_module, "render_release", fake_render_release)

    rendered = release_manager_client.post(
        f"/v1/documents/{reviewed_document_id}/render"
    )
    release = release_manager_client.get(
        f"/v1/documents/{reviewed_document_id}/release"
    )
    manifest = release_manager_client.get(
        f"/v1/documents/{reviewed_document_id}/manifest"
    )

    assert rendered.status_code == 200, rendered.text
    assert release.status_code == 200
    assert release.content == b"%PDF-rendered"
    assert manifest.status_code == 200
    assert manifest.json()["organization_id"] == organization_id


def test_sensitive_downloads_are_marked_no_store(release_manager_client, reviewed_document_id, api_app, api_context, monkeypatch):
    service = api_app.state.service
    organization_id = api_context["first"].id
    original = service.original_path(organization_id, reviewed_document_id)
    original.parent.mkdir(parents=True, exist_ok=True)
    original.write_bytes(b"%PDF-1.4\n")

    def fake_render_release(original_path, output_path, candidates, scale, **kwargs):
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_bytes(b"%PDF-rendered")

    monkeypatch.setattr(service_module, "render_release", fake_render_release)
    assert release_manager_client.post(f"/v1/documents/{reviewed_document_id}/render").status_code == 200
    response = release_manager_client.get(f"/v1/documents/{reviewed_document_id}/release")
    assert response.headers["cache-control"] == "private, no-store"
    assert response.headers["x-content-type-options"] == "nosniff"


def test_release_integrity_mismatch_blocks_download(
    release_manager_client, reviewed_document_id, api_app, api_context, monkeypatch
) -> None:
    service = api_app.state.service
    organization_id = api_context["first"].id
    original = service.original_path(organization_id, reviewed_document_id)
    original.parent.mkdir(parents=True, exist_ok=True)
    original.write_bytes(b"%PDF-1.4\n")

    def fake_render_release(original_path, output_path, candidates, scale, **kwargs):
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_bytes(b"%PDF-rendered")

    monkeypatch.setattr(service_module, "render_release", fake_render_release)
    assert release_manager_client.post(f"/v1/documents/{reviewed_document_id}/render").status_code == 200
    release_path = service.release_path(organization_id, reviewed_document_id)
    release_path.write_bytes(b"tampered release")

    response = release_manager_client.get(f"/v1/documents/{reviewed_document_id}/release")
    assert response.status_code == 409
    assert response.json()["detail"] == "Release integrity check failed; download was blocked."


def test_production_disables_interactive_api_documentation(tmp_path, pepper) -> None:
    from redact_desk.api import create_app
    from redact_desk.config import Settings
    from redact_desk.models import AuthMode
    from redact_desk.store import Store

    settings = Settings(
        env="production",
        auth_mode=AuthMode.API_KEY,
        api_key_pepper=pepper,
        database_path=str(tmp_path / "production.db"),
        storage_root=str(tmp_path / "production-files"),
    )
    with TestClient(create_app(settings, Store(settings.database_path))) as client:
        assert client.get("/docs").status_code == 404
        assert client.get("/openapi.json").status_code == 404
        assert client.get("/redoc").status_code == 404


def test_authenticated_api_responses_are_not_cacheable(release_manager_client) -> None:
    response = release_manager_client.get("/v1/documents/not-found")
    assert response.status_code == 404
    assert response.headers["cache-control"] == "private, no-store"
    assert response.headers["x-content-type-options"] == "nosniff"
