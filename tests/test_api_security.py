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
        original_path: Path, output_path: Path, candidates, scale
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
