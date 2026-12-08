import json
import os
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from fastapi import UploadFile

from .config import Settings
from .detector import Detector
from .models import (
    AnalysisResponse,
    Candidate,
    DocumentRecord,
    DocumentStatus,
    Principal,
    RenderResponse,
    ReviewRequest,
)
from .pdf_tools import analyze_pdf, file_sha256, render_release, validate_pdf
from .storage import StorageLayout
from .store import Store


class WorkflowError(ValueError):
    pass


class RedactionService:
    def __init__(self, settings: Settings, store: Store):
        self.settings = settings
        self.store = store
        self.detector = Detector()
        self.storage = StorageLayout(settings)

    def original_path(self, organization_id: str, document_id: str) -> Path:
        return self.storage.original_path(organization_id, document_id)

    def release_path(self, organization_id: str, document_id: str) -> Path:
        return self.storage.release_path(organization_id, document_id)

    def manifest_path(self, organization_id: str, document_id: str) -> Path:
        return self.storage.manifest_path(organization_id, document_id)

    @staticmethod
    def _verify_original(record: DocumentRecord, path: Path) -> None:
        if not path.is_file() or file_sha256(path) != record.original_sha256:
            raise WorkflowError("Original document integrity check failed; processing was stopped.")

    def _write_manifest(self, path: Path, content: str) -> None:
        self.storage.ensure_parent(path)
        temporary = path.with_name(f".{path.name}.tmp")
        temporary.write_text(content, encoding="utf-8")
        if os.name == "posix":
            os.chmod(temporary, 0o600)
        os.replace(temporary, path)

    async def upload(self, principal: Principal, upload: UploadFile) -> DocumentRecord:
        if upload.content_type not in {"application/pdf", "application/octet-stream"}:
            raise WorkflowError("Only PDF uploads are accepted in this release.")

        document_id = uuid4().hex
        path = self.original_path(principal.organization_id, document_id)
        self.storage.ensure_parent(path)
        maximum = self.settings.max_upload_mb * 1024 * 1024
        total = 0

        try:
            with path.open("xb") as handle:
                if os.name == "posix":
                    os.chmod(path, 0o600)
                while chunk := await upload.read(1024 * 1024):
                    total += len(chunk)
                    if total > maximum:
                        raise WorkflowError(f"Upload exceeds {self.settings.max_upload_mb} MB.")
                    handle.write(chunk)

            with path.open("rb") as handle:
                if handle.read(5) != b"%PDF-":
                    raise WorkflowError("The uploaded file does not have a valid PDF signature.")

            try:
                page_count = validate_pdf(
                    path,
                    max_pages=self.settings.max_pages,
                    render_scale=self.settings.render_scale,
                    max_render_pixels=self.settings.max_render_pixels,
                )
            except Exception as exc:
                raise WorkflowError("The uploaded PDF is invalid, encrypted, or exceeds processing limits.") from exc
        except Exception:
            path.unlink(missing_ok=True)
            raise
        finally:
            await upload.close()

        now = datetime.now(UTC)
        record = DocumentRecord(
            id=document_id,
            organization_id=principal.organization_id,
            original_filename=Path(upload.filename or "document.pdf").name,
            original_sha256=file_sha256(path),
            status=DocumentStatus.UPLOADED,
            page_count=page_count,
            created_at=now,
            updated_at=now,
        )
        created = False
        try:
            await self.store.create_document(principal.organization_id, record)
            created = True
            await self.store.append_audit(
                principal.organization_id,
                document_id,
                "document.uploaded",
                principal.actor,
                {
                    "filename": record.original_filename,
                    "sha256": record.original_sha256,
                    "bytes": total,
                },
                principal.credential_id,
            )
        except Exception:
            try:
                if created:
                    await self.store.delete_document(
                        principal.organization_id, document_id
                    )
            finally:
                path.unlink(missing_ok=True)
            raise
        return record

    async def analyze(
        self, principal: Principal, document_id: str
    ) -> AnalysisResponse:
        record = await self.require_document(principal, document_id)
        if record.status == DocumentStatus.RENDERED:
            raise WorkflowError("Rendered records cannot be reanalyzed.")

        original_path = self.original_path(principal.organization_id, document_id)
        self._verify_original(record, original_path)
        validate_pdf(
            original_path,
            max_pages=self.settings.max_pages,
            render_scale=self.settings.render_scale,
            max_render_pixels=self.settings.max_render_pixels,
        )
        page_count, candidates = analyze_pdf(
            original_path,
            principal.organization_id,
            document_id,
            self.detector,
        )
        await self.store.replace_candidates(
            principal.organization_id, document_id, candidates
        )
        record = await self.store.update_document(
            principal.organization_id,
            document_id,
            status=DocumentStatus.ANALYZED,
            page_count=page_count,
        )
        await self.store.append_audit(
            principal.organization_id,
            document_id,
            "document.analyzed",
            principal.actor,
            {
                "detector": self.detector.name,
                "candidate_count": len(candidates),
                "page_count": page_count,
            },
            principal.credential_id,
        )
        return AnalysisResponse(
            document=record,
            candidates=candidates,
            detector=self.detector.name,
        )

    async def review(
        self,
        principal: Principal,
        document_id: str,
        request: ReviewRequest,
    ) -> list[Candidate]:
        record = await self.require_document(principal, document_id)
        if record.status not in {DocumentStatus.ANALYZED, DocumentStatus.REVIEWED}:
            raise WorkflowError("Document must be analyzed before review.")

        await self.store.apply_decisions(
            principal.organization_id,
            document_id,
            request.decisions,
            principal.actor,
        )
        candidates = await self.store.list_candidates(
            principal.organization_id, document_id
        )
        pending = [item for item in candidates if item.decision is None]
        status = DocumentStatus.REVIEWED if not pending else DocumentStatus.ANALYZED
        await self.store.update_document(
            principal.organization_id, document_id, status=status
        )
        await self.store.append_audit(
            principal.organization_id,
            document_id,
            "document.review_attested",
            principal.actor,
            {
                "attestation": request.attestation,
                "decision_count": len(request.decisions),
                "pending_count": len(pending),
            },
            principal.credential_id,
        )
        return candidates

    async def render(
        self, principal: Principal, document_id: str
    ) -> RenderResponse:
        record = await self.require_document(principal, document_id)
        candidates = await self.store.list_candidates(
            principal.organization_id, document_id
        )
        pending = [item.id for item in candidates if item.decision is None]
        if record.status != DocumentStatus.REVIEWED or pending:
            raise WorkflowError(
                "Every candidate must receive a REDACT or KEEP decision before rendering."
            )

        original_path = self.original_path(principal.organization_id, document_id)
        self._verify_original(record, original_path)
        output_path = self.release_path(principal.organization_id, document_id)
        manifest_path = self.manifest_path(principal.organization_id, document_id)
        output_path.unlink(missing_ok=True)
        manifest_path.unlink(missing_ok=True)
        self.storage.ensure_parent(output_path)
        self.storage.ensure_parent(manifest_path)

        audit_sequence: int | None = None
        try:
            render_release(
                original_path,
                output_path,
                candidates,
                self.settings.render_scale,
                max_pages=self.settings.max_pages,
                max_render_pixels=self.settings.max_render_pixels,
            )
            output_hash = file_sha256(output_path)
            record, audit_sequence = await self.store.finalize_render(
                principal.organization_id,
                document_id,
                output_hash,
                principal.actor,
                {"output_sha256": output_hash},
                principal.credential_id,
            )
            manifest = {
                "schema_version": 1,
                "organization_id": principal.organization_id,
                "document_id": document_id,
                "original_filename": record.original_filename,
                "original_sha256": record.original_sha256,
                "output_sha256": output_hash,
                "page_count": record.page_count,
                "decisions": [
                    item.model_dump(mode="json", exclude={"text_preview"})
                    for item in candidates
                ],
                "audit": await self.store.list_audit(
                    principal.organization_id, document_id
                ),
                "warning": "A human must inspect the complete release PDF before disclosure.",
            }
            self._write_manifest(manifest_path, json.dumps(manifest, indent=2))
        except Exception:
            try:
                if audit_sequence is not None:
                    await self.store.rollback_render(
                        principal.organization_id, document_id, audit_sequence
                    )
            finally:
                output_path.unlink(missing_ok=True)
                manifest_path.unlink(missing_ok=True)
                manifest_path.with_name(f".{manifest_path.name}.tmp").unlink(
                    missing_ok=True
                )
            raise

        return RenderResponse(
            document=record,
            release_filename=output_path.name,
            manifest_filename=manifest_path.name,
        )

    async def require_document(
        self, principal: Principal, document_id: str
    ) -> DocumentRecord:
        record = await self.store.get_document(
            principal.organization_id, document_id
        )
        if record is None:
            raise KeyError(document_id)
        return record
