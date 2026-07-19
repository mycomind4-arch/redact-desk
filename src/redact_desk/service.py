import json
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from fastapi import UploadFile

from .config import Settings
from .detector import Detector
from .models import (
    AnalysisResponse,
    DocumentRecord,
    DocumentStatus,
    RenderResponse,
    ReviewRequest,
)
from .pdf_tools import analyze_pdf, file_sha256, render_release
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

    async def upload(self, upload: UploadFile) -> DocumentRecord:
        if upload.content_type not in {"application/pdf", "application/octet-stream"}:
            raise WorkflowError("Only PDF uploads are accepted in this release.")

        document_id = uuid4().hex
        path = self.original_path(document_id)
        maximum = self.settings.max_upload_mb * 1024 * 1024
        total = 0

        with path.open("wb") as handle:
            while chunk := await upload.read(1024 * 1024):
                total += len(chunk)
                if total > maximum:
                    handle.close()
                    path.unlink(missing_ok=True)
                    raise WorkflowError(f"Upload exceeds {self.settings.max_upload_mb} MB.")
                handle.write(chunk)

        with path.open("rb") as handle:
            if handle.read(5) != b"%PDF-":
                path.unlink(missing_ok=True)
                raise WorkflowError("The uploaded file does not have a valid PDF signature.")

        now = datetime.now(timezone.utc)
        record = DocumentRecord(
            id=document_id,
            original_filename=Path(upload.filename or "document.pdf").name,
            original_sha256=file_sha256(path),
            status=DocumentStatus.UPLOADED,
            created_at=now,
            updated_at=now,
        )
        await self.store.create_document(record)
        await self.store.append_audit(
            document_id,
            "document.uploaded",
            "system",
            {
                "filename": record.original_filename,
                "sha256": record.original_sha256,
                "bytes": total,
            },
        )
        return record

    async def analyze(self, document_id: str) -> AnalysisResponse:
        record = await self.require_document(document_id)
        if record.status == DocumentStatus.RENDERED:
            raise WorkflowError("Rendered records cannot be reanalyzed.")

        page_count, candidates = analyze_pdf(
            self.original_path(document_id),
            document_id,
            self.detector,
        )
        await self.store.replace_candidates(document_id, candidates)
        record = await self.store.update_document(
            document_id,
            status=DocumentStatus.ANALYZED,
            page_count=page_count,
        )
        await self.store.append_audit(
            document_id,
            "document.analyzed",
            "system",
            {
                "detector": self.detector.name,
                "candidate_count": len(candidates),
                "page_count": page_count,
            },
        )
        return AnalysisResponse(
            document=record,
            candidates=candidates,
            detector=self.detector.name,
        )

    async def review(self, document_id: str, request: ReviewRequest) -> list:
        record = await self.require_document(document_id)
        if record.status not in {DocumentStatus.ANALYZED, DocumentStatus.REVIEWED}:
            raise WorkflowError("Document must be analyzed before review.")

        await self.store.apply_decisions(
            document_id,
            request.decisions,
            request.reviewer,
        )
        candidates = await self.store.list_candidates(document_id)
        pending = [item for item in candidates if item.decision is None]
        status = DocumentStatus.REVIEWED if not pending else DocumentStatus.ANALYZED
        await self.store.update_document(document_id, status=status)
        await self.store.append_audit(
            document_id,
            "document.review_attested",
            request.reviewer,
            {
                "attestation": request.attestation,
                "decision_count": len(request.decisions),
                "pending_count": len(pending),
            },
        )
        return candidates

    async def render(self, document_id: str) -> RenderResponse:
        record = await self.require_document(document_id)
        candidates = await self.store.list_candidates(document_id)
        pending = [item.id for item in candidates if item.decision is None]
        if record.status != DocumentStatus.REVIEWED or pending:
            raise WorkflowError(
                "Every candidate must receive a REDACT or KEEP decision before rendering."
            )

        output_path = self.release_path(document_id)
        render_release(
            self.original_path(document_id),
            output_path,
            candidates,
            self.settings.render_scale,
        )
        output_hash = file_sha256(output_path)
        record = await self.store.update_document(
            document_id,
            status=DocumentStatus.RENDERED,
            output_sha256=output_hash,
        )
        await self.store.append_audit(
            document_id,
            "release.rendered",
            "system",
            {"output_sha256": output_hash},
        )
        manifest = {
            "schema_version": 1,
            "document_id": document_id,
            "original_filename": record.original_filename,
            "original_sha256": record.original_sha256,
            "output_sha256": output_hash,
            "page_count": record.page_count,
            "decisions": [item.model_dump(mode="json") for item in candidates],
            "audit": await self.store.list_audit(document_id),
            "warning": "A human must inspect the complete release PDF before disclosure.",
        }
        manifest_path = self.manifest_path(document_id)
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        return RenderResponse(
            document=record,
            release_filename=output_path.name,
            manifest_filename=manifest_path.name,
        )

    async def require_document(self, document_id: str) -> DocumentRecord:
        record = await self.store.get_document(document_id)
        if record is None:
            raise KeyError(document_id)
        return record
