from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import FileResponse

from .config import get_settings
from .detector import engine_availability
from .models import (
    AnalysisResponse,
    Candidate,
    DocumentRecord,
    HealthResponse,
    RenderResponse,
    ReviewRequest,
)
from .service import RedactionService, WorkflowError
from .store import Store

settings = get_settings()
store = Store(settings.database_path)
service = RedactionService(settings, store)


@asynccontextmanager
async def lifespan(_: FastAPI):
    settings.ensure_directories()
    await store.initialize()
    yield


app = FastAPI(
    title="RedactDesk API",
    version="0.1.0",
    description="Review-gated permanent document redaction.",
    lifespan=lifespan,
)


def handle_error(exc: Exception) -> HTTPException:
    if isinstance(exc, KeyError):
        return HTTPException(status_code=404, detail="Document not found.")
    if isinstance(exc, WorkflowError):
        return HTTPException(status_code=409, detail=str(exc))
    return HTTPException(status_code=500, detail="Document processing failed.")


@app.get("/health", response_model=HealthResponse)
async def health() -> HealthResponse:
    return HealthResponse(
        status="ok",
        environment=settings.env,
        engines=engine_availability(),
    )


@app.post("/v1/documents", response_model=DocumentRecord)
async def upload_document(file: UploadFile = File(...)) -> DocumentRecord:
    try:
        return await service.upload(file)
    except Exception as exc:
        raise handle_error(exc) from exc


@app.get("/v1/documents/{document_id}", response_model=DocumentRecord)
async def get_document(document_id: str) -> DocumentRecord:
    try:
        return await service.require_document(document_id)
    except Exception as exc:
        raise handle_error(exc) from exc


@app.post("/v1/documents/{document_id}/analyze", response_model=AnalysisResponse)
async def analyze_document(document_id: str) -> AnalysisResponse:
    try:
        return await service.analyze(document_id)
    except Exception as exc:
        raise handle_error(exc) from exc


@app.get("/v1/documents/{document_id}/candidates", response_model=list[Candidate])
async def list_candidates(document_id: str) -> list[Candidate]:
    try:
        await service.require_document(document_id)
        return await store.list_candidates(document_id)
    except Exception as exc:
        raise handle_error(exc) from exc


@app.post("/v1/documents/{document_id}/review", response_model=list[Candidate])
async def review_document(document_id: str, request: ReviewRequest) -> list[Candidate]:
    try:
        return await service.review(document_id, request)
    except Exception as exc:
        raise handle_error(exc) from exc


@app.post("/v1/documents/{document_id}/render", response_model=RenderResponse)
async def render_document(document_id: str) -> RenderResponse:
    try:
        return await service.render(document_id)
    except Exception as exc:
        raise handle_error(exc) from exc


@app.get("/v1/documents/{document_id}/release")
async def download_release(document_id: str) -> FileResponse:
    try:
        record = await service.require_document(document_id)
        path = service.release_path(document_id)
        if record.output_sha256 is None or not path.exists():
            raise WorkflowError("Release has not been rendered.")
        return FileResponse(path, media_type="application/pdf", filename=path.name)
    except Exception as exc:
        raise handle_error(exc) from exc


@app.get("/v1/documents/{document_id}/manifest")
async def download_manifest(document_id: str) -> FileResponse:
    try:
        await service.require_document(document_id)
        path = service.manifest_path(document_id)
        if not path.exists():
            raise WorkflowError("Release manifest is not available.")
        return FileResponse(path, media_type="application/json", filename=path.name)
    except Exception as exc:
        raise handle_error(exc) from exc
