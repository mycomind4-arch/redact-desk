from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .auth import authenticate_credential
from .config import Settings, get_settings
from .detector import engine_availability
from .migrations import LOCAL_ORGANIZATION_ID
from .models import (
    AnalysisResponse,
    AuthMode,
    AuthRole,
    Candidate,
    DocumentRecord,
    HealthResponse,
    Principal,
    RenderResponse,
    ReviewRequest,
)
from .service import RedactionService, WorkflowError
from .store import Store

_bearer = HTTPBearer(auto_error=False)


def _authentication_error() -> HTTPException:
    return HTTPException(
        status_code=401,
        detail="Authentication required.",
        headers={"WWW-Authenticate": "Bearer"},
    )


async def current_principal(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> Principal:
    settings: Settings = request.app.state.settings
    store: Store = request.app.state.store

    if settings.auth_mode is AuthMode.LOCAL:
        return Principal(
            organization_id=LOCAL_ORGANIZATION_ID,
            organization_slug="local",
            actor="Local Operator",
            role=AuthRole.RELEASE_MANAGER,
            credential_id=None,
            auth_mode=AuthMode.LOCAL,
        )

    if credentials is None or credentials.scheme.lower() != "bearer":
        raise _authentication_error()
    if settings.api_key_pepper is None:
        raise _authentication_error()

    principal = await authenticate_credential(
        store,
        credentials.credentials,
        settings.api_key_pepper.get_secret_value(),
    )
    if principal is None:
        raise _authentication_error()
    return principal


def require_release_manager(
    principal: Principal = Depends(current_principal),
) -> Principal:
    if principal.role is not AuthRole.RELEASE_MANAGER:
        raise HTTPException(status_code=403, detail="Insufficient permission.")
    return principal


def handle_error(exc: Exception) -> HTTPException:
    if isinstance(exc, KeyError):
        return HTTPException(status_code=404, detail="Document not found.")
    if isinstance(exc, WorkflowError):
        return HTTPException(status_code=409, detail=str(exc))
    if isinstance(exc, ValueError):
        return HTTPException(status_code=400, detail=str(exc))
    return HTTPException(status_code=500, detail="Document processing failed.")


def create_app(
    settings: Settings | None = None,
    store: Store | None = None,
) -> FastAPI:
    resolved_settings = settings or get_settings()
    resolved_store = store or Store(resolved_settings.database_path)
    resolved_service = RedactionService(resolved_settings, resolved_store)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        resolved_settings.validate_security_boundary()
        resolved_settings.ensure_directories()
        await resolved_store.initialize()
        local_documents = await resolved_store.list_documents(LOCAL_ORGANIZATION_ID)
        resolved_service.storage.migrate_legacy_files(
            [record.id for record in local_documents]
        )
        for organization in await resolved_store.list_organizations():
            documents = await resolved_store.list_documents(organization.id)
            resolved_service.storage.secure_existing_files(
                organization.id, [record.id for record in documents]
            )
        yield

    application = FastAPI(
        title="RedactDesk API",
        version="0.2.0",
        description="Review-gated permanent document redaction.",
        docs_url="/docs" if resolved_settings.env.strip().lower() in {"development", "test"} else None,
        redoc_url=None,
        openapi_url="/openapi.json" if resolved_settings.env.strip().lower() in {"development", "test"} else None,
        lifespan=lifespan,
    )
    application.state.settings = resolved_settings
    application.state.store = resolved_store
    application.state.service = resolved_service

    @application.middleware("http")
    async def prevent_sensitive_api_caching(request: Request, call_next):
        response = await call_next(request)
        if request.url.path.startswith("/v1/"):
            response.headers["Cache-Control"] = "private, no-store"
            response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @application.middleware("http")
    async def enforce_upload_content_length(request: Request, call_next):
        if request.method == "POST" and request.url.path == "/v1/documents":
            declared_length = request.headers.get("content-length")
            if declared_length is not None:
                try:
                    too_large = int(declared_length) > resolved_settings.max_upload_mb * 1024 * 1024 + 1024 * 1024
                except ValueError:
                    return JSONResponse({"detail": "Invalid Content-Length."}, status_code=400)
                if too_large:
                    return JSONResponse({"detail": "Upload exceeds the configured size limit."}, status_code=413)
        return await call_next(request)

    @application.get("/health", response_model=HealthResponse)
    async def health() -> HealthResponse:
        return HealthResponse(
            status="ok",
            environment=resolved_settings.env,
            engines=engine_availability(),
        )

    @application.post("/v1/documents", response_model=DocumentRecord)
    async def upload_document(
        file: UploadFile = File(...),
        principal: Principal = Depends(current_principal),
    ) -> DocumentRecord:
        try:
            return await resolved_service.upload(principal, file)
        except Exception as exc:
            raise handle_error(exc) from exc

    @application.get("/v1/documents/{document_id}", response_model=DocumentRecord)
    async def get_document(
        document_id: str,
        principal: Principal = Depends(current_principal),
    ) -> DocumentRecord:
        try:
            return await resolved_service.require_document(principal, document_id)
        except Exception as exc:
            raise handle_error(exc) from exc

    @application.post(
        "/v1/documents/{document_id}/analyze",
        response_model=AnalysisResponse,
    )
    async def analyze_document(
        document_id: str,
        principal: Principal = Depends(current_principal),
    ) -> AnalysisResponse:
        try:
            return await resolved_service.analyze(principal, document_id)
        except Exception as exc:
            raise handle_error(exc) from exc

    @application.get(
        "/v1/documents/{document_id}/candidates",
        response_model=list[Candidate],
    )
    async def list_candidates(
        document_id: str,
        principal: Principal = Depends(current_principal),
    ) -> list[Candidate]:
        try:
            await resolved_service.require_document(principal, document_id)
            return await resolved_store.list_candidates(
                principal.organization_id, document_id
            )
        except Exception as exc:
            raise handle_error(exc) from exc

    @application.post(
        "/v1/documents/{document_id}/review",
        response_model=list[Candidate],
    )
    async def review_document(
        document_id: str,
        review: ReviewRequest,
        principal: Principal = Depends(current_principal),
    ) -> list[Candidate]:
        try:
            return await resolved_service.review(principal, document_id, review)
        except Exception as exc:
            raise handle_error(exc) from exc

    @application.post(
        "/v1/documents/{document_id}/render",
        response_model=RenderResponse,
    )
    async def render_document(
        document_id: str,
        principal: Principal = Depends(require_release_manager),
    ) -> RenderResponse:
        try:
            return await resolved_service.render(principal, document_id)
        except Exception as exc:
            raise handle_error(exc) from exc

    @application.get("/v1/documents/{document_id}/release")
    async def download_release(
        document_id: str,
        principal: Principal = Depends(require_release_manager),
    ) -> FileResponse:
        try:
            record = await resolved_service.require_document(principal, document_id)
            path = resolved_service.release_path(principal.organization_id, document_id)
            if record.output_sha256 is None or not path.exists():
                raise WorkflowError("Release has not been rendered.")
            from .pdf_tools import file_sha256
            if file_sha256(path) != record.output_sha256:
                raise WorkflowError("Release integrity check failed; download was blocked.")
            return FileResponse(
                path,
                media_type="application/pdf",
                filename=path.name,
                headers={"Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff"},
            )
        except Exception as exc:
            raise handle_error(exc) from exc

    @application.get("/v1/documents/{document_id}/manifest")
    async def download_manifest(
        document_id: str,
        principal: Principal = Depends(require_release_manager),
    ) -> FileResponse:
        try:
            await resolved_service.require_document(principal, document_id)
            path = resolved_service.manifest_path(principal.organization_id, document_id)
            if not path.exists():
                raise WorkflowError("Release manifest is not available.")
            return FileResponse(
                path,
                media_type="application/json",
                filename=path.name,
                headers={"Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff"},
            )
        except Exception as exc:
            raise handle_error(exc) from exc

    web_dir = Path(__file__).with_name("web")
    application.mount("/assets", StaticFiles(directory=web_dir), name="assets")

    @application.get("/", include_in_schema=False)
    async def landing_page() -> FileResponse:
        return FileResponse(web_dir / "landing.html", media_type="text/html")

    @application.get("/workspace", include_in_schema=False)
    async def workspace() -> FileResponse:
        return FileResponse(web_dir / "index.html", media_type="text/html")

    return application


app = create_app()
