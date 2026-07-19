from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class AuthMode(StrEnum):
    LOCAL = "local"
    API_KEY = "api_key"


class AuthRole(StrEnum):
    REVIEWER = "reviewer"
    RELEASE_MANAGER = "release_manager"


class Principal(BaseModel):
    model_config = ConfigDict(frozen=True)

    organization_id: str
    organization_slug: str
    actor: str
    role: AuthRole
    credential_id: str | None
    auth_mode: AuthMode


class OrganizationRecord(BaseModel):
    id: str
    slug: str
    display_name: str
    active: bool
    created_at: datetime


class ApiKeyRecord(BaseModel):
    id: str
    organization_id: str
    key_prefix: str
    key_digest: str = Field(repr=False)
    role: AuthRole
    actor_label: str
    active: bool
    created_at: datetime
    last_used_at: datetime | None = None
    revoked_at: datetime | None = None


class DocumentStatus(StrEnum):
    UPLOADED = "uploaded"
    ANALYZED = "analyzed"
    REVIEWED = "reviewed"
    RENDERED = "rendered"


class DecisionAction(StrEnum):
    REDACT = "redact"
    KEEP = "keep"


class BoundingBox(BaseModel):
    x0: float
    top: float
    x1: float
    bottom: float


class Candidate(BaseModel):
    id: str
    organization_id: str
    document_id: str
    page_number: int = Field(ge=1)
    entity_type: str
    text_preview: str
    score: float = Field(ge=0, le=1)
    boxes: list[BoundingBox]
    decision: DecisionAction | None = None
    reason_code: str | None = None
    reviewer: str | None = None
    reviewed_at: datetime | None = None


class DocumentRecord(BaseModel):
    id: str
    organization_id: str
    original_filename: str
    original_sha256: str
    status: DocumentStatus
    page_count: int | None = None
    output_sha256: str | None = None
    created_at: datetime
    updated_at: datetime


class ReviewDecision(BaseModel):
    candidate_id: str
    action: DecisionAction
    reason_code: str = Field(min_length=2, max_length=120)


class ReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    attestation: str = Field(min_length=10, max_length=500)
    decisions: list[ReviewDecision] = Field(default_factory=list, max_length=1000)


class AnalysisResponse(BaseModel):
    document: DocumentRecord
    candidates: list[Candidate]
    detector: str


class RenderResponse(BaseModel):
    document: DocumentRecord
    release_filename: str
    manifest_filename: str


class HealthResponse(BaseModel):
    status: str
    environment: str
    engines: dict[str, bool]
