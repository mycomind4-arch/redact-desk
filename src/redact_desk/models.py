from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, Field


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
    reviewer: str = Field(min_length=2, max_length=160)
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
