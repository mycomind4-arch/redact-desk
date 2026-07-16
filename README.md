# RedactDesk

RedactDesk is a review-gated document redaction service for public records, legal matters, schools, clinics, and regulated organizations.

The first production slice handles searchable PDF files. It detects sensitive information, maps findings to page coordinates, requires a human decision for every candidate, and creates a rasterized release PDF. Rasterization prevents selectable text or document objects from surviving underneath visible black rectangles.

No sample redactions or mock documents are included.

## Safety boundary

This is an engineering foundation, not a guarantee that every sensitive item will be detected. Automated detection can miss information or produce false positives. A trained reviewer must inspect the complete release copy before disclosure.

The API has no authentication in this first local-only version. Do not expose it to the public internet until authentication, authorization, encrypted object storage, retention controls, and deployment hardening are implemented.

## Quick start

1. Copy .env.example to .env.
2. Run: docker compose up --build
3. Open http://localhost:8000/docs
4. Upload a PDF through POST /v1/documents.
5. Analyze it through POST /v1/documents/{document_id}/analyze.
6. Review every candidate through POST /v1/documents/{document_id}/review.
7. Render through POST /v1/documents/{document_id}/render.
8. Inspect the release PDF and manifest before disclosure.

## What works now

- Searchable-PDF upload with size and signature validation
- SHA-256 integrity hashes
- Original files stored separately and never overwritten
- Page-coordinate extraction with pdfplumber
- Presidio integration when the full engine is installed
- Deterministic fallback detection for email, phone, SSN, cards, and dates
- Explicit REDACT or KEEP decision for every candidate
- Required reviewer identity and reason code
- Append-only audit events
- Review-gated release rendering
- Permanent rasterized redaction output
- Release manifest with original/output hashes
- SQLite metadata persistence
- Docker, tests, and GitHub Actions CI

## Full engine installation

The default image is intentionally small and uses deterministic recognizers. To install Presidio and the pinned document/OCR engines:

    INSTALL_FULL_ENGINES=true docker compose build --no-cache
    docker compose up

Docling and PaddleOCR are pinned for the scanned and office-document phase. They are detected by the health endpoint but are not silently used in this release. OCR findings need page-coordinate normalization, confidence thresholds, and reviewer evidence before they are safe to release.

## Repository structure

- src/redact_desk/api.py: HTTP API
- src/redact_desk/service.py: document workflow
- src/redact_desk/detector.py: Presidio and deterministic detectors
- src/redact_desk/pdf_tools.py: coordinate extraction and permanent rendering
- src/redact_desk/store.py: metadata and append-only audit persistence
- upstream.lock.json: exact upstream commit locks
- THIRD_PARTY_NOTICES.md: license and attribution record

## Commercial next steps

1. Validate with synthetic or authorized documents.
2. Add authentication and organization isolation.
3. Add encrypted cloud storage and configurable retention.
4. Add scanned-PDF OCR with candidate-level confidence.
5. Add exemption-code libraries by jurisdiction.
6. Add dual-review approval for high-risk releases.
7. Add per-page billing, subscriptions, and agency audit exports.
