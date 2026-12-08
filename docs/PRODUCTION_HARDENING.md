# Production Hardening Baseline

This document records the controls added for the first production-hardening pass. It is not a security certification or a substitute for a deployment-specific assessment.

## Enforced in the application

- PDF uploads are streamed to a server-generated path with an exclusive-create mode; the client filename is metadata only.
- Uploads are bounded by `REDACT_DESK_MAX_UPLOAD_MB`, checked for a PDF signature, then parsed by PDFium before metadata is committed.
- Page count is bounded by `REDACT_DESK_MAX_PAGES` (default 250).
- Rasterization work is bounded by `REDACT_DESK_MAX_RENDER_PIXELS` (default 100,000,000 pixels across the document at the configured render scale).
- Invalid, encrypted, malformed, or over-budget PDFs are rejected and the partial file is removed.
- Original files are SHA-256 checked before analysis and rendering. A changed or missing original stops processing. Existing records are rechecked against PDF page and raster budgets during analysis and rendering, too.
- Rendered PDFs are written to a temporary path and atomically renamed only after a complete save. Temporary images and partial output are cleaned up on failure.
- Release downloads are checked against the stored output SHA-256 before serving.
- Release and manifest responses use `Cache-Control: private, no-store` and `X-Content-Type-Options: nosniff`.
- API docs and the OpenAPI schema are disabled outside development/test environments.
- Docker publishes the API on `127.0.0.1` by default, not every host interface.
- On POSIX hosts, document directories are owner-only (`0700`) and original, release, manifest, and SQLite files are owner-only (`0600`). Existing stored documents are re-secured at application startup.
- The manifest omits candidate text previews to avoid carrying even partially masked source text into the release evidence bundle.
- Analysis and review state changes commit atomically with their audit events, so a failed audit write cannot leave unaudited decisions or analysis results.
- SQLite triggers reject audit-event updates and deletes. A failed render is recorded as a compensating `release.render_rolled_back` event rather than erasing the original `release.rendered` event. Documents with audit history cannot be deleted through the store API.

## Required deployment settings

Set these explicitly for production:

```dotenv
REDACT_DESK_ENV=production
REDACT_DESK_AUTH_MODE=api_key
REDACT_DESK_API_KEY_PEPPER=<long-random-secret-from-a-secret-manager>
REDACT_DESK_DATABASE_PATH=/data/redact-desk.db
REDACT_DESK_STORAGE_ROOT=/data/files
REDACT_DESK_MAX_UPLOAD_MB=50
REDACT_DESK_MAX_PAGES=250
REDACT_DESK_RENDER_SCALE=2.0
REDACT_DESK_MAX_RENDER_PIXELS=100000000
```

Do not commit `.env`, API keys, peppers, uploaded PDFs, release PDFs, or manifests. Use a secret manager for production secrets. Keep the application behind a TLS-terminating reverse proxy with an explicit request-body size limit, and restrict access to the host and storage volume. The default Compose port binding is loopback-only; if you deliberately change it, preserve an authenticated and TLS-protected ingress boundary.

## Release gates still required

- Run the complete test suite and lint in CI on the target Python version.
- Exercise the full upload → analyze → review → render → download flow with synthetic PDFs, including multi-page, rotated, cropped, malformed, encrypted, and oversized page cases.
- Independently inspect release PDFs with at least two tools (for example `pdftotext` and `mutool`) to verify that redacted text is not recoverable and that expected non-redacted content remains legible.
- Add OCR/scanned-document support only after OCR coordinates and confidence are validated against page geometry. Until then, scanned/image-only documents must not be represented as fully analyzed.
- Add backup/restore and retention/deletion procedures for originals, releases, manifests, and the audit database. Any future retention workflow must preserve or archive audit evidence rather than deleting it in place.
- Review dependency vulnerabilities, container image provenance, TLS/proxy configuration, database permissions, volume encryption, and operational monitoring.
- Perform a threat model and an independent security review before handling real regulated or highly sensitive records.

## Known limitations

Detection is not exhaustive. Human review remains mandatory, and the complete release PDF must be inspected before disclosure. Rasterized output removes the original text layer and document objects, but it does not prove that every sensitive item was detected or that the visual redaction box covered the intended glyphs. The current pipeline is not OCR-enabled and should be used only for searchable PDFs with human-verifiable text.
