# Processing Engine

The processing service (`processing/`) is an internal FastAPI application that performs every file operation.
It has no database access and trusts only the Laravel application (bearer token).

## Interface
`POST /v1/run` — `Authorization: Bearer <MS_INTERNAL_TOKEN>`
```json
{ "operation": "pdf.compress", "inputs": [{"path": "uploads/2026/11/29/<uuid>/original.pdf", "name": "report.pdf"}],
  "params": {"level": "high"}, "output_dir": "results/2026/11/29/<job-uuid>/a1" }
```
Success: `{ ok: true, data: {…operation result…}, outputs: [{path, name, role, mime, format, size, sha256}], warnings: [], duration_ms }`
Failure: `{ ok: false, error: { code, message, details } }` with HTTP 4xx/5xx.
`GET /health` — engine/library availability. `GET /v1/operations` — registry with availability.

## Execution model
1. Resolve every path inside `MS_STORAGE_ROOT` (`resolve_inside`): absolute paths, backslashes, NUL and `..`
   escapes are rejected (`security_violation`).
2. Enforce input count (`min_inputs/max_inputs`), maximum size, and **content-based** format acceptance for the
   primary input; executables are always rejected.
3. Run the handler with a `Context` (inputs, names, params, out_dir). Handlers write only via `ctx.output(name)`
   (sanitised, de-duplicated names).
4. Native engines run through `runner.run()`: argument list (no shell), timeout, `RLIMIT_AS`, no core dumps.
5. Outputs are validated (exist, non-empty), typed by content, hashed (SHA-256). Results are JSON-sanitised.
6. On error the output directory is removed; errors are classified.

## Error classification
| Code | Meaning | Laravel behaviour |
|---|---|---|
| invalid_input / validation | Bad params, wrong page range, missing password | fail, show message |
| unsupported_format | Wrong file type for the tool | fail |
| password_required | Encrypted PDF without/with wrong password | fail, UI prompts for password |
| corrupt_file / unrepairable | Damaged input | fail, suggest Repair |
| limit_exceeded | Size/page/character limits | fail |
| security_violation | Path escape, decompression bomb | fail + log |
| engine_error | Engine reported failure | fail |
| engine_timeout / engine_unavailable / engine_unreachable / internal_error | Transient/infrastructure | retry ×3 with backoff |
| verification_failed | Post-condition not met (e.g. GPS still present, redacted text recoverable) | fail — never return an unverified result |
| not_configured | AI provider not configured | fail with explicit message |
| ai_rate_limited / ai_refused / ai_provider_error | AI provider outcomes | retry or fail |

## Engines per domain
| Domain | Engines | Highlights |
|---|---|---|
| Metadata | ExifTool (read all, write images/QuickTime), pikepdf (PDF Info + XMP), OOXML writer (docx/xlsx/pptx core+app props, byte-for-byte copy of other parts), mutagen (ID3/Vorbis/MP4 tags + artwork), FFmpeg (container tags, stream copy) | Editable-field schema per format; every edit/removal independently re-read and verified; GPS from signed Composite tags; server paths never disclosed |
| PDF | pikepdf/qpdf (structural, lossless), PyMuPDF (overlays, annotations, forms, redaction, rendering), Ghostscript (compression, PDF/A) | Compression keeps the smaller of lossless/Ghostscript/original; redaction verified unrecoverable |
| Conversion | LibreOffice headless (isolated profile), PyMuPDF layout analysis + python-docx/openpyxl/python-pptx | PDF→DOCX keeps headings, font size/bold/italic/colour, tables, images, page size; limitations reported |
| Image | Pillow (+ optional pillow-heif, rembg) | Decompression-bomb guard; EXIF orientation honoured; metadata dropped unless `keep_metadata` |
| Media | FFmpeg/FFprobe | Timeouts up to 60 min; compression never returns a larger file |
| OCR | Tesseract 5 (via CLI and PyMuPDF OCR) | Searchable PDF keeps original page images; mean confidence reported |
| AI | Anthropic SDK (default `claude-opus-5-5`, adaptive thinking, streaming, server-side refusal fallback) or OpenAI-compatible endpoint | Page-marked input; citations; facts vs interpretation; no truncation (explicit limit error) |
| Forensics | hashlib, ExifTool, pikepdf, zipfile | Observations vs assessment; evidence report PDF + JSON |
| Signatures | PyMuPDF (electronic), pyHanko (PAdES CMS digital signatures + validation) | Tamper detection verified |

## Resource limits (env, `MS_*`)
`MAX_INPUT_BYTES` 512 MB default (2 GB in compose), `MAX_IMAGE_PIXELS` 100 MP, `MAX_PDF_PAGES` 3000,
`SUBPROCESS_TIMEOUT` 300 s (operation-specific overrides up to 3600 s for video), `SUBPROCESS_MEMORY_MB` 2048
(LibreOffice 3072, video 4096), `AI_MAX_INPUT_CHARS` 400 000.

## Scaling
Stateless; run N replicas behind an internal load balancer; CPU-heavy operations (video, OCR, LibreOffice) can be
routed to dedicated pools by deploying additional replicas and pointing a separate Horizon supervisor/queue at them
(roadmap: per-operation queue routing).
