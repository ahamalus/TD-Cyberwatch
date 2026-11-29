# Known Limitations

Honest record of what is limited, approximate, dependent on third parties, or not yet built.

## Licensing
| Component | Licence | Obligation / action |
|---|---|---|
| **PyMuPDF (MuPDF)** | AGPL-3.0 or Artifex commercial | Offering it over a network under AGPL requires publishing the processing-service source. **Buy an Artifex commercial licence** or open-source `processing/` before launch. |
| **Ghostscript** | AGPL-3.0 or Artifex commercial | Invoked as a separate process; Artifex's position is that AGPL still applies to SaaS use — obtain a commercial licence or replace (qpdf-only lossless compression path exists). |
| mutagen | GPL-2.0+ | SaaS use is not distribution; **Enterprise private deployments are distribution** → comply with GPL or replace (e.g. TagLib via LGPL bindings). |
| FFmpeg (Debian build) | GPL (with libx264) | Invoked as a process; for private deployments ship an LGPL build or comply with GPL. |
| ExifTool | Artistic/GPL | Invoked as a process — fine. |
| LibreOffice | MPL-2.0 | Fine. |
| pikepdf MPL-2.0 · qpdf Apache-2.0 · Tesseract Apache-2.0 · Pillow HPND · pyHanko MIT · python-docx/openpyxl/python-pptx MIT · Laravel MIT · React MIT · Leaflet BSD-2 | Permissive | Attribution. |
| OpenStreetMap tiles | ODbL / tile usage policy | Public OSM tiles are not for heavy commercial use — configure a commercial tile provider for production. |

## Functional limitations
* **PDF → Word/PowerPoint fidelity**: multi-column layouts are linearised; fonts are substituted when unavailable;
  PDF→PowerPoint slides are page images with text in speaker notes (reported in `result.limitations`).
* **Existing-text editing** (`edit-pdf-text`): genuinely removes original glyphs and writes replacement text in a
  standard font approximating size/weight/colour; embedded-font reuse and reflow are not supported.
* **Scanned PDFs**: editing/AI on scanned pages requires OCR first; OCR quality depends on scan quality and
  installed Tesseract languages (image ships eng, fra, spa, por, deu).
* **Handwriting recognition**: not supported by Tesseract; would require a cloud OCR provider (integration point:
  `ai` provider layer) — not implemented.
* **Background removal**: AI mode needs the optional `rembg` package and model download; otherwise only
  plain-background (flood-fill) removal is available and the result states which method ran.
* **HEIC/HEIF**: reading metadata works via ExifTool; pixel operations need the optional `pillow-heif` package.
* **RAW images**: metadata via ExifTool only; no RAW pixel processing.
* **Metadata writing** is not supported for WAV/AAC/AVI/TXT/EPUB (viewer only); the UI shows these as read-only.
* **Video metadata removal** supports full container stripping only (selective removal not offered).
* **PDF/A**: produced by Ghostscript; formal validation (veraPDF) is not run.
* **Digital signatures**: PAdES-B with the user's PKCS#12; no RFC 3161 timestamping authority, LTV or OCSP/CRL
  embedding yet; "trusted" requires the signer chain to be in the configured CA bundle (`MS_TRUST_ROOTS_PEM`, default: system
  CA bundle) — document-signing CAs (e.g. AATL/EUTL members) must be added explicitly. No legal-validity claims are made.
* **Signature workflow reminders**: re-sending a link re-issues the token (old link stops working).
* **Comparison** of PDFs/Office files is text/structure-based, not visual pixel diff (image comparison is pixel-based).
* **AI**: requires a configured provider; documents above 400 000 characters are rejected rather than truncated;
  outputs can contain errors — UI labels them and cites pages.
* **Invoices** are printable HTML (browser "Save as PDF"), not server-generated PDF files.
* **Tax** is a flat per-currency rate (`TAX_RATES`, e.g. `NGN:7.5`); no per-region rules, tax IDs or reverse charge.
  Rates are a business/legal decision — confirm with a tax adviser before enabling.
* **Recurring billing** is gateway-managed only when plan codes (`gateway_plan_codes`) are configured; otherwise each
  checkout buys one period and renewal is manual. Prorated upgrades are charged as a one-off payment (not via the
  gateway's recurring plan). Prorated credit applies only when the new plan is bought in the same currency.
  Downgrades are not refunded; they take effect at the end of the paid period (paid downgrades then require checkout).
* **Storage** is a shared POSIX volume; native S3 object storage with presigned URLs is on the roadmap.
* **Real-time updates** use polling (~1 s), not SSE/WebSockets.
* **Workspaces**: organisation-level sharing is implemented; per-workspace membership tables exist but the UI/API
  for multiple workspaces per organisation is not yet exposed.

## Frontend limitations
* Files chosen before sign-in are held in memory only; a full page reload loses them.
* PDF editor highlight/underline/strike-out use text search, not free text selection; freehand ink has no keyboard alternative.
* Inter font is loaded from Google Fonts and map tiles from OpenStreetMap (third-party requests; self-host for strict privacy).

## Environment limitations of this build
* Docker images were written but **could not be built in the development sandbox** (Docker Hub rate limiting and no
  direct DNS egress for build containers). Build them in CI before first deployment.
* ClamAV was not available in the sandbox; the scanner client is implemented but was not exercised against clamd.
* Payment gateways and AI providers were tested with signed fixtures / stub providers (no live keys).
