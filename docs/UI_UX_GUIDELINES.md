# UI/UX Guidelines

## Principles
1. **Calm, premium, original.** TrustData identity: deep navy + blue, generous whitespace, restrained gradients
   (hero only), crisp 1px borders, soft shadows. Avoid generic admin-template density and decorative noise.
2. **Honest interfaces.** Every control performs a real action. Results show what actually happened
   (verification ticks, "original kept — no size reduction", engine warnings, AI disclaimers). Never placeholder data.
3. **One obvious path per tool:** upload → settings → run → status → result → download → related tools.
4. **Explain data handling** where it matters: AI tools state that text goes to the configured AI provider;
   the unlock tool states the authorisation requirement; signatures state electronic vs digital.

## Design tokens (`frontend/tailwind.config.js`, `frontend/src/index.css`)
Semantic colours are CSS variables switched by the `dark` class on `<html>` (persisted preference, system default):
| Token | Light | Dark | Use |
|---|---|---|---|
| `bg` | 246 248 252 | 6 12 30 | page background |
| `surface` / `surface-2` | white / 240 243 250 | 12 22 46 / 19 32 64 | cards, panels / insets |
| `border` | 222 228 240 | 36 50 90 | hairlines |
| `fg` / `muted` | navy 11 27 63 / 74 88 120 | 230 235 247 / 160 174 205 | text |
| `primary` | blue 29 78 216 | 44 92 230 | primary actions, links, focus |
| `success` `warning` `danger` | 21 128 61 · 180 83 9 · 185 28 28 | lighter tints | status |
Brand scales: `navy-50…950` (#0B1B3F at 900) and `brand-50…900` (#1D4ED8 at 700). Radii: `xl` 14 px, `2xl` 18 px.
Shadows: `soft` (cards), `lift` (popovers/modals). Typography: Inter (UI), JetBrains Mono (hashes, JSON, code).

## Components (`frontend/src/components`)
`ui/` primitives — Button, Field/Input/Select/Checkbox/Toggle, Card, Badge, Modal, Tabs, Table, Dropzone, FileChip,
States (EmptyState/ErrorState/Skeleton/ProgressBar), Toaster.
Composites — AppShell (collapsible sidebar, header search, workspace switcher, notifications, theme toggle),
PublicLayout, ToolCard, ParamForm (renders registry `params`: text/number/select/boolean/color/pages/password/list/
permissions/replacements with `show_if`), ToolFiles, JobStatus (step timeline + aria-live), ResultPanel (outputs,
signed downloads, structured result), StructuredView, MetadataTable (grouped, searchable, raw/structured), GpsMap
(Leaflet, only when coordinates exist), UsageChart (SVG), Pricing, SignaturePad, PdfPage (pdf.js).
Tool UIs (`components/tool-ui/`) — MetadataViewer, MetadataEditor, PdfOrganizer, PdfEditor, PdfRedact, PdfSign,
PdfForm, AiChat, ImageCrop.

## Tool page anatomy
1 title + description · 2 supported formats · 3 upload area (respects min/max files and accepted formats; per-file
progress) · 4 settings (ParamForm or specialised UI) · 5 run · 6 live status (queued → processing → verifying) ·
7 result panel (outputs, verification, warnings, limitations) · 8 download (signed link) · 9 related tools.

## States
* Loading: skeletons sized like the final content; never spinners alone for >300 ms waits.
* Empty: explain what will appear and offer the primary action.
* Errors: human message + `code`-specific recovery: `plan_required` → upgrade CTA; `password_required` → password
  field; `quota_exceeded` → billing; `unsupported_format` → supported formats list; transient → retry.

## Accessibility (WCAG 2.2 AA)
Labels for every control; visible focus ring (`ring` token, 2 px offset); keyboard alternatives for drag-and-drop
(move up/down buttons) and canvas tools; aria-live polite job status; contrast ≥ 4.5:1 for text in both themes;
`prefers-reduced-motion` disables non-essential animation; target size ≥ 24 px; no information by colour alone.

## Responsive
Mobile-first; sidebar collapses to a drawer < 1024 px; tables become stacked cards < 640 px; no horizontal scroll at
360 px; PDF workspaces switch to single-column with a page strip.
