"""Conversions to and from PDF.

Office -> PDF: LibreOffice headless (high fidelity).
PDF -> DOCX/XLSX/PPTX/HTML/MD/TXT/CSV/JSON/images: PyMuPDF layout extraction + python-docx/openpyxl/python-pptx.
PDF -> PDF/A: Ghostscript.
Each conversion reports its known fidelity limitations rather than silently degrading.
"""
from __future__ import annotations

import csv
import io
import json
import os
import shutil
import tempfile
import zipfile
from pathlib import Path

from ..config import get_settings
from ..detect import detect
from ..errors import InvalidInput, ProcessingError
from ..registry import op
from ..runner import run
from ..storage import Context
from .pdf import open_fitz, parse_ranges

OFFICE_IN = {"docx", "xlsx", "pptx", "ole", "odf", "txt", "html", "epub"}
IMAGE_IN = {"jpeg", "png", "tiff", "webp", "bmp", "gif", "heic", "heif"}


def libreoffice_convert(src: Path, target: str, out_dir: Path, filter_: str | None = None) -> Path:
    """Run soffice in an isolated, throw-away user profile."""
    with tempfile.TemporaryDirectory(prefix="lo-") as profile, tempfile.TemporaryDirectory(prefix="lo-in-") as indir:
        # copy with a neutral name so user-controlled names never reach the command line
        ext = {"docx": "docx", "xlsx": "xlsx", "pptx": "pptx", "html": "html", "txt": "txt",
               "odf": "odt", "epub": "epub", "pdf": "pdf"}.get(detect(src).format, src.suffix.lstrip(".") or "bin")
        if detect(src).format == "ole":
            ext = src.suffix.lstrip(".").lower() if src.suffix.lower() in (".doc", ".xls", ".ppt") else "doc"
        work = Path(indir) / f"input.{ext}"
        shutil.copyfile(src, work)
        conv = f"{target}:{filter_}" if filter_ else target
        run(["soffice", f"-env:UserInstallation=file://{profile}", "--headless", "--norestore", "--nolockcheck",
             "--convert-to", conv, "--outdir", str(out_dir), str(work)], timeout=300, memory_mb=3072,
            cwd=indir)
        result = out_dir / f"input.{target.split(':')[0]}"
        if not result.exists():
            raise ProcessingError("LibreOffice did not produce an output file. The document may be damaged.",
                                  code="conversion_failed")
        return result


# ---------------------------------------------------------------- TO PDF
@op("convert.office_to_pdf", accepts=OFFICE_IN, engines=("soffice",))
def op_office_to_pdf(ctx: Context):
    """Word, Excel, PowerPoint, ODF, HTML and TXT to PDF."""
    src = ctx.one()
    tmp = ctx.out_dir / ".lo"
    tmp.mkdir(exist_ok=True)
    produced = libreoffice_convert(src, "pdf", tmp)
    dst = ctx.output(f"{ctx.stem()}.pdf")
    shutil.move(produced, dst)
    shutil.rmtree(tmp, ignore_errors=True)
    doc = open_fitz(dst)
    pages = doc.page_count
    doc.close()
    return {"pages": pages, "engine": "LibreOffice"}


@op("convert.images_to_pdf", accepts=IMAGE_IN, max_inputs=200)
def op_images_to_pdf(ctx: Context):
    """One or more images into a single PDF (one image per page)."""
    import pymupdf
    from PIL import Image, ImageOps
    Image.MAX_IMAGE_PIXELS = get_settings().max_image_pixels
    page_size = ctx.params.get("page_size", "fit")  # fit | a4 | letter
    margin = float(ctx.params.get("margin", 0 if page_size == "fit" else 24))
    sizes = {"a4": (595, 842), "letter": (612, 792)}
    doc = pymupdf.open()
    for path in ctx.inputs:
        with Image.open(path) as im:
            im = ImageOps.exif_transpose(im)
            if im.mode not in ("RGB", "L"):
                im = im.convert("RGB")
            buf = io.BytesIO()
            fmt = "JPEG" if detect(path).format == "jpeg" else "PNG"
            im.save(buf, fmt, quality=92)
            w, h = im.size
        if page_size == "fit":
            pw, ph = w * 72 / 96, h * 72 / 96
        else:
            pw, ph = sizes.get(page_size, sizes["a4"])
            if ctx.params.get("orientation") == "landscape" or (ctx.params.get("orientation") == "auto" and w > h):
                pw, ph = ph, pw
        page = doc.new_page(width=pw, height=ph)
        page.insert_image(pymupdf.Rect(margin, margin, pw - margin, ph - margin), stream=buf.getvalue(),
                          keep_proportion=True)
    dst = ctx.output(ctx.params.get("filename") or (f"{ctx.stem()}.pdf" if len(ctx.inputs) == 1 else "images.pdf"))
    doc.save(dst, deflate=True)
    return {"pages": doc.page_count}


@op("convert.html_to_pdf", accepts={"html", "txt"}, engines=("soffice",))
def op_html_to_pdf(ctx: Context):
    """HTML (uploaded file only; remote URLs are not fetched — SSRF protection) to PDF."""
    return op_office_to_pdf(ctx)


# ---------------------------------------------------------------- FROM PDF
@op("convert.pdf_to_images", accepts={"pdf"})
def op_pdf_to_images(ctx: Context):
    """Render pages as JPG or PNG (zipped when more than one)."""
    import pymupdf
    doc = open_fitz(ctx.one(), ctx.params.get("password"))
    fmt = ctx.params.get("format", "png").lower()
    if fmt not in ("png", "jpg", "jpeg"):
        raise InvalidInput("format must be png or jpg.")
    dpi = max(36, min(int(ctx.params.get("dpi", 150)), 600))
    idxs = parse_ranges(ctx.params.get("pages"), doc.page_count)
    tmp = ctx.out_dir / ".img"
    tmp.mkdir(exist_ok=True)
    files = []
    for i in idxs:
        pix = doc[i].get_pixmap(dpi=dpi, alpha=False)
        p = tmp / f"{ctx.stem()}-page-{i + 1:03d}.{'jpg' if fmt != 'png' else 'png'}"
        if fmt == "png":
            pix.save(p)
        else:
            pix.save(p, jpg_quality=int(ctx.params.get("quality", 88)))
        files.append(p)
    if len(files) == 1:
        shutil.move(files[0], ctx.output(files[0].name))
    else:
        with zipfile.ZipFile(ctx.output(f"{ctx.stem()}-images.zip"), "w", zipfile.ZIP_STORED) as z:
            for f in files:
                z.write(f, f.name)
    shutil.rmtree(tmp, ignore_errors=True)
    return {"images": len(files), "dpi": dpi, "format": fmt}


def _page_blocks(page):
    """Text blocks (with font info), tables and images of a page, sorted top-to-bottom."""
    items = []
    tables = []
    try:
        tf = page.find_tables()
        tables = list(tf.tables)
    except Exception:
        tables = []
    table_rects = [t.bbox for t in tables]

    def in_table(bbox):
        x0, y0, x1, y1 = bbox
        for tx0, ty0, tx1, ty1 in table_rects:
            if x0 >= tx0 - 2 and y0 >= ty0 - 2 and x1 <= tx1 + 2 and y1 <= ty1 + 2:
                return True
        return False

    d = page.get_text("dict")
    for b in d["blocks"]:
        if b["type"] == 0 and not in_table(b["bbox"]):
            lines = []
            max_size, bold = 0.0, False
            for l in b["lines"]:
                txt = "".join(s["text"] for s in l["spans"])
                if txt.strip():
                    lines.append(l)
                for s in l["spans"]:
                    if s["text"].strip():
                        max_size = max(max_size, s["size"])
                        bold = bold or "bold" in s["font"].lower() or bool(s["flags"] & 16)
            if lines:
                items.append(("text", b["bbox"][1], {"lines": lines, "size": max_size, "bold": bold, "bbox": b["bbox"]}))
        elif b["type"] == 1:
            items.append(("image", b["bbox"][1], b))
    for t in tables:
        items.append(("table", t.bbox[1], t.extract()))
    items.sort(key=lambda x: x[1])
    return items, d


def _body_size(doc) -> float:
    from collections import Counter
    c = Counter()
    for page in doc:
        for b in page.get_text("dict")["blocks"]:
            for l in b.get("lines", []):
                for s in l["spans"]:
                    c[round(s["size"])] += len(s["text"])
    return float(c.most_common(1)[0][0]) if c else 11.0


@op("convert.pdf_to_docx", accepts={"pdf"})
def op_pdf_to_docx(ctx: Context):
    """PDF to editable Word: paragraphs, headings, font size/bold/italic/colour, tables, images, page breaks."""
    from docx import Document
    from docx.enum.section import WD_ORIENT
    from docx.shared import Pt, RGBColor, Emu
    doc = open_fitz(ctx.one(), ctx.params.get("password"))
    body = _body_size(doc)
    out = Document()
    first = doc[0].rect
    sec = out.sections[0]
    sec.page_width, sec.page_height = Emu(int(first.width * 12700)), Emu(int(first.height * 12700))
    if first.width > first.height:
        sec.orientation = WD_ORIENT.LANDSCAPE
    for m in ("left_margin", "right_margin", "top_margin", "bottom_margin"):
        setattr(sec, m, Emu(int(54 * 12700)))
    usable = first.width - 108
    n_text = n_tables = n_images = 0
    scanned_pages = 0
    for pi, page in enumerate(doc):
        items, d = _page_blocks(page)
        if not any(k == "text" for k, _, _ in items) and page.get_images():
            scanned_pages += 1
        for kind, _, data in items:
            if kind == "text":
                size = data["size"]
                if size >= body * 1.6:
                    p = out.add_heading(level=1)
                elif size >= body * 1.25 and data["bold"]:
                    p = out.add_heading(level=2)
                else:
                    p = out.add_paragraph()
                for li, l in enumerate(data["lines"]):
                    for s in l["spans"]:
                        run_ = p.add_run(s["text"])
                        run_.font.size = Pt(round(s["size"], 1))
                        run_.bold = "bold" in s["font"].lower() or bool(s["flags"] & 16)
                        run_.italic = "italic" in s["font"].lower() or bool(s["flags"] & 2)
                        c = s["color"]
                        if c:
                            run_.font.color.rgb = RGBColor((c >> 16) & 255, (c >> 8) & 255, c & 255)
                    if li < len(data["lines"]) - 1:
                        p.add_run(" ")
                n_text += 1
            elif kind == "table":
                rows = [r for r in data if r]
                if not rows:
                    continue
                cols = max(len(r) for r in rows)
                t = out.add_table(rows=len(rows), cols=cols)
                t.style = "Table Grid"
                for ri, r in enumerate(rows):
                    for ci in range(cols):
                        t.cell(ri, ci).text = str(r[ci]) if ci < len(r) and r[ci] is not None else ""
                n_tables += 1
            elif kind == "image":
                try:
                    img = data["image"]
                    w_pt = min(data["bbox"][2] - data["bbox"][0], usable)
                    out.add_picture(io.BytesIO(img), width=Emu(int(w_pt * 12700)))
                    n_images += 1
                except Exception:
                    ctx.warnings.append(f"An image on page {pi + 1} could not be transferred.")
        if pi < doc.page_count - 1:
            out.add_page_break()
    dst = ctx.output(f"{ctx.stem()}.docx")
    out.save(dst)
    limitations = ["Multi-column layouts are converted to a single reading-order column.",
                   "Fonts not installed on the reader's computer are substituted."]
    if scanned_pages:
        limitations.insert(0, f"{scanned_pages} page(s) appear scanned; run OCR first for editable text.")
    return {"pages": doc.page_count, "paragraphs": n_text, "tables": n_tables, "images": n_images,
            "limitations": limitations}


@op("convert.pdf_to_xlsx", accepts={"pdf"})
def op_pdf_to_xlsx(ctx: Context):
    """Detect tables in the PDF and write each to a worksheet."""
    from openpyxl import Workbook
    from openpyxl.styles import Font
    doc = open_fitz(ctx.one(), ctx.params.get("password"))
    wb = Workbook()
    wb.remove(wb.active)
    count = 0
    for page in doc:
        try:
            tables = page.find_tables().tables
        except Exception:
            tables = []
        for ti, t in enumerate(tables, 1):
            rows = t.extract()
            if not rows:
                continue
            count += 1
            ws = wb.create_sheet(f"P{page.number + 1}-T{ti}"[:31])
            for r in rows:
                ws.append([_num(c) for c in r])
            for cell in ws[1]:
                cell.font = Font(bold=True)
            for col in ws.columns:
                width = max((len(str(c.value)) for c in col if c.value is not None), default=8)
                ws.column_dimensions[col[0].column_letter].width = min(max(width + 2, 8), 60)
    if count == 0:
        ws = wb.create_sheet("Text")
        for page in doc:
            for line in page.get_text().splitlines():
                if line.strip():
                    ws.append([page.number + 1, line])
        ctx.warnings.append("No ruled tables were detected; page text was exported line by line instead.")
    wb.save(ctx.output(f"{ctx.stem()}.xlsx"))
    return {"tables": count, "pages": doc.page_count}


def _num(v):
    if v is None:
        return None
    s = str(v).strip()
    if s[:1] in ("=", "+", "@"):
        return "'" + s  # formula-injection guard
    try:
        if s.replace(",", "").replace(".", "", 1).lstrip("-").isdigit():
            return float(s.replace(",", "")) if "." in s else int(s.replace(",", ""))
    except ValueError:
        pass
    return s


@op("convert.pdf_to_csv", accepts={"pdf"})
def op_pdf_to_csv(ctx: Context):
    """Export detected tables as CSV (zipped when there are several)."""
    doc = open_fitz(ctx.one(), ctx.params.get("password"))
    files = []
    tmp = ctx.out_dir / ".csv"
    tmp.mkdir(exist_ok=True)
    for page in doc:
        try:
            tables = page.find_tables().tables
        except Exception:
            tables = []
        for ti, t in enumerate(tables, 1):
            p = tmp / f"{ctx.stem()}-p{page.number + 1}-table{ti}.csv"
            with open(p, "w", newline="", encoding="utf-8") as fh:
                w = csv.writer(fh)
                for r in t.extract():
                    w.writerow([_csv_cell(c) for c in r])
            files.append(p)
    if not files:
        shutil.rmtree(tmp, ignore_errors=True)
        raise ProcessingError("No tables were detected in this PDF.", code="no_tables")
    if len(files) == 1:
        shutil.move(files[0], ctx.output(files[0].name))
    else:
        with zipfile.ZipFile(ctx.output(f"{ctx.stem()}-tables.zip"), "w", zipfile.ZIP_DEFLATED) as z:
            for f in files:
                z.write(f, f.name)
    shutil.rmtree(tmp, ignore_errors=True)
    return {"tables": len(files)}


def _csv_cell(v):
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@") and not s[1:2].isdigit() else s


@op("convert.pdf_to_pptx", accepts={"pdf"})
def op_pdf_to_pptx(ctx: Context):
    """Each page becomes a slide (rendered page image) with the page text in speaker notes."""
    import pymupdf
    from pptx import Presentation
    from pptx.util import Emu
    doc = open_fitz(ctx.one(), ctx.params.get("password"))
    prs = Presentation()
    r = doc[0].rect
    prs.slide_width, prs.slide_height = Emu(int(r.width * 12700)), Emu(int(r.height * 12700))
    blank = prs.slide_layouts[6]
    for page in doc:
        slide = prs.slides.add_slide(blank)
        pix = page.get_pixmap(dpi=int(ctx.params.get("dpi", 150)), alpha=False)
        slide.shapes.add_picture(io.BytesIO(pix.tobytes("png")), 0, 0, prs.slide_width, prs.slide_height)
        slide.notes_slide.notes_text_frame.text = page.get_text()[:10000]
    prs.save(ctx.output(f"{ctx.stem()}.pptx"))
    return {"slides": doc.page_count,
            "limitations": ["Slides contain a faithful image of each page; page text is in the speaker notes."]}


@op("convert.pdf_to_text", accepts={"pdf"})
def op_pdf_to_text(ctx: Context):
    """Plain text in reading order with page separators."""
    doc = open_fitz(ctx.one(), ctx.params.get("password"))
    parts = [f"--- Page {p.number + 1} ---\n{p.get_text('text', sort=True)}" for p in doc]
    text = "\n".join(parts)
    ctx.output(f"{ctx.stem()}.txt").write_text(text, encoding="utf-8")
    empty = sum(1 for p in doc if not p.get_text().strip())
    if empty:
        ctx.warnings.append(f"{empty} page(s) have no text layer (scanned?). Use OCR to extract their text.")
    return {"pages": doc.page_count, "characters": len(text)}


def pdf_markdown(doc) -> str:
    body = _body_size(doc)
    out = []
    for page in doc:
        items, _ = _page_blocks(page)
        for kind, _, data in items:
            if kind == "text":
                text = " ".join("".join(s["text"] for s in l["spans"]).strip() for l in data["lines"]).strip()
                if not text:
                    continue
                if data["size"] >= body * 1.6:
                    out.append(f"# {text}")
                elif data["size"] >= body * 1.25:
                    out.append(f"## {text}")
                elif data["size"] >= body * 1.1 and data["bold"]:
                    out.append(f"### {text}")
                elif text[:1] in "•▪●◦-–" :
                    out.append(f"- {text[1:].strip()}")
                else:
                    out.append(text)
            elif kind == "table":
                rows = [[("" if c is None else str(c).replace("\n", " ").replace("|", "\\|")) for c in r] for r in data if r]
                if rows:
                    out.append("| " + " | ".join(rows[0]) + " |")
                    out.append("|" + "---|" * len(rows[0]))
                    out += ["| " + " | ".join(r) + " |" for r in rows[1:]]
        out.append(f"\n<!-- page {page.number + 1} -->\n")
    return "\n\n".join(out)


@op("convert.pdf_to_markdown", accepts={"pdf"})
def op_pdf_to_markdown(ctx: Context):
    """Markdown with headings, lists and tables."""
    doc = open_fitz(ctx.one(), ctx.params.get("password"))
    md = pdf_markdown(doc)
    ctx.output(f"{ctx.stem()}.md").write_text(md, encoding="utf-8")
    return {"pages": doc.page_count, "characters": len(md)}


@op("convert.pdf_to_json", accepts={"pdf"})
def op_pdf_to_json(ctx: Context):
    """Structured JSON: metadata, pages, blocks (with bbox and font), tables, links."""
    doc = open_fitz(ctx.one(), ctx.params.get("password"))
    pages = []
    for page in doc:
        items, _ = _page_blocks(page)
        blocks = []
        for kind, _, data in items:
            if kind == "text":
                blocks.append({"type": "text", "bbox": [round(v, 2) for v in data["bbox"]],
                               "font_size": round(data["size"], 2), "bold": data["bold"],
                               "text": "\n".join("".join(s["text"] for s in l["spans"]) for l in data["lines"])})
            elif kind == "table":
                blocks.append({"type": "table", "rows": data})
            else:
                blocks.append({"type": "image", "bbox": [round(v, 2) for v in data["bbox"]],
                               "width": data.get("width"), "height": data.get("height")})
        pages.append({"number": page.number + 1, "width": page.rect.width, "height": page.rect.height,
                      "blocks": blocks, "links": [l.get("uri") for l in page.get_links() if l.get("uri")]})
    payload = {"metadata": doc.metadata, "page_count": doc.page_count, "toc": doc.get_toc(), "pages": pages}
    ctx.output(f"{ctx.stem()}.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str))
    return {"pages": doc.page_count}


@op("convert.pdf_to_html", accepts={"pdf"})
def op_pdf_to_html(ctx: Context):
    """Self-contained HTML preserving positioned text and images per page."""
    doc = open_fitz(ctx.one(), ctx.params.get("password"))
    pages = [page.get_text("html") for page in doc]
    html = ("<!doctype html><html><head><meta charset='utf-8'><title>" +
            _esc(doc.metadata.get("title") or ctx.stem()) +
            "</title><style>body{background:#e5e7eb;margin:0;padding:24px}"
            "div[id^=page]{background:#fff;margin:0 auto 24px;box-shadow:0 2px 8px rgba(0,0,0,.15)}</style>"
            "</head><body>" + "\n".join(pages) + "</body></html>")
    ctx.output(f"{ctx.stem()}.html").write_text(html, encoding="utf-8")
    return {"pages": doc.page_count}


def _esc(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


@op("convert.pdf_to_pdfa", accepts={"pdf"}, engines=("gs",))
def op_pdf_to_pdfa(ctx: Context):
    """Convert to PDF/A-2b (archival) with Ghostscript."""
    level = str(ctx.params.get("level", "2"))
    if level not in ("1", "2", "3"):
        raise InvalidInput("PDF/A level must be 1, 2 or 3.")
    dst = ctx.output(f"{ctx.stem()}-pdfa.pdf")
    run(["gs", f"-dPDFA={level}", "-dBATCH", "-dNOPAUSE", "-dQUIET", "-dSAFER", "-sColorConversionStrategy=RGB",
         "-sDEVICE=pdfwrite", "-dPDFACompatibilityPolicy=1", f"-sOutputFile={dst}", str(ctx.one())], timeout=600)
    return {"standard": f"PDF/A-{level}b",
            "limitations": ["Ghostscript produces PDF/A-conformant structure; formal validation (e.g. veraPDF) "
                            "is recommended for regulated archiving."]}


@op("convert.office_to_office", accepts={"docx", "xlsx", "pptx", "ole", "odf"}, engines=("soffice",))
def op_office_to_office(ctx: Context):
    """Convert between Office formats (e.g. doc→docx, xlsx→ods, pptx→odp)."""
    target = str(ctx.params.get("target", "docx")).lower()
    if target not in {"docx", "xlsx", "pptx", "odt", "ods", "odp", "rtf", "txt", "html", "csv"}:
        raise InvalidInput("Unsupported target format.")
    tmp = ctx.out_dir / ".lo"
    tmp.mkdir(exist_ok=True)
    produced = libreoffice_convert(ctx.one(), target, tmp)
    shutil.move(produced, ctx.output(f"{ctx.stem()}.{target}"))
    shutil.rmtree(tmp, ignore_errors=True)
    return {"target": target}
