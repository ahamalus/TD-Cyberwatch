"""PDF management, organisation, overlays, optimisation and security.

Structural operations use pikepdf/qpdf (lossless); overlays and redaction use PyMuPDF;
compression uses Ghostscript image re-sampling plus pikepdf object-stream compression.
"""
from __future__ import annotations

import re
import shutil
import time
import zipfile
from pathlib import Path

from ..config import get_settings
from ..errors import InvalidInput, ProcessingError, SecurityViolation
from ..registry import op
from ..runner import run, which
from ..storage import Context

PDF = {"pdf"}


# ---------------------------------------------------------------- helpers
def open_pdf(path: Path, password: str | None = None):
    import pikepdf
    try:
        pdf = pikepdf.open(path, password=password or "")
    except pikepdf.PasswordError as exc:
        raise InvalidInput("This PDF is password-protected. Provide the password to process it.",
                           code="password_required") from exc
    except pikepdf.PdfError as exc:
        raise InvalidInput(f"The PDF is damaged or invalid: {exc}. Try 'Repair PDF' first.",
                           code="corrupt_file") from exc
    if len(pdf.pages) > get_settings().max_pdf_pages:
        pdf.close()
        raise InvalidInput(f"PDF exceeds the {get_settings().max_pdf_pages}-page limit.", code="limit_exceeded")
    return pdf


def open_fitz(path: Path, password: str | None = None):
    import pymupdf
    try:
        doc = pymupdf.open(path)
    except Exception as exc:
        raise InvalidInput(f"The PDF could not be opened: {exc}", code="corrupt_file") from exc
    if doc.needs_pass and not doc.authenticate(password or ""):
        raise InvalidInput("This PDF is password-protected. Provide the password to process it.",
                           code="password_required")
    if doc.page_count > get_settings().max_pdf_pages:
        raise InvalidInput(f"PDF exceeds the {get_settings().max_pdf_pages}-page limit.", code="limit_exceeded")
    return doc


def parse_ranges(spec, total: int) -> list[int]:
    """'1-3,5,8-' -> zero-based page indexes. Accepts list[int] (1-based) too. Preserves order, allows repeats."""
    if spec is None or spec == "" or spec == "all":
        return list(range(total))
    if isinstance(spec, list):
        parts = [str(x) for x in spec]
    else:
        parts = [p.strip() for p in str(spec).split(",") if p.strip()]
    out: list[int] = []
    for p in parts:
        m = re.fullmatch(r"(\d*)\s*-\s*(\d*)", p)
        if m:
            a = int(m[1]) if m[1] else 1
            b = int(m[2]) if m[2] else total
            if a > b:
                rng = range(a, b - 1, -1)
            else:
                rng = range(a, b + 1)
            out += [i - 1 for i in rng]
        elif p.isdigit():
            out.append(int(p) - 1)
        elif p == "last":
            out.append(total - 1)
        else:
            raise InvalidInput(f"Invalid page range '{p}'. Use e.g. 1-3,5,8-")
    bad = [i + 1 for i in out if i < 0 or i >= total]
    if bad:
        raise InvalidInput(f"Page(s) {', '.join(map(str, bad[:5]))} do not exist (document has {total} pages).")
    return out


def _password(ctx: Context) -> str | None:
    return ctx.params.get("password") or None


def _save(pdf, path: Path, **kw):
    pdf.save(path, **kw)


def _info(path: Path) -> dict:
    import pikepdf
    with pikepdf.open(path) as p:
        return {"pages": len(p.pages), "size": path.stat().st_size}


# ---------------------------------------------------------------- organisation
@op("pdf.merge", accepts=PDF, min_inputs=2, max_inputs=100)
def op_merge(ctx: Context):
    """Merge several PDFs in the given order."""
    import pikepdf
    out = pikepdf.new()
    total = 0
    for path in ctx.inputs:
        with open_pdf(path) as src:
            out.pages.extend(src.pages)
            total += len(src.pages)
    dst = ctx.output(ctx.params.get("filename") or "merged.pdf")
    out.save(dst)
    return {"pages": total, "documents": len(ctx.inputs)}


@op("pdf.split", accepts=PDF)
def op_split(ctx: Context):
    """Split by ranges ('1-3,4-6'), every N pages, or into single pages. Results zipped."""
    mode = ctx.params.get("mode", "ranges")
    import pikepdf
    with open_pdf(ctx.one(), _password(ctx)) as src:
        total = len(src.pages)
        groups: list[list[int]] = []
        if mode == "every":
            n = int(ctx.params.get("every", 1))
            if n < 1:
                raise InvalidInput("'every' must be at least 1.")
            groups = [list(range(i, min(i + n, total))) for i in range(0, total, n)]
        elif mode == "ranges":
            spec = ctx.params.get("ranges")
            if not spec:
                raise InvalidInput("Provide page ranges, e.g. '1-3, 4-6'.")
            groups = [parse_ranges(r, total) for r in str(spec).split(",") if r.strip()]
        else:
            raise InvalidInput("mode must be 'ranges' or 'every'.")
        parts = []
        tmpdir = ctx.out_dir / ".parts"
        tmpdir.mkdir(exist_ok=True)
        for gi, idxs in enumerate(groups, 1):
            part = pikepdf.new()
            for i in idxs:
                part.pages.append(src.pages[i])
            label = f"{idxs[0] + 1}-{idxs[-1] + 1}" if len(idxs) > 1 else f"{idxs[0] + 1}"
            p = tmpdir / f"{ctx.stem()}-part{gi:03d}-p{label}.pdf"
            part.save(p)
            parts.append(p)
    if len(parts) == 1:
        dst = ctx.output(parts[0].name)
        shutil.move(parts[0], dst)
    else:
        dst = ctx.output(f"{ctx.stem()}-split.zip")
        with zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as z:
            for p in parts:
                z.write(p, p.name)
    shutil.rmtree(tmpdir, ignore_errors=True)
    return {"parts": len(parts), "source_pages": total}


@op("pdf.organize", accepts=PDF)
def op_organize(ctx: Context):
    """Reorder/duplicate/remove/rotate pages. params.pages = [{page:1, rotate:90}, {blank:true}, ...]."""
    import pikepdf
    plan = ctx.params.get("pages")
    if not isinstance(plan, list) or not plan:
        raise InvalidInput("Provide the new page order as a list.")
    with open_pdf(ctx.one(), _password(ctx)) as src:
        total = len(src.pages)
        out = pikepdf.new()
        for item in plan:
            if isinstance(item, int):
                item = {"page": item}
            if item.get("blank"):
                ref = src.pages[min(int(item.get("size_of", 1)) - 1, total - 1)]
                mb = [float(x) for x in ref.mediabox]
                out.add_blank_page(page_size=(mb[2] - mb[0], mb[3] - mb[1]))
                continue
            idx = int(item["page"]) - 1
            if not 0 <= idx < total:
                raise InvalidInput(f"Page {idx + 1} does not exist.")
            out.pages.append(src.pages[idx])
            rot = int(item.get("rotate", 0))
            if rot:
                if rot % 90:
                    raise InvalidInput("Rotation must be a multiple of 90 degrees.")
                out.pages[-1].rotate(rot, relative=True)
        dst = ctx.output(ctx.input_names[0])
        out.save(dst)
    return {"pages": len(plan), "source_pages": total}


@op("pdf.remove_pages", accepts=PDF)
def op_remove_pages(ctx: Context):
    """Delete the selected pages."""
    with open_pdf(ctx.one(), _password(ctx)) as pdf:
        total = len(pdf.pages)
        drop = sorted(set(parse_ranges(ctx.params.get("pages"), total)), reverse=True)
        if not ctx.params.get("pages"):
            raise InvalidInput("Select the pages to remove.")
        if len(drop) >= total:
            raise InvalidInput("You cannot remove every page of the document.")
        for i in drop:
            del pdf.pages[i]
        pdf.save(ctx.output(ctx.input_names[0]))
    return {"removed": len(drop), "pages": total - len(drop)}


@op("pdf.extract_pages", accepts=PDF)
def op_extract_pages(ctx: Context):
    """Create a new PDF containing only the selected pages (in the given order)."""
    import pikepdf
    if not ctx.params.get("pages"):
        raise InvalidInput("Select the pages to extract.")
    with open_pdf(ctx.one(), _password(ctx)) as src:
        idxs = parse_ranges(ctx.params["pages"], len(src.pages))
        out = pikepdf.new()
        for i in idxs:
            out.pages.append(src.pages[i])
        out.save(ctx.output(f"{ctx.stem()}-extracted.pdf"))
    return {"pages": len(idxs)}


@op("pdf.rotate", accepts=PDF)
def op_rotate(ctx: Context):
    """Rotate selected pages by 90/180/270 degrees."""
    angle = int(ctx.params.get("angle", 90))
    if angle % 90:
        raise InvalidInput("Rotation must be 90, 180 or 270 degrees.")
    with open_pdf(ctx.one(), _password(ctx)) as pdf:
        idxs = parse_ranges(ctx.params.get("pages"), len(pdf.pages))
        for i in set(idxs):
            pdf.pages[i].rotate(angle, relative=True)
        pdf.save(ctx.output(ctx.input_names[0]))
    return {"rotated": len(set(idxs)), "angle": angle}


@op("pdf.duplicate_pages", accepts=PDF)
def op_duplicate(ctx: Context):
    """Duplicate selected pages (copy inserted right after the original)."""
    with open_pdf(ctx.one(), _password(ctx)) as pdf:
        idxs = sorted(set(parse_ranges(ctx.params.get("pages"), len(pdf.pages))), reverse=True)
        copies = int(ctx.params.get("copies", 1))
        if not 1 <= copies <= 50:
            raise InvalidInput("copies must be between 1 and 50.")
        for i in idxs:
            for _ in range(copies):
                pdf.pages.insert(i + 1, pdf.pages[i])
        pdf.save(ctx.output(ctx.input_names[0]))
        return {"pages": len(pdf.pages)}


@op("pdf.insert_blank", accepts=PDF)
def op_insert_blank(ctx: Context):
    """Insert blank pages after the given page number (0 = at the start)."""
    with open_pdf(ctx.one(), _password(ctx)) as pdf:
        after = int(ctx.params.get("after", len(pdf.pages)))
        count = int(ctx.params.get("count", 1))
        if not 0 <= after <= len(pdf.pages) or not 1 <= count <= 500:
            raise InvalidInput("Invalid insert position or count.")
        ref = pdf.pages[max(after - 1, 0)]
        mb = [float(x) for x in ref.mediabox]
        size = (mb[2] - mb[0], mb[3] - mb[1])
        for _ in range(count):
            pdf.add_blank_page(page_size=size)
            new = pdf.pages[-1]
            del pdf.pages[-1]
            pdf.pages.insert(after, new)
        pdf.save(ctx.output(ctx.input_names[0]))
        return {"pages": len(pdf.pages)}


@op("pdf.insert_pdf", accepts=PDF, min_inputs=2, max_inputs=2)
def op_insert_pdf(ctx: Context):
    """Insert pages of the second PDF into the first after a given page."""
    with open_pdf(ctx.inputs[0], _password(ctx)) as base, open_pdf(ctx.inputs[1]) as extra:
        after = int(ctx.params.get("after", len(base.pages)))
        if not 0 <= after <= len(base.pages):
            raise InvalidInput("Invalid insert position.")
        idxs = parse_ranges(ctx.params.get("pages"), len(extra.pages))
        for n, i in enumerate(idxs):
            base.pages.insert(after + n, extra.pages[i])
        base.save(ctx.output(ctx.input_names[0]))
        return {"pages": len(base.pages), "inserted": len(idxs)}


@op("pdf.crop", accepts=PDF)
def op_crop(ctx: Context):
    """Crop pages by margins (points) — sets the CropBox; content outside is hidden, not deleted."""
    m = {k: float(ctx.params.get(k, 0)) for k in ("top", "right", "bottom", "left")}
    if any(v < 0 for v in m.values()):
        raise InvalidInput("Margins must be positive.")
    with open_pdf(ctx.one(), _password(ctx)) as pdf:
        for i in set(parse_ranges(ctx.params.get("pages"), len(pdf.pages))):
            page = pdf.pages[i]
            x0, y0, x1, y1 = [float(v) for v in page.mediabox]
            nx0, ny0, nx1, ny1 = x0 + m["left"], y0 + m["bottom"], x1 - m["right"], y1 - m["top"]
            if nx1 - nx0 < 10 or ny1 - ny0 < 10:
                raise InvalidInput("The margins leave no visible page area.")
            page.cropbox = [nx0, ny0, nx1, ny1]
        pdf.save(ctx.output(ctx.input_names[0]))
    return {"margins_pt": m, "note": "Cropping sets the visible area; use Redact to permanently delete content."}


# ---------------------------------------------------------------- overlays (PyMuPDF)
_POS = {"top-left", "top-center", "top-right", "bottom-left", "bottom-center", "bottom-right"}


def _place(rect, pos: str, text_w: float, size: float, margin: float):
    x = {"left": rect.x0 + margin, "center": (rect.x0 + rect.x1 - text_w) / 2,
         "right": rect.x1 - margin - text_w}[pos.split("-")[1]]
    y = rect.y0 + margin + size if pos.startswith("top") else rect.y1 - margin
    return x, y


def _hex(color: str, default=(0, 0, 0)):
    c = (color or "").lstrip("#")
    if not re.fullmatch(r"[0-9a-fA-F]{6}", c):
        return default
    return tuple(int(c[i:i + 2], 16) / 255 for i in (0, 2, 4))


@op("pdf.page_numbers", accepts=PDF)
def op_page_numbers(ctx: Context):
    """Add page numbers. format supports {n} and {total}."""
    import pymupdf
    doc = open_fitz(ctx.one(), _password(ctx))
    pos = ctx.params.get("position", "bottom-center")
    if pos not in _POS:
        raise InvalidInput("Invalid position.")
    fmt = str(ctx.params.get("format", "{n}"))[:60]
    start = int(ctx.params.get("start", 1))
    size = float(ctx.params.get("size", 10))
    margin = float(ctx.params.get("margin", 24))
    color = _hex(ctx.params.get("color", "#1e2a4a"))
    idxs = set(parse_ranges(ctx.params.get("pages"), doc.page_count))
    total = doc.page_count
    for i, page in enumerate(doc):
        if i not in idxs:
            continue
        text = fmt.replace("{n}", str(i + start)).replace("{total}", str(total + start - 1))
        w = pymupdf.get_text_length(text, fontname="helv", fontsize=size)
        x, y = _place(page.rect, pos, w, size, margin)
        page.insert_text((x, y), text, fontsize=size, fontname="helv", color=color,
                         rotate=0)
    dst = ctx.output(ctx.input_names[0])
    doc.save(dst, garbage=3, deflate=True)
    return {"numbered": len(idxs)}


@op("pdf.header_footer", accepts=PDF)
def op_header_footer(ctx: Context):
    """Add header and/or footer text ({n}, {total}, {date} placeholders)."""
    import datetime as _dt
    import pymupdf
    doc = open_fitz(ctx.one(), _password(ctx))
    header, footer = ctx.params.get("header", ""), ctx.params.get("footer", "")
    if not header and not footer:
        raise InvalidInput("Provide header or footer text.")
    align = ctx.params.get("align", "center")
    size = float(ctx.params.get("size", 9))
    color = _hex(ctx.params.get("color", "#475569"))
    today = _dt.date.today().isoformat()
    for i, page in enumerate(doc):
        for text, vpos in ((header, "top"), (footer, "bottom")):
            if not text:
                continue
            t = str(text)[:200].replace("{n}", str(i + 1)).replace("{total}", str(doc.page_count)).replace("{date}", today)
            w = pymupdf.get_text_length(t, fontname="helv", fontsize=size)
            x, y = _place(page.rect, f"{vpos}-{align}", w, size, 22)
            page.insert_text((x, y), t, fontsize=size, fontname="helv", color=color)
    doc.save(ctx.output(ctx.input_names[0]), garbage=3, deflate=True)
    return {"pages": doc.page_count}


@op("pdf.watermark", accepts=PDF, max_inputs=2)
def op_watermark(ctx: Context):
    """Text watermark, or image watermark when a second (image) file is supplied."""
    import pymupdf
    doc = open_fitz(ctx.inputs[0], _password(ctx))
    opacity = max(0.05, min(float(ctx.params.get("opacity", 0.18)), 1.0))
    idxs = set(parse_ranges(ctx.params.get("pages"), doc.page_count))
    image = ctx.inputs[1] if len(ctx.inputs) > 1 else None
    text = str(ctx.params.get("text", "CONFIDENTIAL"))[:120]
    color = _hex(ctx.params.get("color", "#1e3a8a"))
    angle = int(ctx.params.get("angle", 45))
    for i, page in enumerate(doc):
        if i not in idxs:
            continue
        r = page.rect
        if image:
            w = r.width * float(ctx.params.get("scale", 0.5))
            box = pymupdf.Rect((r.width - w) / 2, (r.height - w) / 2, (r.width + w) / 2, (r.height + w) / 2)
            page.insert_image(box, filename=str(image), keep_proportion=True, overlay=True,
                              alpha=-1)
        else:
            size = float(ctx.params.get("size", max(24, min(r.width, r.height) / 9)))
            tw = pymupdf.get_text_length(text, fontname="hebo", fontsize=size)
            center = pymupdf.Point(r.width / 2, r.height / 2)
            mat = pymupdf.Matrix(angle) if angle else pymupdf.Identity
            start = pymupdf.Point(center.x - tw / 2, center.y + size / 3)
            page.insert_text(start, text, fontsize=size, fontname="hebo", color=color,
                             fill_opacity=opacity, stroke_opacity=opacity,
                             morph=(center, mat), overlay=True)
    doc.save(ctx.output(ctx.input_names[0]), garbage=3, deflate=True)
    return {"pages": len(idxs), "type": "image" if image else "text"}


@op("pdf.stamp", accepts=PDF)
def op_stamp(ctx: Context):
    """Add a bordered stamp (APPROVED, DRAFT, PAID, custom) at a page corner."""
    import pymupdf
    doc = open_fitz(ctx.one(), _password(ctx))
    text = str(ctx.params.get("text", "APPROVED"))[:40].upper()
    color = _hex(ctx.params.get("color", "#15803d"))
    pos = ctx.params.get("position", "top-right")
    if pos not in _POS:
        raise InvalidInput("Invalid position.")
    size = float(ctx.params.get("size", 18))
    idxs = set(parse_ranges(ctx.params.get("pages"), doc.page_count))
    for i, page in enumerate(doc):
        if i not in idxs:
            continue
        tw = pymupdf.get_text_length(text, fontname="hebo", fontsize=size)
        x, y = _place(page.rect, pos, tw + 16, size + 10, 30)
        box = pymupdf.Rect(x, y - size - 10, x + tw + 16, y)
        page.draw_rect(box, color=color, width=2, overlay=True, stroke_opacity=0.9)
        page.insert_text((x + 8, y - 8), text, fontsize=size, fontname="hebo", color=color, fill_opacity=0.9)
    doc.save(ctx.output(ctx.input_names[0]), garbage=3, deflate=True)
    return {"pages": len(idxs)}


@op("pdf.background", accepts=PDF)
def op_background(ctx: Context):
    """Add a solid background colour behind page content."""
    doc = open_fitz(ctx.one(), _password(ctx))
    color = _hex(ctx.params.get("color", "#f8fafc"), (1, 1, 1))
    for i in set(parse_ranges(ctx.params.get("pages"), doc.page_count)):
        page = doc[i]
        page.draw_rect(page.rect, color=None, fill=color, overlay=False)
    doc.save(ctx.output(ctx.input_names[0]), garbage=3, deflate=True)
    return {"color": ctx.params.get("color", "#f8fafc")}


@op("pdf.add_text", accepts=PDF)
def op_add_text(ctx: Context):
    """Overlay text items: params.items=[{page, x, y, text, size, color}]. (Overlay — not original-text editing.)"""
    import pymupdf
    doc = open_fitz(ctx.one(), _password(ctx))
    items = ctx.params.get("items") or []
    if not items:
        raise InvalidInput("No text items supplied.")
    for it in items:
        p = int(it.get("page", 1)) - 1
        if not 0 <= p < doc.page_count:
            raise InvalidInput(f"Page {p + 1} does not exist.")
        doc[p].insert_text((float(it["x"]), float(it["y"])), str(it.get("text", ""))[:2000],
                           fontsize=float(it.get("size", 12)), fontname="helv", color=_hex(it.get("color", "#000000")))
    doc.save(ctx.output(ctx.input_names[0]), garbage=3, deflate=True)
    return {"items": len(items)}


@op("pdf.annotate", accepts=PDF, max_inputs=2)
def op_annotate(ctx: Context):
    """Apply editor annotations: highlight/underline/strike (by text search or rect), note, rect, ellipse,
    line/arrow, ink (freehand), image, signature image (2nd input), text box."""
    import pymupdf
    doc = open_fitz(ctx.inputs[0], _password(ctx))
    items = ctx.params.get("items") or []
    image = ctx.inputs[1] if len(ctx.inputs) > 1 else None
    applied = 0
    for it in items:
        kind = it.get("type")
        p = int(it.get("page", 1)) - 1
        if not 0 <= p < doc.page_count:
            raise InvalidInput(f"Page {p + 1} does not exist.")
        page = doc[p]
        color = _hex(it.get("color", "#facc15"))
        rect = pymupdf.Rect(*it["rect"]) if it.get("rect") else None
        if kind in ("highlight", "underline", "strikeout"):
            quads = page.search_for(str(it["search"]), quads=True) if it.get("search") else ([rect] if rect else [])
            if not quads:
                ctx.warnings.append(f"Text '{it.get('search')}' not found on page {p + 1}.")
                continue
            fn = {"highlight": page.add_highlight_annot, "underline": page.add_underline_annot,
                  "strikeout": page.add_strikeout_annot}[kind]
            a = fn(quads)
            a.set_colors(stroke=color)
            a.update()
        elif kind == "note":
            a = page.add_text_annot(pymupdf.Point(*it["point"]), str(it.get("text", ""))[:5000])
            a.set_info(title=str(it.get("author", ""))[:100])
            a.update()
        elif kind == "textbox":
            a = page.add_freetext_annot(rect, str(it.get("text", ""))[:5000], fontsize=float(it.get("size", 11)),
                                        text_color=_hex(it.get("color", "#111827")), fill_color=None)
            a.update()
        elif kind in ("rect", "ellipse"):
            a = (page.add_rect_annot if kind == "rect" else page.add_circle_annot)(rect)
            a.set_colors(stroke=color)
            a.set_border(width=float(it.get("width", 2)))
            a.update()
        elif kind in ("line", "arrow"):
            a = page.add_line_annot(pymupdf.Point(*it["from"]), pymupdf.Point(*it["to"]))
            a.set_colors(stroke=color)
            a.set_border(width=float(it.get("width", 2)))
            if kind == "arrow":
                a.set_line_ends(pymupdf.PDF_ANNOT_LE_NONE, pymupdf.PDF_ANNOT_LE_OPEN_ARROW)
            a.update()
        elif kind == "ink":
            strokes = [[tuple(pt) for pt in s] for s in it["strokes"]]
            a = page.add_ink_annot(strokes)
            a.set_colors(stroke=color)
            a.set_border(width=float(it.get("width", 2)))
            a.update()
        elif kind in ("image", "signature"):
            if not image:
                raise InvalidInput("Upload the image/signature file as the second input.")
            page.insert_image(rect, filename=str(image), keep_proportion=True, overlay=True)
        else:
            raise InvalidInput(f"Unknown annotation type '{kind}'.")
        applied += 1
    doc.save(ctx.output(ctx.input_names[0]), garbage=3, deflate=True)
    return {"applied": applied}


@op("pdf.edit_text", accepts=PDF)
def op_edit_text(ctx: Context):
    """Replace existing text: the original glyphs are removed (redaction) and new text written in place.

    This genuinely removes the original text from the content stream. Font matching is approximate
    (Base-14 font of similar style); complex layouts may shift. Reported per replacement.
    """
    import pymupdf
    doc = open_fitz(ctx.one(), _password(ctx))
    reps = ctx.params.get("replacements") or []
    if not reps:
        raise InvalidInput("Provide replacements: [{find, replace, page?}].")
    report = []
    for r in reps:
        find, repl = str(r.get("find", "")), str(r.get("replace", ""))
        if not find:
            continue
        pages = [int(r["page"]) - 1] if r.get("page") else range(doc.page_count)
        count = 0
        for pi in pages:
            page = doc[pi]
            hits = page.search_for(find)
            if not hits:
                continue
            # capture style of first span overlapping each hit
            styles = []
            for rect in hits:
                size, color, bold = 11, (0, 0, 0), False
                for b in page.get_text("dict", clip=rect)["blocks"]:
                    for l in b.get("lines", []):
                        for s in l["spans"]:
                            size = s["size"]
                            c = s["color"]
                            color = ((c >> 16 & 255) / 255, (c >> 8 & 255) / 255, (c & 255) / 255)
                            bold = "bold" in s["font"].lower()
                styles.append((rect, size, color, bold))
                page.add_redact_annot(rect, fill=False)
            page.apply_redactions(images=pymupdf.PDF_REDACT_IMAGE_NONE, graphics=pymupdf.PDF_REDACT_LINE_ART_NONE)
            for rect, size, color, bold in styles:
                page.insert_text((rect.x0, rect.y1 - size * 0.22), repl, fontsize=size,
                                 fontname="hebo" if bold else "helv", color=color)
                count += 1
        report.append({"find": find, "replace": repl, "occurrences": count})
    doc.save(ctx.output(ctx.input_names[0]), garbage=3, deflate=True)
    if any(r["occurrences"] == 0 for r in report):
        ctx.warnings.append("Some search strings were not found (scanned PDFs need OCR first).")
    return {"replacements": report,
            "limitations": "Replacement text uses a standard font approximating the original style."}


# ---------------------------------------------------------------- forms
@op("pdf.form_fields", accepts=PDF)
def op_form_fields(ctx: Context):
    """List form fields, or fill them when params.values is supplied."""
    doc = open_fitz(ctx.one(), _password(ctx))
    values = ctx.params.get("values") or {}
    fields = []
    filled = 0
    for page in doc:
        for w in page.widgets() or []:
            fields.append({"name": w.field_name, "type": w.field_type_string, "value": w.field_value,
                           "page": page.number + 1})
            if w.field_name in values:
                v = values[w.field_name]
                if w.field_type_string == "CheckBox":
                    w.field_value = w.on_state() if v in (True, "true", "on", "1", 1) else "Off"
                else:
                    w.field_value = str(v)
                w.update()
                filled += 1
    if values:
        if ctx.params.get("flatten"):
            doc.bake()
        doc.save(ctx.output(ctx.input_names[0]), garbage=3, deflate=True)
    return {"fields": fields, "filled": filled}


@op("pdf.create_form", accepts=PDF)
def op_create_form(ctx: Context):
    """Add fillable fields: params.fields=[{page, name, type: text|checkbox|multiline, rect:[x0,y0,x1,y1]}]."""
    import pymupdf
    doc = open_fitz(ctx.one(), _password(ctx))
    specs = ctx.params.get("fields") or []
    if not specs:
        raise InvalidInput("Define at least one field.")
    for f in specs:
        page = doc[int(f.get("page", 1)) - 1]
        w = pymupdf.Widget()
        w.field_name = re.sub(r"[^\w.-]", "_", str(f["name"]))[:60]
        w.rect = pymupdf.Rect(*f["rect"])
        t = f.get("type", "text")
        w.field_type = {"text": pymupdf.PDF_WIDGET_TYPE_TEXT, "multiline": pymupdf.PDF_WIDGET_TYPE_TEXT,
                        "checkbox": pymupdf.PDF_WIDGET_TYPE_CHECKBOX}[t]
        if t == "multiline":
            w.field_flags = pymupdf.PDF_TX_FIELD_IS_MULTILINE
        w.border_color = (0.2, 0.3, 0.6)
        w.text_fontsize = 0 if t != "checkbox" else 0
        page.add_widget(w)
    doc.save(ctx.output(ctx.input_names[0]), garbage=3, deflate=True)
    return {"fields_created": len(specs)}


@op("pdf.flatten", accepts=PDF)
def op_flatten(ctx: Context):
    """Flatten form fields and annotations into page content."""
    doc = open_fitz(ctx.one(), _password(ctx))
    widgets = sum(len(list(p.widgets() or [])) for p in doc)
    annots = sum(len(list(p.annots() or [])) for p in doc)
    doc.bake(annots=True, widgets=True)
    doc.save(ctx.output(ctx.input_names[0]), garbage=3, deflate=True)
    return {"flattened_fields": widgets, "flattened_annotations": annots}


# ---------------------------------------------------------------- repair / optimise
@op("pdf.repair", accepts={"pdf", "binary"}, engines=("qpdf",))
def op_repair(ctx: Context):
    """Rebuild the cross-reference table and object structure."""
    src = ctx.one()
    dst = ctx.output(ctx.input_names[0] if ctx.input_names[0].lower().endswith(".pdf") else ctx.stem() + ".pdf")
    proc = run(["qpdf", "--warning-exit-0", "--object-streams=generate", str(src), str(dst)], check=False)
    method = "qpdf"
    if not dst.exists() or proc.returncode not in (0, 3):
        import pymupdf
        try:
            doc = pymupdf.open(src)  # MuPDF has a tolerant parser
            doc.save(dst, garbage=4, deflate=True, clean=True)
            method = "mupdf"
        except Exception as exc:
            raise ProcessingError("The PDF is too badly damaged to repair.", code="unrepairable") from exc
    warnings = proc.stderr.decode("utf-8", "replace").strip().splitlines()[-10:]
    return {"method": method, "pages": _info(dst)["pages"], "engine_warnings": warnings}


GS_PROFILES = {"low": "/printer", "medium": "/ebook", "high": "/screen"}


@op("pdf.compress", accepts=PDF, engines=("gs",))
def op_compress(ctx: Context):
    """Compress with low/medium/high profiles or a custom DPI/quality. Never returns a larger file."""
    src = ctx.one()
    t0 = time.monotonic()
    level = ctx.params.get("level", "medium")
    dpi = ctx.params.get("dpi")
    quality = ctx.params.get("quality")
    original = src.stat().st_size
    work = ctx.out_dir / ".work"
    work.mkdir(exist_ok=True)
    candidates = []

    # 1) Lossless: object streams + recompressed streams + unreferenced object removal
    import pikepdf
    lossless = work / "lossless.pdf"
    with open_pdf(src, _password(ctx)) as pdf:
        pdf.remove_unreferenced_resources()
        pdf.save(lossless, compress_streams=True, object_stream_mode=pikepdf.ObjectStreamMode.generate,
                 recompress_flate=True)
    candidates.append(("lossless", lossless))

    # 2) Ghostscript image resampling
    if which("gs") and level != "lossless":
        gs_out = work / "gs.pdf"
        args = ["gs", "-sDEVICE=pdfwrite", "-dCompatibilityLevel=1.6", "-dNOPAUSE", "-dBATCH", "-dQUIET",
                "-dSAFER", "-dDetectDuplicateImages=true", "-dCompressFonts=true", "-dSubsetFonts=true"]
        if dpi:
            d = max(36, min(int(dpi), 600))
            args += ["-dDownsampleColorImages=true", "-dDownsampleGrayImages=true", "-dDownsampleMonoImages=true",
                     f"-dColorImageResolution={d}", f"-dGrayImageResolution={d}", f"-dMonoImageResolution={max(d, 150)}",
                     "-dColorImageDownsampleThreshold=1.0", "-dGrayImageDownsampleThreshold=1.0"]
            if quality:
                args += ["-dAutoFilterColorImages=false", "-dColorImageFilter=/DCTEncode",
                         "-c", f"<< /ColorACSImageDict << /QFactor {max(0.1, (100 - int(quality)) / 40):.2f} /Blend 1 /HSamples [2 1 1 2] /VSamples [2 1 1 2] >> >> setdistillerparams", "-f"]
        else:
            args.append(f"-dPDFSETTINGS={GS_PROFILES.get(level, '/ebook')}")
        args += [f"-sOutputFile={gs_out}", str(src)]
        try:
            run(args, timeout=600)
            if gs_out.exists() and _info(gs_out)["pages"] > 0:
                candidates.append(("ghostscript", gs_out))
        except ProcessingError as exc:
            ctx.warnings.append(f"Image re-sampling step skipped: {exc.message[:200]}")

    best_name, best = min(candidates, key=lambda c: c[1].stat().st_size)
    size = best.stat().st_size
    improved = size < original
    keep_original = ctx.params.get("keep_original_if_larger", True)
    dst = ctx.output(ctx.input_names[0])
    if improved or not keep_original:
        shutil.move(best, dst)
    else:
        shutil.copyfile(src, dst)
        size = original
        ctx.warnings.append("This PDF is already well optimised; the original was kept because compression did not reduce its size.")
    shutil.rmtree(work, ignore_errors=True)
    return {
        "original_size": original, "optimized_size": size,
        "reduction_percent": round((1 - size / original) * 100, 2) if improved else 0.0,
        "improved": improved, "profile": level if not dpi else f"custom ({dpi} dpi)", "method": best_name if improved else "original kept",
        "processing_seconds": round(time.monotonic() - t0, 2),
    }


@op("pdf.linearize", accepts=PDF, engines=("qpdf",))
def op_linearize(ctx: Context):
    """Optimise for fast web view (linearisation)."""
    with open_pdf(ctx.one(), _password(ctx)) as pdf:
        dst = ctx.output(ctx.input_names[0])
        pdf.save(dst, linearize=True)
    proc = run(["qpdf", "--check-linearization", str(dst)], check=False)
    return {"linearized": proc.returncode == 0}


@op("pdf.analyze", accepts=PDF)
def op_analyze(ctx: Context):
    """Document size analysis: what is taking space (images, fonts, streams)."""
    import pikepdf
    with open_pdf(ctx.one(), _password(ctx)) as pdf:
        images, fonts, other = 0, 0, 0
        n_images, n_fonts = 0, 0
        for obj in pdf.objects:
            if isinstance(obj, pikepdf.Stream):
                length = int(obj.get("/Length", 0)) if not isinstance(obj.get("/Length"), pikepdf.Object) or True else 0
                try:
                    length = len(obj.read_raw_bytes())
                except Exception:
                    pass
                sub = obj.get("/Subtype")
                if sub == "/Image":
                    images += length; n_images += 1
                elif sub in ("/Type1C", "/CIDFontType0C", "/OpenType") or "/Length1" in obj or "/Length2" in obj:
                    fonts += length; n_fonts += 1
                else:
                    other += length
        total = ctx.one().stat().st_size
        return {"file_size": total, "pages": len(pdf.pages), "pdf_version": pdf.pdf_version,
                "objects": len(pdf.objects), "images": {"count": n_images, "bytes": images},
                "fonts": {"count": n_fonts, "bytes": fonts}, "other_streams_bytes": other,
                "overhead_bytes": max(total - images - fonts - other, 0),
                "is_linearized": pdf.is_linearized, "is_encrypted": pdf.is_encrypted}


# ---------------------------------------------------------------- security
@op("pdf.protect", accepts=PDF)
def op_protect(ctx: Context):
    """Encrypt with AES-256 and optional permission restrictions."""
    import pikepdf
    user_pw = str(ctx.params.get("user_password") or "")
    owner_pw = str(ctx.params.get("owner_password") or "")
    if not user_pw and not owner_pw:
        raise InvalidInput("Provide a password to open the document and/or an owner password.")
    if user_pw and len(user_pw) < 4:
        raise InvalidInput("Password must be at least 4 characters.")
    perms = ctx.params.get("permissions") or {}
    allow = pikepdf.Permissions(
        print_lowres=perms.get("print", True), print_highres=perms.get("print", True),
        modify_other=perms.get("modify", False), modify_annotation=perms.get("annotate", False),
        modify_form=perms.get("fill_forms", True), modify_assembly=perms.get("assemble", False),
        extract=perms.get("copy", False), accessibility=True)
    with open_pdf(ctx.one(), _password(ctx)) as pdf:
        pdf.save(ctx.output(ctx.input_names[0]),
                 encryption=pikepdf.Encryption(user=user_pw, owner=owner_pw or user_pw, R=6, allow=allow, aes=True))
    return {"encryption": "AES-256 (R6)", "requires_password_to_open": bool(user_pw)}


@op("pdf.unlock", accepts=PDF)
def op_unlock(ctx: Context):
    """Remove the password from a PDF you are authorised to open (password required)."""
    pw = _password(ctx)
    if not pw:
        import pikepdf
        try:
            with pikepdf.open(ctx.one()) as pdf:
                if not pdf.is_encrypted:
                    raise InvalidInput("This PDF is not encrypted.")
        except pikepdf.PasswordError:
            raise InvalidInput("Enter the document password. MetaStudio does not crack passwords.",
                               code="password_required")
    with open_pdf(ctx.one(), pw) as pdf:
        pdf.save(ctx.output(ctx.input_names[0]))
    return {"decrypted": True}


@op("pdf.security_inspect", accepts=PDF)
def op_security_inspect(ctx: Context):
    """Report encryption, permissions, JavaScript, embedded files, launch actions and signatures."""
    import pikepdf
    path = ctx.one()
    try:
        pdf = pikepdf.open(path, password=_password(ctx) or "")
    except pikepdf.PasswordError:
        return {"encrypted": True, "requires_password": True}
    with pdf:
        findings = scan_active_content(pdf)
        enc = pdf.encryption if pdf.is_encrypted else None
        perms = pdf.allow
        return {
            "encrypted": pdf.is_encrypted,
            "encryption": {"method": str(enc.stream_method), "bits": enc.bits, "revision": enc.R} if enc else None,
            "permissions": {k: getattr(perms, k) for k in ("accessibility", "extract", "modify_annotation", "modify_assembly",
                                                            "modify_form", "modify_other", "print_lowres", "print_highres")},
            "pdf_version": pdf.pdf_version, "pages": len(pdf.pages), **findings,
        }


def _walk(pdf, limit: int = 200000):
    """Yield every dictionary reachable from the trailer (direct and indirect), each once."""
    import pikepdf
    seen: set = set()
    stack = [pdf.trailer]
    n = 0
    while stack and n < limit:
        obj = stack.pop()
        if not isinstance(obj, (pikepdf.Dictionary, pikepdf.Stream, pikepdf.Array)):
            continue
        if obj.is_indirect:
            if obj.objgen in seen:
                continue
            seen.add(obj.objgen)
        n += 1
        if isinstance(obj, pikepdf.Array):
            stack.extend(obj)
            continue
        yield obj
        for k in obj.keys():
            if k in ("/Parent", "/P"):
                continue
            try:
                stack.append(obj[k])
            except Exception:
                pass


def scan_active_content(pdf) -> dict:
    js, launch, uri, embedded, sigs = 0, 0, 0, [], 0
    for obj in _walk(pdf):
        s = obj.get("/S")
        if s == "/JavaScript" or "/JS" in obj:
            js += 1
        if s == "/Launch":
            launch += 1
        if s == "/URI":
            uri += 1
        if obj.get("/Type") == "/Filespec" and "/EF" in obj:
            embedded.append(str(obj.get("/UF", obj.get("/F", "unnamed"))))
        if obj.get("/FT") == "/Sig":
            sigs += 1
    openaction = "/OpenAction" in pdf.Root
    xfa = "/AcroForm" in pdf.Root and "/XFA" in pdf.Root.AcroForm
    risk = []
    if js: risk.append("Contains JavaScript")
    if launch: risk.append("Contains Launch actions (can start external programs)")
    if embedded: risk.append("Contains embedded files")
    if xfa: risk.append("Contains XFA forms")
    return {"javascript_objects": js, "launch_actions": launch, "uri_actions": uri,
            "embedded_files": embedded, "signature_fields": sigs, "has_open_action": openaction,
            "has_xfa": xfa, "risk_indicators": risk}


# ---------------------------------------------------------------- redaction
REDACTION_PATTERNS = {
    "email": r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
    "phone": r"(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{1,4}\)[\s.-]?)?\d{3,4}[\s.-]?\d{3,4}(?:[\s.-]?\d{2,4})?",
    "credit_card": r"\b(?:\d[ -]?){13,19}\b",
    "iban": r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b",
    "ssn_us": r"\b\d{3}-\d{2}-\d{4}\b",
    "nin_ng": r"\b\d{11}\b",
    "bvn_ng": r"\b22\d{9}\b",
    "ip": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
    "date": r"\b\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4}\b",
    "amount": r"(?:[$€£₦]|NGN|USD|EUR|GBP)\s?\d[\d,]*(?:\.\d{2})?",
}


@op("pdf.redact", accepts=PDF)
def op_redact(ctx: Context):
    """Permanently remove text (terms, patterns) and/or regions. Underlying content is deleted, then verified."""
    import pymupdf
    doc = open_fitz(ctx.one(), _password(ctx))
    terms = [t for t in (ctx.params.get("terms") or []) if str(t).strip()]
    patterns = ctx.params.get("patterns") or []
    custom = ctx.params.get("regex")
    regions = ctx.params.get("regions") or []  # [{page, rect:[x0,y0,x1,y1]}]
    fill = _hex(ctx.params.get("fill", "#000000"))
    regexes = []
    for p in patterns:
        if p not in REDACTION_PATTERNS:
            raise InvalidInput(f"Unknown pattern '{p}'.")
        regexes.append(re.compile(REDACTION_PATTERNS[p]))
    if custom:
        if len(custom) > 200:
            raise InvalidInput("Custom pattern too long.")
        try:
            regexes.append(re.compile(custom))
        except re.error as exc:
            raise InvalidInput(f"Invalid regular expression: {exc}") from exc
    if not (terms or regexes or regions):
        raise InvalidInput("Specify terms, patterns or regions to redact.")

    found: dict[str, int] = {}
    redacted_strings: set[str] = set()
    for page in doc:
        text = page.get_text()
        needles = set(terms)
        for rx in regexes:
            for m in rx.finditer(text):
                s = m.group(0).strip()
                if len(s) >= 3:
                    needles.add(s)
        for n in needles:
            hits = page.search_for(n)
            for r in hits:
                page.add_redact_annot(r, fill=fill)
            if hits:
                found[n] = found.get(n, 0) + len(hits)
                redacted_strings.add(n)
    for reg in regions:
        page = doc[int(reg["page"]) - 1]
        page.add_redact_annot(pymupdf.Rect(*reg["rect"]), fill=fill)
    for page in doc:
        page.apply_redactions(images=pymupdf.PDF_REDACT_IMAGE_PIXELS, graphics=pymupdf.PDF_REDACT_LINE_ART_REMOVE_IF_TOUCHED)
    # scrub metadata and annotations that could still carry the strings
    doc.set_metadata({})
    doc.del_xml_metadata()
    dst = ctx.output(ctx.input_names[0])
    doc.save(dst, garbage=4, deflate=True, clean=True)
    doc.close()

    # independent verification: re-open and search for every redacted string
    check = pymupdf.open(dst)
    full = "".join(p.get_text() for p in check)
    leaked = sorted(s for s in redacted_strings if s in full)
    check.close()
    if leaked:
        raise ProcessingError("Verification failed: some redacted text is still extractable.",
                              code="verification_failed", details={"leaked": leaked[:20]})
    return {"redactions": sum(found.values()) + len(regions), "matches": {k[:3] + "…": v for k, v in found.items()},
            "regions": len(regions), "verified_unrecoverable": True}


@op("pdf.info", accepts=PDF)
def op_info(ctx: Context):
    """Page count, sizes, version, outline and fonts."""
    doc = open_fitz(ctx.one(), _password(ctx))
    pages = [{"number": p.number + 1, "width": round(p.rect.width, 1), "height": round(p.rect.height, 1),
              "rotation": p.rotation, "has_text": bool(p.get_text().strip()), "images": len(p.get_images())}
             for p in doc]
    fonts = sorted({f[3] for p in doc for f in p.get_fonts()})
    return {"pages": len(pages), "page_details": pages[:500], "fonts": fonts[:200], "toc": doc.get_toc()[:200],
            "is_scanned_likely": sum(1 for p in pages if not p["has_text"] and p["images"]) > len(pages) / 2,
            "metadata": doc.metadata}


@op("pdf.thumbnails", accepts=PDF)
def op_thumbnails(ctx: Context):
    """Render page thumbnails (PNG) for the organiser workspace."""
    import pymupdf
    doc = open_fitz(ctx.one(), _password(ctx))
    width = int(ctx.params.get("width", 220))
    limit = min(doc.page_count, int(ctx.params.get("limit", 300)))
    for i in range(limit):
        page = doc[i]
        zoom = width / page.rect.width
        pix = page.get_pixmap(matrix=pymupdf.Matrix(zoom, zoom), alpha=False)
        pix.save(ctx.output(f"page-{i + 1:04d}.png", role="thumbnail"))
    return {"pages": doc.page_count, "rendered": limit}


@op("pdf.compare", accepts=PDF, min_inputs=2, max_inputs=2)
def op_compare(ctx: Context):
    """Compare text of two PDF versions page by page, producing a unified diff and visual change report."""
    import difflib
    a, b = open_fitz(ctx.inputs[0]), open_fitz(ctx.inputs[1])
    pages = []
    total_changes = 0
    for i in range(max(a.page_count, b.page_count)):
        ta = a[i].get_text().splitlines() if i < a.page_count else []
        tb = b[i].get_text().splitlines() if i < b.page_count else []
        diff = list(difflib.unified_diff(ta, tb, lineterm="", n=1))
        added = sum(1 for l in diff if l.startswith("+") and not l.startswith("+++"))
        removed = sum(1 for l in diff if l.startswith("-") and not l.startswith("---"))
        total_changes += added + removed
        pages.append({"page": i + 1, "added_lines": added, "removed_lines": removed,
                      "diff": diff[2:200], "similarity": round(difflib.SequenceMatcher(None, ta, tb).ratio(), 4)})
    lines = []
    for p in pages:
        lines.append(f"=== Page {p['page']} (similarity {p['similarity']:.0%}) ===")
        lines += p["diff"] or ["(no text changes)"]
    ctx.output("comparison.txt").write_text("\n".join(lines), encoding="utf-8")
    return {"pages_a": a.page_count, "pages_b": b.page_count, "total_changed_lines": total_changes,
            "identical_text": total_changes == 0 and a.page_count == b.page_count, "pages": pages}
