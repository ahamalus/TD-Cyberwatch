"""Document Studio: Word, Excel and PowerPoint inspection, extraction and comparison."""
from __future__ import annotations

import difflib
import io
import shutil
import zipfile
from pathlib import Path

from ..detect import detect
from ..errors import InvalidInput
from ..registry import op
from ..storage import Context
from . import ooxml

OFFICE = {"docx", "xlsx", "pptx"}


def office_text(path: Path, fmt: str) -> str:
    if fmt == "docx":
        from docx import Document
        d = Document(path)
        parts = [p.text for p in d.paragraphs]
        for t in d.tables:
            for r in t.rows:
                parts.append(" | ".join(c.text for c in r.cells))
        return "\n".join(parts)
    if fmt == "xlsx":
        from openpyxl import load_workbook
        wb = load_workbook(path, read_only=True, data_only=True)
        out = []
        for ws in wb.worksheets:
            out.append(f"## Sheet: {ws.title}")
            for row in ws.iter_rows(values_only=True):
                if any(v is not None for v in row):
                    out.append("\t".join("" if v is None else str(v) for v in row))
        return "\n".join(out)
    if fmt == "pptx":
        from pptx import Presentation
        prs = Presentation(path)
        out = []
        for i, s in enumerate(prs.slides, 1):
            out.append(f"## Slide {i}")
            for sh in s.shapes:
                if sh.has_text_frame:
                    out.append(sh.text_frame.text)
        return "\n".join(out)
    raise InvalidInput("Not an Office document.")


@op("document.inspect", accepts=OFFICE)
def op_inspect(ctx: Context):
    """Properties and structure: sections, tables, images; hidden sheets; hidden slides; macros."""
    path = ctx.one()
    fmt = detect(path).format
    props = ooxml.read(path)
    info = {"format": fmt, "properties": {k: v for k, v in props.items() if not k.startswith("_")},
            "has_macros": props["_has_macros"], "has_custom_properties": props["_has_custom_properties"]}
    if fmt == "docx":
        from docx import Document
        d = Document(path)
        info.update(paragraphs=len(d.paragraphs), tables=len(d.tables), sections=len(d.sections),
                    images=len(d.inline_shapes), headings=[p.text for p in d.paragraphs if p.style.name.startswith("Heading")][:100],
                    words=sum(len(p.text.split()) for p in d.paragraphs),
                    has_tracked_changes=_zip_contains(path, "word/document.xml", (b"<w:ins ", b"<w:del ")),
                    has_comments=_zip_has(path, "word/comments.xml"))
    elif fmt == "xlsx":
        from openpyxl import load_workbook
        wb = load_workbook(path)
        sheets = []
        for ws in wb.worksheets:
            sheets.append({"name": ws.title, "state": ws.sheet_state, "dimensions": ws.dimensions,
                           "max_row": ws.max_row, "max_column": ws.max_column,
                           "formulas": sum(1 for r in ws.iter_rows() for c in r if c.data_type == "f"),
                           "merged_ranges": len(ws.merged_cells.ranges), "tables": list(ws.tables.keys())})
        info.update(sheets=sheets, hidden_sheets=[s["name"] for s in sheets if s["state"] != "visible"],
                    defined_names=list(wb.defined_names.keys())[:100] if hasattr(wb.defined_names, "keys") else [],
                    external_links=len(getattr(wb, "_external_links", [])))
    elif fmt == "pptx":
        from pptx import Presentation
        prs = Presentation(path)
        slides = []
        for i, s in enumerate(prs.slides, 1):
            hidden = s._element.get("show") == "0"
            slides.append({"number": i, "hidden": hidden, "layout": s.slide_layout.name,
                           "title": s.shapes.title.text if s.shapes.title is not None and s.shapes.title.has_text_frame else None,
                           "images": sum(1 for sh in s.shapes if sh.shape_type == 13),
                           "has_notes": s.has_notes_slide and bool(s.notes_slide.notes_text_frame.text.strip())})
        info.update(slides=slides, slide_count=len(slides), hidden_slides=[s["number"] for s in slides if s["hidden"]],
                    slide_size_pt=[prs.slide_width.pt, prs.slide_height.pt])
    return info


def _zip_has(path, name) -> bool:
    with zipfile.ZipFile(path) as z:
        return name in z.namelist()


def _zip_contains(path, name, needles) -> bool:
    with zipfile.ZipFile(path) as z:
        if name not in z.namelist():
            return False
        data = z.read(name)
        return any(n in data for n in needles)


@op("document.extract_text", accepts=OFFICE)
def op_extract_text(ctx: Context):
    """Extract all text."""
    text = office_text(ctx.one(), detect(ctx.one()).format)
    ctx.output(f"{ctx.stem()}.txt").write_text(text, encoding="utf-8")
    return {"characters": len(text), "preview": text[:2000]}


@op("document.extract_images", accepts=OFFICE)
def op_extract_images(ctx: Context):
    """Extract embedded media (images) as originally stored (zipped)."""
    with zipfile.ZipFile(ctx.one()) as z:
        media = [n for n in z.namelist() if "/media/" in n and not n.endswith("/")]
        if not media:
            raise InvalidInput("This document contains no embedded images.")
        dst = ctx.output(f"{ctx.stem()}-images.zip")
        with zipfile.ZipFile(dst, "w") as out:
            for n in media:
                out.writestr(n.split("/")[-1], z.read(n))
    return {"images": len(media)}


@op("document.extract_tables", accepts={"docx", "pptx", "xlsx"})
def op_extract_tables(ctx: Context):
    """Extract tables to an XLSX workbook (one sheet per table)."""
    from openpyxl import Workbook
    path = ctx.one()
    fmt = detect(path).format
    wb = Workbook()
    wb.remove(wb.active)
    n = 0
    if fmt == "docx":
        from docx import Document
        for i, t in enumerate(Document(path).tables, 1):
            ws = wb.create_sheet(f"Table {i}")
            for r in t.rows:
                ws.append([c.text for c in r.cells])
            n += 1
    elif fmt == "pptx":
        from pptx import Presentation
        for si, s in enumerate(Presentation(path).slides, 1):
            for sh in s.shapes:
                if sh.has_table:
                    n += 1
                    ws = wb.create_sheet(f"S{si} T{n}"[:31])
                    for r in sh.table.rows:
                        ws.append([c.text for c in r.cells])
    else:
        from openpyxl import load_workbook
        src = load_workbook(path, data_only=True)
        for ws_src in src.worksheets:
            for tname, ref in ws_src.tables.items():
                n += 1
                ws = wb.create_sheet(tname[:31])
                for row in ws_src[ref]:
                    ws.append([c.value for c in row])
    if n == 0:
        raise InvalidInput("No tables were found in this document.")
    wb.save(ctx.output(f"{ctx.stem()}-tables.xlsx"))
    return {"tables": n}


@op("document.extract_sheets", accepts={"xlsx"})
def op_extract_sheets(ctx: Context):
    """Export each worksheet to CSV (zipped)."""
    import csv
    from openpyxl import load_workbook
    wb = load_workbook(ctx.one(), read_only=True, data_only=True)
    dst = ctx.output(f"{ctx.stem()}-sheets.zip")
    with zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as z:
        for ws in wb.worksheets:
            buf = io.StringIO()
            w = csv.writer(buf)
            for row in ws.iter_rows(values_only=True):
                w.writerow(["" if v is None else ("'" + str(v) if str(v)[:1] in "=+-@" and not str(v)[1:2].isdigit() else v) for v in row])
            z.writestr(f"{ws.title}.csv", buf.getvalue())
    return {"sheets": len(wb.worksheets)}


@op("document.slides_to_images", accepts={"pptx", "ole", "odf"}, engines=("soffice",))
def op_slides_to_images(ctx: Context):
    """Render each slide to PNG (via PDF)."""
    import pymupdf
    from .convert import libreoffice_convert
    tmp = ctx.out_dir / ".lo"
    tmp.mkdir(exist_ok=True)
    pdf = libreoffice_convert(ctx.one(), "pdf", tmp)
    doc = pymupdf.open(pdf)
    dpi = max(72, min(int(ctx.params.get("dpi", 150)), 300))
    dst = ctx.output(f"{ctx.stem()}-slides.zip")
    with zipfile.ZipFile(dst, "w") as z:
        for p in doc:
            z.writestr(f"slide-{p.number + 1:03d}.png", p.get_pixmap(dpi=dpi).tobytes("png"))
    n = doc.page_count
    doc.close()
    shutil.rmtree(tmp, ignore_errors=True)
    return {"slides": n}


@op("document.extract_slides", accepts={"pptx"})
def op_extract_slides(ctx: Context):
    """Keep only the selected slides (e.g. '1,3-5') in a new presentation."""
    from pptx import Presentation
    from .pdf import parse_ranges
    prs = Presentation(ctx.one())
    total = len(prs.slides)
    keep = set(parse_ranges(ctx.params.get("slides"), total))
    if not ctx.params.get("slides"):
        raise InvalidInput("Select the slides to extract.")
    sldIdLst = prs.slides._sldIdLst
    for i, sldId in reversed(list(enumerate(list(sldIdLst)))):
        if i not in keep:
            prs.part.drop_rel(sldId.rId)
            sldIdLst.remove(sldId)
    prs.save(ctx.output(f"{ctx.stem()}-extract.pptx"))
    return {"slides": len(keep), "source_slides": total}


@op("document.compare", accepts=OFFICE, min_inputs=2, max_inputs=2)
def op_compare(ctx: Context):
    """Compare two Word/Excel/PowerPoint versions: text diff, property changes and structure changes."""
    fa, fb = detect(ctx.inputs[0]).format, detect(ctx.inputs[1]).format
    if fa != fb:
        raise InvalidInput("Both files must be the same document type.")
    ta, tb = office_text(ctx.inputs[0], fa).splitlines(), office_text(ctx.inputs[1], fb).splitlines()
    diff = list(difflib.unified_diff(ta, tb, ctx.input_names[0], ctx.input_names[1], lineterm="", n=1))
    pa, pb = ooxml.read(ctx.inputs[0]), ooxml.read(ctx.inputs[1])
    props = {k: {"a": pa.get(k), "b": pb.get(k)} for k in set(pa) | set(pb)
             if not k.startswith("_") and pa.get(k) != pb.get(k)}
    ctx.output("document-diff.txt").write_text("\n".join(diff) or "No text differences.", encoding="utf-8")
    structure = {}
    if fa == "xlsx":
        ia, ib = op_inspect(_sub(ctx, 0)), op_inspect(_sub(ctx, 1))
        sa, sb = {s["name"] for s in ia["sheets"]}, {s["name"] for s in ib["sheets"]}
        structure = {"sheets_added": sorted(sb - sa), "sheets_removed": sorted(sa - sb)}
        structure["cell_changes"] = _cell_changes(ctx.inputs[0], ctx.inputs[1], sa & sb)
    elif fa == "pptx":
        ia, ib = op_inspect(_sub(ctx, 0)), op_inspect(_sub(ctx, 1))
        structure = {"slides_a": ia["slide_count"], "slides_b": ib["slide_count"],
                     "hidden_a": ia["hidden_slides"], "hidden_b": ib["hidden_slides"]}
    return {"similarity": round(difflib.SequenceMatcher(None, ta, tb).ratio(), 4),
            "added_lines": sum(1 for l in diff if l.startswith("+") and not l.startswith("+++")),
            "removed_lines": sum(1 for l in diff if l.startswith("-") and not l.startswith("---")),
            "diff": diff[:400], "property_changes": props, "structure": structure}


def _sub(ctx: Context, i: int) -> Context:
    return Context([ctx.inputs[i]], [ctx.input_names[i]], {}, ctx.out_dir)


def _cell_changes(a: Path, b: Path, sheets: set[str]) -> list[dict]:
    from openpyxl import load_workbook
    wa, wb = load_workbook(a, data_only=False), load_workbook(b, data_only=False)
    out = []
    for name in sorted(sheets):
        sa, sb = wa[name], wb[name]
        rows, cols = max(sa.max_row, sb.max_row), max(sa.max_column, sb.max_column)
        for r in range(1, min(rows, 5000) + 1):
            for c in range(1, min(cols, 200) + 1):
                va, vb = sa.cell(r, c).value, sb.cell(r, c).value
                if va != vb:
                    out.append({"sheet": name, "cell": sa.cell(r, c).coordinate, "a": _s(va), "b": _s(vb)})
                    if len(out) >= 500:
                        return out
    return out


def _s(v):
    return None if v is None else str(v)
