"""OCR: Tesseract for images; searchable-PDF generation via PyMuPDF's Tesseract integration."""
from __future__ import annotations

import re

from ..detect import detect
from ..errors import InvalidInput
from ..registry import op
from ..runner import require, run
from ..storage import Context

LANG_RE = re.compile(r"^[a-z_]{3,8}(\+[a-z_]{3,8}){0,4}$")


def _lang(v) -> str:
    v = str(v or "eng")
    if not LANG_RE.match(v):
        raise InvalidInput("Invalid OCR language code (e.g. eng, fra, eng+fra).")
    installed = run(["tesseract", "--list-langs"], check=False).stdout.decode().split()[1:]
    missing = [l for l in v.split("+") if l not in installed]
    if missing:
        raise InvalidInput(f"OCR language(s) not installed on this node: {', '.join(missing)}. "
                           f"Available: {', '.join(installed)}.")
    return v


def ocr_image_text(path, lang="eng") -> str:
    proc = run(["tesseract", str(path), "stdout", "-l", _lang(lang)], timeout=300)
    return proc.stdout.decode("utf-8", "replace")


@op("ocr.image", accepts={"jpeg", "png", "tiff", "bmp", "webp", "gif"}, max_inputs=50, engines=("tesseract",))
def op_ocr_image(ctx: Context):
    """Extract text from images (TXT) and optionally produce a searchable PDF."""
    lang = _lang(ctx.params.get("language"))
    texts = []
    for i, src in enumerate(ctx.inputs):
        text = ocr_image_text(src, lang)
        texts.append(text)
        ctx.output(f"{ctx.stem(i)}.txt").write_text(text, encoding="utf-8")
        if ctx.params.get("searchable_pdf"):
            base = ctx.output(f"{ctx.stem(i)}-searchable.pdf")
            run(["tesseract", str(src), str(base.with_suffix("")), "-l", lang, "pdf"], timeout=300)
    conf = _confidence(ctx.inputs[0], lang)
    return {"characters": sum(len(t) for t in texts), "language": lang, "mean_confidence": conf,
            "preview": texts[0][:2000]}


def _confidence(path, lang) -> float | None:
    proc = run(["tesseract", str(path), "stdout", "-l", lang, "tsv"], check=False, timeout=300)
    vals = []
    for line in proc.stdout.decode("utf-8", "replace").splitlines()[1:]:
        parts = line.split("\t")
        if len(parts) == 12 and parts[11].strip():
            try:
                c = float(parts[10])
                if c >= 0:
                    vals.append(c)
            except ValueError:
                pass
    return round(sum(vals) / len(vals), 1) if vals else None


@op("ocr.pdf", accepts={"pdf"}, engines=("tesseract",))
def op_ocr_pdf(ctx: Context):
    """Make a scanned PDF searchable: adds an invisible text layer, keeps the original page images."""
    import pymupdf
    from .pdf import open_fitz
    require("tesseract")
    lang = _lang(ctx.params.get("language"))
    dpi = max(150, min(int(ctx.params.get("dpi", 300)), 600))
    force = bool(ctx.params.get("force"))
    src = open_fitz(ctx.one(), ctx.params.get("password"))
    out = pymupdf.open()
    ocred, skipped = 0, 0
    for page in src:
        if page.get_text().strip() and not force:
            out.insert_pdf(src, from_page=page.number, to_page=page.number)
            skipped += 1
            continue
        pix = page.get_pixmap(dpi=dpi)
        pdfbytes = pix.pdfocr_tobytes(language=lang)
        ocr_doc = pymupdf.open("pdf", pdfbytes)
        # place OCR page (image + text layer) scaled to the original page size
        new = out.new_page(width=page.rect.width, height=page.rect.height)
        new.show_pdf_page(new.rect, ocr_doc, 0)
        ocred += 1
    dst = ctx.output(f"{ctx.stem()}-ocr.pdf")
    out.save(dst, garbage=3, deflate=True)
    text = "\n".join(p.get_text() for p in pymupdf.open(dst))
    ctx.output(f"{ctx.stem()}-ocr.txt").write_text(text, encoding="utf-8")
    return {"pages_ocred": ocred, "pages_with_existing_text": skipped, "characters": len(text), "language": lang}
