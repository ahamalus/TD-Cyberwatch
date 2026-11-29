import json
import zipfile

import pymupdf

from conftest import out_path, run


def test_office_to_pdf(client):
    for f in ("doc.docx", "book.xlsx", "deck.pptx", "notes.txt"):
        res = run(client, "convert.office_to_pdf", [f])
        d = pymupdf.open(out_path(res))
        assert d.page_count >= 1, f
    assert "Acme Ltd" in pymupdf.open(out_path(run(client, "convert.office_to_pdf", ["doc.docx"])))[0].get_text()


def test_images_to_pdf(client):
    res = run(client, "convert.images_to_pdf", ["photo.jpg", "logo.png"], {"page_size": "a4"})
    d = pymupdf.open(out_path(res))
    assert d.page_count == 2 and round(d[0].rect.width) == 595


def test_pdf_to_images(client):
    res = run(client, "convert.pdf_to_images", ["doc.pdf"], {"format": "jpg", "dpi": 72})
    with zipfile.ZipFile(out_path(res)) as z:
        assert len(z.namelist()) == 5
    single = run(client, "convert.pdf_to_images", ["doc.pdf"], {"pages": "2", "format": "png"})
    assert single["outputs"][0]["mime"] == "image/png"


def test_pdf_to_docx_keeps_text_and_tables(client):
    from docx import Document
    res = run(client, "convert.pdf_to_docx", ["table.pdf"])
    d = Document(out_path(res))
    assert any("Quarterly Report" in p.text for p in d.paragraphs)
    assert len(d.tables) == 1 and d.tables[0].cell(1, 0).text == "Apples"


def test_pdf_to_xlsx_csv(client):
    from openpyxl import load_workbook
    res = run(client, "convert.pdf_to_xlsx", ["table.pdf"])
    ws = load_workbook(out_path(res)).worksheets[0]
    assert ws["A2"].value == "Apples" and ws["B3"].value == 5
    res = run(client, "convert.pdf_to_csv", ["table.pdf"])
    assert "Pears,5,2.25" in out_path(res).read_text()
    assert run(client, "convert.pdf_to_csv", ["doc.pdf"], expect_ok=False)["error"]["code"] == "no_tables"


def test_pdf_to_pptx(client):
    from pptx import Presentation
    p = Presentation(out_path(run(client, "convert.pdf_to_pptx", ["doc.pdf"], {"dpi": 72})))
    assert len(p.slides) == 5 and "doc.pdf page 1" in p.slides[0].notes_slide.notes_text_frame.text


def test_pdf_to_text_md_json_html(client):
    assert "page 3" in out_path(run(client, "convert.pdf_to_text", ["doc.pdf"])).read_text()
    md = out_path(run(client, "convert.pdf_to_markdown", ["table.pdf"])).read_text()
    assert "# Quarterly Report" in md and "| Apples | 3 | 1.50 |" in md
    js = json.loads(out_path(run(client, "convert.pdf_to_json", ["table.pdf"])).read_text())
    assert js["page_count"] == 1 and any(b["type"] == "table" for b in js["pages"][0]["blocks"])
    assert "<html" in out_path(run(client, "convert.pdf_to_html", ["doc.pdf"])).read_text()


def test_pdfa(client):
    res = run(client, "convert.pdf_to_pdfa", ["doc.pdf"])
    assert b"pdfaid" in out_path(res).read_bytes()


def test_office_to_office(client):
    res = run(client, "convert.office_to_office", ["doc.docx"], {"target": "odt"})
    assert out_path(res).suffix == ".odt" and res["outputs"][0]["format"] == "odf"
