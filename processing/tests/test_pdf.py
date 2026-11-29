import zipfile

import pikepdf
import pymupdf

from conftest import FIX, out_path, run, stage


def pages(res, i=0):
    with pikepdf.open(out_path(res, i)) as p:
        return len(p.pages)


def text(res, i=0):
    return "".join(p.get_text() for p in pymupdf.open(out_path(res, i)))


def test_merge_order(client):
    res = run(client, "pdf.merge", ["other.pdf", "doc.pdf"])
    assert pages(res) == 7
    d = pymupdf.open(out_path(res))
    assert "other.pdf page 1" in d[0].get_text() and "doc.pdf page 1" in d[2].get_text()


def test_split_ranges_zip(client):
    res = run(client, "pdf.split", ["doc.pdf"], {"mode": "ranges", "ranges": "1-2,3,4-5"})
    with zipfile.ZipFile(out_path(res)) as z:
        assert len(z.namelist()) == 3


def test_split_every(client):
    res = run(client, "pdf.split", ["doc.pdf"], {"mode": "every", "every": 2})
    assert res["data"]["parts"] == 3


def test_organize_reorder_rotate_blank(client):
    res = run(client, "pdf.organize", ["doc.pdf"], {"pages": [{"page": 5}, {"page": 1, "rotate": 90}, {"blank": True}]})
    d = pymupdf.open(out_path(res))
    assert d.page_count == 3 and "page 5" in d[0].get_text() and d[1].rotation == 90 and not d[2].get_text().strip()


def test_remove_extract_rotate_duplicate_insert(client):
    assert pages(run(client, "pdf.remove_pages", ["doc.pdf"], {"pages": "2-3"})) == 3
    res = run(client, "pdf.extract_pages", ["doc.pdf"], {"pages": "4,2"})
    assert pages(res) == 2 and "page 4" in pymupdf.open(out_path(res))[0].get_text()
    res = run(client, "pdf.rotate", ["doc.pdf"], {"angle": 180, "pages": "1"})
    assert pymupdf.open(out_path(res))[0].rotation == 180
    assert pages(run(client, "pdf.duplicate_pages", ["doc.pdf"], {"pages": "1"})) == 6
    assert pages(run(client, "pdf.insert_blank", ["doc.pdf"], {"after": 0, "count": 2})) == 7
    res = run(client, "pdf.insert_pdf", ["doc.pdf", "other.pdf"], {"after": 1})
    assert pages(res) == 7 and "other.pdf page 1" in pymupdf.open(out_path(res))[1].get_text()


def test_remove_all_pages_refused(client):
    assert run(client, "pdf.remove_pages", ["doc.pdf"], {"pages": "1-5"}, expect_ok=False)["error"]["code"] == "invalid_input"


def test_invalid_range(client):
    r = run(client, "pdf.extract_pages", ["doc.pdf"], {"pages": "9"}, expect_ok=False)
    assert "do not exist" in r["error"]["message"]


def test_crop_preserves_mediabox(client):
    res = run(client, "pdf.crop", ["doc.pdf"], {"top": 50, "left": 20})
    with pikepdf.open(out_path(res)) as p:
        mb = [float(x) for x in p.pages[0].mediabox]
        assert [float(x) for x in p.pages[0].cropbox] == [mb[0] + 20, mb[1], mb[2], mb[3] - 50]
        assert mb == [0, 0, 595, 842]  # content not destroyed


def test_overlays(client):
    assert "Page 3 of 5" in text(run(client, "pdf.page_numbers", ["doc.pdf"], {"format": "Page {n} of {total}"}))
    assert "ACME CONFIDENTIAL" in text(run(client, "pdf.header_footer", ["doc.pdf"], {"header": "ACME CONFIDENTIAL"}))
    assert "DRAFT" in text(run(client, "pdf.watermark", ["doc.pdf"], {"text": "DRAFT"}))
    assert "PAID" in text(run(client, "pdf.stamp", ["doc.pdf"], {"text": "paid"}))
    run(client, "pdf.watermark", ["doc.pdf", "logo.png"])
    run(client, "pdf.background", ["doc.pdf"], {"color": "#fef3c7"})
    assert "Hello overlay" in text(run(client, "pdf.add_text", ["doc.pdf"], {"items": [{"page": 1, "x": 100, "y": 300, "text": "Hello overlay"}]}))


def test_annotations(client):
    res = run(client, "pdf.annotate", ["doc.pdf", "logo.png"], {"items": [
        {"type": "highlight", "page": 1, "search": "Invoice total"},
        {"type": "note", "page": 1, "point": [300, 300], "text": "Check this"},
        {"type": "arrow", "page": 1, "from": [100, 400], "to": [200, 450], "color": "#ef4444"},
        {"type": "ink", "page": 1, "strokes": [[[100, 500], [120, 520], [140, 505]]]},
        {"type": "rect", "page": 2, "rect": [100, 100, 200, 200]},
        {"type": "signature", "page": 2, "rect": [300, 600, 450, 680]}]})
    d = pymupdf.open(out_path(res))
    kinds = {a.type[1] for a in d[0].annots()}
    assert {"Highlight", "Text", "Line", "Ink"} <= kinds


def test_edit_existing_text_removes_original(client):
    res = run(client, "pdf.edit_text", ["doc.pdf"], {"replacements": [{"find": "$1,250.00", "replace": "$9,999.00"}]})
    t = text(res)
    assert "$9,999.00" in t and "$1,250.00" not in t
    assert res["data"]["replacements"][0]["occurrences"] == 5


def test_forms_create_fill_flatten(client):
    res = run(client, "pdf.create_form", ["doc.pdf"], {"fields": [{"page": 1, "name": "full_name", "type": "text", "rect": [72, 200, 300, 220]},
                                                                {"page": 1, "name": "agree", "type": "checkbox", "rect": [72, 230, 86, 244]}]})
    form = stage(res, name="form.pdf")
    listed = run(client, "pdf.form_fields", [form])["data"]["fields"]
    assert {f["name"] for f in listed} == {"full_name", "agree"}
    filled = run(client, "pdf.form_fields", [form], {"values": {"full_name": "Ada Lovelace", "agree": True}})
    d = pymupdf.open(out_path(filled))
    assert {w.field_name: w.field_value for w in d[0].widgets()}["full_name"] == "Ada Lovelace"
    flat = run(client, "pdf.flatten", [stage(filled)])
    d = pymupdf.open(out_path(flat))
    assert not list(d[0].widgets()) and "Ada Lovelace" in d[0].get_text()


def test_repair_damaged(client):
    data = (FIX / "doc.pdf").read_bytes()
    i = data.rfind(b"xref")
    (FIX / "broken.pdf").write_bytes(data[:i] + b"garbage")
    res = run(client, "pdf.repair", ["broken.pdf"])
    assert pages(res) == 5


def test_compress_never_larger(client):
    from PIL import Image
    import io
    doc = pymupdf.open()
    for _ in range(2):
        p = doc.new_page()
        buf = io.BytesIO()
        Image.effect_noise((1600, 1600), 60).convert("RGB").save(buf, "PNG")
        p.insert_image(p.rect, stream=buf.getvalue())
    doc.save(FIX / "heavy.pdf")
    res = run(client, "pdf.compress", ["heavy.pdf"], {"level": "high"})
    d = res["data"]
    assert d["improved"] and d["optimized_size"] < d["original_size"] and out_path(res).stat().st_size == d["optimized_size"]
    assert pages(res) == 2
    # already-small file: original kept, never larger
    res = run(client, "pdf.compress", ["other.pdf"], {"level": "low"})
    assert out_path(res).stat().st_size <= (FIX / "other.pdf").stat().st_size


def test_linearize_and_analyze(client):
    assert run(client, "pdf.linearize", ["doc.pdf"])["data"]["linearized"]
    a = run(client, "pdf.analyze", ["heavy.pdf"])["data"]
    assert a["images"]["count"] == 2 and a["images"]["bytes"] > 0


def test_protect_and_unlock(client):
    res = run(client, "pdf.protect", ["doc.pdf"], {"user_password": "s3cret!", "permissions": {"print": True, "copy": False}})
    locked = stage(res, name="locked.pdf")
    with pikepdf.open(FIX / locked, password="s3cret!") as p:
        assert p.is_encrypted and p.encryption.bits == 256 and not p.allow.extract
    assert run(client, "pdf.rotate", [locked], expect_ok=False)["error"]["code"] == "password_required"
    assert run(client, "pdf.unlock", [locked], expect_ok=False)["error"]["code"] == "password_required"
    assert run(client, "pdf.unlock", [locked], {"password": "wrong"}, expect_ok=False)["error"]["code"] == "password_required"
    un = run(client, "pdf.unlock", [locked], {"password": "s3cret!"})
    with pikepdf.open(out_path(un)) as p:
        assert not p.is_encrypted
    insp = run(client, "pdf.security_inspect", [locked], {"password": "s3cret!"})["data"]
    assert insp["encrypted"] and insp["permissions"]["extract"] is False


def test_security_inspect_detects_js(client):
    with pikepdf.open(FIX / "doc.pdf") as p:
        p.Root.OpenAction = pikepdf.Dictionary(S=pikepdf.Name.JavaScript, JS=pikepdf.String("app.alert(1)"))
        p.save(FIX / "js.pdf")
    d = run(client, "pdf.security_inspect", ["js.pdf"])["data"]
    assert d["javascript_objects"] >= 1 and d["has_open_action"] and "Contains JavaScript" in d["risk_indicators"]


def test_redaction_is_unrecoverable(client):
    res = run(client, "pdf.redact", ["doc.pdf"], {"patterns": ["email", "phone"], "terms": ["Invoice total"]})
    assert res["data"]["verified_unrecoverable"]
    raw = out_path(res).read_bytes()
    t = text(res)
    assert "john.smith@example.com" not in t and "Invoice total" not in t and "803 123 4567" not in t
    assert b"john.smith" not in raw
    # metadata scrubbed as well
    assert not pymupdf.open(out_path(res)).metadata.get("author")


def test_region_redaction(client):
    res = run(client, "pdf.redact", ["doc.pdf"], {"regions": [{"page": 1, "rect": [60, 50, 400, 80]}]})
    assert "doc.pdf page 1" not in pymupdf.open(out_path(res))[0].get_text()


def test_info_thumbnails_compare(client):
    info = run(client, "pdf.info", ["doc.pdf"])["data"]
    assert info["pages"] == 5 and not info["is_scanned_likely"]
    th = run(client, "pdf.thumbnails", ["doc.pdf"], {"width": 120})
    assert len(th["outputs"]) == 5 and all(o["mime"] == "image/png" for o in th["outputs"])
    edited = stage(run(client, "pdf.edit_text", ["doc.pdf"], {"replacements": [{"find": "Invoice", "replace": "Receipt"}]}))
    cmp_ = run(client, "pdf.compare", ["doc.pdf", edited])["data"]
    assert not cmp_["identical_text"] and cmp_["total_changed_lines"] > 0
    assert run(client, "pdf.compare", ["doc.pdf", "doc.pdf"])["data"]["identical_text"]


def test_signatures_electronic_and_digital(client):
    e = run(client, "pdf.sign_electronic", ["doc.pdf"], {"signer_name": "Ada Lovelace"})
    assert "Electronically signed by Ada Lovelace" in text(e) and e["data"]["type"] == "electronic"
    v = run(client, "pdf.verify_signatures", [stage(e)])["data"]
    assert v["signed"] is False  # an image is not a digital signature
    d = run(client, "pdf.sign_digital", ["doc.pdf", "signer.p12"], {"certificate_password": "secret", "reason": "Approved"})
    assert d["data"]["self_signed"] and "Test Signer" in d["data"]["signer_subject"]
    signed = stage(d, name="signed.pdf")
    v = run(client, "pdf.verify_signatures", [signed])["data"]
    s = v["signatures"][0]
    assert v["signed"] and s["intact"] and s["valid"] and s["trusted"] is False
    # tamper: modify a byte inside the signed range -> integrity must fail
    raw = bytearray((FIX / signed).read_bytes())
    pos = raw.find(b"doc.pdf page 1")
    if pos < 0:  # content stream compressed; flip a byte early in the file body
        pos = 200
    raw[pos] = raw[pos] ^ 0x01
    (FIX / "tampered.pdf").write_bytes(bytes(raw))
    v2 = run(client, "pdf.verify_signatures", ["tampered.pdf"])["data"]
    assert not v2["all_intact"]
    bad = run(client, "pdf.sign_digital", ["doc.pdf", "signer.p12"], {"certificate_password": "nope"}, expect_ok=False)
    assert bad["error"]["code"] == "invalid_input"
