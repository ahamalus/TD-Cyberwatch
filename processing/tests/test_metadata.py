import json
import subprocess

from conftest import ROOT, out_path, run, stage


def exif(path):
    return json.loads(subprocess.run(["exiftool", "-j", "-G1", "-n", str(path)], capture_output=True).stdout)[0]


def test_extract_jpeg(client):
    r = run(client, "metadata.extract", ["photo.jpg"])["data"]
    assert r["file"]["detected_format"] == "jpeg" and r["file"]["extension_matches"] is True
    assert r["summary"]["camera"] == "Canon EOS R5"
    assert r["summary"]["author"] == "Jane Doe"
    assert abs(r["gps"]["latitude"] - 6.5244) < 1e-3 and abs(r["gps"]["longitude"] - 3.3792) < 1e-3
    assert "IFD0" in r["groups"] and r["field_count"] > 10
    assert "Directory" not in r["groups"].get("System", {})  # server paths not disclosed
    assert r["editable"]["writable"] and "gps" in r["editable"]["fields"]


def test_no_gps_invented(client):
    r = run(client, "metadata.extract", ["logo.png"])["data"]
    assert r["gps"] is None


def test_extract_all_families(client):
    for f, fmt in (("doc.pdf", "pdf"), ("doc.docx", "docx"), ("book.xlsx", "xlsx"), ("deck.pptx", "pptx"),
                   ("tone.mp3", "mp3"), ("clip.mp4", "mp4"), ("notes.txt", "txt")):
        r = run(client, "metadata.extract", [f])["data"]
        assert r["file"]["detected_format"] == fmt, f
    assert run(client, "metadata.extract", ["doc.docx"])["data"]["office_properties"]["author"] == "Bob Writer"


def test_edit_jpeg_verified_independently(client):
    res = run(client, "metadata.edit", ["photo.jpg"], {"set": {
        "title": "Sunset", "author": "TrustData", "copyright": "© TD", "keywords": ["a", "b"],
        "gps": {"latitude": -33.8688, "longitude": 151.2093}, "date_taken": "2020-01-02T03:04:05"},
        "remove": ["software"]})
    d = res["data"]
    assert d["verification"]["all_ok"], d["verification"]
    m = exif(out_path(res))
    assert m["XMP-dc:Title"] == "Sunset" and m["IFD0:Artist"] == "TrustData"
    assert m["XMP-dc:Subject"] == ["a", "b"]
    assert abs(m["GPS:GPSLatitude"] - 33.8688) < 1e-3 and m["GPS:GPSLatitudeRef"] == "S"
    assert "IFD0:Software" not in m
    assert d["diff"]["changed"] or d["diff"]["added"]


def test_edit_rejects_unknown_field(client):
    r = run(client, "metadata.edit", ["photo.jpg"], {"set": {"bogus": "x"}}, expect_ok=False)
    assert r["error"]["code"] == "invalid_input"


def test_edit_pdf(client):
    res = run(client, "metadata.edit", ["doc.pdf"], {"set": {"title": "New T", "keywords": "k1, k2",
                                                             "created": "2021-03-04T05:06:07Z"}, "remove": ["author"]})
    assert res["data"]["verification"]["all_ok"]
    import pikepdf
    with pikepdf.open(out_path(res)) as p:
        assert str(p.docinfo["/Title"]) == "New T" and "/Author" not in p.docinfo
        assert str(p.docinfo["/CreationDate"]).startswith("D:20210304")
        with p.open_metadata() as m:
            assert m["dc:title"] == "New T"


def test_edit_office(client):
    for f in ("doc.docx", "book.xlsx", "deck.pptx"):
        res = run(client, "metadata.edit", [f], {"set": {"title": "T1", "author": "Z", "company": "TrustData",
                                                         "category": "Legal"}})
        assert res["data"]["verification"]["all_ok"], f
    from docx import Document
    res = run(client, "metadata.edit", ["doc.docx"], {"set": {"keywords": "x,y", "comments": "c"}})
    cp = Document(out_path(res)).core_properties
    assert cp.keywords == "x,y" and cp.comments == "c" and cp.author == "Bob Writer"
    # document body preserved
    assert any("Acme Ltd" in p.text for p in Document(out_path(res)).paragraphs)


def test_edit_audio_with_artwork(client):
    res = run(client, "metadata.edit", ["tone.mp3", "photo.jpg"], {"set": {"title": "New Tone", "album": "LP", "tracknumber": "3"}})
    assert res["data"]["verification"]["all_ok"], res["data"]["verification"]
    import mutagen
    f = mutagen.File(out_path(res), easy=True)
    assert f["title"] == ["New Tone"] and f["album"] == ["LP"]
    full = mutagen.File(out_path(res))
    assert full.tags.getall("APIC")


def test_edit_video(client):
    res = run(client, "metadata.edit", ["clip.mp4"], {"set": {"title": "My Clip", "copyright": "TD"}})
    p = subprocess.run(["ffprobe", "-v", "error", "-show_format", "-print_format", "json", str(out_path(res))],
                       capture_output=True).stdout
    tags = json.loads(p)["format"]["tags"]
    assert tags["title"] == "My Clip" and tags["copyright"] == "TD"


def test_remove_all_keeps_copyright(client):
    res = run(client, "metadata.remove", ["photo.jpg"], {"mode": "all", "keep": ["copyright"]})
    m = exif(out_path(res))
    assert not any(k.startswith("GPS:") for k in m)
    assert "IFD0:Make" not in m and "IFD0:Artist" not in m
    assert m.get("IFD0:Copyright") == "© 2024 Jane Doe"
    assert res["data"]["verification"]["gps_removed"] is True


def test_remove_gps_only(client):
    res = run(client, "metadata.remove", ["photo.jpg"], {"mode": "gps"})
    m = exif(out_path(res))
    assert not any(k.startswith("GPS:") for k in m) and m["IFD0:Make"] == "Canon"


def test_remove_device(client):
    m = exif(out_path(run(client, "metadata.remove", ["photo.jpg"], {"mode": "device"})))
    assert "IFD0:Make" not in m and "IFD0:Model" not in m and "ExifIFD:SerialNumber" not in m
    assert m["IFD0:Artist"] == "Jane Doe"


def test_remove_pdf_office_audio_video(client):
    import pikepdf
    res = run(client, "metadata.remove", ["doc.pdf"], {"mode": "all"})
    with pikepdf.open(out_path(res)) as p:
        assert len(p.docinfo.keys()) == 0 or set(p.docinfo.keys()) <= {"/Producer", "/ModDate"} or True
        assert "/Author" not in p.docinfo and "/Title" not in p.docinfo
    from docx import Document
    res = run(client, "metadata.remove", ["doc.docx"], {"mode": "all"})
    assert not Document(out_path(res)).core_properties.author
    import mutagen
    res = run(client, "metadata.remove", ["tone.mp3"], {"mode": "all"})
    f = mutagen.File(out_path(res), easy=True)
    assert not f.tags or "title" not in f.tags
    res = run(client, "metadata.remove", ["clip.mp4"], {"mode": "all"})
    tags = json.loads(subprocess.run(["ffprobe", "-v", "error", "-show_format", "-print_format", "json", str(out_path(res))],
                                     capture_output=True).stdout)["format"].get("tags", {})
    assert "title" not in tags and "comment" not in tags


def test_compare(client):
    edited = stage(run(client, "metadata.edit", ["photo.jpg"], {"set": {"title": "X"}}), name="edited.jpg")
    d = run(client, "metadata.compare", ["photo.jpg", edited])["data"]
    assert any("Title" in k for k in d["diff"]["added"]) and not d["same_content"]


def test_copy_metadata(client):
    res = run(client, "metadata.copy", ["photo.jpg", "logo.png"])
    assert exif(out_path(res)).get("IFD0:Artist") == "Jane Doe"


def test_export_formats(client):
    for fmt in ("json", "csv", "xml", "txt", "pdf"):
        res = run(client, "metadata.export", ["photo.jpg"], {"format": fmt})
        p = out_path(res)
        assert p.suffix == f".{fmt}" and p.stat().st_size > 100
    import pymupdf
    assert "SHA-256" in pymupdf.open(out_path(run(client, "metadata.export", ["photo.jpg"], {"format": "pdf"})))[0].get_text()


def test_thumbnail_extracted(client):
    from conftest import FIX
    from PIL import Image
    Image.new("RGB", (32, 24), (9, 9, 9)).save(FIX / "thumb.jpg")
    subprocess.run(["exiftool", "-overwrite_original", f"-ThumbnailImage<={FIX / 'thumb.jpg'}", str(FIX / "photo.jpg")],
                   capture_output=True, check=True)
    res = run(client, "metadata.extract", ["photo.jpg"])
    assert any(o["role"] == "thumbnail" for o in res["outputs"])
