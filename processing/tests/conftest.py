"""Real-file fixtures generated with real engines; every test re-reads outputs independently."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import uuid
from pathlib import Path

import pytest

ROOT = Path(os.environ.setdefault("MS_STORAGE_ROOT", "/tmp/ms-test-storage"))
os.environ.setdefault("MS_INTERNAL_TOKEN", "test-token")
os.environ.setdefault("MS_AI_PROVIDER", "none")

from fastapi.testclient import TestClient  # noqa: E402

from app.config import get_settings  # noqa: E402
from app.main import app  # noqa: E402

get_settings.cache_clear()
FIX = ROOT / "fixtures"


@pytest.fixture(scope="session")
def client():
    return TestClient(app)


@pytest.fixture(scope="session", autouse=True)
def fixtures():
    if ROOT.exists():
        shutil.rmtree(ROOT)
    FIX.mkdir(parents=True)
    _make_fixtures()
    yield
    shutil.rmtree(ROOT, ignore_errors=True)


def _make_fixtures():
    import pymupdf
    from PIL import Image, ImageDraw
    # JPEG with EXIF + GPS + IPTC
    im = Image.new("RGB", (640, 480), (30, 80, 160))
    d = ImageDraw.Draw(im)
    d.rectangle((200, 150, 440, 330), fill=(240, 200, 40))
    im.save(FIX / "photo.jpg", quality=92)
    subprocess.run(["exiftool", "-overwrite_original", "-Make=Canon", "-Model=EOS R5", "-Artist=Jane Doe",
                    "-Copyright=© 2024 Jane Doe", "-Software=Adobe Photoshop 25.0", "-DateTimeOriginal=2024:05:01 10:30:00",
                    "-GPSLatitude=6.5244", "-GPSLatitudeRef=N", "-GPSLongitude=3.3792", "-GPSLongitudeRef=E",
                    "-GPSAltitude=41", "-SerialNumber=SN123456", "-IPTC:Keywords=lagos", str(FIX / "photo.jpg")], check=True,
                   capture_output=True)
    # plain-background PNG for bg removal
    im2 = Image.new("RGB", (200, 200), (255, 255, 255))
    ImageDraw.Draw(im2).ellipse((50, 50, 150, 150), fill=(200, 30, 30))
    im2.save(FIX / "logo.png")
    # PDFs
    for name, pages in (("doc.pdf", 5), ("other.pdf", 2)):
        doc = pymupdf.open()
        for i in range(pages):
            p = doc.new_page()
            p.insert_text((72, 72), f"{name} page {i + 1}", fontsize=18)
            p.insert_text((72, 120), "Contact: john.smith@example.com  Phone: +234 803 123 4567", fontsize=11)
            p.insert_text((72, 140), "Invoice total: $1,250.00 due 15/06/2024", fontsize=11)
        doc.set_metadata({"title": "Original Title", "author": "Alice Author", "creator": "Writer", "producer": "TestGen"})
        doc.save(FIX / name)
    # table PDF
    doc = pymupdf.open()
    p = doc.new_page()
    x0, y0, cw, rh = 72, 100, 120, 24
    rows = [["Item", "Qty", "Price"], ["Apples", "3", "1.50"], ["Pears", "5", "2.25"], ["Plums", "7", "3.00"]]
    for r, row in enumerate(rows):
        for c, val in enumerate(row):
            rect = pymupdf.Rect(x0 + c * cw, y0 + r * rh, x0 + (c + 1) * cw, y0 + (r + 1) * rh)
            p.draw_rect(rect, color=(0, 0, 0), width=1)
            p.insert_text((rect.x0 + 4, rect.y1 - 7), val, fontsize=11)
    p.insert_text((72, 60), "Quarterly Report", fontsize=24)
    doc.save(FIX / "table.pdf")
    # Office
    from docx import Document
    dd = Document()
    dd.add_heading("Agreement", 1)
    dd.add_paragraph("This agreement is made between Acme Ltd and Beta plc.")
    t = dd.add_table(rows=2, cols=2)
    t.cell(0, 0).text, t.cell(0, 1).text, t.cell(1, 0).text, t.cell(1, 1).text = "A", "B", "1", "2"
    dd.core_properties.author = "Bob Writer"
    dd.core_properties.title = "Draft"
    dd.save(FIX / "doc.docx")
    from openpyxl import Workbook
    wb = Workbook()
    wb.active.title = "Data"
    wb.active.append(["name", "value"])
    wb.active.append(["x", 1])
    hid = wb.create_sheet("Secret")
    hid.sheet_state = "hidden"
    hid["A1"] = "hidden"
    wb.properties.creator = "Carol"
    wb.save(FIX / "book.xlsx")
    from pptx import Presentation
    prs = Presentation()
    for i in range(3):
        s = prs.slides.add_slide(prs.slide_layouts[1])
        s.shapes.title.text = f"Slide {i + 1}"
    prs.slides[1]._element.set("show", "0")
    prs.save(FIX / "deck.pptx")
    # Media
    subprocess.run(["ffmpeg", "-nostdin", "-loglevel", "error", "-y", "-f", "lavfi", "-i", "sine=frequency=440:duration=2",
                    "-metadata", "title=Tone", "-metadata", "artist=Synth", "-c:a", "libmp3lame", str(FIX / "tone.mp3")], check=True)
    subprocess.run(["ffmpeg", "-nostdin", "-loglevel", "error", "-y", "-f", "lavfi", "-i", "testsrc=duration=2:size=320x240:rate=25",
                    "-f", "lavfi", "-i", "sine=frequency=220:duration=2", "-shortest", "-c:v", "libx264", "-pix_fmt", "yuv420p",
                    "-c:a", "aac", "-metadata", "title=Clip", "-metadata", "comment=secret location",
                    str(FIX / "clip.mp4")], check=True)
    (FIX / "notes.txt").write_text("Hello MetaStudio\nLine two\n")
    (FIX / "evil.pdf").write_bytes(b"MZ\x90\x00 not really a pdf")
    # self-signed PKCS#12 for digital signatures
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", str(FIX / "k.pem"), "-out", str(FIX / "c.pem"),
                    "-days", "30", "-nodes", "-subj", "/CN=Test Signer/O=TrustData"], check=True, capture_output=True)
    subprocess.run(["openssl", "pkcs12", "-export", "-inkey", str(FIX / "k.pem"), "-in", str(FIX / "c.pem"),
                    "-out", str(FIX / "signer.p12"), "-passout", "pass:secret"], check=True, capture_output=True)


def run(client, operation, files, params=None, expect_ok=True):
    out = f"out/{uuid.uuid4().hex}"
    body = {"operation": operation, "inputs": [{"path": f"fixtures/{f}" if "/" not in f else f, "name": f.split("/")[-1]} for f in files],
            "params": params or {}, "output_dir": out}
    r = client.post("/v1/run", json=body, headers={"Authorization": "Bearer test-token"})
    data = r.json()
    if expect_ok:
        assert r.status_code == 200 and data.get("ok"), json.dumps(data)[:2000]
    return data


def out_path(res, i=0) -> Path:
    return ROOT / res["outputs"][i]["path"]


def stage(res, i=0, name=None) -> str:
    """Copy an output back into fixtures so it can be used as the input of a later operation."""
    src = out_path(res, i)
    dst = FIX / (name or f"{uuid.uuid4().hex[:8]}-{src.name}")
    shutil.copyfile(src, dst)
    return dst.name
