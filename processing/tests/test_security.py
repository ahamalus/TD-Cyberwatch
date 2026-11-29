from conftest import run


def test_rejects_without_token(client):
    r = client.post("/v1/run", json={"operation": "forensics.hash", "inputs": [{"path": "fixtures/doc.pdf", "name": "a"}],
                                     "output_dir": "out/x"})
    assert r.status_code == 401


def test_wrong_token(client):
    r = client.post("/v1/run", headers={"Authorization": "Bearer nope"},
                    json={"operation": "forensics.hash", "inputs": [{"path": "fixtures/doc.pdf", "name": "a"}], "output_dir": "out/x"})
    assert r.status_code == 401


def test_path_traversal_blocked(client):
    for bad in ("../../etc/passwd", "/etc/passwd", "fixtures/../../etc/passwd"):
        r = run(client, "forensics.hash", [bad], expect_ok=False)
        assert r["error"]["code"] == "security_violation", r


def test_output_dir_traversal_blocked(client):
    r = client.post("/v1/run", headers={"Authorization": "Bearer test-token"},
                    json={"operation": "forensics.hash", "inputs": [{"path": "fixtures/doc.pdf", "name": "doc.pdf"}],
                          "output_dir": "../escape"})
    assert r.json()["error"]["code"] == "security_violation"


def test_disguised_executable_rejected(client):
    r = run(client, "pdf.merge", ["evil.pdf", "doc.pdf"], expect_ok=False)
    assert r["error"]["code"] == "unsupported_format"


def test_wrong_format_rejected(client):
    r = run(client, "pdf.rotate", ["photo.jpg"], expect_ok=False)
    assert r["error"]["code"] == "unsupported_format"


def test_unknown_operation(client):
    r = run(client, "nope.nothing", ["doc.pdf"], expect_ok=False)
    assert r["error"]["code"] == "unknown_operation"


def test_input_count_enforced(client):
    r = run(client, "pdf.merge", ["doc.pdf"], expect_ok=False)
    assert r["error"]["code"] == "invalid_input"


def test_decompression_bomb_guard(client, monkeypatch):
    from app.config import get_settings
    from PIL import Image
    from conftest import FIX
    Image.new("L", (4000, 4000)).save(FIX / "big.png")
    monkeypatch.setattr(get_settings(), "max_image_pixels", 1_000_000)
    r = run(client, "image.resize", ["big.png"], {"width": 100}, expect_ok=False)
    assert r["error"]["code"] == "security_violation"


def test_filename_sanitised():
    from app.storage import safe_name
    assert safe_name("../../etc/pa\x00ss wd;rm -rf.pdf") == "pass wd_rm -rf.pdf"
    assert safe_name("") == "file"


def test_health(client):
    h = client.get("/health").json()
    assert h["status"] == "ok" and h["engines"]["exiftool"] and h["operations"] > 90
