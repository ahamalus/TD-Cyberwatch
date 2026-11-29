import json
import subprocess
import zipfile

from PIL import Image

from conftest import FIX, out_path, run


def test_compress_resize_crop_rotate_convert(client):
    big = Image.effect_noise((1200, 900), 40).convert("RGB")
    big.save(FIX / "big.jpg", quality=100)
    r = run(client, "image.compress", ["big.jpg"], {"quality": 60})["data"]["files"][0]
    assert r["size"] < r["original_size"]
    res = run(client, "image.resize", ["photo.jpg"], {"width": 320})
    assert Image.open(out_path(res)).size == (320, 240)
    res = run(client, "image.resize", ["photo.jpg"], {"percent": 50})
    assert Image.open(out_path(res)).size == (320, 240)
    res = run(client, "image.crop", ["photo.jpg"], {"x": 10, "y": 10, "width": 100, "height": 50})
    assert Image.open(out_path(res)).size == (100, 50)
    assert run(client, "image.crop", ["photo.jpg"], {"x": 600, "width": 100}, expect_ok=False)["error"]["code"] == "invalid_input"
    res = run(client, "image.rotate", ["photo.jpg"], {"angle": 90})
    assert Image.open(out_path(res)).size == (480, 640)
    for fmt, pil in (("webp", "WEBP"), ("png", "PNG"), ("tiff", "TIFF"), ("gif", "GIF"), ("bmp", "BMP")):
        res = run(client, "image.convert", ["photo.jpg"], {"format": fmt})
        assert Image.open(out_path(res)).format == pil
    res = run(client, "image.convert", ["logo.png"], {"format": "pdf"})
    assert res["outputs"][0]["mime"] == "application/pdf"


def test_conversion_strips_metadata_by_default(client):
    res = run(client, "image.resize", ["photo.jpg"], {"width": 100})
    tags = json.loads(subprocess.run(["exiftool", "-j", "-G1", str(out_path(res))], capture_output=True).stdout)[0]
    assert not any(k.startswith("GPS:") for k in tags)


def test_watermark_thumbnail_enhance(client):
    for pos in ("tiled", "bottom-right"):
        res = run(client, "image.watermark", ["photo.jpg"], {"text": "TD", "position": pos})
        assert Image.open(out_path(res)).size == (640, 480)
    res = run(client, "image.thumbnail", ["photo.jpg"], {"size": 128})
    assert Image.open(out_path(res)).size == (128, 128)
    run(client, "image.enhance", ["photo.jpg"], {"contrast": 1.2, "sharpness": 1.5})


def test_background_removal_solid(client):
    res = run(client, "image.remove_background", ["logo.png"], {"method": "solid"})
    im = Image.open(out_path(res))
    assert im.mode == "RGBA" and im.getpixel((2, 2))[3] == 0 and im.getpixel((100, 100))[3] == 255


def test_analyze_and_compare(client):
    a = run(client, "image.analyze", ["photo.jpg"])["data"]
    assert a["width"] == 640 and a["dominant_colors"] and 0 <= a["quality"]["score"] <= 100
    c = run(client, "image.compare", ["photo.jpg", "photo.jpg"])["data"]
    assert c["identical"]
    c = run(client, "image.compare", ["photo.jpg", "logo.png"])["data"]
    assert not c["identical"] and not c["same_dimensions"]


def test_batch_images(client):
    res = run(client, "image.convert", ["photo.jpg", "logo.png"], {"format": "webp"})
    assert len(res["outputs"]) == 2


def test_media_inspect(client):
    s = run(client, "media.inspect", ["clip.mp4"])["data"]["summary"]
    assert s["resolution"] == "320×240" and abs(s["frame_rate"] - 25) < 0.1 and 1.5 < s["duration_seconds"] < 2.5
    assert {x["type"] for x in s["streams"]} == {"video", "audio"}
    a = run(client, "media.inspect", ["tone.mp3"])["data"]["summary"]
    assert a["streams"][0]["codec"] == "mp3"


def test_media_operations(client):
    res = run(client, "media.extract_audio", ["clip.mp4"], {"format": "wav"})
    assert res["outputs"][0]["format"] == "wav"
    res = run(client, "media.convert_audio", ["tone.mp3"], {"format": "flac"})
    assert res["outputs"][0]["format"] == "flac"
    res = run(client, "media.convert_video", ["clip.mp4"], {"format": "webm"})
    assert res["outputs"][0]["format"] == "mkv"  # WebM is a Matroska container
    res = run(client, "media.convert_video", ["clip.mp4"], {"format": "gif", "width": 160})
    assert res["outputs"][0]["format"] == "gif"
    res = run(client, "media.extract_frames", ["clip.mp4"], {"interval": 0.5})
    with zipfile.ZipFile(out_path(res)) as z:
        assert len(z.namelist()) >= 4
    res = run(client, "media.thumbnail", ["clip.mp4"])
    assert res["outputs"][0]["format"] == "jpeg"
    res = run(client, "media.extract_streams", ["clip.mp4"])
    with zipfile.ZipFile(out_path(res)) as z:
        assert len(z.namelist()) == 2
    c = run(client, "media.compress_video", ["clip.mp4"], {"level": "high"})["data"]
    assert c["optimized_size"] <= c["original_size"]
    cmp_ = run(client, "media.compare", ["clip.mp4", "tone.mp3"])["data"]
    assert "resolution" in cmp_["differences"]


def test_artwork_roundtrip(client):
    from conftest import stage
    with_art = stage(run(client, "metadata.edit", ["tone.mp3", "photo.jpg"], {"set": {"title": "x"}}), name="art.mp3")
    res = run(client, "media.extract_artwork", [with_art])
    assert res["outputs"][0]["format"] == "jpeg"
    assert run(client, "media.extract_artwork", ["tone.mp3"], expect_ok=False)["error"]["code"] == "invalid_input"
