"""Content-based file type detection. Extensions and client MIME types are never trusted."""
from __future__ import annotations

import zipfile
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Detected:
    format: str       # canonical short format id, e.g. "pdf", "jpeg", "docx"
    mime: str
    family: str       # image | pdf | office | audio | video | text | archive | other


_SIGS: list[tuple[int, bytes, str, str, str]] = [
    (0, b"%PDF-", "pdf", "application/pdf", "pdf"),
    (0, b"\xff\xd8\xff", "jpeg", "image/jpeg", "image"),
    (0, b"\x89PNG\r\n\x1a\n", "png", "image/png", "image"),
    (0, b"GIF87a", "gif", "image/gif", "image"),
    (0, b"GIF89a", "gif", "image/gif", "image"),
    (0, b"II*\x00", "tiff", "image/tiff", "image"),
    (0, b"MM\x00*", "tiff", "image/tiff", "image"),
    (0, b"BM", "bmp", "image/bmp", "image"),
    (0, b"ID3", "mp3", "audio/mpeg", "audio"),
    (0, b"fLaC", "flac", "audio/flac", "audio"),
    (0, b"OggS", "ogg", "audio/ogg", "audio"),
    (0, b"\x1aE\xdf\xa3", "mkv", "video/x-matroska", "video"),
    (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole", "application/x-ole-storage", "office"),
    (0, b"\x1f\x8b", "gzip", "application/gzip", "archive"),
    (0, b"7z\xbc\xaf\x27\x1c", "7z", "application/x-7z-compressed", "archive"),
    (0, b"Rar!", "rar", "application/vnd.rar", "archive"),
    (0, b"MZ", "exe", "application/x-msdownload", "executable"),
    (0, b"\x7fELF", "elf", "application/x-executable", "executable"),
]

_OOXML = {
    "word/": ("docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
    "xl/": ("xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
    "ppt/": ("pptx", "application/vnd.openxmlformats-officedocument.presentationml.presentation"),
}

_FTYP_BRANDS = {
    b"heic": ("heic", "image/heic", "image"), b"heix": ("heic", "image/heic", "image"),
    b"mif1": ("heif", "image/heif", "image"), b"avif": ("avif", "image/avif", "image"),
    b"qt  ": ("mov", "video/quicktime", "video"),
    b"M4A ": ("m4a", "audio/mp4", "audio"), b"M4B ": ("m4a", "audio/mp4", "audio"),
}

EXTENSIONS = {
    "jpeg": {"jpg", "jpeg", "jpe", "jfif"}, "png": {"png"}, "gif": {"gif"}, "tiff": {"tif", "tiff"},
    "webp": {"webp"}, "bmp": {"bmp"}, "heic": {"heic", "heif"}, "heif": {"heif", "heic"}, "avif": {"avif"},
    "pdf": {"pdf"}, "docx": {"docx", "docm"}, "xlsx": {"xlsx", "xlsm"}, "pptx": {"pptx", "pptm"},
    "epub": {"epub"}, "zip": {"zip"}, "mp3": {"mp3"}, "wav": {"wav"}, "flac": {"flac"}, "ogg": {"ogg", "oga"},
    "m4a": {"m4a", "aac", "m4b"}, "aac": {"aac"}, "mp4": {"mp4", "m4v"}, "mov": {"mov", "qt"}, "avi": {"avi"},
    "mkv": {"mkv", "webm"}, "txt": {"txt", "text", "log", "md", "csv"}, "html": {"html", "htm"},
    "ole": {"doc", "xls", "ppt", "msg"}, "svg": {"svg"}, "xml": {"xml"}, "json": {"json"},
}


def detect(path: Path) -> Detected:
    with open(path, "rb") as fh:
        head = fh.read(4096)
    if not head:
        return Detected("empty", "application/x-empty", "other")

    if head[:4] == b"RIFF" and len(head) >= 12:
        kind = head[8:12]
        if kind == b"WEBP":
            return Detected("webp", "image/webp", "image")
        if kind == b"WAVE":
            return Detected("wav", "audio/wav", "audio")
        if kind == b"AVI ":
            return Detected("avi", "video/x-msvideo", "video")
    if head[4:8] == b"ftyp":
        brand = head[8:12]
        if brand in _FTYP_BRANDS:
            return Detected(*_FTYP_BRANDS[brand])
        return Detected("mp4", "video/mp4", "video")
    if head[:2] == b"\xff\xfb" or head[:2] == b"\xff\xf3" or head[:2] == b"\xff\xf2":
        return Detected("mp3", "audio/mpeg", "audio")
    if head[:2] in (b"\xff\xf1", b"\xff\xf9"):
        return Detected("aac", "audio/aac", "audio")

    if head[:4] == b"PK\x03\x04":
        return _detect_zip(path)

    # %PDF may legally appear within the first 1024 bytes
    if b"%PDF-" in head[:1024]:
        return Detected("pdf", "application/pdf", "pdf")
    for offset, sig, fmt, mime, fam in _SIGS:
        if head[offset:offset + len(sig)] == sig:
            return Detected(fmt, mime, fam)

    return _detect_text(head)


def _detect_zip(path: Path) -> Detected:
    try:
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
            if "mimetype" in names:
                mt = zf.read("mimetype")[:100].decode("ascii", "ignore").strip()
                if mt == "application/epub+zip":
                    return Detected("epub", mt, "office")
                if mt.startswith("application/vnd.oasis.opendocument"):
                    return Detected("odf", mt, "office")
            if "[Content_Types].xml" in names:
                for prefix, (fmt, mime) in _OOXML.items():
                    if any(n.startswith(prefix) for n in names):
                        return Detected(fmt, mime, "office")
    except zipfile.BadZipFile:
        pass
    return Detected("zip", "application/zip", "archive")


def _detect_text(head: bytes) -> Detected:
    try:
        text = head.decode("utf-8")
    except UnicodeDecodeError:
        # Allow truncated multibyte at the boundary
        try:
            text = head[:-3].decode("utf-8")
        except UnicodeDecodeError:
            return Detected("binary", "application/octet-stream", "other")
    if "\x00" in text:
        return Detected("binary", "application/octet-stream", "other")
    low = text.lstrip().lower()
    if low.startswith("<!doctype html") or low.startswith("<html"):
        return Detected("html", "text/html", "text")
    if low.startswith("<svg") or ("<svg" in low[:500] and low.startswith("<?xml")):
        return Detected("svg", "image/svg+xml", "image")
    if low.startswith("<?xml"):
        return Detected("xml", "application/xml", "text")
    if low.startswith("{") or low.startswith("["):
        return Detected("json", "application/json", "text")
    return Detected("txt", "text/plain", "text")


def extension_matches(fmt: str, filename: str) -> bool | None:
    """True/False when we know the expected extensions for the detected format, None otherwise."""
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    expected = EXTENSIONS.get(fmt)
    if expected is None:
        return None
    return ext in expected
