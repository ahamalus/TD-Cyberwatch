"""Metadata Intelligence: extract, edit, remove, compare, GPS, export.

Engines: ExifTool (images, PDF, media read; image + QuickTime write), pikepdf (PDF write),
OOXML writer (docx/xlsx/pptx), mutagen (audio tags + artwork), FFmpeg (video container tags).
"""
from __future__ import annotations

import csv
import json
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape

from ..detect import detect, extension_matches
from ..errors import InvalidInput, ProcessingError, UnsupportedFormat
from ..registry import op
from ..runner import run, which
from ..storage import Context, sha256_of
from . import ooxml

IMAGE_FORMATS = {"jpeg", "png", "tiff", "webp", "heic", "heif", "gif", "avif"}
AUDIO_FORMATS = {"mp3", "flac", "ogg", "m4a", "wav", "aac"}
VIDEO_FORMATS = {"mp4", "mov", "mkv", "avi"}
OFFICE_FORMATS = {"docx", "xlsx", "pptx"}

# Groups that describe the file system rather than the file content (not removable / not "metadata" per se)
SYSTEM_GROUPS = {"System", "File", "ExifTool"}

# ---------------------------------------------------------------- editable field schemas
# type: text | textarea | datetime | number | list | gps
IMAGE_FIELDS = {
    "title": {"label": "Title", "type": "text", "tags": ["XMP-dc:Title", "IPTC:ObjectName"]},
    "description": {"label": "Description", "type": "textarea",
                    "tags": ["EXIF:ImageDescription", "XMP-dc:Description", "IPTC:Caption-Abstract"]},
    "author": {"label": "Author / Artist", "type": "text", "tags": ["EXIF:Artist", "XMP-dc:Creator", "IPTC:By-line"]},
    "copyright": {"label": "Copyright", "type": "text",
                  "tags": ["EXIF:Copyright", "XMP-dc:Rights", "IPTC:CopyrightNotice"]},
    "keywords": {"label": "Keywords", "type": "list", "tags": ["XMP-dc:Subject", "IPTC:Keywords"]},
    "date_taken": {"label": "Date taken", "type": "datetime", "tags": ["EXIF:DateTimeOriginal", "EXIF:CreateDate"]},
    "make": {"label": "Camera make", "type": "text", "tags": ["EXIF:Make"]},
    "model": {"label": "Camera model", "type": "text", "tags": ["EXIF:Model"]},
    "software": {"label": "Software", "type": "text", "tags": ["EXIF:Software", "XMP-xmp:CreatorTool"]},
    "orientation": {"label": "Orientation (1-8)", "type": "number", "tags": ["EXIF:Orientation#"]},
    "gps": {"label": "GPS coordinates", "type": "gps", "tags": []},
}
# IPTC-IIM is only valid in JPEG/TIFF/PSD; EXIF is not writable in GIF.
IPTC_CAPABLE = {"jpeg", "tiff"}
EXIF_CAPABLE = {"jpeg", "tiff", "png", "webp", "heic", "heif", "avif"}

PDF_FIELDS = {
    "title": {"label": "Title", "type": "text", "key": "/Title"},
    "author": {"label": "Author", "type": "text", "key": "/Author"},
    "subject": {"label": "Subject", "type": "text", "key": "/Subject"},
    "keywords": {"label": "Keywords", "type": "text", "key": "/Keywords"},
    "creator": {"label": "Creator application", "type": "text", "key": "/Creator"},
    "producer": {"label": "Producer", "type": "text", "key": "/Producer"},
    "created": {"label": "Creation date", "type": "datetime", "key": "/CreationDate"},
    "modified": {"label": "Modification date", "type": "datetime", "key": "/ModDate"},
}

OFFICE_FIELDS = {
    "title": {"label": "Title", "type": "text"}, "subject": {"label": "Subject", "type": "text"},
    "author": {"label": "Author", "type": "text"}, "keywords": {"label": "Keywords", "type": "text"},
    "comments": {"label": "Comments", "type": "textarea"}, "category": {"label": "Category", "type": "text"},
    "company": {"label": "Company", "type": "text"}, "manager": {"label": "Manager", "type": "text"},
    "last_modified_by": {"label": "Last modified by", "type": "text"},
    "content_status": {"label": "Status", "type": "text"}, "revision": {"label": "Revision", "type": "text"},
    "language": {"label": "Language", "type": "text"},
    "created": {"label": "Created", "type": "datetime"}, "modified": {"label": "Modified", "type": "datetime"},
}

AUDIO_FIELDS = {
    "title": {"label": "Title", "type": "text"}, "artist": {"label": "Artist", "type": "text"},
    "album": {"label": "Album", "type": "text"}, "albumartist": {"label": "Album artist", "type": "text"},
    "genre": {"label": "Genre", "type": "text"}, "tracknumber": {"label": "Track number", "type": "text"},
    "date": {"label": "Year / date", "type": "text"}, "composer": {"label": "Composer", "type": "text"},
    "copyright": {"label": "Copyright", "type": "text"}, "artwork": {"label": "Embedded artwork", "type": "image"},
}

VIDEO_FIELDS = {
    "title": {"label": "Title", "type": "text", "ff": "title"},
    "description": {"label": "Description", "type": "textarea", "ff": "description"},
    "comment": {"label": "Comment", "type": "textarea", "ff": "comment"},
    "artist": {"label": "Artist", "type": "text", "ff": "artist"},
    "copyright": {"label": "Copyright", "type": "text", "ff": "copyright"},
    "created": {"label": "Creation date", "type": "datetime", "ff": "creation_time"},
}


def editable_schema(fmt: str) -> dict:
    """Describe which canonical fields can genuinely be written for a detected format."""
    if fmt in IMAGE_FORMATS:
        fields = {}
        for k, v in IMAGE_FIELDS.items():
            if fmt == "gif" and k not in ("title", "description", "author", "copyright", "keywords"):
                continue  # GIF supports XMP only
            fields[k] = {"label": v["label"], "type": v["type"]}
        return {"engine": "exiftool", "writable": True, "fields": fields}
    if fmt == "pdf":
        return {"engine": "pikepdf", "writable": True,
                "fields": {k: {"label": v["label"], "type": v["type"]} for k, v in PDF_FIELDS.items()}}
    if fmt in OFFICE_FORMATS:
        return {"engine": "ooxml", "writable": True, "fields": OFFICE_FIELDS}
    if fmt in {"mp3", "flac", "ogg", "m4a"}:
        fields = dict(AUDIO_FIELDS)
        if fmt == "ogg":
            fields.pop("artwork")
        return {"engine": "mutagen", "writable": True, "fields": fields}
    if fmt in VIDEO_FORMATS - {"avi"}:
        return {"engine": "ffmpeg", "writable": True,
                "fields": {k: {"label": v["label"], "type": v["type"]} for k, v in VIDEO_FIELDS.items()}}
    return {"engine": None, "writable": False, "fields": {},
            "reason": f"Metadata writing is not supported for '{fmt}' files."}


# ---------------------------------------------------------------- extraction
def exiftool_json(path: Path, numeric: bool = False, extra: list[str] | None = None, group: str = "-G1") -> dict:
    args = ["exiftool", "-j", group, "-a", "-s", "-struct", "-api", "LargeFileSupport=1"]
    if numeric:
        args.append("-n")
    args += (extra or [])
    args += ["--", str(path)]
    proc = run(args, check=False, timeout=120)
    try:
        data = json.loads(proc.stdout.decode("utf-8", "replace") or "[]")
    except json.JSONDecodeError as exc:
        raise ProcessingError("ExifTool returned unreadable output.", code="engine_error") from exc
    if not data:
        raise ProcessingError("ExifTool could not read this file.", code="engine_error")
    return data[0]


def _clean_value(v):
    if isinstance(v, str) and v.startswith("(Binary data"):
        return v
    return v


def extract_metadata(path: Path, name: str) -> dict:
    det = detect(path)
    formatted = exiftool_json(path)
    numeric = exiftool_json(path, numeric=True)

    groups: dict[str, dict] = {}
    for key, value in formatted.items():
        if key == "SourceFile":
            continue
        group, _, tag = key.partition(":")
        if not tag:
            group, tag = "Other", key
        if group in ("System",) and tag in ("Directory", "FileName"):
            continue  # server paths are never disclosed
        groups.setdefault(group, {})[tag] = _clean_value(value)

    gps = _gps_from(numeric)
    summary = _summary(formatted)
    extra = {}
    if det.format in OFFICE_FORMATS:
        props = ooxml.read(path)
        extra["office_properties"] = {k: v for k, v in props.items() if not k.startswith("_")}
        extra["has_custom_properties"] = props["_has_custom_properties"]
        extra["has_macros"] = props["_has_macros"]
        summary.setdefault("author", props.get("author"))
        summary.setdefault("title", props.get("title"))
    if det.format in AUDIO_FORMATS:
        try:
            extra["audio_tags"] = read_audio_tags(path)
        except Exception:  # mutagen may not support every variant
            pass

    return {
        "file": {
            "name": name,
            "size": path.stat().st_size,
            "detected_format": det.format,
            "mime": det.mime,
            "family": det.family,
            "extension_matches": extension_matches(det.format, name),
            "sha256": sha256_of(path),
        },
        "summary": {k: v for k, v in summary.items() if v not in (None, "")},
        "gps": gps,
        "groups": groups,
        "field_count": sum(len(g) for n, g in groups.items() if n not in SYSTEM_GROUPS),
        "has_thumbnail": any("ThumbnailImage" in g or "PreviewImage" in g for g in groups.values()),
        "editable": editable_schema(det.format),
        **extra,
    }


def _first(d: dict, *keys):
    for k in keys:
        for full, v in d.items():
            if full == k or full.endswith(":" + k):
                if v not in (None, ""):
                    return v
    return None


def _summary(m: dict) -> dict:
    make, model = _first(m, "Make"), _first(m, "Model")
    return {
        "title": _first(m, "Title", "ObjectName"),
        "author": _first(m, "Artist", "Author", "Creator", "By-line"),
        "copyright": _first(m, "Copyright", "Rights", "CopyrightNotice"),
        "created": _first(m, "DateTimeOriginal", "CreateDate", "CreationDate"),
        "modified": _first(m, "ModifyDate", "ModDate", "MetadataDate"),
        "software": _first(m, "Software", "CreatorTool", "Producer", "Encoder", "Application"),
        "camera": " ".join(str(x) for x in (make, model) if x) or None,
        "dimensions": _first(m, "ImageSize"),
        "duration": _first(m, "Duration"),
        "page_count": _first(m, "PageCount", "Pages", "Slides"),
        "mime_reported": _first(m, "MIMEType"),
    }


def _gps_from(n: dict) -> dict | None:
    # Composite tags are already signed; prefer them over raw (unsigned) GPS IFD values
    lat = n.get("Composite:GPSLatitude", _first(n, "GPSLatitude"))
    lon = n.get("Composite:GPSLongitude", _first(n, "GPSLongitude"))
    try:
        lat_f, lon_f = float(lat), float(lon)
    except (TypeError, ValueError):
        return None
    # Composite tags are signed; raw EXIF ones need the ref
    if "Composite:GPSLatitude" not in n:
        if str(_first(n, "GPSLatitudeRef") or "N").upper().startswith("S"):
            lat_f = -abs(lat_f)
        if str(_first(n, "GPSLongitudeRef") or "E").upper().startswith("W"):
            lon_f = -abs(lon_f)
    if not (-90 <= lat_f <= 90 and -180 <= lon_f <= 180):
        return None
    out = {"latitude": round(lat_f, 7), "longitude": round(lon_f, 7)}
    for key, name in (("GPSAltitude", "altitude_m"), ("GPSHPositioningError", "horizontal_error_m"),
                      ("GPSDOP", "dilution_of_precision"), ("GPSImgDirection", "direction_deg"),
                      ("GPSSpeed", "speed"), ("GPSDateTime", "timestamp")):
        v = _first(n, key)
        if v not in (None, ""):
            out[name] = v
    return out


@op("metadata.extract", accepts="*", engines=("exiftool",))
def op_extract(ctx: Context):
    """Read every available metadata field."""
    report = extract_metadata(ctx.one(), ctx.input_names[0])
    if report["has_thumbnail"] and ctx.params.get("thumbnail", True):
        proc = run(["exiftool", "-b", "-ThumbnailImage", "--", str(ctx.one())], check=False)
        if proc.stdout:
            out = ctx.output(f"{ctx.stem()}-embedded-thumbnail.jpg", role="thumbnail")
            out.write_bytes(proc.stdout)
    return report


# ---------------------------------------------------------------- editing
_TAG_RE = re.compile(r"^[A-Za-z0-9-]{1,40}:[A-Za-z0-9]{1,60}$")


def _image_args(fmt: str, sets: dict, removes: list[str], raw_sets: dict) -> list[str]:
    args: list[str] = []
    for key in removes:
        if key == "gps":
            args += ["-gps:all=", "-XMP-exif:GPS*=", "-XMP:geotag="]
            continue
        spec = IMAGE_FIELDS.get(key)
        if not spec:
            raise InvalidInput(f"Unknown image field '{key}'.")
        for tag in _tags_for(fmt, spec["tags"]):
            args.append(f"-{tag.rstrip('#')}=")
    for key, value in sets.items():
        spec = IMAGE_FIELDS.get(key)
        if not spec:
            raise InvalidInput(f"Unknown image field '{key}'.")
        if key == "gps":
            args += _gps_args(value)
            continue
        tags = _tags_for(fmt, spec["tags"])
        if not tags:
            raise UnsupportedFormat(f"'{spec['label']}' cannot be written to {fmt.upper()} files.")
        if spec["type"] == "list":
            items = value if isinstance(value, list) else [s.strip() for s in str(value).split(",")]
            for tag in tags:  # repeated -TAG=value replaces the whole list
                args += [f"-{tag}={i}" for i in items if i] or [f"-{tag}="]
        elif spec["type"] == "datetime":
            v = _exif_datetime(value)
            args += [f"-{tag}={v}" for tag in tags]
        elif key == "orientation":
            if str(value) not in {str(i) for i in range(1, 9)}:
                raise InvalidInput("Orientation must be an integer from 1 to 8.")
            args.append(f"-EXIF:Orientation#={value}")
        else:
            args += [f"-{tag}={value}" for tag in tags]
    for tag, value in raw_sets.items():
        if not _TAG_RE.match(tag):
            raise InvalidInput(f"Invalid tag name '{tag}'. Use Group:Tag format.")
        args.append(f"-{tag}={value}")
    return args


def _tags_for(fmt: str, tags: list[str]) -> list[str]:
    out = []
    for t in tags:
        group = t.split(":")[0]
        if group == "IPTC" and fmt not in IPTC_CAPABLE:
            continue
        if group == "EXIF" and fmt not in EXIF_CAPABLE:
            continue
        out.append(t)
    return out


def _gps_args(value) -> list[str]:
    if not isinstance(value, dict):
        raise InvalidInput("GPS must be an object with latitude and longitude.")
    try:
        lat, lon = float(value["latitude"]), float(value["longitude"])
    except (KeyError, TypeError, ValueError) as exc:
        raise InvalidInput("GPS latitude and longitude must be numbers.") from exc
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        raise InvalidInput("GPS coordinates are out of range.")
    args = [f"-GPSLatitude={abs(lat)}", f"-GPSLatitudeRef={'S' if lat < 0 else 'N'}",
            f"-GPSLongitude={abs(lon)}", f"-GPSLongitudeRef={'W' if lon < 0 else 'E'}"]
    if value.get("altitude_m") not in (None, ""):
        alt = float(value["altitude_m"])
        args += [f"-GPSAltitude={abs(alt)}", f"-GPSAltitudeRef={'1' if alt < 0 else '0'}"]
    return args


def _parse_dt(value) -> datetime:
    v = str(value).strip().replace(" ", "T")
    m = re.match(r"^(\d{4}):(\d{2}):(\d{2})T?(.*)$", v)  # EXIF style
    if m:
        v = f"{m[1]}-{m[2]}-{m[3]}" + (f"T{m[4]}" if m[4] else "")
    try:
        return datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError as exc:
        raise InvalidInput(f"Invalid date '{value}'. Use ISO 8601, e.g. 2024-05-01T10:30:00.") from exc


def _exif_datetime(value) -> str:
    return _parse_dt(value).strftime("%Y:%m:%d %H:%M:%S")


def _pdf_date(value) -> str:
    dt = _parse_dt(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    off = dt.utcoffset()
    total = int(off.total_seconds() // 60) if off else 0
    sign = "+" if total >= 0 else "-"
    total = abs(total)
    return dt.strftime("D:%Y%m%d%H%M%S") + (f"{sign}{total // 60:02d}'{total % 60:02d}'" if total else "Z")


def edit_image(src: Path, dst: Path, fmt: str, sets: dict, removes: list[str], raw: dict):
    args = _image_args(fmt, sets, removes, raw)
    if not args:
        raise InvalidInput("No metadata changes were requested.")
    proc = run(["exiftool", "-m", "-charset", "UTF8", *args, "-o", str(dst), "--", str(src)], check=False)
    if not dst.exists():
        raise ProcessingError("ExifTool could not write the metadata: " +
                              proc.stderr.decode("utf-8", "replace").strip()[:500], code="engine_error")


def edit_pdf(src: Path, dst: Path, sets: dict, removes: list[str]):
    import pikepdf
    with pikepdf.open(src) as pdf:
        with pdf.open_metadata(set_pikepdf_as_editor=False) as meta:
            for key in removes:
                if key not in PDF_FIELDS:
                    raise InvalidInput(f"Unknown PDF field '{key}'.")
                k = PDF_FIELDS[key]["key"]
                if k in pdf.docinfo:
                    del pdf.docinfo[k]
                for xk in _pdf_xmp_keys(key):
                    if xk in meta:
                        del meta[xk]
            for key, value in sets.items():
                if key not in PDF_FIELDS:
                    raise InvalidInput(f"Unknown PDF field '{key}'.")
                spec = PDF_FIELDS[key]
                if spec["type"] == "datetime":
                    pdf.docinfo[spec["key"]] = pikepdf.String(_pdf_date(value))
                    iso = _parse_dt(value).isoformat()
                    for xk in _pdf_xmp_keys(key):
                        meta[xk] = iso
                else:
                    pdf.docinfo[spec["key"]] = pikepdf.String(str(value))
                    for xk in _pdf_xmp_keys(key):
                        meta[xk] = [str(value)] if xk == "dc:creator" else str(value)
        pdf.save(dst)


def _pdf_xmp_keys(key: str) -> list[str]:
    return {"title": ["dc:title"], "author": ["dc:creator"], "subject": ["dc:description"],
            "keywords": ["pdf:Keywords"], "creator": ["xmp:CreatorTool"], "producer": ["pdf:Producer"],
            "created": ["xmp:CreateDate"], "modified": ["xmp:ModifyDate"]}.get(key, [])


# ---------------------------------------------------------------- audio (mutagen)
_EASY_KEYS = {"title", "artist", "album", "albumartist", "genre", "tracknumber", "date", "composer", "copyright"}


def _mutagen_file(path: Path, easy: bool = True):
    import mutagen
    f = mutagen.File(path, easy=easy)
    if f is None:
        raise UnsupportedFormat("This audio file's tag format is not supported.")
    return f


def read_audio_tags(path: Path) -> dict:
    f = _mutagen_file(path)
    tags = {k: (v[0] if isinstance(v, list) and len(v) == 1 else v) for k, v in (f.tags or {}).items()}
    full = _mutagen_file(path, easy=False)
    tags["has_artwork"] = _has_artwork(full)
    return tags


def _has_artwork(f) -> bool:
    from mutagen.flac import FLAC
    from mutagen.id3 import ID3
    from mutagen.mp4 import MP4
    if isinstance(f, FLAC):
        return bool(f.pictures)
    if isinstance(f, MP4):
        return bool(f.tags and "covr" in f.tags)
    if f.tags is not None and isinstance(f.tags, ID3):
        return bool(f.tags.getall("APIC"))
    return False


def edit_audio(src: Path, dst: Path, sets: dict, removes: list[str], artwork: Path | None):
    shutil.copyfile(src, dst)
    f = _mutagen_file(dst)
    if f.tags is None:
        f.add_tags()
    for key in removes:
        if key == "artwork":
            continue
        if key not in _EASY_KEYS:
            raise InvalidInput(f"Unknown audio field '{key}'.")
        if key in f.tags:
            del f.tags[key]
    for key, value in sets.items():
        if key == "artwork":
            continue
        if key not in _EASY_KEYS:
            raise InvalidInput(f"Unknown audio field '{key}'.")
        try:
            f.tags[key] = [str(value)]
        except (KeyError, ValueError) as exc:
            raise UnsupportedFormat(f"'{key}' is not writable for this audio format.") from exc
    f.save()
    if "artwork" in removes or artwork:
        _set_artwork(dst, artwork)


def _set_artwork(path: Path, artwork: Path | None):
    from mutagen.flac import FLAC, Picture
    from mutagen.id3 import APIC, ID3
    from mutagen.mp4 import MP4, MP4Cover
    f = _mutagen_file(path, easy=False)
    data = artwork.read_bytes() if artwork else None
    mime = None
    if artwork:
        d = detect(artwork)
        if d.format not in ("jpeg", "png"):
            raise InvalidInput("Artwork must be a JPEG or PNG image.")
        mime = d.mime
    if isinstance(f, FLAC):
        f.clear_pictures()
        if data:
            p = Picture()
            p.type, p.mime, p.data = 3, mime, data
            f.add_picture(p)
    elif isinstance(f, MP4):
        if data:
            fmt = MP4Cover.FORMAT_JPEG if mime == "image/jpeg" else MP4Cover.FORMAT_PNG
            f.tags["covr"] = [MP4Cover(data, imageformat=fmt)]
        elif f.tags and "covr" in f.tags:
            del f.tags["covr"]
    elif f.tags is not None and isinstance(f.tags, ID3):
        f.tags.delall("APIC")
        if data:
            f.tags.add(APIC(encoding=3, mime=mime, type=3, desc="Cover", data=data))
    else:
        raise UnsupportedFormat("Embedded artwork is not supported for this audio format.")
    f.save()


# ---------------------------------------------------------------- video (ffmpeg, stream copy)
def edit_video(src: Path, dst: Path, sets: dict, removes: list[str], strip_all: bool = False):
    args = ["ffmpeg", "-nostdin", "-y", "-i", str(src), "-map", "0", "-c", "copy"]
    if strip_all:
        args += ["-map_metadata", "-1", "-map_chapters", "-1", "-fflags", "+bitexact",
                 "-flags:v", "+bitexact", "-flags:a", "+bitexact"]
    else:
        args += ["-map_metadata", "0"]
    for key in removes:
        if key not in VIDEO_FIELDS:
            raise InvalidInput(f"Unknown video field '{key}'.")
        args += ["-metadata", f"{VIDEO_FIELDS[key]['ff']}="]
    for key, value in sets.items():
        if key not in VIDEO_FIELDS:
            raise InvalidInput(f"Unknown video field '{key}'.")
        if key == "created":
            value = _parse_dt(value).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000000Z") \
                if _parse_dt(value).tzinfo else _parse_dt(value).strftime("%Y-%m-%dT%H:%M:%S.000000Z")
        args += ["-metadata", f"{VIDEO_FIELDS[key]['ff']}={value}"]
    if dst.suffix.lower() in (".mp4", ".mov", ".m4v"):
        args += ["-movflags", "+use_metadata_tags"] if not strip_all else []
    args.append(str(dst))
    run(args, timeout=900)


# ---------------------------------------------------------------- the edit operation
def apply_edit(src: Path, dst: Path, fmt: str, sets: dict, removes: list[str], raw: dict,
               artwork: Path | None = None):
    if fmt in IMAGE_FORMATS:
        edit_image(src, dst, fmt, sets, removes, raw)
    elif fmt == "pdf":
        edit_pdf(src, dst, sets, removes)
    elif fmt in OFFICE_FORMATS:
        try:
            ooxml.write(src, dst, {k: str(v) for k, v in sets.items()}, removes)
        except ValueError as exc:
            raise InvalidInput(str(exc)) from exc
    elif fmt in {"mp3", "flac", "ogg", "m4a"}:
        edit_audio(src, dst, sets, removes, artwork)
    elif fmt in {"mp4", "mov", "mkv"}:
        edit_video(src, dst, sets, removes)
    else:
        raise UnsupportedFormat(f"Metadata editing is not supported for '{fmt}' files.")


@op("metadata.edit", accepts=IMAGE_FORMATS | {"pdf"} | OFFICE_FORMATS | {"mp3", "flac", "ogg", "m4a", "mp4", "mov", "mkv"},
    max_inputs=2, engines=("exiftool",))
def op_edit(ctx: Context):
    """Write, add or delete metadata fields. Optional 2nd input: artwork image for audio."""
    src = ctx.inputs[0]
    fmt = detect(src).format
    sets = ctx.params.get("set") or {}
    removes = ctx.params.get("remove") or []
    raw = ctx.params.get("raw") or {}
    if not isinstance(sets, dict) or not isinstance(removes, list) or not isinstance(raw, dict):
        raise InvalidInput("'set' must be an object and 'remove' a list.")
    if not sets and not removes and not raw and len(ctx.inputs) < 2:
        raise InvalidInput("No metadata changes were requested.")
    artwork = ctx.inputs[1] if len(ctx.inputs) > 1 else None
    if artwork:
        sets = {**sets, "artwork": True}
    before = extract_metadata(src, ctx.input_names[0])
    dst = ctx.output(ctx.input_names[0])
    apply_edit(src, dst, fmt, sets, removes, raw, artwork)
    after = extract_metadata(dst, ctx.input_names[0])
    verification = verify_edit(fmt, dst, sets, removes)
    return {"before": before, "after": after, "diff": diff_metadata(before, after),
            "verification": verification}


def verify_edit(fmt: str, dst: Path, sets: dict, removes: list[str]) -> dict:
    """Independently re-read the output and confirm each requested change."""
    results = {}
    if fmt in OFFICE_FORMATS:
        props = ooxml.read(dst)
        for k, v in sets.items():
            got = props.get(k)
            ok = (got is not None) if k in ooxml.DATE_FIELDS else got == str(v)
            results[k] = {"expected": v, "found": got, "ok": ok}
        for k in removes:
            results[k] = {"expected": None, "found": props.get(k), "ok": props.get(k) is None}
    elif fmt == "pdf":
        import pikepdf
        with pikepdf.open(dst) as pdf:
            for k, v in sets.items():
                got = pdf.docinfo.get(PDF_FIELDS[k]["key"])
                got = str(got) if got is not None else None
                ok = got is not None if PDF_FIELDS[k]["type"] == "datetime" else got == str(v)
                results[k] = {"expected": v, "found": got, "ok": ok}
            for k in removes:
                got = pdf.docinfo.get(PDF_FIELDS[k]["key"])
                results[k] = {"expected": None, "found": str(got) if got else None, "ok": got is None}
    elif fmt in {"mp3", "flac", "ogg", "m4a"}:
        tags = read_audio_tags(dst)
        for k, v in sets.items():
            if k == "artwork":
                results[k] = {"expected": True, "found": tags.get("has_artwork"), "ok": bool(tags.get("has_artwork"))}
            else:
                results[k] = {"expected": v, "found": tags.get(k), "ok": str(tags.get(k)) == str(v)}
        for k in removes:
            if k == "artwork":
                results[k] = {"expected": False, "found": tags.get("has_artwork"), "ok": not tags.get("has_artwork")}
            else:
                results[k] = {"expected": None, "found": tags.get(k), "ok": k not in tags}
    else:
        m = exiftool_json(dst, numeric=True, group="-G0")
        for k, v in sets.items():
            if k == "gps":
                g = _gps_from(m)
                ok = bool(g) and abs(g["latitude"] - float(v["latitude"])) < 1e-4 and \
                    abs(g["longitude"] - float(v["longitude"])) < 1e-4
                results[k] = {"expected": v, "found": g, "ok": ok}
                continue
            found = None
            if fmt in VIDEO_FORMATS:
                found = _first(m, *[t for t in ("Title", "Description", "Comment", "Artist", "Copyright",
                                                "CreationTime", "CreateDate") if t.lower().startswith(k[:4])]) \
                    if k != "created" else _first(m, "CreationTime", "CreateDate")
            else:
                for tag in IMAGE_FIELDS.get(k, {}).get("tags", []):
                    found = m.get(tag.rstrip("#")) or found
            if isinstance(found, list):
                ok = [str(x) for x in found] == [s.strip() for s in (v if isinstance(v, list) else str(v).split(","))]
            elif k in ("date_taken", "created"):
                ok = found is not None
            else:
                ok = found is not None and str(found) == str(v)
            results[k] = {"expected": v, "found": found, "ok": ok}
        for k in removes:
            if k == "gps":
                results[k] = {"expected": None, "found": _gps_from(m), "ok": _gps_from(m) is None}
            else:
                tags = [t.rstrip("#") for t in IMAGE_FIELDS.get(k, {}).get("tags", [])]
                found = [m[t] for t in tags if t in m]
                results[k] = {"expected": None, "found": found or None, "ok": not found}
    return {"all_ok": all(r["ok"] for r in results.values()) if results else True, "fields": results}


# ---------------------------------------------------------------- removal / sanitisation
REMOVAL_PROFILES = {
    "gps": ["-gps:all=", "-XMP-exif:GPS*=", "-XMP:geotag=", "-XMP-iptcExt:LocationCreated*=",
            "-XMP-photoshop:City=", "-XMP-photoshop:Country=", "-XMP-photoshop:State="],
    "author": ["-EXIF:Artist=", "-XMP-dc:Creator=", "-IPTC:By-line=", "-XMP-xmp:Author=", "-PDF:Author=",
               "-XMP-photoshop:AuthorsPosition=", "-EXIF:OwnerName=", "-XMP-aux:OwnerName="],
    "device": ["-EXIF:Make=", "-EXIF:Model=", "-EXIF:SerialNumber=", "-EXIF:LensModel=", "-EXIF:LensMake=",
               "-EXIF:LensSerialNumber=", "-EXIF:BodySerialNumber=", "-XMP-aux:SerialNumber=",
               "-XMP-aux:Lens*=", "-MakerNotes:all="],
    "software": ["-EXIF:Software=", "-XMP-xmp:CreatorTool=", "-XMP-xmpMM:History*=", "-EXIF:ProcessingSoftware=",
                 "-XMP-photoshop:all="],
}
KEEP_TAGS = {
    "copyright": ["EXIF:Copyright", "XMP-dc:Rights", "IPTC:CopyrightNotice", "XMP-xmpRights:all"],
    "author": ["EXIF:Artist", "XMP-dc:Creator", "IPTC:By-line"],
    "orientation": ["EXIF:Orientation"],
    "color_profile": ["ICC_Profile:all"],
    "description": ["EXIF:ImageDescription", "XMP-dc:Description", "IPTC:Caption-Abstract"],
}


def remove_image(src: Path, dst: Path, mode: str, keep: list[str], fields: list[str]):
    if mode == "all":
        args = ["-all="]
        keep_eff = set(keep) | {"orientation", "color_profile"}  # preserve rendering-relevant data
        tags = [t for k in keep_eff for t in KEEP_TAGS.get(k, [])]
        if tags:
            args += ["-tagsFromFile", "@"] + [f"-{t}" for t in tags]
    elif mode in REMOVAL_PROFILES:
        args = list(REMOVAL_PROFILES[mode])
    elif mode == "selected":
        args = []
        for f in fields:
            if not _TAG_RE.match(f):
                raise InvalidInput(f"Invalid field name '{f}'.")
            args.append(f"-{f}=")
        if not args:
            raise InvalidInput("Select at least one field to remove.")
    else:
        raise InvalidInput(f"Unknown removal mode '{mode}'.")
    run(["exiftool", "-m", *args, "-o", str(dst), "--", str(src)], check=False)
    if not dst.exists():
        raise ProcessingError("ExifTool could not sanitise this file.", code="engine_error")


def remove_pdf(src: Path, dst: Path, mode: str, keep: list[str], fields: list[str]):
    import pikepdf
    keys_by_mode = {"author": ["/Author"], "software": ["/Creator", "/Producer"], "gps": []}
    with pikepdf.open(src) as pdf:
        info_keep = {}
        if mode == "all":
            if "copyright" in keep:
                pass  # PDF docinfo has no standard copyright key; XMP rights preserved below
            if "author" in keep and "/Author" in pdf.docinfo:
                info_keep["/Author"] = pdf.docinfo["/Author"]
            rights = None
            if "copyright" in keep:
                try:
                    with pdf.open_metadata() as m:
                        rights = m.get("dc:rights")
                except Exception:
                    rights = None
            for k in list(pdf.docinfo.keys()):
                del pdf.docinfo[k]
            for k, v in info_keep.items():
                pdf.docinfo[k] = v
            if "/Metadata" in pdf.Root:
                del pdf.Root["/Metadata"]
            for page in pdf.pages:  # page-level XMP and piece info
                for k in ("/Metadata", "/PieceInfo"):
                    if k in page.obj:
                        del page.obj[k]
            if "/PieceInfo" in pdf.Root:
                del pdf.Root["/PieceInfo"]
            if rights:
                with pdf.open_metadata(set_pikepdf_as_editor=False) as m:
                    m["dc:rights"] = rights
        else:
            keys = keys_by_mode.get(mode) if mode != "selected" else [
                PDF_FIELDS[f]["key"] if f in PDF_FIELDS else f for f in fields]
            if keys is None:
                raise InvalidInput(f"Unknown removal mode '{mode}'.")
            for k in keys:
                if k in pdf.docinfo:
                    del pdf.docinfo[k]
            with pdf.open_metadata(set_pikepdf_as_editor=False) as m:
                for field, spec in PDF_FIELDS.items():
                    if spec["key"] in keys:
                        for xk in _pdf_xmp_keys(field):
                            if xk in m:
                                del m[xk]
        pdf.save(dst, fix_metadata_version=False)


def remove_office(src: Path, dst: Path, mode: str, keep: list[str], fields: list[str]):
    props = ooxml.read(src)
    removable = [k for k in props if not k.startswith("_") and k not in ooxml.READ_ONLY]
    if mode == "all":
        remove = [k for k in removable if k not in keep]
    elif mode == "author":
        remove = [k for k in ("author", "last_modified_by", "manager", "company") if k in props]
    elif mode == "software":
        remove = []
    elif mode == "selected":
        remove = fields
    elif mode == "gps":
        remove = []
    else:
        raise InvalidInput(f"Unknown removal mode '{mode}'.")
    ooxml.write(src, dst, {}, remove, drop_custom=(mode == "all"))


def remove_audio(src: Path, dst: Path, mode: str, keep: list[str], fields: list[str]):
    shutil.copyfile(src, dst)
    if mode == "all":
        f = _mutagen_file(dst)
        kept = {k: f.tags[k] for k in keep if f.tags and k in f.tags}
        full = _mutagen_file(dst, easy=False)
        full.delete()
        if hasattr(full, "clear_pictures"):
            full.clear_pictures()
        full.save() if full.tags is not None or hasattr(full, "clear_pictures") else None
        if kept:
            f = _mutagen_file(dst)
            if f.tags is None:
                f.add_tags()
            for k, v in kept.items():
                f.tags[k] = v
            f.save()
    elif mode == "selected":
        edit_audio(dst, dst.with_suffix(dst.suffix + ".t"), {}, fields, None)
        shutil.move(dst.with_suffix(dst.suffix + ".t"), dst)
    elif mode == "author":
        f = _mutagen_file(dst)
        for k in ("artist", "albumartist", "composer"):
            if f.tags and k in f.tags:
                del f.tags[k]
        f.save()
    elif mode in ("gps", "device", "software"):
        f = _mutagen_file(dst)
        for k in ("encodedby",) if mode == "software" else ():
            if f.tags and k in f.tags:
                del f.tags[k]
        f.save()
    else:
        raise InvalidInput(f"Unknown removal mode '{mode}'.")


@op("metadata.remove", accepts=IMAGE_FORMATS | {"pdf"} | OFFICE_FORMATS | AUDIO_FORMATS - {"wav", "aac"} | {"mp4", "mov", "mkv"},
    engines=("exiftool",))
def op_remove(ctx: Context):
    """Sanitise metadata (all, gps, author, device, software or selected fields) and verify the result."""
    src = ctx.one()
    fmt = detect(src).format
    mode = ctx.params.get("mode", "all")
    keep = ctx.params.get("keep") or []
    fields = ctx.params.get("fields") or []
    before = extract_metadata(src, ctx.input_names[0])
    dst = ctx.output(ctx.input_names[0])
    if fmt in IMAGE_FORMATS:
        remove_image(src, dst, mode, keep, fields)
    elif fmt == "pdf":
        remove_pdf(src, dst, mode, keep, fields)
    elif fmt in OFFICE_FORMATS:
        try:
            remove_office(src, dst, mode, keep, fields)
        except ValueError as exc:
            raise InvalidInput(str(exc)) from exc
    elif fmt in AUDIO_FORMATS:
        remove_audio(src, dst, mode, keep, fields)
    elif fmt in VIDEO_FORMATS:
        if mode != "all":
            raise UnsupportedFormat("For video files only full container-metadata removal is supported.")
        edit_video(src, dst, {}, [], strip_all=True)
    else:
        raise UnsupportedFormat(f"Metadata removal is not supported for '{fmt}' files.")
    after = extract_metadata(dst, ctx.input_names[0])
    verification = {
        "gps_removed": after["gps"] is None if mode in ("all", "gps") else None,
        "fields_before": before["field_count"],
        "fields_after": after["field_count"],
        "kept": keep,
        "remaining_groups": sorted(g for g in after["groups"] if g not in SYSTEM_GROUPS),
    }
    if mode in ("all", "gps") and after["gps"] is not None:
        raise ProcessingError("Verification failed: GPS data is still present in the output.",
                              code="verification_failed")
    return {"before": before, "after": after, "diff": diff_metadata(before, after),
            "verification": verification}


# ---------------------------------------------------------------- comparison
VOLATILE = {("System", "FileModifyDate"), ("System", "FileAccessDate"), ("System", "FileInodeChangeDate"),
            ("System", "FilePermissions"), ("System", "FileName"), ("System", "Directory"), ("ExifTool", "ExifToolVersion")}


def _flatten(report: dict) -> dict:
    flat = {}
    for g, tags in report["groups"].items():
        for t, v in tags.items():
            if (g, t) not in VOLATILE:
                flat[f"{g}:{t}"] = v
    return flat


def diff_metadata(a: dict, b: dict) -> dict:
    fa, fb = _flatten(a), _flatten(b)
    added = {k: fb[k] for k in fb.keys() - fa.keys()}
    removed = {k: fa[k] for k in fa.keys() - fb.keys()}
    changed = {k: {"from": fa[k], "to": fb[k]} for k in fa.keys() & fb.keys() if fa[k] != fb[k]}
    return {"added": dict(sorted(added.items())), "removed": dict(sorted(removed.items())),
            "changed": dict(sorted(changed.items())),
            "unchanged_count": len(fa.keys() & fb.keys()) - len(changed)}


@op("metadata.compare", accepts="*", min_inputs=2, max_inputs=2, engines=("exiftool",))
def op_compare(ctx: Context):
    """Compare metadata between two files."""
    a = extract_metadata(ctx.inputs[0], ctx.input_names[0])
    b = extract_metadata(ctx.inputs[1], ctx.input_names[1])
    return {"a": a["file"], "b": b["file"], "diff": diff_metadata(a, b),
            "same_content": a["file"]["sha256"] == b["file"]["sha256"]}


# ---------------------------------------------------------------- copy metadata between files
@op("metadata.copy", accepts=IMAGE_FORMATS | {"pdf"}, min_inputs=2, max_inputs=2, engines=("exiftool",))
def op_copy(ctx: Context):
    """Copy metadata from the first file (source) onto the second (target)."""
    source, target = ctx.inputs
    sf, tf = detect(source).format, detect(target).format
    dst = ctx.output(ctx.input_names[1])
    if tf in IMAGE_FORMATS:
        run(["exiftool", "-m", "-tagsFromFile", str(source), "-all:all", "-unsafe", "-o", str(dst), "--", str(target)],
            check=False)
        if not dst.exists():
            raise ProcessingError("ExifTool could not copy metadata between these files.", code="engine_error")
    elif tf == "pdf" and sf == "pdf":
        import pikepdf
        with pikepdf.open(source) as s, pikepdf.open(target) as t:
            for k in list(t.docinfo.keys()):
                del t.docinfo[k]
            for k, v in s.docinfo.items():
                t.docinfo[k] = pikepdf.String(str(v))
            t.save(dst)
    else:
        raise UnsupportedFormat("Copying metadata is supported between images, or between PDFs.")
    after = extract_metadata(dst, ctx.input_names[1])
    return {"after": after}


# ---------------------------------------------------------------- export
@op("metadata.export", accepts="*", engines=("exiftool",))
def op_export(ctx: Context):
    """Export the metadata report as JSON, CSV, XML, TXT or PDF."""
    fmt = ctx.params.get("format", "json")
    report = extract_metadata(ctx.one(), ctx.input_names[0])
    rows = [(g, t, v) for g, tags in report["groups"].items() for t, v in tags.items()]
    stem = ctx.stem() + "-metadata"
    if fmt == "json":
        ctx.output(stem + ".json").write_text(json.dumps(report, indent=2, default=str, ensure_ascii=False))
    elif fmt == "csv":
        with open(ctx.output(stem + ".csv"), "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["group", "field", "value"])
            for g, t, v in rows:
                w.writerow([g, t, _csv_safe(_s(v))])
    elif fmt == "xml":
        parts = ['<?xml version="1.0" encoding="UTF-8"?>', f'<metadata file="{escape(report["file"]["name"], {chr(34): "&quot;"})}" '
                 f'sha256="{report["file"]["sha256"]}">']
        for g, t, v in rows:
            parts.append(f'  <field group="{escape(g)}" name="{escape(t)}">{escape(_s(v))}</field>')
        parts.append("</metadata>")
        ctx.output(stem + ".xml").write_text("\n".join(parts), encoding="utf-8")
    elif fmt == "txt":
        lines = [f"TrustData MetaStudio - Metadata report", f"File: {report['file']['name']}",
                 f"SHA-256: {report['file']['sha256']}", f"Detected format: {report['file']['detected_format']}", ""]
        for g, tags in report["groups"].items():
            lines.append(f"[{g}]")
            lines += [f"  {t}: {_s(v)}" for t, v in tags.items()]
            lines.append("")
        ctx.output(stem + ".txt").write_text("\n".join(lines), encoding="utf-8")
    elif fmt == "pdf":
        _report_pdf(ctx.output(stem + ".pdf"), report, rows)
    else:
        raise InvalidInput("Export format must be json, csv, xml, txt or pdf.")
    return {"format": fmt, "field_count": len(rows)}


def _s(v) -> str:
    return json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else str(v)


def _csv_safe(v: str) -> str:
    """Neutralise spreadsheet formula injection."""
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


def _report_pdf(path: Path, report: dict, rows: list):
    import pymupdf
    doc = pymupdf.open()
    width, height, margin = 595, 842, 48
    page = doc.new_page(width=width, height=height)
    y = margin

    def line(text, size=9, bold=False, color=(0.1, 0.13, 0.25)):
        nonlocal page, y
        if y > height - margin:
            page = doc.new_page(width=width, height=height)
            y = margin
        page.insert_text((margin, y), text[:120], fontsize=size, fontname="hebo" if bold else "helv", color=color)
        y += size + 5

    line("TrustData MetaStudio", 16, True)
    line("Metadata report", 11, False, (0.3, 0.35, 0.5))
    y += 6
    f = report["file"]
    for label, val in (("File", f["name"]), ("Detected format", f"{f['detected_format']} ({f['mime']})"),
                       ("Size", f"{f['size']:,} bytes"), ("SHA-256", f["sha256"]),
                       ("Generated", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))):
        line(f"{label}: {val}", 9)
    y += 8
    current = None
    for g, t, v in rows:
        if g != current:
            y += 4
            line(g, 10, True)
            current = g
        text = _s(v)
        for i in range(0, max(len(text), 1), 90):
            line(("    " + t + ": " if i == 0 else "        ") + text[i:i + 90], 8)
    doc.set_metadata({"title": f"Metadata report - {f['name']}", "creator": "TrustData MetaStudio"})
    doc.save(path)
    doc.close()


@op("metadata.schema", accepts="*")
def op_schema(ctx: Context):
    """Return the editable-field schema for a file."""
    return editable_schema(detect(ctx.one()).format)
