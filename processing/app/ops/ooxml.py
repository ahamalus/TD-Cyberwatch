"""Office Open XML (docx/xlsx/pptx) document property reader/writer.

Rewrites only docProps/core.xml and docProps/app.xml; every other part is copied byte-for-byte.
"""
from __future__ import annotations

import shutil
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from xml.etree import ElementTree as ET

NS = {
    "cp": "http://schemas.openxmlformats.org/package/2006/metadata/core-properties",
    "dc": "http://purl.org/dc/elements/1.1/",
    "dcterms": "http://purl.org/dc/terms/",
    "dcmitype": "http://purl.org/dc/dcmitype/",
    "xsi": "http://www.w3.org/2001/XMLSchema-instance",
    "ep": "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties",
    "vt": "http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes",
}
for _p, _u in NS.items():
    ET.register_namespace("" if _p == "ep" else _p, _u)

CORE_FIELDS = {  # canonical key -> (ns, tag)
    "title": ("dc", "title"), "subject": ("dc", "subject"), "author": ("dc", "creator"),
    "keywords": ("cp", "keywords"), "comments": ("dc", "description"),
    "last_modified_by": ("cp", "lastModifiedBy"), "revision": ("cp", "revision"),
    "category": ("cp", "category"), "content_status": ("cp", "contentStatus"),
    "created": ("dcterms", "created"), "modified": ("dcterms", "modified"),
    "language": ("dc", "language"), "identifier": ("dc", "identifier"), "version": ("cp", "version"),
}
APP_FIELDS = {"company": "Company", "manager": "Manager", "application": "Application",
              "app_version": "AppVersion", "template": "Template", "total_time": "TotalTime"}
DATE_FIELDS = {"created", "modified"}
READ_ONLY = {"application", "app_version", "total_time"}

CORE_PATH = "docProps/core.xml"
APP_PATH = "docProps/app.xml"


def _q(prefix: str, tag: str) -> str:
    return f"{{{NS[prefix]}}}{tag}"


def read(path: Path) -> dict:
    out: dict[str, str] = {}
    with zipfile.ZipFile(path) as zf:
        names = set(zf.namelist())
        if CORE_PATH in names:
            root = ET.fromstring(zf.read(CORE_PATH))
            for key, (ns, tag) in CORE_FIELDS.items():
                el = root.find(_q(ns, tag))
                if el is not None and (el.text or "").strip():
                    out[key] = el.text.strip()
        if APP_PATH in names:
            root = ET.fromstring(zf.read(APP_PATH))
            for key, tag in APP_FIELDS.items():
                el = root.find(_q("ep", tag))
                if el is not None and (el.text or "").strip():
                    out[key] = el.text.strip()
        out["_has_custom_properties"] = "docProps/custom.xml" in names
        out["_has_macros"] = any(n.lower().endswith("vbaproject.bin") for n in names)
    return out


def _new_core() -> ET.Element:
    return ET.Element(_q("cp", "coreProperties"))


def write(src: Path, dst: Path, set_fields: dict[str, str], remove_fields: list[str],
          drop_custom: bool = False) -> None:
    unknown = [k for k in list(set_fields) + list(remove_fields)
               if k not in CORE_FIELDS and k not in APP_FIELDS]
    if unknown:
        raise ValueError(f"Unsupported Office property: {', '.join(unknown)}")
    ro = [k for k in list(set_fields) + list(remove_fields) if k in READ_ONLY]
    if ro:
        raise ValueError(f"Read-only Office property: {', '.join(ro)}")

    with zipfile.ZipFile(src) as zin:
        names = zin.namelist()
        core = ET.fromstring(zin.read(CORE_PATH)) if CORE_PATH in names else None
        app = ET.fromstring(zin.read(APP_PATH)) if APP_PATH in names else None

        core_changes = {k: v for k, v in set_fields.items() if k in CORE_FIELDS}
        core_removes = [k for k in remove_fields if k in CORE_FIELDS]
        if (core_changes or core_removes) and core is None:
            raise ValueError("This document has no core-properties part; it cannot be edited safely.")
        if core is not None:
            for key in core_removes:
                ns, tag = CORE_FIELDS[key]
                for el in core.findall(_q(ns, tag)):
                    core.remove(el)
            for key, value in core_changes.items():
                ns, tag = CORE_FIELDS[key]
                el = core.find(_q(ns, tag))
                if el is None:
                    el = ET.SubElement(core, _q(ns, tag))
                if key in DATE_FIELDS:
                    el.set(_q("xsi", "type"), "dcterms:W3CDTF")
                    value = _w3cdtf(value)
                el.text = str(value)

        app_changes = {k: v for k, v in set_fields.items() if k in APP_FIELDS}
        app_removes = [k for k in remove_fields if k in APP_FIELDS]
        if (app_changes or app_removes) and app is None:
            raise ValueError("This document has no extended-properties part; Company/Manager cannot be edited.")
        if app is not None:
            for key in app_removes:
                for el in app.findall(_q("ep", APP_FIELDS[key])):
                    app.remove(el)
            for key, value in app_changes.items():
                el = app.find(_q("ep", APP_FIELDS[key]))
                if el is None:
                    el = ET.SubElement(app, _q("ep", APP_FIELDS[key]))
                el.text = str(value)

        tmp = dst.with_suffix(dst.suffix + ".tmp")
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as zout:
            for info in zin.infolist():
                if info.filename == CORE_PATH and core is not None:
                    zout.writestr(info, _serialize(core))
                elif info.filename == APP_PATH and app is not None:
                    zout.writestr(info, _serialize(app))
                elif drop_custom and info.filename == "docProps/custom.xml":
                    zout.writestr(info, _empty_custom())
                else:
                    zout.writestr(info, zin.read(info.filename))
    shutil.move(tmp, dst)


def _empty_custom() -> bytes:
    return (b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            b'<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties" '
            b'xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"/>')


def _serialize(el: ET.Element) -> bytes:
    return b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n' + ET.tostring(el, encoding="utf-8")


def _w3cdtf(value: str) -> str:
    v = str(value).strip().replace(" ", "T")
    try:
        dt = datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"Invalid date '{value}'. Use ISO 8601, e.g. 2024-05-01T10:30:00Z") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
