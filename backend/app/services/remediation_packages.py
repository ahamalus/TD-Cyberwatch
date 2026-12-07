"""Official wordpress.org packages for controlled component updates (Phase B).

Only one source is ever used: ``downloads.wordpress.org``, with the URL built here from a validated slug and version
(never a URL from a user). A downloaded archive is accepted only if:

* it is a zip whose every entry lies under a single top folder named after the slug, with no absolute paths, no
  ``..``, no backslashes, no symbolic links or special files, no duplicate names, within size, file-count and
  compression-ratio limits (zip bombs);
* for plugins, every file matches wordpress.org's published checksum list for that exact release, and the file set
  is exactly the published one (nothing added, nothing missing). Themes have no published checksums: their integrity
  is *transport only* (HTTPS from wordpress.org), which the approver is told before approving;
* the plugin or theme header in the package states the target version.

The archive is unpacked in memory only; nothing is executed or extracted to disk here.
"""

from __future__ import annotations

import hashlib
import io
import posixpath
import re
import stat
import zipfile
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.monitoring import vendor

SLUG = re.compile(r"^[a-z0-9][a-z0-9._-]{0,199}$")
VERSION = re.compile(r"^[0-9][0-9A-Za-z.+_-]{0,63}$")
MAX_RATIO = 200  # uncompressed / compressed, per entry
_HEADER = re.compile(rb"^[ \t/*#@]*(Plugin Name|Theme Name|Version|Requires at least|Requires PHP)[ \t]*:[ \t]*(.+?)"
                     rb"[ \t]*(?:\*/)?\r?$", re.M | re.I)


class PackageError(Exception):
    def __init__(self, message: str, code: str = "package_rejected"):
        super().__init__(message)
        self.message, self.code = message, code


@dataclass
class Package:
    product: str
    slug: str
    version: str
    url: str
    integrity: str  # checksums_verified | transport_only
    files: dict[str, bytes] = field(default_factory=dict)  # relative to the component folder
    headers: dict[str, str] = field(default_factory=dict)
    sha256: str = ""
    size: int = 0

    def manifest(self) -> dict[str, str]:
        return {p: hashlib.sha256(b).hexdigest() for p, b in self.files.items()}


def package_url(product: str, slug: str, version: str) -> str:
    if not SLUG.match(slug) or not VERSION.match(version):
        raise PackageError("The component name or version is not valid.", "bad_request")
    kind = "plugin" if product == vendor.PLUGIN else "theme" if product == vendor.THEME else None
    if kind is None:
        raise PackageError("Only plugins and themes are updated automatically.", "bad_request")
    base = get_settings().wordpress_downloads_base.rstrip("/")
    return f"{base}/{kind}/{quote(slug)}.{quote(version)}.zip"


def integrity_mode(product: str) -> str:
    return "checksums_verified" if product == vendor.PLUGIN else "transport_only"


def headers_of(data: bytes) -> dict[str, str]:
    out: dict[str, str] = {}
    for m in _HEADER.finditer(data[:8192]):
        out.setdefault(m.group(1).decode().lower(), m.group(2).decode("utf-8", "replace").strip()[:200])
    return out


def main_headers(product: str, files: dict[str, bytes]) -> dict[str, str]:
    """The header of the plugin's main file (a top-level PHP file with 'Plugin Name') or the theme's style.css."""
    if product == vendor.THEME:
        return headers_of(files.get("style.css", b""))
    for rel in sorted(files):
        if "/" not in rel and rel.endswith(".php"):
            h = headers_of(files[rel])
            if "plugin name" in h:
                return h
    return {}


def validate_zip(data: bytes, slug: str) -> dict[str, bytes]:
    """Unpack a zip in memory after checking every entry; returns {path inside the component folder: bytes}."""
    s = get_settings()
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise PackageError("The download is not a valid zip archive.") from exc
    infos = zf.infolist()
    if len(infos) > s.remediation_max_files:
        raise PackageError(f"The archive has more than {s.remediation_max_files} entries.")
    total, seen, out = 0, set(), {}
    for info in infos:
        name = info.filename
        if "\\" in name or "\x00" in name or name.startswith("/") or re.match(r"^[A-Za-z]:", name):
            raise PackageError(f"Unsafe path in the archive: {name[:120]!r}.")
        norm = posixpath.normpath(name)
        parts = norm.split("/")
        if ".." in name.split("/") or norm.startswith("../") or norm == "..":
            raise PackageError(f"Path traversal in the archive: {name[:120]!r}.")
        if parts[0] != slug:
            raise PackageError(f"Unexpected top folder in the archive: {parts[0][:80]!r} (expected {slug!r}).")
        mode = (info.external_attr >> 16) & 0xFFFF
        if stat.S_IFMT(mode) and (stat.S_ISLNK(mode) or not (stat.S_ISREG(mode) or stat.S_ISDIR(mode))):
            raise PackageError(f"The archive contains a link or special file: {name[:120]!r}.")
        if norm in seen:
            raise PackageError(f"Duplicate entry in the archive: {name[:120]!r}.")
        seen.add(norm)
        if info.is_dir():
            continue
        if info.flag_bits & 0x1:
            raise PackageError("The archive is encrypted.")
        total += info.file_size
        if total > s.remediation_max_unpacked_bytes:
            raise PackageError("The archive unpacks to more than the allowed size.")
        if info.compress_size and info.file_size / max(info.compress_size, 1) > MAX_RATIO and info.file_size > 1 << 20:
            raise PackageError(f"Suspicious compression ratio for {name[:120]!r} (possible zip bomb).")
        rel = "/".join(parts[1:])
        if not rel:
            raise PackageError("A file sits at the top of the archive instead of inside the component folder.")
        with zf.open(info) as fh:
            body = fh.read(info.file_size + 1)
        if len(body) != info.file_size:
            raise PackageError(f"Size mismatch for {name[:120]!r}.")
        out[rel] = body
    if not out:
        raise PackageError("The archive is empty.")
    return out


def verify_checksums(files: dict[str, bytes], sums: dict[str, dict[str, list[str]]]) -> None:
    """Every file matches its published checksum, and the file set is exactly the published one."""
    missing = sorted(set(sums) - set(files))
    extra = sorted(set(files) - set(sums))
    if missing or extra:
        raise PackageError(f"The package's files differ from the published list (missing: {missing[:5]}, "
                           f"unexpected: {extra[:5]}).", "checksum_mismatch")
    for rel, body in files.items():
        e = sums[rel]
        if not (hashlib.md5(body, usedforsecurity=False).hexdigest() in e.get("md5", [])
                or hashlib.sha256(body).hexdigest() in e.get("sha256", [])):
            raise PackageError(f"{rel} does not match the published checksum.", "checksum_mismatch")


def published_checksums(db: Session, product: str, slug: str, version: str) -> dict[str, Any] | None:
    if product != vendor.PLUGIN:
        return None
    return vendor.ChecksumStore(db).get(vendor.PLUGIN, slug, version)


def fetch(db: Session, product: str, slug: str, version: str) -> Package:
    from app.core.http import pinned_request

    url = package_url(product, slug, version)
    s = get_settings()
    try:
        resp = pinned_request("GET", url, allowed_ports=[443], timeout=60.0, max_redirects=0,
                              max_body_bytes=s.remediation_max_package_bytes)
    except Exception as exc:  # noqa: BLE001
        raise PackageError(f"Could not download the package from wordpress.org ({type(exc).__name__}).",
                           "download_failed") from exc
    if resp.status_code == 404:
        raise PackageError(f"wordpress.org has no package for {slug} {version}.", "package_unavailable")
    if resp.status_code != 200 or resp.truncated:
        raise PackageError(f"wordpress.org returned HTTP {resp.status_code}"
                           f"{' (too large)' if resp.truncated else ''} for the package.", "download_failed")
    files = validate_zip(resp.body, slug)
    integrity = integrity_mode(product)
    if product == vendor.PLUGIN:
        sums = published_checksums(db, product, slug, version)
        if not sums:
            raise PackageError(f"wordpress.org publishes no checksum list for {slug} {version}, so the package's "
                               "integrity cannot be verified; nothing was changed.", "no_checksums")
        verify_checksums(files, sums)
    headers = main_headers(product, files)
    if headers.get("version") != version:
        raise PackageError(f"The package states version {headers.get('version')!r}, not {version}.",
                           "version_mismatch")
    return Package(product, slug, version, url, integrity, files, headers, hashlib.sha256(resp.body).hexdigest(),
                   len(resp.body))


# Database-upgrade markers: a plugin that stores a schema version in a constant or property. A changed marker
# between the installed and the new release means WordPress (or the plugin) will run a database upgrade.
_DB_MARKER = re.compile(
    rb"""(?:define\(\s*['"]([A-Z0-9_]*DB_VERSION)['"]\s*,\s*['"]?([0-9][\w.\-]*)"""
    rb"""|(?:const|public|private|protected|static|var)\s+\$?([A-Za-z0-9_]*db_version)\s*=\s*['"]?([0-9][\w.\-]*))""",
    re.I)


def db_markers(files: dict[str, bytes]) -> dict[str, str]:
    out: dict[str, str] = {}
    for rel, body in files.items():
        if rel.endswith(".php"):
            for m in _DB_MARKER.finditer(body[:512 * 1024]):
                key = (m.group(1) or m.group(3)).decode().lower()
                out.setdefault(key, (m.group(2) or m.group(4)).decode())
    return out


def db_upgrade_need(old: dict[str, bytes], new: dict[str, bytes]) -> tuple[str, str]:
    """('required' | 'possible' | 'not_detected', explanation). Never assumes every plugin needs one."""
    a, b = db_markers(old), db_markers(new)
    changed = sorted(k for k in b if k in a and a[k] != b[k])
    if changed:
        k = changed[0]
        return "required", f"The plugin's database version changes ({k}: {a[k]} → {b[k]})."
    added = sorted(set(b) - set(a))
    if added:
        return "possible", f"The new release introduces a database version marker ({added[0]})."
    if b:
        return "not_detected", "The plugin's database version marker is unchanged."
    if any(b"dbDelta(" in body for rel, body in new.items() if rel.endswith(".php")):
        return "possible", "The plugin manages its own database tables; it may upgrade them on next load."
    return "not_detected", "No sign that this release changes the database."
