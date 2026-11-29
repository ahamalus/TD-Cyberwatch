"""File Forensics & Verification. Reports separate OBSERVATIONS from (cautious) ASSESSMENTS."""
from __future__ import annotations

import hashlib
import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from ..detect import detect, extension_matches
from ..registry import op
from ..storage import Context

LIMITATIONS = ("Metadata and file-structure observations can be altered by anyone with access to the file. "
               "They do not on their own prove authenticity, authorship, ownership, or the exact time a file "
               "was created.")


def hashes(path: Path) -> dict:
    algos = {"md5": hashlib.md5(usedforsecurity=False), "sha1": hashlib.sha1(usedforsecurity=False),
             "sha256": hashlib.sha256(), "sha512": hashlib.sha512()}
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            for h in algos.values():
                h.update(chunk)
    return {k: h.hexdigest() for k, h in algos.items()}


@op("forensics.hash", accepts="*", max_inputs=200)
def op_hash(ctx: Context):
    """MD5 (compatibility), SHA-1, SHA-256 and SHA-512; optional verification against an expected hash."""
    expected = str(ctx.params.get("expected", "")).strip().lower()
    files = []
    for name, path in zip(ctx.input_names, ctx.inputs):
        h = hashes(path)
        entry = {"name": name, "size": path.stat().st_size, **h}
        if expected:
            entry["matches_expected"] = expected in h.values()
        files.append(entry)
    groups: dict[str, list[str]] = {}
    for f in files:
        groups.setdefault(f["sha256"], []).append(f["name"])
    dups = [names for names in groups.values() if len(names) > 1]
    return {"files": files, "duplicates": dups,
            "note": "MD5 and SHA-1 are provided for compatibility only; use SHA-256 for integrity."}


@op("forensics.duplicates", accepts="*", min_inputs=2, max_inputs=500)
def op_duplicates(ctx: Context):
    """Find byte-identical duplicates (SHA-256) and, for images, visually similar files (perceptual hash)."""
    exact = op_hash(ctx)["duplicates"]
    similar = []
    phashes = []
    for name, path in zip(ctx.input_names, ctx.inputs):
        if detect(path).family == "image":
            try:
                phashes.append((name, _dhash(path)))
            except Exception:
                pass
    for i in range(len(phashes)):
        for j in range(i + 1, len(phashes)):
            d = bin(phashes[i][1] ^ phashes[j][1]).count("1")
            if d <= 6:
                similar.append({"a": phashes[i][0], "b": phashes[j][0], "hamming_distance": d})
    return {"exact_duplicates": exact, "visually_similar_images": similar}


def _dhash(path: Path) -> int:
    from .image import load
    im = load(path).convert("L").resize((9, 8))
    px = list(im.getdata())
    bits = 0
    for r in range(8):
        for c in range(8):
            bits = (bits << 1) | (px[r * 9 + c] > px[r * 9 + c + 1])
    return bits


def _embedded(path: Path, fmt: str) -> dict:
    out: dict = {}
    if fmt == "pdf":
        from .pdf import scan_active_content
        import pikepdf
        try:
            with pikepdf.open(path) as pdf:
                out = scan_active_content(pdf)
                out["incremental_updates"] = path.read_bytes().count(b"%%EOF")
        except pikepdf.PasswordError:
            out = {"encrypted": True}
        except Exception as exc:
            out = {"parse_error": str(exc)[:200]}
    elif fmt in ("docx", "xlsx", "pptx", "zip", "epub", "odf"):
        try:
            with zipfile.ZipFile(path) as z:
                infos = z.infolist()
                names = [i.filename for i in infos]
                total = sum(i.file_size for i in infos)
                comp = sum(i.compress_size for i in infos) or 1
                out = {
                    "entries": len(names),
                    "uncompressed_bytes": total,
                    "compression_ratio": round(total / comp, 1),
                    "macros": [n for n in names if n.lower().endswith("vbaproject.bin")],
                    "embedded_objects": [n for n in names if "/embeddings/" in n or "oleObject" in n][:50],
                    "external_relationships": _external_rels(z, names),
                    "media_files": len([n for n in names if "/media/" in n]),
                    "suspicious_paths": [n for n in names if n.startswith("/") or ".." in n.split("/")],
                }
        except zipfile.BadZipFile:
            out = {"parse_error": "Corrupt ZIP container"}
    return out


def _external_rels(z: zipfile.ZipFile, names: list[str]) -> list[str]:
    targets = []
    for n in names:
        if n.endswith(".rels"):
            data = z.read(n)[:200000].decode("utf-8", "ignore")
            for chunk in data.split("<Relationship ")[1:]:
                if 'TargetMode="External"' in chunk:
                    t = chunk.split('Target="', 1)[-1].split('"', 1)[0]
                    targets.append(t[:200])
    return targets[:50]


@op("forensics.analyze", accepts="*", engines=("exiftool",))
def op_analyze(ctx: Context):
    """Signature/MIME/extension verification, hashes, structure, embedded objects and metadata anomalies."""
    from .metadata import extract_metadata
    path, name = ctx.one(), ctx.input_names[0]
    det = detect(path)
    obs: list[dict] = []
    h = hashes(path)
    ext_ok = extension_matches(det.format, name)
    obs.append({"category": "identity", "observation": f"Content signature identifies the file as {det.format} ({det.mime})."})
    if ext_ok is False:
        obs.append({"category": "identity", "severity": "warning",
                    "observation": f"The extension of '{name}' does not match the detected content type ({det.format})."})
    if det.family == "executable":
        obs.append({"category": "identity", "severity": "high", "observation": "The file is an executable program."})

    meta = {}
    try:
        meta = extract_metadata(path, name)
    except Exception as exc:
        obs.append({"category": "metadata", "severity": "info", "observation": f"Metadata could not be read: {exc}"[:300]})
    anomalies = _anomalies(meta) if meta else []
    obs += anomalies
    emb = _embedded(path, det.format)
    if emb.get("javascript_objects"):
        obs.append({"category": "active_content", "severity": "warning", "observation": f"PDF contains {emb['javascript_objects']} JavaScript object(s)."})
    if emb.get("launch_actions"):
        obs.append({"category": "active_content", "severity": "high", "observation": "PDF contains Launch actions."})
    if emb.get("embedded_files"):
        obs.append({"category": "active_content", "severity": "warning", "observation": f"Embedded files: {', '.join(emb['embedded_files'][:5])}."})
    if emb.get("incremental_updates", 0) > 1:
        obs.append({"category": "history", "severity": "info", "observation": f"PDF has {emb['incremental_updates']} revision sections (incremental updates); it was modified after initial creation or signed."})
    if emb.get("macros"):
        obs.append({"category": "active_content", "severity": "high", "observation": "Document contains VBA macros."})
    if emb.get("external_relationships"):
        obs.append({"category": "active_content", "severity": "warning", "observation": f"Document references {len(emb['external_relationships'])} external resource(s) (possible tracking or template injection)."})
    if emb.get("compression_ratio", 0) > 100:
        obs.append({"category": "structure", "severity": "warning", "observation": "Extremely high compression ratio (possible decompression bomb)."})
    if emb.get("suspicious_paths"):
        obs.append({"category": "structure", "severity": "high", "observation": "Archive contains path-traversal entries."})

    sev = [o.get("severity") for o in obs]
    assessment = ("High-risk indicators present; handle in an isolated environment." if "high" in sev else
                  "Some indicators warrant review." if "warning" in sev else "No risk indicators were observed.")
    report = {
        "file": {"name": name, "size": path.stat().st_size, "detected_format": det.format, "mime": det.mime,
                 "extension_matches": ext_ok},
        "hashes": h,
        "observations": obs,
        "embedded_content": emb,
        "metadata_summary": meta.get("summary") if meta else None,
        "gps": meta.get("gps") if meta else None,
        "assessment": {"summary": assessment, "basis": "Derived only from the observations listed above."},
        "limitations": LIMITATIONS,
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }
    if ctx.params.get("report", True):
        _evidence_pdf(ctx.output(f"{ctx.stem()}-forensic-report.pdf"), report)
        ctx.output(f"{ctx.stem()}-forensic-report.json").write_text(json.dumps(report, indent=2, default=str, ensure_ascii=False))
    return report


def _parse_exif_dt(v):
    if not v or not isinstance(v, str):
        return None
    for fmt in ("%Y:%m:%d %H:%M:%S%z", "%Y:%m:%d %H:%M:%S", "%Y:%m:%d %H:%M:%S.%f%z", "%Y:%m:%d %H:%M:%S.%f"):
        try:
            return datetime.strptime(v.replace("Z", "+0000")[:30], fmt)
        except ValueError:
            continue
    return None


def _anomalies(meta: dict) -> list[dict]:
    out = []
    s = meta.get("summary", {})
    created, modified = _parse_exif_dt(s.get("created")), _parse_exif_dt(s.get("modified"))
    if created and modified and modified.replace(tzinfo=None) < created.replace(tzinfo=None):
        out.append({"category": "metadata", "severity": "warning",
                    "observation": f"Recorded modification date ({s['modified']}) precedes creation date ({s['created']})."})
    now = datetime.now()
    for label, d in (("creation", created), ("modification", modified)):
        if d and d.replace(tzinfo=None) > now:
            out.append({"category": "metadata", "severity": "warning", "observation": f"Recorded {label} date is in the future."})
    sw = str(s.get("software") or "")
    editors = ("photoshop", "gimp", "lightroom", "snapseed", "affinity", "pixelmator", "canva", "paint.net")
    if any(e in sw.lower() for e in editors):
        out.append({"category": "metadata", "severity": "info", "observation": f"Software tag indicates processing by an editor: {sw}."})
    if meta.get("file", {}).get("family") == "image" and not s.get("camera") and meta.get("field_count", 0) < 15:
        out.append({"category": "metadata", "severity": "info",
                    "observation": "Very little camera metadata is present (may have been stripped, screenshotted or re-encoded)."})
    groups = meta.get("groups", {})
    if any("XMP-xmpMM" in g for g in groups):
        hist = groups.get("XMP-xmpMM", {})
        if hist.get("HistoryAction"):
            out.append({"category": "history", "severity": "info", "observation": f"XMP edit history recorded: {str(hist.get('HistoryAction'))[:200]}."})
    return out


def _evidence_pdf(path: Path, r: dict):
    import pymupdf
    doc = pymupdf.open()
    page = doc.new_page(width=595, height=842)
    y = 50

    def line(t, size=9, bold=False, color=(0.1, 0.13, 0.25)):
        nonlocal page, y
        for i in range(0, max(len(t), 1), 100):
            if y > 800:
                page = doc.new_page(width=595, height=842)
                y = 50
            page.insert_text((48, y), t[i:i + 100], fontsize=size, fontname="hebo" if bold else "helv", color=color)
            y += size + 5

    line("TrustData MetaStudio — Digital Evidence Report", 15, True)
    line(f"Generated {r['generated_at']}", 8, color=(0.4, 0.45, 0.55))
    y += 8
    line("1. Subject file", 11, True)
    for k, v in r["file"].items():
        line(f"{k}: {v}")
    y += 4
    line("2. Cryptographic hashes", 11, True)
    for k, v in r["hashes"].items():
        line(f"{k.upper()}: {v}", 8)
    y += 4
    line("3. Observations (factual)", 11, True)
    for o in r["observations"]:
        line(f"[{(o.get('severity') or 'info').upper()}] {o['observation']}")
    y += 4
    line("4. Assessment (interpretation)", 11, True)
    line(r["assessment"]["summary"])
    line(r["assessment"]["basis"], 8)
    y += 4
    line("5. Limitations", 11, True)
    line(r["limitations"], 8)
    doc.set_metadata({"title": "Digital evidence report", "creator": "TrustData MetaStudio"})
    doc.save(path)


@op("forensics.verify_integrity", accepts="*", min_inputs=1, max_inputs=2)
def op_verify(ctx: Context):
    """Verify a file against an expected SHA-256, or confirm two files are byte-identical."""
    if len(ctx.inputs) == 2:
        a, b = hashes(ctx.inputs[0])["sha256"], hashes(ctx.inputs[1])["sha256"]
        return {"identical": a == b, "sha256_a": a, "sha256_b": b}
    expected = str(ctx.params.get("expected_sha256", "")).strip().lower()
    actual = hashes(ctx.one())["sha256"]
    return {"sha256": actual, "expected": expected or None, "verified": (actual == expected) if expected else None}
