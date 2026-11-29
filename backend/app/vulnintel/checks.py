"""Server-side validation of the Wordfence Intelligence feed (``python -m app.cli wordfence-check``).

The Wordfence documentation could not be read from the development sandbox, so the adapter is built defensively
from the known feed shape. This check fetches the real feed with the configured key and reports, field by field,
whether the response matches what the adapter expects. It prints field names and counts only, never the key and
never more than one sample entry. Nothing is stored.
"""

from __future__ import annotations

import json
import time
from collections import Counter
from typing import Any

from app.vulnintel.providers import ProviderError, Wordfence, normalise_feed


def check_wordfence() -> tuple[bool, list[str]]:
    lines: list[str] = []
    ok = True

    def res(state: str, text: str) -> None:
        nonlocal ok
        if state == "FAIL":
            ok = False
        lines.append(f"{state:4}  {text}")

    wf = Wordfence()
    if not wf.configured:
        res("FAIL", "CW_WORDFENCE_API_KEY is not set (free key: wordfence.com > Wordfence Intelligence).")
        return False, lines
    res("PASS", f"API key is set; feed URL {wf.url}")
    started = time.monotonic()
    try:
        r = wf.fetch_raw()
    except ProviderError as exc:
        res("FAIL", exc.message)
        return False, lines
    secs = time.monotonic() - started
    size = f"{len(r.body) / 1_048_576:.1f} MB in {secs:.1f} s"
    if r.status in (401, 403):
        res("FAIL", f"HTTP {r.status}: the key was rejected ({size}).")
        return False, lines
    if r.status != 200:
        res("FAIL", f"HTTP {r.status} ({size}): {r.body[:200].decode('utf-8', 'replace')!r}")
        return False, lines
    if r.truncated:
        res("FAIL", f"Feed exceeds CW_WORDFENCE_MAX_FEED_MB ({wf.max_bytes >> 20} MB); raise it.")
        return False, lines
    res("PASS", f"HTTP 200, {size}")
    try:
        doc = json.loads(r.body)
    except ValueError as exc:
        res("FAIL", f"Not valid JSON: {exc}")
        return False, lines
    if isinstance(doc, dict):
        res("PASS", f"Top level is an object of {len(doc)} entries keyed by vulnerability id (expected shape)")
        entries = list(doc.values())
    elif isinstance(doc, list):
        res("WARN", f"Top level is a list of {len(doc)} entries (handled, but not the documented shape)")
        entries = doc
    else:
        res("FAIL", f"Top level is {type(doc).__name__}; expected an object")
        return False, lines

    entries = [e for e in entries if isinstance(e, dict)]
    keys: Counter = Counter()
    sw_keys: Counter = Counter()
    types: Counter = Counter()
    for e in entries:
        keys.update(e.keys())
        for sw in e.get("software") or []:
            if isinstance(sw, dict):
                sw_keys.update(sw.keys())
                types[str(sw.get("type"))] += 1
    n = len(entries) or 1

    def pct(c: int, total: int = n) -> str:
        return f"{100 * c / (total or 1):.1f}%"

    lines.append("      Vulnerability fields (share of entries): "
                 + ", ".join(f"{k} {pct(c)}" for k, c in keys.most_common(20)))
    total_sw = sum(types.values())
    lines.append("      Software fields (share of software entries): "
                 + ", ".join(f"{k} {pct(c, total_sw)}" for k, c in sw_keys.most_common(15)))
    lines.append(f"      Software types: {dict(types)}")
    for field, need in (("id", 0.9), ("title", 0.99), ("software", 0.99)):
        share = keys.get(field, 0) / n
        res("PASS" if share >= need else "FAIL", f"'{field}' present in {pct(keys.get(field, 0))} of entries")
    for field in ("cvss", "cve", "references", "published"):
        res("PASS" if keys.get(field, 0) else "WARN", f"'{field}' present in {pct(keys.get(field, 0))} of entries")
    for field in ("type", "slug", "affected_versions", "patched_versions"):
        share = sw_keys.get(field, 0) / (total_sw or 1)
        res("PASS" if share >= 0.95 else ("WARN" if field == "patched_versions" else "FAIL"),
            f"software '{field}' present in {pct(sw_keys.get(field, 0), total_sw)}")

    try:
        records, stats = normalise_feed(doc)
    except ProviderError as exc:
        res("FAIL", f"Adapter could not read the feed: {exc.message}")
        return False, lines
    readable = stats.records - stats.unreadable_ranges
    res("PASS" if stats.records and readable / stats.records >= 0.9 else "FAIL",
        f"Adapter read {stats.records} component records from {stats.vulnerabilities} vulnerabilities "
        f"({stats.skipped_informational} informational skipped, {stats.skipped_invalid} invalid, "
        f"{stats.unreadable_ranges} with unreadable ranges)")
    res("PASS" if stats.records >= 1000 else "WARN", f"Record count {stats.records} (the full feed has tens of "
                                                     "thousands; a small number suggests a partial feed)")
    core = sum(1 for r in records if r.component_type == "core")
    res("PASS" if core else "WARN", f"{core} WordPress core records")
    sample = next((r for r in records if r.component_type == "plugin" and r.affected and r.cve), None) or (
        records[0] if records else None)
    if sample:
        lines.append("      Sample (as stored): " + json.dumps(_sample(sample), default=str)[:800])
    lines.append("RESULT " + ("PASS: the adapter matches the live feed." if ok else
                              "FAIL: the adapter does not match the live feed; see the lines above."))
    return ok, lines


def _sample(r: Any) -> dict:
    return {"id": r.external_id, "type": r.component_type, "slug": r.slug, "title": r.title[:120], "cve": r.cve,
            "cvss": r.cvss_score, "rating": r.cvss_rating, "affected": r.affected[:3],
            "patched": r.patched_versions[:3]}
