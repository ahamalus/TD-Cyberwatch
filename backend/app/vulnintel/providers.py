"""Adapters for the vulnerability intelligence sources. Each one is independent: it raises
:class:`ProviderError` with a plain explanation when its source cannot answer, and never guesses.

* :class:`WordPressOrg`: latest WordPress release; latest version and status (open, closed, not hosted) of a
  plugin or theme on wordpress.org. Public, no key.
* :class:`Wordfence`: the Wordfence Intelligence scanner feed (every known WordPress core/plugin/theme
  vulnerability with affected version ranges). Needs a free API key. Its documentation could not be read from the
  development sandbox, so parsing is defensive and ``python -m app.cli wordfence-check`` validates the live
  response on the server.
* :class:`Nvd`: NVD CVE API 2.0 for CVSS scores and CISA Known Exploited Vulnerabilities (KEV) data. Optional key.

All responses are untrusted input: sizes are bounded, fields are type-checked and clipped, links are kept only
when they are http(s).
"""

from __future__ import annotations

import json
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from app.core.config import get_settings

_SLUG = re.compile(r"^[a-z0-9][a-z0-9._-]{0,199}$")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_TYPES = ("core", "plugin", "theme")

# Tests replace this to avoid waiting between NVD requests.
sleep = time.sleep


class ProviderError(Exception):
    def __init__(self, provider: str, message: str, state: str = "error"):
        super().__init__(message)
        self.provider, self.message, self.state = provider, message, state


@dataclass
class HttpResult:
    status: int
    body: bytes
    truncated: bool


def _get(provider: str, url: str, params: dict | None = None, headers: dict | None = None,
         max_bytes: int = 4 * 1024 * 1024, timeout: float = 30.0) -> HttpResult:
    from app.core.http import pinned_request

    try:
        resp = pinned_request("GET", url, allowed_ports=[443], params=params, timeout=timeout,
                              max_body_bytes=max_bytes, headers={"Accept": "application/json", **(headers or {})})
    except Exception as exc:  # noqa: BLE001 - network problems become a provider error, never a crash
        raise ProviderError(provider, f"Could not connect ({type(exc).__name__}: {str(exc)[:200]}).")
    return HttpResult(resp.status_code, resp.body, resp.truncated)


def _json(provider: str, body: bytes) -> Any:
    try:
        return json.loads(body)
    except ValueError:
        raise ProviderError(provider, "The response was not valid JSON.")


def _text(v: Any, limit: int) -> str | None:
    return v.strip()[:limit] if isinstance(v, str) and v.strip() else None


def _version(v: Any) -> str | None:
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        v = str(v)
    return v.strip()[:64] if isinstance(v, str) and v.strip() and len(v.strip()) <= 64 else None


# ---------------------------------------------------------------- wordpress.org


@dataclass
class ReleaseInfo:
    status: str  # ok | closed | not_found
    latest_version: str | None = None
    closed_reason: str | None = None
    closed_date: str | None = None
    last_updated: str | None = None
    detail: str | None = None


class WordPressOrg:
    name = "wordpress_org"

    def __init__(self) -> None:
        self.base = get_settings().wordpress_api_base.rstrip("/")

    def core_latest(self) -> str:
        r = _get(self.name, f"{self.base}/core/version-check/1.7/")
        if r.status != 200 or r.truncated:
            raise ProviderError(self.name, f"WordPress release check answered HTTP {r.status}.")
        doc = _json(self.name, r.body)
        offers = doc.get("offers") if isinstance(doc, dict) else None
        latest = _version(offers[0].get("current")) if isinstance(offers, list) and offers and isinstance(
            offers[0], dict) else None
        if not latest:
            raise ProviderError(self.name, "The WordPress release check did not name a current version.")
        return latest

    def component(self, component_type: str, slug: str) -> ReleaseInfo:
        if component_type not in ("plugin", "theme") or not _SLUG.match(slug):
            return ReleaseInfo("not_found", detail="Not a wordpress.org component name.")
        kind = "plugins" if component_type == "plugin" else "themes"
        action = "plugin_information" if component_type == "plugin" else "theme_information"
        r = _get(self.name, f"{self.base}/{kind}/info/1.2/", params={"action": action, "request[slug]": slug})
        if r.truncated or r.status not in (200, 404):
            raise ProviderError(self.name, f"wordpress.org answered HTTP {r.status} for the {component_type} {slug}.")
        try:
            doc = json.loads(r.body) if r.body.strip() else None
        except ValueError:
            doc = None
        if isinstance(doc, dict) and _version(doc.get("version")) and not doc.get("error"):
            return ReleaseInfo("ok", _version(doc.get("version")), last_updated=_text(doc.get("last_updated"), 64))
        if isinstance(doc, dict) and (doc.get("closed") or str(doc.get("error", "")).lower() == "closed"):
            return ReleaseInfo("closed", closed_reason=_text(doc.get("reason_text") or doc.get("reason"), 200),
                               closed_date=_text(doc.get("closed_date"), 32),
                               detail=_text(doc.get("description"), 500))
        if r.status == 404 or doc is False or doc is None or (isinstance(doc, dict) and doc.get("error")):
            return ReleaseInfo("not_found", detail=f"Not hosted on wordpress.org (premium, custom or renamed "
                                                   f"{component_type}).")
        raise ProviderError(self.name, f"Unexpected wordpress.org answer for the {component_type} {slug}.")


# ---------------------------------------------------------------- Wordfence


@dataclass
class VulnRecord:
    external_id: str
    component_type: str
    slug: str
    title: str
    cve: str | None
    cvss_score: float | None
    cvss_rating: str | None
    affected: list[dict]  # [] means the ranges could not be read: treated as "potentially vulnerable"
    patched_versions: list[str]
    references: list[str]
    published_at: str | None
    updated_at: str | None


@dataclass
class FeedStats:
    vulnerabilities: int = 0
    records: int = 0
    skipped_informational: int = 0
    skipped_invalid: int = 0
    unreadable_ranges: int = 0
    by_type: Counter = field(default_factory=Counter)
    missing: Counter = field(default_factory=Counter)  # field name -> vulnerabilities without it

    def as_dict(self) -> dict:
        return {"vulnerabilities": self.vulnerabilities, "records": self.records,
                "skipped_informational": self.skipped_informational, "skipped_invalid": self.skipped_invalid,
                "unreadable_ranges": self.unreadable_ranges, "by_type": dict(self.by_type),
                "missing_fields": dict(self.missing)}


def _ranges(av: Any) -> list[dict] | None:
    items = list(av.values()) if isinstance(av, dict) else av if isinstance(av, list) else None
    if not items:
        return None
    out = []
    for r in items:
        if not isinstance(r, dict):
            return None
        lo, hi = _version(r.get("from_version")) or "*", _version(r.get("to_version")) or "*"
        if "from_version" not in r and "to_version" not in r:
            return None
        out.append({"from": lo, "from_inclusive": r.get("from_inclusive", True) is not False,
                    "to": hi, "to_inclusive": r.get("to_inclusive", True) is not False})
    return out


def _cve(v: Any) -> str | None:
    if isinstance(v, list):
        v = next((x for x in v if isinstance(x, str)), None)
    v = v.strip().upper() if isinstance(v, str) else None
    return v if v and _CVE.match(v) else None


def normalise_feed(doc: Any) -> tuple[list[VulnRecord], FeedStats]:
    """Wordfence scanner feed -> one record per affected (type, slug). Accepts the documented shape (an object of
    vulnerabilities keyed by id) and a plain list of vulnerabilities with an ``id`` field."""
    stats = FeedStats()
    if isinstance(doc, dict):
        items = [(str(k), v) for k, v in doc.items()]
    elif isinstance(doc, list):
        items = [(str(v.get("id")), v) for v in doc if isinstance(v, dict)]
    else:
        raise ProviderError("wordfence", f"Unexpected feed format ({type(doc).__name__}).")
    out: list[VulnRecord] = []
    for vid, v in items:
        if not isinstance(v, dict):
            stats.skipped_invalid += 1
            continue
        stats.vulnerabilities += 1
        for f in ("title", "software", "cvss", "cve", "references", "published"):
            if not v.get(f):
                stats.missing[f] += 1
        if v.get("informational") is True:
            stats.skipped_informational += 1
            continue
        ext = _text(v.get("id"), 100) or vid[:100]
        title = _text(v.get("title"), 500)
        software = v.get("software")
        if not ext or not title or not isinstance(software, list):
            stats.skipped_invalid += 1
            continue
        cvss = v.get("cvss") if isinstance(v.get("cvss"), dict) else {}
        score = cvss.get("score")
        score = float(score) if isinstance(score, (int, float)) and not isinstance(score, bool) and 0 <= score <= 10 \
            else None
        refs = [x[:500] for x in (v.get("references") or []) if isinstance(x, str) and x.startswith(("https://",
                                                                                                        "http://"))][:5]
        for sw in software:
            if not isinstance(sw, dict):
                stats.skipped_invalid += 1
                continue
            ctype, slug = sw.get("type"), sw.get("slug")
            if ctype not in _TYPES or not isinstance(slug, str) or not _SLUG.match(slug.lower()):
                stats.skipped_invalid += 1
                continue
            ranges = _ranges(sw.get("affected_versions"))
            if ranges is None:
                stats.unreadable_ranges += 1
            patched = [p for p in (_version(x) for x in (sw.get("patched_versions") or [])
                                   if isinstance(sw.get("patched_versions"), list)) if p][:10]
            out.append(VulnRecord(ext, ctype, slug.lower(), title, _cve(v.get("cve")), score,
                                  _text(cvss.get("rating"), 16), ranges or [], patched, refs,
                                  _text(v.get("published"), 40), _text(v.get("updated"), 40)))
            stats.records += 1
            stats.by_type[ctype] += 1
    return out, stats


class Wordfence:
    name = "wordfence"

    def __init__(self) -> None:
        s = get_settings()
        self.key, self.url, self.max_bytes = s.wordfence_api_key, s.wordfence_feed_url, s.wordfence_max_feed_mb << 20

    @property
    def configured(self) -> bool:
        return bool(self.key)

    def fetch_raw(self) -> HttpResult:
        if not self.key:
            raise ProviderError(self.name, "Not configured: set CW_WORDFENCE_API_KEY (free key from wordfence.com).",
                                "not_configured")
        return _get(self.name, self.url, headers={"Authorization": f"Bearer {self.key}"}, max_bytes=self.max_bytes,
                    timeout=180.0)

    def fetch(self) -> tuple[list[VulnRecord], FeedStats]:
        r = self.fetch_raw()
        if r.status in (401, 403):
            raise ProviderError(self.name, f"The API key was rejected (HTTP {r.status}). Check CW_WORDFENCE_API_KEY.")
        if r.status == 429:
            raise ProviderError(self.name, "Rate limited by Wordfence (HTTP 429); the next refresh retries.")
        if r.status != 200:
            raise ProviderError(self.name, f"The feed answered HTTP {r.status}.")
        if r.truncated:
            raise ProviderError(self.name, f"The feed is larger than {self.max_bytes >> 20} MB "
                                           "(CW_WORDFENCE_MAX_FEED_MB); it was not used.")
        records, stats = normalise_feed(_json(self.name, r.body))
        if stats.vulnerabilities and not records:
            raise ProviderError(self.name, "The feed contained entries but none could be read; its format may have "
                                           "changed. Run `python -m app.cli wordfence-check`.")
        if not stats.vulnerabilities:
            raise ProviderError(self.name, "The feed was empty.")
        return records, stats


# ---------------------------------------------------------------- NVD


@dataclass
class CveInfo:
    cve_id: str
    status: str  # ok | not_found
    base_score: float | None = None
    severity: str | None = None
    description: str | None = None
    kev: bool = False
    kev_added: str | None = None
    kev_due: str | None = None
    kev_action: str | None = None


def parse_nvd(cve_id: str, doc: Any) -> CveInfo:
    vulns = doc.get("vulnerabilities") if isinstance(doc, dict) else None
    if not isinstance(vulns, list) or not vulns:
        return CveInfo(cve_id, "not_found")
    cve = vulns[0].get("cve") if isinstance(vulns[0], dict) else None
    if not isinstance(cve, dict):
        return CveInfo(cve_id, "not_found")
    info = CveInfo(cve_id, "ok")
    metrics = cve.get("metrics") if isinstance(cve.get("metrics"), dict) else {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if not isinstance(entries, list) or not entries:
            continue
        primary = next((e for e in entries if isinstance(e, dict) and e.get("type") == "Primary"), entries[0])
        data = primary.get("cvssData") if isinstance(primary, dict) else None
        if isinstance(data, dict) and isinstance(data.get("baseScore"), (int, float)):
            info.base_score = float(data["baseScore"])
            info.severity = _text(data.get("baseSeverity") or primary.get("baseSeverity"), 16)
            break
    for d in cve.get("descriptions") or []:
        if isinstance(d, dict) and d.get("lang") == "en":
            info.description = _text(d.get("value"), 4000)
            break
    if cve.get("cisaExploitAdd"):
        info.kev = True
        info.kev_added = _text(cve.get("cisaExploitAdd"), 32)
        info.kev_due = _text(cve.get("cisaActionDue"), 32)
        info.kev_action = _text(cve.get("cisaRequiredAction"), 1000)
    return info


class Nvd:
    name = "nvd"

    def __init__(self) -> None:
        s = get_settings()
        self.key, self.base = s.nvd_api_key, s.nvd_api_base
        # NVD's published limits: 5 requests per 30 s without a key, 50 with one.
        self.pause = 0.7 if self.key else 6.5
        self._last = 0.0

    def lookup(self, cve_id: str) -> CveInfo:
        if not _CVE.match(cve_id):
            return CveInfo(cve_id, "not_found")
        wait = self._last + self.pause - time.monotonic()
        if self._last and wait > 0:
            sleep(wait)
        self._last = time.monotonic()
        r = _get(self.name, self.base, params={"cveId": cve_id},
                 headers={"apiKey": self.key} if self.key else None, max_bytes=2 * 1024 * 1024)
        if r.status == 404:
            return CveInfo(cve_id, "not_found")
        if r.status in (403, 429, 503):
            raise ProviderError(self.name, f"NVD rate limit or outage (HTTP {r.status}); remaining CVEs are retried "
                                           "on the next refresh." + ("" if self.key else " An NVD API key "
                                                                     "(CW_NVD_API_KEY) raises the limit."))
        if r.status != 200 or r.truncated:
            raise ProviderError(self.name, f"NVD answered HTTP {r.status}.")
        return parse_nvd(cve_id, _json(self.name, r.body))
