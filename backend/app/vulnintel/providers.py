"""Adapters for the vulnerability intelligence sources. Each one is independent: it raises
:class:`ProviderError` with a plain explanation when its source cannot answer, and never guesses.

* :class:`WordPressOrg`: latest WordPress release; latest version and status (open, closed, not hosted) of a
  plugin or theme on wordpress.org. Public, no key.
* :class:`Wordfence`: Wordfence Intelligence API v3 vulnerability feeds (production by default, scanner as the
  lighter fallback): every known WordPress core/plugin/theme vulnerability with affected version ranges. Needs a
  free API key. ``python -m app.cli wordfence-check`` validates the live response on the server.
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
from app.core.logging import get_logger

_SLUG = re.compile(r"^[a-z0-9][a-z0-9._-]{0,199}$")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_TYPES = ("core", "plugin", "theme")

log = get_logger("vulnintel")

# Tests replace this to avoid waiting between NVD requests.
sleep = time.sleep


class ProviderError(Exception):
    def __init__(self, provider: str, message: str, state: str = "error", http_status: int | None = None):
        super().__init__(message)
        self.provider, self.message, self.state, self.http_status = provider, message, state, http_status


@dataclass
class HttpResult:
    status: int
    body: bytes
    truncated: bool
    headers: Any = None


def _get(provider: str, url: str, params: dict | None = None, headers: dict | None = None,
         max_bytes: int = 4 * 1024 * 1024, timeout: float = 30.0) -> HttpResult:
    from app.core.http import pinned_request

    try:
        resp = pinned_request("GET", url, allowed_ports=[443], params=params, timeout=timeout,
                              max_body_bytes=max_bytes, headers={"Accept": "application/json", **(headers or {})})
    except Exception as exc:  # noqa: BLE001 - network problems become a provider error, never a crash
        raise ProviderError(provider, f"Could not connect ({type(exc).__name__}: {str(exc)[:200]}).")
    return HttpResult(resp.status_code, resp.body, resp.truncated, resp.headers)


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
    requires_wp: str | None = None
    tested_wp: str | None = None
    requires_php: str | None = None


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
            return ReleaseInfo("ok", _version(doc.get("version")), last_updated=_text(doc.get("last_updated"), 64),
                               requires_wp=_version(doc.get("requires")) if doc.get("requires") else None,
                               tested_wp=_version(doc.get("tested")) if doc.get("tested") else None,
                               requires_php=_version(doc.get("requires_php")) if doc.get("requires_php") else None)
        if isinstance(doc, dict) and (doc.get("closed") or str(doc.get("error", "")).lower() == "closed"):
            return ReleaseInfo("closed", closed_reason=_text(doc.get("reason_text") or doc.get("reason"), 200),
                               closed_date=_text(doc.get("closed_date"), 32),
                               detail=_text(doc.get("description"), 500))
        if r.status == 404 or doc is False or doc is None or (isinstance(doc, dict) and doc.get("error")):
            return ReleaseInfo("not_found", detail=f"Not hosted on wordpress.org (premium, custom or renamed "
                                                   f"{component_type}).")
        raise ProviderError(self.name, f"Unexpected wordpress.org answer for the {component_type} {slug}.")


# ---------------------------------------------------------------- Wordfence
#
# Wordfence Intelligence API v3 (v1 and v2 were removed and answer HTTP 410). Two feeds, both a JSON object of
# vulnerabilities keyed by their id, authenticated with ``Authorization: Bearer <key>`` (never in the URL):
#
# * production: everything, including description, CVE, CVSS (vector, score, rating), CWE, researchers, updated and
#   per-software ``remediation``. Used by default: CyberWatch shows descriptions and remediation advice.
# * scanner: the detection subset (id, title, software with affected/patched versions, informational, references,
#   published, copyrights). Used when the production feed is larger than CW_WORDFENCE_MAX_FEED_MB.
#
# Field names follow Wordfence's own CLI (github.com/wordfence/wordfence-cli, wordfence/api/intelligence.py), which
# validates the same feeds. Every record is still validated here before it is stored.

WF_API_VERSION = "v3"
WF_FEEDS = ("production", "scanner")
_RETIRED = re.compile(r"/api/intelligence/v[12](/|$)")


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
    description: str | None = None
    remediation: str | None = None
    cwe: str | None = None
    cvss_vector: str | None = None


@dataclass
class FeedStats:
    feed: str = ""
    vulnerabilities: int = 0
    records: int = 0
    skipped_informational: int = 0
    skipped_invalid: int = 0
    unreadable_ranges: int = 0
    by_type: Counter = field(default_factory=Counter)
    missing: Counter = field(default_factory=Counter)  # field name -> vulnerabilities without it

    def as_dict(self) -> dict:
        return {"feed": self.feed, "vulnerabilities": self.vulnerabilities, "records": self.records,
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


def _cwe(v: Any) -> str | None:
    if not isinstance(v, dict):
        return None
    cid, name = v.get("id"), _text(v.get("name"), 150)
    if isinstance(cid, int) and not isinstance(cid, bool):
        return f"CWE-{cid}" + (f": {name}" if name else "")
    return name


_WS = re.compile(r"[ \t\n\r]*")
_DECODER = json.JSONDecoder()


def iter_feed(body: bytes | str, partial: bool = False):
    """Yield ``(key, vulnerability)`` from a feed one entry at a time, without building the whole document in
    memory (the production feed is large). ``partial``: the body was cut short on purpose (a key test): stop quietly
    at the cut instead of failing. A top-level list of objects with an ``id`` is also accepted."""
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else body
    pos = _WS.match(text, 0).end()
    if pos >= len(text) or text[pos] not in "{[":
        raise ProviderError("wordfence", "The feed is not a JSON object.")
    is_list, pos = text[pos] == "[", pos + 1
    try:
        while True:
            pos = _WS.match(text, pos).end()
            if pos < len(text) and text[pos] in "}]":
                return
            if is_list:
                key = None
            else:
                key, pos = _DECODER.raw_decode(text, pos)
                pos = _WS.match(text, pos).end()
                if text[pos] != ":":
                    raise ValueError("expected ':'")
                pos = _WS.match(text, pos + 1).end()
            value, pos = _DECODER.raw_decode(text, pos)
            if is_list:
                key = str(value.get("id")) if isinstance(value, dict) else ""
            yield str(key), value
            pos = _WS.match(text, pos).end()
            if pos < len(text) and text[pos] == ",":
                pos += 1
            elif pos < len(text) and text[pos] in "}]":
                return
            else:
                raise ValueError("expected ',' or the end of the feed")
    except (ValueError, IndexError) as exc:
        if partial:
            return
        raise ProviderError("wordfence", f"The feed is not valid JSON ({str(exc)[:120]}).")


def normalise_feed(doc: Any, feed: str = "") -> tuple[list[VulnRecord], FeedStats]:
    """Wordfence feed -> one validated record per affected (type, slug). ``doc``: the parsed feed (object keyed by id,
    or a list) or the ``(key, value)`` pairs from :func:`iter_feed`."""
    stats = FeedStats(feed=feed)
    if isinstance(doc, dict):
        items = ((str(k), v) for k, v in doc.items())
    elif isinstance(doc, list):
        items = ((str(v.get("id")), v) for v in doc if isinstance(v, dict))
    elif hasattr(doc, "__iter__") and not isinstance(doc, (str, bytes)):
        items = doc
    else:
        raise ProviderError("wordfence", f"Unexpected feed format ({type(doc).__name__}).")
    out: list[VulnRecord] = []
    for vid, v in items:
        if not isinstance(v, dict):
            stats.skipped_invalid += 1
            continue
        stats.vulnerabilities += 1
        for f in ("title", "software", "references", "published") + (
                ("description", "cvss", "cve") if feed != "scanner" else ()):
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
        if isinstance(score, str):
            try:
                score = float(score)
            except ValueError:
                score = None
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
                                   if isinstance(sw.get("patched_versions"), list)) if p][:60]
            out.append(VulnRecord(ext, ctype, slug.lower(), title, _cve(v.get("cve")), score,
                                  _text(cvss.get("rating"), 16), ranges or [], patched, refs,
                                  _text(v.get("published"), 40), _text(v.get("updated"), 40),
                                  _text(v.get("description"), 4000), _text(sw.get("remediation"), 2000),
                                  _cwe(v.get("cwe")), _text(cvss.get("vector"), 200)))
            stats.records += 1
            stats.by_type[ctype] += 1
    return out, stats


def wordfence_http_error(status: int, body: bytes = b"", url: str = "") -> str:
    """A plain explanation of a Wordfence error answer (never mentions or contains the key)."""
    detail = ""
    try:
        doc = json.loads(body[:20000]) if body else None
        err = doc.get("errors")[0] if isinstance(doc, dict) and isinstance(doc.get("errors"), list) else None
        detail = _text(err.get("detail") or err.get("title"), 200) or "" if isinstance(err, dict) else ""
    except (ValueError, IndexError, TypeError, AttributeError):
        detail = ""
    if not detail and body and status == 410:
        detail = _text(body[:300].decode("utf-8", "replace"), 200) or ""
    said = f" Wordfence said: \"{detail}\"" if detail else ""
    if status == 400:
        msg = "Invalid request (HTTP 400): Wordfence did not accept the request."
    elif status == 401:
        msg = "Authentication failed (HTTP 401): the API key is missing or invalid."
    elif status == 403:
        msg = "Access denied (HTTP 403): the key is valid but not allowed to read this feed (check the key's plan)."
    elif status == 404:
        msg = "Not found (HTTP 404): the feed address does not exist; check the configured API address."
    elif status == 410:
        msg = ("Retired endpoint (HTTP 410): this Wordfence Intelligence API version has been removed. This is not a "
               "key problem: the configured API address must use v3" + (f" (called {url})" if url else "") + ".")
    elif status == 429:
        msg = "Rate limit exceeded (HTTP 429): Wordfence asked us to slow down; the next attempt waits longer."
    elif 500 <= status <= 599:
        msg = f"Wordfence is unavailable (HTTP {status}); this is on Wordfence's side, retried automatically."
    else:
        msg = f"Unexpected answer from Wordfence (HTTP {status})."
    return msg + said


def _retry_after(headers: Any) -> float | None:
    try:
        v = float((headers or {}).get("retry-after", ""))
        return v if v >= 0 else None
    except (TypeError, ValueError):
        return None


# ---------------------------------------------------------------- Wordfence request budget (per key)
#
# Wordfence allows about one feed download per key every 30 minutes and warns, then suspends, keys that keep
# exceeding it. Every Wordfence request from any process (API key test, worker sync, CLI check) first reserves a
# slot here, in the database, per key fingerprint (never the key): at most one request per
# CW_WORDFENCE_MIN_INTERVAL_MINUTES, and none for an hour after Wordfence answered HTTP 429. Kept in its own
# intel_provider_status row ("wordfence_budget") so status updates of the sync never overwrite it.

BUDGET_ROW = "wordfence_budget"

RATE_LIMIT_HOLD_SECONDS = 3600


def _fingerprint(key: str) -> str:
    import hashlib

    return hashlib.sha256(key.strip().encode()).hexdigest()[:12]


def _budget(key: str, mutate) -> Any:
    """Run ``mutate(entry, now) -> result`` on this key's budget entry under a row lock, and save it."""
    from datetime import datetime, timezone

    from sqlalchemy import select
    from sqlalchemy.dialects.postgresql import insert as pg_insert

    from app.db.session import platform_session
    from app.models import IntelProviderStatus

    now = datetime.now(timezone.utc)
    with platform_session() as db:
        db.execute(pg_insert(IntelProviderStatus).values(provider=BUDGET_ROW, state="budget", records=0, meta={})
                   .on_conflict_do_nothing(index_elements=["provider"]))
        row = db.execute(select(IntelProviderStatus).where(IntelProviderStatus.provider == BUDGET_ROW)
                         .with_for_update()).scalar_one()
        meta = dict(row.meta or {})
        budgets = dict(meta.get("request_budget") or {})
        fp = _fingerprint(key)
        entry = dict(budgets.get(fp) or {})
        result = mutate(entry, now)
        budgets[fp] = entry
        meta["request_budget"] = dict(sorted(budgets.items(), key=lambda kv: kv[1].get("last_request_at", ""))[-5:])
        row.meta = meta
        db.commit()
    return result


def next_request_at(key: str):
    """When this key may make its next Wordfence request (None = now). Read-only."""
    from datetime import datetime, timedelta, timezone

    from app.db.session import platform_session
    from app.models import IntelProviderStatus

    with platform_session() as db:
        row = db.get(IntelProviderStatus, BUDGET_ROW)
        entry = ((row.meta or {}).get("request_budget") or {}).get(_fingerprint(key)) if row else None
    if not entry:
        return None
    gap = timedelta(minutes=get_settings().wordfence_min_interval_minutes)
    times = []
    if entry.get("last_request_at"):
        times.append(datetime.fromisoformat(entry["last_request_at"]) + gap)
    if entry.get("blocked_until"):
        times.append(datetime.fromisoformat(entry["blocked_until"]))
    when = max(times) if times else None
    return when if when and when > datetime.now(timezone.utc) else None


def reserve_request(key: str) -> None:
    """Take this key's request slot, or raise ProviderError(state="deferred") saying when the next one is allowed."""
    from datetime import datetime, timedelta

    gap = timedelta(minutes=get_settings().wordfence_min_interval_minutes)

    def take(entry: dict, now) -> Any:
        last = datetime.fromisoformat(entry["last_request_at"]) if entry.get("last_request_at") else None
        blocked = datetime.fromisoformat(entry["blocked_until"]) if entry.get("blocked_until") else None
        spaced = (last + gap) if last and gap else None
        wait_until = max([t for t in (spaced, blocked) if t], default=None)
        if wait_until and wait_until > now:
            return wait_until, bool(blocked and blocked >= (spaced or blocked))
        entry["last_request_at"] = now.isoformat()
        return None

    held = _budget(key, take)
    if held is not None:
        wait_until, after_429 = held
        reason = ("Wordfence answered HTTP 429 (rate limit) for this key, so CyberWatch waits an hour" if after_429
                  else "Wordfence allows about one feed download per key every 30 minutes")
        raise ProviderError("wordfence", f"Held back to protect the API key: {reason}. The next request for this key "
                                         f"is allowed after {wait_until:%d %b %H:%M} UTC; nothing was sent.",
                            "deferred", None)


def block_key(key: str, seconds: int = RATE_LIMIT_HOLD_SECONDS) -> None:
    from datetime import timedelta

    def hold(entry: dict, now) -> None:
        entry["blocked_until"] = (now + timedelta(seconds=seconds)).isoformat()

    _budget(key, hold)


class Wordfence:
    name = "wordfence"
    api_version = WF_API_VERSION

    def __init__(self, key: str | None = None, feed: str | None = None) -> None:
        s = get_settings()
        self.key = s.wordfence_api_key if key is None else key
        self.base = s.wordfence_api_base.rstrip("/")
        self.feed = feed or (s.wordfence_feed if s.wordfence_feed in WF_FEEDS else "production")
        self.max_bytes = s.wordfence_max_feed_mb << 20
        self.retries = max(1, s.wordfence_retries)
        self.note = ""  # set by fetch() when the scanner feed was used instead of the production feed

    @property
    def configured(self) -> bool:
        return bool(self.key and self.key.strip())

    def url(self, feed: str | None = None) -> str:
        return f"{self.base}/vulnerabilities/{feed or self.feed}"

    def _check_base(self) -> None:
        if _RETIRED.search(self.base + "/") or not self.base.endswith("/" + WF_API_VERSION):
            raise ProviderError(self.name, f"The configured Wordfence API address {self.base} is not the "
                                           f"{WF_API_VERSION} API (v1 and v2 were removed and answer HTTP 410). Set "
                                           "CW_WORDFENCE_API_BASE to https://www.wordfence.com/api/intelligence/v3 "
                                           "or remove it.", "error", 410)

    def request(self, feed: str, max_bytes: int, timeout: float, retries: int = 1) -> HttpResult:
        """One authenticated GET of a feed, retried with backoff on connection errors, HTTP 429 and 5xx. Logs the
        endpoint, status and Wordfence's message, never the key or the Authorization header."""
        if not self.configured:
            raise ProviderError(self.name, "Not configured: enter the Wordfence Intelligence API key in Admin > "
                                           "Configuration > Integrations (free key from wordfence.com).",
                                "not_configured")
        self._check_base()
        url = self.url(feed)
        delay = 5.0
        reserve_request(self.key)  # counts against the key's allowance (raises "deferred" when spent)
        for attempt in range(1, retries + 1):
            try:
                r = _get(self.name, url, headers={"Authorization": f"Bearer {self.key.strip()}"},
                         max_bytes=max_bytes, timeout=timeout)
            except ProviderError as exc:
                log.warning("wordfence_request_failed", endpoint=url, attempt=attempt, error=exc.message)
                if attempt == retries:
                    raise
                sleep(delay)
                delay *= 3
                continue
            if r.status == 200:
                log.info("wordfence_request", endpoint=url, status=200, bytes=len(r.body), truncated=r.truncated)
                return r
            if r.status == 429:
                block_key(self.key)  # Wordfence said stop: no request for this key for an hour, from any process
            message = wordfence_http_error(r.status, r.body, url)
            log.warning("wordfence_request", endpoint=url, status=r.status, attempt=attempt, provider_message=message)
            wait = _retry_after(r.headers)
            # 5xx: retry here with backoff. 429: Wordfence limits each key for minutes to hours and usually sends no
            # Retry-After, so waiting here would only hold a worker: retry here only for a short Retry-After; the
            # sync job reschedules itself later otherwise (service.sync_wordfence).
            if attempt < retries and (r.status >= 500 or (r.status == 429 and wait is not None and wait <= 60)):
                sleep(min(wait if wait is not None else delay, 300.0))
                delay *= 3
                continue
            raise ProviderError(self.name, message, "error", r.status)
        raise ProviderError(self.name, "No answer from Wordfence.")  # pragma: no cover - loop always returns/raises

    def fetch_raw(self, feed: str | None = None) -> HttpResult:
        return self.request(feed or self.feed, self.max_bytes, 300.0, self.retries)

    def parse(self, body: bytes, feed: str) -> tuple[list[VulnRecord], FeedStats]:
        records, stats = normalise_feed(iter_feed(body), feed)
        if stats.vulnerabilities and not records:
            raise ProviderError(self.name, "The feed contained entries but none could be read; its format may have "
                                           "changed. Run `python -m app.cli wordfence-check`.")
        if not stats.vulnerabilities:
            raise ProviderError(self.name, "The feed was empty.")
        return records, stats

    def fetch(self) -> tuple[list[VulnRecord], FeedStats]:
        """Download and validate the configured feed (production by default). If the production feed is larger than
        the size limit, the lighter scanner feed is used instead and ``note`` says so."""
        feed = self.feed
        r = self.fetch_raw(feed)
        self.note = ""
        if r.truncated and feed == "production":
            self.note = (f"production feed larger than {self.max_bytes >> 20} MB (CW_WORDFENCE_MAX_FEED_MB): used the "
                         "scanner feed, without descriptions")
            log.warning("wordfence_feed_fallback", reason=self.note)
            feed = "scanner"
            r = self.fetch_raw(feed)
        if r.truncated:
            raise ProviderError(self.name, f"The {feed} feed is larger than {self.max_bytes >> 20} MB "
                                           "(CW_WORDFENCE_MAX_FEED_MB); it was not used.")
        return self.parse(r.body, feed)

    def probe(self) -> dict[str, Any]:
        """Prove a key works: one authenticated request to the v3 feed whose answer must be HTTP 200 JSON with valid
        vulnerability records. Wordfence allows about one feed download per key every 30 minutes, so the whole feed
        is downloaded here once and returned in ``body`` for the background import (no second download). Raises
        ProviderError with the HTTP status when it fails."""
        r = self.request(self.feed, self.max_bytes, 180.0, retries=1)
        head = r.body[: 2 << 20]
        pairs = []
        for pair in iter_feed(head, partial=len(r.body) > len(head) or r.truncated):
            pairs.append(pair)
            if len(pairs) >= 25:
                break
        records, _ = normalise_feed(iter(pairs), self.feed)
        if not records:
            raise ProviderError(self.name, "Wordfence answered HTTP 200 but no valid vulnerability record could be "
                                           "read from the feed; its format may have changed (run "
                                           "`python -m app.cli wordfence-check`).", "error", 200)
        sample = records[0]
        return {"api_version": WF_API_VERSION, "feed": self.feed, "endpoint": self.url(), "checked": len(pairs),
                "valid": len(records), "bytes": len(r.body), "body": None if r.truncated else r.body,
                "sample": f"{sample.title[:120]}" + (f" ({sample.cve})" if sample.cve else "")}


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
    vector: str | None = None
    cwe: str | None = None
    cpe_ranges: list = field(default_factory=list)
    source: str | None = None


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
            info.vector = _text(data.get("vectorString"), 200)
            break
    info.source = _text(cve.get("sourceIdentifier"), 120)
    cwes = []
    for w in cve.get("weaknesses") or []:
        for d in (w.get("description") or []) if isinstance(w, dict) else []:
            v = _text(d.get("value"), 40) if isinstance(d, dict) else None
            if v and v.startswith("CWE-") and v not in cwes:
                cwes.append(v)
    info.cwe = ", ".join(cwes[:3]) or None
    info.cpe_ranges = _nvd_ranges(cve)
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


_CPE = re.compile(r"^cpe:2\.3:a:([^:]+):([^:]+):([^:]*):[^:]*:[^:]*:[^:]*:([^:]*):([^:]*):")


def _nvd_ranges(cve: dict) -> list[dict]:
    """NVD's affected ranges for WordPress components (``target_sw`` wordpress), e.g. File Manager free <= 7.2.1 and
    Pro <= 8.3.4. Only "vulnerable" matches are kept; at most 20."""
    out: list[dict] = []
    for conf in cve.get("configurations") or []:
        for node in (conf.get("nodes") or []) if isinstance(conf, dict) else []:
            for m in (node.get("cpeMatch") or []) if isinstance(node, dict) else []:
                if not isinstance(m, dict) or m.get("vulnerable") is False:
                    continue
                cm = _CPE.match(str(m.get("criteria") or ""))
                if not cm or cm.group(5) not in ("wordpress", "*", "-"):
                    continue
                exact = _version(cm.group(3)) if cm.group(3) not in ("*", "-", "") else None
                r = {"product": cm.group(2)[:80], "edition": (cm.group(4) if cm.group(4) not in ("*", "-") else None),
                     "start": exact or _version(m.get("versionStartIncluding") or m.get("versionStartExcluding")),
                     "start_inclusive": bool(exact) or "versionStartExcluding" not in m,
                     "end": exact or _version(m.get("versionEndIncluding") or m.get("versionEndExcluding")),
                     "end_inclusive": bool(exact) or "versionEndExcluding" not in m}
                if r["start"] or r["end"]:
                    out.append(r)
    return out[:20]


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
