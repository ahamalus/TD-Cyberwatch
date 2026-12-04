"""Vulnerability intelligence (Phase 2): provider adapters that fail independently, theme detection, the six
classifications persisted per component, vulnerability findings with remediation history, NVD/KEV enrichment,
the daily refresh, the tenant API, and the server-side Wordfence check."""

from __future__ import annotations

import socket
from datetime import timedelta

import httpx
import pytest
from sqlalchemy import delete, select, update

from app.core.config import get_settings
from app.core.http import set_transport_factory
from app.db.base import utcnow
from app.db.session import platform_session
from app.models import (
    CveRecord,
    IntelProviderStatus,
    SoftwareInstall,
    VulnerabilityFinding,
    Website,
)
from app.monitoring.vendor import THEME, _parse
from app.vulnintel import checks, providers, service, versions
from app.vulnintel.providers import ProviderError, WordPressOrg, normalise_feed, parse_nvd
from tests.test_monitoring_flow import _connect, _scan, _website
from tests.test_security import _staff
from tests.test_vendor import FakeWordPressOrg, wp_site  # noqa: F401 - fixture

HOSTS = ("api.wordpress.org", "downloads.wordpress.org", "www.wordfence.com", "services.nvd.nist.gov")

HELLO_VULN = {
    "id": "wf-hello-1", "title": "Hello Dolly <= 1.7.2 - Unauthenticated Arbitrary File Upload", "cve": "CVE-2026-0001",
    "cvss": {"score": 9.8, "rating": "Critical"}, "references": ["https://example.org/advisory", "javascript:x"],
    "published": "2026-10-01T00:00:00Z",
    "software": [{"type": "plugin", "slug": "hello-dolly", "patched_versions": ["1.7.3"],
                  "affected_versions": {"* - 1.7.2": {"from_version": "*", "from_inclusive": True,
                                                       "to_version": "1.7.2", "to_inclusive": True}}}]}
OLD_CORE_VULN = {  # does not affect 6.7.1
    "id": "wf-core-1", "title": "WordPress < 6.4.3 - Stored XSS", "cve": "CVE-2024-0002",
    "cvss": {"score": 6.4, "rating": "Medium"},
    "software": [{"type": "core", "slug": "wordpress", "patched_versions": ["6.4.3"],
                  "affected_versions": {"* - 6.4.2": {"from_version": "*", "from_inclusive": True,
                                                       "to_version": "6.4.2", "to_inclusive": True}}}]}
NOVER_VULN = {  # plugin whose installed version cannot be read -> potentially vulnerable
    "id": "wf-nover-1", "title": "Mystery Forms <= 3.0 - SQL Injection", "cve": None,
    "cvss": {"score": 8.1, "rating": "High"},
    "software": [{"type": "plugin", "slug": "mystery-forms", "patched_versions": [],
                  "affected_versions": {"* - 3.0": {"from_version": "*", "to_version": "3.0"}}}]}
INFO_ONLY = {"id": "wf-info", "title": "Informational", "informational": True,
             "software": [{"type": "plugin", "slug": "hello-dolly", "affected_versions": {}}]}


RETIRED_BODY = (b"The requested version of this API has now been removed. Consult the Wordfence Intelligence API "
                b"documentation for further details: https://www.wordfence.com/help/wordfence-intelligence")
V3_401 = {"errors": [{"status": 401, "title": "The server encountered an error processing your request.",
                      "detail": "API key must be supplied using a Bearer token."}]}
SCANNER_FIELDS = ("id", "title", "software", "informational", "references", "published", "copyrights")
SCANNER_SW_FIELDS = ("type", "name", "slug", "affected_versions", "patched", "patched_versions")


def v3_production(v: dict) -> dict:
    """A test vulnerability in the v3 production feed shape (fields as validated by Wordfence's CLI)."""
    if not isinstance(v.get("software"), list):
        return v  # a deliberately malformed record is served unchanged
    sw = [{"name": s["slug"].replace("-", " ").title(), "patched": bool(s.get("patched_versions")),
           "remediation": (f"Update to version {s['patched_versions'][0]}, or a newer patched version"
                           if s.get("patched_versions") else "No known patch available. Uninstall the software."),
           **s} for s in v["software"]]
    return {"description": f"Details of {v['title']}.", "cwe": {"id": 434, "name": "Unrestricted Upload of File with "
            "Dangerous Type", "description": "..."} if v.get("cvss") else None, "cve": None, "cve_link": None,
            "researchers": ["A. Researcher"], "updated": "2026-10-02T00:00:00Z", "references": [], "published": None,
            "copyrights": {}, **v, "software": sw,
            "cvss": ({"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", **v["cvss"]} if v.get("cvss") else None)}


def v3_scanner(v: dict) -> dict:
    """The scanner feed keeps only the detection fields."""
    p = v3_production(v)
    if not isinstance(p.get("software"), list):
        return p
    return {k: (p[k] if k != "software" else [{f: s[f] for f in SCANNER_SW_FIELDS if f in s} for s in p[k]])
            for k in SCANNER_FIELDS if k in p}


def wordfence_response(request: httpx.Request, feed: dict, world=None, key: str = "wf-test-key") -> httpx.Response:
    """Wordfence as observed live: v1/v2 answer 410 (HTML text), v3 needs the Bearer key."""
    path = request.url.path
    if world is not None:
        world.wf_paths.append(path)
    if path.startswith(("/api/intelligence/v1/", "/api/intelligence/v2/")):
        return httpx.Response(410, content=RETIRED_BODY, headers={"content-type": "text/html; charset=utf-8"})
    variant = path.removeprefix("/api/intelligence/v3/vulnerabilities/")
    if variant not in ("production", "scanner"):
        return httpx.Response(404, json={"errors": [{"status": 404, "detail": "Not found"}]})
    if request.headers.get("authorization") != f"Bearer {key}":
        return httpx.Response(401, json=V3_401)
    if world is not None and world.wf_status:
        status = world.wf_status.pop(0)
        if status != 200:
            detail = "API key limit exceeded, try again later." if status == 429 else "Service unavailable"
            return httpx.Response(status, json={"errors": [{"status": status, "detail": detail}]},
                                  headers={"retry-after": world.wf_retry_after} if world.wf_retry_after else {})
    shape = v3_production if variant == "production" else v3_scanner
    return httpx.Response(200, json={k: shape(v) for k, v in feed.items()})


class FakeWorld(FakeWordPressOrg):
    """wordpress.org (checksums, versions), Wordfence and NVD, each switchable to fail on its own."""

    def __init__(self):
        super().__init__()
        self.down: set[str] = set()
        self.feed = {v["id"]: v for v in (HELLO_VULN, OLD_CORE_VULN, NOVER_VULN, INFO_ONLY)}
        self.plugins = {"hello-dolly": "1.7.3", "mystery-forms": "3.2"}
        self.themes = {"twentytwentyfour": "1.3"}
        self.nvd_calls = 0
        self.wf_paths: list[str] = []
        self.plugin_meta: dict[str, dict] = {}  # extra wordpress.org fields per plugin (requires, tested, ...)
        self.wf_status: list[int] = []  # statuses to answer first (e.g. [429, 503]) before the feed
        self.wf_retry_after: str | None = "1"  # Retry-After sent with those; None = none (as Wordfence does on 429)

    def handler(self, request: httpx.Request) -> httpx.Response:
        host, path = request.headers["host"], request.url.path
        if host in self.down or (host == "downloads.wordpress.org" and "api.wordpress.org" in self.down):
            return httpx.Response(503)
        if host == "www.wordfence.com":
            return wordfence_response(request, self.feed, self)
        if host == "services.nvd.nist.gov":
            self.nvd_calls += 1
            cve = request.url.params.get("cveId")
            if cve != "CVE-2026-0001":
                return httpx.Response(200, json={"totalResults": 0, "vulnerabilities": []})
            return httpx.Response(200, json={"totalResults": 1, "vulnerabilities": [{"cve": {
                "id": cve, "descriptions": [{"lang": "en", "value": "Arbitrary file upload in Hello Dolly."}],
                "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 9.8,
                                                                                "baseSeverity": "CRITICAL"}}]},
                "cisaExploitAdd": "2026-10-05", "cisaActionDue": "2026-10-26",
                "cisaRequiredAction": "Apply updates per vendor instructions."}}]})
        if host == "api.wordpress.org":
            if path == "/core/version-check/1.7/":
                return httpx.Response(200, json={"offers": [{"current": "6.8.1"}]})
            slug = request.url.params.get("request[slug]")
            if path == "/plugins/info/1.2/":
                if slug == "old-gallery":
                    return httpx.Response(404, json={
                        "error": "closed", "name": "Old Gallery", "slug": slug, "closed": True,
                        "closed_date": "2025-03-01", "reason": "security-issue", "reason_text": "Security Issue"})
                if slug in self.plugins:
                    return httpx.Response(200, json={"name": slug, "slug": slug, "version": self.plugins[slug],
                                                     "last_updated": "2026-11-01 10:00pm GMT",
                                                     **self.plugin_meta.get(slug, {})})
                return httpx.Response(404, json={"error": "Plugin not found."})
            if path == "/themes/info/1.2/":
                if slug in self.themes:
                    return httpx.Response(200, json={"name": slug, "slug": slug, "version": self.themes[slug]})
                return httpx.Response(200, json={"error": "Theme not found"})
        return super().handler(request)


@pytest.fixture
def world(monkeypatch):
    fake = FakeWorld()
    real = socket.getaddrinfo

    def resolve(host, port, *a, **k):
        if host in HOSTS:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.143.164.251", port))]
        return real(host, port, *a, **k)

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    monkeypatch.setattr(get_settings(), "vendor_checksums_enabled", True)
    monkeypatch.setattr(get_settings(), "vuln_intel_enabled", True)
    monkeypatch.setattr(get_settings(), "wordfence_api_key", "wf-test-key")
    monkeypatch.setattr(providers, "sleep", lambda s: None)
    set_transport_factory(lambda: httpx.MockTransport(fake.handler))
    yield fake
    set_transport_factory(None)


@pytest.fixture
def site(alice, sftp_server, wp_site):  # noqa: F811
    """WordPress 6.7.1 with hello-dolly 1.7.2 (vulnerable), a closed plugin, a premium plugin, a plugin without a
    version header and two themes (one outdated, one custom)."""
    plugins = wp_site / "wp-content" / "plugins"
    for slug, header in (("old-gallery", "Plugin Name: Old Gallery\nVersion: 2.0"),
                         ("acme-premium", "Plugin Name: Acme Premium\nVersion: 5.1"),
                         ("mystery-forms", "Plugin Name: Mystery Forms")):
        (plugins / slug).mkdir()
        (plugins / slug / f"{slug}.php").write_text(f"<?php\n/*\n{header}\n*/\n")
    themes = wp_site / "wp-content" / "themes"
    for slug, header in (("twentytwentyfour", "Theme Name: Twenty Twenty-Four\nVersion: 1.1"),
                         ("acme-child", "Theme Name: Acme Child\nVersion: 0.9\nTemplate: twentytwentyfour")):
        (themes / slug).mkdir(parents=True)
        (themes / slug / "style.css").write_text(f"/*\n{header}\n*/\nbody {{}}\n")
    sess, tid = alice
    acct = _connect(sess, tid, sftp_server)
    wid = _website(sess, tid, acct)
    return sess, tid, wid, wp_site


def _report(sess, tid, wid):
    r = sess.get(f"/api/v1/tenants/{tid}/websites/{wid}/vulnerabilities")
    assert r.status_code == 200, r.text
    return r.json()


def _by_slug(rep):
    return {c["slug"]: c for c in rep["components"]}


def _refresh():
    with platform_session() as db:
        result = service.refresh_all(db)
        db.commit()
    return result


# ---------------------------------------------------------------- versions


def test_version_comparison():
    assert versions.compare("6.8", "6.8.0") == 0, "trailing zeros are insignificant"
    assert versions.compare("1.10", "1.9") == 1
    assert versions.compare("6.9-beta2", "6.9") == -1 and versions.compare("6.9-RC1", "6.9-beta2") == 1
    assert versions.compare("2.0.1", "2.0") == 1
    assert versions.compare("trunk", "1.0") is None and versions.is_older(None, "1.0") is None


def test_version_ranges():
    r = {"from": "*", "to": "1.7.2", "to_inclusive": True}
    assert versions.in_range("1.7.2", r) and not versions.in_range("1.7.3", r)
    assert not versions.in_range("1.7.2", {**r, "to_inclusive": False})
    assert versions.in_range("2.0", {"from": "1.5", "from_inclusive": True, "to": "2.1", "to_inclusive": False})
    assert not versions.in_range("1.5", {"from": "1.5", "from_inclusive": False, "to": "*"})
    assert not versions.in_range("1.10", {"from": "*", "to": "1.9"}), "1.10 > 1.9"
    with pytest.raises(versions.RangeUnreadable):
        versions.in_range("1.0", {"from": "*", "to": "latest"})


# ---------------------------------------------------------------- adapters


def test_wordfence_feed_is_parsed_defensively():
    records, stats = normalise_feed({v["id"]: v for v in (HELLO_VULN, NOVER_VULN, INFO_ONLY)} | {
        "bad": "not an object",
        "bad-slug": {"title": "x", "software": [{"type": "plugin", "slug": "../etc"}]},
        "no-range": {"title": "Range missing", "cve": ["CVE-2026-9999"],
                     "software": [{"type": "theme", "slug": "Some-Theme", "affected_versions": {}}]}})
    hello = next(r for r in records if r.slug == "hello-dolly")
    assert hello.cve == "CVE-2026-0001" and hello.cvss_score == 9.8 and hello.patched_versions == ["1.7.3"]
    assert hello.affected == [{"from": "*", "from_inclusive": True, "to": "1.7.2", "to_inclusive": True}]
    assert hello.references == ["https://example.org/advisory"], "only http(s) links are kept"
    theme = next(r for r in records if r.component_type == "theme")
    assert theme.slug == "some-theme" and theme.affected == [] and theme.cve == "CVE-2026-9999"
    assert stats.skipped_informational == 1 and stats.skipped_invalid == 2 and stats.unreadable_ranges == 1
    # A plain list is accepted too; anything else is an error, not an empty "no vulnerabilities" answer.
    assert normalise_feed([HELLO_VULN])[0][0].external_id == "wf-hello-1"
    with pytest.raises(ProviderError):
        normalise_feed("<html>blocked</html>")


def test_nvd_record_is_parsed():
    info = parse_nvd("CVE-2026-0001", {"vulnerabilities": [{"cve": {
        "descriptions": [{"lang": "es", "value": "x"}, {"lang": "en", "value": "Upload flaw"}],
        "metrics": {"cvssMetricV31": [{"type": "Secondary", "cvssData": {"baseScore": 7.0, "baseSeverity": "HIGH"}},
                                      {"type": "Primary", "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]},
        "cisaExploitAdd": "2026-10-05", "cisaActionDue": "2026-10-26", "cisaRequiredAction": "Patch"}}]})
    assert (info.base_score, info.severity, info.description, info.kev, info.kev_due) == (
        9.8, "CRITICAL", "Upload flaw", True, "2026-10-26")
    assert parse_nvd("CVE-2026-0002", {"totalResults": 0, "vulnerabilities": []}).status == "not_found"


def test_wordpress_org_adapter(world):
    wp = WordPressOrg()
    assert wp.core_latest() == "6.8.1"
    assert wp.component("plugin", "hello-dolly").latest_version == "1.7.3"
    closed = wp.component("plugin", "old-gallery")
    assert (closed.status, closed.closed_reason, closed.closed_date) == ("closed", "Security Issue", "2025-03-01")
    assert wp.component("plugin", "acme-premium").status == "not_found"
    assert wp.component("theme", "acme-child").status == "not_found"
    world.down.add("api.wordpress.org")
    with pytest.raises(ProviderError):
        wp.component("plugin", "hello-dolly")


# ---------------------------------------------------------------- theme detection


def test_theme_headers_are_parsed():
    d = _parse("blog/wp-content/themes/astra/style.css",
               b"/*\nTheme Name: Astra\nAuthor: Brainstorm\nVersion: 4.8.3\n*/\n")
    assert (d.product, d.slug, d.root, d.version, d.name) == (THEME, "astra", "blog/", "4.8.3", "Astra")
    assert _parse("wp-content/themes/astra/assets/style.css", b"Theme Name: X") is None, "only the theme's root"
    assert _parse("wp-content/themes/astra/style.css", b"body { color: red }") is None, "needs a Theme Name header"


# ---------------------------------------------------------------- end to end


def test_scan_and_refresh_classify_every_component(site, world):
    sess, tid, wid, web = site
    assert _scan(sess, tid, wid) == ["succeeded"]
    comps = _by_slug(_report(sess, tid, wid))
    assert comps["twentytwentyfour"]["type"] == "theme" and comps["acme-child"]["version"] == "0.9", "themes found"
    assert comps["twentytwentyfour"]["checksum_status"] == "no_checksums"
    # Before the first refresh there is no vulnerability data: nothing is called "no known issues".
    assert {c["classification"] for c in comps.values()} <= {"unavailable", "outdated", "unsupported"}
    assert comps["acme-premium"]["classification"] == "unavailable"

    result = _refresh()
    # Versions were already looked up after the scan, so the refresh uses the cache.
    assert result["wordfence"]["state"] == "ok" and result["wordpress_org"]["state"] in ("ok", "cached")
    rep = _report(sess, tid, wid)
    comps = _by_slug(rep)
    assert rep["vulnerability_data"] == "available" and rep["notes"] == []
    hello = comps["hello-dolly"]
    assert hello["classification"] == "confirmed_vulnerable" and "Update to 1.7.3" in hello["detail"]
    assert comps["mystery-forms"]["classification"] == "potentially_vulnerable", "version unreadable"
    assert comps["old-gallery"]["classification"] == "unsupported" and "Security Issue" in comps["old-gallery"]["detail"]
    assert comps["wordpress"]["classification"] == "outdated" and comps["wordpress"]["latest_version"] == "6.8.1"
    assert comps["twentytwentyfour"]["classification"] == "outdated"
    assert comps["acme-premium"]["classification"] == "no_known_issues" and "not hosted" in comps["acme-premium"]["detail"]
    assert comps["acme-child"]["classification"] == "no_known_issues"
    assert rep["components"][0]["slug"] == "hello-dolly", "most serious first"

    findings = {f["slug"]: f for f in rep["findings"]}
    assert set(findings) == {"hello-dolly", "mystery-forms"}, "the old core vulnerability does not affect 6.7.1"
    f = findings["hello-dolly"]
    assert (f["status"], f["confidence"], f["cve"], f["installed_version"]) == ("open", "confirmed", "CVE-2026-0001",
                                                                                 "1.7.2")
    # NVD enrichment: known exploited (CISA KEV), with the due date and required action.
    assert f["known_exploited"] and f["kev_due"] == "2026-10-26" and f["nvd_description"]
    assert findings["mystery-forms"]["confidence"] == "potential"

    # The customer updates the plugin: the next scan remediates the finding and keeps it as history.
    (web / "wp-content/plugins/hello-dolly/hello.php").write_text(
        "<?php\n/*\nPlugin Name: Hello Dolly\nVersion: 1.7.3\n*/\necho 'hi';\n")
    assert _scan(sess, tid, wid) == ["succeeded"]
    rep = _report(sess, tid, wid)
    f = next(x for x in rep["findings"] if x["slug"] == "hello-dolly")
    assert f["status"] == "remediated" and "Updated from 1.7.2 to 1.7.3" in f["remediation_note"]
    assert _by_slug(rep)["hello-dolly"]["classification"] == "remediated"

    # Removing a component remediates its findings too.
    import shutil

    shutil.rmtree(web / "wp-content/plugins/mystery-forms")
    assert _scan(sess, tid, wid) == ["succeeded"]
    f = next(x for x in _report(sess, tid, wid)["findings"] if x["slug"] == "mystery-forms")
    assert f["status"] == "remediated" and "no longer installed" in f["remediation_note"]

    # The same vulnerable version restored from an old backup reopens the finding.
    (web / "wp-content/plugins/hello-dolly/hello.php").write_text(
        "<?php\n/*\nPlugin Name: Hello Dolly\nVersion: 1.7.2\n*/\necho 'hi';\n")
    assert _scan(sess, tid, wid) == ["succeeded"]
    rep = _report(sess, tid, wid)
    assert next(x for x in rep["findings"] if x["slug"] == "hello-dolly")["status"] == "open"
    with platform_session() as db:
        rows = db.execute(select(VulnerabilityFinding).where(VulnerabilityFinding.slug == "hello-dolly")).scalars()
        assert len(rows.all()) == 1, "one finding per vulnerability, reopened rather than duplicated"


def test_sources_fail_independently(site, world):
    sess, tid, wid, _ = site
    # wordpress.org down, Wordfence and NVD up: vulnerabilities are still found; versions unknown.
    world.down.add("api.wordpress.org")
    assert _scan(sess, tid, wid) == ["succeeded"], "a failing source never fails a scan"
    result = _refresh()
    assert result["wordpress_org"]["state"] == "error" and result["wordfence"]["state"] == "ok"
    rep = _report(sess, tid, wid)
    comps = _by_slug(rep)
    assert comps["hello-dolly"]["classification"] == "confirmed_vulnerable"
    assert comps["wordpress"]["latest_version"] is None
    assert any("wordpress.org" in n for n in rep["notes"])
    states = {p["provider"]: p["state"] for p in rep["providers"]}
    assert states == {"wordpress_org": "error", "wordfence": "ok", "nvd": "ok"}

    # Wordfence down, wordpress.org back: versions are compared, vulnerability status is "unavailable", and the
    # open finding from the last good data is NOT closed for lack of data.
    world.down = {"www.wordfence.com"}
    with platform_session() as db:  # the last good feed is now too old to rely on
        db.execute(update(IntelProviderStatus).where(IntelProviderStatus.provider == "wordfence")
                   .values(last_success_at=utcnow() - timedelta(days=5)))
        db.commit()
    result = _refresh()
    assert result["wordfence"]["state"] == "error" and result["wordpress_org"]["state"] == "ok"
    rep = _report(sess, tid, wid)
    comps = _by_slug(rep)
    assert rep["vulnerability_data"] == "unavailable" and "Vulnerability information unavailable" in rep["notes"][0]
    assert comps["hello-dolly"]["classification"] == "confirmed_vulnerable", "open finding kept"
    assert comps["acme-premium"]["classification"] == "unavailable", "never 'no known issues' without data"
    assert comps["wordpress"]["classification"] == "outdated" and comps["wordpress"]["vuln_info"] == "unavailable"
    assert "Vulnerability information unavailable" in comps["wordpress"]["detail"]

    # NVD rate-limited: recorded on its own, nothing else affected.
    world.down = {"services.nvd.nist.gov"}
    with platform_session() as db:  # forget cached CVEs so NVD is asked again
        db.execute(update(IntelProviderStatus).values(last_success_at=utcnow()))
        db.execute(delete(CveRecord))
        db.commit()
    result = _refresh()
    assert result["nvd"]["state"] == "error" and result["wordfence"]["state"] == "ok"
    assert "rate limit" in {p["provider"]: p for p in _report(sess, tid, wid)["providers"]}["nvd"]["detail"]


def test_without_a_wordfence_key_nothing_is_called_safe(site, world, monkeypatch):
    sess, tid, wid, _ = site
    monkeypatch.setattr(get_settings(), "wordfence_api_key", "")
    _scan(sess, tid, wid)
    result = _refresh()
    assert result["wordfence"]["state"] == "not_configured"
    rep = _report(sess, tid, wid)
    assert "not configured" in rep["notes"][0]
    assert "no_known_issues" not in {c["classification"] for c in rep["components"]}
    assert rep["findings"] == []


def test_switched_off_makes_no_outbound_calls(site, world, monkeypatch):
    sess, tid, wid, _ = site
    monkeypatch.setattr(get_settings(), "vuln_intel_enabled", False)
    monkeypatch.setattr(get_settings(), "vendor_checksums_enabled", False)
    _scan(sess, tid, wid)
    world.calls.clear()
    _refresh()
    assert world.calls == [] and world.nvd_calls == 0
    assert {p["state"] for p in _report(sess, tid, wid)["providers"]} == {"disabled"}


def test_wordfence_key_rejected_is_reported(world, monkeypatch):
    monkeypatch.setattr(get_settings(), "wordfence_api_key", "wrong")
    with platform_session() as db:
        r = service.refresh_wordfence(db)
        db.commit()
        assert r["state"] == "error" and "Authentication failed (HTTP 401)" in r["detail"] and r["http_status"] == 401
        assert db.get(IntelProviderStatus, "wordfence").last_success_at is None


# ---------------------------------------------------------------- API, isolation, schedule


def test_tenant_isolation_and_manual_recheck(site, world, bob):
    sess, tid, wid, _ = site
    _scan(sess, tid, wid)
    _refresh()
    bsess, btid = bob
    assert bsess.get(f"/api/v1/tenants/{btid}/websites/{wid}/vulnerabilities").status_code == 404
    assert bsess.get(f"/api/v1/tenants/{tid}/websites/{wid}/vulnerabilities").status_code in (403, 404)

    ran = []
    service.set_dispatcher(lambda w: ran.append(w))
    try:
        r = sess.post(f"/api/v1/tenants/{tid}/websites/{wid}/vulnerabilities/refresh")
        assert r.status_code == 202 and [str(x) for x in ran] == [wid]
    finally:
        service.set_dispatcher(None)
    # Row-level security: another tenant's session sees no findings at all.
    from app.db.session import tenant_session

    with tenant_session(btid) as db:
        assert db.execute(select(VulnerabilityFinding)).scalars().all() == []
    with platform_session() as db:
        w = db.get(Website, wid)
        assert db.execute(select(SoftwareInstall).where(SoftwareInstall.website_id == w.id)).first()


def test_platform_status_endpoint(world):
    _refresh()
    admin = _staff("intel-admin@trustdata.example.com", ["platform_admin"])
    body = admin.get("/api/v1/admin/vuln-intel").json()
    assert {p["provider"] for p in body["providers"]} == {"wordpress_org", "wordfence", "nvd"}
    assert body["vulnerability_data"] == "available"


def test_daily_refresh_is_scheduled_with_catch_up():
    from app.workers import tasks
    from app.workers.celery_app import celery_app

    entry = celery_app.conf.beat_schedule["vuln-intel-refresh"]
    assert entry["task"] == "cw.vuln_intel_refresh" and entry["options"]["queue"] == "checks"
    assert tasks.DAILY_CATCH_UP["vuln_intel_refresh"] == "cw.vuln_intel_refresh"
    assert tasks.DAILY_QUEUES["vuln_intel_refresh"] == "checks"


# ---------------------------------------------------------------- server-side Wordfence check


def test_wordfence_check_passes_on_the_expected_feed(world):
    world.feed = {f"v{i}": {**HELLO_VULN, "id": f"v{i}"} for i in range(1200)} | {"c": OLD_CORE_VULN}
    ok, lines = checks.check_wordfence()
    text = "\n".join(lines)
    assert ok, text
    assert "RESULT PASS" in text and "wf-test-key" not in text, "the key is never printed"


def test_wordfence_check_fails_on_a_changed_format(world, monkeypatch):
    world.feed = {"v1": {"name": "renamed fields", "products": [{"kind": "plugin"}]}}
    ok, lines = checks.check_wordfence()
    assert not ok and "RESULT FAIL" in "\n".join(lines)
    monkeypatch.setattr(get_settings(), "wordfence_api_key", "")
    ok, lines = checks.check_wordfence()
    assert not ok and "No Wordfence API key" in lines[0]
