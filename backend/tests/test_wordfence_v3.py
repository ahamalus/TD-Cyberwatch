# ruff: noqa: F811 - pytest fixtures imported from tests.test_vulnintel are used as parameters
"""Wordfence Intelligence API v3: endpoints, authentication, error handling (410 = retired API, never "bad key"),
key validation that proves usable data before a key is accepted, the cached feed and its synchronisation, and the
full data flow into the vulnerability engine (plugins, themes, WordPress core) and the Integrations card.

The Wordfence fake (tests/test_vulnintel.py ``wordfence_response``) answers like the live service observed from the
sandbox on 2026-11-29: v1/v2 -> HTTP 410 with Wordfence's "version ... removed" text, v3 without a Bearer key -> 401
JSON:API error. Feed shapes follow Wordfence's own CLI (wordfence/api/intelligence.py)."""

from __future__ import annotations

import json
from datetime import datetime

import pytest
from sqlalchemy import delete, select

from app.core.config import get_settings
from app.db.base import utcnow
from app.db.session import platform_session
from app.models import AuditEvent, IntelProviderStatus, PlatformSetting, VulnerabilityRecord
from app.services import integrations
from app.vulnintel import providers, service
from app.vulnintel.providers import ProviderError, Wordfence, iter_feed, normalise_feed, wordfence_http_error
from tests.test_monitoring_flow import _scan
from tests.test_security import _staff
from tests.test_vendor import wp_site  # noqa: F401 - fixture
from tests.test_vulnintel import (  # noqa: F401 - fixtures
    HELLO_VULN,
    OLD_CORE_VULN,
    RETIRED_BODY,
    _by_slug,
    _refresh,
    _report,
    site,
    v3_production,
    world,
)

THEME_VULN = {
    "id": "wf-theme-1", "title": "Twenty Twenty-Four <= 1.2 - Reflected Cross-Site Scripting", "cve": "CVE-2026-0003",
    "cvss": {"score": 6.1, "rating": "Medium"}, "references": ["https://example.org/theme"],
    "software": [{"type": "theme", "slug": "twentytwentyfour", "patched_versions": ["1.3"],
                  "affected_versions": {"* - 1.2": {"from_version": "*", "from_inclusive": True,
                                                     "to_version": "1.2", "to_inclusive": True}}}]}
CORE_VULN = {
    "id": "wf-core-671", "title": "WordPress Core <= 6.7.1 - Authenticated Stored XSS", "cve": "CVE-2026-0004",
    "cvss": {"score": 5.4, "rating": "Medium"},
    "software": [{"type": "core", "slug": "wordpress", "patched_versions": ["6.7.2"],
                  "affected_versions": {"6.7 - 6.7.1": {"from_version": "6.7", "from_inclusive": True,
                                                         "to_version": "6.7.1", "to_inclusive": True}}}]}
V3 = "https://www.wordfence.com/api/intelligence/v3"


@pytest.fixture
def admin():
    return _staff("wf-admin@trustdata.example.com", ["platform_admin"])


@pytest.fixture(autouse=True)
def _wf_sync():
    synced: list[str] = []

    def run_sync(kind, attempt=0, countdown=0):  # the background jobs, run synchronously in tests
        synced.append("sync" if kind == "full" or not countdown or countdown == 60 else f"retry {attempt} in {countdown}s")
        if countdown > 60:
            return  # an automatic retry: recorded, not run
        with platform_session() as db:
            if kind == "wordfence":
                service.sync_wordfence(db, attempt)
            else:
                service.refresh_wordfence(db)
            db.commit()

    service.set_refresh_dispatcher(run_sync)
    yield synced
    service.set_refresh_dispatcher(None)
    with platform_session() as db:
        for row in db.execute(select(PlatformSetting).where(PlatformSetting.key.like("integration%:%"))).scalars():
            db.delete(row)
        db.flush()
        integrations.apply(db)
        db.commit()


def _wf_item(admin) -> dict:
    return next(i for i in admin.get("/api/v1/admin/integrations").json()["items"] if i["name"] == "wordfence")


# ---------------------------------------------------------------- endpoints, authentication, errors


def test_v3_endpoints_and_bearer_authentication(world):
    wf = Wordfence()
    assert get_settings().wordfence_api_base == V3 and wf.api_version == "v3"
    assert wf.url("production") == f"{V3}/vulnerabilities/production"
    assert wf.url("scanner") == f"{V3}/vulnerabilities/scanner"
    with platform_session() as db:
        assert service.refresh_wordfence(db)["state"] == "ok"
        db.commit()
    assert world.wf_paths == ["/api/intelligence/v3/vulnerabilities/production"], "v3 only, key never in the URL"


def test_http_410_means_retired_api_never_a_bad_key(world, monkeypatch):
    msg = wordfence_http_error(410, RETIRED_BODY, f"{V3[:-2]}v2/vulnerabilities/scanner")
    assert msg.startswith("Retired endpoint (HTTP 410)") and "not a key problem" in msg and "v3" in msg
    assert "has now been removed" in msg, "Wordfence's own explanation is shown"
    assert "invalid" not in msg.lower()
    # A leftover v2 address in the configuration is refused before any request, with the same explanation.
    monkeypatch.setattr(get_settings(), "wordfence_api_base", "https://www.wordfence.com/api/intelligence/v2")
    with pytest.raises(ProviderError) as e:
        Wordfence().probe()
    assert e.value.http_status == 410 and "v1 and v2 were removed" in e.value.message and world.wf_paths == []


@pytest.mark.parametrize("status,start", [
    (400, "Invalid request (HTTP 400)"), (401, "Authentication failed (HTTP 401)"), (403, "Access denied (HTTP 403)"),
    (404, "Not found (HTTP 404)"), (410, "Retired endpoint (HTTP 410)"), (429, "Rate limit exceeded (HTTP 429)"),
    (500, "Wordfence is unavailable (HTTP 500)"), (503, "Wordfence is unavailable (HTTP 503)")])
def test_every_http_error_has_a_meaningful_message(status, start):
    body = json.dumps({"errors": [{"status": status, "detail": "Provider detail."}]}).encode()
    msg = wordfence_http_error(status, body)
    assert msg.startswith(start) and 'Wordfence said: "Provider detail."' in msg


def _hour_passes():
    """Forget the per-key request budget, as if the Wordfence window had passed."""
    with platform_session() as db:
        db.execute(delete(IntelProviderStatus).where(IntelProviderStatus.provider == providers.BUDGET_ROW))
        db.commit()


def test_wordfence_key_limit_reschedules_the_sync_instead_of_waiting(world, monkeypatch, _wf_sync):
    """Live behaviour: HTTP 429 "API key limit exceeded, try again later." without Retry-After."""
    waits: list[float] = []
    monkeypatch.setattr(providers, "sleep", waits.append)
    world.wf_retry_after = None
    world.wf_status = [429]
    with platform_session() as db:
        r = service.sync_wordfence(db, 0)
        db.commit()
        row = db.get(IntelProviderStatus, "wordfence")
        assert r["http_status"] == 429 and "API key limit exceeded" in r["detail"] and r["next_retry_at"]
        assert row.meta["next_retry_at"] == r["next_retry_at"]
    assert waits == [] and len(world.wf_paths) == 1, "no waiting in the worker, no hammering the API"
    delay = int(_wf_sync[0].split(" in ")[1].rstrip("s"))
    assert 3600 <= delay <= 3700, "the retry waits out the hour Wordfence's 429 holds the key"
    # Within that hour nothing is sent, from any caller: the attempt is held back and rescheduled.
    with platform_session() as db:
        r = service.sync_wordfence(db, 1)
        db.commit()
        assert r["state"] == "deferred" and "nothing was sent" in r["detail"] and r["next_retry_at"]
        service.ensure_fresh(db)  # an investigation needing data does not send either
        db.commit()
    assert len(world.wf_paths) == 1
    with platform_session() as db:
        assert service.sync_wordfence(db, len(service.SYNC_RETRY_DELAYS))["next_retry_at"] is None, "then daily"
        db.commit()
    _hour_passes()
    with platform_session() as db:  # the retry succeeds: synced, websites re-evaluated, no retry pending
        r = service.sync_wordfence(db, 1)
        db.commit()
        assert r["state"] == "ok" and "evaluate" in r
        assert db.get(IntelProviderStatus, "wordfence").meta["next_retry_at"] is None
    # The daily refresh schedules the same retries.
    _hour_passes()
    world.wf_status = [429]
    _wf_sync.clear()
    _refresh()
    assert len(_wf_sync) == 1 and _wf_sync[0].startswith("retry 1 in 36")


def test_rate_limits_and_outages_are_retried_with_backoff(world, monkeypatch):
    waits: list[float] = []
    monkeypatch.setattr(providers, "sleep", waits.append)
    world.wf_status = [503, 503]
    with platform_session() as db:
        r = service.refresh_wordfence(db)
        db.commit()
    assert r["state"] == "ok" and len(world.wf_paths) == 3
    assert waits == [1.0, 1.0], "Retry-After is honoured"
    monkeypatch.setattr(get_settings(), "wordfence_retries", 1)
    world.wf_status = [429]
    with platform_session() as db:
        r = service.refresh_wordfence(db)
        db.commit()
        row = db.get(IntelProviderStatus, "wordfence")
        assert r["state"] == "error" and r["http_status"] == 429 and "Rate limit exceeded" in r["detail"]
        assert row.last_failure_at is not None and row.last_success_at is not None, "the earlier sync is kept"
        assert row.last_error.startswith("Rate limit exceeded") and row.meta["http_status"] == 429
        assert db.execute(select(VulnerabilityRecord)).first() is not None, "a failed sync keeps the cache"


def test_one_request_per_key_per_interval_across_callers(admin, world, monkeypatch):
    """Wordfence warns, then suspends, keys that exceed ~1 download per 30 minutes: CyberWatch never does."""
    monkeypatch.setattr(get_settings(), "wordfence_min_interval_minutes", 35)
    with platform_session() as db:
        assert service.refresh_wordfence(db)["state"] == "ok"
        db.commit()
        r = service.refresh_wordfence(db)  # a second sync minutes later
        db.commit()
    assert r["state"] == "deferred" and "about one feed download per key every 30 minutes" in r["detail"]
    assert len(world.wf_paths) == 1, "held back before anything is sent"
    when = providers.next_request_at("wf-test-key")
    assert when is not None and 34 * 60 <= (when - utcnow()).total_seconds() <= 35 * 60
    # Retest from the admin page with the same key: refused with the reason, no request.
    r = admin.post("/api/v1/admin/integrations/wordfence/test")
    assert r.status_code == 422 and "Held back to protect the API key" in r.json()["error"]["message"]
    assert len(world.wf_paths) == 1
    # A different key has its own allowance (it is sent; Wordfence decides).
    r = admin.put("/api/v1/admin/integrations/wordfence", json={"values": {"api_key": "another-key-1234"}})
    assert r.status_code == 422 and "HTTP 401" in r.json()["error"]["message"] and len(world.wf_paths) == 2
    with platform_session() as db:  # the budget never stores the key itself
        budget = db.get(IntelProviderStatus, providers.BUDGET_ROW)
        assert "wf-test-key" not in json.dumps(budget.meta) and "another-key" not in json.dumps(budget.meta)
    # The automatic retry is never scheduled before the allowance returns.
    with platform_session() as db:
        nxt = service.schedule_sync_retry(db, 0)
    assert (datetime.fromisoformat(nxt) - utcnow()).total_seconds() >= 34 * 60


# ---------------------------------------------------------------- JSON parsing


def test_feed_is_parsed_record_by_record():
    body = json.dumps({"a": v3_production(HELLO_VULN), "b": v3_production(OLD_CORE_VULN)}, indent=2).encode()
    pairs = list(iter_feed(body))
    assert [k for k, _ in pairs] == ["a", "b"] and pairs[0][1]["title"].startswith("Hello Dolly")
    assert [k for k, _ in iter_feed(b' [ {"id": "x"} ] ')] == ["x"], "a list is accepted"
    assert list(iter_feed(b"{}")) == []
    cut = body.index(b'"b"') + 30
    assert len(list(iter_feed(body[:cut], partial=True))) == 1, "a cut-off probe keeps whole records"
    for bad in (b"<html>blocked</html>", b'{"a": {"title": }', b'{"a" 1}'):
        with pytest.raises(ProviderError):
            list(iter_feed(bad))


def test_production_and_scanner_records_are_validated():
    from tests.test_vulnintel import v3_scanner

    prod, stats = normalise_feed(iter_feed(json.dumps({"h": v3_production(HELLO_VULN)})), "production")
    h = prod[0]
    assert (h.cve, h.cvss_score, h.cvss_rating) == ("CVE-2026-0001", 9.8, "Critical")
    assert h.cvss_vector.startswith("CVSS:3.1/") and h.cwe == "CWE-434: Unrestricted Upload of File with Dangerous Type"
    assert h.description.startswith("Details of") and h.remediation == "Update to version 1.7.3, or a newer patched version"
    assert stats.feed == "production" and stats.missing.get("description") is None
    scan, stats = normalise_feed(iter_feed(json.dumps({"h": v3_scanner(HELLO_VULN)})), "scanner")
    s = scan[0]
    assert (s.slug, s.patched_versions, s.affected) == ("hello-dolly", ["1.7.3"], h.affected)
    assert s.cve is None and s.description is None and s.remediation is None, "the scanner feed has no such fields"
    assert "cve" not in stats.missing, "missing CVE is expected in the scanner feed"
    bad, stats = normalise_feed(iter([("x", {"id": "x", "title": "t", "software": [{"type": "plugin",
                                                                                   "slug": "../x"}]})]))
    assert bad == [] and stats.skipped_invalid == 1


# ---------------------------------------------------------------- key validation (Save and test)


def test_missing_key_is_refused(admin, world, monkeypatch):
    monkeypatch.setattr(get_settings(), "wordfence_api_key", "")
    integrations._env_originals.pop("wordfence_api_key", None)
    r = admin.put("/api/v1/admin/integrations/wordfence", json={"values": {"api_key": "   "}})
    assert r.status_code == 422 and "required" in r.json()["error"]["message"].lower()
    assert world.wf_paths == []
    assert _wf_item(admin)["status"] == "not_set"


def test_valid_key_connects_syncs_and_feeds_the_card(admin, world, monkeypatch, _wf_sync):
    monkeypatch.setattr(get_settings(), "wordfence_api_key", "")
    world.feed = {v["id"]: v for v in (HELLO_VULN, OLD_CORE_VULN, THEME_VULN, CORE_VULN)}
    r = admin.put("/api/v1/admin/integrations/wordfence", json={"values": {"api_key": "wf-test-key"}})
    assert r.status_code == 200, r.text
    assert r.json()["confirmed"].startswith("Connected: Wordfence Intelligence API v3 accepted the key")
    assert "Hello Dolly" in r.json()["confirmed"] or "WordPress" in r.json()["confirmed"], "real data was read"
    assert _wf_sync == ["sync"], "the full feed is synchronised in the background"
    assert world.wf_paths == ["/api/intelligence/v3/vulnerabilities/production"], \
        "one download: the feed fetched by the key test is imported (Wordfence allows ~1 per key per 30 min)"
    item = r.json()["item"]
    assert item["status"] == "connected" and item["last_test"]["ok"] and item["last_test"]["http_status"] == 200
    intel = item["intel"]
    assert intel["api_version"] == "v3" and intel["feed"] == "production"
    assert intel["endpoint"] == f"{V3}/vulnerabilities/production" and intel["state"] == "ok"
    assert intel["records"] == 4 and intel["vulnerabilities"] == 4 and intel["last_sync_at"]
    assert intel["last_error"] is None
    assert get_settings().wordfence_api_key == "wf-test-key", "applied to the running process"
    with platform_session() as db:
        row = db.get(PlatformSetting, "integration:wordfence")
        assert "wf-test-key" not in json.dumps(row.value) and "ct" in row.value["fields"]["api_key"], "encrypted"
        assert integrations.stored_values(row, "wordfence")["api_key"] == "wf-test-key", "decrypts again"
        rec = db.execute(select(VulnerabilityRecord).where(VulnerabilityRecord.external_id == "wf-hello-1")).scalar_one()
        assert rec.description and rec.remediation and rec.cwe and rec.cvss_vector
    assert "wf-test-key" not in admin.get("/api/v1/admin/integrations").text


def test_rejected_replacement_keeps_the_working_key(admin, world, monkeypatch):
    monkeypatch.setattr(get_settings(), "wordfence_api_key", "")
    assert admin.put("/api/v1/admin/integrations/wordfence",
                     json={"values": {"api_key": "wf-test-key"}}).status_code == 200
    r = admin.put("/api/v1/admin/integrations/wordfence", json={"values": {"api_key": "wf-wrong-key"}})
    assert r.status_code == 422 and r.json()["error"]["details"]["http_status"] == 401
    assert "Authentication failed (HTTP 401)" in r.json()["error"]["message"]
    assert get_settings().wordfence_api_key == "wf-test-key", "the working key is still in use"
    with platform_session() as db:
        row = db.get(PlatformSetting, "integration:wordfence")
        assert integrations.stored_values(row, "wordfence")["api_key"] == "wf-test-key"
        rejected = db.execute(select(AuditEvent).where(AuditEvent.action == "admin.integration_rejected")).scalars().all()
        assert rejected and "wf-wrong-key" not in json.dumps([a.details for a in rejected])
    item = _wf_item(admin)
    assert item["status"] == "connected", "the configuration in use still works"
    assert item["last_rejected"]["http_status"] == 401 and not item["last_rejected"]["ok"]


def test_retest_uses_the_key_in_use_and_reports_failures(admin, world, monkeypatch):
    monkeypatch.setattr(get_settings(), "wordfence_api_key", "wf-test-key")  # from the server .env
    integrations._env_originals.pop("wordfence_api_key", None)
    assert _wf_item(admin)["status"] == "untested" and _wf_item(admin)["source"] == "env"
    r = admin.post("/api/v1/admin/integrations/wordfence/test")
    assert r.status_code == 200 and r.json()["item"]["status"] == "connected"
    monkeypatch.setattr(get_settings(), "wordfence_api_key", "expired-key")
    r = admin.post("/api/v1/admin/integrations/wordfence/test")
    assert r.status_code == 422 and "HTTP 401" in r.json()["error"]["message"]
    item = _wf_item(admin)
    assert item["status"] == "failed" and item["last_test"]["http_status"] == 401
    monkeypatch.setattr(get_settings(), "wordfence_api_key", "")
    r = admin.post("/api/v1/admin/integrations/wordfence/test")
    assert r.status_code == 422 and "Not configured" in r.json()["error"]["message"]


def test_http_200_without_usable_data_is_not_connected(admin, world, monkeypatch):
    monkeypatch.setattr(get_settings(), "wordfence_api_key", "")
    world.feed = {"v1": {"name": "renamed fields", "products": [{"kind": "plugin"}]}}
    r = admin.put("/api/v1/admin/integrations/wordfence", json={"values": {"api_key": "wf-test-key"}})
    assert r.status_code == 422 and "no valid vulnerability record" in r.json()["error"]["message"]
    assert _wf_item(admin)["status"] == "not_set"


# ---------------------------------------------------------------- caching and synchronisation


def test_feed_is_cached_and_not_downloaded_per_scan_or_page(site, world, monkeypatch):
    sess, tid, wid, _ = site
    _refresh()
    downloads = len(world.wf_paths)
    with platform_session() as db:
        assert service.refresh_wordfence(db, force=False)["state"] == "cached"
        service.ensure_fresh(db)
        db.commit()
    assert _scan(sess, tid, wid) == ["succeeded"]
    _report(sess, tid, wid)
    assert len(world.wf_paths) == downloads, "scans, reports and cache checks reuse the cached feed"
    # An expired cache is downloaded again.
    monkeypatch.setattr(get_settings(), "wordfence_cache_hours", 0)
    with platform_session() as db:
        assert service.refresh_wordfence(db, force=False)["state"] == "ok"
        db.commit()
    assert len(world.wf_paths) == downloads + 1


def test_scanner_feed_and_size_fallback(world, monkeypatch):
    monkeypatch.setattr(get_settings(), "wordfence_feed", "scanner")
    with platform_session() as db:
        r = service.refresh_wordfence(db)
        db.commit()
        assert r["feed"] == "scanner" and r["records"] >= 2
        assert db.get(IntelProviderStatus, "wordfence").meta["endpoint"].endswith("/v3/vulnerabilities/scanner")
    assert world.wf_paths[-1] == "/api/intelligence/v3/vulnerabilities/scanner"
    # A production feed larger than the limit falls back to the scanner feed.
    monkeypatch.setattr(get_settings(), "wordfence_feed", "production")
    monkeypatch.setattr(get_settings(), "wordfence_max_feed_mb", 1)
    world.feed = {f"v{i}": {**HELLO_VULN, "id": f"v{i}", "description": "Long advisory text. " * 100}
                  for i in range(1200)}  # production about 3 MB, scanner (no descriptions) under 1 MB
    with platform_session() as db:
        r = service.refresh_wordfence(db)
        db.commit()
        row = db.get(IntelProviderStatus, "wordfence")
        assert r["state"] == "ok" and r["feed"] == "scanner", r
        assert "used the scanner feed" in row.detail and row.meta["note"]
    assert world.wf_paths[-2:] == ["/api/intelligence/v3/vulnerabilities/production",
                                   "/api/intelligence/v3/vulnerabilities/scanner"]


def test_sync_is_scheduled_daily():
    from app.workers.celery_app import celery_app

    jobs = {v["task"]: v for v in celery_app.conf.beat_schedule.values()}
    assert "cw.vuln_intel_refresh" in jobs and jobs["cw.vuln_intel_refresh"]["options"]["queue"] == "checks"


def test_staff_can_start_a_sync(admin, world, _wf_sync):
    r = admin.post("/api/v1/admin/vuln-intel/refresh")
    assert r.status_code == 202 and _wf_sync == ["sync"]


# ---------------------------------------------------------------- data flow into the vulnerability engine


def test_plugins_themes_and_core_are_matched_with_details(site, world):
    sess, tid, wid, _ = site
    world.feed = {v["id"]: v for v in (HELLO_VULN, OLD_CORE_VULN, THEME_VULN, CORE_VULN)}
    assert _scan(sess, tid, wid) == ["succeeded"]
    _refresh()
    rep = _report(sess, tid, wid)
    comps = _by_slug(rep)
    findings = {f["slug"]: f for f in rep["findings"]}
    # Plugin: affected range, patched version, CVE, CVSS, description and remediation from the production feed.
    hello = findings["hello-dolly"]
    assert comps["hello-dolly"]["classification"] == "confirmed_vulnerable"
    assert (hello["cve"], hello["cvss_score"], hello["patched_versions"]) == ("CVE-2026-0001", 9.8, ["1.7.3"])
    assert hello["description"].startswith("Details of") and hello["remediation"].startswith("Update to version 1.7.3")
    assert hello["cwe"].startswith("CWE-434")
    # Theme 1.1 is inside "* - 1.2".
    theme = findings["twentytwentyfour"]
    assert comps["twentytwentyfour"]["classification"] == "confirmed_vulnerable"
    assert (theme["cve"], theme["installed_version"], theme["patched_versions"]) == ("CVE-2026-0003", "1.1", ["1.3"])
    assert "Update to 1.3" in comps["twentytwentyfour"]["detail"]
    # WordPress core 6.7.1 is inside "6.7 - 6.7.1"; the older core vulnerability does not apply.
    core = findings["wordpress"]
    assert comps["wordpress"]["classification"] == "confirmed_vulnerable" and core["cve"] == "CVE-2026-0004"
    assert "Update to 6.7.2" in comps["wordpress"]["detail"]
    assert not any(f["external_id"] == "wf-core-1" for f in rep["findings"])


def test_fix_version_follows_the_installed_branch():
    """Real WordPress core advisories list one patched version per branch (seen in the live v3 feed)."""
    from app.vulnintel.versions import fix_for

    patched = ["4.7.39", "4.8.34", "5.0.31", "6.3.14", "6.4.14", "6.5.14", "7.0.8", "7.1.4"]
    assert fix_for("6.4.1", patched) == "6.4.14", "not 4.7.39, the smallest listed"
    assert fix_for("6.4.14", patched) == "6.5.14" and fix_for("7.1.4", patched) is None
    assert fix_for(None, patched) == "7.1.4" and fix_for("1.0", []) is None
    records, _ = normalise_feed({"c": {"id": "c", "title": "Core", "software": [{
        "type": "core", "slug": "wordpress", "patched_versions": [f"5.{i}.1" for i in range(40)],
        "affected_versions": {"a": {"from_version": "5.0", "to_version": "5.39.0"}}}]}})
    assert len(records[0].patched_versions) == 40, "every branch's patched version is kept"


def test_handoff_is_used_once_and_only_while_fresh(world, monkeypatch):
    body = json.dumps({"h": v3_production(HELLO_VULN)}).encode()
    assert service.save_handoff("production", body)
    with platform_session() as db:
        r = service.refresh_wordfence(db)
        db.commit()
    assert r["state"] == "ok" and r["vulnerabilities"] == 1 and world.wf_paths == [], "imported without downloading"
    assert service.take_handoff("production") is None, "removed once imported"
    service.save_handoff("production", body)
    monkeypatch.setattr(get_settings(), "wordfence_handoff_max_minutes", -1)
    with platform_session() as db:
        r = service.refresh_wordfence(db)
        db.commit()
    assert r["vulnerabilities"] == len(world.feed) and len(world.wf_paths) == 1, "a stale handoff is ignored: downloaded instead"
