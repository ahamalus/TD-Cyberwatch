# ruff: noqa: F811 - pytest fixtures imported from tests.test_vulnintel are used as parameters
"""Regression suite from the CyberWatch vulnerability report of 2026-12-04 (one hosting account with WordPress
installs at the root, demo.trustdata.ng/, shop.trustdata.ng/ and test/).

Advisory titles, CVSS scores and fixed versions are copied from that report. NVD records are the real ones
(tests/fixtures/nvd_regression.json, fetched from the NVD CVE API 2.0). Records the report did not show in full
(for example the separate ranges of WP File Manager's mixed free/Pro advisory) are built from the advisory title and
NVD, and say so where they are used. Nothing here changes a live website.
"""

from __future__ import annotations

import json
import pathlib
from datetime import timedelta
from types import SimpleNamespace

import httpx
from sqlalchemy import select

from app.core.http import set_transport_factory
from app.db.base import utcnow
from app.db.session import tenant_session
from app.models import CodeAnalysis, VulnerabilityFinding, Website
from app.services import investigation
from app.vulnintel import assessment, versions
from app.vulnintel.providers import parse_nvd
from tests.test_monitoring_flow import _scan
from tests.test_vendor import wp_site  # noqa: F401 - fixture
from tests.test_vulnintel import _refresh, site, world  # noqa: F401 - fixtures

NVD = json.loads((pathlib.Path(__file__).parent / "fixtures" / "nvd_regression.json").read_text())["records"]
WP_CORE_PRIVESC_FIXES = ["4.7.40", "4.8.35", "4.9.36", "5.0.32", "5.1.29", "5.2.31", "5.3.28", "5.4.26", "5.5.25",
                         "5.6.24", "5.7.22", "5.8.20", "5.9.21", "6.0.19", "6.1.17", "6.2.16", "6.3.15", "6.4.15",
                         "6.5.15", "6.6.12", "6.7.12", "6.8.13", "6.9.12", "7.0.9", "7.1.5"]
WP_CORE_RCE_FIXES = ["4.7.35", "4.8.30", "4.9.31", "5.0.27", "5.1.24", "5.2.26", "5.3.23", "5.4.21", "5.5.20", "5.6.19",
                     "5.7.17", "5.8.15", "5.9.16", "6.0.14", "6.1.12", "6.2.11", "6.3.10", "6.4.10", "6.5.10", "6.6.7",
                     "6.7.7", "6.8.8", "6.9.7", "7.0.4"]


def nvd(cve_id: str):
    return parse_nvd(cve_id, NVD[cve_id])


def branch_ranges(fixes: list[str]) -> list[dict]:
    """Per-branch affected ranges of a WordPress core advisory: 6.8.0 up to (not including) 6.8.13, and so on."""
    out = []
    for fx in fixes:
        major, minor, _patch = fx.split(".")
        out.append({"from": f"{major}.{minor}.0", "from_inclusive": True, "to": fx, "to_inclusive": False})
    return out


def rec(title, cvss, slug, ranges, patched, *, ctype="plugin", cve=None, vector=None, cwe=None, rating=None,
        external_id=None, description=None):
    return SimpleNamespace(title=title, cvss_score=cvss, cvss_rating=rating, component_type=ctype, slug=slug,
                           affected=ranges, patched_versions=patched, cve=cve, cvss_vector=vector, cwe=cwe,
                           external_id=external_id or cve or title[:30], description=description, remediation=None)


def upto(v, inclusive=True):
    return [{"from": "*", "from_inclusive": True, "to": v, "to_inclusive": inclusive}]


def finding_for(r, installed, *, confidence="confirmed"):
    return SimpleNamespace(title=r.title, cve=r.cve, external_id=r.external_id, installed_version=installed,
                           patched_versions=r.patched_versions, severity=r.cvss_rating, cvss_score=r.cvss_score,
                           slug=r.slug, product="wordpress-plugin", root="", status="open", confidence=confidence,
                           first_detected_at=utcnow(), verification=[])


def codes(flags, blocking=None):
    return {f["code"] for f in flags if blocking is None or f["blocking"] is blocking}


# ---------------------------------------------------------------- the six cases from the report (unit level)


def test_elementor_pro_3_18_2():
    upload = rec("Elementor Pro <= 4.2.1 - Unauthenticated Arbitrary File Upload via Upload Field Array Validation "
                 "Bypass", 9.8, "elementor-pro", upto("4.2.1"), ["4.2.2"], cve="CVE-2026-32475", rating="Critical",
                 vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    xss_pro = rec("Elementor Website Builder Pro <= 3.20.1 - Authententicated (Contributor+) Stored Cross-Site "
                  "Scripting", 6.4, "elementor-pro", upto("3.20.1"), ["3.20.2"], cve="CVE-2024-1364")
    xss_free = rec("Elementor Website Builder <= 3.29.0 - Authenticated (Contributor+) Stored Cross-Site Scripting",
                   6.4, "elementor-pro", upto("3.29.0"), ["3.29.1"], cve="CVE-2024-50555")
    assert codes(assessment.verify(upload, "3.18.2", "Elementor Pro", "elementor-pro", nvd("CVE-2026-32475")),
                 True) == set(), "a genuine Pro advisory is confirmed"
    assert codes(assessment.verify(xss_pro, "3.18.2", "Elementor Pro", "elementor-pro", nvd("CVE-2024-1364")),
                 True) == set(), "'Website Builder Pro' (and the 'Authententicated' typo) are read correctly"
    flags = assessment.verify(xss_free, "3.18.2", "Elementor Pro", "elementor-pro", nvd("CVE-2024-50555"))
    assert "edition_mismatch" in codes(flags, True), "NVD: CVE-2024-50555 is the free Elementor plugin"
    e = assessment.explain(finding_for(upload, "3.18.2"), upload, nvd("CVE-2026-32475"),
                           {"name": "Elementor Pro", "root": "demo.trustdata.ng/"})
    t = e["technical"]
    assert t["authentication"] == "No." and t["who"].startswith("Anyone on the internet")
    assert "4.2.2" in t["fixed_version"] and "demo.trustdata.ng/" in t["component"]
    assert "Unrestricted file upload" in t["how"] and "remote code execution" in t["consequences"]
    assert "Not listed in CISA" in t["exploitation"] and "Within 24 hours" in e["executive"]["urgency"]
    plan = assessment.component_plan({"type": "plugin", "name": "Elementor Pro", "slug": "elementor-pro",
                                      "version": "3.18.2", "root": ""}, SimpleNamespace(
        status="not_found", latest_version=None, closed_reason=None, last_updated=None, requires_wp=None,
        tested_wp=None, requires_php=None), [finding_for(upload, "3.18.2")], "6.8.2")
    assert plan["method"] == "vendor_manual" and plan["recommended_version"] == "4.2.2" and not plan["automatable"]
    assert any("vendor" in n for n in plan["notes"]), "premium: guided manual update only"


def test_kirki_5_1_0():
    rce = rec("Kirki – Freeform Page Builder, Website Builder & Customizer < 6.2.1 - Unauthenticated Remote Code "
              "Execution", 9.8, "kirki", upto("6.2.1", inclusive=False), ["6.2.1"], cve="CVE-2026-16747",
              vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    flags = assessment.verify(rce, "5.1.0", "Kirki Customizer Framework", "kirki", nvd("CVE-2026-16747"))
    assert codes(flags, True) == set(), "Wordfence's range (< 6.2.1, from any version) includes 5.1.0"
    sev = next(f for f in flags if f["code"] == "sources_disagree_severity")
    assert "9.8" in sev["detail"] and "6.5" in sev["detail"] and not sev["blocking"], "NVD scores it 6.5"
    ooi = rec("Kirki <= 6.2.5 - Authenticated (Subscriber+) PHP Object Injection to Administrator Account Takeover "
              "via 'get-single-symbol' AJAX Endpoint", 8.8, "kirki", upto("6.2.5"), ["6.3.0"], cve="CVE-2026-75891")
    who = assessment.explain(finding_for(ooi, "5.1.0"), ooi, None, {"name": "Kirki Customizer Framework"})
    assert "Subscriber" in who["technical"]["who"] and "open registration" in who["technical"]["who"]
    assert "PHP object injection" in who["technical"]["how"] and "title" in who["technical"]["how"]


def test_wp_file_manager_7_2_1():
    # CVE-2023-6825 covers the free plugin up to 7.2.1 and Pro up to 8.3.4 (NVD). A record carrying both ranges
    # under one slug (the advisory is titled "Multiple Versions") is built here to test the mixed-record rule.
    trav = rec("File Manager And File Manager Pro (Multiple Versions) - Directory Traversal", 9.9, "wp-file-manager",
               upto("7.2.1") + upto("8.3.4"), ["7.2.2"], cve="CVE-2023-6825")
    assert codes(assessment.verify(trav, "7.2.1", "WP File Manager", "wp-file-manager", nvd("CVE-2023-6825")),
                 True) == set(), "7.2.1 is vulnerable under every reading: confirmed"
    flags = assessment.verify(trav, "7.2.3", "WP File Manager", "wp-file-manager", nvd("CVE-2023-6825"))
    assert {"patched_inside_range", "sources_disagree_range"} <= codes(flags, True), \
        "7.2.3 is past the free fix 7.2.2 but inside the Pro range: needs verification, never confirmed"
    upload = rec("File Manager <= 8.0.6 - Authenticated (Admin+) Arbitrary File Upload", 8.8, "wp-file-manager",
                 upto("8.0.6"), ["8.0.7"], cve="CVE-2026-82025")
    csrf = rec("File Manager <= 7.2.4 - Cross-Site Request Forgery to Local JS File Inclusion", 8.8, "wp-file-manager",
               upto("7.2.4"), ["7.2.5"], cve="CVE-2024-1538")
    plan = assessment.component_plan(
        {"type": "plugin", "name": "WP File Manager", "slug": "wp-file-manager", "version": "7.2.1", "root": "test/"},
        SimpleNamespace(status="ok", latest_version="8.0.9", closed_reason=None, last_updated="2026-10-01 1:00pm GMT",
                        requires_wp="5.0", tested_wp="7.1", requires_php="7.4"),
        [finding_for(trav, "7.2.1"), finding_for(upload, "7.2.1"), finding_for(csrf, "7.2.1")], "7.1.5")
    assert plan["required_version"] == "8.0.7" and plan["recommended_version"] == "8.0.9"
    assert plan["method"] == "wordpress_org" and plan["automatable"] and plan["maintained"] == "maintained"
    assert "wp-file-manager/advanced" in plan["rollback"] and any("PHP 7.4" in n for n in plan["notes"])
    e = assessment.explain(finding_for(csrf, "7.2.1"), csrf, None, {"name": "WP File Manager"})
    assert "crafted link" in e["technical"]["who"], "CSRF needs a logged-in victim"


def test_all_in_one_wp_migration_7_97():
    poi = rec("All in One WP Migration <= 7.89 - Unauthenticated PHP Object Injection", 7.5, "all-in-one-wp-migration",
              upto("7.89"), ["7.90"], cve="CVE-2024-10942")
    assert not any(versions.in_range("7.97", r) for r in poi.affected), "7.97 > 7.89: not affected (report agrees)"
    assert versions.compare("7.97", "7.110") == -1 and versions.compare("7.108", "7.97") == 1, "numeric, not text"
    sqli = rec("All-in-One WP Migration and Backup <= 7.109 - Unauthenticated Second-Order SQL Injection via Archive "
               "Restore to Remote Code Execution", 8.8, "all-in-one-wp-migration", upto("7.109"), ["7.110"],
               cve="CVE-2026-19949")
    flags = assessment.verify(sqli, "7.97", "All-in-One WP Migration", "all-in-one-wp-migration", nvd("CVE-2026-19949"))
    auth = next(f for f in flags if f["code"] == "sources_disagree_authentication")
    assert not auth["blocking"] and "low-privilege" in auth["detail"], "title: no login; NVD vector: PR:L"
    cred = rec("All-in-One WP Migration and Backup <= 7.110 - Unauthenticated Insufficient Credential Protection via "
               "Authorization Basic Header", 5.3, "all-in-one-wp-migration", upto("7.110"), ["7.111"],
               cve="CVE-2026-89064")
    assert versions.fix_for("7.97", cred.patched_versions) == "7.111"


def test_wordpress_core_6_8_2():
    privesc = rec("WordPress Core 4.3.0 - 7.1.4 - Authenticated (Administrator+) Privilege Escalation to Super "
                  "Administrator via Customizer Menu Preview", 9.1, "wordpress", branch_ranges(WP_CORE_PRIVESC_FIXES),
                  WP_CORE_PRIVESC_FIXES, ctype="core", external_id="1976680b-c49a-4239-8dc7-d9d46530f385")
    rce = rec("WordPress Core <= 7.0.3 - Authenticated (Author+) Remote Code Execution via Malicious File Upload", 8.8,
              "wordpress", branch_ranges(WP_CORE_RCE_FIXES), WP_CORE_RCE_FIXES, ctype="core", cve="CVE-2026-65640")
    assert versions.fix_for("6.8.2", privesc.patched_versions) == "6.8.13", "the 6.8 branch fix, not 4.7.40"
    assert versions.fix_for("6.8.2", rce.patched_versions) == "6.8.8"
    assert versions.fix_for("7.1.5", privesc.patched_versions) is None and not any(
        versions.in_range("7.1.5", r) for r in privesc.affected), "7.1.5 is the fix (report: up to date)"
    assert codes(assessment.verify(rce, "6.8.2", "WordPress", "wordpress", nvd("CVE-2026-65640")), True) == set()
    e = assessment.explain(finding_for(rce, "6.8.2"), rce, nvd("CVE-2026-65640"), {"name": "WordPress", "root": ""})
    assert "Imagick and Ghostscript" in e["technical"]["what"], "prerequisites come from the source text"
    assert "Author" in e["technical"]["who"] and e["technical"]["authentication"].startswith("Yes")
    plan = assessment.component_plan({"type": "core", "name": "WordPress", "slug": "wordpress", "version": "6.8.2",
                                      "root": "demo.trustdata.ng/"}, SimpleNamespace(
        status="ok", latest_version="7.1.5", closed_reason=None, last_updated=None, requires_wp=None, tested_wp=None,
        requires_php=None), [finding_for(privesc, "6.8.2"), finding_for(rce, "6.8.2")], "6.8.2")
    assert plan["method"] == "manual_core" and plan["required_version"] == "6.8.13" and not plan["automatable"]
    assert any("database update" in s for s in plan["steps"]), "core updates finish in wp-admin, never just files"


def test_gosmtp_1_1_1():
    pe = rec("GoSMTP – SMTP for WordPress < 1.2.5 - Authenticated (Custom Role+) Privilege Escalation", 6.3, "gosmtp",
             upto("1.2.5", inclusive=False), ["1.2.5"], cve="CVE-2026-111577")
    assert codes(assessment.verify(pe, "1.1.1", "GoSMTP", "gosmtp", nvd("CVE-2026-111577")), True) == set()
    e = assessment.explain(finding_for(pe, "1.1.1"), pe, nvd("CVE-2026-111577"), {"name": "GoSMTP"})
    assert "custom role defined on the site" in e["technical"]["who"] and "1.2.5" in e["technical"]["fixed_version"]
    pro = rec("GoSMTP Pro <= 1.2.3 - Unauthenticated Stored Cross-Site Scripting via Comment Content via Email Log "
              "Body", 7.2, "gosmtp", upto("1.2.3"), ["1.2.4"], cve="CVE-2026-96768")
    assert "edition_mismatch" in codes(assessment.verify(pro, "1.1.1", "GoSMTP", "gosmtp", nvd("CVE-2026-96768")),
                                       True), "a Pro advisory listed against the free plugin is not confirmed"


def test_duplicate_advisories_are_flagged_not_dropped():
    a = rec("All in One SEO <= 5.0.2.0 - Unauthenticated Arbitrary Shortcode Execution", 6.5, "all-in-one-seo-pack",
            upto("5.0.2.0"), ["5.0.2.1"], cve="CVE-2026-19856")
    b = rec("All in One SEO <= 5.0.2 - Unauthenticated Arbitrary Shortcode Execution via 's' Search Query Parameter",
            6.5, "all-in-one-seo-pack", upto("5.0.2"), ["5.0.2.1"], cve="CVE-2026-100152")
    other = rec("All In One SEO Pack <= 4.9.1 - Authenticated (Contributor+) SQL Injection", 6.5, "all-in-one-seo-pack",
                upto("4.9.1"), ["4.9.1.1"], cve="CVE-2025-67950")
    fa, fb, fo = finding_for(a, "4.8.5"), finding_for(b, "4.8.5"), finding_for(other, "4.8.5")
    fb.first_detected_at = fa.first_detected_at + timedelta(seconds=1)
    assessment.mark_duplicates([fa, fb, fo])
    assert not assessment.is_duplicate(fa) and assessment.is_duplicate(fb) and not assessment.is_duplicate(fo)
    assert "CVE-2026-19856" in fb.verification[0]["detail"]


# ---------------------------------------------------------------- end to end on the report's layout


def _advisory(id_, title, cvss, rating, ctype, slug, ranges, patched, cve=None, vector=None, cwe=None):
    return {"id": id_, "title": title, "cve": cve, "references": [], "published": "2026-10-01T00:00:00Z",
            "cvss": {"score": cvss, "rating": rating, "vector": vector}, "cwe": cwe,
            "software": [{"type": ctype, "slug": slug, "patched_versions": patched,
                          "affected_versions": {f"r{i}": {"from_version": r["from"], "from_inclusive": r["from_inclusive"],
                                                          "to_version": r["to"], "to_inclusive": r["to_inclusive"]}
                                                for i, r in enumerate(ranges)}}]}


UNAUTH, AUTH = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
REPORT_FEED = [
    _advisory("wp-privesc", "WordPress Core 4.3.0 - 7.1.4 - Authenticated (Administrator+) Privilege Escalation to "
              "Super Administrator via Customizer Menu Preview", 9.1, "Critical", "core", "wordpress",
              branch_ranges(WP_CORE_PRIVESC_FIXES), WP_CORE_PRIVESC_FIXES, vector=AUTH),
    _advisory("wp-rce", "WordPress Core <= 7.0.3 - Authenticated (Author+) Remote Code Execution via Malicious File "
              "Upload", 8.8, "High", "core", "wordpress", branch_ranges(WP_CORE_RCE_FIXES), WP_CORE_RCE_FIXES,
              cve="CVE-2026-65640", vector=AUTH, cwe={"id": 434, "name": "Unrestricted Upload of File with Dangerous "
                                                     "Type", "description": ""}),
    *[_advisory(f"wp-extra-{i}", f"WordPress Core <= 7.1.4 - Authenticated (Contributor+) Stored Cross-Site "
                f"Scripting via Block {i}", 6.4, "Medium", "core", "wordpress", branch_ranges(WP_CORE_PRIVESC_FIXES),
                WP_CORE_PRIVESC_FIXES, vector=AUTH) for i in range(10)],  # makes > 10 advisories for 6.8.2
    _advisory("ep-upload", "Elementor Pro <= 4.2.1 - Unauthenticated Arbitrary File Upload via Upload Field Array "
              "Validation Bypass", 9.8, "Critical", "plugin", "elementor-pro", upto("4.2.1"), ["4.2.2"],
              cve="CVE-2026-32475", vector=UNAUTH),
    _advisory("ep-xss-free", "Elementor Website Builder <= 3.29.0 - Authenticated (Contributor+) Stored Cross-Site "
              "Scripting", 6.4, "Medium", "plugin", "elementor-pro", upto("3.29.0"), ["3.29.1"], cve="CVE-2024-50555",
              vector=AUTH),
    _advisory("kirki-rce", "Kirki – Freeform Page Builder, Website Builder & Customizer < 6.2.1 - Unauthenticated "
              "Remote Code Execution", 9.8, "Critical", "plugin", "kirki", upto("6.2.1", False), ["6.2.1"],
              cve="CVE-2026-16747", vector=UNAUTH),
    _advisory("wpfm-trav", "File Manager And File Manager Pro (Multiple Versions) - Directory Traversal", 9.9,
              "Critical", "plugin", "wp-file-manager", upto("7.2.1") + upto("8.3.4"), ["7.2.2"], cve="CVE-2023-6825",
              vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"),
    _advisory("ai1wm-sqli", "All-in-One WP Migration and Backup <= 7.109 - Unauthenticated Second-Order SQL Injection "
              "via Archive Restore to Remote Code Execution", 8.8, "High", "plugin", "all-in-one-wp-migration",
              upto("7.109"), ["7.110"], cve="CVE-2026-19949", vector=UNAUTH),
    _advisory("ai1wm-poi", "All in One WP Migration <= 7.89 - Unauthenticated PHP Object Injection", 7.5, "High",
              "plugin", "all-in-one-wp-migration", upto("7.89"), ["7.90"], cve="CVE-2024-10942", vector=UNAUTH),
    _advisory("gosmtp-pe", "GoSMTP – SMTP for WordPress < 1.2.5 - Authenticated (Custom Role+) Privilege Escalation",
              6.3, "Medium", "plugin", "gosmtp", upto("1.2.5", False), ["1.2.5"], cve="CVE-2026-111577", vector=AUTH),
    _advisory("gosmtppro-xss", "GoSMTP Pro <= 1.2.3 - Unauthenticated Stored Cross-Site Scripting via Comment Content "
              "via Email Log Body", 7.2, "High", "plugin", "gosmtp-pro", upto("1.2.3"), ["1.2.4"],
              cve="CVE-2026-96768", vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N"),
]


def _plugin(web: pathlib.Path, root: str, slug: str, name: str, version: str) -> None:
    d = web / root / "wp-content" / "plugins" / slug
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{slug}.php").write_text(f"<?php\n/*\nPlugin Name: {name}\nVersion: {version}\n*/\n")


def test_report_layout_end_to_end(site, world, bob):
    sess, tid, wid, web = site
    world.feed = {a["id"]: a for a in REPORT_FEED}
    world.plugins.update({"kirki": "6.3.4", "wp-file-manager": "8.0.9", "all-in-one-wp-migration": "7.111",
                          "gosmtp": "1.2.6"})
    world.plugin_meta["kirki"] = {"requires": "6.2", "tested": "7.1", "requires_php": "7.4"}

    def handler(request):  # real NVD records for the report's CVEs; everything else from the shared fake
        if request.headers["host"] == "services.nvd.nist.gov":
            cve = request.url.params.get("cveId")
            return httpx.Response(200, json=NVD.get(cve, {"totalResults": 0, "vulnerabilities": []}))
        return world.handler(request)

    set_transport_factory(lambda: httpx.MockTransport(handler))
    demo = web / "demo.trustdata.ng"
    (demo / "wp-includes").mkdir(parents=True)
    (demo / "wp-includes" / "version.php").write_text("<?php\n$wp_version = '6.8.2';\n")
    _plugin(web, "demo.trustdata.ng", "elementor-pro", "Elementor Pro", "3.18.2")
    _plugin(web, "demo.trustdata.ng", "kirki", "Kirki Customizer Framework", "5.1.0")
    _plugin(web, "demo.trustdata.ng", "all-in-one-wp-migration", "All-in-One WP Migration and Backup", "7.97")
    _plugin(web, "test", "all-in-one-wp-migration", "All-in-One WP Migration", "7.79")
    _plugin(web, "test", "wp-file-manager", "WP File Manager", "7.2.1")
    _plugin(web, "shop.trustdata.ng", "gosmtp", "GoSMTP", "1.1.1")
    _plugin(web, "shop.trustdata.ng", "gosmtp-pro", "GoSMTP Pro", "1.1.1")
    assert _scan(sess, tid, wid) == ["succeeded"]
    _refresh()  # Wordfence + wordpress.org + evaluate + NVD + re-evaluate with NVD data
    with tenant_session(tid) as db:  # a likely-malicious file inside Kirki's folder (as a scan would record it)
        db.add(CodeAnalysis(tenant_id=tid, website_id=wid, path="demo.trustdata.ng/wp-content/plugins/kirki/x.php",
                            sha256="0" * 64, analyser_version="t", mode="full", score=80, level="critical",
                            tier="likely"))
        db.commit()

    rep = sess.get(f"/api/v1/tenants/{tid}/websites/{wid}/vulnerabilities").json()
    comps = {(c["root"], c["slug"]): c for c in rep["components"]}
    finds = {(f["root"], f["external_id"]): f for f in rep["findings"] if f["status"] == "open"}

    core = comps[("demo.trustdata.ng/", "wordpress")]
    assert core["version"] == "6.8.2" and core["classification"] == "confirmed_vulnerable"
    assert finds[("demo.trustdata.ng/", "wp-privesc")]["fix_version"] == "6.8.13"
    assert core["plan"]["method"] == "manual_core" and core["plan"]["required_version"] == "6.8.13"

    ep = comps[("demo.trustdata.ng/", "elementor-pro")]
    assert ep["classification"] == "confirmed_vulnerable" and ep["needs_verification"] == 1
    free = finds[("demo.trustdata.ng/", "ep-xss-free")]
    assert free["confidence"] == "potential" and free["needs_verification"], "free-plugin advisory: verify"
    assert finds[("demo.trustdata.ng/", "ep-upload")]["confidence"] == "confirmed"
    assert ep["plan"]["method"] == "vendor_manual" and ep["exposure"]["state"] == "exposed_no_indicators"
    expl = finds[("demo.trustdata.ng/", "ep-upload")]["explanation"]
    assert set(expl["technical"]) == {"what", "how", "who", "authentication", "consequences", "exploitation",
                                      "component", "fixed_version", "remediation", "verification"}
    assert {s["name"] for s in expl["sources"]} == {"Wordfence Intelligence", "NVD"} and expl["executive"]["decision"]

    kirki = comps[("demo.trustdata.ng/", "kirki")]
    k = finds[("demo.trustdata.ng/", "kirki-rce")]
    assert k["confidence"] == "confirmed" and k["nvd_score"] == 6.5
    assert any(v["code"] == "sources_disagree_severity" for v in k["verification"])
    assert kirki["plan"]["recommended_version"] == "6.3.4" and kirki["plan"]["required_version"] == "6.2.1"
    assert kirki["plan"]["compatibility"]["wordpress_ok"] is True, "Kirki 6.3.4 needs WP 6.2; demo runs 6.8.2"
    assert kirki["exposure"]["state"] == "compromise_indicators", "exposure and compromise are separate"
    assert "administrator accounts" in " ".join(kirki["exposure"]["not_checked"])

    wpfm = finds[("test/", "wpfm-trav")]
    assert wpfm["confidence"] == "confirmed" and not wpfm["needs_verification"], "7.2.1: vulnerable either way"
    assert ("demo.trustdata.ng/", "ai1wm-poi") not in finds and ("test/", "ai1wm-poi") in finds, "7.97 vs 7.79"
    assert finds[("shop.trustdata.ng/", "gosmtp-pe")]["fix_version"] == "1.2.5"
    assert ("shop.trustdata.ng/", "gosmtppro-xss") in finds and finds[("shop.trustdata.ng/", "gosmtppro-xss")][
        "slug"] == "gosmtp-pro", "Pro advisory stays on the Pro plugin"

    # The investigation section (the source of the report): every vulnerability counted, the branch fix shown.
    with tenant_session(tid) as db:
        sw = investigation._software(db, db.get(Website, wid), [])
    core_sw = next(s for s in sw if s["slug"] == "wordpress" and s["root"] == "demo.trustdata.ng/")
    assert core_sw["vulnerability_count"] == 12 == len(core_sw["vulnerabilities"]), "no longer capped at 10"
    assert core_sw["vulnerabilities"][0]["fix_version"] == "6.8.13"

    # Organisation-wide: the same vulnerability on two installations is one vulnerability, two installations.
    summary = sess.get(f"/api/v1/tenants/{tid}/vulnerabilities/summary").json()
    sqli = next(v for v in summary["top_vulnerabilities"] if v["id"] == "ai1wm-sqli")
    assert len(sqli["installations"]) == 2 and {i["root"] for i in sqli["installations"]} == {"demo.trustdata.ng/",
                                                                                              "test/"}
    with tenant_session(tid) as db:
        open_rows = db.execute(select(VulnerabilityFinding).where(VulnerabilityFinding.status == "open")).scalars().all()
    assert summary["findings"] == len(open_rows) and summary["unique_vulnerabilities"] < summary["findings"]
    assert summary["needs_verification"] >= 1 and summary["affected_websites"] == 1
    assert summary["websites"][0]["installations"] >= 6

    # Tenant isolation: another organisation sees nothing of this.
    other_sess, _ = bob
    assert other_sess.get(f"/api/v1/tenants/{tid}/vulnerabilities/summary").status_code in (403, 404)
