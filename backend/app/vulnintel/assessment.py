"""Accuracy checks, explanations, remediation plans and exposure assessment for vulnerability findings.

Everything here is derived from the vulnerability intelligence actually held (Wordfence record: title, description,
affected ranges, patched versions, CVSS vector, CWE, remediation; NVD record: score, vector, CWE, affected ranges,
CISA Known Exploited Vulnerabilities) and from what CyberWatch observed on the website. Nothing is invented: a fact the
sources do not state is reported as "not stated by the source". The general meaning of a weakness type (CWE) is used
to describe typical consequences and is labelled as such.

* :func:`verify` - reasons to verify a match before calling it confirmed (blocking) or worth knowing (informational):
  an advisory naming a different edition of the product (e.g. the free Elementor plugin matched to Elementor Pro),
  a published fixed version inside the advisory's own affected range (editions or branches mixed in one record), NVD's
  affected versions excluding the installed one, Wordfence and NVD disagreeing on severity or on authentication.
* :func:`mark_duplicates` - two advisories for the same component describing the same weakness with the same fix.
* :func:`explain` - the 10-point explanation (technical) and an executive summary.
* :func:`component_plan` - recommended version, compatibility, maintenance status, method, backup and rollback.
* :func:`exposure` - exposed (vulnerable version installed) versus signs of compromise found, and what was not checked.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from app.vulnintel import versions

EDITION_WORDS = {"pro", "premium", "extension", "addon", "unlimited", "multisite", "business", "agency", "elite"}
GENERIC_WORDS = {"wordpress", "wp", "plugin", "the", "for", "by", "and", "of", "a", "builder", "website", "page",
                 "core", "lite", "free", "theme", "framework", "multiple", "versions"}
_PRODUCT_END = re.compile(r"\s(?:<=?|>=?|–|—|-\s|\(?\d+\.\d)")
_PRIV = re.compile(r"\bAuthent\w*\s*\(([^)]{1,40})\)", re.I)  # "Authententicated (Contributor+)" typos included
_UNAUTH = re.compile(r"\bUnauthenticated\b", re.I)
_TOKENS = re.compile(r"[a-z0-9]+")
_CWE_ID = re.compile(r"CWE-(\d+)")

# Typical consequence of each weakness type (CWE), in plain words. Generic, never specific to one vulnerability.
CWE_INFO: dict[str, tuple[str, str, str]] = {
    # id: (name, how it works at a high level, typical consequence)
    "79": ("Cross-site scripting (XSS)", "the attacker stores or reflects script code that then runs in the browser "
           "of visitors or administrators who open the affected page", "theft of logged-in sessions, actions taken "
           "as an administrator, defacement or redirects to malicious sites"),
    "89": ("SQL injection", "attacker input reaches a database query without being made safe, changing what the query "
           "does", "reading or changing database contents, including user accounts and password hashes"),
    "434": ("Unrestricted file upload", "the attacker uploads a file of a dangerous type (such as PHP) that the server "
            "will run", "full control of the website (remote code execution)"),
    "22": ("Path traversal", "crafted file paths reach files outside the folders the plugin should use",
           "reading or writing files such as wp-config.php, which holds the database password"),
    "23": ("Path traversal", "crafted file paths reach files outside the folders the plugin should use",
           "reading or writing files such as wp-config.php, which holds the database password"),
    "98": ("File inclusion", "the attacker makes the site load a file of their choosing as PHP code",
           "running code on the server, reading sensitive files"),
    "502": ("PHP object injection (unsafe deserialization)", "crafted serialized data is turned back into PHP objects",
            "code execution or file deletion when suitable code (a 'gadget chain') exists in installed software"),
    "94": ("Code injection", "attacker input is executed as code", "full control of the website"),
    "95": ("Code injection", "attacker input is executed as code", "full control of the website"),
    "77": ("Command injection", "attacker input is run as an operating-system command", "full control of the server account"),
    "78": ("Command injection", "attacker input is run as an operating-system command", "full control of the server account"),
    "74": ("Injection", "attacker input is passed to a component that interprets it (such as shortcodes or templates)",
           "running functionality the attacker should not reach"),
    "352": ("Cross-site request forgery (CSRF)", "a logged-in user is tricked into opening a link or page that makes "
            "their browser send a request to the site", "changes made with that user's permissions, such as new "
            "administrator accounts"),
    "862": ("Missing authorization", "a function does not check whether the user may use it",
            "actions or data access beyond the attacker's role"),
    "863": ("Incorrect authorization", "a permission check exists but can be bypassed",
            "actions or data access beyond the attacker's role"),
    "285": ("Improper authorization", "permissions are not enforced correctly", "actions beyond the attacker's role"),
    "284": ("Improper access control", "access restrictions are missing or bypassable", "actions beyond the attacker's role"),
    "639": ("Insecure direct object reference", "changing an identifier in a request reaches other users' records",
            "reading or changing content the attacker should not see"),
    "269": ("Privilege escalation", "a lower-privileged user can gain higher privileges", "administrator access"),
    "200": ("Information exposure", "data that should be private is returned to the attacker",
            "disclosure of private content, settings or personal data"),
    "359": ("Exposure of personal information", "personal data is returned to unauthorised users", "privacy breach"),
    "601": ("Open redirect", "a trusted link on the site forwards visitors to an attacker's site",
            "phishing that appears to come from the site"),
    "918": ("Server-side request forgery (SSRF)", "the site is made to send requests to addresses of the attacker's "
            "choosing", "access to internal services or cloud metadata"),
    "1284": ("Improper input validation", "input quantities or formats are not checked",
             "functionality reachable without the intended restrictions"),
    "522": ("Insufficiently protected credentials", "credentials are stored or sent in a recoverable way",
            "account takeover"),
}
_TITLE_CWE = [("cross-site scripting", "79"), ("sql injection", "89"), ("file upload", "434"),
              ("directory traversal", "22"), ("path traversal", "22"), ("local file inclusion", "98"),
              ("object injection", "502"), ("remote code execution", "94"), ("code injection", "94"),
              ("request forgery", "352"), ("missing authorization", "862"), ("privilege escalation", "269"),
              ("information exposure", "200"), ("disclosure", "200"), ("open redirect", "601"),
              ("shortcode execution", "74"), ("insecure direct object reference", "639"),
              ("credential protection", "522")]
_ROLE = {"admin+": "Administrator", "administrator+": "Administrator", "editor+": "Editor", "author+": "Author",
         "contributor+": "Contributor", "subscriber+": "Subscriber", "customer+": "Customer",
         "shop manager+": "Shop Manager", "custom role+": "a custom role defined on the site"}
NOT_STATED = "Not stated by the source."
SOURCE_LABEL = {"wordfence": "Wordfence Intelligence", "nvd": "NVD"}


def _tokens(s: str | None) -> set[str]:
    return set(_TOKENS.findall((s or "").lower()))


def advisory_product(title: str) -> str:
    """The product name an advisory title starts with ('Elementor Pro <= 4.2.1 - ...' -> 'Elementor Pro')."""
    return _PRODUCT_END.split(title or "", maxsplit=1)[0].strip(" :–—-")


def _range_dict(r: dict) -> dict:
    return {"from": r.get("start") or "*", "from_inclusive": r.get("start_inclusive", True),
            "to": r.get("end") or "*", "to_inclusive": r.get("end_inclusive", True)}


def _in(version: str, rng: dict) -> bool | None:
    try:
        return versions.in_range(version, rng)
    except versions.RangeUnreadable:
        return None


def _flag(code: str, detail: str, blocking: bool) -> dict:
    return {"code": code, "detail": detail[:500], "blocking": blocking}


def _vector(v: str | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in (v or "").split("/"):
        if ":" in part:
            k, val = part.split(":", 1)
            out[k] = val
    return out


def _title_auth(title: str) -> str | None:
    """'none' (unauthenticated), the role text ('Contributor+'), or None (not stated)."""
    if _UNAUTH.search(title or ""):
        return "none"
    m = _PRIV.search(title or "")
    return m.group(1).strip() if m else None


def verify(rec: Any, installed: str | None, component_name: str, slug: str, cve: Any | None) -> list[dict]:
    """Reasons to verify a match. ``blocking`` flags mean the finding must not be called confirmed."""
    flags: list[dict] = []
    title = rec.title or ""
    product = advisory_product(title)
    comp = _tokens(component_name) | _tokens(slug.replace("-", " "))
    adv = _tokens(product)
    covers_both = " and " in product.lower() or "multiple versions" in title.lower()
    if not covers_both and rec.component_type != "core":
        missing, extra = (comp & EDITION_WORDS) - adv, (adv & EDITION_WORDS) - comp
        if missing or extra:
            flags.append(_flag("edition_mismatch", f"The advisory names '{product}', but the installed component is "
                                                   f"'{component_name}' ({'its ' + ', '.join(sorted(missing)) + ' edition' if missing else 'a different edition'}). "
                                                   "The source may have listed the wrong edition; check the vendor's "
                                                   "advisory before treating it as confirmed.", True))
        elif adv - GENERIC_WORDS and not (adv - GENERIC_WORDS) & comp:
            flags.append(_flag("product_mismatch", f"The advisory names '{product}', which does not match the "
                                                   f"installed component '{component_name}'.", True))
    if installed and rec.affected:
        inside = [p for p in (rec.patched_versions or []) if any(_in(p, r) for r in rec.affected)]
        if inside:
            low = min(inside, key=lambda p: versions.parse(p) or ((0,), (0, 0)))
            if versions.compare(installed, low) in (0, 1):
                flags.append(_flag("patched_inside_range", f"The fixed version {low} lies inside this advisory's own "
                                                           f"affected range, so the record mixes editions or branches. "
                                                           f"Installed {installed} is at or above {low}; it may already "
                                                           "be fixed.", True))
    if cve is not None and getattr(cve, "status", None) == "ok" and installed:
        ranges = list(cve.cpe_ranges or [])
        if ranges:
            pro = bool(comp & EDITION_WORDS)
            same = [r for r in ranges if bool(_tokens(f"{r.get('edition') or ''} {r.get('product') or ''}")
                                               & EDITION_WORDS) == pro] or ranges
            hits = [_in(installed, _range_dict(r)) for r in same]
            if hits and all(h is False for h in hits):
                desc = "; ".join(f"{r.get('edition') or r.get('product')}: {r.get('start') or 'any'} to "
                                 f"{r.get('end') or 'any'}" for r in same[:3])
                flags.append(_flag("sources_disagree_range", f"NVD's affected versions ({desc}) do not include the "
                                                             f"installed {installed}; Wordfence's do.", True))
        wf, nvd = rec.cvss_score, cve.base_score
        if wf is not None and nvd is not None and abs(wf - nvd) >= 2.0:
            flags.append(_flag("sources_disagree_severity", f"Wordfence rates this {wf:.1f}, NVD {nvd:.1f}"
                               + (f" (scored by {cve.source})" if cve.source else "") + ". The severity shown is "
                               "Wordfence's.", False))
    t_auth = _title_auth(title)
    pr = _vector(getattr(rec, "cvss_vector", None) or (getattr(cve, "vector", None) if cve is not None else None)).get("PR")
    if t_auth == "none" and pr in ("L", "H"):
        flags.append(_flag("sources_disagree_authentication", "The title says no login is needed, but the CVSS vector "
                                                              f"requires a {'low' if pr == 'L' else 'high'}-privilege "
                                                              "account.", False))
    elif t_auth not in (None, "none") and pr == "N":
        flags.append(_flag("sources_disagree_authentication", f"The title requires a login ({t_auth}), but the CVSS "
                                                              "vector says no privileges are needed.", False))
    if not rec.patched_versions:
        flags.append(_flag("no_fixed_version", "No fixed version has been published.", False))
    return flags


def _weakness(title: str) -> str:
    t = (title or "").rsplit(" - ", 1)[-1].lower()
    return t.split(" via ", 1)[0].strip()


def mark_duplicates(findings: list[Any]) -> None:
    """Flag (never drop) advisories for the same installed component that describe the same weakness with the same
    fixed version: often one issue published twice under different identifiers."""
    seen: dict[tuple, Any] = {}
    for f in sorted(findings, key=lambda f: (f.first_detected_at or datetime.min.replace(tzinfo=timezone.utc),
                                             f.external_id)):
        if f.status != "open":
            continue
        fix = versions.fix_for(f.installed_version, f.patched_versions)
        key = (f.product, f.root, f.slug, _weakness(f.title), fix)
        flags = [x for x in (f.verification or []) if x.get("code") != "possible_duplicate"]
        if key in seen and fix:
            first = seen[key]
            flags.append(_flag("possible_duplicate", f"Probably the same issue as {first.cve or first.external_id} "
                                                     f"(same weakness, same fix {fix}); counted once in the summary.",
                               False))
        else:
            seen[key] = f
        f.verification = flags


def is_duplicate(f: Any) -> bool:
    return any(x.get("code") == "possible_duplicate" for x in (f.verification or []))


# ---------------------------------------------------------------- explanation


def _cwe_ids(*texts: str | None) -> list[str]:
    out: list[str] = []
    for t in texts:
        for i in _CWE_ID.findall(t or ""):
            if i not in out:
                out.append(i)
    return out


def explain(finding: Any, rec: Any | None, cve: Any | None, component: dict, plan: dict | None = None) -> dict:
    """The 10-point explanation of one vulnerability affecting one installed component, from the sources only."""
    title = finding.title or ""
    nvd_ok = cve is not None and getattr(cve, "status", None) == "ok"
    description = (rec.description if rec is not None and rec.description else None) or (
        cve.description if nvd_ok and cve.description else None)
    cwes = _cwe_ids(rec.cwe if rec is not None else None, cve.cwe if nvd_ok else None)
    cwe_src = "source"
    if not cwes:
        low = title.lower()
        cwes = [c for k, c in _TITLE_CWE if k in low][:1]
        cwe_src = "title"
    info = next((CWE_INFO[c] for c in cwes if c in CWE_INFO), None)
    vec = _vector((rec.cvss_vector if rec is not None else None) or (cve.vector if nvd_ok else None))
    t_auth = _title_auth(title)
    unknown: list[str] = []

    if t_auth == "none":
        who = "Anyone on the internet: no WordPress account is needed."
        auth = "No."
    elif t_auth:
        role = _ROLE.get(t_auth.lower(), t_auth.rstrip("+"))
        who = (f"Anyone with a WordPress account of role {role} or higher"
               + (". On sites that allow open registration, anyone can create such an account."
                  if role in ("Subscriber", "Customer") else "."))
        auth = f"Yes: a logged-in account ({t_auth})."
    elif vec.get("PR"):
        auth = {"N": "No.", "L": "Yes: a low-privilege account.", "H": "Yes: a high-privilege account."}[vec["PR"]] \
            if vec["PR"] in ("N", "L", "H") else NOT_STATED
        who = {"N": "Anyone who can reach the site.", "L": "Any user with a low-privilege account.",
               "H": "Only users with high privileges (such as administrators)."}.get(vec["PR"], NOT_STATED)
    else:
        who, auth = NOT_STATED, NOT_STATED
        unknown += ["who", "authentication"]
    if vec.get("UI") == "R" or "request forgery" in title.lower() or "reflected" in title.lower():
        who += " The attack also needs a logged-in user or visitor to open a crafted link or page."

    if info:
        how = f"{info[0]}: {info[1]}." + (" (Weakness type taken from the advisory title.)" if cwe_src == "title" else "")
        consequence = f"Typical consequence of this weakness: {info[2]}."
    else:
        how = NOT_STATED
        consequence = ""
        unknown.append("how")
    impact = [f"{n} {'high' if vec.get(k) == 'H' else 'low'}" for k, n in (("C", "confidentiality"),
                                                                          ("I", "integrity"), ("A", "availability"))
              if vec.get(k) in ("H", "L")]
    if impact:
        consequence += f" CVSS impact: {', '.join(impact)}" + ("; it can affect more than the plugin itself." if
                                                                vec.get("S") == "C" else ".")
    if not consequence:
        consequence = NOT_STATED
        unknown.append("consequences")

    if nvd_ok and cve.kev:
        exploited = (f"Yes: listed in CISA's Known Exploited Vulnerabilities catalogue since {cve.kev_added}."
                     + (f" Required action: {cve.kev_action}" if cve.kev_action else ""))
    elif nvd_ok:
        exploited = ("Not listed in CISA's Known Exploited Vulnerabilities catalogue. This does not prove it is not "
                     "being exploited.")
    elif finding.cve:
        exploited = "Unknown: the CVE record has not been checked yet."
        unknown.append("exploitation")
    else:
        exploited = "Unknown: there is no CVE record to check against CISA's catalogue."
        unknown.append("exploitation")

    fix = versions.fix_for(finding.installed_version, finding.patched_versions)
    name = component.get("name") or finding.slug
    where = f"{name} {finding.installed_version or '(version unreadable)'}" + (
        f" in /{component['root']}" if component.get("root") else " in the website root")
    if fix:
        fixed = f"{fix} (the first fixed version above the installed one)" + (
            f"; the latest release is {plan['recommended_version']}." if plan and plan.get("recommended_version")
            and plan["recommended_version"] != fix else ".")
    else:
        fixed = "No fixed version has been published."
    remediation = (plan or {}).get("summary") or (
        f"Back up the site, then update {name} to {fix} or later." if fix else
        f"Back up the site, then deactivate and remove {name} or replace it with a maintained alternative.")
    verification = (f"After the change, CyberWatch's next scan must read version {fix} or later in {where.split(' in ', 1)[1]} "
                    "and move this finding to Remediated; the files of the component are re-checked for malicious "
                    "code, and the site must answer normally." if fix else
                    "After the change, the next scan must no longer find the component (or find a version outside the "
                    "affected range); the site must answer normally.")
    severity = (finding.severity or "").lower() or None
    score = finding.cvss_score
    urgent = nvd_ok and cve.kev
    if urgent:
        urgency = "Act immediately: attackers are known to use it."
    elif score is not None and score >= 9 and t_auth == "none":
        urgency = "Within 24 hours: critical and needs no login."
    elif score is not None and score >= 7:
        urgency = "Within 3 days."
    elif score is not None and score >= 4:
        urgency = "Within 2 weeks."
    else:
        urgency = "At the next maintenance window."
    exposure_phrase = ("anyone on the internet" if t_auth == "none" else
                       f"someone with a {_ROLE.get((t_auth or '').lower(), (t_auth or '').rstrip('+'))} account"
                       if t_auth else "an attacker")
    executive = {
        "summary": (f"{name} on this website has a {severity or 'known'} vulnerability"
                    + (f" (CVSS {score:.1f})" if score is not None else "") + f" that {exposure_phrase} could use."),
        "impact": (info[2][0].upper() + info[2][1:] + "." if info else "The source does not describe the impact."),
        "decision": (f"Approve updating {name} to {fix} or later." if fix else
                     f"Approve removing or replacing {name}: no fix exists."),
        "urgency": urgency,
    }
    sources = []
    if rec is not None:
        sources.append({"name": "Wordfence Intelligence", "id": rec.external_id})
    if nvd_ok:
        sources.append({"name": "NVD", "id": cve.cve_id, "scored_by": cve.source})
    return {"technical": {"what": f"{title}." + (f" {description}" if description else ""),
                          "how": how, "who": who, "authentication": auth, "consequences": consequence.strip(),
                          "exploitation": exploited, "component": where, "fixed_version": fixed,
                          "remediation": remediation, "verification": verification},
            "executive": executive, "cwe": [f"CWE-{c}" for c in cwes], "sources": sources,
            "not_stated": unknown}


# ---------------------------------------------------------------- remediation plan per component


def _age_days(text: str | None) -> int | None:
    """Days since a wordpress.org 'last_updated' value ('2026-11-01 10:00pm GMT')."""
    m = re.match(r"\s*(\d{4}-\d{2}-\d{2})", text or "")
    if not m:
        return None
    return (datetime.now(timezone.utc).date() - datetime.strptime(m.group(1), "%Y-%m-%d").date()).days


def component_plan(comp: dict, release: Any | None, open_findings: list[Any], core_version: str | None) -> dict:
    """What to do with one installed component: target version, compatibility, maintenance, method and steps."""
    ctype, name, slug, installed = comp["type"], comp["name"], comp["slug"], comp.get("version")
    blocking = [f for f in open_findings if f.status == "open"]
    fixes = [versions.fix_for(f.installed_version, f.patched_versions) for f in blocking]
    no_fix = [f for f in blocking if not versions.fix_for(f.installed_version, f.patched_versions)]
    needed = max((x for x in fixes if x), key=versions.parse, default=None)
    latest = release.latest_version if release is not None else None
    recommended = latest if latest and (not needed or versions.compare(latest, needed) in (0, 1)) else needed
    status = release.status if release is not None else None
    notes: list[str] = []
    maintained = "unknown"
    if status == "closed":
        maintained = "closed"
        notes.append(f"Closed on wordpress.org{(' (' + release.closed_reason + ')') if release.closed_reason else ''}: "
                     "it receives no security fixes. Replace it with a maintained alternative.")
    elif status == "ok":
        age = _age_days(release.last_updated)
        if age is not None and age > 730:
            maintained = "possibly_abandoned"
            notes.append(f"No update for about {age // 365} years: possibly abandoned. Consider a maintained "
                         "alternative.")
        else:
            maintained = "maintained"
    elif status == "not_found" and ctype != "core":
        maintained = "vendor"
        notes.append("Not hosted on wordpress.org (premium or custom): updates come from the vendor's own channel.")
    compat: dict[str, Any] = {"requires_wp": getattr(release, "requires_wp", None),
                              "tested_wp": getattr(release, "tested_wp", None),
                              "requires_php": getattr(release, "requires_php", None), "wordpress": core_version}
    if ctype != "core" and compat["requires_wp"] and core_version:
        ok = versions.compare(core_version, compat["requires_wp"])
        compat["wordpress_ok"] = None if ok is None else ok in (0, 1)
        if ok == -1:
            notes.append(f"Version {latest} needs WordPress {compat['requires_wp']} or later; this site runs "
                         f"{core_version}. Update WordPress first.")
    if ctype != "core" and compat["tested_wp"] and core_version and versions.compare(core_version, compat["tested_wp"]) == 1:
        notes.append(f"The latest release is tested up to WordPress {compat['tested_wp']}; this site runs "
                     f"{core_version}. Test on a staging copy if possible.")
    if compat["requires_php"]:
        notes.append(f"Needs PHP {compat['requires_php']} or later on the server (CyberWatch cannot read the "
                     "server's PHP version; check it in the hosting control panel).")
    if ctype == "core":
        method = "manual_core"
    elif status == "ok":
        method = "wordpress_org"
    else:
        method = "vendor_manual"
    if no_fix and not needed:
        action = "remove_or_replace"
        summary = (f"No fixed version exists for {len(no_fix)} of the vulnerabilities: back up the site, deactivate "
                   f"{name} and remove it or replace it with a maintained alternative.")
    elif recommended:
        action = "update"
        summary = (f"Back up the site, then update {name} from {installed or 'the installed version'} to "
                   f"{recommended}" + (f" (fixes everything up to {needed})" if needed and needed != recommended else "")
                   + ".")
        if no_fix:
            summary += f" {len(no_fix)} vulnerabilit{'y has' if len(no_fix) == 1 else 'ies have'} no fix yet: consider replacing it."
    elif status == "closed":
        action, summary = "replace", f"Replace {name}: it is closed and receives no fixes."
    else:
        action, summary = "none", f"No action needed for {name} from the vulnerability data held."
    where = f"/{comp['root']}" if comp.get("root") else "the website root"
    steps = ["Take a full backup of files and database (host backup or backup plugin) and confirm it completed.",
             *([f"Check the server runs PHP {compat['requires_php']} or later."] if compat["requires_php"] else [])]
    if method == "manual_core":
        steps += [f"In WordPress (Dashboard > Updates) at {where}, update WordPress to {recommended or 'the latest version'} "
                  "of its branch, or use the host's WordPress tools.",
                  "Open the WordPress dashboard afterwards and complete the database update if WordPress asks.",
                  "Confirm the site and admin work; CyberWatch's next scan confirms the version."]
        rollback = "Restore the backup taken before the update (files and database together)."
    elif method == "wordpress_org":
        steps += [f"Update {name} to {recommended} from Dashboard > Plugins (or ask Trust Data to install the "
                  "official, checksum-verified package after authorisation)." if action == "update" else
                  f"Deactivate {name} in Dashboard > Plugins, then delete it or install the replacement.",
                  "Open the plugin's settings once in the dashboard in case it runs a data update.",
                  "Confirm the site works; CyberWatch's next scan confirms the version and closes the findings."]
        page = f"https://wordpress.org/{'themes' if ctype == 'theme' else 'plugins'}/{slug}/advanced/"
        rollback = (f"Reinstall the previous version {installed} (wordpress.org, {page}, 'Previous versions') or "
                    "restore the backup; plugin settings stay in the database.") if installed \
            else "Restore the backup taken before the change."
    else:
        steps += [f"Download {name} {recommended or 'latest'} from the vendor's account area (not from third-party "
                  "sites) and update it from Dashboard > Plugins > Add New > Upload, or through the vendor's updater "
                  "with a valid licence.",
                  "Confirm the site works; CyberWatch's next scan confirms the version."]
        rollback = "Reinstall the previous version from the vendor account, or restore the backup."
    return {"action": action, "method": method, "installed_version": installed, "required_version": needed,
            "recommended_version": recommended, "latest_version": latest, "maintained": maintained,
            "last_updated": getattr(release, "last_updated", None), "compatibility": compat, "notes": notes,
            "summary": summary, "steps": steps, "rollback": rollback,
            "automatable": method == "wordpress_org" and action == "update",
            "authorisation": "Any change needs an authorised service request; CyberWatch never updates or removes "
                             "components on its own."}


# ---------------------------------------------------------------- exposure versus compromise

NOT_CHECKED = ["administrator accounts", "WordPress scheduled tasks (cron)", "database content (injected posts, "
               "options and redirects)"]


def component_path(comp: dict) -> str:
    base = comp.get("root") or ""
    if comp["type"] == "plugin":
        return f"{base}wp-content/plugins/{comp['slug']}/"
    if comp["type"] == "theme":
        return f"{base}wp-content/themes/{comp['slug']}/"
    return base


def exposure(comp: dict, has_open_vuln: bool, signals: dict, last_scan_at: datetime | None) -> dict:
    """Exposure (a vulnerable version is installed) is separate from compromise (signs it was exploited).

    ``signals``: {"code": [(path, tier)], "persistence": [(path, title, severity)], "incidents": [(ref, title, cat, text)]}
    """
    path = component_path(comp)
    core = comp["type"] == "core"

    def inside(p: str) -> bool:
        if core:
            rest = p[len(path):] if p.startswith(path) else None
            return rest is not None and (rest.startswith(("wp-admin/", "wp-includes/")) or "/" not in rest)
        return p.startswith(path)

    found: list[dict] = []
    for p, tier in signals.get("code", []):
        if inside(p) and tier in ("confirmed", "likely", "suspicious"):
            found.append({"kind": "risky_code", "path": p, "detail": f"{tier} malicious code"})
    for p, title, sev in signals.get("persistence", []):
        if p.startswith(comp.get("root") or ""):
            found.append({"kind": "persistence", "path": p, "detail": f"{title} ({sev})"})
    needles = [f"{path}wp-admin/", f"{path}wp-includes/"] if core else [path]
    for ref, title, _cat, text in signals.get("incidents", []):
        if any(n and n in text for n in needles):
            found.append({"kind": "incident", "path": path or "/", "detail": f"{ref}: {title}"})
    if found:
        state = "compromise_indicators"
        text = ("Signs of possible compromise were found in or around this component (see below). Treat the site as "
                "compromised until an investigation confirms otherwise.")
    elif last_scan_at is None:
        state = "not_checked"
        text = "Not checked yet: no file scan has completed for this website."
    elif has_open_vuln:
        state = "exposed_no_indicators"
        text = (f"Exposed: a vulnerable version is installed. No sign of exploitation was found in its files, the "
                f"site's persistence checks or logged activity (last scan {last_scan_at:%d %b %Y %H:%M} UTC). This "
                "is not proof that it was not exploited.")
    else:
        state = "no_indicators"
        text = "No known vulnerability and no sign of compromise found in the checks that ran."
    return {"state": state, "summary": text, "indicators": found[:20], "not_checked": NOT_CHECKED,
            "exposed": has_open_vuln}
