"""Structured threat explanations for incidents: what, where, why it matters, how to fix, whether CyberWatch can
fix it, and how the fix is verified, in two registers:

* **technical** (administrators and engineers): exact files, rules and steps;
* **executive** (owners and managers): business impact, decision needed and urgency, no jargon.

Explanations are generated deterministically from the incident and its evidence (no AI, nothing sent anywhere), so
the same incident always reads the same way and every statement can be traced to a detection.
"""

from __future__ import annotations

from typing import Any

SERVICE_DESK = "through a service request (Support > New request), once you authorise the work"

# Executive wording per kind of threat.
_BUSINESS = {
    "malware": ("Malicious code is on the website.",
                "Attackers can use it to steal data entered on the site, send spam, attack visitors or other "
                "websites, and get the site blacklisted by Google and browsers, which loses traffic and trust."),
    "persistence": ("An attacker has left a way back into the website.",
                    "Even after the visible damage is cleaned, the attacker can return and re-infect the site; until "
                    "this is closed the site cannot be considered secure."),
    "integrity": ("Website files were changed unexpectedly.",
                  "Unexpected changes are often the first sign of a break-in; if they were not made by your team, "
                  "the site may be compromised."),
    "log": ("The website's access logs show attack activity.",
            "Someone is actively targeting the site; depending on the activity, they may already have access."),
    "availability": ("The website is not reachable.",
                     "Customers cannot use the site while it is down, which costs sales, enquiries and reputation."),
    "tls": ("The website's security certificate needs attention.",
            "Browsers warn visitors that the site is not secure, and most will leave; data sent to the site may not "
            "be protected."),
    "monitoring": ("CyberWatch cannot check this website fully.",
                   "Threats on the site may go unnoticed until monitoring is restored."),
    "other": ("A security issue was detected on the website.", "It may affect the site's safety or availability."),
}
_URGENCY = {"critical": "immediate", "high": "immediate", "medium": "this_week", "low": "routine",
            "informational": "routine"}
_URGENCY_TEXT = {"immediate": "Act today.", "this_week": "Deal with this within the week.",
                 "routine": "Review when convenient."}


def _kind(inc: Any) -> str:
    src = inc.detection_source
    if src in ("clamav", "yara", "code_risk"):
        return "malware"
    if src == "persistence_check":
        return "persistence"
    if src in ("vendor_checksum", "file_integrity", "file_integrity_heuristic"):
        return "integrity"
    if src == "access_log":
        return "log"
    if src == "availability_check":
        return "availability"
    if src == "tls_check":
        return "tls"
    if src in ("connector", "monitoring_engine"):
        return "monitoring"
    return "other"


def _paths(inc: Any) -> list[str]:
    return [r["path"] for r in (inc.affected_resources or []) if isinstance(r, dict) and r.get("path")][:20]


def _evidence(evidence: list[Any], source: str) -> dict[str, Any]:
    for e in evidence:
        if getattr(e, "source", None) == source and isinstance(e.content, dict):
            return e.content
    return {}


def explain(inc: Any, evidence: list[Any]) -> dict[str, Any]:
    kind = _kind(inc)
    paths = _paths(inc)
    where = paths or ([f"Website{' (' + inc.rule_key + ')' if inc.rule_key else ''}"] if inc.website_id else [])
    t = _technical(inc, kind, paths, evidence)
    headline, impact = _BUSINESS[kind]
    urgency = _URGENCY.get(inc.severity, "routine")
    if inc.status in ("resolved", "closed"):
        urgency = "routine"
        headline = ("Resolved: " if not inc.is_false_positive else "Closed as a false alarm: ") + headline[0].lower() \
            + headline[1:]
    can = t["can_we_fix"]["answer"]
    action = {"yes": "Authorise CyberWatch to fix it (service request), or have your web team follow the steps.",
              "partly": "Authorise CyberWatch to do the parts it can (service request); your web team or host does "
                        "the rest.",
              "no": "Ask your web team or hosting provider to follow the steps."}[can]
    if inc.status in ("resolved", "closed"):
        action = "No action needed unless it happens again."
    elif inc.requires_human_verification and kind in ("malware", "integrity", "persistence"):
        action = "Have someone confirm it is not a legitimate change, then: " + action[0].lower() + action[1:]
    return {
        "kind": kind,
        "technical": {**t, "where": where},
        "executive": {"headline": headline, "business_impact": impact, "action_needed": action,
                      "urgency": urgency, "urgency_text": _URGENCY_TEXT[urgency],
                      "confidence": {"high": "CyberWatch is confident about this finding.",
                                     "medium": "This finding is likely but should be confirmed by a person.",
                                     "low": "This finding is uncertain; it needs review."}.get(inc.confidence, "")},
    }


def _technical(inc: Any, kind: str, paths: list[str], evidence: list[Any]) -> dict[str, Any]:
    src, rule = inc.detection_source, inc.rule_key or ""
    first = paths[0] if paths else "the affected file"
    what, why, fix, can, how, verify = inc.title, inc.summary, [inc.recommended_action], "no", "", (
        "CyberWatch re-checks automatically on the next scan; the incident can then be resolved.")

    if src in ("clamav", "yara"):
        ca = _evidence(evidence, "malware_scan").get("code_analysis") or {}
        genuine = _evidence(evidence, "malware_scan").get("official_release_match")
        what = (f"Antivirus signature match in {first}" if src == "clamav" else f"Web-shell pattern match in {first}")
        why = inc.summary + (f" Code analysis: {ca.get('explanation', {}).get('summary')}" if ca else "")
        if genuine:
            fix = ["The file is identical to the official release: report the signature as a false positive and close "
                   "the incident."]
            can, how = "no", "Nothing to fix on the site."
        else:
            fix = ["Do not open or run the file.",
                   "Quarantine it (or restore the official copy if it belongs to WordPress or a wordpress.org plugin).",
                   "Find how it got there: Investigate entry point, then change hosting, FTP and WordPress passwords."]
            can, how = "yes", f"CyberWatch can quarantine the file (encrypted copy kept for undo) {SERVICE_DESK}."
        verify = "A new file scan shows the file gone or genuine; the antivirus and rules no longer match."
    elif src == "code_risk":
        ev = _evidence(evidence, "code_risk_analysis")
        what = inc.title
        why = inc.summary
        fix = [inc.recommended_action]
        if ev.get("mode") == "injected":
            can, how = "yes", f"CyberWatch can restore the official copy of the file {SERVICE_DESK}."
        else:
            can, how = "yes", f"CyberWatch can quarantine the file {SERVICE_DESK}."
        fp = ev.get("false_positive") or {}
        if fp:
            why += f" False positive: {fp.get('likelihood')} — {fp.get('reason')}"
        verify = "The next scan re-analyses the file; the finding disappears when the risky code is gone."
    elif src == "persistence_check":
        check = rule.removeprefix("persistence_")
        fix = {
            "auto_prepend": ["Remove the auto_prepend_file/auto_append_file line (unless a tool you installed added it).",
                             "Inspect and remove the file it pointed to."],
            "htaccess_handler": ["Remove the AddHandler/SetHandler/AddType line that maps images or text to PHP.",
                                 "Look for scripts disguised as images in that folder and remove them."],
            "htaccess_redirect": ["Remove the RewriteCond/RewriteRule lines that send visitors to the other site.",
                                  "Check other .htaccess files for the same lines."],
            "wpconfig_include": ["Remove the extra include from wp-config.php (keep a copy first).",
                                 "Inspect and remove the included file."],
            "mu_plugin": ["Confirm whether you or your host installed this must-use plugin; if not, remove it."],
            "php_in_uploads": ["Quarantine the PHP file unless a trusted plugin created it."],
            "reappeared": ["Something recreates the file: look for backdoors, malicious cron jobs and unknown "
                           "administrator accounts before removing it again."],
        }.get(check, fix)
        if check in ("php_in_uploads", "mu_plugin", "reappeared"):
            can, how = "partly", f"CyberWatch can quarantine the file {SERVICE_DESK}; the cause needs an engineer."
        else:
            can, how = "no", "Configuration lines are edited by your web team or host (CyberWatch only restores and " \
                             "quarantines whole files)."
        verify = "The next scan reads the file again; the finding is resolved when it no longer matches."
    elif src == "vendor_checksum":
        if rule == "wordpress_core_modified":
            fix = ["Restore the official copy of each modified file (or reinstall the same WordPress version).",
                   "Find how the file was changed."]
            can, how = "yes", f"CyberWatch can restore the official, checksum-verified files {SERVICE_DESK}."
        elif rule == "wordpress_core_unexpected_file":
            fix = ["Quarantine the extra file: nothing but official files belongs in wp-admin/ and wp-includes/."]
            can, how = "yes", f"CyberWatch can quarantine the file {SERVICE_DESK}."
        else:
            fix = ["Reinstall the plugin from wordpress.org (same version) unless someone customised it on purpose."]
            can, how = "partly", f"CyberWatch can restore the official plugin files {SERVICE_DESK}; extra files are " \
                                 "quarantined one by one."
        verify = "A new file scan shows every listed file identical to the official release (the incident then " \
                 "resolves automatically)."
    elif src in ("file_integrity", "file_integrity_heuristic"):
        fix = ["Check with whoever maintains the site whether the change was intended.",
               "If not, restore the files from a backup taken before the change and treat the site as compromised."]
        can, how = "partly", (f"For scripts that should not exist, CyberWatch can quarantine them {SERVICE_DESK}; "
                              "CyberWatch keeps fingerprints, not copies, of your own files, so it cannot restore them.")
        verify = "Approve the change as the new baseline if it was intended; otherwise the next scan confirms the " \
                 "restored files."
    elif src == "access_log":
        r = rule.removeprefix("log:")
        fix = {
            "login_bruteforce": ["Limit login attempts (security plugin or host firewall) and enable two-factor "
                                 "authentication for administrators."],
            "login_bruteforce_success": ["Assume the account is compromised: reset its password, review recent "
                                         "changes and administrator accounts, enable two-factor authentication."],
            "php_upload_executed": ["Quarantine the script in uploads and block PHP execution in wp-content/uploads."],
            "flagged_file_accessed": ["The flagged file is being used: quarantine it now and investigate the "
                                      "addresses that used it."],
            "sensitive_file_exposed": ["Remove or protect the exposed file and change any secrets it contains."],
        }.get(r, fix)
        can, how = ("partly", f"CyberWatch can quarantine files {SERVICE_DESK}; account and firewall changes are "
                    "made by your team.") if r in ("php_upload_executed", "flagged_file_accessed") else (
            "no", "Account, password and firewall changes are made by your team or host.")
        verify = "The next log analysis shows no further matching requests."
    elif src == "availability_check":
        fix = ["Check the hosting account (suspended, over quota, server down) and the domain's DNS.",
               "Contact your host if the server does not answer."]
        can, how = "no", "Outages are fixed by your host; CyberWatch keeps checking and closes the incident when the " \
                         "site is back."
        verify = "Availability checks succeed again."
    elif src == "tls_check":
        fix = ["Renew or reinstall the certificate (most hosts offer free automatic certificates) and make sure the "
               "full certificate chain is installed."]
        can, how = "no", "Certificates are managed by your host or certificate provider."
        verify = "The next TLS check shows a valid certificate with more than 14 days left."
    elif src in ("connector", "monitoring_engine"):
        fix = ["Check the hosting connection (Hosting > connection > Test connection): password or API token, "
               "server address, and the server's identity (host key)."]
        can, how = "no", "Connection details are updated by you; CyberWatch support can help diagnose."
        verify = "The next connection test and scan succeed."
    return {"what": what, "why": why, "fix": [f for f in fix if f], "can_we_fix": {"answer": can, "how": how},
            "verify": verify}
