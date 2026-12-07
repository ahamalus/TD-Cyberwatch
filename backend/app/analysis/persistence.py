"""Persistence checks: the ways attackers make sure they come back after a clean-up (plan section 3).

File-based checks run on every file scan:

* ``auto_prepend``: ``auto_prepend_file`` / ``auto_append_file`` in ``.user.ini``, ``php.ini`` or ``.htaccess``
  (runs a chosen file before every page). The Wordfence firewall loader is recognised and not reported.
* ``htaccess_handler``: ``.htaccess`` making images or text files run as PHP.
* ``htaccess_redirect``: ``.htaccess`` redirecting visitors from search engines or phones to another site, or
  error pages sent to another site.
* ``wpconfig_include``: ``wp-config.php`` including a file other than WordPress's own.
* ``mu_plugin``: must-use plugins (always run, cannot be switched off in the dashboard).
* ``php_in_uploads``: PHP files in upload folders (except data files that stop immediately; see guarded.py).
* ``reappeared``: a file CyberWatch quarantined is back.

Content checks run when the scan reads a file's content (new or changed files, and every weekly full pass);
list-based checks run on every scan. Checks that need database or WordPress-level access (cron jobs, administrator accounts, database injections) are
listed as **not checked** with the reason, never passed silently. Credential changes cannot be measured.
"""

from __future__ import annotations

import posixpath
import re
import threading
from dataclasses import dataclass, field
from typing import Any

from app.monitoring.inventory import matches_any
from app.monitoring.rules import UPLOAD_DIR_PATTERNS

MAX_BYTES = 256 * 1024
CONFIG_NAMES = {".htaccess", ".user.ini", "php.ini"}
PHP_EXT = (".php", ".phtml", ".php3", ".php4", ".php5", ".php7", ".pht", ".phar")

CHECKS: list[dict[str, str]] = [
    {"key": "auto_prepend", "label": "PHP auto-prepend/append files", "access": "files"},
    {"key": "htaccess_handler", "label": ".htaccess running other file types as PHP", "access": "files"},
    {"key": "htaccess_redirect", "label": ".htaccess conditional or external redirects", "access": "files"},
    {"key": "wpconfig_include", "label": "Extra files included by wp-config.php", "access": "files"},
    {"key": "mu_plugin", "label": "Must-use plugins", "access": "files"},
    {"key": "php_in_uploads", "label": "PHP files in upload folders", "access": "files"},
    {"key": "reappeared", "label": "Quarantined files that came back", "access": "files"},
    {"key": "wp_cron", "label": "Malicious WordPress cron jobs", "access": "database",
     "blocked": "Needs database access or the CyberWatch WordPress plugin (not available yet)."},
    {"key": "system_cron", "label": "Malicious system cron jobs", "access": "ssh",
     "blocked": "Needs an SSH connection allowed to list cron jobs (crontab -l)."},
    {"key": "admin_accounts", "label": "Unknown administrator accounts", "access": "database",
     "blocked": "Needs database access or the CyberWatch WordPress plugin (not available yet)."},
    {"key": "db_injection", "label": "Scripts, iframes or redirects injected into the database", "access": "database",
     "blocked": "Needs database access or the CyberWatch WordPress plugin (not available yet)."},
]
CHECK_LABELS = {c["key"]: c["label"] for c in CHECKS}

_PREPEND = re.compile(r"^\s*(?:php_value|php_admin_value)?\s*(auto_(?:prepend|append)_file)\s*[=\s]\s*[\"']?([^\"'\s;#]+)",
                      re.I | re.M)
_KNOWN_PREPEND = re.compile(r"(?:^|/)wordfence-waf\.php$", re.I)
_PHP_TYPE = r"(?:application/x-httpd-(?:ea-)?php\d*|application/x-httpd-lsphp|x-httpd-php\d*|php\d*-script|" \
            r"application/x-httpd-alt-php\d*|proxy:unix:[^ ]*php)"
_HANDLER_LINE = re.compile(r"^\s*(AddHandler|AddType|SetHandler|ForceType)\s+(" + _PHP_TYPE + r")\s*(.*)$", re.I)
_NON_PHP = re.compile(r"\.?(?:jpe?g|png|gif|ico|bmp|svg|webp|txt|css|js|json|xml|pdf|zip|log|html?)\b", re.I)
_FILES_OPEN = re.compile(r"^\s*<\s*Files(?:Match)?\s+(.+?)\s*>", re.I)
_FILES_CLOSE = re.compile(r"^\s*</\s*Files(?:Match)?\s*>", re.I)
_COND = re.compile(r"^\s*RewriteCond\s+%\{(HTTP_REFERER|HTTP_USER_AGENT)\}\s+(\S+)", re.I)
_RULE_EXT = re.compile(r"^\s*RewriteRule\s+\S+\s+(https?://([^/\s\]]+))", re.I)
_ERRDOC = re.compile(r"^\s*ErrorDocument\s+\d{3}\s+(https?://([^/\s]+))", re.I)
_SEARCH = re.compile(r"google|bing|yahoo|yandex|baidu|duckduckgo|facebook|android|iphone|mobile|bot", re.I)
_INCLUDE = re.compile(r"(?<![\w>:$])(include|require)(?:_once)?\s*\(?\s*([^;]{1,300});", re.I)
_WP_OWN_INCLUDE = re.compile(r"wp-settings\.php|ABSPATH\s*\.\s*['\"]wp-settings", re.I)
_ODD_TARGET = re.compile(r"uploads/|/tmp/|\.(?:ico|png|jpe?g|gif|txt|log|css|js|zip)['\"]|\\x[0-9a-f]{2}|base64|\$_",
                         re.I)


@dataclass
class PFinding:
    check: str
    path: str
    severity: str  # critical | high | medium | low
    title: str
    detail: str
    evidence: list[dict[str, Any]] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {"check": self.check, "path": self.path, "severity": self.severity, "title": self.title,
                "detail": self.detail, "evidence": self.evidence}


def _lines(data: bytes) -> list[str]:
    return data[:MAX_BYTES].decode("utf-8", "replace").splitlines()


def _ev(n: int, line: str) -> dict[str, Any]:
    return {"line": n, "text": line.strip()[:200]}


def is_mu_plugin(path: str) -> bool:
    m = re.match(r"^(?:.*/)?wp-content/mu-plugins/([^/]+)$", path)
    return bool(m) and path.lower().endswith(PHP_EXT)


def check_config(path: str, data: bytes, site_host: str) -> list[PFinding]:
    name = posixpath.basename(path).lower()
    out: list[PFinding] = []
    lines = _lines(data)
    text = "\n".join(lines)
    for m in _PREPEND.finditer(text):
        target = m.group(2)
        if _KNOWN_PREPEND.search(target):
            continue  # the Wordfence firewall loads itself this way
        n = text.count("\n", 0, m.start()) + 1
        out.append(PFinding("auto_prepend", path, "high",
                            f"{m.group(1)} set in {name}",
                            f"{path} makes PHP run {target} before (or after) every page. Attackers use this to load "
                            "a backdoor that survives removing the files they planted elsewhere. Unless a security or "
                            "performance tool you installed put it there, remove the line and check the target file.",
                            [_ev(n, lines[n - 1] if n <= len(lines) else m.group(0))]))
    if name != ".htaccess":
        return out
    block: str | None = None
    conds: list[tuple[int, str, str]] = []
    host = site_host.lower().removeprefix("www.")
    for i, line in enumerate(lines, 1):
        if m := _FILES_OPEN.match(line):
            block = m.group(1)
            continue
        if _FILES_CLOSE.match(line):
            block = None
            continue
        if m := _HANDLER_LINE.match(line):
            targets = " ".join(x for x in (m.group(3) if m.group(1).lower() in ("addhandler", "addtype") else "",
                                           block or "") if x)
            exts = {x.lower().lstrip(".") for x in _NON_PHP.findall(targets)}
            if exts:
                only_html = exts <= {"html", "htm"}
                out.append(PFinding("htaccess_handler", path, "high" if only_html else "critical",
                                    "HTML files run as PHP" if only_html else "Images or text files run as PHP",
                                    f"{path} tells the web server to run files such as images or text as PHP code. "
                                    "Attackers use this to hide a backdoor inside an innocent-looking file. Remove "
                                    "the directive and look for scripts disguised as images in this folder.",
                                    [_ev(i, line)]))
        if m := _COND.match(line):
            if _SEARCH.search(m.group(2)):
                conds.append((i, m.group(1), line))
            continue
        if m := _RULE_EXT.match(line):
            target_host = m.group(2).lower().removeprefix("www.")
            if target_host != host and conds:
                out.append(PFinding("htaccess_redirect", path, "high",
                                    "Visitors from search engines or phones are redirected to another site",
                                    f"{path} sends visitors coming from {', '.join(sorted({c[1] for c in conds}))} "
                                    f"matches to {m.group(1)}. The owner, typing the address directly, sees a normal "
                                    "site; this is typical of SEO spam and scam redirects.",
                                    [_ev(n, t) for n, _, t in conds[-3:]] + [_ev(i, line)]))
            conds = []
            continue
        if line.strip().lower().startswith("rewriterule"):
            conds = []
        if m := _ERRDOC.match(line):
            if m.group(2).lower().removeprefix("www.") != host:
                out.append(PFinding("htaccess_redirect", path, "medium", "Error pages sent to another site",
                                    f"{path} sends visitors who hit an error to {m.group(1)}.", [_ev(i, line)]))
    return out


def check_wpconfig(path: str, data: bytes) -> list[PFinding]:
    out = []
    lines = _lines(data)
    text = "\n".join(lines)
    for m in _INCLUDE.finditer(text):
        target = m.group(2)
        if _WP_OWN_INCLUDE.search(target):
            continue
        n = text.count("\n", 0, m.start()) + 1
        odd = bool(_ODD_TARGET.search(target))
        out.append(PFinding("wpconfig_include", path, "critical" if odd else "medium",
                            "wp-config.php loads an extra file" + (" from an unusual place" if odd else ""),
                            f"{path} includes {target.strip()[:120]}. wp-config.php runs on every request, so code "
                            "loaded from it survives plugin and theme clean-ups. "
                            + ("Files in uploads/tmp, with image/text extensions or built from encoded strings are "
                               "almost always malicious." if odd else
                               "Confirm that your developer or host added it on purpose."),
                            [_ev(n, lines[n - 1] if n <= len(lines) else m.group(0))]))
    return out


CONTENT_CHECKS = {"auto_prepend", "htaccess_handler", "htaccess_redirect", "wpconfig_include"}


class PersistenceObserver:
    """Checks configuration files and wp-config.php whenever the scan downloads them (new or changed content, and
    every weekly full pass). Fed by the code risk collector with bytes already downloaded, so incremental scans stay
    incremental: findings for files not re-read are kept as they were."""

    def __init__(self, site_host: str) -> None:
        self.site_host = site_host
        self._lock = threading.Lock()
        self.findings: list[PFinding] = []
        self.observed: set[str] = set()

    def wants(self, path: str) -> bool:
        name = posixpath.basename(path).lower()
        return name in CONFIG_NAMES or name == "wp-config.php"

    def observe(self, path: str, data: bytes) -> None:
        name = posixpath.basename(path).lower()
        try:
            found = check_config(path, data, self.site_host) if name in CONFIG_NAMES else check_wpconfig(path, data)
        except Exception:  # noqa: BLE001 - malformed content must never break a scan
            found = []
        with self._lock:
            self.findings += found
            self.observed.add(path)


def inventory_checks(entries: dict[str, Any], guarded: set[str], new_paths: set[str],
                     quarantined: dict[str, Any], mu_risk: dict[str, tuple[int, str | None]]) -> list[PFinding]:
    """Checks over the list of files: PHP in uploads, must-use plugins, files back after quarantine.

    ``quarantined``: path -> quarantine time (latest, not undone). ``mu_risk``: path -> (score, level)."""
    out: list[PFinding] = []
    for path, e in entries.items():
        if getattr(e, "entry_type", None) != "file":
            continue
        low = path.lower()
        if low.endswith(PHP_EXT) and matches_any(path, UPLOAD_DIR_PATTERNS) and path not in guarded \
                and "/wp-content/uploads/" in f"/{path}":
            out.append(PFinding("php_in_uploads", path, "high", "PHP file in the uploads folder",
                                f"{path} is a PHP script in wp-content/uploads, where WordPress only stores media. "
                                "Scripts there are a classic backdoor location. Quarantine it unless a plugin you "
                                "trust created it."))
        if is_mu_plugin(path):
            score, level = mu_risk.get(path, (0, None))
            new = path in new_paths
            sev = "high" if new or (level in ("high", "critical")) else ("medium" if level == "medium" else "low")
            out.append(PFinding("mu_plugin", path, sev,
                                "New must-use plugin" if new else "Must-use plugin",
                                f"{path} runs on every request and cannot be disabled from the WordPress dashboard. "
                                + ("It appeared since the last scan. " if new else "")
                                + (f"Code risk {score}/100 ({level}). " if level else "No risky code found. ")
                                + "Hosts and some plugins add must-use plugins legitimately; confirm you know it."))
        if path in quarantined:
            out.append(PFinding("reappeared", path, "critical", "A quarantined file came back",
                                f"CyberWatch quarantined {path} on {quarantined[path]:%d %b %Y}; it is back. Something "
                                "on the site (a backdoor, a cron job or a compromised account) recreates it: the "
                                "clean-up is not complete until that is found."))
    return out
