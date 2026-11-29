"""Built-in code risk analysis for PHP files (roadmap A). Nothing is sent anywhere and nothing is executed.

The analyser reads PHP source as text and looks for **indicators**: behaviour that legitimate WordPress code rarely
needs and attackers almost always do, such as running decoded or user-supplied code, shell commands from request
input, writing uploaded files, fetching remote payloads, creating hidden administrators, changing login code and
heavy obfuscation. Each indicator has a weight; the sum (capped at 100) is the **risk score**:

    0       no indicators (not stored)
    1-19    Low       20-44  Medium       45-69  High       70-100  Critical

For a WordPress core or plugin file that differs from the official release, only the **injected lines** (the
difference from the official copy) are analysed, so legitimate core code that uses ``exec`` or ``eval`` does not
count against the file, and changes inside login/authentication functions can be recognised.

Every result explains itself: which indicators matched (line numbers and short excerpts), the functions they are
in (best effort: nearest preceding declaration), the likely impact, how to fix it, and a false-positive
assessment. This is static pattern analysis: it can be fooled and can over-report; a human confirms.

Patterns are bounded (no unbounded repetition across the file) because the input is attacker-controlled.
"""

from __future__ import annotations

import difflib
import math
import re
from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

ANALYSER_VERSION = "cr-1"
MAX_ANALYSE_BYTES = 2 * 1024 * 1024
PHP_EXTENSIONS = (".php", ".phtml", ".php3", ".php4", ".php5", ".php7", ".pht", ".phar", ".inc")

LEVELS = ((70, "critical"), (45, "high"), (20, "medium"), (1, "low"))

_REQ = r"(?:\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|\$_SERVER\s*\[\s*['\"]HTTP_|php://input|getallheaders\s*\(|\$HTTP_RAW_POST_DATA)"
_EXEC = r"(?<![\w>:$])(?:eval|assert|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|create_function)"
_DECODE = r"(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|hex2bin|convert_uudecode|rawurldecode|urldecode)"
_RUN = r"(?<![\w>:$])(?:eval|assert|create_function|call_user_func(?:_array)?|array_map|usort|preg_replace_callback)"


def _rx(p: str, flags: int = re.I) -> re.Pattern:
    return re.compile(p, flags)


# key -> (weight, title, impact)
INDICATORS: dict[str, tuple[int, str, str]] = {
    "request_exec": (70, "Runs commands or code sent in web requests",
                     "Anyone who knows the address can run commands on the server: read the database password, "
                     "change or delete files, send spam or attack other sites."),
    "decode_execute": (50, "Decodes and runs hidden code",
                       "The real behaviour is hidden inside an encoded string and only revealed when it runs; this "
                       "is how backdoors avoid being noticed."),
    "remote_include": (50, "Loads and runs code from another server",
                       "The attacker can change what runs on this site at any time from their own server."),
    "hidden_admin": (45, "Creates or hides administrator accounts",
                     "Gives the attacker a WordPress administrator login that survives file clean-ups and password "
                     "resets of known users."),
    "auth_bypass": (45, "Logs visitors in without a password",
                    "Anyone with the trigger can become a logged-in user, often an administrator."),
    "auth_function_change": (45, "Changes WordPress login or password code",
                             "Injected code in authentication can capture passwords or let attackers in."),
    "upload_write": (40, "Writes files from request data",
                     "Lets an attacker upload or create new scripts (more backdoors) on the server."),
    "remote_payload": (30, "Downloads a payload from the internet",
                       "Fetches attacker-controlled content, typically to install more malicious code."),
    "eval_dynamic": (25, "Runs code built at run time",
                     "Code assembled at run time cannot be reviewed; legitimate WordPress code very rarely needs it."),
    "cloaking": (25, "Shows different content to search engines or visitors from search results",
                 "Typical of SEO spam: search engines see spam links, or visitors are redirected to scam sites, "
                 "while the owner sees a normal site."),
    "file_manager": (25, "Contains a web file manager driven by request input",
                     "Lets an attacker browse, edit and delete files through the browser."),
    "dropper": (25, "Writes PHP code into a file",
                "Creates new PHP files on the server; used to spread backdoors."),
    "shell_functions": (15, "Uses system command functions",
                        "Can run operating-system commands; harmless in some maintenance plugins, dangerous "
                        "combined with request input."),
    "stealth": (8, "Hides errors and keeps running after the visitor leaves",
                "Typical of long-running malicious jobs (spam, mining) that must not show errors."),
    "obfuscation": (30, "Heavily obfuscated code",  # weight is the obfuscation score (up to 30)
                    "Code deliberately made unreadable to hide what it does."),
}

STRONG = {"request_exec", "decode_execute", "remote_include", "hidden_admin", "auth_function_change"}

AUTH_FUNCTIONS = {"wp_authenticate", "wp_authenticate_username_password", "wp_authenticate_email_password",
                  "wp_check_password", "wp_hash_password", "wp_set_password", "wp_signon", "wp_set_auth_cookie",
                  "wp_validate_auth_cookie", "wp_generate_auth_cookie", "wp_set_current_user", "authenticate",
                  "check_password", "wp_login", "user_can", "current_user_can", "has_cap", "wp_verify_nonce"}
AUTH_FILES = ("wp-login.php", "wp-includes/pluggable.php", "wp-includes/user.php", "wp-includes/class-wp-user.php",
              "wp-includes/capabilities.php", "wp-includes/class-wp-session-tokens.php")

_P = {
    "decode_execute": [
        _rx(_RUN + r"\s*\(\s*[^;]{0,300}?\b" + _DECODE + r"\s*\("),
        _rx(r"preg_replace\s*\(\s*(['\"])([^\w\s\\])[^'\"]{0,200}\2[imsxuADSUXJ]*e[imsxuADSUXJ]*\1"),
    ],
    "remote_include": [
        _rx(r"(?<![\w>:$])(?:include|require)(?:_once)?\s*\(?\s*['\"](?:https?|ftp|data|php)://"),
    ],
    "eval_dynamic": [
        _rx(r"(?<![\w>:$])eval\s*\(\s*(?:\$|\(|[\"'][^\"']{0,40}\$)"),
        _rx(r"(?<![\w>:$])create_function\s*\("),
    ],
    "shell_functions": [
        _rx(r"(?<![\w>:$])(?:system|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\("),
        _rx(r"(?<![\w>:$\-])exec\s*\("),
    ],
    "hidden_admin": [
        _rx(r"wp_(?:insert|create)_user\s*\([^;]{0,400}administrator"),
        _rx(r"->\s*set_role\s*\(\s*['\"]administrator"),
        _rx(r"INSERT\s+INTO\s+[`'\"]?\w{0,40}users\b"),
        _rx(r"a:1:\{s:13:\\?[\"']administrator"),
        _rx(r"pre_user_query[^;]{0,300}(?:user_login|ID)\s*!?<?>?="),
    ],
    "cloaking": [
        _rx(r"HTTP_USER_AGENT[^;]{0,300}(?:googlebot|bingbot|yandex|baiduspider|slurp|msnbot)"),
        _rx(r"(?:googlebot|bingbot|yandex|baiduspider)[^;]{0,300}HTTP_USER_AGENT"),
        _rx(r"HTTP_REFERER[^;]{0,300}(?:google\.|bing\.|yahoo\.|yandex\.)"),
    ],
    "dropper": [
        _rx(r"(?:file_put_contents|fwrite|fputs)\s*\([^;]{0,300}['\"]\s*<\?php(?![^'\"]{0,10}(?:die|exit)\b|[^'\"]{0,16}Silence is golden)"),
        _rx(r"(?<![\w>:$])(?:file_put_contents|fopen)\s*\(\s*[^,;]{0,200}\.ph(?:p\d?|tml|ar)['\"]"),
    ],
    "stealth": [_rx(r"error_reporting\s*\(\s*0\s*\)"), _rx(r"set_time_limit\s*\(\s*0\s*\)"),
                _rx(r"ignore_user_abort\s*\(\s*(?:1|true)\s*\)")],
}
# Cheap gates: a pattern only runs when one of its keywords occurs in the (lower-cased) file.
_NEED = {
    "decode_execute": ("base64_decode", "gzinflate", "gzuncompress", "gzdecode", "str_rot13", "strrev", "hex2bin",
                       "convert_uudecode", "urldecode", "preg_replace"),
    "remote_include": ("://",),
    "eval_dynamic": ("eval", "create_function"),
    "shell_functions": ("system", "shell_exec", "passthru", "popen", "proc_open", "pcntl_exec", "exec"),
    "hidden_admin": ("administrator", "insert into", "pre_user_query"),
    "cloaking": ("http_user_agent", "http_referer"),
    "dropper": ("<?php", ".php", ".phtml", ".phar"),
    "stealth": ("error_reporting",),
}
_EXEC_WORDS = ("eval", "assert", "system", "exec", "passthru", "popen", "proc_open", "pcntl_exec", "create_function")
_WRITE_WORDS = ("file_put_contents", "fwrite", "fputs", "move_uploaded_file", "copy")
_REQ_RX = _rx(_REQ)
_TAINT_ASSIGN = _rx(r"\$(\w{1,60})\s*=\s*[^;]{0,300}?" + _REQ)
_EXEC_CALL = _rx(_EXEC + r"\s*\(([^;]{0,300})")
_WRITE_CALL = _rx(r"(?<![\w>:$])(?:file_put_contents|fwrite|fputs|move_uploaded_file|copy)\s*\(([^;]{0,300})")
_FETCH = _rx(r"(?:file_get_contents|curl_init|fopen|wp_remote_get|wp_remote_post|fsockopen)\s*\(\s*['\"](https?://[^'\"\s]{3,300})")
_SHADY_HOST = _rx(r"https?://(?:\d{1,3}(?:\.\d{1,3}){3}|[^/'\"]*(?:pastebin\.com|raw\.githubusercontent\.com|ngrok|"
                  r"transfer\.sh|paste\.ee|hastebin|\.onion|\.tk/|\.top/))")
_AUTH_SET = _rx(r"(?<![\w>:$])(?:wp_set_auth_cookie|wp_set_current_user)\s*\(([^;]{0,300})")
_FM = [_rx(r"(?<![\w>:$])(?:scandir|opendir|readdir|glob)\s*\("), _rx(r"(?<![\w>:$])(?:unlink|rmdir)\s*\("),
       _rx(r"(?<![\w>:$])chmod\s*\("), _rx(r"uname\s+-a|safe_mode|disable_functions|php_uname\s*\(")]
_FUNC_DECL = _rx(r"\bfunction\s+&?\s*([A-Za-z_]\w{0,80})\s*\(")
_ENCODER = _rx(r"ioncube|sg_load\s*\(|sourceguardian|zend_loader")

# obfuscation metrics
_LONG_STRING = _rx(r"['\"]([A-Za-z0-9+/=]{200,})['\"]", 0)
_HEX_ESC = _rx(r"\\x[0-9a-fA-F]{2}|\\[0-7]{3}", 0)
_CHR = _rx(r"\bchr\s*\(\s*\d{1,3}\s*\)")
_FRAG = _rx(r"['\"][^'\"\n]{1,3}['\"]\s*\.\s*", 0)
_VARFUNC = _rx(r"(?<![\w>:])\$(?!this\b)[A-Za-z_]\w{0,40}\s*\(|\$\{\s*['\"]", 0)
_GOTO = _rx(r"\bgoto\s+\w+\s*;")


@dataclass
class Hit:
    line: int
    excerpt: str


@dataclass
class Indicator:
    key: str
    weight: int
    title: str
    impact: str
    hits: list[Hit] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {"key": self.key, "weight": self.weight, "title": self.title, "impact": self.impact,
                "lines": [{"line": h.line, "excerpt": h.excerpt} for h in self.hits[:5]]}


@dataclass
class Analysis:
    score: int
    level: str | None
    indicators: list[Indicator]
    functions: list[str]
    obfuscation: dict[str, Any]
    mode: str  # full | injected
    injected: list[dict[str, Any]] | None = None
    removed_lines: int = 0
    encoder: bool = False

    @property
    def keys(self) -> set[str]:
        return {i.key for i in self.indicators}

    def as_dict(self) -> dict[str, Any]:
        return {"score": self.score, "level": self.level, "mode": self.mode,
                "indicators": [i.as_dict() for i in self.indicators], "functions": self.functions,
                "obfuscation": self.obfuscation, "injected": self.injected, "removed_lines": self.removed_lines}


def level_of(score: int) -> str | None:
    return next((name for floor, name in LEVELS if score >= floor), None)


def is_php(path: str) -> bool:
    return path.lower().endswith(PHP_EXTENSIONS)


class _Text:
    """Source text with offset -> line number mapping and function lookup."""

    def __init__(self, text: str, line_numbers: list[int] | None = None):
        self.text = text
        self.backticks = backtick_spans(text)
        self.starts = [0] + [m.end() for m in re.finditer(r"\n", text)]
        self.line_numbers = line_numbers  # injected mode: index -> line number in the real file
        self.decls = [(m.start(), m.group(1)) for m in _FUNC_DECL.finditer(text)]

    def line(self, pos: int) -> int:
        idx = bisect_right(self.starts, pos) - 1
        return self.line_numbers[idx] if self.line_numbers and idx < len(self.line_numbers) else idx + 1

    def excerpt(self, pos: int, end: int) -> str:
        lo = max(self.starts[bisect_right(self.starts, pos) - 1], pos - 60)
        snippet = self.text[lo:min(end + 60, lo + 200)]
        return " ".join(snippet.split())[:160]

    def function_at(self, pos: int) -> str | None:
        i = bisect_right([d[0] for d in self.decls], pos) - 1
        return self.decls[i][1] if i >= 0 else None


def obfuscation_metrics(text: str) -> dict[str, Any]:
    n = max(len(text), 1)
    longest = max((len(x) for x in text.split("\n")), default=0)
    strings = [m.group(1) for m in _LONG_STRING.finditer(text[:MAX_ANALYSE_BYTES])]
    longest_encoded = max((len(s) for s in strings), default=0)
    escapes = len(_HEX_ESC.findall(text))
    chrs = len(_CHR.findall(text))
    frags = len(_FRAG.findall(text))
    varfuncs = len(_VARFUNC.findall(text))
    gotos = len(_GOTO.findall(text))
    entropy = 0.0
    if longest > 2000:  # only needed for the long-line signal
        sample = "".join(text.split())[:200_000]
        counts = Counter(sample)
        entropy = -sum(c / len(sample) * math.log2(c / len(sample)) for c in counts.values()) if sample else 0.0
    score = 0
    reasons = []
    if longest_encoded >= 1000:
        score += 12
        reasons.append(f"encoded string of {longest_encoded} characters")
    elif longest_encoded >= 200:
        score += 6
        reasons.append(f"encoded string of {longest_encoded} characters")
    if escapes * 4 / n > 0.05 and escapes >= 20:
        score += 10
        reasons.append(f"{escapes} hex/octal escapes")
    if chrs >= 20:
        score += 6
        reasons.append(f"{chrs} chr() calls")
    if frags >= 30:
        score += 6
        reasons.append(f"{frags} tiny string fragments joined together")
    if longest > 2000 and entropy > 5.0:
        score += 8
        reasons.append(f"line of {longest} characters with high entropy ({entropy:.2f} bits)")
    if gotos >= 10:
        score += 6
        reasons.append(f"{gotos} goto jumps")
    if varfuncs >= 3 and (escapes >= 20 or chrs >= 10 or frags >= 30):
        score += 5
        reasons.append(f"{varfuncs} calls through variables")
    return {"score": min(score, 30), "entropy": round(entropy, 2), "longest_line": longest,
            "longest_encoded_string": longest_encoded, "escapes": escapes, "chr_calls": chrs,
            "string_fragments": frags, "variable_calls": varfuncs, "gotos": gotos, "reasons": reasons}


def _analyse(t: _Text, path: str, mode: str, injected_positions: list[int] | None = None) -> Analysis:
    text = t.text
    found: dict[str, Indicator] = {}

    def add(key: str, m: re.Match, weight: int | None = None) -> None:
        w, title, impact = INDICATORS[key]
        ind = found.setdefault(key, Indicator(key, weight if weight is not None else w, title, impact))
        if len(ind.hits) < 5:
            ind.hits.append(Hit(t.line(m.start()), t.excerpt(m.start(), m.end())))

    low = text.lower()
    has_req = bool(_REQ_RX.search(text))
    for key, patterns in _P.items():
        if not any(k in low for k in _NEED.get(key, ("",))):
            continue
        if key == "stealth":
            ms = [p.search(text) for p in patterns]
            if sum(1 for m in ms if m) >= 2:
                for m in ms:
                    if m:
                        add(key, m)
            continue
        for p in patterns:
            for m in p.finditer(text):
                add(key, m)
                if len(found[key].hits) >= 5:
                    break

    # Request input flowing into code/command execution (same statement, or through a variable).
    tainted = {m.group(1) for m in _TAINT_ASSIGN.finditer(text)} if has_req else set()
    taint_rx = _rx(r"\$(?:" + "|".join(re.escape(v) for v in sorted(tainted)[:200]) + r")\b", 0) if tainted else None
    for m in (_EXEC_CALL.finditer(text) if has_req and any(k in low for k in _EXEC_WORDS) else ()):
        args = m.group(1)
        if _REQ_RX.search(args) or (taint_rx and taint_rx.search(args)):
            add("request_exec", m)
    for start, end in t.backticks:
        m = _REQ_RX.search(text, start, end)
        if m:
            add("request_exec", m)
    for m in (_WRITE_CALL.finditer(text) if has_req and any(k in low for k in _WRITE_WORDS) else ()):
        args = m.group(1)
        if _REQ_RX.search(args) or (taint_rx and taint_rx.search(args)):
            if "move_uploaded_file" in m.group(0).lower() and not re.search(r"\.ph(?:p\d?|tml|ar)\b|\$_(?:GET|POST|REQUEST)",
                                                                              args, re.I):
                continue  # ordinary upload handling with a fixed destination
            add("upload_write", m)
    for m in (_AUTH_SET.finditer(text) if "wp_set_" in low else ()):
        if _REQ_RX.search(m.group(1)) or (taint_rx and taint_rx.search(m.group(1))) or re.search(
                r"\b1\b|['\"]1['\"]", m.group(1)):
            add("auth_bypass", m)
    fetches = list(_FETCH.finditer(text)) if "http" in low else []
    if fetches:
        runs = bool(found.get("decode_execute") or found.get("eval_dynamic") or found.get("dropper")
                    or re.search(r"(?:file_put_contents|fwrite)\s*\([^;]{0,200}\.php", text, re.I))
        for m in fetches:
            if runs or _SHADY_HOST.match(m.group(1)):
                add("remote_payload", m)
    fm_ok = has_req and "unlink" in low and "chmod" in low and ("uname" in low or "safe_mode" in low)
    for m in (_FM[0].finditer(text) if fm_ok else ()):
        window = text[max(0, m.start() - 2500):m.start() + 2500]
        if all(p.search(window) for p in _FM[1:]) and _REQ_RX.search(window):
            add("file_manager", m)
            break
    if "request_exec" in found:
        found.pop("shell_functions", None)  # already counted, more specifically
    if "decode_execute" in found:
        found.pop("eval_dynamic", None)

    # Changes inside authentication code (only meaningful for the difference from the official copy).
    if mode == "injected" and injected_positions is not None:
        p = path.lower()
        in_auth_file = p.endswith(AUTH_FILES)
        for pos in injected_positions:
            fn = t.function_at(pos)
            if (fn and fn.lower() in AUTH_FUNCTIONS) or (in_auth_file and fn is None):
                m = re.compile(r".+").match(text, pos)
                if m:
                    add("auth_function_change", m)

    ob = obfuscation_metrics(text)
    if ob["score"] >= 8:
        ind = Indicator("obfuscation", ob["score"], INDICATORS["obfuscation"][1], INDICATORS["obfuscation"][2])
        ind.hits.append(Hit(0, "; ".join(ob["reasons"])[:160]))
        found["obfuscation"] = ind

    indicators = sorted(found.values(), key=lambda i: -i.weight)
    score = min(100, sum(i.weight for i in indicators))
    funcs: list[str] = []
    for ind in indicators:
        for h in ind.hits:
            if h.line <= 0:
                continue
            pos = _pos_of_line(t, h.line)
            fn = t.function_at(pos) if pos is not None else None
            if fn and fn not in funcs:
                funcs.append(fn)
    return Analysis(score, level_of(score), indicators, funcs[:20], ob, mode,
                    encoder=bool(_ENCODER.search(text[:20000])))


def _pos_of_line(t: _Text, line: int) -> int | None:
    if t.line_numbers:
        try:
            return t.starts[t.line_numbers.index(line)]
        except ValueError:
            return None
    return t.starts[line - 1] if 0 < line <= len(t.starts) else None


def strip_comments(text: str) -> str:
    """Blank out PHP comments (``//``, ``#``, ``/* */``) and inline HTML outside ``<?php ... ?>``, keeping every
    newline and character position, so docblocks (which quote ``$_POST`` in Markdown backticks) cannot match.
    Strings are respected: ``//`` inside a URL string is not a comment. Linear time."""
    out = list(text)
    n = len(text)
    i = 0
    php = False
    while i < n:
        c = text[i]
        if not php:
            j = text.find("<?", i)
            if j < 0:
                j = n
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            if j >= n:
                break
            php = True
            i = j + 2
            continue
        if c in ("'", '"', "`"):
            q = c
            i += 1
            while i < n and text[i] != q:
                i += 2 if text[i] == "\\" else 1
            i += 1
            continue
        if c == "?" and text.startswith("?>", i):
            php = False
            i += 2
            continue
        if c == "#" or (c == "/" and text.startswith("//", i)):
            if c == "#" and text.startswith("#[", i):  # PHP 8 attribute, not a comment
                i += 2
                continue
            while i < n and text[i] != "\n" and not text.startswith("?>", i):
                out[i] = " "
                i += 1
            continue
        if c == "/" and text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            for k in range(i, end):
                if out[k] != "\n":
                    out[k] = " "
            i = end
            continue
        i += 1
    return "".join(out)


def backtick_spans(text: str) -> list[tuple[int, int]]:
    """Positions of PHP backtick (shell execution) literals, outside quoted strings (comments already blanked)."""
    spans = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c in ("'", '"', "`"):
            start = i
            i += 1
            while i < n and text[i] != c:
                i += 2 if text[i] == "\\" else 1
            if c == "`" and len(spans) < 200:
                spans.append((start, min(i + 1, n)))
        i += 1
    return spans


def analyse(data: bytes, path: str) -> Analysis:
    """Analyse a whole file (comments and inline HTML ignored)."""
    text = strip_comments(data[:MAX_ANALYSE_BYTES].decode("latin-1"))
    return _analyse(_Text(text), path, "full")


def analyse_injected(current: bytes, official: bytes, path: str) -> Analysis:
    """Analyse only what differs from the official copy (lines added or changed)."""
    raw = current[:MAX_ANALYSE_BYTES].decode("latin-1").split("\n")
    cur = strip_comments("\n".join(raw)).split("\n")
    off = strip_comments(official[:MAX_ANALYSE_BYTES].decode("latin-1")).split("\n")
    sm = difflib.SequenceMatcher(None, off, cur, autojunk=False)
    injected_idx: list[int] = []
    removed = 0
    for op, i1, i2, j1, j2 in sm.get_opcodes():
        if op in ("insert", "replace"):
            injected_idx.extend(range(j1, j2))
        if op in ("delete", "replace"):
            removed += i2 - i1
    # Analyse the injected lines in place (full text for function lookup, other lines blanked) so line numbers and
    # enclosing functions stay right while untouched official code cannot match.
    keep = set(injected_idx)
    blanked = [line if i in keep else ("" if not _FUNC_DECL.search(line) else _FUNC_DECL.search(line).group(0) + ")")
               for i, line in enumerate(cur)]
    t = _Text("\n".join(blanked))
    positions = [t.starts[i] for i in injected_idx if i < len(t.starts)]
    a = _analyse(t, path, "injected", positions)
    a.injected = [{"line": i + 1, "text": raw[i][:300]} for i in injected_idx[:200]]
    a.removed_lines = removed
    return a


# ---------------------------------------------------------------- explanation


def explain(a: Analysis, path: str, context: dict[str, Any]) -> dict[str, Any]:
    """Plain-language summary, impact, remediation and false-positive assessment.

    ``context``: ``vendor`` (modified | unexpected | None), ``release`` (e.g. "wordpress 6.7.1"),
    ``locations`` (path heuristics such as script_in_upload_dir), ``official_compared`` (bool)."""
    titles = [i.title.lower() for i in a.indicators if i.key != "obfuscation"]
    if "obfuscation" in a.keys:
        titles.append("is heavily obfuscated")
    level = (a.level or "none").capitalize()
    where = (" in lines added to the official file" if a.mode == "injected" else "")
    summary = f"{level} risk ({a.score}/100){where}: " + ("; ".join(titles[:4]) or "no indicators") + "."
    impact = " ".join(dict.fromkeys(i.impact for i in a.indicators))
    vendor = context.get("vendor")
    locations = set(context.get("locations") or [])
    steps: list[str] = []
    if vendor == "modified":
        steps.append(f"Restore the official copy of this file from {context.get('release') or 'the official release'} "
                     "(CyberWatch can do this through a service request).")
    elif vendor == "unexpected" or locations & {"script_in_upload_dir", "hidden_script", "double_extension",
                                                "suspicious_filename"}:
        steps.append("This file should not exist here: quarantine or delete it (CyberWatch can quarantine it with "
                     "an encrypted copy for undo through a service request).")
    elif "/wp-content/plugins/" in f"/{path}" or "/wp-content/themes/" in f"/{path}":
        steps.append("Reinstall the plugin or theme this file belongs to from its official source, or restore the "
                     "file from a clean backup.")
    else:
        steps.append("Remove the flagged code or restore the file from a backup taken before it changed.")
    if a.keys & {"hidden_admin", "auth_bypass", "auth_function_change"}:
        steps.append("Review WordPress administrator accounts, remove unknown ones and reset all administrator "
                     "passwords and the security keys in wp-config.php.")
    if a.keys & STRONG:
        steps.append("Change hosting, FTP/SFTP and database passwords, and find how the code got in (service desk: "
                     "Investigate entry point). Re-scan afterwards to confirm it is gone.")
    if a.encoder and not (a.keys & STRONG):
        fp = ("possible", "The file uses a commercial encoder (ionCube, SourceGuardian or Zend), which legitimate "
                          "premium plugins use. Confirm with the vendor that this file is theirs.")
    elif a.keys & STRONG:
        fp = ("unlikely", "These behaviours (" + ", ".join(sorted(i.title.lower() for i in a.indicators
                                                                 if i.key in STRONG)) +
              ") are not found in legitimate WordPress code.")
    elif a.mode == "injected":
        fp = ("possible", "The file differs from the official release. If someone edited it on purpose, the change "
                          "is legitimate but will be lost on the next update; otherwise treat it as injected.")
    else:
        fp = ("possible", "Backup, caching, file-manager and security plugins can use these functions legitimately. "
                          "It is more likely malicious if the file is not part of a known plugin or theme, or "
                          "appeared recently without an update.")
    return {"summary": summary[:500], "impact": impact[:2000], "remediation": " ".join(steps)[:2000],
            "false_positive": {"likelihood": fp[0], "reason": fp[1][:600]}}


# ---------------------------------------------------------------- confidence tiers

TIERS = ("confirmed", "likely", "suspicious", "low")
TIER_LABELS = {"confirmed": "Confirmed malicious", "likely": "Likely malicious", "suspicious": "Suspicious",
               "low": "Low risk"}


def tier(*, antivirus: bool, yara: bool, level: str | None, genuine: bool, injected: bool,
         locations: set[str] | frozenset = frozenset()) -> str | None:
    """Confidence that a file is malicious, from independent signals:

    * ``confirmed``: an antivirus signature (ClamAV), or critical code risk corroborated by a YARA rule.
    * ``likely``: critical code risk; or high code risk corroborated by YARA, by code injected into an official
      file, or by a location where scripts do not belong (uploads, core directories, disguised names).
    * ``suspicious``: a YARA rule alone, high code risk alone, or medium code risk in such a location.
    * ``low``: low or medium code risk with nothing else.

    Files identical to the official release are genuine (no tier) unless an antivirus signature matches, which is
    then treated as a probable signature false positive (``suspicious``)."""
    if genuine:
        return "suspicious" if antivirus else None
    corroborated = injected or bool(locations)
    if antivirus or (level == "critical" and yara):
        return "confirmed"
    if level == "critical" or (level == "high" and (yara or corroborated)):
        return "likely"
    if yara or level == "high" or (level == "medium" and corroborated):
        return "suspicious"
    if level in ("medium", "low"):
        return "low"
    return None
