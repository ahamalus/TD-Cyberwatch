"""Version comparison for WordPress components.

WordPress and plugin versions are mostly dotted numbers ("6.8", "6.8.1", "2.10.0") with optional pre-release
suffixes ("6.9-beta2", "3.0.0-RC1"). Trailing zeros are insignificant ("6.8" equals "6.8.0"). A version that
cannot be read returns ``None`` from :func:`parse`; callers must then treat the answer as unknown, never as
"not affected".
"""

from __future__ import annotations

import re
from typing import Any

_RELEASE = re.compile(r"^\s*v?(\d{1,9}(?:\.\d{1,9}){0,7})(.*)$", re.I)
_PRE = re.compile(r"^(dev|alpha|a|beta|b|preview|pre|rc)[.\-_]?(\d*)", re.I)
_PRE_RANK = {"dev": 0, "alpha": 1, "a": 1, "beta": 2, "b": 2, "preview": 3, "pre": 3, "rc": 3}
_FINAL = (4, 0)
_POST = (5, 0)

VersionKey = tuple[tuple[int, ...], tuple[int, int]]


def parse(version: str | None) -> VersionKey | None:
    if not version or not isinstance(version, str):
        return None
    m = _RELEASE.match(version)
    if not m:
        return None
    nums = [int(x) for x in m.group(1).split(".")]
    while len(nums) > 1 and nums[-1] == 0:
        nums.pop()
    rest = m.group(2).strip(" .-_+")
    if not rest:
        return tuple(nums), _FINAL
    pm = _PRE.match(rest)
    if pm:
        return tuple(nums), (_PRE_RANK[pm.group(1).lower()], int(pm.group(2) or 0))
    return tuple(nums), _POST  # e.g. "1.2.3-hotfix": a build after the release


def compare(a: str | None, b: str | None) -> int | None:
    """-1, 0 or 1; ``None`` when either version cannot be read."""
    ka, kb = parse(a), parse(b)
    if ka is None or kb is None:
        return None
    return (ka > kb) - (ka < kb)


def is_older(installed: str | None, latest: str | None) -> bool | None:
    c = compare(installed, latest)
    return None if c is None else c < 0


class RangeUnreadable(ValueError):
    pass


def in_range(version: str, r: dict[str, Any]) -> bool:
    """Whether ``version`` lies in an affected range ``{"from", "from_inclusive", "to", "to_inclusive"}``
    ("*" = unbounded). Raises :class:`RangeUnreadable` when the version or a bound cannot be read."""
    v = parse(version)
    if v is None:
        raise RangeUnreadable(f"unreadable version {version!r}")
    lo, hi = str(r.get("from") or "*"), str(r.get("to") or "*")
    if lo != "*":
        k = parse(lo)
        if k is None:
            raise RangeUnreadable(f"unreadable bound {lo!r}")
        if v < k or (v == k and not r.get("from_inclusive", True)):
            return False
    if hi != "*":
        k = parse(hi)
        if k is None:
            raise RangeUnreadable(f"unreadable bound {hi!r}")
        if v > k or (v == k and not r.get("to_inclusive", True)):
            return False
    return True


def fix_for(installed: str | None, patched: list[str] | None) -> str | None:
    """The version to update to: the smallest patched version above the installed one. Advisories for WordPress core
    list one patched version per maintained branch (4.7.39, ..., 6.4.14, ..., 7.1.4): a 6.4.1 site needs 6.4.14, not
    the smallest listed. Without a readable installed version, the newest patched version."""
    good = sorted((p for p in patched or [] if parse(p)), key=parse)
    if not good:
        return None
    if installed and parse(installed):
        above = [p for p in good if compare(p, installed) == 1]
        return above[0] if above else None
    return good[-1]
