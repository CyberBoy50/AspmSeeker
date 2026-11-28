"""Version comparison helpers (original, stdlib only).

Versions are compared as dotted numeric tuples; non-numeric suffixes
(``rc1``, ``-beta``) are ignored for the demo advisory check, and a
version with fewer parts is padded with zeros (``2.3`` == ``2.3.0``).
"""

from __future__ import annotations

import re


def parse_version(text: str) -> tuple[int, ...]:
    """Parse ``'1.2.3'`` -> ``(1, 2, 3)``; unparseable -> ``()``."""
    parts: list[int] = []
    for chunk in re.split(r"[.\-+_]", text.strip()):
        m = re.match(r"(\d+)", chunk)
        if m:
            parts.append(int(m.group(1)))
        elif chunk:
            break
    return tuple(parts)


def compare_versions(a: str, b: str) -> int:
    """-1 if a < b, 0 if equal, 1 if a > b. Unparseable versions sort equal."""
    pa, pb = parse_version(a), parse_version(b)
    if not pa or not pb:
        return 0
    width = max(len(pa), len(pb))
    pa = pa + (0,) * (width - len(pa))
    pb = pb + (0,) * (width - len(pb))
    if pa < pb:
        return -1
    if pa > pb:
        return 1
    return 0


def is_vulnerable(version: str, fixed_in_exclusive: str) -> bool:
    """True when ``version`` is below the first fixed version."""
    return compare_versions(version, fixed_in_exclusive) < 0
