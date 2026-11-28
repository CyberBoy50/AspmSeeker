"""Dependency scanner — requirements.txt / package.json / composer.json / go.mod.

Flags, per manifest entry:
  * unpinned versions (no exact version) — medium
  * plain-http / git+http dependency URLs — high
  * versions below a demo advisory threshold — per advisory severity
    (labelled demo data, see advisories.py)
  * wildcard / ``*`` / ``latest`` versions — medium

Only stdlib is used; manifests are parsed with json / regex, never executed.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from ..advisories import advisories_for
from ..models import Finding
from ..versions import compare_versions, is_vulnerable

# --- requirements.txt -------------------------------------------------------

_REQ_LINE = re.compile(
    r"^\s*([A-Za-z0-9_.\-]+)\s*(?:\[[^\]]*\])?\s*(.*)$"
)
_PINNED = re.compile(r"^==\s*([0-9][^,\s;]*)")
_RANGE = re.compile(r"^(>=|<=|>|<|~=|!=)\s*([0-9][^,\s;]*)")


def _check_one(name: str, version: str | None, pinned: bool,
               rel: str, line_no: int, out: list[Finding]) -> None:
    if version is None:
        out.append(Finding(
            id="ASPM-DEP-001", category="dependencies", severity="medium",
            title=f"Unpinned dependency: {name}",
            file=rel, line=line_no,
            detail=f"'{name}' has no pinned version, so builds are not reproducible "
                   "and a future release could introduce a vulnerability silently.",
            fix=f"Pin an exact version, e.g. '{name}==<version>' (or use a lockfile).",
            evidence=name,
        ))
        return
    if version in ("*", "latest"):
        out.append(Finding(
            id="ASPM-DEP-001", category="dependencies", severity="medium",
            title=f"Wildcard dependency version: {name}",
            file=rel, line=line_no,
            detail=f"'{name}' uses version '{version}', which always resolves to the newest release.",
            fix=f"Pin an exact version for '{name}'.",
            evidence=f"{name}@{version}",
        ))
        return
    for fixed_in, ref, title, severity in advisories_for(name):
        if is_vulnerable(version, fixed_in):
            out.append(Finding(
                id="ASPM-DEP-002", category="dependencies", severity=severity,
                title=f"Vulnerable dependency (demo advisory): {name} {version}",
                file=rel, line=line_no,
                detail=f"{title}. Demo advisory {ref}: fixed in {fixed_in}. "
                       "This is a demo advisory list, not a live CVE feed — "
                       "verify against a live feed before acting.",
                fix=f"Upgrade '{name}' to >= {fixed_in}.",
                evidence=f"{name}=={version} < {fixed_in} ({ref})",
            ))


def scan_requirements(path: Path, rel: str) -> list[Finding]:
    out: list[Finding] = []
    for i, raw in enumerate(path.read_text(errors="ignore").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        if "://" in line:
            scheme = line.split("://", 1)[0].lower()
            if scheme in ("http", "git+http"):
                out.append(Finding(
                    id="ASPM-DEP-003", category="dependencies", severity="high",
                    title="Dependency fetched over plain HTTP",
                    file=rel, line=i,
                    detail="A dependency URL uses plain HTTP, so it can be tampered with in transit.",
                    fix="Use https:// (or a pinned hash) for dependency URLs.",
                    evidence=line[:120],
                ))
            continue
        m = _REQ_LINE.match(line)
        if not m:
            continue
        name, spec = m.group(1), m.group(2).strip()
        if not spec:
            _check_one(name, None, False, rel, i, out)
            continue
        pm = _PINNED.match(spec)
        if pm:
            _check_one(name, pm.group(1), True, rel, i, out)
            continue
        rm = _RANGE.match(spec)
        if rm:
            # A range is not a pin; still check the lower bound against advisories.
            out.append(Finding(
                id="ASPM-DEP-001", category="dependencies", severity="medium",
                title=f"Unpinned dependency: {name}",
                file=rel, line=i,
                detail=f"'{name}' uses a version range '{spec}' instead of an exact pin.",
                fix=f"Pin an exact version for '{name}' (and keep the range in a lockfile workflow if needed).",
                evidence=f"{name}{spec}",
            ))
            if rm.group(1) in (">=", ">"):
                for fixed_in, ref, title, severity in advisories_for(name):
                    if compare_versions(rm.group(2), fixed_in) < 0:
                        out.append(Finding(
                            id="ASPM-DEP-002", category="dependencies", severity=severity,
                            title=f"Possibly vulnerable dependency (demo advisory): {name} {spec}",
                            file=rel, line=i,
                            detail=f"{title}. Demo advisory {ref}: fixed in {fixed_in}. "
                                   "This is a demo advisory list, not a live CVE feed.",
                            fix=f"Raise the lower bound of '{name}' to >= {fixed_in}.",
                            evidence=f"{name}{spec} < {fixed_in} ({ref})",
                        ))
            continue
        # Bare name with extras / markers but no version operator.
        _check_one(name, None, False, rel, i, out)
    return out


# --- package.json / composer.json (JSON manifests) --------------------------

def _check_json_deps(deps: dict, rel: str, line_no: int, out: list[Finding]) -> None:
    for name, spec in deps.items():
        if not isinstance(spec, str):
            continue
        spec = spec.strip()
        if spec.startswith(("http://", "git+http://")):
            out.append(Finding(
                id="ASPM-DEP-003", category="dependencies", severity="high",
                title="Dependency fetched over plain HTTP",
                file=rel, line=line_no,
                detail=f"Dependency '{name}' is fetched over plain HTTP.",
                fix=f"Use an https:// URL or a registry version for '{name}'.",
                evidence=f"{name}: {spec}",
            ))
            continue
        if spec in ("*", "latest"):
            _check_one(name, spec, False, rel, line_no, out)
            continue
        m = re.match(r"^[\^~>=<\s]*([0-9][0-9A-Za-z.\-]*)", spec)
        if m:
            pinned = bool(re.match(r"^[0-9]", spec))
            if pinned:
                _check_one(name, m.group(1), True, rel, line_no, out)
            else:
                out.append(Finding(
                    id="ASPM-DEP-001", category="dependencies", severity="medium",
                    title=f"Unpinned dependency: {name}",
                    file=rel, line=line_no,
                    detail=f"'{name}' uses a version range '{spec}' instead of an exact pin.",
                    fix=f"Pin an exact version for '{name}' (or use a lockfile).",
                    evidence=f"{name}: {spec}",
                ))
                for fixed_in, ref, title, severity in advisories_for(name):
                    if compare_versions(m.group(1), fixed_in) < 0:
                        out.append(Finding(
                            id="ASPM-DEP-002", category="dependencies", severity=severity,
                            title=f"Possibly vulnerable dependency (demo advisory): {name} {spec}",
                            file=rel, line=line_no,
                            detail=f"{title}. Demo advisory {ref}: fixed in {fixed_in}. "
                                   "This is a demo advisory list, not a live CVE feed.",
                            fix=f"Upgrade '{name}' to >= {fixed_in}.",
                            evidence=f"{name}: {spec} < {fixed_in} ({ref})",
                        ))
        else:
            _check_one(name, None, False, rel, line_no, out)


def scan_json_manifest(path: Path, rel: str) -> list[Finding]:
    out: list[Finding] = []
    try:
        data = json.loads(path.read_text(errors="ignore"))
    except json.JSONDecodeError:
        return [Finding(
            id="ASPM-DEP-004", category="dependencies", severity="low",
            title=f"Unreadable manifest: {path.name}",
            file=rel, line=1,
            detail="The manifest could not be parsed as JSON, so its dependencies were not checked.",
            fix="Fix the JSON syntax so the manifest can be audited.",
        )]
    if not isinstance(data, dict):
        return out
    for section in ("dependencies", "devDependencies"):
        deps = data.get(section)
        if isinstance(deps, dict):
            _check_json_deps(deps, rel, 1, out)
    return out


# --- go.mod -----------------------------------------------------------------

_GO_REQ = re.compile(r"^\s*([A-Za-z0-9_.\-/]+)\s+v?([0-9][0-9A-Za-z.\-]*)")


def scan_go_mod(path: Path, rel: str) -> list[Finding]:
    out: list[Finding] = []
    in_require = False
    for i, raw in enumerate(path.read_text(errors="ignore").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("//"):
            continue
        if line.startswith("require ("):
            in_require = True
            continue
        if in_require and line == ")":
            in_require = False
            continue
        if line.startswith("require ") and "(" not in line:
            m = _GO_REQ.match(line[len("require "):].strip())
            if m:
                _check_one(m.group(1), m.group(2), True, rel, i, out)
            continue
        if in_require:
            m = _GO_REQ.match(line)
            if m:
                _check_one(m.group(1), m.group(2), True, rel, i, out)
    return out


def scan_file(path: Path, rel: str) -> list[Finding]:
    """Dispatch on manifest filename."""
    name = path.name.lower()
    if name == "requirements.txt":
        return scan_requirements(path, rel)
    if name in ("package.json", "composer.json"):
        return scan_json_manifest(path, rel)
    if name == "go.mod":
        return scan_go_mod(path, rel)
    return []
