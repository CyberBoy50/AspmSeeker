"""Shared finding model for AspmSeeker."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
# Points deducted from the 0-100 posture score per finding.
SEVERITY_DEDUCTION = {"critical": 15, "high": 10, "medium": 5, "low": 2, "info": 0}

CATEGORIES = ("dependencies", "secrets", "iac", "sast")


@dataclass
class Finding:
    """One audit finding. ``id`` is stable, e.g. ``ASPM-DEP-001``."""

    id: str
    category: str
    severity: str  # critical | high | medium | low | info
    title: str
    file: str
    line: int = 0
    detail: str = ""
    fix: str = ""
    evidence: str = ""

    def __post_init__(self) -> None:
        if self.category not in CATEGORIES:
            raise ValueError(f"unknown category: {self.category!r}")
        if self.severity not in SEVERITIES:
            raise ValueError(f"unknown severity: {self.severity!r}")

    def to_dict(self) -> dict:
        return asdict(self)


def prioritised(findings: list[Finding]) -> list[Finding]:
    """Highest severity first, then category, then file/line — the fix list order."""
    return sorted(
        findings,
        key=lambda f: (SEVERITY_RANK[f.severity], f.category, f.file, f.line),
    )


def count_by_severity(findings: list[Finding]) -> dict[str, int]:
    counts = {sev: 0 for sev in SEVERITIES}
    for f in findings:
        counts[f.severity] += 1
    return counts


def count_by_category(findings: list[Finding]) -> dict[str, int]:
    counts = {cat: 0 for cat in CATEGORIES}
    for f in findings:
        counts[f.category] += 1
    return counts
