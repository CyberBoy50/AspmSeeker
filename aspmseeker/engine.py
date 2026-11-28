"""Audit engine — walk a tree, run the scanners, score, build the report."""

from __future__ import annotations

import json
from pathlib import Path

from . import __version__
from .models import Finding, SEVERITY_DEDUCTION, count_by_category, count_by_severity, prioritised
from .scanners import deps as deps_scan
from .scanners import iac as iac_scan
from .scanners import sast as sast_scan
from .scanners import secrets as secrets_scan

SKIP_DIRS = {
    ".git", ".hg", ".svn", "__pycache__", "node_modules", ".venv", "venv",
    ".tox", "dist", "build", "target", ".idea", ".vscode", ".next", ".cache",
}
SKIP_FILES = {".DS_Store"}
MAX_FILE_BYTES = 1_000_000  # skip files larger than 1 MB
TEXT_EXTS = {
    ".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".php", ".java", ".rb",
    ".c", ".cpp", ".h", ".cs", ".sh", ".yml", ".yaml", ".toml", ".ini",
    ".cfg", ".env", ".txt", ".md", ".html", ".json",
}
MANIFEST_NAMES = {"requirements.txt", "package.json", "composer.json", "go.mod"}
IAC_NAMES = {"dockerfile", "docker-compose.yml", "docker-compose.yaml",
             "compose.yml", "compose.yaml"}


def compute_score(findings: list[Finding]) -> int:
    """0–100 posture score: start at 100, deduct per finding severity."""
    score = 100
    for f in findings:
        score -= SEVERITY_DEDUCTION.get(f.severity, 0)
    return max(0, score)


def verdict_for(score: int, findings: list[Finding]) -> str:
    """NOT YET when any critical finding exists or the score is below 70."""
    if any(f.severity == "critical" for f in findings):
        return "NOT YET"
    return "SHIP" if score >= 70 else "NOT YET"


def collect_files(root: Path, exclude: tuple[str, ...] = ()) -> list[Path]:
    """All auditable files under ``root``, skipping VCS / deps / caches."""
    files: list[Path] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        if path.name in SKIP_FILES:
            continue
        if any(ex in str(path.relative_to(root)) for ex in exclude):
            continue
        if path.stat().st_size > MAX_FILE_BYTES:
            continue
        files.append(path)
    return files


def audit(root: Path, categories: tuple[str, ...] = ("dependencies", "secrets", "iac", "sast"),
          exclude: tuple[str, ...] = ()) -> dict:
    """Run the selected categories over ``root`` and return the report dict."""
    root = Path(root)
    if not root.exists():
        raise FileNotFoundError(f"path does not exist: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"not a directory: {root}")

    files = collect_files(root, exclude)
    findings: list[Finding] = []
    scanned: dict[str, int] = {cat: 0 for cat in categories}

    for path in files:
        rel = str(path.relative_to(root))
        name = path.name.lower()
        if "dependencies" in categories and name in MANIFEST_NAMES:
            findings.extend(deps_scan.scan_file(path, rel))
            scanned["dependencies"] += 1
        if "iac" in categories and (name in IAC_NAMES or path.suffix.lower() == ".tf"
                                    or name.endswith(".dockerfile")):
            findings.extend(iac_scan.scan_file(path, rel))
            scanned["iac"] += 1
        if "secrets" in categories and (path.suffix.lower() in TEXT_EXTS or name in MANIFEST_NAMES
                                         or name in IAC_NAMES or path.suffix.lower() == ".tf"):
            findings.extend(secrets_scan.scan_file(path, rel))
            scanned["secrets"] += 1
        if "sast" in categories and path.suffix.lower() in {
                ".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".php", ".java", ".rb"}:
            findings.extend(sast_scan.scan_file(path, rel))
            scanned["sast"] += 1

    findings = prioritised(findings)
    score = compute_score(findings)
    verdict = verdict_for(score, findings)
    return {
        "tool": "AspmSeeker",
        "version": __version__,
        "target": str(root),
        "score": score,
        "verdict": verdict,
        "files_scanned": len(files),
        "files_by_category": scanned,
        "counts_by_severity": count_by_severity(findings),
        "counts_by_category": count_by_category(findings),
        "findings": [f.to_dict() for f in findings],
        "fix_list": [
            {"rank": n + 1, "severity": f.severity, "category": f.category,
             "title": f.title, "file": f.file, "line": f.line, "fix": f.fix}
            for n, f in enumerate(findings)
        ],
    }


def render_text(report: dict) -> str:
    """Human-readable text report."""
    lines = [
        "AspmSeeker — Application Security Posture Audit",
        f"Target: {report['target']}",
        f"Posture score: {report['score']}/100   Verdict: {report['verdict']}",
        f"Files scanned: {report['files_scanned']}",
        "",
        "Findings by severity:",
    ]
    for sev, n in report["counts_by_severity"].items():
        lines.append(f"  {sev:10s} {n}")
    lines.append("")
    lines.append("Findings by category:")
    for cat, n in report["counts_by_category"].items():
        lines.append(f"  {cat:12s} {n}")
    lines.append("")
    if not report["findings"]:
        lines.append("No findings. Nothing to fix — nice work.")
    else:
        lines.append("Prioritised fix list (highest severity first):")
        for item in report["fix_list"]:
            lines.append(
                f"  {item['rank']}. [{item['severity'].upper()}] {item['title']} "
                f"— {item['file']}:{item['line']}")
            lines.append(f"     Fix: {item['fix']}")
    lines.append("")
    lines.append("Authorized use only — audit only codebases you own or have permission to audit.")
    lines.append("Dependency advisories are a demo list, not a live CVE feed (see README).")
    return "\n".join(lines)


def render_json(report: dict) -> str:
    return json.dumps(report, indent=2)
