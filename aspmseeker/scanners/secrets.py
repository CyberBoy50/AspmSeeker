"""Secret scanner — hardcoded keys, tokens and passwords in source files.

Regex-based, offline, stdlib only. Placeholder / example values
(``example``, ``your-key``, ``xxx``, ``changeme`` as a *placeholder*
is still flagged at low severity only when it looks like a real
assignment — see below) are skipped where they are clearly fake, so
documentation does not drown the report. Every match reports the
matched *shape*, never the full secret value, in the evidence field.
"""

from __future__ import annotations

import re
from pathlib import Path

from ..models import Finding

# (rule id, severity, title, pattern, fix)
_PATTERNS: list[tuple[str, str, str, re.Pattern, str]] = [
    ("ASPM-SEC-001", "critical", "AWS access key ID",
     re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
     "Rotate the key immediately, remove it from the code, and load it from a secrets manager / environment."),
    ("ASPM-SEC-002", "critical", "AWS secret access key assignment",
     re.compile(r"""(?i)aws_secret_access_key\s*[:=]\s*['"][A-Za-z0-9/+=]{30,}['"]"""),
     "Rotate the key immediately, remove it from the code, and load it from a secrets manager / environment."),
    ("ASPM-SEC-003", "critical", "GitHub personal access token",
     re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
     "Revoke the token on GitHub, remove it from the code, and use a secrets manager."),
    ("ASPM-SEC-004", "critical", "GitHub fine-grained token",
     re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
     "Revoke the token on GitHub, remove it from the code, and use a secrets manager."),
    ("ASPM-SEC-005", "critical", "Private key in source",
     re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"),
     "Remove the private key from the repository (rewrite history if it was committed) and store it in a vault."),
    ("ASPM-SEC-006", "high", "Slack token",
     re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"),
     "Revoke the Slack token, remove it from the code, and use a secrets manager."),
    ("ASPM-SEC-007", "high", "Generic API key / token assignment",
     re.compile(r"""(?i)(?:api[_-]?key|access[_-]?token|auth[_-]?token|secret[_-]?key)\s*[:=]\s*['"][A-Za-z0-9\-_./+=]{16,}['"]"""),
     "Remove the credential from the code and load it from environment variables or a secrets manager."),
    ("ASPM-SEC-008", "high", "Hardcoded password assignment",
     re.compile(r"""(?i)(?:password|passwd|pwd)\s*[:=]\s*['"][^'"]{8,}['"]"""),
     "Remove the password from the code and load it from environment variables or a secrets manager."),
    ("ASPM-SEC-009", "high", "Database URL with embedded password",
     re.compile(r"""(?i)(?:postgres|mysql|mongodb(?:\+srv)?|redis)://[^:\s/]+:[^@\s/]{4,}@[^\s'"]+"""),
     "Remove credentials from the connection string; use environment variables or a secrets manager."),
    ("ASPM-SEC-010", "medium", "Hardcoded JWT / bearer token",
     re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
     "Tokens do not belong in source code — issue them at runtime and store them securely."),
    ("ASPM-SEC-011", "medium", "Google API key",
     re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
     "Restrict / rotate the key in Google Cloud Console and move it out of source code."),
    ("ASPM-SEC-012", "medium", "Stripe secret key",
     re.compile(r"\b(?:sk_live|rk_live)_[A-Za-z0-9]{16,}\b"),
     "Rotate the Stripe key in the dashboard and move it out of source code."),
]

_PLACEHOLDER = re.compile(
    r"(?i)example|sample|dummy|placeholder|your[_-]?key|your[_-]?password|"
    r"xxx+|todo|changeme|test123|password123"
)

# Files that are commonly committed with fake credentials for docs/tests.
_DOC_HINTS = ("example", "sample", "fixture", "test_", "_test.", ".md")


def _looks_fake(line: str) -> bool:
    return bool(_PLACEHOLDER.search(line))


def scan_text(text: str, rel: str) -> list[Finding]:
    out: list[Finding] = []
    for i, line in enumerate(text.splitlines(), 1):
        for rule_id, severity, title, pattern, fix in _PATTERNS:
            m = pattern.search(line)
            if not m:
                continue
            if _looks_fake(line) and rule_id in ("ASPM-SEC-007", "ASPM-SEC-008"):
                continue  # clearly a placeholder assignment, not a real secret
            matched = m.group(0)
            # Never echo a full secret: show at most the first 8 chars + length.
            shown = matched[:8] + "…" if len(matched) > 8 else matched
            out.append(Finding(
                id=rule_id, category="secrets", severity=severity,
                title=title, file=rel, line=i,
                detail=f"A value matching the shape of {title.lower()} was found in this file.",
                fix=fix,
                evidence=f"{shown} (len {len(matched)})",
            ))
    return out


def scan_file(path: Path, rel: str) -> list[Finding]:
    try:
        text = path.read_text(errors="ignore")
    except OSError:
        return []
    return scan_text(text, rel)
