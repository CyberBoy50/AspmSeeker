"""SAST-lite — dangerous code patterns, per language, regex based.

This is a *light* static check, not a full SAST engine: it flags
well-known dangerous calls and insecure defaults in Python, JavaScript/
TypeScript, Go, PHP and Java. It does not do data-flow analysis, so it
can miss real flaws and can flag safe code — every finding says so in
its detail and should be reviewed by a human.
"""

from __future__ import annotations

import re
from pathlib import Path

from ..models import Finding

# (rule, severity, title, pattern, fix, extensions)
_RULES: list[tuple[str, str, str, re.Pattern, str, tuple[str, ...]]] = [
    ("ASPM-SAST-001", "high", "Code execution via eval()",
     re.compile(r"\beval\s*\("),
     "Do not eval() untrusted input; use a parser or a safe expression evaluator.",
     (".py", ".js", ".ts", ".php", ".rb")),
    ("ASPM-SAST-002", "high", "Code execution via exec() on untrusted input",
     re.compile(r"\bexec\s*\("),
     "Avoid exec(); if a shell command is needed, use a fixed argument list with no shell.",
     (".py", ".js", ".ts", ".php")),
    ("ASPM-SAST-003", "high", "Shell command execution (os.system / popen)",
     re.compile(r"\b(?:os\.system|os\.popen|commands\.getoutput)\s*\("),
     "Use subprocess.run() with a list of arguments and shell=False.",
     (".py",)),
    ("ASPM-SAST-004", "high", "Subprocess with shell=True",
     re.compile(r"shell\s*=\s*True"),
     "Remove shell=True and pass the command as a list of arguments.",
     (".py",)),
    ("ASPM-SAST-005", "critical", "Unsafe deserialisation (pickle.loads)",
     re.compile(r"\bpickle\.(?:loads|load)\s*\("),
     "Never unpickle untrusted data; use JSON or another safe format.",
     (".py",)),
    ("ASPM-SAST-006", "high", "Unsafe YAML load (yaml.load without SafeLoader)",
     re.compile(r"\byaml\.load\s*\([^)]*\)"),
     "Use yaml.safe_load() instead of yaml.load().",
     (".py",)),
    ("ASPM-SAST-007", "high", "SQL query built by string formatting",
     re.compile(r"""(?i)(?:execute|query|query_one)\s*\(\s*(?:f["'].*(?:SELECT|INSERT|UPDATE|DELETE)|["'].*(?:SELECT|INSERT|UPDATE|DELETE).*["']\s*%|["'].*(?:SELECT|INSERT|UPDATE|DELETE).*["']\s*\+)"""),
     "Use parameterised queries / prepared statements instead of string-built SQL.",
     (".py", ".js", ".ts", ".php", ".java", ".go")),
    ("ASPM-SAST-008", "medium", "Weak hash: MD5",
     re.compile(r"\b(?:hashlib\.md5|md5\s*\(|createHash\s*\(\s*['\"]md5['\"]|MessageDigest\.getInstance\s*\(\s*['\"]MD5['\"])"),
     "Use SHA-256 or stronger for hashing; use bcrypt/argon2 for passwords.",
     (".py", ".js", ".ts", ".php", ".java")),
    ("ASPM-SAST-009", "medium", "Weak hash: SHA-1",
     re.compile(r"\b(?:hashlib\.sha1|sha1\s*\(|createHash\s*\(\s*['\"]sha1['\"])"),
     "Use SHA-256 or stronger; SHA-1 is broken for collision resistance.",
     (".py", ".js", ".ts", ".php")),
    ("ASPM-SAST-010", "high", "TLS verification disabled",
     re.compile(r"verify\s*=\s*False|InsecureSkipVerify\s*:\s*true|rejectUnauthorized\s*:\s*false"),
     "Keep TLS verification enabled; fix the certificate instead of disabling the check.",
     (".py", ".js", ".ts", ".go")),
    ("ASPM-SAST-011", "medium", "Debug mode enabled",
     re.compile(r"\bDEBUG\s*=\s*True|app\.run\s*\([^)]*debug\s*=\s*True"),
     "Disable debug mode in production; it can leak stack traces and allow code execution.",
     (".py",)),
    ("ASPM-SAST-012", "high", "HTML injection via innerHTML / document.write",
     re.compile(r"\b(?:innerHTML\s*=|document\.write\s*\()"),
     "Use textContent / safe DOM APIs and escape user data instead of innerHTML.",
     (".js", ".ts")),
    ("ASPM-SAST-013", "high", "Child process exec with a shell command",
     re.compile(r"\b(?:exec|execSync|spawnSync)\s*\(\s*['\"`][^'\"`]*\+"),
     "Pass arguments as an array to execFile/spawn instead of building a shell string.",
     (".js", ".ts")),
    ("ASPM-SAST-014", "medium", "Insecure randomness for security purposes",
     re.compile(r"\b(?:random\.random|random\.randint|Math\.random)\s*\("),
     "Use secrets / crypto.randomBytes for tokens, passwords and keys — not Math.random / random.",
     (".py", ".js", ".ts")),
    ("ASPM-SAST-015", "high", "Hardcoded Flask secret key",
     re.compile(r"""(?i)SECRET_KEY\s*=\s*['"][^'"]{8,}['"]"""),
     "Load SECRET_KEY from the environment; never commit a real one.",
     (".py",)),
    ("ASPM-SAST-016", "medium", "Template rendering with autoescape off (Jinja2)",
     re.compile(r"autoescape\s*=\s*False"),
     "Keep autoescaping on; escaping off enables stored XSS.",
     (".py",)),
    ("ASPM-SAST-017", "high", "Command injection via shell in Go",
     re.compile(r"\bexec\.Command\s*\(\s*['\"](?:sh|bash)['\"]"),
     "Avoid invoking a shell from Go; call the binary directly with arguments.",
     (".go",)),
    ("ASPM-SAST-018", "medium", "PHP: unserialize() on untrusted data",
     re.compile(r"\bunserialize\s*\("),
     "Avoid unserialize() on untrusted data; use json_decode() instead.",
     (".php",)),
]

# yaml.load with an explicit SafeLoader is safe — skip those lines.
_SAFE_YAML = re.compile(r"yaml\.load\s*\([^)]*SafeLoader")


def scan_text(text: str, rel: str, suffix: str) -> list[Finding]:
    out: list[Finding] = []
    for i, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//")):
            continue
        for rule, severity, title, pattern, fix, exts in _RULES:
            if suffix not in exts:
                continue
            if rule == "ASPM-SAST-006" and _SAFE_YAML.search(line):
                continue
            if pattern.search(line):
                out.append(Finding(
                    id=rule, category="sast", severity=severity,
                    title=title, file=rel, line=i,
                    detail=f"SAST-lite pattern match: {title.lower()}. "
                           "This is a pattern check, not data-flow analysis — review the code to confirm it is reachable with untrusted input.",
                    fix=fix,
                    evidence=line.strip()[:120],
                ))
    return out


def scan_file(path: Path, rel: str) -> list[Finding]:
    try:
        text = path.read_text(errors="ignore")
    except OSError:
        return []
    return scan_text(text, rel, path.suffix.lower())
