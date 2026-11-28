"""IaC scanner — Dockerfile, docker-compose and Terraform misconfigurations.

Line/regex based, offline, stdlib only. Checks are deliberately
conservative: a pattern is flagged only when the text clearly states
the risky configuration.
"""

from __future__ import annotations

import re
from pathlib import Path

from ..models import Finding


def _f(rule, severity, title, rel, line, detail, fix, evidence=""):
    return Finding(id=rule, category="iac", severity=severity, title=title,
                   file=rel, line=line, detail=detail, fix=fix, evidence=evidence)


def scan_dockerfile(text: str, rel: str) -> list[Finding]:
    out: list[Finding] = []
    lines = text.splitlines()
    has_user = False
    for i, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"FROM\s+(\S+)", line, re.I)
        if m:
            image = m.group(1)
            if image.endswith(":latest") or ":" not in image.split("@")[0]:
                out.append(_f("ASPM-IAC-001", "medium", "Docker image uses :latest or untagged",
                              rel, i, f"Base image '{image}' has no pinned tag, so builds are not reproducible.",
                              "Pin a specific tag or digest, e.g. 'python:3.12-slim@sha256:...'.", image))
            continue
        if re.match(r"USER\s+root\b", line, re.I):
            out.append(_f("ASPM-IAC-002", "high", "Dockerfile runs as root (USER root)",
                          rel, i, "The container explicitly runs as root.",
                          "Run as a non-root user: create one and add 'USER <name>'.", line))
        if re.match(r"USER\s+\S+", line, re.I):
            has_user = True
        if re.match(r"ADD\s+https?://", line, re.I):
            out.append(_f("ASPM-IAC-003", "medium", "ADD fetches a remote URL",
                          rel, i, "ADD with a remote URL downloads at build time without verification.",
                          "Use curl/wget with a checksum, or COPY a vendored file instead.", line))
        if re.search(r"\bcurl\b.*\|\s*(?:sh|bash)\b", line, re.I) or re.search(r"\bwget\b.*\|\s*(?:sh|bash)\b", line, re.I):
            out.append(_f("ASPM-IAC-004", "high", "Piping a download straight into a shell",
                          rel, i, "curl/wget output is piped directly into sh/bash in a RUN step.",
                          "Download the script, verify its checksum, then run it.", line))
        if re.match(r"(COPY|ADD)\s+.*\.env\b", line, re.I):
            out.append(_f("ASPM-IAC-005", "critical", "Secrets file copied into the image",
                          rel, i, "A .env file is copied into the image, baking secrets into every layer.",
                          "Never COPY .env into an image; inject secrets at runtime.", line))
        if re.match(r"EXPOSE\s+22\b", line, re.I):
            out.append(_f("ASPM-IAC-006", "medium", "SSH port exposed in Dockerfile",
                          rel, i, "Port 22 is exposed; containers should not run SSH.",
                          "Remove EXPOSE 22 and use 'docker exec' for debugging.", line))
    if lines and not has_user:
        out.append(_f("ASPM-IAC-002", "medium", "Dockerfile sets no USER (defaults to root)",
                      rel, 1, "No USER instruction was found, so the container runs as root by default.",
                      "Add a non-root user and a 'USER <name>' instruction.", ""))
    return out


def scan_compose(text: str, rel: str) -> list[Finding]:
    out: list[Finding] = []
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if re.search(r"privileged\s*:\s*true", line, re.I):
            out.append(_f("ASPM-IAC-010", "critical", "Container runs privileged",
                          rel, i, "privileged: true gives the container full host access.",
                          "Remove 'privileged: true'; add only the specific capabilities needed.", line))
        if re.search(r"image\s*:\s*\S+:latest\b", line, re.I) or re.search(r"image\s*:\s*\S+$", line, re.I) and ":" not in line.split("image", 1)[-1]:
            out.append(_f("ASPM-IAC-001", "medium", "Compose service uses :latest or untagged image",
                          rel, i, "A compose service image has no pinned tag.",
                          "Pin a specific tag or digest for the image.", line))
        if re.search(r"""(?i)(password|secret)\s*[:=]\s*['"]?[^'"\s]{4,}""", line) and ":-" not in line and "${" not in line:
            out.append(_f("ASPM-IAC-011", "high", "Hardcoded password in compose file",
                          rel, i, "A password/secret is written in plain text in the compose file.",
                          "Use environment variables or Docker secrets instead.", line[:80]))
        if re.match(r"-\s*[\"']?(?:0\.0\.0\.0:)?(?:22|3306|5432|6379|27017)\s*:", line):
            out.append(_f("ASPM-IAC-012", "medium", "Sensitive port published to the host",
                          rel, i, "A database/SSH port is published on the host.",
                          "Do not publish database ports; use internal networking instead.", line))
    return out


def scan_terraform(text: str, rel: str) -> list[Finding]:
    out: list[Finding] = []
    if re.search(r'0\.0\.0\.0/0', text):
        for i, line in enumerate(text.splitlines(), 1):
            if "0.0.0.0/0" in line:
                out.append(_f("ASPM-IAC-020", "high", "Security group / firewall open to the world (0.0.0.0/0)",
                              rel, i, "A rule allows traffic from 0.0.0.0/0.",
                              "Restrict cidr_blocks to only the networks that need access.", line.strip()[:100]))
    if re.search(r'(?i)acl\s*=\s*"(?:public-read|public-read-write)"', text):
        out.append(_f("ASPM-IAC-021", "high", "Public S3 bucket ACL",
                      rel, 1, "An S3 bucket ACL grants public read access.",
                      "Use a private ACL and CloudFront / presigned URLs instead.", "acl = public-*"))
    if re.search(r'(?i)encryption\s*=\s*false|encrypted\s*=\s*false', text):
        for i, line in enumerate(text.splitlines(), 1):
            if re.search(r'(?i)encrypted?\s*=\s*false', line):
                out.append(_f("ASPM-IAC-022", "medium", "Storage encryption explicitly disabled",
                              rel, i, "A resource has encryption set to false.",
                              "Enable encryption at rest (encrypted = true / a KMS key).", line.strip()[:100]))
    if re.search(r'(?i)enable_versioning\s*=\s*false|versioning\s*\{\s*enabled\s*=\s*false', text):
        out.append(_f("ASPM-IAC-023", "low", "S3 versioning disabled",
                      rel, 1, "Bucket versioning is disabled, so accidental deletes are unrecoverable.",
                      "Enable versioning on state / data buckets.", ""))
    return out


def scan_file(path: Path, rel: str) -> list[Finding]:
    try:
        text = path.read_text(errors="ignore")
    except OSError:
        return []
    name = path.name.lower()
    if name == "dockerfile" or name.endswith(".dockerfile"):
        return scan_dockerfile(text, rel)
    if name in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
        return scan_compose(text, rel)
    if path.suffix.lower() == ".tf":
        return scan_terraform(text, rel)
    return []
