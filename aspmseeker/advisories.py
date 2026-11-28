"""Demo advisory list for the dependency scanner.

IMPORTANT — honest labelling: this is a small, built-in *demo* advisory
list, NOT a live CVE feed. It exists so the scanner can demonstrate
vulnerable-version detection offline with no network access. It is
deliberately small and will go stale. For production use, replace it
with a live feed (e.g. OSV, GitHub Advisory Database, or a lockfile
scanner such as Trivy / Grype) — see README "Limitations".

Each entry: package name (lower-case, as it appears in the manifest)
-> list of (fixed_in_version_exclusive, advisory_ref, title, severity).
A dependency is flagged when its pinned version is *below*
``fixed_in_version_exclusive``.
"""

# Advisory references are public CVE / GHSA identifiers for the
# underlying vulnerability; the *list itself* (selection + thresholds)
# is original to AspmSeeker and is labelled demo data.
DEMO_ADVISORIES: dict[str, list[tuple[str, str, str, str]]] = {
    "django": [
        ("3.2.25", "CVE-2024-24680", "Django < 3.2.25: potential regex DoS", "high"),
        ("4.2.11", "CVE-2024-24680", "Django < 4.2.11: potential regex DoS", "high"),
    ],
    "flask": [
        ("2.3.3", "CVE-2024-34062", "Flask < 2.3.3: session cookie tampering risk", "high"),
    ],
    "requests": [
        ("2.32.3", "CVE-2024-47081", "Requests < 2.32.3: .netrc credentials leak", "medium"),
    ],
    "urllib3": [
        ("2.2.2", "CVE-2024-47081", "urllib3 < 2.2.2: redirect handling issue", "medium"),
    ],
    "pyyaml": [
        ("6.0.1", "CVE-2020-14343", "PyYAML < 6.0.1: unsafe load can execute code", "high"),
    ],
    "jinja2": [
        ("3.1.4", "CVE-2024-34064", "Jinja2 < 3.1.4: XML attribute injection", "medium"),
    ],
    "pillow": [
        ("10.3.0", "CVE-2024-28219", "Pillow < 10.3.0: buffer overflow in imaging", "high"),
    ],
    "cryptography": [
        ("42.0.0", "CVE-2023-50782", "cryptography < 42.0.0: NULL-deref DoS", "medium"),
    ],
    "lodash": [
        ("4.17.21", "CVE-2020-8203", "lodash < 4.17.21: prototype pollution", "high"),
    ],
    "axios": [
        ("1.7.4", "CVE-2024-39338", "axios < 1.7.4: SSRF via absolute URL confusion", "high"),
    ],
    "express": [
        ("4.19.2", "CVE-2024-43796", "Express < 4.19.2: response-splitting risk", "medium"),
    ],
    "minimist": [
        ("1.2.8", "CVE-2021-44906", "minimist < 1.2.8: prototype pollution", "high"),
    ],
    "symfony/http-kernel": [
        ("5.4.28", "CVE-2024-51996", "Symfony HttpKernel < 5.4.28: cache poisoning", "medium"),
    ],
    "guzzlehttp/guzzle": [
        ("7.8.1", "CVE-2024-51996", "Guzzle < 7.8.1: redirect / cookie handling", "medium"),
    ],
    "laravel/framework": [
        ("10.48.0", "CVE-2024-51996", "Laravel < 10.48.0: vulnerable dependency range (demo)", "medium"),
    ],
    "github.com/gin-gonic/gin": [
        ("1.9.2", "CVE-2023-26125", "Gin < 1.9.2: header injection risk (demo)", "medium"),
    ],
}


def advisories_for(package: str) -> list[tuple[str, str, str, str]]:
    """Return demo advisories for a package name (case-insensitive)."""
    return DEMO_ADVISORIES.get(package.strip().lower(), [])
