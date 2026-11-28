# AspmSeeker

**One command. A full security posture audit. A 0–100 score and a fix list.**

AspmSeeker is a lightweight, offline ASPM (application security posture
management) audit CLI in pure Python — stdlib only, no server, no database,
no API key, no network access. Point it at a codebase and it runs four audit
categories in one pass and merges them into a single posture report:

| Category | What it checks |
|---|---|
| **Dependencies** | `requirements.txt`, `package.json`, `composer.json`, `go.mod` — unpinned / wildcard versions, plain-HTTP dependency URLs, and versions below a built-in demo advisory list |
| **Secrets** | Hardcoded AWS keys, GitHub tokens, private keys, Slack/Stripe/Google keys, passwords, database URLs with embedded credentials (evidence shows only the first 8 characters — never a full secret) |
| **IaC** | Dockerfile (`:latest`, root user, `curl \| sh`, `.env` copied in), docker-compose (`privileged: true`, plaintext passwords, published DB ports), Terraform (open `0.0.0.0/0`, public S3 ACL, encryption off) |
| **SAST-lite** | Dangerous code patterns in Python / JS / TS / Go / PHP / Java — `eval`/`exec`, `shell=True`, `pickle.loads`, unsafe `yaml.load`, weak hashes (MD5/SHA-1), TLS verification disabled, `innerHTML`, debug mode, and more |

Output: a **0–100 posture score**, a **SHIP / NOT YET** verdict, and a
**prioritised fix list** (critical first), as text or JSON.

> **Authorized use only — audit only codebases you own or have permission to audit.**

## Inspired by

**Inspired by CybeDefend/cybedefend — https://github.com/CybeDefend/cybedefend**
(AGPL-3.0): an agentic ASPM platform — "a full security audit in one command",
aggregating open-source scanner categories (code, dependencies, secrets, IaC,
CI/CD) with a SHIP / NOT YET verdict. The license and concept were verified
live from the repo's README and LICENSE on 2026-11-28.

AspmSeeker is an **original implementation of that *concept*, written from
scratch for this project. No CybeDefend code was read, copied, or reused** —
only the public README was read to understand the idea at a high level.
Because the original is AGPL-3.0 (copyleft), copying any of its code would
have forced this project under AGPL-3.0; building from the concept alone
keeps AspmSeeker **100% original code, MIT licensed**.

AspmSeeker is the lighter alternative: no Docker, no dashboard, no database,
no MCP server, no AI agent — a single deterministic offline CLI. That makes
it free, fast, and fully predictable, at the cost of not doing what the
original does: no AI scanner, no exploit proofs, no policies, no live CVE
feed, and no data-flow analysis (see Limitations).

## Install

No dependencies. Python 3.10+ only:

```bash
git clone https://github.com/CyberBoy50/AspmSeeker.git
cd AspmSeeker
python --version   # 3.10+
```

Optional — install the `aspm` command:

```bash
pip install .
aspm --version
```

## Usage

```bash
# Audit a codebase (text report, exit 0 = SHIP, 1 = NOT YET)
python aspm.py audit /path/to/project

# Same, via the module
python -m aspmseeker audit /path/to/project

# JSON report, written to a file
python aspm.py audit /path/to/project --json --output report.json

# Only some categories, or exclude a directory
python aspm.py audit /path/to/project --only secrets,iac
python aspm.py audit /path/to/project --exclude node_modules --exclude tests

# Fail CI if the score drops below a threshold
python aspm.py audit /path/to/project --fail-under 80

# Just the score and verdict
python aspm.py audit /path/to/project --quiet
```

## Example result

Auditing the bundled vulnerable fixture (`tests/fixtures/vulnerable`):

```bash
$ python aspm.py audit tests/fixtures/vulnerable
AspmSeeker — Application Security Posture Audit
Target: tests/fixtures/vulnerable
Posture score: 0/100   Verdict: NOT YET
Files scanned: 8

Findings by severity:
  critical   4
  high       15
  medium     13
  low        0
  info       0

Findings by category:
  dependencies 9
  secrets      2
  iac          13
  sast         8

Prioritised fix list (highest severity first):
  1. [CRITICAL] Secrets file copied into the image — Dockerfile:4
     Fix: Never COPY .env into an image; inject secrets at runtime.
  2. [CRITICAL] Container runs privileged — docker-compose.yml:4
     Fix: Remove 'privileged: true'; add only the specific capabilities needed.
  ...
```

The clean fixture (`tests/fixtures/clean`) scores **100/100, SHIP**.

## How the score and verdict work

- Start at **100**. Deduct **15** per critical, **10** per high, **5** per medium,
  **2** per low finding (floor 0).
- Verdict is **NOT YET** if any critical finding exists, or the score is below
  **70**. Otherwise **SHIP**.
- `--fail-under N` exits 1 when the score is below N (for CI gates).
- Exit codes: `0` = SHIP, `1` = NOT YET / below `--fail-under`, `2` = usage error.

## Honest limitations

- **Dependency advisories are a demo list, not a live CVE feed.** The
  built-in list (`aspmseeker/advisories.py`) covers a handful of popular
  packages so the scanner can demonstrate vulnerable-version detection
  offline. It will go stale. Every advisory finding says so in its detail.
  For production use, replace it with a live feed (OSV, GitHub Advisory
  Database) or a lockfile scanner such as Trivy / Grype.
- **SAST-lite is pattern matching, not data-flow analysis.** It flags
  well-known dangerous calls; it can miss real flaws and can flag safe code.
  Every SAST finding says to review the code before acting.
- **Secrets are regex-based.** Obfuscated or split secrets will be missed;
  placeholder values (`your-key`, `example`, …) are deliberately skipped.
- **IaC coverage is Dockerfile / compose / Terraform only** — no Kubernetes
  manifests, CloudFormation, or CI workflow checks yet.
- Files over 1 MB, and `.git`, `node_modules`, `venv`, `dist`, `build` and
  similar directories, are skipped.

## Tests

```bash
python -m unittest discover -s tests -v
# or
python -m pytest tests/ -q
```

The suite covers version comparison, the demo advisories, each scanner
(vulnerable and clean cases), the scoring/verdict rules, the engine
(fixtures, `--only`, `--exclude`, `.git`/`node_modules` skipping), and the
CLI (exit codes, JSON output, `--fail-under`, module entry point).

## Project layout

```
aspm.py                     # launcher, no install needed
aspmseeker/
  __init__.py  __main__.py  cli.py      # `aspm audit <path>`
  models.py    versions.py  advisories.py  engine.py
  scanners/
    deps.py  secrets.py  iac.py  sast.py
tests/
  test_aspmseeker.py
  fixtures/vulnerable/  fixtures/clean/
```

## License

MIT — see [LICENSE](LICENSE).
