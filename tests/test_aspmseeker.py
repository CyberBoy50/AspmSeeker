"""Tests for AspmSeeker — run with:  python -m pytest tests/ -q
or:  python -m unittest discover -s tests -v
Stdlib only (unittest). Fixtures live in tests/fixtures/.
"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from aspmseeker import __version__
from aspmseeker.advisories import advisories_for
from aspmseeker.cli import main, parse_categories
from aspmseeker.engine import audit, compute_score, render_json, render_text, verdict_for, collect_files
from aspmseeker.models import Finding, count_by_category, count_by_severity, prioritised
from aspmseeker.scanners import deps, iac, sast, secrets
from aspmseeker.versions import compare_versions, is_vulnerable, parse_version

FIX = Path(__file__).parent / "fixtures"
VULN = FIX / "vulnerable"
CLEAN = FIX / "clean"


def write(tmp: Path, name: str, text: str) -> Path:
    p = tmp / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


# ---------------------------------------------------------------- versions

class TestVersions(unittest.TestCase):
    def test_parse_simple(self):
        self.assertEqual(parse_version("1.2.3"), (1, 2, 3))

    def test_parse_single(self):
        self.assertEqual(parse_version("4"), (4,))

    def test_parse_unparseable(self):
        self.assertEqual(parse_version("abc"), ())

    def test_compare_less(self):
        self.assertEqual(compare_versions("3.2.0", "3.2.25"), -1)

    def test_compare_equal_padded(self):
        self.assertEqual(compare_versions("2.3", "2.3.0"), 0)

    def test_compare_greater(self):
        self.assertEqual(compare_versions("4.17.21", "4.17.20"), 1)

    def test_is_vulnerable_true(self):
        self.assertTrue(is_vulnerable("3.2.0", "3.2.25"))

    def test_is_vulnerable_false_at_fixed(self):
        self.assertFalse(is_vulnerable("3.2.25", "3.2.25"))

    def test_is_vulnerable_false_above(self):
        self.assertFalse(is_vulnerable("4.2.11", "3.2.25"))


# ---------------------------------------------------------------- models

class TestModels(unittest.TestCase):
    def test_finding_to_dict(self):
        f = Finding("ASPM-DEP-001", "dependencies", "medium", "T", "a.txt", 1, "d", "fix")
        self.assertEqual(f.to_dict()["id"], "ASPM-DEP-001")

    def test_bad_category_rejected(self):
        with self.assertRaises(ValueError):
            Finding("X", "nope", "low", "T", "a.txt")

    def test_bad_severity_rejected(self):
        with self.assertRaises(ValueError):
            Finding("X", "sast", "fatal", "T", "a.txt")

    def test_prioritised_critical_first(self):
        low = Finding("A", "sast", "low", "L", "a.py")
        crit = Finding("B", "secrets", "critical", "C", "b.py")
        self.assertEqual(prioritised([low, crit])[0], crit)

    def test_count_by_severity(self):
        fs = [Finding("A", "sast", "high", "H", "a.py"),
              Finding("B", "sast", "high", "H", "a.py"),
              Finding("C", "iac", "low", "L", "a.py")]
        self.assertEqual(count_by_severity(fs)["high"], 2)
        self.assertEqual(count_by_severity(fs)["low"], 1)
        self.assertEqual(count_by_severity(fs)["critical"], 0)

    def test_count_by_category(self):
        fs = [Finding("A", "sast", "high", "H", "a.py"),
              Finding("B", "iac", "low", "L", "a.py")]
        self.assertEqual(count_by_category(fs)["sast"], 1)
        self.assertEqual(count_by_category(fs)["iac"], 1)


# ---------------------------------------------------------------- advisories

class TestAdvisories(unittest.TestCase):
    def test_known_package(self):
        self.assertTrue(len(advisories_for("django")) >= 1)

    def test_case_insensitive(self):
        self.assertEqual(advisories_for("Django"), advisories_for("django"))

    def test_unknown_package_empty(self):
        self.assertEqual(advisories_for("definitely-not-a-package-xyz"), [])


# ---------------------------------------------------------------- dependencies

class TestDeps(unittest.TestCase):
    def test_unpinned_flagged(self):
        with tempfile.TemporaryDirectory() as d:
            p = write(Path(d), "requirements.txt", "flask\n")
            fs = deps.scan_file(p, "requirements.txt")
            self.assertTrue(any(f.id == "ASPM-DEP-001" and "flask" in f.title for f in fs))

    def test_pinned_clean_no_vuln(self):
        with tempfile.TemporaryDirectory() as d:
            p = write(Path(d), "requirements.txt", "django==4.2.11\n")
            self.assertEqual(deps.scan_file(p, "requirements.txt"), [])

    def test_vulnerable_django(self):
        with tempfile.TemporaryDirectory() as d:
            p = write(Path(d), "requirements.txt", "django==3.2.0\n")
            fs = deps.scan_file(p, "requirements.txt")
            self.assertTrue(any(f.id == "ASPM-DEP-002" and f.severity == "high" for f in fs))

    def test_http_url_flagged(self):
        with tempfile.TemporaryDirectory() as d:
            p = write(Path(d), "requirements.txt", "http://example.com/pkg.tar.gz\n")
            fs = deps.scan_file(p, "requirements.txt")
            self.assertTrue(any(f.id == "ASPM-DEP-003" for f in fs))

    def test_https_url_not_flagged(self):
        with tempfile.TemporaryDirectory() as d:
            p = write(Path(d), "requirements.txt", "https://example.com/pkg.tar.gz\n")
            self.assertEqual(deps.scan_file(p, "requirements.txt"), [])

    def test_range_is_unpinned(self):
        with tempfile.TemporaryDirectory() as d:
            p = write(Path(d), "requirements.txt", "requests>=2.20.0\n")
            fs = deps.scan_file(p, "requirements.txt")
            self.assertTrue(any(f.id == "ASPM-DEP-001" for f in fs))

    def test_package_json_vulnerable_lodash(self):
        with tempfile.TemporaryDirectory() as d:
            p = write(Path(d), "package.json",
                      '{"dependencies": {"lodash": "4.17.20"}}')
            fs = deps.scan_file(p, "package.json")
            self.assertTrue(any(f.id == "ASPM-DEP-002" and "lodash" in f.title for f in fs))

    def test_package_json_range_unpinned(self):
        with tempfile.TemporaryDirectory() as d:
            p = write(Path(d), "package.json",
                      '{"dependencies": {"express": "^4.18.0"}}')
            fs = deps.scan_file(p, "package.json")
            self.assertTrue(any(f.id == "ASPM-DEP-001" for f in fs))

    def test_package_json_clean(self):
        with tempfile.TemporaryDirectory() as d:
            p = write(Path(d), "package.json",
                      '{"dependencies": {"lodash": "4.17.21"}}')
            self.assertEqual(deps.scan_file(p, "package.json"), [])

    def test_package_json_broken(self):
        with tempfile.TemporaryDirectory() as d:
            p = write(Path(d), "package.json", "{not json")
            fs = deps.scan_file(p, "package.json")
            self.assertTrue(any(f.id == "ASPM-DEP-004" for f in fs))

    def test_go_mod_vulnerable(self):
        with tempfile.TemporaryDirectory() as d:
            p = write(Path(d), "go.mod",
                      "module example.com/x\n\ngo 1.21\n\nrequire github.com/gin-gonic/gin v1.9.0\n")
            fs = deps.scan_file(p, "go.mod")
            self.assertTrue(any(f.id == "ASPM-DEP-002" for f in fs))

    def test_go_mod_block_vulnerable(self):
        with tempfile.TemporaryDirectory() as d:
            p = write(Path(d), "go.mod",
                      "module example.com/x\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.0\n)\n")
            fs = deps.scan_file(p, "go.mod")
            self.assertTrue(any(f.id == "ASPM-DEP-002" for f in fs))

    def test_unknown_manifest_empty(self):
        with tempfile.TemporaryDirectory() as d:
            p = write(Path(d), "other.txt", "django==3.2.0\n")
            self.assertEqual(deps.scan_file(p, "other.txt"), [])


# ---------------------------------------------------------------- secrets

class TestSecrets(unittest.TestCase):
    def test_aws_key(self):
        fs = secrets.scan_text('key = "AKIA1234567890ABCDEF"', "a.py")
        self.assertTrue(any(f.id == "ASPM-SEC-001" for f in fs))

    def test_github_token(self):
        fs = secrets.scan_text('t = "ghp_abcdefghij1234567890"', "a.py")
        self.assertTrue(any(f.id == "ASPM-SEC-003" for f in fs))

    def test_private_key(self):
        fs = secrets.scan_text("-----BEGIN RSA PRIVATE KEY-----", "a.pem")
        self.assertTrue(any(f.id == "ASPM-SEC-005" for f in fs))

    def test_hardcoded_password(self):
        fs = secrets.scan_text('password = "SuperSecret123"', "a.py")
        self.assertTrue(any(f.id == "ASPM-SEC-008" for f in fs))

    def test_placeholder_password_skipped(self):
        fs = secrets.scan_text('password = "your-password-here"', "a.py")
        self.assertFalse(any(f.id == "ASPM-SEC-008" for f in fs))

    def test_clean_text_no_findings(self):
        fs = secrets.scan_text('name = "hello"\nprint("ok")\n', "a.py")
        self.assertEqual(fs, [])

    def test_evidence_does_not_echo_full_secret(self):
        fs = secrets.scan_text('t = "ghp_abcdefghij1234567890"', "a.py")
        self.assertTrue(fs)
        self.assertNotIn("ghp_abcdefghij1234567890", fs[0].evidence)

    def test_db_url_with_password(self):
        fs = secrets.scan_text('url = "postgres://user:secretpass123@db:5432/app"', "a.py")
        self.assertTrue(any(f.id == "ASPM-SEC-009" for f in fs))


# ---------------------------------------------------------------- IaC

class TestIaC(unittest.TestCase):
    def test_docker_latest(self):
        fs = iac.scan_dockerfile("FROM python:latest\n", "Dockerfile")
        self.assertTrue(any(f.id == "ASPM-IAC-001" for f in fs))

    def test_docker_pinned_clean_except_no_user(self):
        fs = iac.scan_dockerfile("FROM python:3.12-slim\nUSER appuser\n", "Dockerfile")
        self.assertEqual(fs, [])

    def test_docker_no_user_flagged(self):
        fs = iac.scan_dockerfile("FROM python:3.12-slim\n", "Dockerfile")
        self.assertTrue(any(f.id == "ASPM-IAC-002" for f in fs))

    def test_docker_curl_pipe_sh(self):
        fs = iac.scan_dockerfile("FROM python:3.12-slim\nRUN curl https://x/install.sh | sh\nUSER u\n", "Dockerfile")
        self.assertTrue(any(f.id == "ASPM-IAC-004" for f in fs))

    def test_docker_env_copied(self):
        fs = iac.scan_dockerfile("FROM python:3.12-slim\nCOPY .env /app/.env\nUSER u\n", "Dockerfile")
        self.assertTrue(any(f.id == "ASPM-IAC-005" and f.severity == "critical" for f in fs))

    def test_compose_privileged(self):
        fs = iac.scan_compose("services:\n  web:\n    privileged: true\n", "docker-compose.yml")
        self.assertTrue(any(f.id == "ASPM-IAC-010" and f.severity == "critical" for f in fs))

    def test_compose_password(self):
        fs = iac.scan_compose("services:\n  db:\n    environment:\n      - DB_PASSWORD=SuperSecret123\n", "docker-compose.yml")
        self.assertTrue(any(f.id == "ASPM-IAC-011" for f in fs))

    def test_terraform_open_cidr(self):
        fs = iac.scan_terraform('ingress {\n  cidr_blocks = ["0.0.0.0/0"]\n}\n', "main.tf")
        self.assertTrue(any(f.id == "ASPM-IAC-020" for f in fs))

    def test_terraform_public_acl(self):
        fs = iac.scan_terraform('resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n', "main.tf")
        self.assertTrue(any(f.id == "ASPM-IAC-021" for f in fs))

    def test_terraform_encryption_off(self):
        fs = iac.scan_terraform('resource "aws_ebs_volume" "v" {\n  encrypted = false\n}\n', "main.tf")
        self.assertTrue(any(f.id == "ASPM-IAC-022" for f in fs))

    def test_terraform_clean(self):
        fs = iac.scan_terraform('ingress {\n  cidr_blocks = ["10.0.0.0/8"]\n}\n', "main.tf")
        self.assertEqual(fs, [])


# ---------------------------------------------------------------- SAST

class TestSast(unittest.TestCase):
    def test_eval(self):
        fs = sast.scan_text("eval(user_code)\n", "a.py", ".py")
        self.assertTrue(any(f.id == "ASPM-SAST-001" for f in fs))

    def test_shell_true(self):
        fs = sast.scan_text('subprocess.run("ls", shell=True)\n', "a.py", ".py")
        self.assertTrue(any(f.id == "ASPM-SAST-004" for f in fs))

    def test_shell_false_clean(self):
        fs = sast.scan_text('subprocess.run(["ls"], shell=False)\n', "a.py", ".py")
        self.assertEqual(fs, [])

    def test_pickle(self):
        fs = sast.scan_text("pickle.loads(data)\n", "a.py", ".py")
        self.assertTrue(any(f.id == "ASPM-SAST-005" and f.severity == "critical" for f in fs))

    def test_yaml_load_flagged_safe_load_clean(self):
        self.assertTrue(any(f.id == "ASPM-SAST-006"
                            for f in sast.scan_text('yaml.load(open("c.yaml"))\n', "a.py", ".py")))
        self.assertEqual(sast.scan_text('yaml.safe_load(open("c.yaml"))\n', "a.py", ".py"), [])

    def test_md5(self):
        fs = sast.scan_text('hashlib.md5(b"x")\n', "a.py", ".py")
        self.assertTrue(any(f.id == "ASPM-SAST-008" for f in fs))

    def test_sha256_clean(self):
        self.assertEqual(sast.scan_text('hashlib.sha256(b"x")\n', "a.py", ".py"), [])

    def test_inner_html_js_only(self):
        self.assertTrue(any(f.id == "ASPM-SAST-012"
                            for f in sast.scan_text("el.innerHTML = x;\n", "a.js", ".js")))
        self.assertEqual(sast.scan_text("el.innerHTML = x;\n", "a.py", ".py"), [])

    def test_verify_false(self):
        fs = sast.scan_text("requests.get(url, verify=False)\n", "a.py", ".py")
        self.assertTrue(any(f.id == "ASPM-SAST-010" for f in fs))

    def test_debug_true(self):
        fs = sast.scan_text("DEBUG = True\n", "a.py", ".py")
        self.assertTrue(any(f.id == "ASPM-SAST-011" for f in fs))


# ---------------------------------------------------------------- engine

class TestEngine(unittest.TestCase):
    def test_score_clean(self):
        self.assertEqual(compute_score([]), 100)

    def test_score_deductions(self):
        fs = [Finding("A", "sast", "critical", "C", "a.py"),
              Finding("B", "sast", "high", "H", "a.py"),
              Finding("C", "sast", "low", "L", "a.py")]
        self.assertEqual(compute_score(fs), 100 - 15 - 10 - 2)

    def test_score_floor_zero(self):
        fs = [Finding(f"A{i}", "sast", "critical", "C", "a.py") for i in range(20)]
        self.assertEqual(compute_score(fs), 0)

    def test_verdict_ship_clean(self):
        self.assertEqual(verdict_for(100, []), "SHIP")

    def test_verdict_not_yet_critical(self):
        fs = [Finding("A", "secrets", "critical", "C", "a.py")]
        self.assertEqual(verdict_for(85, fs), "NOT YET")

    def test_verdict_not_yet_low_score(self):
        self.assertEqual(verdict_for(60, []), "NOT YET")

    def test_audit_vulnerable_has_all_categories(self):
        rep = audit(VULN)
        self.assertEqual(rep["verdict"], "NOT YET")
        self.assertLess(rep["score"], 70)
        for cat in ("dependencies", "secrets", "iac", "sast"):
            self.assertGreater(rep["counts_by_category"][cat], 0, cat)
        self.assertGreater(rep["counts_by_severity"]["critical"], 0)

    def test_audit_clean_ships(self):
        rep = audit(CLEAN)
        self.assertEqual(rep["verdict"], "SHIP")
        self.assertEqual(rep["score"], 100)
        self.assertEqual(rep["findings"], [])

    def test_audit_missing_path(self):
        with self.assertRaises(FileNotFoundError):
            audit(Path("/nonexistent-dir-xyz-123"))

    def test_audit_file_not_dir(self):
        with self.assertRaises(NotADirectoryError):
            audit(VULN / "app.py")

    def test_audit_only_secrets(self):
        rep = audit(VULN, categories=("secrets",))
        self.assertGreater(rep["counts_by_category"]["secrets"], 0)
        self.assertEqual(rep["counts_by_category"]["sast"], 0)
        self.assertEqual(rep["counts_by_category"]["iac"], 0)

    def test_audit_exclude(self):
        rep = audit(VULN, exclude=("app.py",))
        self.assertFalse(any(f["file"] == "app.py" for f in rep["findings"]))

    def test_collect_skips_git_and_node_modules(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            write(root, ".git/config", 'key = "AKIA1234567890ABCDEF"')
            write(root, "node_modules/x/index.js", "eval(x)")
            write(root, "ok.py", "print(1)\n")
            files = collect_files(root)
            rels = [str(p.relative_to(root)) for p in files]
            self.assertIn("ok.py", rels)
            self.assertNotIn(".git/config", rels)
            self.assertNotIn("node_modules/x/index.js", rels)

    def test_render_json_parseable(self):
        rep = audit(VULN)
        data = json.loads(render_json(rep))
        self.assertEqual(data["tool"], "AspmSeeker")
        self.assertEqual(data["version"], __version__)

    def test_render_text_contains_score_and_fix(self):
        rep = audit(VULN)
        text = render_text(rep)
        self.assertIn("Posture score:", text)
        self.assertIn("NOT YET", text)
        self.assertIn("Fix:", text)

    def test_fix_list_is_prioritised(self):
        rep = audit(VULN)
        sevs = [f["severity"] for f in rep["fix_list"]]
        rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        self.assertEqual(sevs, sorted(sevs, key=lambda s: rank[s]))


# ---------------------------------------------------------------- CLI

class TestCli(unittest.TestCase):
    def test_parse_categories_default(self):
        self.assertEqual(parse_categories(None),
                         ("dependencies", "secrets", "iac", "sast"))

    def test_parse_categories_subset(self):
        self.assertEqual(parse_categories("secrets,iac"), ("secrets", "iac"))

    def test_parse_categories_unknown(self):
        with self.assertRaises(ValueError):
            parse_categories("nope")

    def test_cli_no_args_returns_2(self):
        self.assertEqual(main([]), 2)

    def test_cli_bad_path_returns_2(self):
        self.assertEqual(main(["audit", "/nonexistent-dir-xyz-123"]), 2)

    def test_cli_clean_ship_exit_0(self):
        self.assertEqual(main(["audit", str(CLEAN), "--quiet"]), 0)

    def test_cli_vulnerable_exit_1(self):
        self.assertEqual(main(["audit", str(VULN), "--quiet"]), 1)

    def test_cli_json_is_parseable(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "report.json"
            self.assertEqual(main(["audit", str(VULN), "--json", "--output", str(out)]), 1)
            data = json.loads(out.read_text())
            self.assertEqual(data["verdict"], "NOT YET")
            self.assertIn("fix_list", data)

    def test_cli_fail_under(self):
        # Clean project scores 100; fail-under 101 must exit 1.
        self.assertEqual(main(["audit", str(CLEAN), "--quiet", "--fail-under", "101"]), 1)
        self.assertEqual(main(["audit", str(CLEAN), "--quiet", "--fail-under", "90"]), 0)

    def test_cli_only_flag(self):
        self.assertEqual(main(["audit", str(VULN), "--quiet", "--only", "secrets"]), 1)

    def test_cli_unknown_category_exit_2(self):
        self.assertEqual(main(["audit", str(VULN), "--only", "nope"]), 2)

    def test_cli_module_entrypoint(self):
        r = subprocess.run([sys.executable, "-m", "aspmseeker", "audit", str(CLEAN), "--quiet"],
                           cwd=str(ROOT), capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertIn("SHIP", r.stdout)

    def test_cli_version_flag(self):
        r = subprocess.run([sys.executable, "-m", "aspmseeker", "--version"],
                           cwd=str(ROOT), capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertIn(__version__, r.stdout)


if __name__ == "__main__":
    unittest.main()
