"""Standard-library unit tests for License to Chill (`licheck`)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
ROOT_DIR = TESTS_DIR.parent

# Resolve licheck.py across both raw working folder (`src/`) and gh distribution (`license-to-chill/scripts/`)
CANDIDATE_SCRIPT_DIRS = [
    ROOT_DIR / "src",
    ROOT_DIR / "license-to-chill" / "scripts",
    ROOT_DIR / "skills" / "licheck" / "scripts",
]
SCRIPT_DIR = next(p for p in CANDIDATE_SCRIPT_DIRS if (p / "licheck.py").is_file())
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from engine.inventory_scanner import scan_repository  # noqa: E402
from engine.policy_engine import evaluate_policy  # noqa: E402
from engine.spdx_detector import detect_license_from_text, parse_spdx_expression  # noqa: E402

LICHECK_PY = SCRIPT_DIR / "licheck.py"
EXAMPLES_DIR = ROOT_DIR / "examples"


class LicheckTests(unittest.TestCase):
    def test_mixed_ai_release_inventory_and_dual_license_preserved(self) -> None:
        fixture = EXAMPLES_DIR / "mixed-ai-release"
        comps = scan_repository(fixture)
        by_name = {c.name: c for c in comps}

        self.assertIn("mixed-ai-release", by_name)
        self.assertEqual(by_name["mixed-ai-release"].spdx_expression, "Apache-2.0")

        self.assertIn("mixed-ai-release-ui", by_name)
        self.assertEqual(by_name["mixed-ai-release-ui"].spdx_expression, "MIT")

        self.assertIn("fast_tokenizer", by_name)
        self.assertEqual(by_name["fast_tokenizer"].spdx_expression, "MIT OR Apache-2.0")

        self.assertIn("mystery_helper", by_name)
        self.assertEqual(by_name["mystery_helper"].spdx_expression, "UNKNOWN")

        self.assertIn("chill-eval-corpus", by_name)
        self.assertEqual(by_name["chill-eval-corpus"].spdx_expression, "CC-BY-NC-4.0")

        self.assertIn("chill-embed-7b-custom", by_name)
        self.assertEqual(by_name["chill-embed-7b-custom"].spdx_expression, "UNKNOWN")
        self.assertIn("non-commercial", by_name["chill-embed-7b-custom"].restrictions)

        self.assertIn("fonts/OFL.txt", by_name)
        self.assertEqual(by_name["fonts/OFL.txt"].spdx_expression, "OFL-1.1")

    def test_unknown_license_never_guessed(self) -> None:
        expr, method, conf = detect_license_from_text("Proprietary secret sauce. Do not sneeze near this code.")
        self.assertEqual(expr, "UNKNOWN")
        self.assertEqual(method, "none")
        self.assertEqual(conf, "none")

    def test_compound_spdx_parser_and_nc_copyleft_conflicts(self) -> None:
        ast = parse_spdx_expression("MIT OR Apache-2.0")
        self.assertEqual(type(ast).__name__, "OrNode")

        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            (tpath / "package-lock.json").write_text(
                json.dumps(
                    {
                        "name": "demo-app",
                        "lockfileVersion": 3,
                        "packages": {
                            "node_modules/safe-lib": {"version": "1.0.0", "license": "MIT OR Apache-2.0"},
                            "node_modules/copyleft-lib": {"version": "2.0.0", "license": "GPL-3.0-only"},
                        },
                    }
                ),
                encoding="utf-8",
            )
            (tpath / "uv.lock").write_text(
                '[[package]]\nname = "tiny-util"\nversion = "0.4.1"\nlicense = "BSD-3-Clause"\n',
                encoding="utf-8",
            )
            (tpath / "DATASET_CARD.md").write_text(
                "---\nlicense: cc-by-nc-4.0\n---\nNon-commercial dataset.\n",
                encoding="utf-8",
            )

            comps = scan_repository(tpath)
            findings, _, overall, _, _ = evaluate_policy(comps, "commercial-closed")
            self.assertEqual(overall, "FAIL")

            by_comp = {f.component_name: f for f in findings}
            self.assertEqual(by_comp["safe-lib"].severity, "PASS")
            self.assertEqual(by_comp["tiny-util"].severity, "PASS")
            self.assertEqual(by_comp["copyleft-lib"].severity, "FAIL")
            self.assertEqual(by_comp["copyleft-lib"].rule_id, "POL-001")
            self.assertEqual(by_comp["DATASET_CARD"].severity, "FAIL")
            self.assertEqual(by_comp["DATASET_CARD"].rule_id, "POL-002")

            # Academic non-commercial target clears CC-BY-NC-4.0 while copyleft-app clears GPL-3.0-only
            acad_findings, _, _, _, _ = evaluate_policy(comps, "academic-noncommercial")
            acad_by_comp = {f.component_name: f for f in acad_findings}
            self.assertEqual(acad_by_comp["DATASET_CARD"].severity, "PASS")
            self.assertEqual(acad_by_comp["copyleft-lib"].severity, "FAIL")

            copyleft_findings, _, _, _, _ = evaluate_policy(comps, "copyleft-app")
            copyleft_by_comp = {f.component_name: f for f in copyleft_findings}
            self.assertEqual(copyleft_by_comp["copyleft-lib"].severity, "PASS")
            self.assertEqual(copyleft_by_comp["DATASET_CARD"].severity, "FAIL")

    def test_clean_permissive_pkg_passes(self) -> None:
        clean_dir = EXAMPLES_DIR / "clean-permissive-pkg"
        proc = subprocess.run(
            [
                sys.executable,
                str(LICHECK_PY),
                "policy",
                str(clean_dir),
                "--target",
                "commercial-closed",
                "--fail-on-conflict",
                "--format",
                "json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["status"], "PASS")
        self.assertEqual(payload["summary"]["fail_count"], 0)
        self.assertEqual(payload["summary"]["unknown_count"], 0)

    def test_notices_generation_dry_run_and_license_protection(self) -> None:
        fixture = EXAMPLES_DIR / "mixed-ai-release"
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            notices_file = tpath / "THIRD_PARTY_NOTICES.md"

            # Dry-run must NOT create the file
            proc_dry = subprocess.run(
                [
                    sys.executable,
                    str(LICHECK_PY),
                    "notices",
                    str(fixture),
                    "--notices-out",
                    str(notices_file),
                    "--dry-run",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_dry.returncode, 0, proc_dry.stderr)
            self.assertFalse(notices_file.exists())

            # Real write creates THIRD_PARTY_NOTICES.md with evidence links
            proc_write = subprocess.run(
                [
                    sys.executable,
                    str(LICHECK_PY),
                    "notices",
                    str(fixture),
                    "--notices-out",
                    str(notices_file),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_write.returncode, 0, proc_write.stderr)
            self.assertTrue(notices_file.is_file())
            content = notices_file.read_text(encoding="utf-8")
            self.assertIn("MIT OR Apache-2.0", content)
            self.assertIn("vendor/fast_tokenizer/LICENSE", content)
            self.assertIn("NOT formal legal advice", content)

            # Attempting to overwrite LICENSE must fail safely
            lic_file = tpath / "LICENSE"
            lic_file.write_text("KEEP ME INTACT", encoding="utf-8")
            proc_guard = subprocess.run(
                [
                    sys.executable,
                    str(LICHECK_PY),
                    "notices",
                    str(fixture),
                    "--notices-out",
                    str(lic_file),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc_guard.returncode, 0)
            self.assertEqual(lic_file.read_text(encoding="utf-8"), "KEEP ME INTACT")

    def test_cli_flags_and_scancode_importer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            sc_json = tpath / "scancode.json"
            sc_json.write_text(
                json.dumps(
                    {
                        "files": [
                            {
                                "path": "src/custom_mod.c",
                                "type": "file",
                                "detected_license_expression_spdx": "BSD-2-Clause",
                                "copyrights": [{"copyright": "Copyright (c) 2025 Demo Author"}],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            html_out = tpath / "vault.html"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(LICHECK_PY),
                    "demo",
                    "--scancode-json",
                    str(sc_json),
                    "--format",
                    "html",
                    "--output",
                    str(html_out),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(html_out.is_file())
            html_text = html_out.read_text(encoding="utf-8")
            self.assertIn("Distribution Clearance Vault", html_text)
            self.assertIn("BSD-2-Clause", html_text)
            self.assertIn("NOT formal legal advice", html_text)

            # Fail-on-conflict returns exit code 1 on mixed-ai-release
            proc_fail = subprocess.run(
                [
                    sys.executable,
                    str(LICHECK_PY),
                    "demo",
                    "--fail-on-conflict",
                    "--quiet",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_fail.returncode, 1)
            self.assertIn("[FAIL]", proc_fail.stdout)


if __name__ == "__main__":
    unittest.main()
