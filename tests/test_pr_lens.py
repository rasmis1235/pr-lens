"""Unit, CLI, and security tests for pr-lens."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC_DIR))

from pr_lens.analyzer import analyze_unified_diff
from pr_lens.git_io import validate_git_ref

SAMPLE_PATCH = """diff --git a/.github/workflows/deploy.yml b/.github/workflows/deploy.yml
index 1111111..2222222 100644
--- a/.github/workflows/deploy.yml
+++ b/.github/workflows/deploy.yml
@@ -1,2 +1,3 @@
 name: Deploy
+permissions: write-all
diff --git a/src/runner.py b/src/runner.py
index 1111111..2222222 100644
--- a/src/runner.py
+++ b/src/runner.py
@@ -5,0 +6 @@
+subprocess.run(cmd, shell=True)
diff --git a/tests/test_app.py b/tests/test_app.py
index 1111111..2222222 100644
--- a/tests/test_app.py
+++ b/tests/test_app.py
@@ -10,2 +10,0 @@
-def test_auth_bypass():
-    assert True
diff --git a/migrations/002_cleanup.sql b/migrations/002_cleanup.sql
new file mode 100644
--- /dev/null
+++ b/migrations/002_cleanup.sql
@@ -0,0 +1 @@
+DROP TABLE legacy_users;
"""


class TestPrLens(unittest.TestCase):
    def test_detects_risky_patterns_and_categories(self) -> None:
        summary = analyze_unified_diff(SAMPLE_PATCH, base_ref="origin/main")
        categories = {a.category for a in summary.alerts}
        self.assertIn("ci-workflow", categories)
        self.assertIn("security-sensitive", categories)
        self.assertIn("deleted-tests", categories)
        self.assertIn("database-migration", categories)
        self.assertEqual(summary.highest_risk, "high")
        self.assertEqual(len(summary.files), 4)
        self.assertGreaterEqual(len(summary.checklist), 3)

    def test_rejects_malicious_git_refs(self) -> None:
        self.assertEqual(validate_git_ref("origin/main"), "origin/main")
        with self.assertRaises(ValueError):
            validate_git_ref("--output=/etc/passwd")
        with self.assertRaises(ValueError):
            validate_git_ref("main;rm -rf /")
        with self.assertRaises(ValueError):
            validate_git_ref("HEAD..origin/main")

    def test_cli_diff_file_and_fail_on(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            patch_path = Path(tmp) / "pr.patch"
            patch_path.write_text(SAMPLE_PATCH, encoding="utf-8")
            env = {**os.environ, "PYTHONPATH": str(SRC_DIR)}

            res = subprocess.run(
                [sys.executable, "-m", "pr_lens", "--diff-file", str(patch_path), "--format", "json", "--fail-on", "high"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(res.returncode, 1, msg=res.stderr)
            payload = json.loads(res.stdout)
            self.assertEqual(payload["highest_risk"], "high")
            self.assertEqual(payload["files_changed"], 4)


if __name__ == "__main__":
    unittest.main()
