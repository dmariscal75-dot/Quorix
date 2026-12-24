"""Tests CLI pour --format json sur verify et diff."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from quorix.ledger import append_event, init_run


class TestCliJsonFormat(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.repo_src = Path(__file__).resolve().parents[1] / "src"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "quorix.cli", *args],
            env={"PYTHONPATH": str(self.repo_src)},
            capture_output=True,
            text=True,
            check=False,
        )

    def _create_valid_run(self, name: str, decision: str = "approve") -> Path:
        run_dir = self.base / name
        init_run(run_dir, run_id=name, require_multi_model=True)
        append_event(run_dir, "INGEST", {"source": "doc.pdf"})
        append_event(run_dir, "MODEL_CALL", {"model": "m1", "decision": decision, "confidence": 0.95})
        append_event(run_dir, "MODEL_CALL", {"model": "m2", "decision": decision, "confidence": 0.94})
        append_event(run_dir, "CONSENSUS_CHECK", {"agreed": True, "decision": decision})
        append_event(run_dir, "DECISION", {"status": decision})
        return run_dir

    def test_verify_format_json_valid_and_invalid(self) -> None:
        valid_dir = self._create_valid_run("run-ok")
        proc_ok = self._run_cli("verify", "--dir", str(valid_dir), "--format", "json")
        self.assertEqual(proc_ok.returncode, 0)
        payload_ok = json.loads(proc_ok.stdout)
        self.assertTrue(payload_ok["valid"])
        self.assertEqual(payload_ok["dir"], str(valid_dir))
        self.assertEqual(payload_ok["errors"], [])

        # Altération du journal -> échec fail-closed (code 1)
        events_path = valid_dir / "events.jsonl"
        events_path.write_text(events_path.read_text(encoding="utf-8") + "\n{}", encoding="utf-8")
        proc_bad = self._run_cli("verify", "--dir", str(valid_dir), "--format", "json")
        self.assertEqual(proc_bad.returncode, 1)
        payload_bad = json.loads(proc_bad.stdout)
        self.assertFalse(payload_bad["valid"])
        self.assertTrue(len(payload_bad["errors"]) > 0)

        proc_text_ok = self._run_cli("verify", "--dir", str(valid_dir), "--format", "text")
        self.assertEqual(proc_text_ok.returncode, 1)
        self.assertIn("QUORIX VERIFY: FAILED", proc_text_ok.stdout)

        clean_dir = self._create_valid_run("run-text-ok")
        proc_text_clean = self._run_cli("verify", "--dir", str(clean_dir), "--format", "text")
        self.assertEqual(proc_text_clean.returncode, 0)
        self.assertIn("QUORIX VERIFY: OK", proc_text_clean.stdout)

        # Répertoire absent -> échec fail-closed (code 1) en JSON
        missing_dir = self.base / "missing-run"
        proc_missing = self._run_cli("verify", "--dir", str(missing_dir), "--format", "json")
        self.assertEqual(proc_missing.returncode, 1)
        payload_missing = json.loads(proc_missing.stdout)
        self.assertFalse(payload_missing["valid"])
        self.assertTrue(len(payload_missing["errors"]) > 0)

        proc_missing_text = self._run_cli("verify", "--dir", str(missing_dir), "--format", "text")
        self.assertNotEqual(proc_missing_text.returncode, 0)

    def test_diff_format_json_identical_and_different(self) -> None:
        left_dir = self._create_valid_run("run-left", decision="approve")
        right_same = left_dir
        right_diff = self._create_valid_run("run-right-diff", decision="reject")

        proc_same = self._run_cli("diff", "--left", str(left_dir), "--right", str(right_same), "--format", "json")
        self.assertEqual(proc_same.returncode, 0)
        payload_same = json.loads(proc_same.stdout)
        self.assertTrue(payload_same["identical"])

        proc_diff = self._run_cli("diff", "--left", str(left_dir), "--right", str(right_diff), "--format", "json")
        self.assertEqual(proc_diff.returncode, 2)
        payload_diff = json.loads(proc_diff.stdout)
        self.assertFalse(payload_diff["identical"])

        proc_text_same = self._run_cli("diff", "--left", str(left_dir), "--right", str(right_same), "--format", "text")
        self.assertEqual(proc_text_same.returncode, 0)
        self.assertIn("QUORIX DIFF: IDENTICAL", proc_text_same.stdout)

        proc_text_diff = self._run_cli("diff", "--left", str(left_dir), "--right", str(right_diff), "--format", "text")
        self.assertEqual(proc_text_diff.returncode, 2)
        self.assertIn("QUORIX DIFF: DIFFERENT", proc_text_diff.stdout)

        missing_right = self.base / "missing-right"
        proc_missing_diff = self._run_cli("diff", "--left", str(left_dir), "--right", str(missing_right), "--format", "json")
        self.assertNotEqual(proc_missing_diff.returncode, 0)


if __name__ == "__main__":
    unittest.main()
