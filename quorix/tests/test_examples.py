import os
import subprocess
import sys
import unittest
from pathlib import Path


class TestQuorixExamples(unittest.TestCase):
    def test_ocr_llm_pipeline_example_exits_zero(self):
        repo_root = Path(__file__).resolve().parents[2]
        script = repo_root / "quorix" / "examples" / "ocr_llm_pipeline.py"
        env = dict(os.environ)
        env["PYTHONPATH"] = str(repo_root / "quorix" / "src")

        proc = subprocess.run(
            [sys.executable, str(script)],
            cwd=str(repo_root),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)
        self.assertIn("[NOMINAL] verify_bundle -> valid=True", proc.stdout)
        self.assertIn("[REVIEW] verify_run -> ok=True", proc.stdout)
        self.assertIn('"identical": false', proc.stdout)


class_main = unittest.main
if __name__ == "__main__":
    class_main()
