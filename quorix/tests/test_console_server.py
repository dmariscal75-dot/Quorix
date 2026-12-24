from __future__ import annotations

import json
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.error import HTTPError
from urllib.request import urlopen

from quorix.console.server import ConsoleConfig, make_handler
from quorix.ledger import init_run


class TestQuorixConsoleServer(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = TemporaryDirectory()
        self.runs_dir = Path(self.tmp.name) / "runs"
        valid_run = self.runs_dir / "run-001"
        init_run(valid_run, run_id="run-001")

        incomplete_run = self.runs_dir / "run-002"
        incomplete_run.mkdir(parents=True)
        (incomplete_run / "manifest.json").write_text("{}", encoding="utf-8")

        cfg = ConsoleConfig(runs_dir=self.runs_dir, host="127.0.0.1", port=0)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(cfg))
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.tmp.cleanup()

    def _get_json(self, path: str) -> tuple[int, dict]:
        url = f"http://127.0.0.1:{self.port}{path}"
        try:
            with urlopen(url, timeout=2) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except HTTPError as exc:
            try:
                return exc.code, json.loads(exc.read().decode("utf-8"))
            finally:
                exc.close()

    def test_api_runs_lists_runs(self) -> None:
        status, payload = self._get_json("/api/runs")
        self.assertEqual(status, 200)
        ids = [r["id"] for r in payload["runs"]]
        self.assertEqual(ids, ["run-001", "run-002"])

    def test_api_verify_valid_and_invalid_run(self) -> None:
        status_ok, payload_ok = self._get_json("/api/verify?run=run-001")
        self.assertEqual(status_ok, 200)
        self.assertTrue(payload_ok["valid"])
        self.assertEqual(payload_ok["exit_code"], 0)

        status_bad, payload_bad = self._get_json("/api/verify?run=run-002")
        self.assertEqual(status_bad, 422)
        self.assertFalse(payload_bad["valid"])
        self.assertEqual(payload_bad["exit_code"], 1)

    def test_api_verify_rejects_traversal(self) -> None:
        status, payload = self._get_json("/api/verify?run=../outside")
        self.assertEqual(status, 422)
        self.assertFalse(payload["valid"])
        self.assertEqual(payload["exit_code"], 1)


if __name__ == "__main__":
    unittest.main()
