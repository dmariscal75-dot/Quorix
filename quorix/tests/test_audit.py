import tempfile
import unittest

from quorix import append_event, diff_runs, evaluate_consensus, init_run, render_report


class TestQuorixAudit(unittest.TestCase):
    def test_diff_detects_drift(self):
        with tempfile.TemporaryDirectory() as left, tempfile.TemporaryDirectory() as right:
            init_run(left, "run-a", require_multi_model=True)
            init_run(right, "run-b", require_multi_model=True)
            c1 = {"provider": "google", "model": "gemini", "role": "primary", "output_hash": "h1", "confidence": 0.94}
            c2 = {"provider": "other", "model": "verifier", "role": "verifier", "output_hash": "h1", "confidence": 0.91}
            for d in (left, right):
                append_event(d, "MODEL_CALL", c1)
            append_event(left, "MODEL_CALL", c2)
            append_event(left, "CONSENSUS_CHECK", evaluate_consensus([c1, c2]))
            append_event(left, "DECISION", {"status": "APPROVED"})

            c2_alt = {**c2, "output_hash": "h2", "confidence": 0.72}
            append_event(right, "MODEL_CALL", c2_alt)
            append_event(right, "CONSENSUS_CHECK", evaluate_consensus([c1, c2_alt]))
            append_event(right, "DECISION", {"status": "APPROVED"})

            res = diff_runs(left, right)
            self.assertFalse(res["identical"])
            self.assertIn("consensus", {x["field"] for x in res["changes"]})

    def test_report_renders_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            init_run(tmp, "run-report")
            append_event(tmp, "RULE_CHECK", {"rule": "amount_match", "status": "FAIL"})
            append_event(tmp, "HUMAN_REVIEW", {"reviewer": "david", "decision": "OVERRIDE_APPROVE", "reason": "OK"})
            append_event(tmp, "DECISION", {"status": "APPROVED"})
            md = render_report(tmp)
            self.assertIn("VALIDE", md)
            self.assertIn("amount_match", md)


if __name__ == "__main__":
    unittest.main()
