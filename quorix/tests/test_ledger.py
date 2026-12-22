import json
import tempfile
import unittest
from pathlib import Path

from quorix import append_event, evaluate_consensus, init_run, verify_run


class TestQuorixLedger(unittest.TestCase):
    def test_clean_multi_model_consensus_approved(self):
        with tempfile.TemporaryDirectory() as tmp:
            init_run(tmp, "run-001", confidence_threshold=0.85, require_multi_model=True)
            append_event(tmp, "INGEST", {"doc_hash": "aaa"})
            c1 = {"provider": "google", "model": "gemini", "role": "primary", "output_hash": "out1", "confidence": 0.92}
            c2 = {"provider": "other", "model": "verifier-x", "role": "verifier", "output_hash": "out1", "confidence": 0.90}
            append_event(tmp, "MODEL_CALL", c1)
            append_event(tmp, "MODEL_CALL", c2)
            consensus = evaluate_consensus([c1, c2])
            self.assertEqual(consensus["status"], "AGREE")
            append_event(tmp, "CONSENSUS_CHECK", consensus)
            append_event(tmp, "RULE_CHECK", {"rule": "schema_ok", "status": "PASS"})
            append_event(tmp, "DECISION", {"status": "APPROVED"})

            ok, errors = verify_run(tmp)
            self.assertTrue(ok, errors)

    def test_disagree_without_human_review_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            init_run(tmp, "run-002")
            c1 = {"provider": "google", "model": "gemini", "role": "primary", "output_hash": "outA", "confidence": 0.91}
            c2 = {"provider": "other", "model": "verifier-x", "role": "verifier", "output_hash": "outB", "confidence": 0.89}
            append_event(tmp, "MODEL_CALL", c1)
            append_event(tmp, "MODEL_CALL", c2)
            append_event(tmp, "CONSENSUS_CHECK", evaluate_consensus([c1, c2]))
            append_event(tmp, "DECISION", {"status": "APPROVED"})

            ok, errors = verify_run(tmp)
            self.assertFalse(ok)
            self.assertTrue(any("CONSENSUS_CHECK DISAGREE" in e for e in errors))

    def test_disagree_with_motivated_human_review_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            init_run(tmp, "run-003")
            append_event(tmp, "RULE_CHECK", {"rule": "amount_match", "status": "FAIL"})
            append_event(tmp, "HUMAN_REVIEW", {"reviewer": "david", "decision": "OVERRIDE_APPROVE", "reason": "Pièce justificative validée manuellement"})
            append_event(tmp, "DECISION", {"status": "APPROVED"})

            ok, errors = verify_run(tmp)
            self.assertTrue(ok, errors)

    def test_tampering_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            init_run(tmp, "run-004")
            append_event(tmp, "MODEL_CALL", {"provider": "google", "model": "gemini", "output_hash": "h1", "confidence": 0.95})
            events_path = Path(tmp) / "events.jsonl"
            event = json.loads(events_path.read_text(encoding="utf-8").strip())
            event["data"]["confidence"] = 0.99  # altération silencieuse
            events_path.write_text(json.dumps(event) + "\n", encoding="utf-8")

            ok, errors = verify_run(tmp)
            self.assertFalse(ok)
            self.assertTrue(any("altération détectée" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
