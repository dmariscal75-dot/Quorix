import tempfile, unittest
from quorix import ModelObservation, finalize_extraction_run, verify_run

class TestQuorixAdapters(unittest.TestCase):
    def test_agree(self):
        with tempfile.TemporaryDirectory() as d:
            obs=[ModelObservation("ocr","paddle","primary",{"t":10},0.9),ModelObservation("llm","gemini","verifier",{"t":10},0.9)]
            r=finalize_extraction_run(d,"doc-1",obs,rule_checks={"ok":"PASS"})
            self.assertEqual(r["consensus"]["status"],"AGREE")
            self.assertTrue(verify_run(d)[0])
    def test_disagree(self):
        with tempfile.TemporaryDirectory() as d:
            obs=[ModelObservation("ocr","paddle","primary",{"t":10},0.9),ModelObservation("llm","gemini","verifier",{"t":12},0.8)]
            finalize_extraction_run(d,"doc-2",obs)
            self.assertFalse(verify_run(d)[0])
