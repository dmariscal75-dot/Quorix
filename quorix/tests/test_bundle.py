import tarfile
import tempfile
import unittest
from pathlib import Path

from quorix import ModelObservation, export_bundle, finalize_extraction_run, verify_bundle


class TestQuorixBundle(unittest.TestCase):
    def test_export_and_verify_with_hmac(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run"
            archive = Path(tmp) / "out.tar.gz"
            obs = [
                ModelObservation("ocr", "paddle", "primary", {"total": 42.0}, 0.95),
                ModelObservation("llm", "gemini", "verifier", {"total": 42.0}, 0.94),
            ]
            finalize_extraction_run(run_dir, "doc-bundle", obs, rule_checks={"ok": "PASS"})
            export_bundle(run_dir, archive, hmac_secret="secret-rssi-2026")

            ok_res = verify_bundle(archive, hmac_secret="secret-rssi-2026")
            self.assertTrue(ok_res.valid, ok_res.errors)

            bad_key = verify_bundle(archive, hmac_secret="mauvaise-cle")
            self.assertFalse(bad_key.valid)

    def test_tampered_events_in_archive_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run"
            archive = Path(tmp) / "out.tar.gz"
            tampered_archive = Path(tmp) / "tampered.tar.gz"
            obs = [
                ModelObservation("ocr", "paddle", "primary", {"total": 42.0}, 0.95),
                ModelObservation("llm", "gemini", "verifier", {"total": 42.0}, 0.94),
            ]
            finalize_extraction_run(run_dir, "doc-bundle", obs, rule_checks={"ok": "PASS"})
            export_bundle(run_dir, archive, hmac_secret="secret-rssi-2026")

            extract_dir = Path(tmp) / "extracted"
            with tarfile.open(archive, "r:gz") as tar:
                tar.extractall(extract_dir, filter="data")

            events_path = extract_dir / "events.jsonl"
            events_path.write_text(
                events_path.read_text(encoding="utf-8") + '{"tampered": true}\n',
                encoding="utf-8",
            )

            with tarfile.open(tampered_archive, "w:gz") as tar:
                for name in ("manifest.json", "events.jsonl", "report.md", "bundle.json"):
                    tar.add(extract_dir / name, arcname=name)

            res = verify_bundle(tampered_archive, hmac_secret="secret-rssi-2026")
            self.assertFalse(res.valid)
            self.assertTrue(any("events.jsonl" in err or "payload_sha256" in err for err in res.errors))

    def test_unsigned_bundle_fails_when_hmac_key_provided(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run"
            archive = Path(tmp) / "unsigned.tar.gz"
            obs = [
                ModelObservation("ocr", "paddle", "primary", {"total": 42.0}, 0.95),
                ModelObservation("llm", "gemini", "verifier", {"total": 42.0}, 0.94),
            ]
            finalize_extraction_run(run_dir, "doc-unsigned", obs, rule_checks={"ok": "PASS"})
            export_bundle(run_dir, archive)

            res = verify_bundle(archive, hmac_secret="secret-rssi-2026")
            self.assertFalse(res.valid)
            self.assertTrue(any("non signé" in err or "HMAC" in err for err in res.errors))

    def test_signed_bundle_fails_when_hmac_key_omitted(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run"
            archive = Path(tmp) / "signed.tar.gz"
            obs = [
                ModelObservation("ocr", "paddle", "primary", {"total": 42.0}, 0.95),
                ModelObservation("llm", "gemini", "verifier", {"total": 42.0}, 0.94),
            ]
            finalize_extraction_run(run_dir, "doc-signed", obs, rule_checks={"ok": "PASS"})
            export_bundle(run_dir, archive, hmac_secret="secret-rssi-2026")

            res = verify_bundle(archive)
            self.assertFalse(res.valid)
            self.assertTrue(any("HMAC" in err or "clé" in err for err in res.errors))


if __name__ == "__main__":
    unittest.main()
