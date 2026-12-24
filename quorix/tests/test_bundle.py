import io
import json
import os
import subprocess
import sys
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


class TestQuorixBundleEd25519(unittest.TestCase):
    @staticmethod
    def _create_nominal_run(run_dir: Path) -> None:
        from quorix import ModelObservation, finalize_extraction_run

        obs = [
            ModelObservation("ocr", "paddle", "primary", {"total": 100.0}, 0.95),
            ModelObservation("llm", "gemini", "verifier", {"total": 100.0}, 0.93),
        ]
        finalize_extraction_run(
            run_dir,
            run_id="ed25519-test",
            observations=obs,
            rule_checks={"amount_match": "PASS"},
        )

    @staticmethod
    def _generate_ed25519_keypair():
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        priv = Ed25519PrivateKey.generate()
        priv_pem = priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pub_pem = priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return priv_pem, pub_pem

    def _has_crypto(self) -> bool:
        try:
            import cryptography  # noqa: F401
            return True
        except ImportError:
            return False

    def test_ed25519_export_and_verify_valid(self):
        if not self._has_crypto():
            self.skipTest("cryptography non installé (extra quorix[crypto])")

        from quorix import export_bundle, verify_bundle

        priv_pem, pub_pem = self._generate_ed25519_keypair()
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run"
            archive = Path(tmp) / "bundle.tar.gz"
            self._create_nominal_run(run_dir)

            meta = export_bundle(run_dir, archive, ed25519_private_key_pem=priv_pem)
            self.assertEqual(meta["format"], "quorix-bundle-v2")
            self.assertEqual(meta["ed25519_alg"], "Ed25519")
            self.assertIsNotNone(meta["ed25519_pubkey_sha256"])

            res = verify_bundle(archive, ed25519_public_key_pem=pub_pem)
            self.assertTrue(res.valid, msg=res.errors)

    def test_ed25519_rejects_wrong_public_key(self):
        if not self._has_crypto():
            self.skipTest("cryptography non installé (extra quorix[crypto])")

        from quorix import export_bundle, verify_bundle

        priv_pem, _ = self._generate_ed25519_keypair()
        _, other_pub_pem = self._generate_ed25519_keypair()
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run"
            archive = Path(tmp) / "bundle.tar.gz"
            self._create_nominal_run(run_dir)

            export_bundle(run_dir, archive, ed25519_private_key_pem=priv_pem)
            res = verify_bundle(archive, ed25519_public_key_pem=other_pub_pem)
            self.assertFalse(res.valid)
            self.assertIn("Signature Ed25519 invalide", res.errors)

    def test_ed25519_rejects_missing_public_key(self):
        if not self._has_crypto():
            self.skipTest("cryptography non installé (extra quorix[crypto])")

        from quorix import export_bundle, verify_bundle

        priv_pem, _ = self._generate_ed25519_keypair()
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run"
            archive = Path(tmp) / "bundle.tar.gz"
            self._create_nominal_run(run_dir)

            export_bundle(run_dir, archive, ed25519_private_key_pem=priv_pem)
            res = verify_bundle(archive)
            self.assertFalse(res.valid)
            self.assertIn("Signature Ed25519 présente mais aucune clé publique fournie", res.errors)

    def test_ed25519_missing_cryptography_raises_runtime_error(self):
        import builtins
        from unittest import mock
        from quorix.bundle import _load_crypto

        real_import = builtins.__import__

        def fake_import(name, *args, **kwargs):
            if name == "cryptography" or name.startswith("cryptography."):
                raise ImportError("simulated missing cryptography")
            return real_import(name, *args, **kwargs)

        with mock.patch("builtins.__import__", side_effect=fake_import):
            with self.assertRaises(RuntimeError) as ctx:
                _load_crypto()
        self.assertIn("quorix[crypto]", str(ctx.exception))

    def test_cli_export_and_verify_bundle_ed25519(self):
        if not self._has_crypto():
            self.skipTest("cryptography non installé (extra quorix[crypto])")

        import os
        import subprocess
        import sys

        repo_root = Path(__file__).resolve().parents[2]
        env = dict(os.environ)
        env["PYTHONPATH"] = str(repo_root / "quorix" / "src")

        priv_pem, pub_pem = self._generate_ed25519_keypair()
        _, other_pub_pem = self._generate_ed25519_keypair()

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run_dir = root / "run"
            archive = root / "signed.tar.gz"
            priv_path = root / "ed25519_priv.pem"
            pub_path = root / "ed25519_pub.pem"
            other_pub_path = root / "ed25519_other_pub.pem"

            self._create_nominal_run(run_dir)
            priv_path.write_bytes(priv_pem)
            pub_path.write_bytes(pub_pem)
            other_pub_path.write_bytes(other_pub_pem)

            export_proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "quorix.cli",
                    "export-bundle",
                    "--dir",
                    str(run_dir),
                    "--out",
                    str(archive),
                    "--ed25519-private-key",
                    str(priv_path),
                ],
                cwd=str(repo_root),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(export_proc.returncode, 0, msg=export_proc.stderr or export_proc.stdout)
            self.assertIn("quorix-bundle-v2", export_proc.stdout)

            verify_ok = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "quorix.cli",
                    "verify-bundle",
                    "--archive",
                    str(archive),
                    "--ed25519-public-key",
                    str(pub_path),
                ],
                cwd=str(repo_root),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(verify_ok.returncode, 0, msg=verify_ok.stderr or verify_ok.stdout)

            verify_bad = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "quorix.cli",
                    "verify-bundle",
                    str(archive),
                    "--ed25519-public-key",
                    str(other_pub_path),
                ],
                cwd=str(repo_root),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(verify_bad.returncode, 0)


class TestQuorixBundleEd25519Keyring(unittest.TestCase):
    @staticmethod
    def _create_nominal_run(run_dir: Path) -> None:
        from quorix import ModelObservation, finalize_extraction_run

        obs = [
            ModelObservation("ocr", "paddle", "primary", {"total": 250.0}, 0.96),
            ModelObservation("llm", "gemini", "verifier", {"total": 250.0}, 0.95),
        ]
        finalize_extraction_run(
            run_dir,
            run_id="keyring-test",
            observations=obs,
            rule_checks={"amount_match": "PASS"},
        )

    @staticmethod
    def _generate_keypair():
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        priv = Ed25519PrivateKey.generate()
        priv_pem = priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode("ascii")
        pub_pem = priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")
        return priv_pem, pub_pem

    def _has_crypto(self) -> bool:
        try:
            import cryptography  # noqa: F401
            return True
        except ImportError:
            return False

    def test_keyring_accepts_active_and_retired_rejects_revoked_and_unknown(self):
        if not self._has_crypto():
            self.skipTest("cryptography non installé (extra quorix[crypto])")

        import json
        from quorix import export_bundle, load_ed25519_keyring, verify_bundle
        from quorix.bundle import _pubkey_sha256

        priv_active, pub_active = self._generate_keypair()
        priv_retired, pub_retired = self._generate_keypair()
        priv_revoked, pub_revoked = self._generate_keypair()
        _, pub_unknown = self._generate_keypair()

        fp_active = _pubkey_sha256(pub_active)
        fp_retired = _pubkey_sha256(pub_retired)
        fp_revoked = _pubkey_sha256(pub_revoked)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            keyring_path = root / "keyring.json"
            keyring_path.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "keys": [
                            {"key_id": "k-active", "public_key_pem": pub_active, "status": "active"},
                            {"key_id": "k-retired", "public_key_pem": pub_retired, "status": "retired"},
                            {
                                "key_id": "k-revoked",
                                "public_key_pem": pub_revoked,
                                "status": "revoked",
                                "revoked_at": "2026-12-01T00:00:00Z",
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )

            keyring = load_ed25519_keyring(keyring_path)
            self.assertIn(fp_active, keyring)
            self.assertIn(fp_retired, keyring)
            self.assertIn(fp_revoked, keyring)

            run_dir = root / "run"
            self._create_nominal_run(run_dir)

            # 1. Clé active
            arc_active = root / "active.tar.gz"
            meta_active = export_bundle(
                run_dir, arc_active, ed25519_private_key_pem=priv_active, ed25519_key_id="k-active"
            )
            self.assertEqual(meta_active["ed25519_key_id"], "k-active")
            res_active = verify_bundle(arc_active, ed25519_keyring=keyring)
            self.assertTrue(res_active.valid, msg=res_active.errors)

            # 2. Clé retired (rotation passée)
            arc_retired = root / "retired.tar.gz"
            export_bundle(run_dir, arc_retired, ed25519_private_key_pem=priv_retired, ed25519_key_id="k-retired")
            res_retired = verify_bundle(arc_retired, ed25519_keyring=keyring)
            self.assertTrue(res_retired.valid, msg=res_retired.errors)

            # 3. Clé revoked
            arc_revoked = root / "revoked.tar.gz"
            export_bundle(run_dir, arc_revoked, ed25519_private_key_pem=priv_revoked, ed25519_key_id="k-revoked")
            res_revoked = verify_bundle(arc_revoked, ed25519_keyring=keyring)
            self.assertFalse(res_revoked.valid)
            self.assertIn("Clé publique Ed25519 révoquée dans le trousseau", res_revoked.errors)

            # 4. Clé absente du trousseau
            keyring_without_active = {k: v for k, v in keyring.items() if k != fp_active}
            res_missing = verify_bundle(arc_active, ed25519_keyring=keyring_without_active)
            self.assertFalse(res_missing.valid)
            self.assertIn("Clé publique Ed25519 absente du trousseau", res_missing.errors)

            # 5. Doublon rejeté par load_ed25519_keyring
            dup_path = root / "dup.json"
            dup_path.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "keys": [
                            {"key_id": "a", "public_key_pem": pub_unknown, "status": "active"},
                            {"key_id": "b", "public_key_pem": pub_unknown, "status": "retired"},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                load_ed25519_keyring(dup_path)


    def test_cli_export_and_verify_ed25519_keyring(self):
        if not self._has_crypto():
            self.skipTest("cryptography non installé (extra quorix[crypto])")

        import json
        import os
        import subprocess
        import sys

        priv_active, pub_active = self._generate_keypair()
        priv_revoked, pub_revoked = self._generate_keypair()

        env = os.environ.copy()
        src_path = str(Path(__file__).resolve().parents[1] / "src")
        env["PYTHONPATH"] = src_path + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run_dir = root / "run"
            self._create_nominal_run(run_dir)

            priv_active_path = root / "active_priv.pem"
            priv_active_path.write_text(priv_active, encoding="utf-8")
            priv_revoked_path = root / "revoked_priv.pem"
            priv_revoked_path.write_text(priv_revoked, encoding="utf-8")

            keyring_path = root / "keyring.json"
            keyring_path.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "keys": [
                            {"key_id": "k-cli-active", "public_key_pem": pub_active, "status": "active"},
                            {
                                "key_id": "k-cli-revoked",
                                "public_key_pem": pub_revoked,
                                "status": "revoked",
                                "revoked_at": "2026-12-01T00:00:00Z",
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )

            # 1. Export CLI avec --ed25519-key-id (clé active)
            arc_active = root / "cli_active.tar.gz"
            exp_ok = subprocess.run(
                [
                    sys.executable, "-m", "quorix.cli", "export-bundle",
                    "--dir", str(run_dir),
                    "--out", str(arc_active),
                    "--ed25519-private-key", str(priv_active_path),
                    "--ed25519-key-id", "k-cli-active",
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(exp_ok.returncode, 0, msg=exp_ok.stderr or exp_ok.stdout)

            # 2. Vérification CLI avec --ed25519-keyring (clé active -> OK)
            ver_ok = subprocess.run(
                [
                    sys.executable, "-m", "quorix.cli", "verify-bundle",
                    "--archive", str(arc_active),
                    "--ed25519-keyring", str(keyring_path),
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(ver_ok.returncode, 0, msg=ver_ok.stderr or ver_ok.stdout)

            # 3. Export + vérification CLI avec clé révoquée -> rejet fail-closed
            arc_revoked = root / "cli_revoked.tar.gz"
            subprocess.run(
                [
                    sys.executable, "-m", "quorix.cli", "export-bundle",
                    "--dir", str(run_dir),
                    "--out", str(arc_revoked),
                    "--ed25519-private-key", str(priv_revoked_path),
                    "--ed25519-key-id", "k-cli-revoked",
                ],
                env=env,
                check=True,
                capture_output=True,
                text=True,
            )
            ver_revoked = subprocess.run(
                [
                    sys.executable, "-m", "quorix.cli", "verify-bundle",
                    "--archive", str(arc_revoked),
                    "--ed25519-keyring", str(keyring_path),
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(ver_revoked.returncode, 0)
            self.assertIn("révoquée", ver_revoked.stdout + ver_revoked.stderr)


class TestVerifyBundleJsonFormat(unittest.TestCase):
    def _repo_root_and_env(self) -> tuple[Path, dict[str, str]]:
        quorix_dir = Path(__file__).resolve().parents[1]
        repo_root = quorix_dir.parent
        env = dict(os.environ)
        src_path = str(quorix_dir / "src")
        env["PYTHONPATH"] = f"{src_path}:{env['PYTHONPATH']}" if env.get("PYTHONPATH") else src_path
        return repo_root, env

    def _run_verify_json(
        self,
        archive: Path,
        *,
        keyring_path: Path | None = None,
        pub_key_path: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        repo_root, env = self._repo_root_and_env()
        cmd = [
            sys.executable,
            "-m",
            "quorix.cli",
            "verify-bundle",
            "--archive",
            str(archive),
            "--format",
            "json",
        ]
        if keyring_path is not None:
            cmd.extend(["--ed25519-keyring", str(keyring_path)])
        if pub_key_path is not None:
            cmd.extend(["--ed25519-public-key", str(pub_key_path)])
        return subprocess.run(
            cmd,
            cwd=str(repo_root),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def _require_crypto(self) -> None:
        try:
            import cryptography  # noqa: F401
        except ImportError:
            self.skipTest("cryptography non installé (extra quorix[crypto])")

    def _init_and_export_ed25519_bundle(
        self,
        tmp_path: Path,
        *,
        key_id: str = "k-active-1",
        status: str = "active",
    ) -> tuple[Path, Path]:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        repo_root, env = self._repo_root_and_env()
        run_dir = tmp_path / "run"
        archive = tmp_path / "bundle.tar.gz"
        priv_path = tmp_path / "ed25519.key"
        pub_path = tmp_path / "ed25519.pub"
        keyring_path = tmp_path / "keyring.json"

        priv = Ed25519PrivateKey.generate()
        priv_pem = priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pub_pem = priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        priv_path.write_bytes(priv_pem)
        pub_path.write_bytes(pub_pem)

        keyring_payload = {
            "keys": [
                {
                    "key_id": key_id,
                    "status": status,
                    "public_key_pem": pub_pem.decode("utf-8"),
                }
            ]
        }
        keyring_path.write_text(json.dumps(keyring_payload), encoding="utf-8")

        obs = [
            ModelObservation("ocr", "paddle", "primary", {"total": 42.0}, 0.95),
            ModelObservation("llm", "gemini", "verifier", {"total": 42.0}, 0.94),
        ]
        finalize_extraction_run(run_dir, "doc-json", obs, rule_checks={"ok": "PASS"})

        export_proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "quorix.cli",
                "export-bundle",
                "--dir",
                str(run_dir),
                "--out",
                str(archive),
                "--ed25519-private-key",
                str(priv_path),
                "--ed25519-key-id",
                key_id,
            ],
            cwd=str(repo_root),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(export_proc.returncode, 0, msg=export_proc.stderr or export_proc.stdout)
        return archive, keyring_path

    def test_verify_bundle_json_valid_ed25519(self) -> None:
        self._require_crypto()
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            archive, keyring_path = self._init_and_export_ed25519_bundle(tmp_path, status="active")

            proc = self._run_verify_json(archive, keyring_path=keyring_path)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)

            payload = json.loads(proc.stdout)
            self.assertIs(payload["valid"], True)
            self.assertEqual(payload["archive"], str(archive))
            self.assertEqual(payload["errors"], [])

    def test_verify_bundle_json_revoked_key_fails_closed(self) -> None:
        self._require_crypto()
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            archive, keyring_path = self._init_and_export_ed25519_bundle(tmp_path, status="revoked")

            proc = self._run_verify_json(archive, keyring_path=keyring_path)
            self.assertNotEqual(proc.returncode, 0)

            payload = json.loads(proc.stdout)
            self.assertIs(payload["valid"], False)
            self.assertEqual(payload["archive"], str(archive))
            self.assertTrue(len(payload["errors"]) > 0)

    def test_verify_bundle_json_tampered_archive_fails(self) -> None:
        self._require_crypto()
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            archive, keyring_path = self._init_and_export_ed25519_bundle(tmp_path, status="active")

            extract_dir = tmp_path / "extracted"
            with tarfile.open(archive, "r:gz") as tf:
                tf.extractall(extract_dir)

            targets = sorted(p for p in extract_dir.rglob("events.jsonl") if p.is_file())
            self.assertTrue(targets, "events.jsonl introuvable dans l'archive extraite")
            targets[0].write_text(
                targets[0].read_text(encoding="utf-8") + "\n{\"tamper\":true}\n",
                encoding="utf-8",
            )

            tampered_archive = tmp_path / "tampered.tar.gz"
            with tarfile.open(tampered_archive, "w:gz") as tf:
                for child in sorted(extract_dir.iterdir()):
                    tf.add(child, arcname=child.name)

            proc = self._run_verify_json(tampered_archive, keyring_path=keyring_path)
            self.assertNotEqual(proc.returncode, 0)

            payload = json.loads(proc.stdout)
            self.assertIs(payload["valid"], False)
            self.assertEqual(payload["archive"], str(tampered_archive))
            self.assertTrue(len(payload["errors"]) > 0)


    def test_verify_bundle_json_hmac_valid_and_wrong_key(self) -> None:
        repo_root, env = self._repo_root_and_env()
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            run_dir = tmp_path / "run"
            archive = tmp_path / "hmac.tar.gz"
            obs = [
                ModelObservation("ocr", "paddle", "primary", {"total": 42.0}, 0.95),
                ModelObservation("llm", "gemini", "verifier", {"total": 42.0}, 0.94),
            ]
            finalize_extraction_run(run_dir, "doc-hmac-json", obs, rule_checks={"ok": "PASS"})
            export_bundle(run_dir, archive, hmac_secret="secret-rssi-2026")

            ok_proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "quorix.cli",
                    "verify-bundle",
                    "--archive",
                    str(archive),
                    "--hmac-key",
                    "secret-rssi-2026",
                    "--format",
                    "json",
                ],
                cwd=str(repo_root),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok_proc.returncode, 0, msg=ok_proc.stderr or ok_proc.stdout)
            ok_payload = json.loads(ok_proc.stdout)
            self.assertIs(ok_payload["valid"], True)
            self.assertEqual(ok_payload["errors"], [])

            bad_proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "quorix.cli",
                    "verify-bundle",
                    "--archive",
                    str(archive),
                    "--hmac-key",
                    "mauvaise-cle",
                    "--format",
                    "json",
                ],
                cwd=str(repo_root),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(bad_proc.returncode, 0)
            bad_payload = json.loads(bad_proc.stdout)
            self.assertIs(bad_payload["valid"], False)
            self.assertTrue(len(bad_payload["errors"]) > 0)


class TestVerifyBundleSecurity(unittest.TestCase):
    def _build_hmac_bundle(self, tmp_path: Path, secret: str = "secret-rssi-2026") -> Path:
        run_dir = tmp_path / "run"
        archive = tmp_path / "valid.tar.gz"
        obs = [
            ModelObservation("ocr", "paddle", "primary", {"total": 42.0}, 0.95),
            ModelObservation("llm", "gemini", "verifier", {"total": 42.0}, 0.94),
        ]
        finalize_extraction_run(run_dir, "doc-sec", obs, rule_checks={"ok": "PASS"})
        export_bundle(run_dir, archive, hmac_secret=secret)
        return archive

    def _clone_archive_with_extra_member(
        self,
        source_archive: Path,
        dest_archive: Path,
        member: tarfile.TarInfo,
        payload: bytes = b"",
    ) -> None:
        with tarfile.open(source_archive, "r:gz") as src_tf, tarfile.open(dest_archive, "w:gz") as dst_tf:
            for item in src_tf.getmembers():
                if item.isfile():
                    extracted = src_tf.extractfile(item)
                    data = extracted.read() if extracted is not None else b""
                    dst_tf.addfile(item, io.BytesIO(data))
                else:
                    dst_tf.addfile(item)
            dst_tf.addfile(member, io.BytesIO(payload) if member.isfile() else None)

    def test_verify_bundle_rejects_path_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            valid_archive = self._build_hmac_bundle(tmp_path)
            evil_archive = tmp_path / "traversal.tar.gz"

            info = tarfile.TarInfo("../evil.txt")
            info.size = len(b"pwn")
            self._clone_archive_with_extra_member(valid_archive, evil_archive, info, b"pwn")

            res = verify_bundle(evil_archive, hmac_secret="secret-rssi-2026")
            self.assertFalse(res.valid)
            self.assertTrue(any("traversal" in e.lower() or "interdit" in e.lower() for e in res.errors), res.errors)

    def test_verify_bundle_rejects_symlink_and_hardlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            valid_archive = self._build_hmac_bundle(tmp_path)

            sym_archive = tmp_path / "symlink.tar.gz"
            sym_info = tarfile.TarInfo("bundle/escape_link")
            sym_info.type = tarfile.SYMTYPE
            sym_info.linkname = "/etc/passwd"
            self._clone_archive_with_extra_member(valid_archive, sym_archive, sym_info)

            sym_res = verify_bundle(sym_archive, hmac_secret="secret-rssi-2026")
            self.assertFalse(sym_res.valid)
            self.assertTrue(sym_res.errors)

            lnk_archive = tmp_path / "hardlink.tar.gz"
            lnk_info = tarfile.TarInfo("bundle/hard_link")
            lnk_info.type = tarfile.LNKTYPE
            lnk_info.linkname = "bundle/events.jsonl"
            self._clone_archive_with_extra_member(valid_archive, lnk_archive, lnk_info)

            lnk_res = verify_bundle(lnk_archive, hmac_secret="secret-rssi-2026")
            self.assertFalse(lnk_res.valid)
            self.assertTrue(lnk_res.errors)

    def test_verify_bundle_rejects_unexpected_file_outside_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            valid_archive = self._build_hmac_bundle(tmp_path)
            extra_archive = tmp_path / "extra_file.tar.gz"

            content = b"unexpected payload"
            info = tarfile.TarInfo("bundle/rogue.txt")
            info.size = len(content)
            self._clone_archive_with_extra_member(valid_archive, extra_archive, info, content)

            res = verify_bundle(extra_archive, hmac_secret="secret-rssi-2026")
            self.assertFalse(res.valid, f"Un fichier hors manifeste doit être rejeté: {res.errors}")
            self.assertTrue(res.errors)
