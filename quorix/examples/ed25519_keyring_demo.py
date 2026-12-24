"""Jeu d'essai reproductible : trousseau Ed25519 (active / retired / revoked) et bundles Quorix."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path


def _sha256_pem(pem_bytes: bytes) -> str:
    return hashlib.sha256(pem_bytes).hexdigest()


def run_demo(out_dir: Path | None = None) -> int:
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError:
        print("SKIP: 'cryptography' non installé (extra quorix[crypto]).", file=sys.stderr)
        return 0

    from quorix.bundle import export_bundle
    from quorix.ledger import append_event, init_run

    ctx = tempfile.TemporaryDirectory(prefix="quorix-demo-") if out_dir is None else None
    base = Path(ctx.name) if ctx else out_dir
    base.mkdir(parents=True, exist_ok=True)

    try:
        keys: dict[str, tuple[bytes, str]] = {}
        keyring: dict[str, dict[str, str]] = {}
        for status in ("active", "retired", "revoked"):
            priv = Ed25519PrivateKey.generate()
            priv_pem = priv.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
            pub_pem = priv.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            fp = _sha256_pem(pub_pem)
            keys[status] = (priv_pem, fp)
            keyring[fp] = {
                "key_id": f"ed25519-{status}",
                "status": status,
                "public_key_pem": pub_pem.decode("utf-8"),
            }

        keyring_path = base / "keyring.json"
        keyring_path.write_text(json.dumps(keyring, indent=2), encoding="utf-8")

        run_dir = base / "run-demo"
        init_run(run_dir, run_id="demo-2026-12", confidence_threshold=0.85, require_multi_model=True)
        append_event(run_dir, "INGEST", {"source": "demo.pdf"})
        append_event(run_dir, "MODEL_CALL", {"model": "m1", "decision": "approve", "confidence": 0.95})
        append_event(run_dir, "MODEL_CALL", {"model": "m2", "decision": "approve", "confidence": 0.94})
        append_event(run_dir, "CONSENSUS_CHECK", {"agreed": True, "decision": "approve"})
        append_event(run_dir, "DECISION", {"status": "approve"})

        bundles: dict[str, Path] = {}
        for status in ("active", "retired", "revoked"):
            priv_pem, key_id = keys[status]
            archive = base / f"bundle-{status}.tar.gz"
            export_bundle(
                run_dir,
                archive,
                ed25519_private_key_pem=priv_pem,
                ed25519_key_id=key_id,
            )
            bundles[status] = archive

        repo_src = Path(__file__).resolve().parents[1] / "src"
        for status, archive in bundles.items():
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "quorix.cli",
                    "verify-bundle",
                    "--archive",
                    str(archive),
                    "--ed25519-keyring",
                    str(keyring_path),
                    "--format",
                    "json",
                ],
                env={"PYTHONPATH": str(repo_src)},
                capture_output=True,
                text=True,
                check=False,
            )
            payload = json.loads(proc.stdout)
            print(f"[{status}] rc={proc.returncode} valid={payload['valid']} errors={payload['errors']}")

        return 0
    finally:
        if ctx is not None:
            ctx.cleanup()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, default=None, help="Répertoire de sortie (sinon temporaire)")
    raise SystemExit(run_demo(parser.parse_args().out_dir))


if __name__ == "__main__":
    main()
