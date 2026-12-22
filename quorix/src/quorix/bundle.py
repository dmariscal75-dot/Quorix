import hashlib
import hmac
import json
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .ledger import verify_run
from .report import render_report


@dataclass(frozen=True)
class BundleVerification:
    valid: bool
    errors: list[str]
    bundle_manifest: dict[str, Any] | None = None


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sign_hmac(secret: str, payload_hash: str) -> str:
    return hmac.new(secret.encode("utf-8"), payload_hash.encode("utf-8"), hashlib.sha256).hexdigest()


def export_bundle(
    run_dir: str | Path,
    out_archive: str | Path,
    hmac_secret: str | None = None,
    require_valid_run: bool = True,
) -> dict[str, Any]:
    source = Path(run_dir)
    ok, errors = verify_run(source)
    if require_valid_run and not ok:
        raise ValueError(f"Run non conforme, export bloqué : {errors}")

    manifest_path = source / "manifest.json"
    events_path = source / "events.jsonl"
    manifest_bytes = manifest_path.read_bytes()
    events_bytes = events_path.read_bytes()
    report_bytes = render_report(source).encode("utf-8")

    files_digests = {
        "manifest.json": _sha256_bytes(manifest_bytes),
        "events.jsonl": _sha256_bytes(events_bytes),
        "report.md": _sha256_bytes(report_bytes),
    }
    manifest_obj = json.loads(manifest_bytes.decode("utf-8"))
    payload_hash = _sha256_bytes(
        json.dumps(files_digests, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )

    bundle_meta: dict[str, Any] = {
        "format": "quorix-bundle-v1",
        "run_id": manifest_obj.get("run_id"),
        "run_integrity_ok": ok,
        "files_sha256": files_digests,
        "payload_sha256": payload_hash,
        "hmac_alg": "HMAC-SHA256" if hmac_secret else None,
        "hmac_sha256": _sign_hmac(hmac_secret, payload_hash) if hmac_secret else None,
    }
    bundle_bytes = (json.dumps(bundle_meta, indent=2, ensure_ascii=False) + "\n").encode("utf-8")

    dest = Path(out_archive)
    dest.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp)
        (stage / "manifest.json").write_bytes(manifest_bytes)
        (stage / "events.jsonl").write_bytes(events_bytes)
        (stage / "report.md").write_bytes(report_bytes)
        (stage / "bundle.json").write_bytes(bundle_bytes)

        with tarfile.open(dest, "w:gz") as tar:
            for name in ("manifest.json", "events.jsonl", "report.md", "bundle.json"):
                tar.add(stage / name, arcname=name)

    return bundle_meta


def verify_bundle(archive_path: str | Path, hmac_secret: str | None = None) -> BundleVerification:
    archive = Path(archive_path)
    errors: list[str] = []

    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp)
        try:
            with tarfile.open(archive, "r:gz") as tar:
                tar.extractall(stage, filter="data")
        except Exception as exc:
            return BundleVerification(False, [f"Archive illisible : {exc}"])

        required = ("manifest.json", "events.jsonl", "report.md", "bundle.json")
        for name in required:
            if not (stage / name).is_file():
                errors.append(f"Fichier manquant dans le bundle : {name}")
        if errors:
            return BundleVerification(False, errors)

        bundle_meta = json.loads((stage / "bundle.json").read_text(encoding="utf-8"))
        expected_files = bundle_meta.get("files_sha256", {})

        actual_files: dict[str, str] = {}
        for name in ("manifest.json", "events.jsonl", "report.md"):
            digest = _sha256_bytes((stage / name).read_bytes())
            actual_files[name] = digest
            if expected_files.get(name) != digest:
                errors.append(f"Empreinte SHA-256 invalide pour {name}")

        computed_payload = _sha256_bytes(
            json.dumps(actual_files, sort_keys=True, separators=(",", ":")).encode("utf-8")
        )
        if bundle_meta.get("payload_sha256") != computed_payload:
            errors.append("payload_sha256 ne correspond pas aux fichiers du bundle")

        sig = bundle_meta.get("hmac_sha256")
        if sig is not None:
            if not hmac_secret:
                errors.append("Signature HMAC présente mais aucune clé fournie")
            else:
                expected_sig = _sign_hmac(hmac_secret, computed_payload)
                if not hmac.compare_digest(sig, expected_sig):
                    errors.append("Signature HMAC-SHA256 invalide")
        elif hmac_secret:
            errors.append("Clé HMAC fournie mais bundle non signé")

        run_ok, run_errors = verify_run(stage)
        if not run_ok:
            errors.extend(run_errors)

        return BundleVerification(valid=len(errors) == 0, errors=errors, bundle_manifest=bundle_meta)
