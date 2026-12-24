import base64
import hashlib
import hmac
import json
import posixpath
import tarfile
import tempfile
from collections.abc import Mapping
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


def _load_crypto():
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    except ImportError as exc:
        raise RuntimeError(
            "Le support Ed25519 nécessite l'extra optionnel 'quorix[crypto]' (cryptography)."
        ) from exc
    return InvalidSignature, serialization, Ed25519PrivateKey, Ed25519PublicKey


def _pubkey_sha256(public_key_pem: bytes | str) -> str:
    _, serialization, _, Ed25519PublicKey = _load_crypto()
    pem_bytes = public_key_pem.encode("utf-8") if isinstance(public_key_pem, str) else public_key_pem
    key = serialization.load_pem_public_key(pem_bytes)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("La clé fournie n'est pas une clé publique Ed25519.")
    pub_der = key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return _sha256_bytes(pub_der)


def _sign_ed25519(private_key_pem: bytes | str, payload_hash: str) -> tuple[str, str]:
    _, serialization, Ed25519PrivateKey, _ = _load_crypto()
    pem_bytes = private_key_pem.encode("utf-8") if isinstance(private_key_pem, str) else private_key_pem
    key = serialization.load_pem_private_key(pem_bytes, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("La clé fournie n'est pas une clé privée Ed25519.")
    sig = key.sign(payload_hash.encode("utf-8"))
    pub_der = key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return base64.b64encode(sig).decode("ascii"), _sha256_bytes(pub_der)


def _verify_ed25519(public_key_pem: bytes | str, payload_hash: str, sig_b64: str) -> bool:
    InvalidSignature, serialization, _, Ed25519PublicKey = _load_crypto()
    pem_bytes = public_key_pem.encode("utf-8") if isinstance(public_key_pem, str) else public_key_pem
    key = serialization.load_pem_public_key(pem_bytes)
    if not isinstance(key, Ed25519PublicKey):
        return False
    try:
        key.verify(base64.b64decode(sig_b64.encode("ascii")), payload_hash.encode("utf-8"))
        return True
    except (InvalidSignature, ValueError):
        return False


def load_ed25519_keyring(keyring_path: str | Path) -> dict[str, dict[str, Any]]:
    data = json.loads(Path(keyring_path).read_text(encoding="utf-8"))
    entries = data.get("keys") if isinstance(data, Mapping) else None
    if not isinstance(entries, list):
        raise ValueError("Format de trousseau Ed25519 invalide : 'keys' doit être une liste.")

    indexed: dict[str, dict[str, Any]] = {}
    for entry in entries:
        if not isinstance(entry, Mapping):
            raise ValueError("Entrée de trousseau invalide.")
        pem = entry.get("public_key_pem")
        if not pem:
            raise ValueError("Entrée de trousseau sans 'public_key_pem'.")
        fp = entry.get("sha256") or _pubkey_sha256(pem)
        if fp in indexed:
            raise ValueError(f"Empreinte dupliquée dans le trousseau Ed25519 : {fp}")
        indexed[fp] = {
            "key_id": entry.get("key_id"),
            "public_key_pem": pem,
            "status": entry.get("status", "active"),
            "revoked_at": entry.get("revoked_at"),
        }
    return indexed


def export_bundle(
    run_dir: str | Path,
    out_archive: str | Path,
    hmac_secret: str | None = None,
    ed25519_private_key_pem: bytes | str | None = None,
    ed25519_key_id: str | None = None,
    require_valid_run: bool = True,
) -> dict[str, Any]:
    source = Path(run_dir)
    ok, errors = verify_run(source)
    if require_valid_run and not ok:
        raise ValueError(f"Run non conforme, export bloqué : {errors}")

    manifest_bytes = (source / "manifest.json").read_bytes()
    events_bytes = (source / "events.jsonl").read_bytes()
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

    ed_sig_b64 = None
    ed_pub_fp = None
    if ed25519_private_key_pem is not None:
        ed_sig_b64, ed_pub_fp = _sign_ed25519(ed25519_private_key_pem, payload_hash)

    bundle_meta: dict[str, Any] = {
        "format": "quorix-bundle-v2" if ed_sig_b64 else "quorix-bundle-v1",
        "run_id": manifest_obj.get("run_id"),
        "run_integrity_ok": ok,
        "files_sha256": files_digests,
        "payload_sha256": payload_hash,
        "hmac_alg": "HMAC-SHA256" if hmac_secret else None,
        "hmac_sha256": _sign_hmac(hmac_secret, payload_hash) if hmac_secret else None,
        "ed25519_alg": "Ed25519" if ed_sig_b64 else None,
        "ed25519_key_id": ed25519_key_id if ed_sig_b64 else None,
        "ed25519_pubkey_sha256": ed_pub_fp,
        "ed25519_sig_b64": ed_sig_b64,
    }
    bundle_bytes = (json.dumps(bundle_meta, indent=2, ensure_ascii=False) + "\n").encode("utf-8")

    dest = Path(out_archive)
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp)
        for name, raw in (
            ("manifest.json", manifest_bytes),
            ("events.jsonl", events_bytes),
            ("report.md", report_bytes),
            ("bundle.json", bundle_bytes),
        ):
            (stage / name).write_bytes(raw)
        with tarfile.open(dest, "w:gz") as tar:
            for name in ("manifest.json", "events.jsonl", "report.md", "bundle.json"):
                tar.add(stage / name, arcname=name)
    return bundle_meta




def _validate_archive_member(member: tarfile.TarInfo) -> str | None:
    name = member.name
    if not name or name.startswith("/") or name.startswith("\\"):
        return f"Chemin d'archive interdit: {name!r}"
    norm = posixpath.normpath(name)
    if norm in (".", "..") or norm.startswith("../") or "/../" in f"/{norm}/":
        return f"Path traversal détecté dans l'archive: {name!r}"
    if member.issym() or member.islnk():
        return f"Lien symbolique ou hardlink interdit dans l'archive: {name!r}"
    if not (member.isfile() or member.isdir()):
        return f"Type d'entrée d'archive non autorisé: {name!r}"
    return None


def _validate_archive_members(archive_path: Path) -> list[str]:
    errors: list[str] = []
    try:
        with tarfile.open(archive_path, "r:gz") as tf:
            for member in tf.getmembers():
                err = _validate_archive_member(member)
                if err:
                    errors.append(err)
    except (OSError, tarfile.TarError) as exc:
        errors.append(f"Archive tar.gz illisible ou corrompue: {exc}")
    return errors

def verify_bundle(
    archive_path: str | Path,
    hmac_secret: str | None = None,
    ed25519_public_key_pem: bytes | str | None = None,
    ed25519_keyring: Mapping[str, Mapping[str, Any]] | None = None,
) -> BundleVerification:
    archive = Path(archive_path)
    errors: list[str] = []

    if ed25519_public_key_pem is not None and ed25519_keyring is not None:
        return BundleVerification(
            False,
            ["Options mutuellement exclusives : fournir soit une clé publique Ed25519, soit un trousseau."],
        )

    member_errors = _validate_archive_members(archive)
    if member_errors:
        return BundleVerification(False, member_errors)

    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp)
        try:
            with tarfile.open(archive, "r:gz") as tar:
                tar.extractall(stage, filter="data")
        except Exception as exc:
            return BundleVerification(False, [f"Archive illisible : {exc}"])

        for name in ("manifest.json", "events.jsonl", "report.md", "bundle.json"):
            if not (stage / name).is_file():
                errors.append(f"Fichier manquant dans le bundle : {name}")
        if errors:
            return BundleVerification(False, errors)

        allowed_files = {"manifest.json", "events.jsonl", "report.md", "bundle.json"}
        present_files = {
            path.relative_to(stage).as_posix()
            for path in stage.rglob("*")
            if path.is_file()
        }
        unexpected_files = sorted(present_files - allowed_files)
        if unexpected_files:
            return BundleVerification(
                False,
                [f"Fichier inattendu hors manifeste dans le bundle : {name}" for name in unexpected_files],
            )

        bundle_meta = json.loads((stage / "bundle.json").read_text(encoding="utf-8"))
        expected_files = bundle_meta.get("files_sha256", {})
        actual_files = {
            name: _sha256_bytes((stage / name).read_bytes())
            for name in ("manifest.json", "events.jsonl", "report.md")
        }
        for name, digest in actual_files.items():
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
            elif not hmac.compare_digest(sig, _sign_hmac(hmac_secret, computed_payload)):
                errors.append("Signature HMAC-SHA256 invalide")
        elif hmac_secret:
            errors.append("Clé HMAC fournie mais bundle non signé")

        ed_sig = bundle_meta.get("ed25519_sig_b64")
        ed_fp = bundle_meta.get("ed25519_pubkey_sha256")
        if ed_sig is not None:
            if ed25519_keyring is not None:
                entry = ed25519_keyring.get(ed_fp or "")
                if not entry:
                    errors.append("Clé publique Ed25519 absente du trousseau")
                elif entry.get("status") == "revoked" or entry.get("revoked_at"):
                    errors.append("Clé publique Ed25519 révoquée dans le trousseau")
                elif not _verify_ed25519(entry["public_key_pem"], computed_payload, ed_sig):
                    errors.append("Signature Ed25519 invalide")
            elif not ed25519_public_key_pem:
                errors.append("Signature Ed25519 présente mais aucune clé publique fournie")
            elif not _verify_ed25519(ed25519_public_key_pem, computed_payload, ed_sig):
                errors.append("Signature Ed25519 invalide")
        elif ed25519_public_key_pem is not None or ed25519_keyring is not None:
            errors.append("Clé publique ou trousseau Ed25519 fourni mais bundle non signé")

        run_ok, run_errors = verify_run(stage)
        if not run_ok:
            errors.extend(run_errors)

        return BundleVerification(valid=len(errors) == 0, errors=errors, bundle_manifest=bundle_meta)
