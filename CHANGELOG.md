## [0.4.0] - 2026-12-22

### Added
- Support de rotation de clés Ed25519 via trousseau JSON (`load_ed25519_keyring`, `--ed25519-keyring`, `--ed25519-key-id`) dans `bundle.py` et `cli.py`.
- Rejet fail-closed des clés révoquées (`status == "revoked"` ou `revoked_at` renseigné) et des empreintes absentes du trousseau.
- Tests unitaires dédiés dans `quorix/tests/test_bundle.py` (`active`, `retired`, `revoked`, doublons).
- Guide d'audit RSSI (`docs/RSSI_AUDIT_GUIDE.md`) avec procédures `--archive` et rotation Ed25519.

# Changelog

## [0.3.0] - 2026-12-22

### Added
- **Exemple d'intégration OCR/LLM de bout en bout (`quorix/examples/ocr_llm_pipeline.py`)** : démonstration 100 % stdlib couvrant le cas nominal (`AGREE`, bundle `.tar.gz` HMAC) et le cas de désaccord avec revue humaine motivée (`DISAGREE`, `OVERRIDE_APPROVE`, Politique B), `diff_runs` et rendu Markdown.
- **Signature asymétrique optionnelle Ed25519 (`quorix/src/quorix/bundle.py`)** : extra optionnel `crypto` (`cryptography>=41.0`) dans `pyproject.toml`, format `quorix-bundle-v2` rétrocompatible avec `quorix-bundle-v1`, vérification *fail-closed* et erreur explicite si `cryptography` est absent.
- **Options CLI Ed25519 (`quorix/src/quorix/cli.py`)** : `--ed25519-private-key` sur `export-bundle` et `--ed25519-public-key` sur `verify-bundle`.
- **Tests unitaires et de non-régression** : `quorix/tests/test_examples.py` et `TestQuorixBundleEd25519` dans `quorix/tests/test_bundle.py` (signature valide, mauvaise clé, clé manquante, absence de `cryptography`, et sous-processus CLI).
