# Guide d'audit RSSI — Quorix

Procédure opérationnelle de vérification hors-ligne d'un bundle **Quorix** (`.tar.gz`), de contrôle de la **Politique B** et de réponse sur incident.

## 1. Contenu d'un bundle
- `manifest.json` : métadonnées du run (`run_id`, horodatage, paramètres).
- `events.jsonl` : journal *append-only* chaîné par SHA-256.
- `report.md` : rapport d'audit lisible pour le RSSI ou le relecteur.
- `bundle.json` : empreintes SHA-256 par fichier, `payload_sha256` et métadonnées de signature (`quorix-bundle-v1` ou `quorix-bundle-v2`).

## 2. Vérification hors-ligne

- **HMAC-SHA256 (`quorix-bundle-v1`, stdlib pur)** :
```bash
PYTHONPATH=quorix/src python3 -m quorix.cli verify-bundle --archive /chemin/vers/bundle.tar.gz --hmac-key "$QUORIX_HMAC_SECRET"
```

- **Ed25519 (`quorix-bundle-v2`, extra `quorix[crypto]`)** :
```bash
PYTHONPATH=quorix/src python3 -m quorix.cli verify-bundle --archive /chemin/vers/bundle.tar.gz --ed25519-public-key /chemin/vers/ed25519_pub.pem
```

- **Checksums de release** :
```bash
sha256sum -c quorix-v0.3.0.tar.gz.sha256
```

Comportement *fail-closed* : rejet systématique (code non nul) si l'archive est illisible, un fichier manque, `payload_sha256` diverge, la clé attendue est absente ou superflue, ou la chaîne `events.jsonl` est rompue.

## 3. Politique B
- `AGREE` + règles `PASS` : `APPROVED`.
- `DISAGREE`, `FAIL` ou confiance insuffisante : blocage sans dérogation ; exige une `HUMAN_REVIEW` motivée (ex. `OVERRIDE_APPROVE` + justificatif).
- Comparer deux exécutions avec `quorix.cli diff`.

## 4. Réponse sur incident
- **Empreinte / `payload_sha256` invalide** : isoler l'archive en lecture seule, ne pas valider, comparer avec une copie saine.
- **Signature Ed25519 / HMAC invalide** : vérifier `ed25519_pubkey_sha256` ou la version de secret ; si concordant, traiter comme altération.
- **Absence de `cryptography`** : installer `cryptography>=41.0` (`quorix[crypto]`) dans l'environnement d'audit.
- **Rupture de chaîne `events.jsonl`** : invalider le run, geler le pipeline et ouvrir un ticket sécurité.
## 5. Rotation de clés Ed25519 (`--ed25519-key-id` et `--ed25519-keyring`)

Trousseau JSON (`keyring.json`) indexé par empreinte SHA-256 : `active` et `retired` sont acceptés, `revoked` (ou `revoked_at` renseigné) est rejeté en fail-closed.

- Export : `PYTHONPATH=quorix/src python3 -m quorix.cli export-bundle --dir /chemin/vers/run --out /chemin/vers/bundle.tar.gz --ed25519-private-key /chemin/vers/ed25519_priv.pem --ed25519-key-id 2026-q4`
- Vérification : `PYTHONPATH=quorix/src python3 -m quorix.cli verify-bundle --archive /chemin/vers/bundle.tar.gz --ed25519-keyring /chemin/vers/keyring.json`
## Sortie JSON et intégration CI/SIEM (`--format json`)

`verify-bundle` accepte `--format json` (défaut : `text`) et reste **fail-closed** (code `1`, JSON valide sur `stdout`, `valid: false`, motifs dans `errors`).

- **Path traversal / chemins absolus** : rejet des entrées commençant par `/` ou `\` ou contenant `..`.
- **Liens et entrées spéciales** : rejet des symlinks, hardlinks, FIFOs et devices.
- **Hors manifeste** : seuls `manifest.json`, `events.jsonl`, `report.md` et `bundle.json` sont acceptés.
