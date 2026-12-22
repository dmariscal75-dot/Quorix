# Quorix

Outil Python (stdlib uniquement, zéro dépendance) pour l'auditabilité et la vérification des chaînes de décision IA et documentaires.

## Vérifier l'intégrité d'une release (SHA-256)

Chaque release GitHub inclut `quorix-vX.Y.Z.tar.gz` et `quorix-vX.Y.Z.tar.gz.sha256`.

- Linux : `sha256sum -c quorix-v0.2.0.tar.gz.sha256`
- macOS : `shasum -a 256 -c quorix-v0.2.0.tar.gz.sha256`

Résultat attendu : `quorix-v0.2.0.tar.gz: OK`.
