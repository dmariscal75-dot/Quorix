# Quorix v0.5.0

## Nouveautés
- Console web en lecture seule (`quorix console`) avec garde-fou de périmètre (`_resolve_within`).
- Route `GET /api/runs/<id>` exposant `manifest.json`, `events.jsonl` et `report.md` avec rejet `404`/`422`.
- Chronologie des événements (`events.jsonl`) intégrée dans l'interface HTML de la console.
- Tests unitaires dédiés dans `quorix/tests/test_console_server.py`.

## Compatibilité
- Zéro dépendance externe pour le cœur (bibliothèque standard Python).
