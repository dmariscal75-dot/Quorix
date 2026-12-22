# Quorix

Outil Python (stdlib uniquement, zéro dépendance) pour l'auditabilité et la vérification des chaînes de décision IA et documentaires.

## Modules

- `canonical`: JSON déterministe et SHA-256
- `consensus`: évaluation multi-modèle (`AGREE`, `DISAGREE`, `SINGLE`)
- `ledger`: journal chaîné (`events.jsonl`) et Politique B de revue humaine
- `diff`: détection de dérive entre deux runs
- `report`: rapport d'audit Markdown
- `adapters`: ingestion OCR/LLM (`ModelObservation`, `finalize_extraction_run`)
- `bundle`: export/vérification d'archives `.tar.gz` avec SHA-256 et HMAC optionnel

## Tests

```bash
python3 -m py_compile src/quorix/*.py tests/*.py
PYTHONPATH=src python3 -m unittest discover -s tests -v
```
