# Quorix v0.4.6

Cette version generalise la sortie structuree JSON sur les commandes CLI d'audit, ajoute un scenario de demonstration reproductible pour les trousseaux Ed25519 et renforce la couverture de tests automatises.

## Nouveautes

* `quorix verify --format {text,json}` : payload JSON (`valid`, `dir`, `errors`) en mode fail-closed (`0` si valide, `1` en cas d'erreur).
* `quorix diff --format {json,text}` : sortie JSON ou texte (`QUORIX DIFF: IDENTICAL` / `DIFFERENT`) avec codes `0` ou `2`.
* `quorix/examples/ed25519_keyring_demo.py` : demonstration Ed25519 (`active`, `retired`, `revoked`) avec evenements valides (`INGEST`, `MODEL_CALL`, `CONSENSUS_CHECK`, `DECISION`).
* `quorix/tests/test_cli_json_format.py` : couverture `json` et `text` sur `verify` et `diff`, y compris altération et repertoires absents.
