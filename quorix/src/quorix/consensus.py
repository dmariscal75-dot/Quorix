from typing import Any


def evaluate_consensus(model_calls: list[dict[str, Any]]) -> dict[str, Any]:
    """
    Évalue l'accord entre appels modèles sur un même événement via leur output_hash.
    Retourne le statut ('AGREE', 'DISAGREE', 'SINGLE') et les hashes observés.
    """
    if not model_calls:
        return {"status": "NONE", "unique_outputs": 0, "hashes": []}

    hashes = sorted({call.get("output_hash", "") for call in model_calls if call.get("output_hash")})
    if len(hashes) == 1 and len(model_calls) == 1:
        status = "SINGLE"
    elif len(hashes) == 1:
        status = "AGREE"
    else:
        status = "DISAGREE"

    return {
        "status": status,
        "unique_outputs": len(hashes),
        "hashes": hashes,
    }
