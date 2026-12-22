import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .canonical import sha256_obj

ALLOWED_EVENTS = {
    "INGEST",
    "PREPROCESS",
    "MODEL_CALL",
    "CONSENSUS_CHECK",
    "RULE_CHECK",
    "HUMAN_REVIEW",
    "DECISION",
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def init_run(
    run_dir: str | Path,
    run_id: str,
    confidence_threshold: float = 0.85,
    require_multi_model: bool = False,
) -> dict[str, Any]:
    """Initialise un dossier de run Quorix (manifest.json + events.jsonl vide)."""
    target = Path(run_dir)
    target.mkdir(parents=True, exist_ok=True)

    manifest = {
        "schema_version": "0.1",
        "run_id": run_id,
        "created_at": _now_iso(),
        "policy": {
            "confidence_threshold": confidence_threshold,
            "require_human_review_on_rule_fail": True,
            "require_human_review_on_disagree": True,
            "require_multi_model": require_multi_model,
        },
        "genesis_hash": "0" * 64,
    }
    manifest_path = target / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    events_path = target / "events.jsonl"
    if not events_path.exists():
        events_path.write_text("", encoding="utf-8")

    return manifest


def _read_events(events_path: Path) -> list[dict[str, Any]]:
    if not events_path.exists():
        return []
    lines = [line.strip() for line in events_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    return [json.loads(line) for line in lines]


def append_event(
    run_dir: str | Path,
    event_type: str,
    data: dict[str, Any],
    payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Ajoute un événement chaîné (prev_hash -> event_hash) au journal events.jsonl."""
    if event_type not in ALLOWED_EVENTS:
        raise ValueError(f"Type d'événement invalide: {event_type}. Autorisés: {sorted(ALLOWED_EVENTS)}")

    target = Path(run_dir)
    manifest = json.loads((target / "manifest.json").read_text(encoding="utf-8"))
    events_path = target / "events.jsonl"
    events = _read_events(events_path)

    prev_hash = events[-1]["event_hash"] if events else manifest["genesis_hash"]
    event_body: dict[str, Any] = {
        "index": len(events),
        "timestamp": _now_iso(),
        "event_type": event_type,
        "prev_hash": prev_hash,
        "data": data,
    }
    if payload is not None:
        # Optionnel : réservé aux données synthétiques / tests
        event_body["payload"] = payload

    event_hash = sha256_obj(event_body)
    event = {**event_body, "event_hash": event_hash}

    with events_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(event, sort_keys=True, ensure_ascii=False) + "\n")

    return event


def verify_run(run_dir: str | Path) -> tuple[bool, list[str]]:
    """
    Vérifie l'intégrité cryptographique de la chaîne et la Politique B :
    - Intégrité de chaque event_hash et chaînage prev_hash
    - Si DECISION == APPROVED : revue humaine obligatoire avec motif si confiance basse,
      RULE_CHECK FAIL ou CONSENSUS_CHECK DISAGREE.
    """
    target = Path(run_dir)
    manifest_path = target / "manifest.json"
    events_path = target / "events.jsonl"
    errors: list[str] = []

    if not manifest_path.exists():
        return False, ["manifest.json introuvable."]

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    policy = manifest.get("policy", {})
    threshold = float(policy.get("confidence_threshold", 0.85))
    events = _read_events(events_path)

    expected_prev = manifest["genesis_hash"]
    low_confidence = False
    rule_failed = False
    consensus_disagreed = False
    valid_human_review = False
    model_calls_count = 0

    for idx, event in enumerate(events):
        if event.get("index") != idx:
            errors.append(f"Événement #{idx}: index incohérent ({event.get('index')}).")
        if event.get("prev_hash") != expected_prev:
            errors.append(f"Événement #{idx}: rupture de chaîne prev_hash.")

        recorded_hash = event.get("event_hash")
        body = {k: v for k, v in event.items() if k != "event_hash"}
        recomputed_hash = sha256_obj(body)
        if recorded_hash != recomputed_hash:
            errors.append(f"Événement #{idx}: empreinte event_hash invalide (altération détectée).")

        expected_prev = recorded_hash or expected_prev

        etype = event.get("event_type")
        data = event.get("data", {})

        if etype == "MODEL_CALL":
            model_calls_count += 1
            conf = data.get("confidence")
            if conf is not None and float(conf) < threshold:
                low_confidence = True
        elif etype == "RULE_CHECK":
            if data.get("status") == "FAIL":
                rule_failed = True
        elif etype == "CONSENSUS_CHECK":
            if data.get("status") == "DISAGREE":
                consensus_disagreed = True
        elif etype == "HUMAN_REVIEW":
            reason = str(data.get("reason", "")).strip()
            if data.get("decision") in {"APPROVE", "OVERRIDE_APPROVE"} and reason:
                valid_human_review = True
        elif etype == "DECISION" and data.get("status") == "APPROVED":
            if policy.get("require_multi_model") and model_calls_count < 2:
                errors.append("Politique multi-modèle violée : moins de 2 MODEL_CALL avant APPROVED.")
            needs_review = low_confidence or rule_failed or consensus_disagreed
            if needs_review and not valid_human_review:
                reasons = []
                if low_confidence:
                    reasons.append(f"confidence < {threshold}")
                if rule_failed:
                    reasons.append("RULE_CHECK FAIL")
                if consensus_disagreed:
                    reasons.append("CONSENSUS_CHECK DISAGREE")
                errors.append(
                    f"Décision APPROVED sans HUMAN_REVIEW motivé ({', '.join(reasons)})."
                )

    return len(errors) == 0, errors
