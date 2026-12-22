import json
from pathlib import Path
from typing import Any

from .ledger import verify_run


def _load_run(run_dir: str | Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    target = Path(run_dir)
    manifest = json.loads((target / "manifest.json").read_text(encoding="utf-8"))
    events_path = target / "events.jsonl"
    events = [
        json.loads(line)
        for line in events_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    return manifest, events


def _extract_summary(run_dir: str | Path) -> dict[str, Any]:
    manifest, events = _load_run(run_dir)
    ok, errors = verify_run(run_dir)

    models = [
        {
            "provider": e["data"].get("provider"),
            "model": e["data"].get("model"),
            "role": e["data"].get("role"),
            "output_hash": e["data"].get("output_hash"),
            "confidence": e["data"].get("confidence"),
        }
        for e in events
        if e.get("event_type") == "MODEL_CALL"
    ]
    consensus = [e["data"].get("status") for e in events if e.get("event_type") == "CONSENSUS_CHECK"]
    rules = {
        e["data"].get("rule", f"rule_{i}"): e["data"].get("status")
        for i, e in enumerate(events)
        if e.get("event_type") == "RULE_CHECK"
    }
    reviews = [
        {
            "reviewer": e["data"].get("reviewer"),
            "decision": e["data"].get("decision"),
            "reason": e["data"].get("reason"),
        }
        for e in events
        if e.get("event_type") == "HUMAN_REVIEW"
    ]
    decisions = [e["data"].get("status") for e in events if e.get("event_type") == "DECISION"]

    return {
        "run_id": manifest.get("run_id"),
        "policy": manifest.get("policy", {}),
        "integrity_ok": ok,
        "integrity_errors": errors,
        "event_count": len(events),
        "last_hash": events[-1]["event_hash"] if events else manifest.get("genesis_hash"),
        "models": models,
        "consensus": consensus,
        "rules": rules,
        "reviews": reviews,
        "decisions": decisions,
    }


def diff_runs(left_dir: str | Path, right_dir: str | Path) -> dict[str, Any]:
    left = _extract_summary(left_dir)
    right = _extract_summary(right_dir)

    changes: list[dict[str, Any]] = []
    fields = ("integrity_ok", "policy", "models", "consensus", "rules", "reviews", "decisions", "last_hash")
    for field in fields:
        if left[field] != right[field]:
            changes.append({"field": field, "left": left[field], "right": right[field]})

    return {
        "left_run_id": left["run_id"],
        "right_run_id": right["run_id"],
        "identical": len(changes) == 0,
        "changes": changes,
        "left": left,
        "right": right,
    }
