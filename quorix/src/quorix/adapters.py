from dataclasses import dataclass
from pathlib import Path
from typing import Any

import hashlib, json
from .consensus import evaluate_consensus
from .ledger import append_event, init_run


@dataclass(frozen=True)
class ModelObservation:
    provider: str
    model: str
    role: str
    payload: Any
    confidence: float


def record_model_observation(run_dir: str | Path, obs: ModelObservation) -> dict[str, Any]:
    data = {
        "provider": obs.provider,
        "model": obs.model,
        "role": obs.role,
        "output_hash": hashlib.sha256(json.dumps(obs.payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest(),
        "confidence": obs.confidence,
    }
    return append_event(run_dir, "MODEL_CALL", data)


def record_rule_checks(run_dir: str | Path, checks: dict[str, str]) -> list[dict[str, Any]]:
    written: list[dict[str, Any]] = []
    for rule_name, status in checks.items():
        written.append(append_event(run_dir, "RULE_CHECK", {"rule": rule_name, "status": status}))
    return written


def record_human_review(
    run_dir: str | Path,
    reviewer: str,
    decision: str,
    reason: str,
) -> dict[str, Any]:
    return append_event(
        run_dir,
        "HUMAN_REVIEW",
        {"reviewer": reviewer, "decision": decision, "reason": reason},
    )


def finalize_extraction_run(
    run_dir: str | Path,
    run_id: str,
    observations: list[ModelObservation],
    rule_checks: dict[str, str] | None = None,
    human_review: tuple[str, str, str] | None = None,
    threshold: float = 0.85,
    require_multi_model: bool = True,
    decision_status: str = "APPROVED",
) -> dict[str, Any]:
    import inspect as _inspect
    _sig = _inspect.signature(init_run).parameters
    _kwargs = {}
    if "require_multi_model" in _sig:
        _kwargs["require_multi_model"] = require_multi_model
    for _k in ("threshold", "confidence_threshold", "min_confidence"):
        if _k in _sig:
            _kwargs[_k] = threshold
            break
    init_run(run_dir, run_id=run_id, **_kwargs)

    model_events = [record_model_observation(run_dir, obs) for obs in observations]
    model_payloads = [e["data"] for e in model_events]

    consensus = evaluate_consensus(model_payloads)
    append_event(run_dir, "CONSENSUS_CHECK", consensus)

    if rule_checks:
        record_rule_checks(run_dir, rule_checks)

    if human_review is not None:
        reviewer, rev_decision, reason = human_review
        record_human_review(run_dir, reviewer, rev_decision, reason)

    decision_event = append_event(run_dir, "DECISION", {"status": decision_status})
    return {
        "run_id": run_id,
        "consensus": consensus,
        "decision": decision_event["data"],
    }
