import json
from pathlib import Path

from .ledger import verify_run


def render_report(run_dir: str | Path) -> str:
    target = Path(run_dir)
    manifest = json.loads((target / "manifest.json").read_text(encoding="utf-8"))
    events_path = target / "events.jsonl"
    events = [
        json.loads(line)
        for line in events_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    ok, errors = verify_run(target)

    policy = manifest.get("policy", {})
    model_calls = [e["data"] for e in events if e.get("event_type") == "MODEL_CALL"]
    consensus_checks = [e["data"] for e in events if e.get("event_type") == "CONSENSUS_CHECK"]
    rule_checks = [e["data"] for e in events if e.get("event_type") == "RULE_CHECK"]
    reviews = [e["data"] for e in events if e.get("event_type") == "HUMAN_REVIEW"]
    decisions = [e["data"].get("status") for e in events if e.get("event_type") == "DECISION"]

    lines = [
        f"# Rapport d'audit Quorix — `{manifest.get('run_id')}`",
        "",
        f"- **Statut d'audit** : {'VALIDE' if ok else 'NON CONFORME'}",
        f"- **Événements chaînés** : {len(events)}",
        f"- **Seuil de confiance** : {policy.get('confidence_threshold', 0.85)}",
        f"- **Décisions** : {', '.join(decisions) if decisions else 'aucune'}",
        "",
        "## Appels modèles",
    ]
    for call in model_calls:
        lines.append(f"- `{call.get('provider')}/{call.get('model')}` (conf: `{call.get('confidence')}`)")
    if not model_calls:
        lines.append("- Aucun appel modèle.")

    lines.extend(["", "## Consensus & règles"])
    for chk in consensus_checks:
        lines.append(f"- Consensus : `{chk.get('status')}`")
    for rule in rule_checks:
        lines.append(f"- Règle `{rule.get('rule')}` : `{rule.get('status')}`")

    lines.extend(["", "## Revues humaines"])
    for rev in reviews:
        lines.append(f"- `{rev.get('reviewer')}` → `{rev.get('decision')}` : {rev.get('reason')}")
    if not reviews:
        lines.append("- Aucune revue humaine.")

    if errors:
        lines.extend(["", "## Anomalies"])
        for err in errors:
            lines.append(f"- {err}")

    return "\n".join(lines) + "\n"


def write_report(run_dir: str | Path, out_path: str | Path) -> Path:
    dest = Path(out_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(render_report(run_dir), encoding="utf-8")
    return dest
