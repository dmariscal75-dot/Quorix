import json
import os
import tempfile
from pathlib import Path

from quorix import (
    ModelObservation,
    diff_runs,
    export_bundle,
    finalize_extraction_run,
    render_report,
    verify_bundle,
    verify_run,
)


def main() -> None:
    hmac_secret = os.environ.get("QUORIX_DEMO_HMAC_KEY", "demo-only-not-for-prod")

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        run_nominal = root / "run-nominal"
        run_review = root / "run-review"
        bundle_path = root / "nominal.tar.gz"

        # 1. Cas nominal : accord multi-modèle + règle métier PASS
        obs_ok = [
            ModelObservation("ocr_engine", "paddle", "primary", {"invoice_id": "INV-2026-001", "total": 1200.0}, 0.96),
            ModelObservation("llm_verifier", "gemini", "verifier", {"invoice_id": "INV-2026-001", "total": 1200.0}, 0.94),
        ]
        finalize_extraction_run(
            run_nominal,
            run_id="inv-001-nominal",
            observations=obs_ok,
            rule_checks={"amount_match": "PASS"},
        )
        ok_nom, err_nom = verify_run(run_nominal)
        print(f"[NOMINAL] verify_run -> ok={ok_nom}, errors={err_nom}")

        export_bundle(run_nominal, bundle_path, hmac_secret=hmac_secret)
        b_res = verify_bundle(bundle_path, hmac_secret=hmac_secret)
        print(f"[NOMINAL] verify_bundle -> valid={b_res.valid}, errors={b_res.errors}")

        # 2. Cas de désaccord : divergence OCR/LLM + revue humaine motivée (Politique B)
        obs_diff = [
            ModelObservation("ocr_engine", "paddle", "primary", {"invoice_id": "INV-2026-001", "total": 1200.0}, 0.93),
            ModelObservation("llm_verifier", "gemini", "verifier", {"invoice_id": "INV-2026-001", "total": 1250.0}, 0.78),
        ]
        finalize_extraction_run(
            run_review,
            run_id="inv-001-review",
            observations=obs_diff,
            rule_checks={"amount_match": "FAIL"},
            human_review=("reviewer-01", "OVERRIDE_APPROVE", "Justificatif PDF vérifié manuellement"),
        )
        ok_rev, err_rev = verify_run(run_review)
        print(f"[REVIEW] verify_run -> ok={ok_rev}, errors={err_rev}")

        # 3. Détection de dérive entre les deux exécutions
        drift = diff_runs(run_nominal, run_review)
        print(json.dumps({
            "identical": drift["identical"],
            "changed_fields": [c["field"] for c in drift["changes"]],
        }, indent=2, ensure_ascii=False))

        # 4. Aperçu du rapport Markdown généré pour le cas avec revue humaine
        print("\n--- Rapport Markdown (cas review) ---")
        print(render_report(run_review))


if __name__ == "__main__":
    main()
