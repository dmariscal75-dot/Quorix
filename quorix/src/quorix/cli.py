import argparse
import json
import sys

from .bundle import export_bundle, load_ed25519_keyring, verify_bundle
from .diff import diff_runs
from .ledger import append_event, init_run, verify_run
from .report import render_report, write_report
from pathlib import Path
from .console import ConsoleConfig, run_server


def main() -> None:
    parser = argparse.ArgumentParser(prog="quorix", description="Audit ledger multi-modèle IA & documents")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init-run", help="Initialise un run Quorix")
    p_init.add_argument("--dir", required=True)
    p_init.add_argument("--run-id", required=True)
    p_init.add_argument("--threshold", type=float, default=0.85)
    p_init.add_argument("--require-multi-model", action="store_true")

    p_append = sub.add_parser("append-event", help="Ajoute un événement au journal")
    p_append.add_argument("--dir", required=True)
    p_append.add_argument("--type", required=True)
    p_append.add_argument("--data", required=True)

    p_verify = sub.add_parser("verify", help="Vérifie l'intégrité et les politiques d'un run")
    p_verify.add_argument("--dir", required=True)
    p_verify.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Format de sortie (text ou json)",
    )

    p_diff = sub.add_parser("diff", help="Compare deux runs Quorix")
    p_diff.add_argument("--left", required=True)
    p_diff.add_argument("--right", required=True)
    p_diff.add_argument(
        "--format",
        choices=("json", "text"),
        default="json",
        help="Format de sortie (json ou text)",
    )

    p_report = sub.add_parser("report", help="Génère un rapport d'audit Markdown")
    p_report.add_argument("--dir", required=True)
    p_report.add_argument("--out")

    p_exp = sub.add_parser("export-bundle", help="Exporte un run scellé en .tar.gz")
    p_exp.add_argument("--dir", required=True)
    p_exp.add_argument("--out", required=True)
    p_exp.add_argument("--hmac-key")
    p_exp.add_argument("--allow-unverified", action="store_true")
    p_exp.add_argument("--ed25519-private-key", type=Path, default=None, help="Chemin vers la clé privée Ed25519 (PEM)")
    p_exp.add_argument("--ed25519-key-id", default=None, help="Identifiant optionnel de clé Ed25519")

    p_vb = sub.add_parser("verify-bundle", help="Vérifie un bundle scellé")
    p_console = sub.add_parser("console", help="Lance la console web locale en lecture seule")
    p_console.add_argument("--runs-dir", type=Path, required=True)
    p_console.add_argument("--host", default="127.0.0.1")
    p_console.add_argument("--port", type=int, default=8765)
    p_vb.add_argument("--archive", required=True)
    p_vb.add_argument("--hmac-key")
    p_vb.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Format de sortie (text ou json)",
    )
    ed_group = p_vb.add_mutually_exclusive_group()
    ed_group.add_argument("--ed25519-public-key", type=Path, default=None, help="Chemin vers la clé publique Ed25519 (PEM)")
    ed_group.add_argument("--ed25519-keyring", type=Path, default=None, help="Chemin vers le trousseau JSON Ed25519")

    args = parser.parse_args()

    if args.command == "init-run":
        print(json.dumps(init_run(args.dir, args.run_id, args.threshold, args.require_multi_model), indent=2, ensure_ascii=False))
    elif args.command == "append-event":
        print(json.dumps(append_event(args.dir, args.type, json.loads(args.data)), indent=2, ensure_ascii=False))
    elif args.command == "verify":
        try:
            ok, errors = verify_run(args.dir)
        except (OSError, ValueError) as exc:
            if args.format == "json":
                print(json.dumps({"valid": False, "dir": str(args.dir), "errors": [str(exc)]}, ensure_ascii=False, sort_keys=True))
                sys.exit(1)
            raise
        if args.format == "json":
            print(json.dumps({"valid": bool(ok), "dir": str(args.dir), "errors": list(errors)}, ensure_ascii=False, sort_keys=True))
        else:
            print("QUORIX VERIFY: OK" if ok else "QUORIX VERIFY: FAILED")
            for err in errors:
                print(f" - {err}")
        sys.exit(0 if ok else 1)
    elif args.command == "diff":
        res = diff_runs(args.left, args.right)
        if args.format == "json":
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            print("QUORIX DIFF: IDENTICAL" if res.get("identical") else "QUORIX DIFF: DIFFERENT")
            for key in ("added", "removed", "changed"):
                vals = res.get(key) or []
                if vals:
                    print(f" - {key}: {len(vals)}")
        sys.exit(0 if res["identical"] else 2)
    elif args.command == "report":
        print(f"Rapport écrit : {write_report(args.dir, args.out)}" if args.out else render_report(args.dir), end="")


    elif args.command == "export-bundle":
        ed_priv_bytes = args.ed25519_private_key.read_bytes() if args.ed25519_private_key else None
        meta = export_bundle(
            args.dir,
            args.out,
            hmac_secret=args.hmac_key,
            ed25519_private_key_pem=ed_priv_bytes,
            ed25519_key_id=args.ed25519_key_id,
            require_valid_run=not args.allow_unverified,
        )
        print(json.dumps(meta, indent=2, ensure_ascii=False))
    elif args.command == "verify-bundle":
        try:
            ed_pub_bytes = args.ed25519_public_key.read_bytes() if args.ed25519_public_key else None
            keyring = load_ed25519_keyring(args.ed25519_keyring) if args.ed25519_keyring else None
            res = verify_bundle(
                args.archive,
                hmac_secret=args.hmac_key,
                ed25519_public_key_pem=ed_pub_bytes,
                ed25519_keyring=keyring,
            )
        except (OSError, ValueError, RuntimeError) as exc:
            if args.format == "json":
                payload = {
                    "valid": False,
                    "archive": str(args.archive),
                    "errors": [str(exc)],
                }
                print(json.dumps(payload, ensure_ascii=False, sort_keys=True))
                sys.exit(1)
            raise

        if args.format == "json":
            payload = {
                "valid": bool(res.valid),
                "archive": str(args.archive),
                "errors": list(res.errors),
            }
            for attr in (
                "bundle_format",
                "format",
                "payload_sha256",
                "signature_mode",
                "key_id",
                "key_status",
                "events_count",
            ):
                if hasattr(res, attr):
                    payload[attr] = getattr(res, attr)
            print(json.dumps(payload, ensure_ascii=False, sort_keys=True))
        else:
            print("QUORIX BUNDLE: OK" if res.valid else "QUORIX BUNDLE: FAILED")
            for err in res.errors:
                print(f" - {err}")
        sys.exit(0 if res.valid else 1)


    elif args.command == "console":
        if not (1 <= args.port <= 65535):
            print("ERREUR: --port doit être compris entre 1 et 65535", file=sys.stderr)
            return
        try:
            run_server(ConsoleConfig(runs_dir=args.runs_dir, host=args.host, port=args.port))
        except KeyboardInterrupt:
            return
        except OSError as exc:
            print(f"ERREUR console: {exc}", file=sys.stderr)
            raise SystemExit(1) from exc
if __name__ == "__main__":
    main()
