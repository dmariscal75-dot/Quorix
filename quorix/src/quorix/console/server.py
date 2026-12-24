from __future__ import annotations

import json
import urllib.parse
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from quorix.ledger import verify_run


@dataclass(frozen=True)
class ConsoleConfig:
    runs_dir: Path
    host: str = "127.0.0.1"
    port: int = 8765


def _resolve_within(root: Path, relative_or_name: str) -> Path:
    root_resolved = root.resolve()
    target = (root_resolved / relative_or_name).resolve()
    if target == root_resolved or root_resolved not in target.parents:
        raise ValueError("Chemin hors du périmètre autorisé")
    return target


def _list_runs(runs_dir: Path) -> list[dict[str, Any]]:
    if not runs_dir.is_dir():
        return []
    runs: list[dict[str, Any]] = []
    for entry in sorted(runs_dir.iterdir()):
        if not entry.is_dir():
            continue
        runs.append(
            {
                "id": entry.name,
                "has_manifest": (entry / "manifest.json").is_file(),
                "has_events": (entry / "events.jsonl").is_file(),
            }
        )
    return runs


def _normalize_verify_result(raw: Any) -> tuple[bool, list[str]]:
    if isinstance(raw, tuple) and len(raw) == 2:
        valid, errors = raw
        return bool(valid), [str(e) for e in (errors or [])]
    if isinstance(raw, dict):
        return bool(raw.get("valid", False)), [str(e) for e in (raw.get("errors") or [])]
    valid = getattr(raw, "valid", None)
    errors = getattr(raw, "errors", None)
    if valid is not None:
        return bool(valid), [str(e) for e in (errors or [])]
    return bool(raw), []


def _verify_run(runs_dir: Path, run_id: str) -> tuple[int, dict[str, Any]]:
    try:
        target = _resolve_within(runs_dir, run_id)
    except ValueError as exc:
        return 1, {"valid": False, "dir": run_id, "errors": [str(exc)]}

    if not target.is_dir():
        return 1, {
            "valid": False,
            "dir": str(target),
            "errors": ["Répertoire de run introuvable"],
        }

    try:
        raw_result = verify_run(target)
    except Exception as exc:  # fail-closed sur toute erreur ledger/JSON/chaîne
        return 1, {
            "valid": False,
            "dir": str(target),
            "errors": [f"Erreur de vérification ledger: {exc}"],
        }

    valid, errors = _normalize_verify_result(raw_result)
    if not valid and not errors:
        errors = ["Échec de vérification du run"]
    exit_code = 0 if valid else 1
    return exit_code, {
        "valid": valid,
        "dir": str(target),
        "errors": errors,
    }


def make_handler(config: ConsoleConfig) -> type[BaseHTTPRequestHandler]:
    runs_dir = config.runs_dir.resolve()

    class QuorixConsoleHandler(BaseHTTPRequestHandler):
        server_version = "QuorixConsole/0.1"

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            query = urllib.parse.parse_qs(parsed.query)

            if parsed.path == "/api/runs":
                self._send_json(HTTPStatus.OK, {"runs": _list_runs(runs_dir)})
                return

            if parsed.path == "/api/verify":
                run_id = (query.get("run") or [""])[0].strip()
                if not run_id:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"valid": False, "dir": "", "errors": ["Paramètre 'run' requis"]},
                    )
                    return
                code, payload = _verify_run(runs_dir, run_id)
                payload["exit_code"] = code
                status = HTTPStatus.OK if code == 0 else HTTPStatus.UNPROCESSABLE_ENTITY
                self._send_json(status, payload)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Route non trouvée"})

        def _send_json(self, status: HTTPStatus, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            return

    return QuorixConsoleHandler


def run_server(config: ConsoleConfig) -> None:
    config.runs_dir.mkdir(parents=True, exist_ok=True)
    server = ThreadingHTTPServer((config.host, config.port), make_handler(config))
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Console Quorix en lecture seule")
    parser.add_argument("--runs-dir", type=Path, required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    run_server(ConsoleConfig(runs_dir=args.runs_dir, host=args.host, port=args.port))
