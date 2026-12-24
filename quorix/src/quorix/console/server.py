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


_CONSOLE_HTML = """<!doctype html>
<html lang="fr">
<head>
  <meta charset="utf-8" />
  <title>Quorix Console (lecture seule)</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 2rem; max-width: 960px; color: #111; }
    table { border-collapse: collapse; width: 100%; margin-top: 1rem; }
    th, td { border: 1px solid #ddd; padding: 0.5rem 0.75rem; text-align: left; }
    button { cursor: pointer; padding: 0.3rem 0.6rem; margin-right: 0.25rem; }
    .ok { color: #0a6; font-weight: 600; }
    .err { color: #c00; font-weight: 600; }
    pre { background: #f5f5f5; padding: 1rem; overflow: auto; border-radius: 6px; }
    .timeline { list-style: none; padding: 0; margin: 0.75rem 0 1.25rem 0; border-left: 3px solid #ddd; }
    .timeline li { padding: 0.45rem 0 0.45rem 1rem; }
    .badge { display: inline-block; padding: 0.1rem 0.45rem; border-radius: 4px; background: #eef2ff; color: #1e3a8a; font-weight: 600; margin-right: 0.4rem; }
    .meta { color: #555; font-size: 0.85rem; }
  </style>
</head>
<body>
  <h1>Quorix Console — lecture seule</h1>
  <p>Périmètre : runs inspectés sans mutation.</p>
  <button type="button" onclick="loadRuns()">Rafraîchir</button>
  <table>
    <thead><tr><th>Run</th><th>manifest.json</th><th>events.jsonl</th><th>Actions</th></tr></thead>
    <tbody id="runs-body"></tbody>
  </table>
  <div id="timeline-section" style="display:none;">
    <h2>Chronologie des événements</h2>
    <ol id="timeline" class="timeline"></ol>
  </div>
  <h2>Résultat</h2>
  <pre id="output">Sélectionne un run pour vérifier son intégrité ou inspecter son détail.</pre>
  <script>
    async function loadRuns() {
      const res = await fetch('/api/runs');
      const data = await res.json();
      const tbody = document.getElementById('runs-body');
      tbody.innerHTML = '';
      for (const r of data.runs || []) {
        const enc = encodeURIComponent(r.id);
        const tr = document.createElement('tr');
        tr.innerHTML = `<td>${r.id}</td><td>${r.has_manifest ? 'oui' : 'non'}</td><td>${r.has_events ? 'oui' : 'non'}</td><td><button onclick="verifyRun('${enc}')">Vérifier</button><button onclick="loadDetail('${enc}')">Détail</button></td>`;
        tbody.appendChild(tr);
      }
    }
    function renderTimeline(events) {
      const sec = document.getElementById('timeline-section');
      const list = document.getElementById('timeline');
      list.innerHTML = '';
      if (!Array.isArray(events) || events.length === 0) { sec.style.display = 'none'; return; }
      events.forEach((ev, idx) => {
        const li = document.createElement('li');
        const type = ev.type || ev.event_type || 'EVENT';
        const ts = ev.timestamp || ev.ts || ev.created_at || '';
        const ref = ev.hash || ev.id || ev.seq || `#${idx + 1}`;
        li.innerHTML = `<span class="badge">${type}</span><strong>${ref}</strong>` + (ts ? ` <span class="meta">(${ts})</span>` : '');
        list.appendChild(li);
      });
      sec.style.display = 'block';
    }
    async function verifyRun(runId) {
      document.getElementById('timeline-section').style.display = 'none';
      const res = await fetch(`/api/verify?run=${runId}`);
      const data = await res.json();
      const out = document.getElementById('output');
      out.className = data.valid ? 'ok' : 'err';
      out.textContent = JSON.stringify(data, null, 2);
    }
    async function loadDetail(runId) {
      const res = await fetch(`/api/runs/${runId}`);
      const data = await res.json();
      renderTimeline(res.ok ? data.events : []);
      const out = document.getElementById('output');
      out.className = res.ok ? '' : 'err';
      out.textContent = JSON.stringify(data, null, 2);
    }
    loadRuns();
  </script>
</body>
</html>
"""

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



def _get_run_detail(runs_dir: Path, run_id: str) -> tuple[HTTPStatus, dict[str, Any]]:
    try:
        target = _resolve_within(runs_dir, run_id)
    except ValueError as exc:
        return HTTPStatus.UNPROCESSABLE_ENTITY, {"error": str(exc)}
    if not target.is_dir():
        return HTTPStatus.NOT_FOUND, {"error": "Répertoire de run introuvable"}
    manifest = json.loads((target / "manifest.json").read_text(encoding="utf-8")) if (target / "manifest.json").is_file() else None
    events = [json.loads(l) for l in (target / "events.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()] if (target / "events.jsonl").is_file() else []
    report = (target / "report.md").read_text(encoding="utf-8") if (target / "report.md").is_file() else None
    return HTTPStatus.OK, {"id": target.name, "manifest": manifest, "events": events, "report": report}


def make_handler(config: ConsoleConfig) -> type[BaseHTTPRequestHandler]:
    runs_dir = config.runs_dir.resolve()

    class QuorixConsoleHandler(BaseHTTPRequestHandler):
        server_version = "QuorixConsole/0.1"

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            query = urllib.parse.parse_qs(parsed.query)

            if parsed.path in ("/", "/index.html"):
                body = _CONSOLE_HTML.encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(body)
                return

            if parsed.path == "/api/runs":
                self._send_json(HTTPStatus.OK, {"runs": _list_runs(runs_dir)})
                return

            if parsed.path.startswith("/api/runs/"):
                run_id = urllib.parse.unquote(parsed.path.removeprefix("/api/runs/")).strip()
                if not run_id:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Identifiant de run requis"})
                    return
                status, payload = _get_run_detail(runs_dir, run_id)
                self._send_json(status, payload)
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
