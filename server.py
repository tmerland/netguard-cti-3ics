"""Serveur web local + API REST JSON pour NetGuard CTI (100% Python stdlib)."""

from __future__ import annotations

import argparse
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading
from typing import Any
from urllib.parse import parse_qs, urlparse
import webbrowser

from modules.pipeline import run_analysis
from modules.reporter import generate_html_report, generate_markdown_report
from modules.scanner import (
    get_sample_nmap_xml,
    is_nmap_available,
    load_demo_scan,
    parse_nmap_xml,
    run_nmap_scan,
    run_tcp_fallback_scan,
)

BASE_DIR = Path(__file__).resolve().parent
WEB_DIR = BASE_DIR / "web"

_STATE_LOCK = threading.Lock()
_LAST_ANALYSIS: dict[str, Any] | None = None


def _get_or_init_demo(live_cti: bool = False) -> dict[str, Any]:
    global _LAST_ANALYSIS
    with _STATE_LOCK:
        if _LAST_ANALYSIS is not None and not live_cti:
            return _LAST_ANALYSIS
    demo_scan = load_demo_scan()
    analysis = run_analysis(demo_scan, live_cti=live_cti)
    with _STATE_LOCK:
        _LAST_ANALYSIS = analysis
    return analysis


class NetGuardHandler(SimpleHTTPRequestHandler):
    """Sert l'interface web statique dans web/ et expose les routes /api/*."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, directory=str(WEB_DIR), **kwargs)

    def log_message(self, format: str, *args: Any) -> None:
        # Logs compacts et propres dans le terminal
        print(f"[NetGuard] {self.address_string()} - {format % args}")

    def _send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_text(self, text: str, content_type: str, filename: str | None = None) -> None:
        body = text.encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", f"{content_type}; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length <= 0 or length > 10 * 1024 * 1024:
            raise ValueError("Corps de requête vide ou supérieur à 10 Mo.")
        raw = self.rfile.read(length).decode("utf-8")
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("Payload JSON objet attendu.")
        return data

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/api/health":
            self._send_json(
                {
                    "status": "ok",
                    "app": "NetGuard CTI 3ICS",
                    "nmap_available": is_nmap_available(),
                }
            )
            return

        if parsed.path == "/api/analysis/demo":
            qs = parse_qs(parsed.query)
            live = qs.get("live", ["0"])[0] in ("1", "true", "yes")
            analysis = _get_or_init_demo(live_cti=live)
            self._send_json(analysis)
            return

        if parsed.path == "/api/sample-nmap-xml":
            self._send_json({"xml": get_sample_nmap_xml()})
            return

        if parsed.path == "/":
            self.path = "/index.html"
        super().do_GET()

    def do_POST(self) -> None:
        global _LAST_ANALYSIS
        parsed = urlparse(self.path)

        try:
            if parsed.path == "/api/scan":
                body = self._read_json_body()
                target = str(body.get("target", "")).strip()
                mode = str(body.get("mode", "auto")).lower()
                live_cti = bool(body.get("live_cti", False))

                if mode == "nmap":
                    scan_data = run_nmap_scan(target)
                elif mode == "tcp":
                    scan_data = run_tcp_fallback_scan(target)
                else:
                    scan_data = run_nmap_scan(target) if is_nmap_available() else run_tcp_fallback_scan(target)

                analysis = run_analysis(scan_data, live_cti=live_cti)
                with _STATE_LOCK:
                    _LAST_ANALYSIS = analysis
                self._send_json(analysis)
                return

            if parsed.path == "/api/import/nmap-xml":
                body = self._read_json_body()
                xml_str = str(body.get("xml", ""))
                live_cti = bool(body.get("live_cti", False))
                scan_data = parse_nmap_xml(xml_str)
                analysis = run_analysis(scan_data, live_cti=live_cti)
                with _STATE_LOCK:
                    _LAST_ANALYSIS = analysis
                self._send_json(analysis)
                return

            if parsed.path == "/api/report":
                body = self._read_json_body()
                fmt = str(body.get("format", "html")).lower()
                analysis = body.get("analysis") or _get_or_init_demo(live_cti=False)

                if fmt == "markdown":
                    md = generate_markdown_report(analysis)
                    self._send_text(md, "text/markdown", filename="rapport-cti-netguard.md")
                elif fmt == "json":
                    self._send_text(
                        json.dumps(analysis, ensure_ascii=False, indent=2),
                        "application/json",
                        filename="rapport-cti-netguard.json",
                    )
                else:
                    html = generate_html_report(analysis)
                    self._send_text(html, "text/html", filename="rapport-cti-netguard.html")
                return

            self._send_json({"error": f"Route inconnue : {parsed.path}"}, status=HTTPStatus.NOT_FOUND)
        except ValueError as exc:
            self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
        except RuntimeError as exc:
            self._send_json({"error": str(exc)}, status=HTTPStatus.UNPROCESSABLE_ENTITY)
        except Exception as exc:  # pragma: no cover
            self._send_json({"error": f"Erreur interne : {exc}"}, status=HTTPStatus.INTERNAL_SERVER_ERROR)


def _bind_server(host: str, preferred_port: int) -> tuple[ThreadingHTTPServer, int]:
    """Ouvre ThreadingHTTPServer sur preferred_port ou le premier port libre (preferred_port..+10)."""
    last_err: OSError | None = None
    for candidate in range(preferred_port, preferred_port + 11):
        try:
            srv = ThreadingHTTPServer((host, candidate), NetGuardHandler)
            return srv, candidate
        except OSError as exc:
            last_err = exc
    raise RuntimeError(f"Aucun port disponible entre {preferred_port} et {preferred_port + 10}: {last_err}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Serveur NetGuard CTI — Projet 3ICS")
    parser.add_argument("--host", default="127.0.0.1", help="Adresse d'écoute (défaut: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="Port HTTP (défaut: 8765)")
    parser.add_argument("--open", action="store_true", help="Ouvre automatiquement l'interface dans le navigateur")
    args = parser.parse_args()

    # Préchauffe le scénario démo au démarrage
    _get_or_init_demo(live_cti=False)

    httpd, active_port = _bind_server(args.host, args.port)
    url = f"http://{args.host}:{active_port}"
    print(f"NetGuard CTI prêt sur {url} (Nmap dispo: {is_nmap_available()})")
    if args.open:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nArrêt du serveur NetGuard CTI.")
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
