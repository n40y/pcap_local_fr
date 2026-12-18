import json
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from .capture import CaptureError, read_packets
from .report import build_report
from .rules import run_rules

MAX_UPLOAD_BYTES = 100 * 1024 * 1024
STATIC_DIR = Path(__file__).resolve().parent / "web"


class PcapLocalRequestHandler(BaseHTTPRequestHandler):
    server_version = "PcapLocalFR/0.2"

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        if path == "/api/health":
            self.send_json(200, {"status": "ok"})
            return

        static_files = {
            "/": ("index.html", "text/html; charset=utf-8"),
            "/index.html": ("index.html", "text/html; charset=utf-8"),
            "/app.js": ("app.js", "text/javascript; charset=utf-8"),
            "/style.css": ("style.css", "text/css; charset=utf-8"),
        }
        static_file = static_files.get(path)
        if static_file is None:
            self.send_json(404, {"error": "Route introuvable."})
            return

        filename, content_type = static_file
        try:
            content = (STATIC_DIR / filename).read_bytes()
        except OSError:
            self.send_json(500, {"error": "Interface web introuvable."})
            return

        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def do_POST(self) -> None:
        parsed_url = urlsplit(self.path)
        if parsed_url.path != "/api/analyze":
            self.send_json(404, {"error": "Route introuvable."})
            return

        try:
            content_length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self.send_json(400, {"error": "Longueur du fichier invalide."})
            return

        if content_length <= 0:
            self.send_json(400, {"error": "Le fichier est vide."})
            return
        if content_length > MAX_UPLOAD_BYTES:
            self.send_json(413, {"error": "Le fichier dépasse 100 Mo."})
            return

        query = parse_qs(parsed_url.query)
        filename = query.get("filename", ["capture.pcap"])[0]
        capture_name = filename.replace("\\", "/").rsplit("/", 1)[-1]
        if not capture_name:
            capture_name = "capture.pcap"

        temp_path = None
        try:
            with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as temp:
                temp_path = Path(temp.name)
                remaining = content_length
                while remaining > 0:
                    chunk = self.rfile.read(min(65536, remaining))
                    if not chunk:
                        raise CaptureError("Le corps de la requête est incomplet.")
                    temp.write(chunk)
                    remaining -= len(chunk)

            packets = read_packets(temp_path)
            report = build_report(capture_name, packets, run_rules(packets))
            self.send_json(200, report)
        except CaptureError as exc:
            self.send_json(422, {"error": str(exc)})
        except OSError:
            self.send_json(500, {"error": "Erreur lors de l'analyse de la capture."})
        finally:
            if temp_path is not None:
                try:
                    temp_path.unlink()
                except OSError:
                    pass

    def send_json(self, status: int, payload: dict) -> None:
        content = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)


def create_server(port: int = 8765) -> ThreadingHTTPServer:
    return ThreadingHTTPServer(("127.0.0.1", port), PcapLocalRequestHandler)


def serve(port: int = 8765) -> None:
    server = create_server(port)
    host, actual_port = server.server_address
    print(f"PcapLocal FR : http://{host}:{actual_port}")
    print("Appuie sur Ctrl+C pour arrêter.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
