"""HTTP server for the review UI. Artefact bytes are produced by fv-ingest."""

import json
import os
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

from fvweb import db


def evidence_root():
    return os.environ.get("FV_EVIDENCE_ROOT", "/evidence")


def static_dir():
    env = os.environ.get("FV_STATIC")
    if env:
        return env
    share = "/usr/share/fallbackvisualizer/static"
    if os.path.isdir(share):
        return share
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.normpath(os.path.join(here, "..", "..", "web", "static"))


def ingest_bin():
    return os.environ.get("FV_INGEST", "fv-ingest")


def is_export(path):
    try:
        names = os.listdir(path)
    except OSError:
        return False
    for name in names:
        if name.startswith("meta-") and os.path.isdir(os.path.join(path, name)):
            return True
    return False


def resolve_export(raw):
    root = os.path.realpath(evidence_root())
    text = (raw or "").strip()
    if not text:
        raise ValueError("export path is required")
    path = text if os.path.isabs(text) else os.path.join(root, text)
    real = os.path.realpath(path)
    try:
        inside = os.path.commonpath([real, root]) == root
    except ValueError:
        inside = False
    if not inside:
        raise ValueError("export path is outside the evidence root")
    if not os.path.isdir(real):
        raise ValueError("export path is not a directory")
    if not is_export(real):
        raise ValueError("not a FallbackMounter export (no meta-* directory)")
    return real


def evidence_listing():
    root = os.path.realpath(evidence_root())
    found = []
    if os.path.isdir(root) and is_export(root):
        found.append(root)
    try:
        children = sorted(os.listdir(root))
    except OSError:
        children = []
    for name in children:
        path = os.path.realpath(os.path.join(root, name))
        try:
            if os.path.commonpath([path, root]) != root:
                continue
        except ValueError:
            continue
        if os.path.isdir(path) and is_export(path) and path not in found:
            found.append(path)
    return {"root": root, "exports": found}


def module_catalogue():
    proc = subprocess.run(
        [ingest_bin(), "--list-modules"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "fv-ingest failed").strip()
        raise RuntimeError(detail)
    return json.loads(proc.stdout)


def clean_name(name):
    text = " ".join((name or "").split())
    if not text or len(text) > 120:
        raise ValueError("case name must be 1 to 120 characters")
    if any(ord(ch) < 32 for ch in text):
        raise ValueError("case name contains a control character")
    return text


class Handler(BaseHTTPRequestHandler):
    server_version = "FallbackVisualizer"

    def log_message(self, fmt, *args):
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def do_GET(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    def do_DELETE(self):
        self.route("DELETE")

    def route(self, method):
        try:
            parsed = urlparse(self.path)
            path = unquote(parsed.path)
            if len(path) > 1 and path.endswith("/"):
                path = path[:-1]
            if method == "GET" and (path == "/" or path == "/index.html"):
                self.serve_static("index.html")
                return
            if method == "GET" and path.startswith("/static/"):
                self.serve_static(path[len("/static/") :])
                return
            self.api(method, path, parse_qs(parsed.query))
        except BrokenPipeError:
            return
        except Exception as exc:
            sys.stderr.write("request failed: %s\n" % exc)
            self.send_json(500, {"error": "internal error"})

    def api(self, method, path, query):
        parts = [part for part in path.split("/") if part]
        try:
            if parts == ["api", "health"] and method == "GET":
                db.health()
                self.send_json(200, {"ok": True, "evidence_root": evidence_root()})
                return
            if parts == ["api", "modules"] and method == "GET":
                self.send_json(200, {"modules": module_catalogue()})
                return
            if parts == ["api", "evidence"] and method == "GET":
                self.send_json(200, evidence_listing())
                return
            if parts == ["api", "cases"] and method == "GET":
                self.send_json(200, {"cases": db.list_cases()})
                return
            if parts == ["api", "cases"] and method == "POST":
                body = self.read_json()
                case = db.create_case(clean_name(body.get("name")), resolve_export(body.get("export_path")))
                self.send_json(201, case)
                return
            if len(parts) == 3 and parts[:2] == ["api", "cases"] and method == "GET":
                case = db.get_case(int(parts[2]))
                if not case:
                    self.send_json(404, {"error": "case not found"})
                    return
                self.send_json(200, case)
                return
            if len(parts) == 3 and parts[:2] == ["api", "cases"] and method == "DELETE":
                if not db.delete_case(int(parts[2])):
                    self.send_json(404, {"error": "case not found"})
                    return
                self.send_json(200, {"deleted": True})
                return
            if len(parts) == 4 and parts[:2] == ["api", "cases"] and parts[3] == "ingest" and method == "POST":
                self.ingest(int(parts[2]))
                return
            if len(parts) == 4 and parts[:2] == ["api", "cases"] and parts[3] == "counts" and method == "GET":
                case_id = int(parts[2])
                if not db.get_case(case_id):
                    self.send_json(404, {"error": "case not found"})
                    return
                self.send_json(200, {"counts": db.counts(case_id)})
                return
            if len(parts) == 4 and parts[:2] == ["api", "cases"] and parts[3] == "artefacts" and method == "GET":
                self.artefacts(int(parts[2]), query)
                return
            if len(parts) == 3 and parts[:2] == ["api", "artefacts"] and method == "GET":
                row = db.get_artefact(int(parts[2]))
                if not row:
                    self.send_json(404, {"error": "artefact not found"})
                    return
                self.send_json(200, row)
                return
        except ValueError as exc:
            self.send_json(400, {"error": str(exc)})
            return
        except RuntimeError as exc:
            self.send_json(503, {"error": str(exc)})
            return
        except db.psycopg.Error as exc:
            self.send_json(503, {"error": "database unavailable", "detail": str(exc).strip()})
            return
        self.send_json(404, {"error": "not found"})

    def artefacts(self, case_id, query):
        if not db.get_case(case_id):
            self.send_json(404, {"error": "case not found"})
            return

        def one(name):
            values = query.get(name) or [""]
            return values[0].strip()

        try:
            offset = max(0, int(one("offset") or "0"))
            limit = int(one("limit") or "100")
        except ValueError as exc:
            raise ValueError("offset and limit must be integers") from exc
        limit = min(max(limit, 1), 500)
        text = one("q")
        if len(text) > 200:
            raise ValueError("filter is too long")
        self.send_json(
            200,
            db.list_artefacts(case_id, one("main"), one("sub"), one("type"), text, offset, limit),
        )

    def ingest(self, case_id):
        case = db.get_case(case_id)
        if not case:
            self.send_json(404, {"error": "case not found"})
            return
        if case.get("status") == "running":
            self.send_json(409, {"error": "an ingest is already running for this case"})
            return
        proc = subprocess.run(
            [ingest_bin(), "--case-id", str(case_id)],
            capture_output=True,
            text=True,
            timeout=3600,
            check=False,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "ingest failed").strip()
            self.send_json(500, {"error": "ingest failed", "detail": detail[-4000:]})
            return
        try:
            payload = json.loads(proc.stdout)
        except json.JSONDecodeError:
            self.send_json(500, {"error": "ingest returned no result", "detail": proc.stdout[-1000:]})
            return
        self.send_json(200, payload)

    def read_json(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length < 0 or length > 65536:
            raise ValueError("request body is too large")
        raw = self.rfile.read(length) if length else b"{}"
        try:
            body = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("request body is not json") from exc
        if not isinstance(body, dict):
            raise ValueError("request body must be an object")
        return body

    def serve_static(self, rel):
        if not rel or any(part == ".." for part in rel.split("/")):
            self.send_error(404)
            return
        root = os.path.realpath(static_dir())
        path = os.path.realpath(os.path.join(root, rel))
        try:
            inside = os.path.commonpath([path, root]) == root
        except ValueError:
            inside = False
        if not inside or not os.path.isfile(path):
            self.send_error(404)
            return
        ext = os.path.splitext(path)[1].lower()
        kind = {
            ".html": "text/html; charset=utf-8",
            ".css": "text/css; charset=utf-8",
            ".js": "text/javascript; charset=utf-8",
            ".png": "image/png",
            ".ico": "image/x-icon",
        }.get(ext, "application/octet-stream")
        with open(path, "rb") as handle:
            data = handle.read()
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, code, payload):
        data = json.dumps(payload, default=str).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)


def main():
    host = os.environ.get("FV_HTTP_HOST", "127.0.0.1")
    port = int(os.environ.get("FV_HTTP_PORT", "8080"))
    httpd = ThreadingHTTPServer((host, port), Handler)
    sys.stderr.write("listening on http://%s:%s\n" % (host, port))
    httpd.serve_forever()
