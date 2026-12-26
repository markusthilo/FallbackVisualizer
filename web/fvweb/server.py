"""HTTP server for the review UI. Several browsers can use one case at once."""

import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

from fvweb import casefs
from fvweb import db
from fvweb import process as processor

JOBS = {}
JOB_REQUESTS = {}
JOBS_LOCK = threading.Lock()


def evidence_root():
    return os.environ.get("FV_EVIDENCE_ROOT", "/evidence")


def image_roots():
    return processor.image_roots()


def work_root():
    return os.environ.get("FV_WORK_ROOT", "/work")


def ui_mode():
    mode = os.environ.get("FV_MODE", "").strip().lower()
    if mode in ("process", "view"):
        return mode
    if os.environ.get("FV_IMAGE_ROOT", "").strip():
        return "process"
    return "view"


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


def inside(path, root):
    real = os.path.realpath(path)
    base = os.path.realpath(root)
    try:
        return os.path.commonpath([real, base]) == base
    except ValueError:
        return False


def resolve_under(raw, root, what):
    text = (raw or "").strip()
    if not text:
        raise ValueError("%s is required" % what)
    path = text if os.path.isabs(text) else os.path.join(root, text)
    real = os.path.realpath(path)
    if not inside(real, root):
        raise ValueError("%s is outside the evidence root" % what)
    return real


def resolve_source(raw):
    real = resolve_under(raw, evidence_root(), "source path")
    if os.path.isdir(real) and processor.is_export(real):
        return real, "export"
    if os.path.isfile(real):
        return real, "image"
    raise ValueError("source is neither a disk image nor a FallbackMounter export")


def evidence_listing():
    root = os.path.realpath(evidence_root())
    exports = []
    images = []
    if os.path.isdir(root) and processor.is_export(root):
        exports.append(root)
    try:
        children = sorted(os.listdir(root))
    except OSError:
        children = []
    for name in children:
        path = os.path.realpath(os.path.join(root, name))
        if not inside(path, root):
            continue
        if os.path.isdir(path) and processor.is_export(path) and path not in exports:
            exports.append(path)
        elif os.path.isfile(path) and processor.is_image(path):
            images.append(path)
    return {"root": root, "work_root": os.path.realpath(work_root()), "exports": exports, "images": images}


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


def html_escape(value):
    return (
        str(value)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def clean_tag(name):
    text = " ".join((name or "").split())
    if not text or len(text) > 40:
        raise ValueError("tag name must be 1 to 40 characters")
    if any(ord(ch) < 32 for ch in text):
        raise ValueError("tag name contains a control character")
    return text


def clean_name(name):
    text = " ".join((name or "").split())
    if not text or len(text) > 120:
        raise ValueError("case name must be 1 to 120 characters")
    if any(ord(ch) < 32 for ch in text):
        raise ValueError("case name contains a control character")
    return text


def case_work(case):
    if case.get("work_path"):
        return case["work_path"]
    return os.path.join(os.path.realpath(work_root()), str(case["id"]))


def run_job(case_id):
    case = db.get_case(case_id)
    if not case:
        return
    work = case_work(case)
    with JOBS_LOCK:
        request = JOB_REQUESTS.pop(case_id, None)
    try:
        db.set_case_status(case_id, "running")
        os.makedirs(work, exist_ok=True)
        if request is not None:
            status = processor.process_case(work, request)
            db.set_case_paths(case_id, work, work)
        else:
            image = case["source_path"] if case.get("source_kind") == "image" else None
            export_dir = None if image else case.get("export_path") or case.get("source_path")
            status = processor.process(work, image=image, export_dir=export_dir)
            db.set_case_paths(case_id, status.get("export") or work, work)
        casefs.ensure_review_files(work)
        if not os.path.isfile(os.path.join(work, "tree.json")):
            casefs.write_case_tree(work)
        db.set_case_status(case_id, status.get("status") or "ready")
    except Exception as exc:
        sys.stderr.write("case %s failed: %s\n" % (case_id, exc))
        try:
            db.set_case_status(case_id, "failed")
        except Exception:
            pass
    finally:
        with JOBS_LOCK:
            JOBS.pop(case_id, None)


def start_job(case_id, request=None):
    with JOBS_LOCK:
        if case_id in JOBS:
            raise RuntimeError("this case is already being processed")
        if request is not None:
            JOB_REQUESTS[case_id] = request
        thread = threading.Thread(target=run_job, args=(case_id,), daemon=True)
        JOBS[case_id] = thread
        thread.start()


def ensure_case():
    work = os.path.realpath(work_root())
    meta = casefs.case_meta(work)
    name = meta.get("name") or os.environ.get("FV_CASE_NAME", "").strip() or os.path.basename(work) or "Case"
    for case in db.list_cases():
        if case.get("work_path") and os.path.realpath(case["work_path"]) == work:
            return case
    created = db.create_case(name, work, work, work, "case")
    return db.get_case(created["id"])


def ingest_case(case_id):
    proc = subprocess.run(
        [ingest_bin(), "--case-id", str(case_id)],
        capture_output=True,
        text=True,
        timeout=3600,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "ingest failed").strip()
        raise RuntimeError(detail[-4000:])
    work = os.path.realpath(work_root())
    if not os.path.isfile(os.path.join(work, "tree.json")):
        casefs.write_case_tree(work)
    db.restore_review(case_id)


def prepare_view_case():
    work = os.path.realpath(work_root())
    if not os.path.isfile(os.path.join(work, "case.json")):
        raise RuntimeError("case folder has no case.json")
    partitions = casefs.prepared_partitions(work)
    if not partitions:
        raise RuntimeError("case folder has no prepared partition files")
    casefs.ensure_review_files(work)
    case = ensure_case()
    ingest_case(case["id"])
    return db.get_case(case["id"])


def read_work_file(artefact, name, limit):
    work = artefact.get("work_path")
    if not work:
        raise ValueError("artefact has no work folder")
    if not name or "/" in name or name in (".", ".."):
        raise ValueError("invalid work file")
    base = os.path.realpath(work)
    path = os.path.join(base, name)
    if os.path.dirname(path) != base:
        raise ValueError("work file is outside the artefact folder")
    if not os.path.isfile(path):
        raise FileNotFoundError(name)
    size = os.path.getsize(path)
    if size > limit:
        raise ValueError("file is too large to preview")
    with open(path, "rb") as handle:
        return handle.read(), path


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
                self.serve_static("process.html" if ui_mode() == "process" else "index.html")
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
                self.send_json(
                    200,
                    {
                        "ok": True,
                        "mode": ui_mode(),
                        "evidence_root": evidence_root(),
                        "work_root": work_root(),
                        "case": casefs.case_meta(work_root()),
                        "clients": "shared",
                    },
                )
                return
            if parts == ["api", "modules"] and method == "GET":
                self.send_json(200, {"modules": module_catalogue()})
                return
            if parts == ["api", "evidence"] and method == "GET":
                self.send_json(200, evidence_listing())
                return
            if parts == ["api", "images"] and method == "GET":
                self.send_json(
                    200,
                    {
                        "images": processor.discover_images() if ui_mode() == "process" else [],
                        "partitions": processor.list_partitions(work_root()),
                        "process": processor.read_json(os.path.join(work_root(), "case.json"), {}),
                    },
                )
                return
            if parts == ["api", "case"] and method == "GET":
                case = ensure_case()
                payload = dict(case)
                payload["meta"] = casefs.case_meta(work_root())
                payload["mode"] = ui_mode()
                payload["partitions"] = processor.list_partitions(work_root())
                self.send_json(200, payload)
                return
            if parts == ["api", "case"] and method == "POST":
                if ui_mode() != "process":
                    raise ValueError("this server only reviews an existing case")
                body = self.read_json()
                name = clean_name(body.get("name") or os.path.basename(work_root()) or "Case")
                casefs.write_case_meta(
                    work_root(),
                    {
                        "name": name,
                        "status": (casefs.case_meta(work_root()).get("status") or "new"),
                    },
                )
                case = ensure_case()
                if case.get("name") != name:
                    with db.connect() as conn:
                        with conn.cursor() as cur:
                            cur.execute("UPDATE cases SET name = %s WHERE id = %s", (name, case["id"]))
                        conn.commit()
                    case = db.get_case(case["id"])
                self.send_json(200, case)
                return
            if parts == ["api", "probe"] and method == "POST":
                if ui_mode() != "process":
                    raise ValueError("this server only reviews an existing case")
                body = self.read_json()
                path = os.path.realpath(body.get("path") or "")
                known = {item["path"] for item in processor.discover_images()}
                if path not in known:
                    raise ValueError("image is not in a mounted image folder")
                self.send_json(200, processor.probe_image(path))
                return
            if parts == ["api", "cases"] and method == "GET":
                self.send_json(200, {"cases": db.list_cases()})
                return
            if parts == ["api", "cases"] and method == "POST":
                body = self.read_json()
                source, kind = resolve_source(body.get("source_path") or body.get("export_path"))
                case = db.create_case(
                    clean_name(body.get("name")),
                    source if kind == "export" else "",
                    None,
                    source,
                    kind,
                )
                work = os.path.join(os.path.realpath(work_root()), str(case["id"]))
                db.set_case_paths(case["id"], case["export_path"] or os.path.join(work, "export"), work)
                case = db.get_case(case["id"])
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
            if len(parts) == 4 and parts[:2] == ["api", "cases"] and parts[3] in ("ingest", "process") and method == "POST":
                self.start_process(int(parts[2]))
                return
            if len(parts) == 4 and parts[:2] == ["api", "cases"] and parts[3] == "counts" and method == "GET":
                case_id = int(parts[2])
                if not db.get_case(case_id):
                    self.send_json(404, {"error": "case not found"})
                    return
                self.send_json(200, {"counts": db.counts(case_id, self.partition_query(query))})
                return
            if len(parts) == 4 and parts[:2] == ["api", "cases"] and parts[3] == "summary" and method == "GET":
                case_id = int(parts[2])
                if not db.get_case(case_id):
                    self.send_json(404, {"error": "case not found"})
                    return
                self.send_json(200, db.case_summary(case_id, self.partition_query(query)))
                return
            if len(parts) == 4 and parts[:2] == ["api", "cases"] and parts[3] == "files" and method == "GET":
                case_id = int(parts[2])
                if not db.get_case(case_id):
                    self.send_json(404, {"error": "case not found"})
                    return
                directory = (query.get("path") or ["/"])[0] or "/"
                self.send_json(200, db.list_files(case_id, directory, self.partition_query(query)))
                return
            if len(parts) == 4 and parts[:2] == ["api", "cases"] and parts[3] == "tree" and method == "GET":
                case_id = int(parts[2])
                if not db.get_case(case_id):
                    self.send_json(404, {"error": "case not found"})
                    return
                tree = casefs.load_case_tree(work_root(), self.partition_query(query))
                for part in tree.get("partitions") or []:
                    mapping = db.file_record_ids(case_id, part.get("partition"))
                    self.attach_tree_ids(case_id, part.get("partition"), part.get("root"), mapping)
                self.send_json(200, tree)
                return
            if len(parts) == 4 and parts[:2] == ["api", "cases"] and parts[3] == "open-file" and method == "GET":
                case_id = int(parts[2])
                if not db.get_case(case_id):
                    self.send_json(404, {"error": "case not found"})
                    return
                partition = (query.get("partition") or [""])[0]
                source_path = (query.get("path") or [""])[0]
                artefact_id = db.artefact_by_file(case_id, partition, source_path)
                if not artefact_id:
                    self.send_json(404, {"error": "file not found"})
                    return
                self.send_json(200, db.get_artefact(artefact_id))
                return
            if len(parts) == 4 and parts[:2] == ["api", "cases"] and parts[3] == "report" and method == "GET":
                self.report(int(parts[2]))
                return
            if len(parts) == 4 and parts[:2] == ["api", "cases"] and parts[3] == "artefacts" and method == "GET":
                self.artefacts(int(parts[2]), query)
                return
            if len(parts) == 4 and parts[:2] == ["api", "cases"] and parts[3] == "tags" and method == "GET":
                case_id = int(parts[2])
                if not db.get_case(case_id):
                    self.send_json(404, {"error": "case not found"})
                    return
                self.send_json(200, db.list_tags(case_id))
                return
            if len(parts) == 4 and parts[:2] == ["api", "cases"] and parts[3] == "tags" and method == "POST":
                case_id = int(parts[2])
                if not db.get_case(case_id):
                    self.send_json(404, {"error": "case not found"})
                    return
                body = self.read_json()
                artefact_id = int(body.get("artefact_id"))
                row = db.get_artefact(artefact_id)
                if not row or row["case_id"] != case_id:
                    self.send_json(404, {"error": "artefact not found"})
                    return
                name = clean_tag(body.get("name") or "Bookmark")
                comment = body.get("comment") or body.get("note") or ""
                if len(comment) > 2000:
                    raise ValueError("comment is too long")
                self.send_json(200, db.add_tag(case_id, artefact_id, name, comment))
                return
            if len(parts) == 5 and parts[:2] == ["api", "cases"] and parts[3] == "tags" and method == "DELETE":
                case_id = int(parts[2])
                artefact_id = int(parts[4])
                name = clean_tag((query.get("name") or ["Bookmark"])[0])
                if not db.delete_tag(case_id, artefact_id, name):
                    self.send_json(404, {"error": "tag not found"})
                    return
                self.send_json(200, {"deleted": True})
                return
            if len(parts) == 4 and parts[:2] == ["api", "cases"] and parts[3] == "bookmarks" and method == "GET":
                case_id = int(parts[2])
                if not db.get_case(case_id):
                    self.send_json(404, {"error": "case not found"})
                    return
                self.send_json(200, {"bookmarks": db.list_bookmarks(case_id)})
                return
            if len(parts) == 4 and parts[:2] == ["api", "cases"] and parts[3] == "bookmarks" and method == "POST":
                case_id = int(parts[2])
                if not db.get_case(case_id):
                    self.send_json(404, {"error": "case not found"})
                    return
                body = self.read_json()
                artefact_id = int(body.get("artefact_id"))
                row = db.get_artefact(artefact_id)
                if not row or row["case_id"] != case_id:
                    self.send_json(404, {"error": "artefact not found"})
                    return
                self.send_json(200, db.add_bookmark(case_id, artefact_id, body.get("note") or ""))
                return
            if len(parts) == 3 and parts[:2] == ["api", "artefacts"] and method == "GET":
                row = db.get_artefact(int(parts[2]))
                if not row:
                    self.send_json(404, {"error": "artefact not found"})
                    return
                self.send_json(200, row)
                return
            if len(parts) == 4 and parts[:2] == ["api", "artefacts"] and method == "GET":
                self.artefact_file(int(parts[2]), parts[3])
                return
            if len(parts) == 4 and parts[:2] == ["api", "artefacts"] and parts[3] == "bookmark" and method == "DELETE":
                row = db.get_artefact(int(parts[2]))
                if not row:
                    self.send_json(404, {"error": "artefact not found"})
                    return
                db.delete_bookmark(row["case_id"], row["id"])
                self.send_json(200, {"deleted": True})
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
        sort = one("sort") or "tree"
        tag = one("tag")
        path_prefix = one("path")
        self.send_json(
            200,
            db.list_artefacts(
                case_id,
                one("main"),
                one("sub"),
                one("type"),
                text,
                offset,
                limit,
                sort,
                self.partition_query(query),
                tag or None,
                path_prefix or None,
            ),
        )

    def report(self, case_id):
        case = db.get_case(case_id)
        if not case:
            self.send_json(404, {"error": "case not found"})
            return
        tagged = db.list_tags(case_id)
        summary = db.case_summary(case_id)
        rows = []
        for item in tagged["tags"]:
            rows.append(
                "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
                % (
                    html_escape(item.get("name") or ""),
                    html_escape(item.get("artefact_type") or ""),
                    html_escape(item.get("source_path") or item.get("artefact_name") or ""),
                    html_escape(item.get("partition") or ""),
                    html_escape(item.get("comment") or ""),
                )
            )
        type_rows = "".join(
            "<tr><td>%s</td><td>%s</td></tr>" % (html_escape(item["artefact_type"]), item["n"])
            for item in summary.get("types") or []
        )
        body = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>%s report</title>
<style>
body { font: 14px/1.45 sans-serif; margin: 24px; color: #1b211e; }
table { border-collapse: collapse; width: 100%%; margin: 12px 0 24px; }
th, td { border: 1px solid #c5d0c8; padding: 6px 8px; text-align: left; }
th { background: #eef3ef; }
</style></head><body>
<h1>%s</h1>
<p>Tagged results and case summary from FallbackVisualizer.</p>
<h2>Summary</h2>
<p>%s artefacts, %s tagged.</p>
<table><thead><tr><th>Type</th><th>Count</th></tr></thead><tbody>%s</tbody></table>
<h2>Tags</h2>
<table><thead><tr><th>Tag</th><th>Type</th><th>Path</th><th>Partition</th><th>Comment</th></tr></thead>
<tbody>%s</tbody></table>
</body></html>
""" % (
            html_escape(case.get("name") or "Case"),
            html_escape(case.get("name") or "Case"),
            summary.get("artefacts") or 0,
            summary.get("tagged") or 0,
            type_rows or "<tr><td colspan='2'>No artefacts</td></tr>",
            "".join(rows) or "<tr><td colspan='5'>No tagged items</td></tr>",
        )
        self.send_bytes(200, body.encode("utf-8"), "text/html; charset=utf-8")

    def partition_query(self, query):
        raw = (query.get("partitions") or [""])[0]
        parts = [item.strip() for item in raw.split(",") if item.strip()]
        if len(parts) > 64:
            raise ValueError("too many partitions selected")
        return parts

    def attach_tree_ids(self, case_id, partition, node, mapping=None):
        if not node:
            return
        if mapping is None:
            mapping = db.file_record_ids(case_id, partition)
        if node.get("kind") == "file":
            node["id"] = mapping.get(node.get("path"))
            return
        for child in node.get("children") or []:
            self.attach_tree_ids(case_id, partition, child, mapping)

    def start_process(self, case_id):
        if ui_mode() != "process":
            self.send_json(403, {"error": "this server only reviews an existing case"})
            return
        case = db.get_case(case_id)
        if not case:
            self.send_json(404, {"error": "case not found"})
            return
        if case.get("status") == "running":
            self.send_json(409, {"error": "this case is already being processed"})
            return
        length = int(self.headers.get("Content-Length", "0") or "0")
        request = self.read_json() if length else None
        start_job(case_id, request)
        self.send_json(202, {"case_id": case_id, "status": "running"})

    def artefact_file(self, artefact_id, kind):
        row = db.get_artefact(artefact_id)
        if not row:
            self.send_json(404, {"error": "artefact not found"})
            return
        names = {
            "preview": ("preview", 32 * 1024 * 1024, None),
            "content": ("content", 64 * 1024 * 1024, "application/octet-stream"),
            "hex": ("hex.txt", 1024 * 1024, "text/plain; charset=utf-8"),
            "text": ("preview.txt", 1024 * 1024, "text/plain; charset=utf-8"),
            "view": ("view.json", 64 * 1024, "application/json; charset=utf-8"),
        }
        if kind not in names:
            self.send_json(404, {"error": "not found"})
            return
        filename, limit, mime = names[kind]
        try:
            data, path = read_work_file(row, filename, limit)
        except FileNotFoundError:
            if kind == "preview":
                try:
                    data, path = read_work_file(row, "content", limit)
                except (FileNotFoundError, ValueError) as exc:
                    self.send_json(404, {"error": str(exc)})
                    return
            else:
                self.send_json(404, {"error": "preview is not available"})
                return
        except ValueError as exc:
            self.send_json(400, {"error": str(exc)})
            return
        if mime is None:
            mime = sniff_mime(data, row.get("name") or path)
        self.send_bytes(200, data, mime)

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
        if not inside(path, root) or not os.path.isfile(path):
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
        self.send_bytes(200, data, kind)

    def send_json(self, code, payload):
        data = json.dumps(payload, default=str).encode("utf-8")
        self.send_bytes(code, data, "application/json; charset=utf-8")

    def send_bytes(self, code, data, mime):
        self.send_response(code)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)


def sniff_mime(data, name):
    lower = (name or "").lower()
    if data.startswith(b"\xff\xd8\xff") or lower.endswith(".jpg") or lower.endswith(".jpeg"):
        return "image/jpeg"
    if data.startswith(b"\x89PNG\r\n\x1a\n") or lower.endswith(".png"):
        return "image/png"
    if data.startswith(b"ID3") or lower.endswith(".mp3"):
        return "audio/mpeg"
    return "application/octet-stream"


def main():
    host = os.environ.get("FV_HTTP_HOST", "127.0.0.1")
    port = int(os.environ.get("FV_HTTP_PORT", "8080"))
    os.makedirs(work_root(), exist_ok=True)
    try:
        if ui_mode() == "view":
            prepare_view_case()
        else:
            ensure_case()
    except Exception as exc:
        sys.stderr.write("case catalogue: %s\n" % exc)
    httpd = ThreadingHTTPServer((host, port), Handler)
    sys.stderr.write("listening on http://%s:%s\n" % (host, port))
    httpd.serve_forever()
