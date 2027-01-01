"""HTTP server for the review UI. Several browsers can use one case at once."""

import csv
import io
import json
import os
import re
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
    raise ValueError("source is neither a disk image nor an image export")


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
    # The content entry is a link into the export. A link that leaves the case folder is not followed.
    if not inside(os.path.realpath(path), work_root()):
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
                        "gpu": os.environ.get("FV_GPU", "0") == "1",
                        "gpu_name": os.environ.get("FV_GPU_NAME", ""),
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
            if len(parts) == 4 and parts[:2] == ["api", "cases"] and parts[3] in ("histogram", "map", "graph") and method == "GET":
                case_id = int(parts[2])
                if not db.get_case(case_id):
                    self.send_json(404, {"error": "case not found"})
                    return
                flt = self.filter_query(query)
                if parts[3] == "histogram":
                    # The chart shows the whole span, so the time range of the filter does not narrow it.
                    flt["time_from"] = flt["time_to"] = None
                    self.send_json(200, db.histogram(case_id, flt))
                elif parts[3] == "map":
                    self.send_json(200, db.map_points(case_id, flt))
                else:
                    self.send_json(200, db.graph(case_id, flt))
                return
            if len(parts) == 4 and parts[:2] == ["api", "cases"] and parts[3] == "export.csv" and method == "GET":
                self.export_csv(int(parts[2]), query)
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
            if len(parts) == 4 and parts[:2] == ["api", "artefacts"] and parts[3] == "similar" and method == "GET":
                found = db.similar_artefacts(int(parts[2]))
                if found is None:
                    self.send_json(404, {"error": "artefact not found"})
                    return
                self.send_json(200, found)
                return
            if len(parts) == 4 and parts[:2] == ["api", "artefacts"] and parts[3] == "similar-image" and method == "GET":
                found = db.similar_images(int(parts[2]))
                if found is None:
                    self.send_json(404, {"error": "artefact not found"})
                    return
                self.send_json(200, found)
                return
            if len(parts) == 4 and parts[:2] == ["api", "artefacts"] and parts[3] == "content" and method == "GET":
                self.artefact_content(int(parts[2]), query)
                return
            if len(parts) == 4 and parts[:2] == ["api", "artefacts"] and parts[3] == "hexpage" and method == "GET":
                self.artefact_hex(int(parts[2]), query)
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

    def filter_query(self, query):
        """The artefact filter that a request names in its query string."""

        def one(name):
            values = query.get(name) or [""]
            return values[0].strip()

        def when(name):
            text = one(name)
            if not text:
                return None
            try:
                return int(text)
            except ValueError as exc:
                raise ValueError("%s must be a time in seconds" % name) from exc

        text = one("q")
        if len(text) > 200:
            raise ValueError("filter is too long")
        for name in ("party", "peer"):
            if len(one(name)) > 300:
                raise ValueError("%s is too long" % name)
        regex = one("regex") == "1"
        if regex and text:
            try:
                re.compile(text)
            except re.error as exc:
                raise ValueError("regular expression is not valid") from exc

        def size_of(name):
            raw = one(name)
            if not raw:
                return None
            try:
                value = int(raw)
            except ValueError as exc:
                raise ValueError("%s must be a size in bytes" % name) from exc
            if value < 0:
                raise ValueError("%s must be a size in bytes" % name)
            return value

        return {
            "main": one("main"),
            "sub": one("sub"),
            "type": one("type"),
            "query": text,
            "regex": regex,
            "partitions": self.partition_query(query),
            "tag": one("tag") or None,
            "path": one("path") or None,
            "time_from": when("from"),
            "time_to": when("to"),
            "party": one("party") or None,
            "peer": one("peer") or None,
            "located": one("located") == "1",
            "linked": one("linked") == "1",
            "size_min": size_of("size_min"),
            "size_max": size_of("size_max"),
            "carved": one("carved") == "1",
            "hide_duplicates": one("hide_duplicates") == "1",
            "hide_known": one("hide_known") == "1",
            "attr_key": one("attr_key") if re.fullmatch(r"[A-Za-z0-9_]{1,40}", one("attr_key") or "") else None,
            "attr_value": one("attr_value") or None,
            "group": one("group") if one("group") in ("artefact_type", "md5", "language", "dhash") else None,
        }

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
        limit = min(max(limit, 1), 400)
        self.send_json(200, db.list_artefacts(case_id, self.filter_query(query), offset, limit, one("sort") or "tree"))

    def export_csv(self, case_id, query):
        """The filtered artefacts as CSV, sent in pieces so a large case does not sit in memory.

        The length is not known in advance. The response ends when the connection closes.
        """
        case = db.get_case(case_id)
        if not case:
            self.send_json(404, {"error": "case not found"})
            return
        sort = (query.get("sort") or ["tree"])[0]
        rows = db.export_rows(case_id, self.filter_query(query), sort)
        keys = next(rows)
        fixed = ["id", "main_category", "sub_category", "artefact_type", "partition", "volume", "source_path",
                 "name", "size", "time_utc", "md5", "sha1", "sha256", "sha512"]
        self.send_response(200)
        self.send_header("Content-Type", "text/csv; charset=utf-8")
        self.send_header("Content-Disposition", 'attachment; filename="artefacts-case-%d.csv"' % case_id)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        buffer = io.StringIO()
        writer = csv.writer(buffer)

        def flush(force=False):
            if buffer.tell() < 65536 and not force:
                return
            data = buffer.getvalue().encode("utf-8")
            buffer.seek(0)
            buffer.truncate()
            if data:
                self.wfile.write(data)

        buffer.write("\ufeff")
        writer.writerow(fixed + keys)
        for row in rows:
            attrs = row.get("attributes") or {}
            stamp = ""
            if row.get("mtime") is not None:
                try:
                    stamp = time_text(row["mtime"])
                except (ValueError, OverflowError, OSError):
                    stamp = str(row["mtime"])
            line = [row.get("id"), row.get("main_category"), row.get("sub_category"), row.get("artefact_type"),
                    row.get("partition"), row.get("volume"), row.get("source_path"), row.get("name"),
                    row.get("size"), stamp, row.get("md5"), row.get("sha1"), row.get("sha256"), row.get("sha512")]
            for key in keys:
                value = attrs.get(key)
                if isinstance(value, (dict, list)):
                    value = json.dumps(value, ensure_ascii=False)
                line.append(value)
            writer.writerow([csv_cell(value) for value in line])
            flush()
        flush(True)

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
            "table": ("table.json", 16 * 1024 * 1024, "application/json; charset=utf-8"),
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

    def content_path(self, row):
        """The evidence file behind an artefact. It must lie inside the case folder."""
        work = row.get("work_path")
        if not work:
            raise FileNotFoundError("artefact has no work folder")
        path = os.path.realpath(os.path.join(work, "content"))
        if not inside(path, work_root()) or not os.path.isfile(path):
            raise FileNotFoundError("the file behind this artefact is not in the case folder")
        return path

    def artefact_content(self, artefact_id, query):
        """The file behind an artefact, whole or as the byte range the client asks for.

        Evidence is sent as a download unless the client asks for a form the browser
        can show and the leading bytes confirm that form. A web page from evidence is
        sent under a policy that forbids scripts, forms and every network request.
        """
        row = db.get_artefact(artefact_id)
        if not row:
            self.send_json(404, {"error": "artefact not found"})
            return
        try:
            path = self.content_path(row)
        except FileNotFoundError as exc:
            self.send_json(404, {"error": str(exc)})
            return
        size = os.path.getsize(path)
        want = (query.get("as") or [""])[0]
        with open(path, "rb") as handle:
            head = handle.read(64)
        mime = "application/octet-stream"
        extra = []
        name = re.sub(r'[^A-Za-z0-9._ -]', "_", row.get("name") or "artefact")[:120] or "artefact"
        if want == "inline":
            mime = inline_mime(head)
        elif want == "html":
            mime = "text/html; charset=utf-8"
            extra.append(("Content-Security-Policy",
                          "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; media-src 'none'; "
                          "form-action 'none'; base-uri 'none'"))
        if mime == "application/octet-stream":
            extra.append(("Content-Disposition", 'attachment; filename="%s"' % name))
        start, end = 0, size - 1
        code = 200
        header = self.headers.get("Range", "")
        match = re.fullmatch(r"bytes=(\d*)-(\d*)", header.strip())
        if match and size and (match.group(1) or match.group(2)):
            if match.group(1):
                start = int(match.group(1))
                if match.group(2):
                    end = min(int(match.group(2)), size - 1)
            else:
                start = max(0, size - int(match.group(2)))
            if start > end or start >= size:
                self.send_response(416)
                self.send_header("Content-Range", "bytes */%d" % size)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            code = 206
        length = end - start + 1 if size else 0
        self.send_response(code)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(length))
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if code == 206:
            self.send_header("Content-Range", "bytes %d-%d/%d" % (start, end, size))
        for key, value in extra:
            self.send_header(key, value)
        self.end_headers()
        with open(path, "rb") as handle:
            handle.seek(start)
            left = length
            while left > 0:
                chunk = handle.read(min(left, 256 * 1024))
                if not chunk:
                    break
                self.wfile.write(chunk)
                left -= len(chunk)

    def artefact_hex(self, artefact_id, query):
        """One page of the file behind an artefact, as hexadecimal digits."""
        row = db.get_artefact(artefact_id)
        if not row:
            self.send_json(404, {"error": "artefact not found"})
            return
        try:
            offset = max(0, int((query.get("offset") or ["0"])[0]))
            length = int((query.get("length") or ["4096"])[0])
        except ValueError as exc:
            raise ValueError("offset and length must be integers") from exc
        length = min(max(length, 16), 65536)
        try:
            path = self.content_path(row)
        except FileNotFoundError as exc:
            self.send_json(404, {"error": str(exc)})
            return
        size = os.path.getsize(path)
        with open(path, "rb") as handle:
            handle.seek(min(offset, size))
            data = handle.read(length)
        self.send_json(200, {"offset": offset, "size": size, "length": len(data), "hex": data.hex()})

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
            ".json": "application/json; charset=utf-8",
            ".svg": "image/svg+xml",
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
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)


def time_text(seconds):
    import datetime

    stamp = datetime.datetime.fromtimestamp(int(seconds), datetime.timezone.utc)
    return stamp.strftime("%Y-%m-%dT%H:%M:%SZ")


def csv_cell(value):
    """A cell that a spreadsheet will not run as a formula."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    text = str(value)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r") and not re.fullmatch(r"[+-]?\d+(\.\d+)?", text):
        return "'" + text
    return text


def inline_mime(head):
    """The type under which a browser may show a file, told from its leading bytes. Anything else downloads."""
    if head.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if head.startswith(b"RIFF") and head[8:12] == b"WEBP":
        return "image/webp"
    if head.startswith(b"BM"):
        return "image/bmp"
    if head.startswith(b"%PDF-"):
        return "application/pdf"
    if head[4:8] == b"ftyp":
        return "video/mp4"
    if head.startswith(b"\x1a\x45\xdf\xa3"):
        return "video/webm"
    if head.startswith(b"OggS"):
        return "audio/ogg"
    if head.startswith(b"RIFF") and head[8:12] == b"WAVE":
        return "audio/wav"
    if head.startswith(b"fLaC"):
        return "audio/flac"
    if head.startswith(b"ID3") or (len(head) > 1 and head[0] == 0xFF and head[1] & 0xE0 == 0xE0):
        return "audio/mpeg"
    return "application/octet-stream"


def sniff_mime(data, name):
    lower = (name or "").lower()
    if data.startswith(b"\xff\xd8\xff") or lower.endswith(".jpg") or lower.endswith(".jpeg"):
        return "image/jpeg"
    if data.startswith(b"\x89PNG\r\n\x1a\n") or lower.endswith(".png"):
        return "image/png"
    if data.startswith(b"ID3") or lower.endswith(".mp3"):
        return "audio/mpeg"
    kind = inline_mime(data[:64])
    if kind.startswith(("image/", "audio/")):
        return kind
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
        if ui_mode() == "view":
            raise
    httpd = ThreadingHTTPServer((host, port), Handler)
    sys.stderr.write("listening on http://%s:%s\n" % (host, port))
    httpd.serve_forever()
