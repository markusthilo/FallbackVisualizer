"""Discover EWF images and Cellebrite UFDR reports, export each source, then run modules."""

import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone

EWF_HEAD = re.compile(r"\.(e01|ex01|s01)$", re.IGNORECASE)
EWF_SUFFIX = re.compile(r"\.(e\d{2}|ex\d{2}|s\d{2}|e01|ex01|s01)$", re.IGNORECASE)
UFDR_HEAD = re.compile(r"\.ufdr$", re.IGNORECASE)


def env_path(name, fallback):
    value = os.environ.get(name, "").strip()
    return value or fallback


def module_dir():
    env = os.environ.get("FV_MODULES")
    if env:
        return env
    here = os.path.dirname(os.path.abspath(__file__))
    built = os.path.normpath(os.path.join(here, "..", "..", "build", "modules"))
    if os.path.isdir(built):
        return built
    return "/usr/lib/fallbackvisualizer/modules"


def mounter_bin():
    env = os.environ.get("FV_MOUNTER", "").strip()
    if env:
        return env
    here = os.path.dirname(os.path.abspath(__file__))
    built = os.path.normpath(os.path.join(here, "..", "..", "build", "fv-export"))
    for cand in ("/usr/bin/fv-export", built):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return "fv-export"


def process_bin():
    env = os.environ.get("FV_PROCESS", "").strip()
    if env:
        return env
    here = os.path.dirname(os.path.abspath(__file__))
    built = os.path.normpath(os.path.join(here, "..", "..", "build", "fv-process"))
    if os.path.isfile(built) and os.access(built, os.X_OK):
        return built
    return "fv-process"


def image_roots():
    roots = []
    raw = os.environ.get("FV_IMAGE_ROOT", "").strip()
    if raw:
        for part in raw.split(":"):
            if not part or not os.path.isdir(part):
                continue
            real = os.path.realpath(part)
            children = []
            try:
                names = sorted(os.listdir(real))
            except OSError:
                names = []
            for name in names:
                path = os.path.join(real, name)
                if os.path.isdir(path) and not name.startswith("."):
                    children.append(os.path.realpath(path))
            if children and os.path.basename(real) == "images":
                roots.extend(children)
            else:
                roots.append(real)
    evidence = os.environ.get("FV_EVIDENCE_ROOT", "").strip()
    if evidence and os.path.isdir(evidence):
        real = os.path.realpath(evidence)
        if real not in roots:
            roots.append(real)
    if not roots and os.path.isdir("/images"):
        roots.extend(image_roots_from("/images"))
    return roots


def image_roots_from(root):
    found = []
    try:
        names = sorted(os.listdir(root))
    except OSError:
        return found
    for name in names:
        path = os.path.join(root, name)
        if os.path.isdir(path) and not name.startswith("."):
            found.append(os.path.realpath(path))
    return found or [os.path.realpath(root)]


def is_export(path):
    try:
        names = os.listdir(path)
    except OSError:
        return False
    for name in names:
        full = os.path.join(path, name)
        if not os.path.isdir(full):
            continue
        if name.startswith("meta-") or "_meta_" in name or name.startswith("span_meta_"):
            return True
    for name in names:
        if name.endswith("_info.json") or name in ("files.csv", "files.sqlite"):
            return True
    return False


def is_ewf_head(name):
    return bool(EWF_HEAD.search(name or ""))


def is_ufdr(path):
    name = os.path.basename(path)
    if os.path.isfile(path) and UFDR_HEAD.search(name or ""):
        return True
    return os.path.isdir(path) and os.path.isfile(os.path.join(path, "report.xml"))


def is_image(path):
    if is_ufdr(path):
        return True
    if not os.path.isfile(path):
        return False
    return is_ewf_head(os.path.basename(path)) or path.lower().endswith(
        (".dd", ".raw", ".img", ".iso", ".aff", ".vhd", ".vhdx", ".vmdk", ".qcow2", ".001")
    )


def image_stem(path):
    name = os.path.basename(path)
    if UFDR_HEAD.search(name or ""):
        return UFDR_HEAD.sub("", name) or name
    return EWF_SUFFIX.sub("", name) or name


def ufdr_bin():
    env = os.environ.get("FV_UFDR", "").strip()
    if env:
        return env
    here = os.path.dirname(os.path.abspath(__file__))
    built = os.path.normpath(os.path.join(here, "..", "..", "build", "fv-ufdr"))
    for cand in ("/usr/bin/fv-ufdr", built):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return "fv-ufdr"


def list_modules():
    root = module_dir()
    found = []
    try:
        names = sorted(os.listdir(root))
    except OSError as exc:
        raise RuntimeError("cannot open module directory %s: %s" % (root, exc)) from exc
    for name in names:
        if not name.startswith("fv-mod-"):
            continue
        path = os.path.join(root, name)
        if not os.path.isfile(path) or not os.access(path, os.X_OK):
            continue
        proc = subprocess.run([path, "--info"], capture_output=True, text=True, timeout=30, check=False)
        if proc.returncode != 0:
            raise RuntimeError("%s --info failed: %s" % (name, (proc.stderr or proc.stdout).strip()))
        info = json.loads(proc.stdout)
        info["binary"] = name
        info["path"] = path
        found.append(info)
    if not found:
        raise RuntimeError("no artefact modules found in %s" % root)
    found.sort(key=lambda item: (item.get("main_category", ""), item.get("sub_category", ""), item.get("artefact_type", "")))
    return found


def write_json(path, payload):
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
        handle.write("\n")
    os.replace(tmp, path)


def read_json(path, fallback=None):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, json.JSONDecodeError):
        return fallback


def write_status(work, payload):
    current = read_json(os.path.join(work, "case.json"), {}) or {}
    merged = dict(current)
    merged.update(payload)
    if current.get("name") and not payload.get("name"):
        merged["name"] = current["name"]
    write_json(os.path.join(work, "process.json"), merged)
    write_json(os.path.join(work, "case.json"), merged)


def _scan_ewf(folder, level, found):
    try:
        names = sorted(os.listdir(folder))
    except OSError:
        return
    for name in names:
        path = os.path.join(folder, name)
        if (os.path.isfile(path) and (is_ewf_head(name) or UFDR_HEAD.search(name or ""))) or is_ufdr(path):
            found.append(path)
        elif level < 2 and os.path.isdir(path) and not name.startswith("."):
            _scan_ewf(path, level + 1, found)


def discover_images():
    found = []
    seen = set()
    stems = {}
    for root in image_roots():
        batch = []
        _scan_ewf(root, 1, batch)
        for path in batch:
            real = os.path.realpath(path)
            if real in seen:
                continue
            seen.add(real)
            stem = image_stem(real)
            if stem in stems and stems[stem] != real:
                parent = os.path.basename(os.path.dirname(real))
                stem = "%s_%s" % (parent, stem)
            stems[stem] = real
            found.append(
                {
                    "path": real,
                    "name": os.path.basename(real),
                    "stem": stem,
                    "folder": root,
                    "size": os.path.getsize(real) if os.path.isfile(real) else 0,
                }
            )
    found.sort(key=lambda item: item["path"])
    return found


def probe_image(path):
    tool = ufdr_bin() if is_ufdr(path) else mounter_bin()
    proc = subprocess.run(
        [tool, "probe", "-j", path],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "probe failed").strip()
        raise RuntimeError(detail[-2000:])
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError("the image exporter probe did not return JSON") from exc
    volumes = []
    for item in data.get("volumes") or []:
        number = item.get("number")
        if number is None:
            continue
        volumes.append(
            {
                "id": "p%s" % number,
                "number": number,
                "label": item.get("label") or item.get("table") or "",
                "content": item.get("content") or "",
                "size": item.get("size"),
                "size_human": item.get("size_human") or "",
                "mount": bool(item.get("mount")),
                "table": item.get("table") or "",
            }
        )
    data["volumes"] = volumes
    return data


def run_export(image, export_dir, options=None):
    options = options or {}
    parent = os.path.dirname(export_dir)
    os.makedirs(parent, exist_ok=True)
    if os.path.isdir(export_dir):
        shutil.rmtree(export_dir)
    os.makedirs(export_dir, exist_ok=True)
    if is_ufdr(image):
        proc = subprocess.run(
            [ufdr_bin(), "export", image, export_dir],
            capture_output=True,
            text=True,
            timeout=6 * 3600,
            check=False,
        )
        detail = (proc.stderr or proc.stdout or "").strip()
        if not is_export(export_dir):
            raise RuntimeError(detail[-4000:] or "the UFDR reader did not write an export into %s" % export_dir)
        return export_dir
    cmd = [mounter_bin(), "export"]
    if options.get("no_carving"):
        cmd.append("--no-carving")
    if options.get("carving_only"):
        cmd.append("--carving-only")
    if options.get("jobs"):
        cmd.extend(["--jobs", str(int(options["jobs"]))])
    if options.get("depth") is not None:
        cmd.extend(["--depth", str(int(options["depth"]))])
    if options.get("maxhashsize"):
        cmd.extend(["--maxhashsize", str(options["maxhashsize"])])
    part = options.get("part")
    if part:
        cmd.extend(["-p", "%s,auto" % part])
    cmd.extend(["--csv", os.path.join(export_dir, "files.csv")])
    cmd.extend(["--sqlite", os.path.join(export_dir, "files.sqlite")])
    cmd.extend([image, export_dir])
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=6 * 3600, check=False)
    detail = (proc.stderr or proc.stdout or "").strip()
    if not is_export(export_dir):
        raise RuntimeError(detail[-4000:] or "the image exporter did not write an export into %s" % export_dir)
    if proc.returncode != 0:
        sys.stderr.write("image export finished with warnings: %s\n" % detail[-2000:])
    return export_dir


def run_modules(export_dir, work):
    modules = list_modules()
    results = []
    for mod in modules:
        artefact_type = mod["artefact_type"]
        module_work = os.path.join(work, artefact_type)
        if os.path.isdir(module_work):
            shutil.rmtree(module_work)
        proc = subprocess.run(
            [mod["path"], "--export", export_dir, "--work", work],
            capture_output=True,
            text=True,
            timeout=3600,
            check=False,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "module failed").strip()
            raise RuntimeError("%s failed: %s" % (mod["binary"], detail[-2000:]))
        count = 0
        if os.path.isdir(module_work):
            count = sum(1 for name in os.listdir(module_work) if os.path.isdir(os.path.join(module_work, name)))
        results.append(
            {
                "artefact_type": artefact_type,
                "binary": mod["binary"],
                "count": count,
                "main_category": mod.get("main_category"),
                "sub_category": mod.get("sub_category"),
            }
        )
    return results


def partition_id(stem, part):
    return "%s/%s" % (stem, part)


def list_partitions(work):
    work = os.path.realpath(work)
    found = []
    try:
        images = sorted(os.listdir(work))
    except OSError:
        return found
    for stem in images:
        image_dir = os.path.join(work, stem)
        if stem.startswith(".") or not os.path.isdir(image_dir):
            continue
        try:
            parts = sorted(os.listdir(image_dir))
        except OSError:
            continue
        for part in parts:
            path = os.path.join(image_dir, part)
            export_dir = os.path.join(path, "export")
            if not os.path.isdir(path) or not (is_export(export_dir) or is_export(path)):
                continue
            status = read_json(os.path.join(path, "process.json"), {}) or {}
            found.append(
                {
                    "id": partition_id(stem, part),
                    "image": stem,
                    "part": part,
                    "path": path,
                    "status": status.get("status") or "ready",
                    "artefacts": status.get("artefacts"),
                }
            )
    return found


def run_processor(args):
    proc = subprocess.run(
        [process_bin(), *args],
        capture_output=True,
        text=True,
        timeout=6 * 3600,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "fv-process failed").strip()
        raise RuntimeError(detail[-4000:])
    return proc.stdout


def process_case(work, request):
    work = os.path.realpath(work)
    os.makedirs(work, exist_ok=True)
    request_path = os.path.join(work, "request.json")
    write_json(request_path, request or {})
    write_status(
        work,
        {
            "status": "running",
            "started_at": datetime.now(timezone.utc).isoformat(),
            "work": work,
            "message": "processing with fv-process",
        },
    )
    try:
        run_processor(["--case", work, "--request", request_path])
        return read_json(os.path.join(work, "case.json"), {}) or {}
    except Exception as exc:
        write_status(
            work,
            {
                "status": "failed",
                "message": str(exc),
                "finished_at": datetime.now(timezone.utc).isoformat(),
            },
        )
        raise


def process(work, image=None, export_dir=None):
    work = os.path.realpath(work)
    os.makedirs(work, exist_ok=True)
    args = ["--work", work]
    if image:
        args.extend(["--image", os.path.realpath(image)])
    elif export_dir:
        args.extend(["--export", os.path.realpath(export_dir)])
    else:
        raise RuntimeError("need an image file or an image export")
    run_processor(args)
    return read_json(os.path.join(work, "case.json"), {"status": "ready"})


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    work = None
    image = None
    export_dir = None
    i = 0
    while i < len(argv):
        if argv[i] == "--work" and i + 1 < len(argv):
            work = argv[i + 1]
            i += 2
        elif argv[i] == "--image" and i + 1 < len(argv):
            image = argv[i + 1]
            i += 2
        elif argv[i] == "--export" and i + 1 < len(argv):
            export_dir = argv[i + 1]
            i += 2
        else:
            sys.stderr.write("usage: fv-process --work DIR (--image FILE | --export DIR)\n")
            return 2
    if not work or (not image and not export_dir):
        sys.stderr.write("usage: fv-process --work DIR (--image FILE | --export DIR)\n")
        return 2
    try:
        status = process(work, image=image, export_dir=export_dir)
    except Exception as exc:
        sys.stderr.write("%s\n" % exc)
        return 1
    json.dump(status, sys.stdout)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
