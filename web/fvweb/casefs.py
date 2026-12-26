"""Case-folder files that let fallbackvis show a processed case on its own."""

import json
import os

from fvweb import process as processor


def fv_dir(work):
    path = os.path.realpath(work)
    os.makedirs(path, exist_ok=True)
    return path


def rel_work(work, path):
    if not path:
        return ""
    real_work = os.path.realpath(work)
    real_path = os.path.realpath(path) if os.path.exists(path) else os.path.normpath(path)
    try:
        rel = os.path.relpath(real_path, real_work)
    except ValueError:
        return path
    if rel.startswith(".."):
        return path
    return rel.replace(os.sep, "/")


def abs_work(work, rel):
    if not rel:
        return ""
    if os.path.isabs(rel):
        return rel
    return os.path.normpath(os.path.join(os.path.realpath(work), rel))


def read_json(path, fallback=None):
    return processor.read_json(path, fallback)


def write_json(path, payload):
    processor.write_json(path, payload)


def case_meta(work):
    work = os.path.realpath(work)
    meta = read_json(os.path.join(work, "case.json"), {}) or {}
    if not meta.get("name"):
        meta["name"] = os.environ.get("FV_CASE_NAME", "").strip() or os.path.basename(work) or "Case"
        if meta["name"] == "work":
            meta["name"] = os.environ.get("FV_CASE_NAME", "").strip() or "Case"
    return meta


def ensure_review_files(work):
    work = os.path.realpath(work)
    fv_dir(work)
    tags = review_path(work, "tags.json")
    bookmarks = review_path(work, "bookmarks.json")
    hashsets = review_path(work, "hashsets")
    if not os.path.isfile(tags):
        save_tags(work, [])
    if not os.path.isfile(bookmarks):
        save_bookmarks(work, [])
    os.makedirs(hashsets, exist_ok=True)
    return work


def prepared_partitions(work):
    found = []
    for item in processor.list_partitions(work):
        files_json = os.path.join(item["path"], "files.json")
        process_json = os.path.join(item["path"], "process.json")
        export_dir = os.path.join(item["path"], "export")
        if os.path.isfile(files_json) and os.path.isfile(process_json) and (
            processor.is_export(export_dir) or processor.is_export(item["path"])
        ):
            found.append(item)
    return found


def write_case_meta(work, updates):
    work = os.path.realpath(work)
    meta = case_meta(work)
    meta.update(updates)
    write_json(os.path.join(work, "case.json"), meta)
    write_json(os.path.join(work, "process.json"), meta)
    return meta


def _load_artefacts(folder):
    found = []
    if not os.path.isdir(folder):
        return found
    try:
        names = sorted(os.listdir(folder))
    except OSError:
        return found
    for name in names:
        path = os.path.join(folder, name, "artefact.json")
        data = read_json(path)
        if isinstance(data, dict):
            data["_work"] = name
            found.append(data)
    return found


def _ensure_dir(node, name, path):
    children = node.setdefault("children", [])
    for child in children:
        if child.get("kind") == "dir" and child.get("name") == name:
            return child
    child = {"name": name, "kind": "dir", "path": path, "children": []}
    children.append(child)
    return child


def _sort_tree(node):
    children = node.get("children") or []
    for child in children:
        if child.get("kind") == "dir":
            _sort_tree(child)
    children.sort(key=lambda item: (0 if item.get("kind") == "dir" else 1, (item.get("name") or "").lower()))
    node["children"] = children


def _insert(root, source_path, entry):
    path = source_path or "/"
    if not path.startswith("/"):
        path = "/" + path
    parts = [part for part in path.split("/") if part]
    if not parts:
        return
    node = root
    built = ""
    for part in parts[:-1]:
        built += "/" + part
        node = _ensure_dir(node, part, built)
    leaf = parts[-1]
    built += "/" + leaf
    if entry.get("kind") == "dir":
        _ensure_dir(node, leaf, built)
        return
    children = node.setdefault("children", [])
    for child in children:
        if child.get("kind") == "file" and child.get("name") == leaf and child.get("path") == built:
            child.update(entry)
            return
    item = dict(entry)
    item["name"] = leaf
    item["path"] = built
    item["kind"] = "file"
    children.append(item)


def build_partition_tree(part_dir, partition):
    root = {"name": "/", "kind": "dir", "path": "/", "children": []}
    files = 0
    for item in _load_artefacts(os.path.join(part_dir, "directory")):
        _insert(root, item.get("source_path") or item.get("name"), {"kind": "dir"})
    for item in _load_artefacts(os.path.join(part_dir, "file-record")):
        _insert(
            root,
            item.get("source_path") or item.get("name"),
            {
                "kind": "file",
                "size": item.get("size"),
                "md5": item.get("md5"),
                "sha1": item.get("sha1"),
                "mtime": item.get("mtime"),
                "volume": item.get("volume"),
                "work": "file-record/%s" % item.get("_work"),
                "partition": partition,
            },
        )
        files += 1
    _sort_tree(root)
    return {"partition": partition, "files": files, "root": root}


def write_partition_tree(part_dir, partition):
    tree = build_partition_tree(part_dir, partition)
    write_json(os.path.join(part_dir, "files.json"), tree)
    return tree


def write_case_tree(work):
    work = os.path.realpath(work)
    partitions = []
    for item in processor.list_partitions(work):
        tree = write_partition_tree(item["path"], item["id"])
        partitions.append(tree)
    payload = {"partitions": partitions}
    write_json(os.path.join(work, "tree.json"), payload)
    return payload


def load_case_tree(work, partitions=None):
    work = os.path.realpath(work)
    stored = read_json(os.path.join(work, "tree.json"))
    if not stored or not stored.get("partitions"):
        stored = write_case_tree(work)
    wanted = set(partitions or [])
    items = []
    for item in stored.get("partitions") or []:
        if wanted and item.get("partition") not in wanted:
            continue
        items.append(item)
    return {"partitions": items}


def listing_from_tree(tree, directory, partitions=None):
    directory = directory or "/"
    if not directory.startswith("/"):
        directory = "/" + directory
    folders = {}
    files = []
    wanted = set(partitions or [])
    for part in tree.get("partitions") or []:
        label = part.get("partition")
        if wanted and label not in wanted:
            continue
        node = part.get("root") or {}
        if directory == "/":
            folders[label] = folders.get(label, 0) + (part.get("files") or 0)
            continue
        prefix = "/" + label
        if directory == prefix:
            current = node
        elif directory.startswith(prefix + "/"):
            current = _walk(node, directory[len(prefix) :])
        else:
            continue
        if not current:
            continue
        for child in current.get("children") or []:
            if child.get("kind") == "dir":
                folders[child["name"]] = folders.get(child["name"], 0) + _count_files(child)
            else:
                files.append(
                    {
                        "name": child.get("name"),
                        "source_path": child.get("path"),
                        "size": child.get("size"),
                        "mtime": child.get("mtime"),
                        "partition": label,
                        "md5": child.get("md5"),
                        "work": child.get("work"),
                    }
                )
    return {
        "path": directory,
        "folders": [{"name": name, "count": folders[name]} for name in sorted(folders)],
        "files": files,
    }


def _walk(node, directory):
    parts = [part for part in (directory or "/").split("/") if part]
    current = node
    for part in parts:
        found = None
        for child in current.get("children") or []:
            if child.get("kind") == "dir" and child.get("name") == part:
                found = child
                break
        if not found:
            return None
        current = found
    return current


def _count_files(node):
    total = 0
    for child in node.get("children") or []:
        if child.get("kind") == "dir":
            total += _count_files(child)
        else:
            total += 1
    return total


def review_path(work, name):
    return os.path.join(fv_dir(work), name)


def load_review(work):
    tags = read_json(review_path(work, "tags.json"), {"tags": []}) or {"tags": []}
    bookmarks = read_json(review_path(work, "bookmarks.json"), {"bookmarks": []}) or {"bookmarks": []}
    if not isinstance(tags.get("tags"), list):
        tags = {"tags": []}
    if not isinstance(bookmarks.get("bookmarks"), list):
        bookmarks = {"bookmarks": []}
    return tags, bookmarks


def save_tags(work, tags):
    write_json(review_path(work, "tags.json"), {"tags": tags})


def save_bookmarks(work, bookmarks):
    write_json(review_path(work, "bookmarks.json"), {"bookmarks": bookmarks})
