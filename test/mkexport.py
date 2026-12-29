#!/usr/bin/env python3
"""Lay a directory tree out the way a FallbackMounter export is laid out.

    mkexport.py SOURCE DEST [--fstype ext4] [--volume p1] [--puid fmt/43]

DEST receives <md5>_content_<volume>/ with a copy of every file and
<md5>_meta_<volume>/ with one JSON description per file. It is a test aid:
the modules can then be run against known files without an image.
"""

import argparse
import hashlib
import json
import os
import shutil
import stat
import sys


def describe(path, rel, volume, fstype, puid=None):
    st = os.lstat(path)
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            md5.update(chunk)
            sha1.update(chunk)
    filesystem = {"fstype": fstype}
    if fstype == "ntfs":
        filesystem["creation_time"] = int(st.st_mtime)
    record = {
        "volume": volume,
        "path": "/" + rel,
        "name": os.path.basename(rel),
        "type": "file",
        "mode": "0100644",
        "permissions": "rw-r--r--",
        "uid": 0,
        "gid": 0,
        "size": st.st_size,
        "nlink": 1,
        "inode": st.st_ino,
        "atime": int(st.st_atime),
        "mtime": int(st.st_mtime),
        "ctime": int(st.st_ctime),
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "filesystem": filesystem,
    }
    if puid:
        record.update({"puid": puid, "format_name": "carved test range", "offset": 4096, "length": st.st_size,
                       "pronom": "test"})
    return record


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("source")
    ap.add_argument("dest")
    ap.add_argument("--fstype", default="ext4")
    ap.add_argument("--volume", default="p1")
    ap.add_argument("--puid", help="mark every file as a carved range with this PRONOM identifier")
    args = ap.parse_args()

    source = os.path.abspath(args.source)
    if not os.path.isdir(source):
        sys.exit("not a directory: " + source)
    image = hashlib.md5(os.path.abspath(args.dest).encode()).hexdigest()
    content_root = os.path.join(args.dest, "%s_content_%s" % (image, args.volume))
    meta_root = os.path.join(args.dest, "%s_meta_%s" % (image, args.volume))
    for root in (content_root, meta_root):
        shutil.rmtree(root, ignore_errors=True)
        os.makedirs(root)

    count = 0
    for folder, dirs, files in os.walk(source):
        dirs.sort()
        rel_dir = os.path.relpath(folder, source)
        rel_dir = "" if rel_dir == "." else rel_dir
        os.makedirs(os.path.join(content_root, rel_dir), exist_ok=True)
        os.makedirs(os.path.join(meta_root, rel_dir), exist_ok=True)
        for name in sorted(files):
            path = os.path.join(folder, name)
            if not stat.S_ISREG(os.lstat(path).st_mode):
                continue
            rel = os.path.join(rel_dir, name) if rel_dir else name
            shutil.copy2(path, os.path.join(content_root, rel))
            with open(os.path.join(meta_root, rel), "w") as fh:
                json.dump(describe(path, rel, args.volume, args.fstype, args.puid), fh)
            count += 1
    print("%d files in %s" % (count, args.dest))


if __name__ == "__main__":
    main()
