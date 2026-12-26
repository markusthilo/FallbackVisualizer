#!/bin/sh
# Run every artefact module against a FallbackMounter export.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
if [ "${1:-}" ]; then
    EXPORT=$1
elif [ -d /tmp/fm-export-test ]; then
    EXPORT=/tmp/fm-export-test
else
    EXPORT=/home/neo/Public/FallbackMounter/test/exported
fi
MOD="$ROOT/build/modules"
WORK=$(mktemp -d)

cleanup() {
    rm -rf "$WORK"
}
trap cleanup EXIT

if ! python3 - "$EXPORT" <<'PY'
import os, sys
root = sys.argv[1]
try:
    names = os.listdir(root)
except OSError:
    sys.exit(1)
for name in names:
    path = os.path.join(root, name)
    if os.path.isdir(path) and (name.startswith("meta-") or "_meta_" in name or name.startswith("span_meta_")):
        sys.exit(0)
sys.exit(1)
PY
then
    echo "sample export not found at $EXPORT" >&2
    exit 1
fi

check() {
    name=$1
    shift
    bin="$MOD/fv-mod-$name"
    out=$("$bin" --export "$EXPORT" --work "$WORK")
    n=$(printf '%s\n' "$out" | grep -c '^{' || true)
    if [ "$n" -lt 1 ] && [ "$name" != "symbolic-link" ] && [ "$name" != "read-error" ] && [ "$name" != "unhashed-file" ] && [ "$name" != "hash-duplicate" ] && [ "$name" != "text-file" ] && [ "$name" != "keyword-hit" ] && [ "$name" != "extension-mismatch" ] && [ "$name" != "interesting-file" ] && [ "$name" != "hash-hit" ] && [ "$name" != "phone-hit" ] && [ "$name" != "card-hit" ] && [ "$name" != "iban-hit" ] && [ "$name" != "mac-hit" ] && [ "$name" != "entropy-high" ] && [ "$name" != "executable-file" ]; then
        echo "fv-mod-$name: expected at least one artefact, got $n" >&2
        printf '%s\n' "$out" >&2
        exit 1
    fi
    for pat in "$@"; do
        if ! printf '%s\n' "$out" | grep -F -q -- "$pat"; then
            echo "fv-mod-$name: missing [$pat]" >&2
            printf '%s\n' "$out" >&2
            exit 1
        fi
    done
    info=$("$bin" --info)
    if ! printf '%s\n' "$info" | grep -F -q "\"artefact_type\":\"$name\""; then
        echo "fv-mod-$name: --info did not name the artefact type" >&2
        exit 1
    fi
    if [ "$n" -gt 0 ]; then
        first=$(find "$WORK/$name" -mindepth 1 -maxdepth 1 -type d | head -n 1)
        if [ -z "$first" ] || [ ! -f "$first/artefact.json" ] || [ ! -f "$first/view.json" ] || [ ! -f "$first/hex.txt" ]; then
            echo "fv-mod-$name: work folder is missing visualisation files" >&2
            exit 1
        fi
    fi
    echo "ok fv-mod-$name ($n)"
}

check file-record '"artefact_type":"file-record"'
check directory '"artefact_type":"directory"'
check symbolic-link
check volume '"artefact_type":"volume"'
check ntfs-system-file '"role":"Master File Table"'
check nomedia-marker '.nomedia'
check jpeg-image '"artefact_type":"jpeg-image"'
check png-image '"artefact_type":"png-image"'
check exif '"artefact_type":"exif"'
check thumbnail-cache '"cache":"android-thumbnails"'
check mpeg-audio '"artefact_type":"mpeg-audio"'
check pronom-carve '"puid":'
check unhashed-file
check read-error
check text-file
check hash-duplicate
check keyword-hit
check extension-mismatch
check interesting-file
check hash-hit
check phone-hit
check card-hit
check iban-hit
check mac-hit
check entropy-high
check executable-file
check sha256-file '"artefact_type":"sha256-file"'

echo "all modules matched the sample export"
