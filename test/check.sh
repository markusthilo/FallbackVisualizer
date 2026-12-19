#!/bin/sh
# Run every artefact module against the FallbackMounter sample export.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
EXPORT=${1:-/home/neo/Public/FallbackMounter/test/exported}
MOD="$ROOT/build/modules"

if [ ! -d "$EXPORT/meta-p2" ]; then
    echo "sample export not found at $EXPORT" >&2
    exit 1
fi

check() {
    name=$1
    want=$2
    shift 2
    bin="$MOD/fv-mod-$name"
    out=$("$bin" --export "$EXPORT")
    n=$(printf '%s\n' "$out" | grep -c '^{' || true)
    if [ "$n" -ne "$want" ]; then
        echo "fv-mod-$name: expected $want artefacts, got $n" >&2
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
    echo "ok fv-mod-$name ($n)"
}

check file-record 45 '"name":"Bridge.jpg"' '000001_200055.dm3'
check directory 4 '"source_path":"/Pictures","name":"Pictures"' \
    '"source_path":"/Ringtones","name":"Ringtones"' \
    '"source_path":"/$Extend","name":"$Extend"' \
    '"source_path":"/Pictures/.thumbnails","name":".thumbnails"'
check symbolic-link 0
check volume 3 '"volume":"p1","source_path":"/"' '"volume":"p2","source_path":"/"' \
    '"volume":"carved","source_path":"/"' '"file_count":10' '"file_count":28' '"file_count":7'
check ntfs-system-file 13 '"role":"Master File Table"' '"source_path":"/$MFT"' '"mft_records":'
check nomedia-marker 1 '"source_path":"/Pictures/.thumbnails/.nomedia"'
check jpeg-image 11 '"source_path":"/Pictures/Bridge.jpg"' '"source_path":"/Pictures/.thumbnails/1000000148.jpg"'
check png-image 2 '"width":48' '"width":256' '"name":"neo_48x48.png"'
check exif 2 '"make":"Xiaomi"' '"model":"Redmi Note 4"' 'ANT DAO TECHNOLOGY LIMITED' '"name":"Gecko.jpg"'
check thumbnail-cache 7 '"cache":"android-thumbnails"' '"source_path":"/Pictures/.thumbnails/.nomedia"'
check mpeg-audio 10 '"title":"Quake Theme"' '"artist":"Nine Inch Nails"' '"album":"Quake [Original Soundtrack]"'
check pronom-carve 7 '"puid":"fmt/1131"' 'Gatan Digital Micrograph'
check unhashed-file 3 '"hash_skipped":"no file contents"'
check read-error 3 '"error":"cannot copy file"'

mpeg=$("$MOD/fv-mod-mpeg-audio" --export "$EXPORT")
if printf '%s\n' "$mpeg" | grep -F -q '$LogFile'; then
    echo "mpeg-audio matched \$LogFile" >&2
    exit 1
fi

echo "all modules matched the sample export"
