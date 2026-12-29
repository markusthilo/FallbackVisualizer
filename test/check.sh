#!/bin/sh
# Run every artefact module against a generated export and compare what it reports.
#
#   test/check.sh            build the synthetic export and check every module
#   FV_SAMPLES=DIR           also check the Windows decoders against real sample files in DIR
#
# The synthetic evidence comes from test/fixtures.py. Registry hives, event logs
# and prefetch files cannot be made up faithfully, so those decoders are checked
# only when FV_SAMPLES names a directory with such files (the test data of the
# plaso project is laid out the way this script expects).
set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
MOD="$ROOT/build/modules"
TMP=$(mktemp -d)
EXPORT="$TMP/export"
WORK="$TMP/work"

cleanup() {
    rm -rf "$TMP"
}
trap cleanup EXIT

python3 "$ROOT/test/fixtures.py" "$TMP/source" >/dev/null
python3 "$ROOT/test/mkexport.py" "$TMP/source" "$EXPORT" --fstype ntfs >/dev/null
mkdir -p "$TMP/carved"
cp "$ROOT/test/assets/base.jpg" "$TMP/carved/00004096.jpg"
python3 "$ROOT/test/mkexport.py" "$TMP/carved" "$EXPORT" --volume p1_carved --puid fmt/43 >/dev/null

failed=0

# check EXPORT NAME MINIMUM [PATTERN...]
check() {
    export_dir=$1
    name=$2
    min=$3
    shift 3
    bin="$MOD/fv-mod-$name"
    work="$WORK/$(basename "$export_dir")"
    if ! "$bin" --export "$export_dir" --work "$work" >"$TMP/out" 2>"$TMP/stderr"; then
        echo "FAIL fv-mod-$name: exit status not zero" >&2
        cat "$TMP/stderr" >&2
        failed=1
        return
    fi
    n=$(grep -c '^{' "$TMP/out" || true)
    if [ "$n" -lt "$min" ]; then
        echo "FAIL fv-mod-$name: expected at least $min artefacts, got $n" >&2
        failed=1
        return
    fi
    for pat in "$@"; do
        if ! grep -F -q -- "$pat" "$TMP/out"; then
            echo "FAIL fv-mod-$name: missing [$pat]" >&2
            failed=1
            return
        fi
    done
    if ! python3 -c '
import json, sys
for line in open(sys.argv[1], encoding="utf-8"):
    if line.strip():
        json.loads(line)
' "$TMP/out" 2>/dev/null; then
        echo "FAIL fv-mod-$name: a hit is not valid JSON" >&2
        failed=1
        return
    fi
    info=$("$bin" --info)
    if ! printf '%s\n' "$info" | grep -F -q "\"artefact_type\":\"$name\""; then
        echo "FAIL fv-mod-$name: --info did not name the artefact type" >&2
        failed=1
        return
    fi
    if [ "$n" -gt 0 ]; then
        first="$work/$name/000001"
        if [ ! -f "$first/artefact.json" ] || [ ! -f "$first/view.json" ]; then
            echo "FAIL fv-mod-$name: work folder is missing visualisation files" >&2
            failed=1
            return
        fi
        # Every file that view.json names must be there.
        if ! python3 - "$first" <<'PY'
import json, os, sys
folder = sys.argv[1]
view = json.load(open(os.path.join(folder, "view.json")))
for key in ("content", "preview", "hex", "table", "text"):
    name = view.get(key)
    if name and not os.path.lexists(os.path.join(folder, name)):
        sys.exit("%s names %s, which is missing" % (folder, name))
if view.get("table"):
    json.load(open(os.path.join(folder, view["table"])))
PY
        then
            echo "FAIL fv-mod-$name: view.json names a missing file" >&2
            failed=1
            return
        fi
    fi
    echo "ok fv-mod-$name ($n)"
}

fx() {
    check "$EXPORT" "$@"
}

# Files and file systems
fx file-record 59 '"artefact_type":"file-record"'
fx directory 40 '"artefact_type":"directory"'
fx symbolic-link 0
fx volume 1 '"artefact_type":"volume"'
fx ntfs-system-file 1 '"role":"Master File Table"'
fx nomedia-marker 1 '.nomedia'
fx pronom-carve 1 '"puid":"fmt/43"'
fx unhashed-file 0
fx read-error 0
fx sha256-file 59 '"artefact_type":"sha256-file"'
fx hash-duplicate 2 'notes-copy.txt'
fx hash-hit 0

# Pictures, sound and video
fx jpeg-image 7 '"width":96'
fx png-image 1 '"width":48'
fx gif-image 1 '"frames":2' '"animated":true'
fx bmp-image 1 '"bits_per_pixel":24'
fx webp-image 1 '"width":96'
fx exif 5 '"make":"Examplephone"'
fx gps-location 5 '"latitude":52.516300' '"longitude":13.377700' '"latitude":-22.951900' '"longitude":-9.216000' \
    '"gps_time":"2024-03-09T14:20:00Z"'
fx video-file 1 '"container":"MP4"' '"seconds":2.00' '"video_codec":"avc1"' '"latitude":48.858400' \
    '"recorded":"2024-03-09T14:21:00Z"'
fx thumbnail-cache 1 '"cache":"android-thumbnails"'
fx mpeg-audio 1 '"artefact_type":"mpeg-audio"'

# Browsers
fx chromium-history 11 'Route Berlin to Paris' '"transition":"typed"' '"visited":"2024-03-01T09:05:00Z"' \
    '"referrer":"https://www.example.org/"'
fx chromium-download 2 'ledger.zip' '"state":"complete"' 'https://cdn.example.org/eraser-setup.exe'
fx chromium-search 2 '"term":"how to wipe a disk"'
fx chromium-login 2 '"username":"alice_m"' '"password_bytes":43'
fx chromium-autofill 3 '"value":"DE89370400440532013000"'
fx chromium-bookmark 2 'Lisbon flights' 'Travel'
fx browser-cookie 3 '"host":".example.org"' '"browser":"firefox"'
fx firefox-history 4 'Selling hardware wallet - Forum' '"transition":"typed"'
fx firefox-bookmark 1 'Hardware wallet thread'
fx firefox-download 0
fx firefox-form 2 'hardware wallet resale'
fx safari-history 3 'Your booking' '"referrer":"https://weather.example.org/lisbon"'

# Phones and chats
fx android-sms 7 '"from":"+4917098765432"' '"to":"(this device)"' 'Bring the ledger.' '"direction":"sent"'
fx android-call 5 '"direction":"missed"' '"seconds":411'
fx android-contact 4 '"contact":"Carol Nowak"' '"kind":"e-mail"'
fx ios-sms 3 'Call me when you land.' '"service":"iMessage"'
fx ios-call 2 '"direction":"outgoing"' '"number":"+4917098765432"'
fx whatsapp-message 7 'Second transfer tonight' '"latitude":38.6916' '"from":"4917098765432@s.whatsapp.net"'
fx skype-message 3 '"from":"dave_trader"' '"to":"alice.meyer"' 'Received.'
fx skype-call 1 '"seconds":340'
fx skype-transfer 1 '"file_name":"addresses.txt"' '"direction":"sent"'
fx windows-activity 2 'Microsoft.Office.EXCEL' 'ledger.xlsx'
fx sqlite-database 16 '"tables":'
fx vcard-contact 3 '"name":"Bob Keller"' 'Carolée Nowak' '"messaging":"dave_trader"'

# Documents and mail
fx zip-archive 5 '"container":"Word document"' '"container":"OpenDocument"' '"encrypted_members":2'
fx office-document 3 '"last_saved_by":"Bob Keller"' '"format":"Excel (xlsx)"' '"application":"LibreOffice/7.6"'
fx pdf-document 2 '"title":"Invoice 1042"' '"created":"2024-03-05T11:30:00+01:00"' '"encrypted":true' '"pages":1'
fx html-document 1 '"saved_from":"https://hotel.example.org/booking/88231"' '"scripts":1'
fx email-message 5 '"subject":"Reiseplan Lissabon – Flüge"' '"from":"carol.nowak@example.com"' \
    '"to":"bob.keller@example.net, dave.trader@example.net"' '"attachments":1' '"sent":"2024-03-09T09:15:00Z"'
fx torrent-file 1 '"files":3' '"content_bytes":493618' \
    "\"info_hash\":\"$(python3 -c "import sys; sys.path.insert(0, '$ROOT/test'); import fixtures; print(fixtures.torrent()[1])")\""
fx text-file 5

# Windows
fx windows-shortcut 1 '"volume_serial":"5AB1-C0DE"' 'Quarterly plan.docx'
fx recycle-bin 1 'ledger-old.xlsx' '"deleted":"2024-03-05T10:06:40Z"'

# Analysis
fx keyword-hit 0
fx phone-hit 2
fx card-hit 2
fx iban-hit 2 'DE89370400440532013000'
fx mac-hit 2
fx crypto-wallet-hit 11 '"currency":"Monero"' '"currency":"Ethereum"' '"wallet_kind":"segwit address"' \
    '"currency":"XRP"' '"currency":"TRON"' '"wallet_kind":"private key"'
fx encrypted-file 7 '"encrypted_format":"LUKS volume"' '"encrypted_format":"ZIP archive"' \
    '"encrypted_format":"PDF document"' 'cipher aes256-ctr' 'cipher AES-256' '"encrypted_format":"KeePass database"'
fx filled-file 2 '"fill_byte":"0x00"' '"fill_byte":"0xFF"'
fx extension-mismatch 2 '"detected":"jpeg"' '"detected":"windows-program"'
fx interesting-file 0
fx entropy-high 0
fx executable-file 1

# A value that must not be reported: the address with a wrong checksum, and the backup without a cipher.
if "$MOD/fv-mod-crypto-wallet-hit" --export "$EXPORT" 2>/dev/null | grep -F -c '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb' >/dev/null; then
    echo "FAIL fv-mod-crypto-wallet-hit: reported an address whose checksum is wrong" >&2
    failed=1
fi
if "$MOD/fv-mod-encrypted-file" --export "$EXPORT" 2>/dev/null | grep -F -c 'phone-plain.ab' >/dev/null; then
    echo "FAIL fv-mod-encrypted-file: reported a backup that is not encrypted" >&2
    failed=1
fi

# Every module that was built must have been checked above or be checked below.
for bin in "$MOD"/fv-mod-*; do
    name=${bin##*/fv-mod-}
    if ! grep -q -E "^ *(fx|sx) $name( |\$)" "$0"; then
        echo "FAIL fv-mod-$name: no check in test/check.sh" >&2
        failed=1
    fi
done

SAMPLES=${FV_SAMPLES:-}
if [ -n "$SAMPLES" ] && [ -d "$SAMPLES" ]; then
    python3 "$ROOT/test/mkexport.py" "$SAMPLES" "$TMP/samples" --fstype ntfs >/dev/null
    sx() {
        check "$TMP/samples" "$@"
    }
    sx prefetch 8 '"run_count":'
    sx jump-list 7
    sx registry-hive 4 '"hive":'
    sx registry-os-info 1
    sx registry-user-account 1 '"rid":500'
    sx registry-usb-device 1
    sx registry-autorun 1
    sx registry-service 10
    sx registry-installed-program 1
    sx registry-network 1
    sx registry-userassist 10
    sx registry-recent-document 1
    sx registry-typed-entry 1
    sx registry-mounted-device 1
    sx registry-program-run 0
    sx event-log 1 '"records":'
    sx event-record 5000 '"event_id":7036'
else
    echo "skipped the registry, event log, prefetch and jump list decoders: set FV_SAMPLES to a directory with such files"
fi

if [ "$failed" -ne 0 ]; then
    echo "some modules did not match" >&2
    exit 1
fi
echo "all modules matched"
