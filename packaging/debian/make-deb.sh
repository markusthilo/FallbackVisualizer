#!/bin/bash
# Build a .deb for Debian and Ubuntu (apt install ./dist/*.deb).
#
#   ./make-bin.sh --deb
#   ./packaging/debian/make-deb.sh
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUTDIR="${OUTDIR:-$ROOT/dist}"
SKIP_BUILD=0

usage() {
	cat <<EOF
Build a Debian package for FallbackVisualizer.

  $0
  $0 --skip-build   reuse the existing host build from ./make-bin.sh

The package installs the launchers, man pages, and container sources.
Runtime needs Podman, Python 3, and curl. FallbackMounter is recommended
for image export. dislocker is recommended for BitLocker partitions.
Building the host modules needs a C compiler, Rust, SQLite headers, and
zlib headers. The first start builds the container image if it is
missing.

Environment:
  OUTDIR   default: $ROOT/dist
EOF
}

for arg in "$@"; do
	case "$arg" in
	-h|--help)
		usage
		exit 0
		;;
	--skip-build)
		SKIP_BUILD=1
		;;
	*)
		echo "Unknown argument: $arg" >&2
		usage >&2
		exit 1
		;;
	esac
done

if ! command -v dpkg-deb >/dev/null; then
	echo "dpkg-deb not found (install dpkg)" >&2
	exit 1
fi

cd "$ROOT"

if [ "$SKIP_BUILD" -eq 0 ]; then
	./make-bin.sh
fi

upstream=$(tr -d '[:space:]' < VERSION)
if [ -z "$upstream" ]; then
	echo "Could not read VERSION" >&2
	exit 1
fi
if [[ "$upstream" == *_* ]]; then
	rest=${upstream#*_}
	rest=${rest//-/.}
	DEBVER="${upstream%%_*}+${rest}-1"
else
	DEBVER="${upstream}-1"
fi
ARCH=all
PKGNAME=fallbackvisualizer
DEBFILE="$OUTDIR/${PKGNAME}_${DEBVER}_${ARCH}.deb"

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
DEST="$STAGE/root"
mkdir -p "$DEST"

DESTDIR="$DEST" PREFIX=/usr ./install-linux.sh >/dev/null

doc="$DEST/usr/share/doc/$PKGNAME"
mkdir -p "$doc"
install -m 644 LICENSE "$doc/copyright"
install -m 644 DISCLAIMER "$doc/DISCLAIMER"
cat > "$doc/changelog.Debian" <<EOF
$PKGNAME ($DEBVER) stable; urgency=low

  * Local package built with packaging/debian/make-deb.sh.

 -- Markus Thilo <markus.thilo@proton.me>  $(date -u -R)
EOF
gzip -9n "$doc/changelog.Debian"

SIZE=$(du -sk "$DEST" | awk '{print $1}')

mkdir -p "$DEST/DEBIAN"
cat > "$DEST/DEBIAN/control" <<EOF
Package: $PKGNAME
Version: $DEBVER
Section: utils
Priority: optional
Architecture: $ARCH
Maintainer: Markus Thilo <markus.thilo@proton.me>
Homepage: https://github.com/markusthilo/FallbackVisualizer
Installed-Size: $SIZE
Depends: podman, python3, curl, bash, coreutils
Recommends: sudo, fallbackmounter
Suggests: dislocker
Description: Web review tool for forensic images
 FallbackVisualizer processes EWF/E01 images into a case folder and
 reviews that case in a browser. Several clients can use the same
 server at once. fallbackproc creates and fills a case. fallbackvis
 opens a processed case. Both commands start one Podman container.
 Image export uses FallbackMounter when that program is installed.
 BitLocker partitions can be exported when dislocker is installed.
EOF
chmod 644 "$DEST/DEBIAN/control"

mkdir -p "$OUTDIR"
dpkg-deb --root-owner-group --build "$DEST" "$DEBFILE"
echo "Built $DEBFILE"
echo "Install with: sudo apt install $DEBFILE"
