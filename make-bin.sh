#!/bin/bash
# Build FallbackVisualizer host modules and the C processor.
#   ./make-bin.sh
#   ./make-bin.sh --deb    also build dist/*.deb (needs dpkg-deb)
set -euo pipefail

cd "$(dirname "$0")"

BUILD_DEB=0
usage() {
	cat <<EOF
Build FallbackVisualizer modules, fv-process, and the in-tree image exporter.
Needs gcc, make, SQLite, zlib, libjpeg, libpng, and Linux kernel headers.

  $0
  $0 --deb     then build a Debian package into dist/ (needs dpkg-deb)

Install on the host: sudo ./install-linux.sh
Arch AUR:            ./packaging/arch/push-aur.sh --dry-run
Debian only:         ./packaging/debian/make-deb.sh
EOF
}

for arg in "$@"; do
	case "$arg" in
	-h|--help)
		usage
		exit 0
		;;
	--deb|--package)
		BUILD_DEB=1
		;;
	*)
		echo "Unknown argument: $arg" >&2
		usage >&2
		exit 1
		;;
	esac
done

jobs=1
if command -v nproc >/dev/null 2>&1; then
	jobs=$(nproc)
fi

make -j"$jobs"

if [ "$BUILD_DEB" -eq 1 ]; then
	./packaging/debian/make-deb.sh --skip-build
fi
