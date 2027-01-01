#!/bin/bash
# Install FallbackVisualizer on a Linux host (Arch or Debian).
# Launchers go in $PREFIX/bin, man pages in $PREFIX/share/man,
# and the container sources in $PREFIX/share/fallbackvisualizer.
set -euo pipefail

cd "$(dirname "$0")"

PREFIX="${PREFIX:-/usr}"
DESTDIR="${DESTDIR:-}"
ROOT="${DESTDIR}${PREFIX}"
BIN="$ROOT/bin"
MAN1="$ROOT/share/man/man1"
SHARE="$ROOT/share/fallbackvisualizer"

for need in \
	fallbackproc \
	fallbackvis \
	scripts/fallback-common.sh \
	scripts/entrypoint.sh \
	scripts/gpu-check.sh \
	Containerfile \
	Makefile \
	VERSION \
	LICENSE \
	DISCLAIMER \
	man/man1/fallbackproc.1 \
	man/man1/fallbackvis.1 \
	icons/appicon.png \
	sql/schema.sql \
	vendor/fallbackmounter/Makefile \
	vendor/fallbackmounter/src/main.c \
	vendor/fallbackmounter/share/pronom-binary-signature.xml
do
	if [ ! -e "$need" ]; then
		echo "Missing ./$need" >&2
		exit 1
	fi
done

copy_tree() {
	local src=$1
	local dest=$2
	local path rel
	install -d "$dest"
	while IFS= read -r -d '' path; do
		rel=${path#"$src"/}
		case $rel in
			*.o|fallbackmounter) continue ;;
		esac
		if [ -d "$path" ]; then
			install -d "$dest/$rel"
		elif [ -f "$path" ]; then
			install -d "$dest/$(dirname "$rel")"
			if [ -x "$path" ]; then
				install -m 755 "$path" "$dest/$rel"
			else
				install -m 644 "$path" "$dest/$rel"
			fi
		fi
	done < <(find "$src" -mindepth 1 \( -name '__pycache__' -o -name '*.pyc' \) -prune -o -print0)
}

install -d "$BIN" "$MAN1" "$SHARE"
install -m 755 fallbackproc "$BIN/fallbackproc"
install -m 755 fallbackvis "$BIN/fallbackvis"
install -m 755 fallbackproc "$SHARE/fallbackproc"
install -m 755 fallbackvis "$SHARE/fallbackvis"
install -m 644 man/man1/fallbackproc.1 "$MAN1/fallbackproc.1"
install -m 644 man/man1/fallbackvis.1 "$MAN1/fallbackvis.1"
gzip -9nf "$MAN1/fallbackproc.1" "$MAN1/fallbackvis.1"

install -m 644 Containerfile Makefile VERSION LICENSE DISCLAIMER "$SHARE/"
install -m 644 icons/appicon.png "$SHARE/appicon.png"
install -d "$SHARE/icons"
install -m 644 icons/appicon.png "$SHARE/icons/appicon.png"
copy_tree src "$SHARE/src"
copy_tree web "$SHARE/web"
copy_tree sql "$SHARE/sql"
copy_tree scripts "$SHARE/scripts"
copy_tree man "$SHARE/man"
copy_tree vendor "$SHARE/vendor"
install -m 644 scripts/fallback-common.sh "$SHARE/fallback-common.sh"
install -m 644 LICENSE "$SHARE/LICENSE"
install -m 644 DISCLAIMER "$SHARE/DISCLAIMER"

echo "Installed FallbackVisualizer to ${PREFIX}"
echo "  commands: fallbackproc fallbackvis"
echo "  man:      man fallbackproc   (also fallbackvis)"
echo "  share:    ${PREFIX}/share/fallbackvisualizer"
