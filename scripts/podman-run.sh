#!/bin/sh
# Build the image if needed, then serve the UI. Evidence may be an image file or an export.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
EVIDENCE=${1:-/tmp/fm-export-test}
IMAGE=${IMAGE:-fallbackvisualizer}
MOUNTER=${FV_MOUNTER:-/usr/bin/fallbackmounter}

if ! podman image exists "$IMAGE"; then
    podman build -t "$IMAGE" -f "$ROOT/Containerfile" "$ROOT"
fi

set -- --rm --name fallbackvisualizer --privileged \
    -p 8080:8080 \
    -v /dev:/dev \
    -v "$EVIDENCE":/evidence:ro \
    -v fallbackvisualizer-work:/work \
    -v fallbackvisualizer-pg:/var/lib/fallbackvisualizer/pgdata

if [ -x "$MOUNTER" ]; then
    set -- "$@" -v "$MOUNTER":/usr/bin/fallbackmounter:ro
fi

exec podman run "$@" "$IMAGE"
