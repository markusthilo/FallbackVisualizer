#!/bin/sh
# Build the image if needed, then serve the UI with the sample export mounted at /evidence.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
EXPORT=${1:-/home/neo/Public/FallbackMounter/test/exported}
IMAGE=${IMAGE:-fallbackvisualizer}

if ! podman image exists "$IMAGE"; then
    podman build -t "$IMAGE" -f "$ROOT/Containerfile" "$ROOT"
fi

exec podman run --rm --name fallbackvisualizer \
    -p 8080:8080 \
    -v "$EXPORT":/evidence:ro \
    -v fallbackvisualizer-pg:/var/lib/fallbackvisualizer/pgdata \
    "$IMAGE"
