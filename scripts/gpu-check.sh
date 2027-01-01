#!/bin/sh
# Return success when an NVIDIA GPU is present and usable in this environment.
set -eu

if [ ! -c /dev/nvidiactl ] || [ ! -c /dev/nvidia0 ]; then
    echo "fv-gpu-check: NVIDIA device nodes are not available" >&2
    exit 1
fi
if ! command -v nvidia-smi >/dev/null 2>&1; then
    echo "fv-gpu-check: nvidia-smi is missing" >&2
    exit 1
fi
if ! nvidia-smi -L >/dev/null 2>&1; then
    echo "fv-gpu-check: nvidia-smi cannot talk to the GPU" >&2
    exit 1
fi
if [ -x /usr/bin/fv-hash-gpu ]; then
    /usr/bin/fv-hash-gpu --probe
    exit $?
fi
if command -v fv-hash-gpu >/dev/null 2>&1; then
    fv-hash-gpu --probe
    exit $?
fi
nvidia-smi -L
