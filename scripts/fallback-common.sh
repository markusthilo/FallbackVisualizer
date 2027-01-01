# Shared Podman launch helpers for fallbackproc and fallbackvis.

die() {
    printf '%s: %s\n' "$PROG" "$1" >&2
    exit 1
}

script_root() {
    local i src dir base
    for ((i = ${#BASH_SOURCE[@]} - 1; i >= 0; i--)); do
        src=${BASH_SOURCE[$i]}
        [ -n "$src" ] || continue
        base=$(basename "$src")
        case $base in
            fallbackproc|fallbackvis) ;;
            *) continue ;;
        esac
        while [ -L "$src" ]; do
            dir=$(CDPATH= cd -- "$(dirname "$src")" && pwd)
            src=$(readlink "$src")
            [[ $src != /* ]] && src=$dir/$src
        done
        CDPATH= cd -- "$(dirname "$src")" && pwd
        return
    done
    src=${BASH_SOURCE[1]:-${BASH_SOURCE[0]}}
    while [ -L "$src" ]; do
        dir=$(CDPATH= cd -- "$(dirname "$src")" && pwd)
        src=$(readlink "$src")
        [[ $src != /* ]] && src=$dir/$src
    done
    CDPATH= cd -- "$(dirname "$src")" && pwd
}

project_root() {
    local root=$1
    local cand
    for cand in "$root" "$root/.." "$root/../share/fallbackvisualizer"; do
        if [ -f "$cand/Containerfile" ]; then
            CDPATH= cd -- "$cand" && pwd
            return
        fi
    done
    printf '%s' "$root"
}

is_ewf_head() {
    local name=${1,,}
    [[ $name =~ \.(e01|ex01|s01)$ ]]
}

is_ufdr_head() {
    local name=${1,,}
    [[ $name =~ \.ufdr$ ]]
}

is_source_path() {
    local path=$1
    local name
    name=$(basename "$path")
    if [ -f "$path" ] && { is_ewf_head "$name" || is_ufdr_head "$name"; }; then
        return 0
    fi
    if [ -d "$path" ] && [ -f "$path/report.xml" ]; then
        return 0
    fi
    return 1
}

folder_has_ewf() {
    local root=$1
    local path name
    shopt -s nullglob
    for path in "$root"/*; do
        if is_source_path "$path"; then
            shopt -u nullglob
            return 0
        fi
        if [ -d "$path" ]; then
            local child
            for child in "$path"/*; do
                if is_source_path "$child"; then
                    shopt -u nullglob
                    return 0
                fi
            done
        fi
    done
    shopt -u nullglob
    return 1
}

safe_name() {
    local base=$1
    base=${base//[^A-Za-z0-9._-]/_}
    [ -n "$base" ] || base=images
    printf '%s' "$base"
}

parse_port() {
    PORT=$1
    [[ $PORT =~ ^[0-9]+$ ]] || die "port must be a number"
    [ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] || die "port must be between 1 and 65535"
}

setup_runtime() {
    ROOT=$(script_root)
    PROJECT=$(project_root "$ROOT")
    IMAGE=${IMAGE:-fallbackvisualizer}
    if [ "$PORT" = 8080 ]; then
        NAME=${NAME:-fallbackvisualizer}
    else
        NAME=${NAME:-fallbackvisualizer-$PORT}
    fi
    if [ "$(id -u)" -eq 0 ]; then
        PODMAN=(podman)
    elif sudo -n podman info >/dev/null 2>&1; then
        PODMAN=(sudo podman)
    else
        PODMAN=(podman)
    fi
}

ensure_image() {
    local rootless_id sudo_id
    if [ "${PODMAN[0]}" = sudo ] && podman image exists "$IMAGE"; then
        rootless_id=$(podman image inspect --format '{{.Id}}' "$IMAGE" 2>/dev/null || true)
        sudo_id=$(sudo podman image inspect --format '{{.Id}}' "$IMAGE" 2>/dev/null || true)
        if [ -n "$rootless_id" ] && [ "$rootless_id" != "$sudo_id" ]; then
            podman save "$IMAGE" | sudo podman load >/dev/null
            return 0
        fi
    fi
    if "${PODMAN[@]}" image exists "$IMAGE"; then
        return 0
    fi
    if [ "${PODMAN[0]}" = sudo ] && podman image exists "$IMAGE"; then
        podman save "$IMAGE" | sudo podman load >/dev/null
        return 0
    fi
    [ -f "$PROJECT/Containerfile" ] || die "container image $IMAGE is missing and Containerfile was not found"
    "${PODMAN[@]}" build -t "$IMAGE" -f "$PROJECT/Containerfile" "$PROJECT"
}

host_nvidia_present() {
    [ -c /dev/nvidiactl ] && [ -c /dev/nvidia0 ]
}

nvidia_devices() {
    local d
    shopt -s nullglob
    for d in /dev/nvidiactl /dev/nvidia-uvm /dev/nvidia-uvm-tools /dev/nvidia-modeset /dev/nvidia[0-9]*; do
        [ -c "$d" ] && printf '%s\n' "$d"
    done
    shopt -u nullglob
}

gpu_device_args() {
    local d
    GPU_DEV_ARGS=()
    while IFS= read -r d; do
        GPU_DEV_ARGS+=(--device "$d")
    done < <(nvidia_devices)
}

probe_gpu() {
    host_nvidia_present || return 1
    gpu_device_args
    [ ${#GPU_DEV_ARGS[@]} -gt 0 ] || return 1
    "${PODMAN[@]}" run --rm \
        "${GPU_DEV_ARGS[@]}" \
        --entrypoint /usr/bin/fv-gpu-check \
        "$IMAGE"
}

gpu_run_args() {
    GPU_ARGS=()
    GPU_DEV_ARGS=()
    GPU_READY=0
    if probe_gpu >/dev/null 2>&1; then
        GPU_READY=1
        GPU_ARGS+=(-e "FV_GPU_REQUEST=1")
        printf '%s: NVIDIA GPU is present and available inside Podman\n' "$PROG"
    else
        GPU_DEV_ARGS=()
        GPU_ARGS+=(-e "FV_GPU_REQUEST=0")
        printf '%s: NVIDIA GPU is not available inside Podman; processing stays on the CPU\n' "$PROG" >&2
    fi
}

stop_container() {
    if "${PODMAN[@]}" container exists "$NAME"; then
        "${PODMAN[@]}" stop -t 20 "$NAME" >/dev/null || true
        "${PODMAN[@]}" rm -f "$NAME" >/dev/null 2>&1 || true
    fi
    printf 'stopped %s\n' "$NAME"
}

wait_ready() {
    local label=$1
    local i
    printf 'Waiting for %s on port %s\n' "$label" "$PORT"
    for i in $(seq 1 7200); do
        if curl -sf "http://127.0.0.1:$PORT/api/health" >/dev/null 2>&1; then
            printf '%s is ready at http://127.0.0.1:%s\n' "$label" "$PORT"
            printf 'Case folder: %s\n' "$CASE"
            printf 'Stop with: %s --stop' "$PROG"
            [ "$PORT" = 8080 ] || printf ' -p %s' "$PORT"
            printf '\n'
            return 0
        fi
        if ! "${PODMAN[@]}" container exists "$NAME"; then
            printf '%s: container stopped before the web UI became ready on port %s\n' "$PROG" "$PORT" >&2
            return 1
        fi
        sleep 0.5
    done
    printf '%s: container started but the web UI did not become ready on port %s\n' "$PROG" "$PORT" >&2
    "${PODMAN[@]}" logs "$NAME" >&2 || true
    return 1
}

pg_volume() {
    printf 'fallbackvisualizer-pg-%s' "$(printf '%s' "$CASE" | sha256sum | cut -c1-12)"
}

case_status() {
    python3 - "$CASE" <<'PY'
import json, os, sys
work = sys.argv[1]
for name in ("case.json", "process.json"):
    path = os.path.join(work, name)
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle) or {}
    except (OSError, json.JSONDecodeError):
        continue
    status = str(data.get("status") or "").strip()
    if status:
        print(status)
        raise SystemExit
print("")
PY
}

container_env() {
    local name=$1
    local key=$2
    "${PODMAN[@]}" inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$name" 2>/dev/null |
        sed -n "s/^${key}=//p" | head -n 1
}

container_work() {
    local name=$1
    "${PODMAN[@]}" inspect -f '{{range .Mounts}}{{if eq .Destination "/work"}}{{.Source}}{{end}}{{end}}' "$name" 2>/dev/null
}

container_port() {
    local name=$1
    if [ "$name" = fallbackvisualizer ]; then
        printf '8080'
    elif [[ $name == fallbackvisualizer-* ]]; then
        printf '%s' "${name#fallbackvisualizer-}"
    fi
}

proc_launcher() {
    local cand
    for cand in "${HERE:+$HERE/fallbackproc}" "$ROOT/fallbackproc" "$PROJECT/fallbackproc"; do
        if [ -n "$cand" ] && [ -x "$cand" ]; then
            printf '%s' "$cand"
            return
        fi
    done
    if command -v fallbackproc >/dev/null 2>&1; then
        command -v fallbackproc
        return
    fi
    die "cannot find fallbackproc"
}

stop_finished_processor() {
    local status name work port launcher found=0
    status=$(case_status)
    if [ "$status" = running ]; then
        die "processing has not finished yet: $CASE"
    fi
    launcher=$(proc_launcher)
    while IFS= read -r name; do
        case $name in
            fallbackvisualizer|fallbackvisualizer-*) ;;
            *) continue ;;
        esac
        [ "$(container_env "$name" FV_MODE)" = process ] || continue
        work=$(container_work "$name")
        [ -n "$work" ] || continue
        work=$(CDPATH= cd -- "$work" && pwd)
        [ "$work" = "$CASE" ] || continue
        if [ "$status" != ready ] && [ "$status" != failed ]; then
            die "processing has not finished yet: $CASE"
        fi
        port=$(container_port "$name")
        [ -n "$port" ] || continue
        found=1
        if [ "$port" = 8080 ]; then
            "$launcher" --stop
        else
            "$launcher" --stop -p "$port"
        fi
    done < <("${PODMAN[@]}" ps --format '{{.Names}}')
    return 0
}
