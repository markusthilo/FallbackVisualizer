#!/bin/sh
# Start PostgreSQL beside the web UI. Postgres listens only on 127.0.0.1.
set -eu

PGDATA=${PGDATA:-/var/lib/fallbackvisualizer/pgdata}
SCHEMA=${FV_SCHEMA:-/usr/share/fallbackvisualizer/schema.sql}
stopped=0
child=

stop_all() {
    if [ "$stopped" -eq 1 ]; then
        return
    fi
    stopped=1
    if [ -n "$child" ]; then
        kill "$child" 2>/dev/null || true
        wait "$child" 2>/dev/null || true
        child=
    fi
    if [ -s "$PGDATA/PG_VERSION" ]; then
        su -s /bin/sh postgres -c "pg_ctl -D '$PGDATA' -m fast -w stop" >/dev/null 2>&1 || true
    fi
}

trap stop_all INT TERM

# The packaged postgres user is created with an account expiry in the past.
usermod -e "" postgres

mkdir -p "$PGDATA" /run/postgresql /evidence "${FV_WORK_ROOT:-/work}"
chown postgres:postgres "$PGDATA" /run/postgresql
chmod 700 "$PGDATA"

if [ ! -s "$PGDATA/PG_VERSION" ]; then
    su -s /bin/sh postgres -c "initdb -D '$PGDATA' --locale=C --encoding=UTF8 --auth=trust --username=postgres"
fi

cat > "$PGDATA/pg_hba.conf" <<'EOF'
local all all trust
host all all 127.0.0.1/32 trust
host all all ::1/128 trust
EOF
chown postgres:postgres "$PGDATA/pg_hba.conf"

su -s /bin/sh postgres -c "pg_ctl -D '$PGDATA' -w -o '-c listen_addresses=127.0.0.1 -c unix_socket_directories=/run/postgresql' start"

su -s /bin/sh postgres -c "psql -v ON_ERROR_STOP=1 -d postgres" <<'SQL'
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'fv') THEN
        CREATE ROLE fv LOGIN PASSWORD 'fv';
    END IF;
END
$$;
SQL

db_exists=$(su -s /bin/sh postgres -c "psql -d postgres -tAc \"SELECT 1 FROM pg_database WHERE datname = 'fallbackvisualizer'\"")
db_exists=$(printf '%s' "$db_exists" | tr -d '[:space:]')
if [ "$db_exists" != "1" ]; then
    su -s /bin/sh postgres -c "createdb -O fv fallbackvisualizer"
fi

su -s /bin/sh postgres -c "psql -v ON_ERROR_STOP=1 -d fallbackvisualizer -f '$SCHEMA'"
su -s /bin/sh postgres -c "psql -v ON_ERROR_STOP=1 -d fallbackvisualizer -c \"GRANT ALL ON ALL TABLES IN SCHEMA public TO fv; GRANT ALL ON ALL SEQUENCES IN SCHEMA public TO fv;\""
su -s /bin/sh postgres -c "psql -v ON_ERROR_STOP=1 -d fallbackvisualizer -c \"UPDATE cases SET status = 'failed' WHERE status = 'running'; UPDATE ingests SET status = 'failed', message = 'interrupted', finished_at = now() WHERE status = 'running';\""

FV_GPU=0
FV_GPU_NAME=
if command -v fv-gpu-check >/dev/null 2>&1 && gpu_name=$(fv-gpu-check 2>/dev/null); then
    FV_GPU=1
    FV_GPU_NAME=$gpu_name
    printf 'NVIDIA GPU ready: %s\n' "$FV_GPU_NAME"
else
    printf 'NVIDIA GPU not available inside this container; hashing stays on the CPU\n'
fi
export FV_GPU FV_GPU_NAME

python3 -m fvweb &
child=$!
wait "$child"
status=$?
stop_all
exit "$status"
