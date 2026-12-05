FROM docker.io/archlinux:latest

RUN pacman -Syu --noconfirm --needed \
        gcc \
        make \
        pkgconf \
        postgresql \
        python \
        python-psycopg \
    && rm -rf /var/cache/pacman/pkg/*

WORKDIR /usr/src/fallbackvisualizer
COPY Makefile ./
COPY src ./src
COPY web ./web
COPY sql ./sql
COPY icons/appicon.png ./web/static/favicon.png

RUN make install PREFIX=/usr \
    && rm -rf /usr/src/fallbackvisualizer

COPY scripts/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh

ENV FV_MODULES=/usr/lib/fallbackvisualizer/modules \
    FV_DATABASE_URL=postgresql://fv:fv@127.0.0.1:5432/fallbackvisualizer \
    FV_EVIDENCE_ROOT=/evidence \
    FV_STATIC=/usr/share/fallbackvisualizer/static \
    FV_SCHEMA=/usr/share/fallbackvisualizer/schema.sql \
    FV_HTTP_HOST=0.0.0.0 \
    FV_HTTP_PORT=8080 \
    PYTHONPATH=/usr/lib/fallbackvisualizer \
    PGDATA=/var/lib/fallbackvisualizer/pgdata

EXPOSE 8080
VOLUME ["/evidence", "/var/lib/fallbackvisualizer/pgdata"]
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
