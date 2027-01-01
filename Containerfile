FROM docker.io/archlinux:latest

RUN pacman -Syu --noconfirm --needed \
        gcc \
        make \
        pkgconf \
        postgresql \
        python \
        python-psycopg \
        coreutils \
        fuse3 \
        fuse2 \
        mbedtls \
        zlib \
        sqlite \
        linux-api-headers \
        zstd \
        sudo \
        util-linux \
        device-mapper \
        liburing \
        numactl \
        nvidia-utils \
        opencl-nvidia \
        cuda \
        libjpeg-turbo \
        libpng \
        ffmpeg \
    && rm -rf /var/cache/pacman/pkg/*

RUN pacman -Syu --noconfirm --needed \
        tesseract \
        tesseract-data-eng \
        tesseract-data-deu \
        tesseract-data-fra \
        tesseract-data-spa \
        tesseract-data-por \
        tesseract-data-ita \
        tesseract-data-nld \
    && rm -rf /var/cache/pacman/pkg/*

WORKDIR /usr/src/fallbackvisualizer
COPY Makefile ./
COPY fallbackvis fallbackproc ./
COPY src ./src
COPY web ./web
COPY sql ./sql
COPY scripts ./scripts
COPY man ./man
COPY vendor ./vendor
COPY LICENSE DISCLAIMER VERSION ./
COPY icons/appicon.png ./web/static/favicon.png

RUN PATH=/opt/cuda/bin:$PATH make install PREFIX=/usr \
    && rm -rf /usr/src/fallbackvisualizer

COPY scripts/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh

ENV FV_MODULES=/usr/lib/fallbackvisualizer/modules \
    FV_DATABASE_URL=postgresql://fv:fv@127.0.0.1:5432/fallbackvisualizer \
    FV_EVIDENCE_ROOT=/evidence \
    FV_WORK_ROOT=/work \
    FV_MOUNTER=/usr/bin/fv-export \
    PATH=/opt/cuda/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    FV_STATIC=/usr/share/fallbackvisualizer/static \
    FV_SCHEMA=/usr/share/fallbackvisualizer/schema.sql \
    FV_HTTP_HOST=0.0.0.0 \
    FV_HTTP_PORT=8080 \
    PYTHONPATH=/usr/lib/fallbackvisualizer \
    PGDATA=/var/lib/fallbackvisualizer/pgdata

EXPOSE 8080
VOLUME ["/evidence", "/work", "/var/lib/fallbackvisualizer/pgdata"]
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
