-- Artefacts are stored as main category, sub category, artefact type.
-- One command-line module produces one artefact type.

CREATE TABLE IF NOT EXISTS cases (
    id          BIGSERIAL PRIMARY KEY,
    name        TEXT NOT NULL,
    export_path TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'new',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS modules (
    id              BIGSERIAL PRIMARY KEY,
    binary_name     TEXT NOT NULL UNIQUE,
    main_category   TEXT NOT NULL,
    sub_category    TEXT NOT NULL,
    artefact_type   TEXT NOT NULL UNIQUE,
    description     TEXT NOT NULL,
    version         TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ingests (
    id              BIGSERIAL PRIMARY KEY,
    case_id         BIGINT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    started_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at     TIMESTAMPTZ,
    status          TEXT NOT NULL,
    artefact_count  INTEGER NOT NULL DEFAULT 0,
    message         TEXT
);

CREATE TABLE IF NOT EXISTS artefacts (
    id              BIGSERIAL PRIMARY KEY,
    case_id         BIGINT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    ingest_id       BIGINT NOT NULL REFERENCES ingests(id) ON DELETE CASCADE,
    main_category   TEXT NOT NULL,
    sub_category    TEXT NOT NULL,
    artefact_type   TEXT NOT NULL,
    volume          TEXT,
    source_path     TEXT,
    name            TEXT,
    meta_path       TEXT,
    content_path    TEXT,
    size            BIGINT,
    md5             TEXT,
    sha1            TEXT,
    mtime           BIGINT,
    attributes      JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX IF NOT EXISTS artefacts_tree
    ON artefacts (case_id, main_category, sub_category, artefact_type);

CREATE INDEX IF NOT EXISTS artefacts_path
    ON artefacts (case_id, source_path);
