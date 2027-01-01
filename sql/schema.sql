-- Artefacts are stored as main category, sub category, artefact type.
-- One command-line module produces one artefact type.

CREATE TABLE IF NOT EXISTS cases (
    id          BIGSERIAL PRIMARY KEY,
    name        TEXT NOT NULL,
    export_path TEXT NOT NULL,
    work_path   TEXT,
    source_path TEXT,
    source_kind TEXT NOT NULL DEFAULT 'export',
    status      TEXT NOT NULL DEFAULT 'new',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE cases ADD COLUMN IF NOT EXISTS work_path TEXT;
ALTER TABLE cases ADD COLUMN IF NOT EXISTS source_path TEXT;
ALTER TABLE cases ADD COLUMN IF NOT EXISTS source_kind TEXT NOT NULL DEFAULT 'export';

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
    attributes      JSONB NOT NULL DEFAULT '{}'::jsonb,
    work_path       TEXT
);

ALTER TABLE artefacts ADD COLUMN IF NOT EXISTS work_path TEXT;
ALTER TABLE artefacts ADD COLUMN IF NOT EXISTS partition TEXT;
ALTER TABLE artefacts ADD COLUMN IF NOT EXISTS preview_text TEXT;
ALTER TABLE artefacts ADD COLUMN IF NOT EXISTS sha256 TEXT;
ALTER TABLE artefacts ADD COLUMN IF NOT EXISTS sha512 TEXT;
ALTER TABLE artefacts ADD COLUMN IF NOT EXISTS search_tsv tsvector;

CREATE EXTENSION IF NOT EXISTS pg_trgm;

UPDATE artefacts
   SET search_tsv = to_tsvector(
           'simple',
           coalesce(name, '') || ' ' || coalesce(source_path, '') || ' ' ||
           coalesce(md5, '') || ' ' || coalesce(sha1, '') || ' ' ||
           coalesce(sha256, '') || ' ' || coalesce(sha512, '') || ' ' ||
           coalesce(preview_text, '') || ' ' || coalesce(attributes::text, '')
       )
 WHERE search_tsv IS NULL;

CREATE INDEX IF NOT EXISTS artefacts_search
    ON artefacts USING GIN (search_tsv);

CREATE INDEX IF NOT EXISTS artefacts_preview_trgm
    ON artefacts USING GIN (preview_text gin_trgm_ops);

CREATE INDEX IF NOT EXISTS artefacts_partition
    ON artefacts (case_id, partition);

CREATE TABLE IF NOT EXISTS bookmarks (
    id          BIGSERIAL PRIMARY KEY,
    case_id     BIGINT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    artefact_id BIGINT NOT NULL REFERENCES artefacts(id) ON DELETE CASCADE,
    note        TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (case_id, artefact_id)
);

CREATE TABLE IF NOT EXISTS tags (
    id          BIGSERIAL PRIMARY KEY,
    case_id     BIGINT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    artefact_id BIGINT NOT NULL REFERENCES artefacts(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    comment     TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (case_id, artefact_id, name)
);

CREATE INDEX IF NOT EXISTS tags_case_name
    ON tags (case_id, name);

CREATE INDEX IF NOT EXISTS artefacts_tree
    ON artefacts (case_id, main_category, sub_category, artefact_type);

CREATE INDEX IF NOT EXISTS artefacts_path
    ON artefacts (case_id, source_path);
