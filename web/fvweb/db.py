"""Read and write the case catalogue. Parsing stays in the C tools."""

import os

import psycopg
from psycopg.rows import dict_row


def database_url():
    url = os.environ.get("FV_DATABASE_URL", "")
    if not url:
        raise RuntimeError("FV_DATABASE_URL is not set")
    return url


def connect():
    return psycopg.connect(database_url(), row_factory=dict_row)


def adapt(row):
    if row is None:
        return None
    out = {}
    for key, value in row.items():
        if hasattr(value, "isoformat"):
            out[key] = value.isoformat()
        else:
            out[key] = value
    return out


def health():
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT 1 AS ok")
            cur.fetchone()
    return True


def list_cases():
    sql = """
        SELECT c.id, c.name, c.export_path, c.status, c.created_at,
               i.id AS ingest_id, i.status AS ingest_status,
               i.artefact_count, i.message, i.finished_at
        FROM cases c
        LEFT JOIN LATERAL (
            SELECT id, status, artefact_count, message, finished_at
            FROM ingests
            WHERE case_id = c.id
            ORDER BY id DESC
            LIMIT 1
        ) i ON true
        ORDER BY c.id DESC
    """
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(sql)
            return [adapt(row) for row in cur.fetchall()]


def get_case(case_id):
    sql = """
        SELECT c.id, c.name, c.export_path, c.status, c.created_at,
               i.id AS ingest_id, i.status AS ingest_status,
               i.artefact_count, i.message, i.finished_at
        FROM cases c
        LEFT JOIN LATERAL (
            SELECT id, status, artefact_count, message, finished_at
            FROM ingests
            WHERE case_id = c.id
            ORDER BY id DESC
            LIMIT 1
        ) i ON true
        WHERE c.id = %s
    """
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, (case_id,))
            return adapt(cur.fetchone())


def create_case(name, export_path):
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO cases (name, export_path, status)
                VALUES (%s, %s, 'new')
                RETURNING id, name, export_path, status, created_at
                """,
                (name, export_path),
            )
            row = adapt(cur.fetchone())
        conn.commit()
    return row


def delete_case(case_id):
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM cases WHERE id = %s RETURNING id", (case_id,))
            row = cur.fetchone()
        conn.commit()
    return row is not None


def counts(case_id):
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT artefact_type, count(*)::int AS n
                FROM artefacts
                WHERE case_id = %s
                GROUP BY artefact_type
                """,
                (case_id,),
            )
            return {row["artefact_type"]: row["n"] for row in cur.fetchall()}


def list_artefacts(case_id, main, sub, artefact_type, query, offset, limit):
    where = ["case_id = %s"]
    params = [case_id]
    if main:
        where.append("main_category = %s")
        params.append(main)
    if sub:
        where.append("sub_category = %s")
        params.append(sub)
    if artefact_type:
        where.append("artefact_type = %s")
        params.append(artefact_type)
    if query:
        where.append(
            "(coalesce(name, '') ILIKE %s OR coalesce(source_path, '') ILIKE %s"
            " OR coalesce(md5, '') ILIKE %s OR coalesce(sha1, '') ILIKE %s"
            " OR artefact_type ILIKE %s OR coalesce(volume, '') ILIKE %s)"
        )
        like = "%" + query + "%"
        params.extend([like, like, like, like, like, like])
    clause = " AND ".join(where)
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(f"SELECT count(*)::int AS n FROM artefacts WHERE {clause}", params)
            total = cur.fetchone()["n"]
            cur.execute(
                f"""
                SELECT id, case_id, main_category, sub_category, artefact_type,
                       volume, source_path, name, meta_path, content_path,
                       size, md5, sha1, mtime
                FROM artefacts
                WHERE {clause}
                ORDER BY main_category, sub_category, artefact_type, source_path, id
                LIMIT %s OFFSET %s
                """,
                [*params, limit, offset],
            )
            rows = [adapt(row) for row in cur.fetchall()]
    return {"total": total, "offset": offset, "limit": limit, "artefacts": rows}


def get_artefact(artefact_id):
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, case_id, ingest_id, main_category, sub_category, artefact_type,
                       volume, source_path, name, meta_path, content_path,
                       size, md5, sha1, mtime, attributes
                FROM artefacts
                WHERE id = %s
                """,
                (artefact_id,),
            )
            return adapt(cur.fetchone())
