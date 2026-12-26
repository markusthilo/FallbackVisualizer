"""Read and write the case catalogue. Parsing stays in the C tools."""

import os

import psycopg
from psycopg.rows import dict_row

from fvweb import casefs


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


CASE_SELECT = """
        SELECT c.id, c.name, c.export_path, c.work_path, c.source_path, c.source_kind,
               c.status, c.created_at,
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
"""


def list_cases():
    sql = CASE_SELECT + " ORDER BY c.id DESC"
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(sql)
            return [adapt(row) for row in cur.fetchall()]


def get_case(case_id):
    sql = CASE_SELECT + " WHERE c.id = %s"
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, (case_id,))
            return adapt(cur.fetchone())


def create_case(name, export_path, work_path, source_path, source_kind):
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO cases (name, export_path, work_path, source_path, source_kind, status)
                VALUES (%s, %s, %s, %s, %s, 'new')
                RETURNING id, name, export_path, work_path, source_path, source_kind, status, created_at
                """,
                (name, export_path, work_path, source_path, source_kind),
            )
            row = adapt(cur.fetchone())
        conn.commit()
    return row


def set_case_paths(case_id, export_path, work_path):
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE cases SET export_path = %s, work_path = %s WHERE id = %s",
                (export_path, work_path, case_id),
            )
        conn.commit()


def set_case_status(case_id, status):
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE cases SET status = %s WHERE id = %s", (status, case_id))
        conn.commit()


def delete_case(case_id):
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM cases WHERE id = %s RETURNING id", (case_id,))
            row = cur.fetchone()
        conn.commit()
    return row is not None


def _partition_filter(where, params, partitions):
    if not partitions:
        return
    marks = ", ".join(["%s"] * len(partitions))
    where.append("partition IN (%s)" % marks)
    params.extend(partitions)


def counts(case_id, partitions=None):
    where = ["case_id = %s"]
    params = [case_id]
    _partition_filter(where, params, partitions)
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT artefact_type, count(*)::int AS n
                FROM artefacts
                WHERE %s
                GROUP BY artefact_type
                """
                % " AND ".join(where),
                params,
            )
            return {row["artefact_type"]: row["n"] for row in cur.fetchall()}


def list_artefacts(case_id, main, sub, artefact_type, query, offset, limit, sort, partitions=None, tag=None, path_prefix=None):
    where = ["case_id = %s"]
    params = [case_id]
    _partition_filter(where, params, partitions)
    if main:
        where.append("main_category = %s")
        params.append(main)
    if sub:
        where.append("sub_category = %s")
        params.append(sub)
    if artefact_type:
        where.append("artefact_type = %s")
        params.append(artefact_type)
    if tag:
        where.append(
            "EXISTS (SELECT 1 FROM tags t WHERE t.artefact_id = artefacts.id AND t.case_id = artefacts.case_id AND t.name = %s)"
        )
        params.append(tag)
    if path_prefix:
        where.append("(source_path = %s OR source_path LIKE %s)")
        prefix = path_prefix.rstrip("/") or "/"
        params.extend([prefix, prefix.rstrip("/") + "/%"])
    if query:
        where.append(
            "(coalesce(name, '') ILIKE %s OR coalesce(source_path, '') ILIKE %s"
            " OR coalesce(md5, '') ILIKE %s OR coalesce(sha1, '') ILIKE %s"
            " OR artefact_type ILIKE %s OR coalesce(volume, '') ILIKE %s"
            " OR coalesce(preview_text, '') ILIKE %s OR attributes::text ILIKE %s)"
        )
        like = "%" + query + "%"
        params.extend([like, like, like, like, like, like, like, like])
    clause = " AND ".join(where)
    order = "mtime DESC NULLS LAST, id" if sort == "timeline" else "main_category, sub_category, artefact_type, source_path, id"
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(f"SELECT count(*)::int AS n FROM artefacts WHERE {clause}", params)
            total = cur.fetchone()["n"]
            cur.execute(
                f"""
                SELECT id, case_id, main_category, sub_category, artefact_type,
                       volume, source_path, name, meta_path, content_path,
                       size, md5, sha1, mtime, work_path, partition
                FROM artefacts
                WHERE {clause}
                ORDER BY {order}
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
                       size, md5, sha1, mtime, attributes, work_path, partition
                FROM artefacts
                WHERE id = %s
                """,
                (artefact_id,),
            )
            row = adapt(cur.fetchone())
    if row:
        row["tags"] = artefact_tags(row["id"])
    return row


def artefact_by_work(case_id, work_path):
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id FROM artefacts
                WHERE case_id = %s AND work_path = %s
                ORDER BY id
                LIMIT 1
                """,
                (case_id, work_path),
            )
            row = cur.fetchone()
    return row["id"] if row else None


def artefact_by_file(case_id, partition, source_path):
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id FROM artefacts
                WHERE case_id = %s AND artefact_type = 'file-record'
                  AND partition = %s AND source_path = %s
                ORDER BY id
                LIMIT 1
                """,
                (case_id, partition, source_path),
            )
            row = cur.fetchone()
    return row["id"] if row else None


def file_record_ids(case_id, partition):
    found = {}
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, source_path FROM artefacts
                WHERE case_id = %s AND artefact_type = 'file-record'
                  AND partition = %s
                ORDER BY id
                """,
                (case_id, partition),
            )
            for row in cur.fetchall():
                path = row.get("source_path")
                if path and path not in found:
                    found[path] = row["id"]
    return found


def list_bookmarks(case_id):
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT b.id, b.case_id, b.artefact_id, b.note, b.created_at,
                       a.name, a.source_path, a.artefact_type
                FROM bookmarks b
                JOIN artefacts a ON a.id = b.artefact_id
                WHERE b.case_id = %s
                ORDER BY b.id DESC
                """,
                (case_id,),
            )
            return [adapt(row) for row in cur.fetchall()]


def add_bookmark(case_id, artefact_id, note):
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO bookmarks (case_id, artefact_id, note)
                VALUES (%s, %s, %s)
                ON CONFLICT (case_id, artefact_id) DO UPDATE SET note = EXCLUDED.note
                RETURNING id, case_id, artefact_id, note, created_at
                """,
                (case_id, artefact_id, note or ""),
            )
            row = adapt(cur.fetchone())
        conn.commit()
    persist_review(case_id)
    return row


def delete_bookmark(case_id, artefact_id):
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "DELETE FROM bookmarks WHERE case_id = %s AND artefact_id = %s RETURNING id",
                (case_id, artefact_id),
            )
            row = cur.fetchone()
        conn.commit()
    persist_review(case_id)
    return row is not None


DEFAULT_TAGS = ("Bookmark", "Follow Up", "Notable")


def list_tags(case_id):
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT t.id, t.case_id, t.artefact_id, t.name, t.comment, t.created_at,
                       a.name AS artefact_name, a.source_path, a.artefact_type, a.partition
                FROM tags t
                JOIN artefacts a ON a.id = t.artefact_id
                WHERE t.case_id = %s
                ORDER BY t.name, t.id DESC
                """,
                (case_id,),
            )
            rows = [adapt(row) for row in cur.fetchall()]
            cur.execute(
                "SELECT name, count(*)::int AS n FROM tags WHERE case_id = %s GROUP BY name ORDER BY name",
                (case_id,),
            )
            counts = {row["name"]: row["n"] for row in cur.fetchall()}
    names = list(DEFAULT_TAGS)
    for name in counts:
        if name not in names:
            names.append(name)
    return {"tags": rows, "counts": counts, "names": names}


def add_tag(case_id, artefact_id, name, comment):
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO tags (case_id, artefact_id, name, comment)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (case_id, artefact_id, name) DO UPDATE SET comment = EXCLUDED.comment
                RETURNING id, case_id, artefact_id, name, comment, created_at
                """,
                (case_id, artefact_id, name, comment or ""),
            )
            row = adapt(cur.fetchone())
        conn.commit()
    persist_review(case_id)
    return row


def delete_tag(case_id, artefact_id, name):
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "DELETE FROM tags WHERE case_id = %s AND artefact_id = %s AND name = %s RETURNING id",
                (case_id, artefact_id, name),
            )
            row = cur.fetchone()
        conn.commit()
    persist_review(case_id)
    return row is not None


def artefact_tags(artefact_id):
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT name, comment, created_at FROM tags WHERE artefact_id = %s ORDER BY name",
                (artefact_id,),
            )
            return [adapt(row) for row in cur.fetchall()]


def case_summary(case_id, partitions=None):
    where = ["case_id = %s"]
    params = [case_id]
    _partition_filter(where, params, partitions)
    clause = " AND ".join(where)
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(f"SELECT count(*)::int AS n FROM artefacts WHERE {clause}", params)
            artefacts = cur.fetchone()["n"]
            cur.execute(
                f"""
                SELECT partition, count(*)::int AS n
                FROM artefacts
                WHERE {clause}
                GROUP BY partition
                ORDER BY partition
                """,
                params,
            )
            parts = [adapt(row) for row in cur.fetchall()]
            cur.execute(
                f"""
                SELECT artefact_type, count(*)::int AS n
                FROM artefacts
                WHERE {clause}
                GROUP BY artefact_type
                ORDER BY n DESC, artefact_type
                """,
                params,
            )
            types = [adapt(row) for row in cur.fetchall()]
            cur.execute("SELECT count(*)::int AS n FROM tags WHERE case_id = %s", (case_id,))
            tagged = cur.fetchone()["n"]
    return {"artefacts": artefacts, "partitions": parts, "types": types, "tagged": tagged}


def case_work_path(case_id):
    case = get_case(case_id)
    if not case:
        return None
    return case.get("work_path") or os.environ.get("FV_WORK_ROOT", "/work")


def persist_review(case_id):
    work = case_work_path(case_id)
    if not work:
        return
    tags = []
    for item in list_tags(case_id)["tags"]:
        row = get_artefact(item["artefact_id"])
        if not row:
            continue
        tags.append(
            {
                "work": casefs.rel_work(work, row.get("work_path")),
                "partition": row.get("partition"),
                "artefact_type": row.get("artefact_type"),
                "source_path": row.get("source_path"),
                "name": item.get("name"),
                "comment": item.get("comment") or "",
            }
        )
    bookmarks = []
    for item in list_bookmarks(case_id):
        row = get_artefact(item["artefact_id"])
        if not row:
            continue
        bookmarks.append(
            {
                "work": casefs.rel_work(work, row.get("work_path")),
                "partition": row.get("partition"),
                "artefact_type": row.get("artefact_type"),
                "source_path": row.get("source_path"),
                "note": item.get("note") or "",
            }
        )
    casefs.save_tags(work, tags)
    casefs.save_bookmarks(work, bookmarks)


def restore_review(case_id):
    work = case_work_path(case_id)
    if not work:
        return
    tags, bookmarks = casefs.load_review(work)
    for item in tags.get("tags") or []:
        artefact_id = artefact_by_work(case_id, casefs.abs_work(work, item.get("work")))
        if not artefact_id:
            continue
        add_tag(case_id, artefact_id, item.get("name") or "Bookmark", item.get("comment") or "")
    for item in bookmarks.get("bookmarks") or []:
        artefact_id = artefact_by_work(case_id, casefs.abs_work(work, item.get("work")))
        if not artefact_id:
            continue
        add_bookmark(case_id, artefact_id, item.get("note") or "")


def list_files(case_id, directory, partitions=None):
    work = case_work_path(case_id)
    if work:
        tree = casefs.load_case_tree(work, partitions)
        listing = casefs.listing_from_tree(tree, directory, partitions)
        for item in listing.get("files") or []:
            item["id"] = artefact_by_file(case_id, item.get("partition"), item.get("source_path"))
        return listing
    directory = directory or "/"
    if not directory.startswith("/"):
        directory = "/" + directory
    where = ["case_id = %s", "artefact_type = 'file-record'"]
    params = [case_id]
    _partition_filter(where, params, partitions)
    clause = " AND ".join(where)
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                f"""
                SELECT id, name, source_path, size, mtime, partition, md5
                FROM artefacts
                WHERE {clause}
                ORDER BY source_path, id
                """,
                params,
            )
            rows = [adapt(row) for row in cur.fetchall()]
    folders = {}
    files = []
    prefix = directory if directory.endswith("/") else directory + "/"
    if directory == "/":
        prefix = "/"
    for row in rows:
        path = row.get("source_path") or ""
        if not path.startswith("/"):
            path = "/" + path
        if directory == "/":
            rest = path[1:] if path.startswith("/") else path
        elif path == directory:
            rest = ""
        elif path.startswith(prefix):
            rest = path[len(prefix) :]
        else:
            continue
        if not rest:
            files.append(row)
            continue
        head, _, tail = rest.partition("/")
        if tail:
            folders[head] = folders.get(head, 0) + 1
        else:
            files.append(row)
    return {
        "path": directory,
        "folders": [{"name": name, "count": folders[name]} for name in sorted(folders)],
        "files": files,
    }
