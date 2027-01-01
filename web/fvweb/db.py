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


def _like(text):
    """A LIKE pattern that matches text literally, wherever it occurs."""
    return "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def artefact_filter(case_id, flt):
    """The WHERE clause and its parameters for one filter. flt is a dict; absent keys do not filter."""
    where = ["case_id = %s"]
    params = [case_id]
    _partition_filter(where, params, flt.get("partitions"))
    for column, key in (("main_category", "main"), ("sub_category", "sub"), ("artefact_type", "type")):
        if flt.get(key):
            where.append(column + " = %s")
            params.append(flt[key])
    if flt.get("tag"):
        where.append(
            "EXISTS (SELECT 1 FROM tags t WHERE t.artefact_id = artefacts.id AND t.case_id = artefacts.case_id AND t.name = %s)"
        )
        params.append(flt["tag"])
    if flt.get("path"):
        where.append("(source_path = %s OR source_path LIKE %s)")
        prefix = flt["path"].rstrip("/") or "/"
        params.extend([prefix, _like(prefix.rstrip("/") + "/")[1:]])
    if flt.get("time_from") is not None:
        where.append("mtime >= %s")
        params.append(flt["time_from"])
    if flt.get("time_to") is not None:
        where.append("mtime < %s")
        params.append(flt["time_to"])
    # One party of a conversation, or the two ends of it in either direction. A party
    # matches a whole sender or recipient, not a part of one.
    party = flt.get("party")
    peer = flt.get("peer")

    def named(field):
        return "lower(%s) = ANY(regexp_split_to_array(lower(attributes->>'" + field + "'), '\\s*,\\s*'))"

    if party and peer:
        where.append(
            "((" + named("from") + " AND " + named("to") + ") OR (" + named("from") + " AND " + named("to") + "))"
        )
        params.extend([party, peer, peer, party])
    elif party:
        where.append("(" + named("from") + " OR " + named("to") + ")")
        params.extend([party, party])
    if flt.get("linked"):
        where.append("attributes ? 'from' AND attributes ? 'to'")
    if flt.get("located"):
        where.append("jsonb_typeof(attributes->'latitude') = 'number' AND jsonb_typeof(attributes->'longitude') = 'number'")
    if flt.get("size_min") is not None:
        where.append("size >= %s")
        params.append(flt["size_min"])
    if flt.get("size_max") is not None:
        where.append("size <= %s")
        params.append(flt["size_max"])
    if flt.get("carved"):
        where.append("(attributes->>'carved' = 'true' OR volume ILIKE %s)")
        params.append("%carved%")
    if flt.get("hide_duplicates"):
        where.append(
            "(md5 IS NULL OR md5 = '' OR id = ("
            "SELECT min(a2.id) FROM artefacts a2"
            " WHERE a2.case_id = artefacts.case_id AND a2.md5 = artefacts.md5"
            " AND a2.artefact_type = artefacts.artefact_type))"
        )
    if flt.get("attr_key") and flt.get("attr_value"):
        where.append("attributes->>%s ILIKE %s")
        params.extend([flt["attr_key"], _like(flt["attr_value"])])
    if flt.get("hide_known"):
        where.append(
            "NOT EXISTS (SELECT 1 FROM artefacts k WHERE k.case_id = artefacts.case_id"
            " AND k.artefact_type = 'hash-hit' AND k.md5 IS NOT NULL AND k.md5 = artefacts.md5)"
        )
    if flt.get("query"):
        query = flt["query"]
        if flt.get("regex"):
            where.append(
                "(coalesce(name, '') ~* %s OR coalesce(source_path, '') ~* %s"
                " OR coalesce(preview_text, '') ~* %s OR attributes::text ~* %s)"
            )
            params.extend([query] * 4)
        else:
            where.append(
                "(search_tsv @@ websearch_to_tsquery('simple', %s)"
                " OR coalesce(name, '') ILIKE %s OR coalesce(source_path, '') ILIKE %s"
                " OR coalesce(md5, '') ILIKE %s OR coalesce(sha1, '') ILIKE %s"
                " OR coalesce(sha256, '') ILIKE %s OR coalesce(sha512, '') ILIKE %s"
                " OR artefact_type ILIKE %s OR coalesce(volume, '') ILIKE %s"
                " OR coalesce(preview_text, '') ILIKE %s OR attributes::text ILIKE %s)"
            )
            like = _like(query)
            params.extend([query, like, like, like, like, like, like, like, like, like, like])
    return " AND ".join(where), params


ORDERS = {
    "tree": "main_category, sub_category, artefact_type, source_path, id",
    "timeline": "mtime DESC NULLS LAST, id",
    "oldest": "mtime ASC NULLS LAST, id",
    "name": "lower(coalesce(name, '')), id",
    "size": "size DESC NULLS LAST, id",
}

ROW_COLUMNS = """id, case_id, main_category, sub_category, artefact_type,
                       volume, source_path, name, meta_path, content_path,
                       size, md5, sha1, sha256, sha512, mtime, work_path, partition,
                       attributes->>'event' AS event"""


def list_artefacts(case_id, flt, offset, limit, sort):
    clause, params = artefact_filter(case_id, flt)
    order = ORDERS.get(sort, ORDERS["tree"])
    group = flt.get("group")
    if group == "artefact_type":
        order = "artefact_type, " + order
    elif group == "md5":
        order = "md5 NULLS LAST, " + order
    elif group in ("language", "dhash"):
        order = "attributes->>'%s', " % group + order
    # The attributes are what a decoder found. They become columns once one artefact type is selected.
    columns = ROW_COLUMNS + (", attributes" if flt.get("type") else "")
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(f"SELECT count(*)::int AS n FROM artefacts WHERE {clause}", params)
            total = cur.fetchone()["n"]
            cur.execute(
                f"""
                SELECT {columns}
                FROM artefacts
                WHERE {clause}
                ORDER BY {order}
                LIMIT %s OFFSET %s
                """,
                [*params, limit, offset],
            )
            rows = [adapt(row) for row in cur.fetchall()]
    return {"total": total, "offset": offset, "limit": limit, "artefacts": rows}


# Times outside this range are unset or damaged clocks. They would stretch the chart to nothing.
TIME_MIN = 315532800   # 1980-01-01
TIME_MAX = 4102444800  # 2100-01-01
BUCKETS = (("hour", 3600), ("day", 86400), ("week", 7 * 86400), ("month", 30 * 86400), ("year", 365 * 86400))


def histogram(case_id, flt):
    """How many artefacts fall into each span of time.

    The bars are split one level below the filter: by main category, by sub
    category once a main category is chosen, and by artefact type below that.
    """
    split = "artefact_type" if flt.get("sub") or flt.get("type") else "sub_category" if flt.get("main") else "main_category"
    clause, params = artefact_filter(case_id, flt)
    clause += " AND mtime BETWEEN %s AND %s"
    params = [*params, TIME_MIN, TIME_MAX]
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(f"SELECT min(mtime) AS lo, max(mtime) AS hi, count(*)::int AS n FROM artefacts WHERE {clause}", params)
            span = cur.fetchone()
            if not span["n"]:
                return {"unit": "day", "buckets": [], "categories": [], "total": 0}
            width = span["hi"] - span["lo"]
            unit = BUCKETS[-1][0]
            for name, seconds in BUCKETS:
                if width / seconds <= 240:
                    unit = name
                    break
            cur.execute(
                f"""
                SELECT extract(epoch FROM date_trunc(%s::text, to_timestamp(mtime) AT TIME ZONE 'UTC'))::bigint AS t,
                       {split} AS part, count(*)::int AS n
                FROM artefacts
                WHERE {clause}
                GROUP BY 1, 2
                ORDER BY 1, 2
                """,
                [unit, *params],
            )
            rows = cur.fetchall()
    buckets = {}
    categories = {}
    for row in rows:
        item = buckets.setdefault(row["t"], {"t": row["t"], "n": 0, "by": {}})
        item["n"] += row["n"]
        item["by"][row["part"]] = row["n"]
        categories[row["part"]] = categories.get(row["part"], 0) + row["n"]
    return {
        "unit": unit,
        "from": span["lo"],
        "to": span["hi"],
        "total": span["n"],
        "buckets": [buckets[key] for key in sorted(buckets)],
        "categories": sorted(categories, key=lambda name: -categories[name]),
    }


def map_points(case_id, flt, limit=20000):
    """Artefacts that carry a position."""
    clause, params = artefact_filter(case_id, dict(flt, located=True))
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(f"SELECT count(*)::int AS n FROM artefacts WHERE {clause}", params)
            total = cur.fetchone()["n"]
            cur.execute(
                f"""
                SELECT id, name, artefact_type, mtime,
                       (attributes->>'latitude')::float8 AS lat,
                       (attributes->>'longitude')::float8 AS lon
                FROM artefacts
                WHERE {clause}
                ORDER BY mtime NULLS LAST, id
                LIMIT %s
                """,
                [*params, limit],
            )
            rows = [
                adapt(row) for row in cur.fetchall()
                if -90.0 <= row["lat"] <= 90.0 and -180.0 <= row["lon"] <= 180.0
            ]
    return {"total": total, "points": rows}


def _parties(text):
    """The parties named in a from or to attribute. Several recipients are separated by commas."""
    seen = []
    for part in (text or "").split(","):
        name = " ".join(part.split())
        if name and name not in seen:
            seen.append(name)
    return seen


def graph(case_id, flt, max_nodes=150):
    """Who communicated with whom: one edge per pair, weighted by the number of messages, calls and mails."""
    clause, params = artefact_filter(case_id, flt)
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                f"""
                SELECT attributes->>'from' AS f, attributes->>'to' AS t, artefact_type,
                       count(*)::int AS n, min(mtime) AS first, max(mtime) AS last
                FROM artefacts
                WHERE {clause} AND attributes ? 'from' AND attributes ? 'to'
                GROUP BY 1, 2, 3
                ORDER BY n DESC
                LIMIT 20000
                """,
                params,
            )
            rows = cur.fetchall()
    nodes = {}
    edges = {}
    for row in rows:
        for source in _parties(row["f"]):
            for target in _parties(row["t"]):
                if source.lower() == target.lower():
                    continue
                for name in (source, target):
                    node = nodes.setdefault(name.lower(), {"id": name.lower(), "label": name, "n": 0})
                    node["n"] += row["n"]
                key = tuple(sorted((source.lower(), target.lower())))
                edge = edges.setdefault(key, {"a": key[0], "b": key[1], "n": 0, "types": {}, "first": None, "last": None})
                edge["n"] += row["n"]
                edge["types"][row["artefact_type"]] = edge["types"].get(row["artefact_type"], 0) + row["n"]
                for field, pick in (("first", min), ("last", max)):
                    if row[field] is not None:
                        edge[field] = row[field] if edge[field] is None else pick(edge[field], row[field])
    keep = sorted(nodes.values(), key=lambda node: -node["n"])[:max_nodes]
    kept = {node["id"] for node in keep}
    links = [edge for edge in edges.values() if edge["a"] in kept and edge["b"] in kept]
    return {"nodes": keep, "edges": links, "parties": len(nodes), "shown": len(keep)}


GENERIC_KEYS = (
    "source", "type", "mode", "permissions", "uid", "gid", "nlink", "inode", "atime", "ctime", "mtime",
    "carved", "filesystem", "fstype", "link_target",
)


def export_rows(case_id, flt, sort, limit=200000):
    """Rows for the CSV export: the fixed columns, then every attribute the filtered artefacts carry."""
    clause, params = artefact_filter(case_id, flt)
    order = ORDERS.get(sort, ORDERS["tree"])
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                f"""
                SELECT key, count(*) AS n
                FROM (SELECT attributes FROM artefacts WHERE {clause} LIMIT %s) a,
                     LATERAL jsonb_object_keys(a.attributes) AS key
                GROUP BY key
                ORDER BY n DESC, key
                LIMIT 120
                """,
                [*params, limit],
            )
            keys = [row["key"] for row in cur.fetchall() if row["key"] not in GENERIC_KEYS]
        with conn.cursor(name="fv_export") as cur:
            cur.itersize = 2000
            cur.execute(
                f"""
                SELECT id, main_category, sub_category, artefact_type, partition, volume, source_path, name,
                       size, mtime, md5, sha1, sha256, sha512, attributes
                FROM artefacts
                WHERE {clause}
                ORDER BY {order}
                LIMIT %s
                """,
                [*params, limit],
            )
            yield keys
            for row in cur:
                yield row


def get_artefact(artefact_id):
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, case_id, ingest_id, main_category, sub_category, artefact_type,
                       volume, source_path, name, meta_path, content_path,
                       size, md5, sha1, sha256, sha512, mtime, attributes, work_path, partition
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


def _hamming_hex(a, b):
    try:
        return bin(int(a, 16) ^ int(b, 16)).count("1")
    except (TypeError, ValueError):
        return 64


def similar_images(artefact_id, limit=50, max_distance=12):
    """Pictures whose perceptual hash is close to this one."""
    row = get_artefact(artefact_id)
    if not row:
        return None
    digest = ((row.get("attributes") or {}).get("dhash") or "").strip().lower()
    if not digest:
        with connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT attributes->>'dhash' AS dhash
                    FROM artefacts
                    WHERE case_id = %s AND artefact_type = 'image-hash'
                      AND source_path = %s AND attributes ? 'dhash'
                    LIMIT 1
                    """,
                    (row["case_id"], row.get("source_path")),
                )
                found = cur.fetchone()
                digest = ((found or {}).get("dhash") or "").strip().lower()
    if not digest:
        return {"artefact_id": artefact_id, "artefacts": []}
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, main_category, sub_category, artefact_type, partition, source_path, name,
                       size, md5, sha1, mtime, attributes
                FROM artefacts
                WHERE case_id = %s AND artefact_type = 'image-hash' AND id <> %s
                  AND attributes ? 'dhash'
                """,
                (row["case_id"], artefact_id),
            )
            rows = []
            for item in cur.fetchall():
                item = adapt(item)
                other = ((item.get("attributes") or {}).get("dhash") or "").strip().lower()
                distance = _hamming_hex(digest, other)
                if distance <= max_distance:
                    item["score"] = 1 - (distance / 64)
                    item["distance"] = distance
                    rows.append(item)
    rows.sort(key=lambda item: (item.get("distance", 64), item.get("id") or 0))
    return {"artefact_id": artefact_id, "artefacts": rows[:limit]}


def similar_artefacts(artefact_id, limit=50):
    """Artefacts whose extracted text is close to this one, using trigram similarity."""
    row = get_artefact(artefact_id)
    if not row:
        return None
    text = ""
    work = row.get("work_path")
    if work:
        path = os.path.join(work, "preview.txt")
        if os.path.isfile(path):
            with open(path, encoding="utf-8", errors="replace") as handle:
                text = handle.read(8000)
    if not text:
        return {"artefact_id": artefact_id, "artefacts": []}
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, main_category, sub_category, artefact_type, partition, source_path, name,
                       size, md5, sha1, mtime, similarity(preview_text, %s) AS score
                FROM artefacts
                WHERE case_id = %s AND id <> %s AND preview_text IS NOT NULL AND preview_text <> ''
                  AND preview_text %% %s
                ORDER BY score DESC, id
                LIMIT %s
                """,
                (text, row["case_id"], artefact_id, text, limit),
            )
            rows = [adapt(item) for item in cur.fetchall()]
    return {"artefact_id": artefact_id, "artefacts": rows}
