#include "sql.h"
#include "util.h"

#include <stdio.h>
#include <string.h>

#define MAX_COUNTED_TABLES 400

static long long pragma_i64(fv_db *db, const char *sql)
{
    sqlite3_stmt *st = fv_db_prepare(db, sql);
    long long v = 0;

    if (!st)
        return 0;
    if (sqlite3_step(st) == SQLITE_ROW)
        v = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return v;
}

/* Row count of one table. The name comes from the evidence, so it is quoted as an identifier. */
static long long count_rows(fv_db *db, const char *table)
{
    fv_buf sql;
    const char *p;
    sqlite3_stmt *st;
    long long rows = -1;

    fv_buf_init(&sql);
    fv_buf_cstr(&sql, "SELECT count(*) FROM \"");
    for (p = table; *p; p++) {
        if (*p == '"')
            fv_buf_putc(&sql, '"');
        fv_buf_putc(&sql, *p);
    }
    fv_buf_putc(&sql, '"');
    st = sql.d ? fv_db_prepare(db, sql.d) : NULL;
    fv_buf_free(&sql);
    if (!st)
        return -1;
    if (sqlite3_step(st) == SQLITE_ROW)
        rows = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return rows;
}

static void column_names(fv_db *db, const char *table, fv_buf *out)
{
    sqlite3_stmt *st = fv_db_prepare(db, "SELECT name FROM pragma_table_info(?1)");
    int first = 1;

    if (!st)
        return;
    sqlite3_bind_text(st, 1, table, -1, SQLITE_STATIC);
    while (sqlite3_step(st) == SQLITE_ROW) {
        const char *name = fv_db_text(st, 0);
        if (!name)
            continue;
        if (!first)
            fv_buf_cstr(out, ", ");
        fv_buf_cstr(out, name);
        first = 0;
    }
    sqlite3_finalize(st);
}

static int decode(const fv_module *mod, const fv_record *rec, fv_db *db)
{
    static const char *const heads[] = {"table", "kind", "rows", "columns"};
    fv_table *table = fv_table_new(4, heads);
    fv_attrs *attrs = fv_attrs_new();
    sqlite3_stmt *st;
    fv_buf text;
    fv_hit hit;
    long long tables = 0;
    long long total_rows = 0;

    if (!table || !attrs) {
        fv_table_free(table);
        fv_attrs_free(attrs);
        return -1;
    }
    fv_buf_init(&text);
    st = fv_db_prepare(db, "SELECT name, type, sql FROM sqlite_master WHERE type IN ('table','view') "
                           "AND name NOT LIKE 'sqlite_%' ORDER BY name");
    while (st && sqlite3_step(st) == SQLITE_ROW) {
        const char *name = fv_db_text(st, 0);
        const char *kind = fv_db_text(st, 1);
        const char *sql = fv_db_text(st, 2);
        const char *cells[4];
        char rows_text[32];
        fv_buf cols;
        long long rows = -1;

        if (!name)
            continue;
        tables++;
        fv_buf_init(&cols);
        column_names(db, name, &cols);
        if (tables <= MAX_COUNTED_TABLES && kind && strcmp(kind, "table") == 0)
            rows = count_rows(db, name);
        if (rows >= 0) {
            snprintf(rows_text, sizeof rows_text, "%lld", rows);
            total_rows += rows;
        } else {
            rows_text[0] = '\0';
        }
        cells[0] = name;
        cells[1] = kind ? kind : "";
        cells[2] = rows_text;
        cells[3] = cols.d ? cols.d : "";
        fv_table_row(table, cells);
        if (sql)
            fv_buf_printf(&text, "%s;\n\n", sql);
        fv_buf_free(&cols);
    }
    sqlite3_finalize(st);

    fv_enrich_metadata(rec, attrs);
    fv_attrs_i64(attrs, "tables", tables);
    fv_attrs_i64(attrs, "rows", total_rows);
    fv_attrs_i64(attrs, "page_size", pragma_i64(db, "PRAGMA page_size"));
    fv_attrs_i64(attrs, "pages", pragma_i64(db, "PRAGMA page_count"));
    fv_attrs_i64(attrs, "free_pages", pragma_i64(db, "PRAGMA freelist_count"));
    fv_attrs_i64(attrs, "user_version", pragma_i64(db, "PRAGMA user_version"));
    fv_attrs_i64(attrs, "application_id", pragma_i64(db, "PRAGMA application_id"));
    fv_attrs_bool(attrs, "write_ahead_log", fv_db_used_wal(db));

    memset(&hit, 0, sizeof hit);
    hit.table = fv_table_json(table);
    hit.text = text.d ? text.d : "";
    fv_emit_hit(mod, rec, attrs, &hit);
    fv_buf_free(&text);
    fv_table_free(table);
    fv_attrs_free(attrs);
    return 1;
}

static int run(const char *export_root, const fv_module *mod)
{
    return fv_db_run(export_root, mod, decode);
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "sqlite-database",
        .main_category = "Databases",
        .sub_category = "SQLite",
        .artefact_type = "sqlite-database",
        .description = "SQLite database, recognised by its header, with its tables, columns, row counts and schema.",
        .version = "1",
        .run = run,
        .view = "table",
    };
    return fv_module_main(argc, argv, &mod);
}
