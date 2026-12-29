#include "sql.h"

#include "util.h"

#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

struct fv_db {
    sqlite3 *handle;
    char tmpdir[256];
    int wal;
};

int fv_is_sqlite(const fv_record *rec)
{
    return rec && rec->abs_content && rec->magic_len >= 16 && memcmp(rec->magic, "SQLite format 3", 16) == 0;
}

static int copy_to(const char *src, const char *dst)
{
    char buf[65536];
    int in = open(src, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    int out;

    if (in < 0)
        return -1;
    out = open(dst, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (out < 0) {
        close(in);
        return -1;
    }
    for (;;) {
        ssize_t n = read(in, buf, sizeof buf);
        ssize_t off = 0;
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            close(in);
            if (close(out) != 0 || n < 0)
                return -1;
            return 0;
        }
        while (off < n) {
            ssize_t w = write(out, buf + off, (size_t)(n - off));
            if (w < 0 && errno == EINTR)
                continue;
            if (w < 0) {
                close(in);
                close(out);
                return -1;
            }
            off += w;
        }
    }
}

static void remove_tmp(fv_db *db)
{
    static const char *const names[] = {"db", "db-wal", "db-shm", "db-journal"};
    char path[320];
    size_t i;

    if (!db->tmpdir[0])
        return;
    for (i = 0; i < sizeof names / sizeof names[0]; i++) {
        snprintf(path, sizeof path, "%s/%s", db->tmpdir, names[i]);
        unlink(path);
    }
    rmdir(db->tmpdir);
    db->tmpdir[0] = '\0';
}

/* A private copy with its log, so the log can be replayed without touching the export. */
static int open_with_wal(fv_db *db, const char *path, const char *wal)
{
    const char *base = getenv("TMPDIR");
    char copy[320];

    if (!base || !base[0])
        base = "/tmp";
    if (snprintf(db->tmpdir, sizeof db->tmpdir, "%s/fv-db-XXXXXX", base) >= (int)sizeof db->tmpdir ||
        !mkdtemp(db->tmpdir)) {
        db->tmpdir[0] = '\0';
        return -1;
    }
    snprintf(copy, sizeof copy, "%s/db", db->tmpdir);
    if (copy_to(path, copy) != 0) {
        remove_tmp(db);
        return -1;
    }
    snprintf(copy, sizeof copy, "%s/db-wal", db->tmpdir);
    if (copy_to(wal, copy) != 0) {
        remove_tmp(db);
        return -1;
    }
    snprintf(copy, sizeof copy, "%s/db", db->tmpdir);
    if (sqlite3_open_v2(copy, &db->handle, SQLITE_OPEN_READWRITE, NULL) != SQLITE_OK) {
        sqlite3_close(db->handle);
        db->handle = NULL;
        remove_tmp(db);
        return -1;
    }
    db->wal = 1;
    return 0;
}

static int open_immutable(fv_db *db, const char *path)
{
    fv_buf uri;
    const unsigned char *p;
    int rc;

    fv_buf_init(&uri);
    if (fv_buf_cstr(&uri, "file:") != 0)
        return -1;
    for (p = (const unsigned char *)path; *p; p++) {
        int plain = (*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') || *p == '/' ||
                    *p == '.' || *p == '-' || *p == '_' || *p == '~';
        if ((plain ? fv_buf_putc(&uri, (char)*p) : fv_buf_printf(&uri, "%%%02X", *p)) != 0) {
            fv_buf_free(&uri);
            return -1;
        }
    }
    if (fv_buf_cstr(&uri, "?mode=ro&immutable=1") != 0) {
        fv_buf_free(&uri);
        return -1;
    }
    rc = sqlite3_open_v2(uri.d, &db->handle, SQLITE_OPEN_READONLY | SQLITE_OPEN_URI, NULL);
    fv_buf_free(&uri);
    if (rc != SQLITE_OK) {
        sqlite3_close(db->handle);
        db->handle = NULL;
        return -1;
    }
    return 0;
}

fv_db *fv_db_open(const fv_record *rec)
{
    fv_db *db;
    char wal[4200];
    struct stat st;
    sqlite3_stmt *probe = NULL;

    if (!fv_is_sqlite(rec))
        return NULL;
    db = calloc(1, sizeof *db);
    if (!db)
        return NULL;
    if (snprintf(wal, sizeof wal, "%s-wal", rec->abs_content) < (int)sizeof wal && lstat(wal, &st) == 0 &&
        S_ISREG(st.st_mode) && st.st_size > 0)
        open_with_wal(db, rec->abs_content, wal);
    if (!db->handle && open_immutable(db, rec->abs_content) != 0) {
        free(db);
        return NULL;
    }
    sqlite3_busy_timeout(db->handle, 2000);
    /* A file with the right header can still be damaged. Reading the schema finds out. */
    if (sqlite3_prepare_v2(db->handle, "SELECT count(*) FROM sqlite_master", -1, &probe, NULL) != SQLITE_OK ||
        sqlite3_step(probe) != SQLITE_ROW) {
        sqlite3_finalize(probe);
        fv_db_close(db);
        return NULL;
    }
    sqlite3_finalize(probe);
    return db;
}

void fv_db_close(fv_db *db)
{
    if (!db)
        return;
    if (db->handle)
        sqlite3_close(db->handle);
    remove_tmp(db);
    free(db);
}

sqlite3 *fv_db_handle(fv_db *db)
{
    return db ? db->handle : NULL;
}

int fv_db_used_wal(const fv_db *db)
{
    return db && db->wal;
}

int fv_db_has_table(fv_db *db, const char *table)
{
    sqlite3_stmt *st = NULL;
    int found = 0;

    if (!db || !table)
        return 0;
    if (sqlite3_prepare_v2(db->handle,
                           "SELECT 1 FROM sqlite_master WHERE type IN ('table','view') AND lower(name) = lower(?1)", -1,
                           &st, NULL) != SQLITE_OK)
        return 0;
    sqlite3_bind_text(st, 1, table, -1, SQLITE_STATIC);
    found = sqlite3_step(st) == SQLITE_ROW;
    sqlite3_finalize(st);
    return found;
}

int fv_db_has_column(fv_db *db, const char *table, const char *column)
{
    sqlite3_stmt *st = NULL;
    int found = 0;

    if (!db || !table || !column)
        return 0;
    if (sqlite3_prepare_v2(db->handle, "SELECT 1 FROM pragma_table_info(?1) WHERE lower(name) = lower(?2)", -1, &st,
                           NULL) != SQLITE_OK)
        return 0;
    sqlite3_bind_text(st, 1, table, -1, SQLITE_STATIC);
    sqlite3_bind_text(st, 2, column, -1, SQLITE_STATIC);
    found = sqlite3_step(st) == SQLITE_ROW;
    sqlite3_finalize(st);
    return found;
}

sqlite3_stmt *fv_db_prepare(fv_db *db, const char *sql)
{
    sqlite3_stmt *st = NULL;

    if (!db || sqlite3_prepare_v2(db->handle, sql, -1, &st, NULL) != SQLITE_OK) {
        sqlite3_finalize(st);
        return NULL;
    }
    return st;
}

const char *fv_db_text(sqlite3_stmt *st, int column)
{
    const unsigned char *text;

    if (sqlite3_column_type(st, column) == SQLITE_NULL)
        return NULL;
    text = sqlite3_column_text(st, column);
    return text ? (const char *)text : NULL;
}

int fv_clock_unix(int clock, sqlite3_stmt *st, int column, long long *out)
{
    int type = sqlite3_column_type(st, column);
    long long v;
    double d;

    if (type == SQLITE_NULL || type == SQLITE_BLOB)
        return 0;
    if (type == SQLITE_TEXT) {
        const char *text = (const char *)sqlite3_column_text(st, column);
        char *end = NULL;
        if (!text || !text[0])
            return 0;
        if (fv_iso_unix(text, out))
            return 1;
        d = strtod(text, &end);
        if (end == text || *end)
            return 0;
    } else {
        d = sqlite3_column_double(st, column);
    }
    v = type == SQLITE_INTEGER ? sqlite3_column_int64(st, column) : (long long)d;
    if (v <= 0)
        return 0;
    switch (clock) {
    case FV_CLOCK_UNIX:
        *out = v;
        return v < 8000000000LL;
    case FV_CLOCK_UNIX_MS:
        *out = v / 1000;
        return *out > 0 && *out < 8000000000LL;
    case FV_CLOCK_UNIX_US:
        return fv_prtime_unix(v, out);
    case FV_CLOCK_UNIX_ANY:
        if (v < 100000000000LL)
            *out = v;
        else if (v < 100000000000000LL)
            *out = v / 1000;
        else
            *out = v / 1000000;
        return *out > 0 && *out < 8000000000LL;
    case FV_CLOCK_WEBKIT:
        return fv_webkit_unix(v, out);
    case FV_CLOCK_MAC:
        return fv_mactime_unix(d, out);
    case FV_CLOCK_FILETIME:
        return fv_filetime_unix((uint64_t)v, out);
    default:
        return 0;
    }
}

/* Whether word is one of the space-separated words of list. */
static int in_list(const char *list, const char *word)
{
    size_t n = strlen(word);

    while (list && *list) {
        const char *end = strchr(list, ' ');
        size_t len = end ? (size_t)(end - list) : strlen(list);
        if (len == n && strncasecmp(list, word, n) == 0)
            return 1;
        list += len;
        while (*list == ' ')
            list++;
    }
    return 0;
}

int fv_db_matches(fv_db *db, const fv_db_query *query)
{
    const char *p;

    for (p = query->tables; p && *p;) {
        char word[128];
        size_t len = strcspn(p, " ");
        if (len >= sizeof word)
            return 0;
        memcpy(word, p, len);
        word[len] = '\0';
        if (!fv_db_has_table(db, word))
            return 0;
        p += len;
        while (*p == ' ')
            p++;
    }
    for (p = query->columns; p && *p;) {
        char word[160];
        char *dot;
        size_t len = strcspn(p, " ");
        if (len >= sizeof word)
            return 0;
        memcpy(word, p, len);
        word[len] = '\0';
        dot = strchr(word, '.');
        if (!dot)
            return 0;
        *dot = '\0';
        if (!fv_db_has_column(db, word, dot + 1))
            return 0;
        p += len;
        while (*p == ' ')
            p++;
    }
    return 1;
}

#define FV_DB_MAX_ROWS 200000
#define FV_DB_MAX_VALUE 8192

static void row_hit(const fv_module *mod, const fv_record *rec, sqlite3_stmt *st, const fv_db_query *q)
{
    fv_attrs *attrs = fv_attrs_new();
    fv_buf text;
    fv_hit hit;
    char name[256];
    int cols = sqlite3_column_count(st);
    int i;

    if (!attrs)
        return;
    memset(&hit, 0, sizeof hit);
    fv_buf_init(&text);
    name[0] = '\0';
    hit.entry = 1;
    if (q->event)
        fv_attrs_str(attrs, "event", q->event);
    for (i = 0; i < cols; i++) {
        const char *col = sqlite3_column_name(st, i);
        int type = sqlite3_column_type(st, i);
        int is_event = q->time && strcasecmp(q->time, col) == 0;

        if (!col || type == SQLITE_NULL)
            continue;
        if (is_event || in_list(q->times, col)) {
            long long t;
            char iso[40];
            if (!fv_clock_unix(q->clock, st, i, &t))
                continue;
            fv_time_iso(t, iso, sizeof iso);
            fv_attrs_str(attrs, col, iso);
            fv_buf_printf(&text, "%s: %s\n", col, iso);
            if (is_event) {
                hit.time = t;
                hit.has_time = 1;
            }
            continue;
        }
        if (type == SQLITE_INTEGER) {
            long long v = sqlite3_column_int64(st, i);
            fv_attrs_i64(attrs, col, v);
            fv_buf_printf(&text, "%s: %lld\n", col, v);
        } else if (type == SQLITE_FLOAT) {
            /* A real number stays a number, so a position can be placed on the map. */
            double v = sqlite3_column_double(st, i);
            char num[40];
            if (!isfinite(v))
                continue;
            snprintf(num, sizeof num, "%.10g", v);
            fv_attrs_raw(attrs, col, num);
            fv_buf_printf(&text, "%s: %s\n", col, num);
        } else if (type == SQLITE_BLOB) {
            const unsigned char *blob = sqlite3_column_blob(st, i);
            int n = sqlite3_column_bytes(st, i);
            char hex[130];
            int k;
            if (!blob || n <= 0)
                continue;
            for (k = 0; k < n && k < 64; k++)
                snprintf(hex + k * 2, 3, "%02x", blob[k]);
            fv_attrs_str(attrs, col, hex);
            fv_buf_printf(&text, "%s: %s%s\n", col, hex, n > 64 ? "..." : "");
        } else {
            const char *value = (const char *)sqlite3_column_text(st, i);
            size_t len;
            char *cut = NULL;
            if (!value || !value[0])
                continue;
            len = strlen(value);
            if (len > FV_DB_MAX_VALUE) {
                /* Keep whole characters: step back off any continuation byte. */
                len = FV_DB_MAX_VALUE;
                while (len > 0 && ((unsigned char)value[len] & 0xc0) == 0x80)
                    len--;
                cut = malloc(len + 1);
                if (cut) {
                    memcpy(cut, value, len);
                    cut[len] = '\0';
                    value = cut;
                }
            }
            fv_attrs_str(attrs, col, value);
            fv_buf_printf(&text, "%s: %s\n", col, value);
            free(cut);
        }
    }
    /* The order of q->name is a preference, not the order of the result columns. */
    if (q->name) {
        const char *p = q->name;
        int found = 0;
        while (*p && !found) {
            char word[64];
            size_t len = strcspn(p, " ");
            if (len < sizeof word) {
                memcpy(word, p, len);
                word[len] = '\0';
                for (i = 0; i < cols && !found; i++) {
                    const char *col = sqlite3_column_name(st, i);
                    const char *value;
                    if (!col || strcasecmp(col, word) != 0 || sqlite3_column_type(st, i) != SQLITE_TEXT)
                        continue;
                    value = (const char *)sqlite3_column_text(st, i);
                    if (value && value[0]) {
                        size_t keep = strlen(value);
                        if (keep >= sizeof name) {
                            keep = sizeof name - 1;
                            while (keep > 0 && ((unsigned char)value[keep] & 0xc0) == 0x80)
                                keep--;
                        }
                        memcpy(name, value, keep);
                        name[keep] = '\0';
                        found = 1;
                    }
                }
            }
            p += len;
            while (*p == ' ')
                p++;
        }
    }
    hit.name = name[0] ? name : NULL;
    hit.text = text.d ? text.d : "";
    fv_emit_hit(mod, rec, attrs, &hit);
    fv_buf_free(&text);
    fv_attrs_free(attrs);
}

int fv_db_emit_rows(const fv_module *mod, const fv_record *rec, fv_db *db, const fv_db_query *query)
{
    sqlite3_stmt *st;
    int rows = 0;
    int rc;

    if (!fv_db_matches(db, query))
        return 0;
    st = fv_db_prepare(db, query->sql);
    if (!st) {
        fprintf(stderr, "%s: %s: %s\n", mod->artefact_type, rec->source_path ? rec->source_path : "?",
                sqlite3_errmsg(fv_db_handle(db)));
        return 0;
    }
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        if (rows >= FV_DB_MAX_ROWS) {
            fprintf(stderr, "%s: %s: stopped after %d rows\n", mod->artefact_type,
                    rec->source_path ? rec->source_path : "?", rows);
            break;
        }
        row_hit(mod, rec, st, query);
        rows++;
    }
    if (rc != SQLITE_ROW && rc != SQLITE_DONE)
        fprintf(stderr, "%s: %s: %s\n", mod->artefact_type, rec->source_path ? rec->source_path : "?",
                sqlite3_errmsg(fv_db_handle(db)));
    sqlite3_finalize(st);
    return rows;
}

struct db_scan {
    const fv_module *mod;
    fv_db_decode decode;
    int hits;
};

static int on_record(const fv_record *rec, void *user)
{
    struct db_scan *scan = user;
    fv_db *db;
    int n;

    if (!fv_is_file(rec) || !fv_is_sqlite(rec))
        return 0;
    db = fv_db_open(rec);
    if (!db)
        return 0;
    n = scan->decode(scan->mod, rec, db);
    fv_db_close(db);
    if (n > 0)
        scan->hits += n;
    return 0;
}

int fv_db_run(const char *export_root, const fv_module *mod, fv_db_decode decode)
{
    struct db_scan scan;

    scan.mod = mod;
    scan.decode = decode;
    scan.hits = 0;
    if (fv_walk(export_root, on_record, &scan) != 0) {
        fprintf(stderr, "%s: %s\n", mod->artefact_type, fv_walk_error());
        return -1;
    }
    return scan.hits;
}

static const fv_db_query *g_queries;
static size_t g_query_count;

static int decode_queries(const fv_module *mod, const fv_record *rec, fv_db *db)
{
    size_t i;

    for (i = 0; i < g_query_count; i++) {
        if (fv_db_matches(db, &g_queries[i]))
            return fv_db_emit_rows(mod, rec, db, &g_queries[i]);
    }
    return 0;
}

static int run_queries(const char *export_root, const fv_module *mod)
{
    return fv_db_run(export_root, mod, decode_queries);
}

int fv_db_module_main(int argc, char **argv, fv_module *mod, const fv_db_query *queries, size_t count)
{
    g_queries = queries;
    g_query_count = count;
    mod->run = run_queries;
    if (!mod->view)
        mod->view = "record";
    return fv_module_main(argc, argv, mod);
}
