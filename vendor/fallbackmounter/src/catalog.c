#include "internal.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "sqlite3.h"

static pthread_mutex_t cat_mu = PTHREAD_MUTEX_INITIALIZER;
static FILE *cat_csv;
static sqlite3 *cat_db;
static sqlite3_stmt *cat_ins;
static int cat_rows;

static const char *const cat_cols[] = {
    "path",          "exported",     "volume",        "filesystem",   "name",         "type",
    "mode",          "permissions",  "uid",           "gid",          "size",         "nlink",
    "inode",         "rdev",         "blocks",        "blksize",      "atime",        "atime_nsec",
    "mtime",         "mtime_nsec",   "ctime",         "ctime_nsec",   "hash_limit",   "md5",
    "sha1",          "hash_skipped", "link",          "error",        "fs_meta",      "offset",
    "length",        "how",          "puid",          "format",       "pronom",
};

static void csv_field(FILE *fp, const char *s)
{
    const unsigned char *p;

    if (!s) {
        return;
    }
    if (!strpbrk(s, ",\"\n\r")) {
        fputs(s, fp);
        return;
    }
    fputc('"', fp);
    for (p = (const unsigned char *)s; *p; p++) {
        if (*p == '"')
            fputc('"', fp);
        fputc(*p, fp);
    }
    fputc('"', fp);
}

static void csv_u(FILE *fp, unsigned long long v, int have)
{
    if (have)
        fprintf(fp, "%llu", v);
}

static void bind_text(sqlite3_stmt *st, int i, const char *s)
{
    if (s && s[0])
        sqlite3_bind_text(st, i, s, -1, SQLITE_TRANSIENT);
    else
        sqlite3_bind_null(st, i);
}

static void bind_i64(sqlite3_stmt *st, int i, long long v, int have)
{
    if (have)
        sqlite3_bind_int64(st, i, v);
    else
        sqlite3_bind_null(st, i);
}

int fm_catalog_open(const char *csv_path, const char *sqlite_path, char *err, size_t errlen)
{
    int i;
    char *sql_err = NULL;
    char sql[2048];
    size_t n = 0;

    fm_catalog_close();
    if ((!csv_path || !csv_path[0]) && (!sqlite_path || !sqlite_path[0]))
        return 0;
    if (csv_path && csv_path[0]) {
        cat_csv = fopen(csv_path, "w");
        if (!cat_csv) {
            snprintf(err, errlen, "cannot write %s", csv_path);
            return -1;
        }
        for (i = 0; i < (int)(sizeof cat_cols / sizeof cat_cols[0]); i++)
            fprintf(cat_csv, "%s%s", i ? "," : "", cat_cols[i]);
        fputc('\n', cat_csv);
    }
    if (sqlite_path && sqlite_path[0]) {
        unlink(sqlite_path);
        if (sqlite3_open(sqlite_path, &cat_db) != SQLITE_OK) {
            snprintf(err, errlen, "cannot create %s", sqlite_path);
            fm_catalog_close();
            return -1;
        }
        n += (size_t)snprintf(sql + n, sizeof sql - n, "CREATE TABLE entries(");
        for (i = 0; i < (int)(sizeof cat_cols / sizeof cat_cols[0]); i++) {
            const char *kind = "TEXT";
            if (strcmp(cat_cols[i], "path") == 0)
                kind = "TEXT PRIMARY KEY";
            else if (strcmp(cat_cols[i], "mode") == 0 || strcmp(cat_cols[i], "permissions") == 0 ||
                     strcmp(cat_cols[i], "uid") == 0 || strcmp(cat_cols[i], "gid") == 0 ||
                     strcmp(cat_cols[i], "size") == 0 || strcmp(cat_cols[i], "nlink") == 0 ||
                     strcmp(cat_cols[i], "inode") == 0 || strcmp(cat_cols[i], "rdev") == 0 ||
                     strcmp(cat_cols[i], "blocks") == 0 || strcmp(cat_cols[i], "blksize") == 0 ||
                     strcmp(cat_cols[i], "atime") == 0 || strcmp(cat_cols[i], "atime_nsec") == 0 ||
                     strcmp(cat_cols[i], "mtime") == 0 || strcmp(cat_cols[i], "mtime_nsec") == 0 ||
                     strcmp(cat_cols[i], "ctime") == 0 || strcmp(cat_cols[i], "ctime_nsec") == 0 ||
                     strcmp(cat_cols[i], "hash_limit") == 0 || strcmp(cat_cols[i], "offset") == 0 ||
                     strcmp(cat_cols[i], "length") == 0)
                kind = "INTEGER";
            n += (size_t)snprintf(sql + n, sizeof sql - n, "%s%s %s", i ? "," : "", cat_cols[i], kind);
        }
        snprintf(sql + n, sizeof sql - n, ")");
        if (sqlite3_exec(cat_db, "PRAGMA journal_mode=WAL", NULL, NULL, &sql_err) != SQLITE_OK ||
            sqlite3_exec(cat_db, sql, NULL, NULL, &sql_err) != SQLITE_OK ||
            sqlite3_exec(cat_db, "BEGIN", NULL, NULL, &sql_err) != SQLITE_OK) {
            snprintf(err, errlen, "cannot create %s%s%s", sqlite_path, sql_err ? ": " : "", sql_err ? sql_err : "");
            sqlite3_free(sql_err);
            fm_catalog_close();
            return -1;
        }
        n = 0;
        n += (size_t)snprintf(sql + n, sizeof sql - n, "INSERT INTO entries(");
        for (i = 0; i < (int)(sizeof cat_cols / sizeof cat_cols[0]); i++)
            n += (size_t)snprintf(sql + n, sizeof sql - n, "%s%s", i ? "," : "", cat_cols[i]);
        n += (size_t)snprintf(sql + n, sizeof sql - n, ") VALUES(");
        for (i = 0; i < (int)(sizeof cat_cols / sizeof cat_cols[0]); i++)
            n += (size_t)snprintf(sql + n, sizeof sql - n, "%s?", i ? "," : "");
        snprintf(sql + n, sizeof sql - n, ")");
        if (sqlite3_prepare_v2(cat_db, sql, -1, &cat_ins, NULL) != SQLITE_OK) {
            snprintf(err, errlen, "cannot prepare the metadata insert");
            fm_catalog_close();
            return -1;
        }
    }
    cat_rows = 0;
    return 0;
}

void fm_catalog_close(void)
{
    pthread_mutex_lock(&cat_mu);
    if (cat_ins) {
        sqlite3_finalize(cat_ins);
        cat_ins = NULL;
    }
    if (cat_db) {
        sqlite3_exec(cat_db, "COMMIT", NULL, NULL, NULL);
        sqlite3_close(cat_db);
        cat_db = NULL;
    }
    if (cat_csv) {
        fclose(cat_csv);
        cat_csv = NULL;
    }
    cat_rows = 0;
    pthread_mutex_unlock(&cat_mu);
}

int fm_catalog_wanted(void)
{
    return cat_csv != NULL || cat_db != NULL;
}

void fm_catalog_put(const struct fm_catalog_row *row)
{
    if (!row || (!cat_csv && !cat_ins))
        return;
    pthread_mutex_lock(&cat_mu);
    if (cat_csv) {
        csv_field(cat_csv, row->path);
        fputc(',', cat_csv);
        csv_field(cat_csv, row->exported);
        fputc(',', cat_csv);
        csv_field(cat_csv, row->volume);
        fputc(',', cat_csv);
        csv_field(cat_csv, row->filesystem);
        fputc(',', cat_csv);
        csv_field(cat_csv, row->name);
        fputc(',', cat_csv);
        csv_field(cat_csv, row->type);
        fputc(',', cat_csv);
        csv_u(cat_csv, row->mode, row->have_stat);
        fputc(',', cat_csv);
        csv_u(cat_csv, row->permissions, row->have_stat);
        fputc(',', cat_csv);
        csv_u(cat_csv, row->uid, row->have_stat);
        fputc(',', cat_csv);
        csv_u(cat_csv, row->gid, row->have_stat);
        fputc(',', cat_csv);
        csv_u(cat_csv, row->size, row->have_stat || row->have_carve);
        fputc(',', cat_csv);
        csv_u(cat_csv, row->nlink, row->have_stat);
        fputc(',', cat_csv);
        csv_u(cat_csv, row->inode, row->have_stat);
        fputc(',', cat_csv);
        csv_u(cat_csv, row->rdev, row->have_stat);
        fputc(',', cat_csv);
        csv_u(cat_csv, row->blocks, row->have_stat);
        fputc(',', cat_csv);
        csv_u(cat_csv, row->blksize, row->have_stat);
        fputc(',', cat_csv);
        if (row->have_stat)
            fprintf(cat_csv, "%lld", row->atime);
        fputc(',', cat_csv);
        if (row->have_stat)
            fprintf(cat_csv, "%ld", row->atime_nsec);
        fputc(',', cat_csv);
        if (row->have_stat)
            fprintf(cat_csv, "%lld", row->mtime);
        fputc(',', cat_csv);
        if (row->have_stat)
            fprintf(cat_csv, "%ld", row->mtime_nsec);
        fputc(',', cat_csv);
        if (row->have_stat)
            fprintf(cat_csv, "%lld", row->ctime);
        fputc(',', cat_csv);
        if (row->have_stat)
            fprintf(cat_csv, "%ld", row->ctime_nsec);
        fputc(',', cat_csv);
        csv_u(cat_csv, row->hash_limit, row->have_hash_limit);
        fputc(',', cat_csv);
        csv_field(cat_csv, row->md5);
        fputc(',', cat_csv);
        csv_field(cat_csv, row->sha1);
        fputc(',', cat_csv);
        csv_field(cat_csv, row->hash_skipped);
        fputc(',', cat_csv);
        csv_field(cat_csv, row->link);
        fputc(',', cat_csv);
        csv_field(cat_csv, row->error);
        fputc(',', cat_csv);
        csv_field(cat_csv, row->fs_meta);
        fputc(',', cat_csv);
        if (row->have_carve)
            fprintf(cat_csv, "%lld", row->offset);
        fputc(',', cat_csv);
        if (row->have_carve)
            fprintf(cat_csv, "%lld", row->length);
        fputc(',', cat_csv);
        csv_field(cat_csv, row->how);
        fputc(',', cat_csv);
        csv_field(cat_csv, row->puid);
        fputc(',', cat_csv);
        csv_field(cat_csv, row->format);
        fputc(',', cat_csv);
        csv_field(cat_csv, row->pronom);
        fputc('\n', cat_csv);
    }
    if (cat_ins) {
        sqlite3_reset(cat_ins);
        sqlite3_clear_bindings(cat_ins);
        bind_text(cat_ins, 1, row->path);
        bind_text(cat_ins, 2, row->exported);
        bind_text(cat_ins, 3, row->volume);
        bind_text(cat_ins, 4, row->filesystem);
        bind_text(cat_ins, 5, row->name);
        bind_text(cat_ins, 6, row->type);
        bind_i64(cat_ins, 7, row->mode, row->have_stat);
        bind_i64(cat_ins, 8, row->permissions, row->have_stat);
        bind_i64(cat_ins, 9, (long long)row->uid, row->have_stat);
        bind_i64(cat_ins, 10, (long long)row->gid, row->have_stat);
        bind_i64(cat_ins, 11, (long long)row->size, row->have_stat || row->have_carve);
        bind_i64(cat_ins, 12, (long long)row->nlink, row->have_stat);
        bind_i64(cat_ins, 13, (long long)row->inode, row->have_stat);
        bind_i64(cat_ins, 14, (long long)row->rdev, row->have_stat);
        bind_i64(cat_ins, 15, (long long)row->blocks, row->have_stat);
        bind_i64(cat_ins, 16, (long long)row->blksize, row->have_stat);
        bind_i64(cat_ins, 17, row->atime, row->have_stat);
        bind_i64(cat_ins, 18, row->atime_nsec, row->have_stat);
        bind_i64(cat_ins, 19, row->mtime, row->have_stat);
        bind_i64(cat_ins, 20, row->mtime_nsec, row->have_stat);
        bind_i64(cat_ins, 21, row->ctime, row->have_stat);
        bind_i64(cat_ins, 22, row->ctime_nsec, row->have_stat);
        bind_i64(cat_ins, 23, (long long)row->hash_limit, row->have_hash_limit);
        bind_text(cat_ins, 24, row->md5);
        bind_text(cat_ins, 25, row->sha1);
        bind_text(cat_ins, 26, row->hash_skipped);
        bind_text(cat_ins, 27, row->link);
        bind_text(cat_ins, 28, row->error);
        bind_text(cat_ins, 29, row->fs_meta);
        bind_i64(cat_ins, 30, row->offset, row->have_carve);
        bind_i64(cat_ins, 31, row->length, row->have_carve);
        bind_text(cat_ins, 32, row->how);
        bind_text(cat_ins, 33, row->puid);
        bind_text(cat_ins, 34, row->format);
        bind_text(cat_ins, 35, row->pronom);
        sqlite3_step(cat_ins);
        cat_rows++;
        if (cat_rows >= 512) {
            sqlite3_exec(cat_db, "COMMIT", NULL, NULL, NULL);
            sqlite3_exec(cat_db, "BEGIN", NULL, NULL, NULL);
            cat_rows = 0;
        }
    }
    pthread_mutex_unlock(&cat_mu);
}
