#ifndef FV_SQL_H
#define FV_SQL_H

#include "fv.h"

#include <sqlite3.h>

/*
 * Evidence databases are never opened for writing. A database with no
 * write-ahead log is opened in place as immutable. One with a log is copied,
 * log included, to a private directory and opened there, so rows that only
 * exist in the log are read and the evidence copy is left as it was.
 */
typedef struct fv_db fv_db;

int fv_is_sqlite(const fv_record *rec);
fv_db *fv_db_open(const fv_record *rec);
void fv_db_close(fv_db *db);
sqlite3 *fv_db_handle(fv_db *db);
int fv_db_used_wal(const fv_db *db);
int fv_db_has_table(fv_db *db, const char *table);
int fv_db_has_column(fv_db *db, const char *table, const char *column);
sqlite3_stmt *fv_db_prepare(fv_db *db, const char *sql);
const char *fv_db_text(sqlite3_stmt *st, int column);

/* How a stored number counts time. */
enum fv_clock {
    FV_CLOCK_UNIX,    /* seconds since 1970, or an ISO 8601 text */
    FV_CLOCK_UNIX_MS, /* milliseconds since 1970 */
    FV_CLOCK_UNIX_US, /* microseconds since 1970 */
    FV_CLOCK_UNIX_ANY, /* seconds, milliseconds or microseconds since 1970, told apart by size */
    FV_CLOCK_WEBKIT,  /* microseconds since 1601 */
    FV_CLOCK_MAC,     /* seconds since 2001 */
    FV_CLOCK_FILETIME /* 100 ns since 1601 */
};

int fv_clock_unix(int clock, sqlite3_stmt *st, int column, long long *out);

/*
 * One query whose rows each become one hit. Every result column is kept as an
 * attribute under its own name, so the SQL text decides what the hit carries.
 */
typedef struct fv_db_query {
    const char *tables;  /* tables that must all exist, separated by spaces */
    const char *columns; /* table.column pairs that must all exist, separated by spaces */
    const char *sql;
    const char *name;    /* result columns tried in turn for the name of the hit */
    const char *time;    /* result column with the time of the event */
    const char *times;   /* further result columns on the same clock */
    int clock;
    const char *event;   /* what the event time records, kept as the attribute "event" */
} fv_db_query;

int fv_db_matches(fv_db *db, const fv_db_query *query);
/* Returns the hits emitted, 0 when the database does not match, or -1. */
int fv_db_emit_rows(const fv_module *mod, const fv_record *rec, fv_db *db, const fv_db_query *query);

/* Walk the export and call decode for every SQLite database. decode returns the hits it emitted, or -1. */
typedef int (*fv_db_decode)(const fv_module *mod, const fv_record *rec, fv_db *db);
int fv_db_run(const char *export_root, const fv_module *mod, fv_db_decode decode);

/*
 * main() of a module that is nothing but queries. The queries are tried in
 * order against every database and the first one that matches is used, so
 * two layouts of the same table are written as two queries.
 */
int fv_db_module_main(int argc, char **argv, fv_module *mod, const fv_db_query *queries, size_t count);

#endif
