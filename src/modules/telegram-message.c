#include "sql.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int looks_text_byte(unsigned char c)
{
    return c == '\n' || c == '\r' || c == '\t' || (c >= 32 && c < 127) || c >= 0xc0;
}

/* Telegram stores each message as a TL blob. Readable UTF-8 runs inside it are kept as the body. */
static char *blob_text(const unsigned char *data, int n)
{
    fv_buf text;
    int i = 0;
    int runs = 0;

    fv_buf_init(&text);
    while (i < n) {
        int start = i;
        while (i < n && looks_text_byte(data[i]))
            i++;
        if (i - start >= 4) {
            if (runs)
                fv_buf_putc(&text, ' ');
            fv_buf_add(&text, (const char *)data + start, (size_t)(i - start));
            runs++;
        }
        if (i == start)
            i++;
    }
    if (!text.n) {
        fv_buf_free(&text);
        return NULL;
    }
    return fv_buf_steal(&text);
}

static int decode(const fv_module *mod, const fv_record *rec, fv_db *db)
{
    sqlite3_stmt *st;
    int hits = 0;

    if (!fv_db_has_table(db, "messages") || !fv_db_has_column(db, "messages", "data"))
        return 0;
    if (!fv_db_has_table(db, "users") && !fv_db_has_table(db, "chats") && !fv_db_has_table(db, "dialogs"))
        return 0;
    st = fv_db_prepare(db, "SELECT mid, uid, date, data, out FROM messages ORDER BY date, mid");
    if (!st)
        return 0;
    while (sqlite3_step(st) == SQLITE_ROW) {
        const unsigned char *blob = sqlite3_column_blob(st, 3);
        int n = sqlite3_column_bytes(st, 3);
        char *body = blob && n > 0 ? blob_text(blob, n) : NULL;
        fv_attrs *attrs;
        fv_buf text;
        long long when = sqlite3_column_int64(st, 2);
        int outgoing = sqlite3_column_int(st, 4);
        char uid[32];
        char name[80];

        if (!body)
            continue;
        attrs = fv_attrs_new();
        if (!attrs) {
            free(body);
            sqlite3_finalize(st);
            return -1;
        }
        fv_buf_init(&text);
        snprintf(uid, sizeof uid, "%lld", (long long)sqlite3_column_int64(st, 1));
        fv_note(attrs, &text, "from", outgoing ? "(this device)" : uid);
        fv_note(attrs, &text, "to", outgoing ? uid : "(this device)");
        fv_note(attrs, &text, "chat", uid);
        fv_note(attrs, &text, "body", body);
        fv_note(attrs, &text, "direction", outgoing ? "sent" : "received");
        fv_attrs_str(attrs, "event", "message sent");
        fv_note_time(attrs, &text, "sent", when);
        snprintf(name, sizeof name, "%s", body);
        fv_emit_entry(mod, rec, attrs, &text, name, when > 0 ? &when : NULL);
        hits++;
        fv_buf_free(&text);
        fv_attrs_free(attrs);
        free(body);
    }
    sqlite3_finalize(st);
    return hits;
}

static int run(const char *export_root, const fv_module *mod)
{
    return fv_db_run(export_root, mod, decode);
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "telegram-message",
        .main_category = "Communication",
        .sub_category = "Chats",
        .artefact_type = "telegram-message",
        .description = "Telegram message from the Android cache4.db database.",
        .version = "1",
        .run = run,
        .view = "record",
    };
    return fv_module_main(argc, argv, &mod);
}
