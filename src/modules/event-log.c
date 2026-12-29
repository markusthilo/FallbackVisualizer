#include "fv.h"

#include "evtx.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_EVTX (4096ull * 1024ull * 1024ull)
#define MAX_KINDS 4000

/* One provider and event id, counted over the whole log. */
struct kind {
    char *provider;
    long id;
    long count;
    long long first;
    long long last;
    int has_time;
};

struct tally {
    struct kind *kinds;
    size_t n;
    size_t cap;
    long records;
    long long first;
    long long last;
    int has_time;
    char *channel;
    char *computer;
};

static int on_event(const fv_evtx_record *ev, void *user)
{
    struct tally *t = user;
    char *provider = fv_xml_attr(ev->xml, "Provider", "Name");
    char *event_id = fv_xml_text(ev->xml, "EventID");
    long id = event_id ? strtol(event_id, NULL, 10) : -1;
    size_t i;

    t->records++;
    if (!t->channel)
        t->channel = fv_xml_text(ev->xml, "Channel");
    if (!t->computer)
        t->computer = fv_xml_text(ev->xml, "Computer");
    if (ev->has_written) {
        if (!t->has_time || ev->written < t->first)
            t->first = ev->written;
        if (!t->has_time || ev->written > t->last)
            t->last = ev->written;
        t->has_time = 1;
    }
    for (i = 0; i < t->n; i++) {
        if (t->kinds[i].id == id && strcmp(t->kinds[i].provider, provider ? provider : "") == 0)
            break;
    }
    if (i == t->n && t->n < MAX_KINDS) {
        if (t->n == t->cap) {
            size_t cap = t->cap ? t->cap * 2 : 64;
            struct kind *nk = realloc(t->kinds, cap * sizeof *nk);
            if (!nk)
                goto done;
            t->kinds = nk;
            t->cap = cap;
        }
        memset(&t->kinds[i], 0, sizeof t->kinds[i]);
        t->kinds[i].provider = fv_strdup(provider ? provider : "");
        t->kinds[i].id = id;
        if (!t->kinds[i].provider)
            goto done;
        t->n++;
    }
    if (i < t->n) {
        struct kind *k = &t->kinds[i];
        k->count++;
        if (ev->has_written) {
            if (!k->has_time || ev->written < k->first)
                k->first = ev->written;
            if (!k->has_time || ev->written > k->last)
                k->last = ev->written;
            k->has_time = 1;
        }
    }
done:
    free(provider);
    free(event_id);
    return 0;
}

static int by_count(const void *a, const void *b)
{
    const struct kind *x = a;
    const struct kind *y = b;

    if (x->count != y->count)
        return x->count < y->count ? 1 : -1;
    return x->id < y->id ? -1 : x->id > y->id;
}

struct scan {
    const fv_module *mod;
    int hits;
};

static int on_record(const fv_record *rec, void *user)
{
    static const char *const heads[] = {"event id", "provider", "meaning", "records", "first", "last"};
    struct scan *scan = user;
    const unsigned char *data;
    size_t len = 0;
    struct tally t;
    fv_attrs *attrs;
    fv_table *table;
    fv_buf text;
    fv_hit hit;
    size_t i;

    if (!fv_is_file(rec) || !rec->abs_content || !fv_evtx_is(rec->magic, rec->magic_len))
        return 0;
    if (rec->has_size && (unsigned long long)rec->size > MAX_EVTX)
        return 0;
    data = fv_map(rec->abs_content, &len);
    if (!data)
        return 0;
    memset(&t, 0, sizeof t);
    fv_evtx_each(data, len, on_event, &t);
    attrs = fv_attrs_new();
    table = fv_table_new(6, heads);
    if (attrs && table) {
        fv_buf_init(&text);
        memset(&hit, 0, sizeof hit);
        fv_enrich_metadata(rec, attrs);
        fv_note(attrs, &text, "channel", t.channel);
        fv_note(attrs, &text, "computer", t.computer);
        fv_note_i64(attrs, &text, "records", t.records);
        fv_note_i64(attrs, &text, "chunks", len >= 44 ? fv_le16(data + 42) : 0);
        fv_note_i64(attrs, &text, "next_record", len >= 32 ? (long long)fv_le64(data + 24) : 0);
        /* Bit 0 of the header flags is set while the log is open and was not closed cleanly. */
        fv_attrs_bool(attrs, "dirty", len >= 124 && (fv_le32(data + 120) & 1u) != 0);
        if (t.has_time) {
            fv_note_time(attrs, &text, "first_record", t.first);
            fv_note_time(attrs, &text, "last_record", t.last);
            fv_attrs_str(attrs, "event", "last event logged");
            hit.time = t.last;
            hit.has_time = 1;
        }
        qsort(t.kinds, t.n, sizeof *t.kinds, by_count);
        fv_buf_cstr(&text, "\n");
        for (i = 0; i < t.n; i++) {
            const struct kind *k = &t.kinds[i];
            const char *meaning = fv_evtx_meaning(k->provider, k->id);
            char id[24], count[24], first[40], last[40];
            const char *cells[6];
            snprintf(id, sizeof id, "%ld", k->id);
            snprintf(count, sizeof count, "%ld", k->count);
            first[0] = last[0] = '\0';
            if (k->has_time) {
                fv_time_iso(k->first, first, sizeof first);
                fv_time_iso(k->last, last, sizeof last);
            }
            cells[0] = id;
            cells[1] = k->provider;
            cells[2] = meaning ? meaning : "";
            cells[3] = count;
            cells[4] = first;
            cells[5] = last;
            fv_table_row(table, cells);
            fv_buf_printf(&text, "%s %s %s: %s\n", id, k->provider, meaning ? meaning : "", count);
        }
        hit.table = fv_table_json(table);
        hit.text = text.d ? text.d : "";
        fv_emit_hit(scan->mod, rec, attrs, &hit);
        scan->hits++;
        fv_buf_free(&text);
    }
    fv_table_free(table);
    fv_attrs_free(attrs);
    for (i = 0; i < t.n; i++)
        free(t.kinds[i].provider);
    free(t.kinds);
    free(t.channel);
    free(t.computer);
    fv_unmap(data, len);
    return 0;
}

static int run(const char *export_root, const fv_module *mod)
{
    struct scan scan = {mod, 0};

    if (fv_walk(export_root, on_record, &scan) != 0) {
        fprintf(stderr, "%s: %s\n", mod->artefact_type, fv_walk_error());
        return -1;
    }
    return scan.hits;
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "event-log",
        .main_category = "Operating System",
        .sub_category = "Windows Event Logs",
        .artefact_type = "event-log",
        .description = "Windows event log file (.evtx): channel, computer, number of records, the period it "
                       "covers, and a count of its records by provider and event id.",
        .version = "1",
        .run = run,
        .view = "table",
    };
    return fv_module_main(argc, argv, &mod);
}
