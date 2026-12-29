#include "fv.h"

#include "evtx.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_EVTX (4096ull * 1024ull * 1024ull)
#define MAX_RECORDS 500000
#define MAX_DATA_FIELDS 64

struct scan {
    const fv_module *mod;
    const fv_record *rec;
    int hits;
};

/* <Data Name="X">value</Data> pairs of EventData become one JSON object and lines of text. */
static void event_data(const char *xml, fv_attrs *attrs, fv_buf *text)
{
    const char *p = strstr(xml, "<EventData");
    const char *end = p ? strstr(p, "</EventData>") : NULL;
    fv_buf json;
    int fields = 0;
    int unnamed = 0;

    if (!p || !end)
        return;
    fv_buf_init(&json);
    fv_buf_putc(&json, '{');
    while ((p = strstr(p, "<Data")) != NULL && p < end && fields < MAX_DATA_FIELDS) {
        const char *close = strchr(p, '>');
        const char *name_at;
        const char *value_end;
        char name[96];
        char *value;
        size_t n;

        if (!close || close > end)
            break;
        if (close[-1] == '/') {
            p = close;
            continue;
        }
        name_at = strstr(p, "Name=\"");
        if (name_at && name_at < close) {
            const char *q = strchr(name_at + 6, '"');
            n = q && q < close ? (size_t)(q - name_at - 6) : 0;
            if (n >= sizeof name)
                n = sizeof name - 1;
            memcpy(name, name_at + 6, n);
            name[n] = '\0';
        } else {
            snprintf(name, sizeof name, "Data%d", ++unnamed);
        }
        value_end = strstr(close, "</Data>");
        if (!value_end || value_end > end)
            break;
        n = (size_t)(value_end - close - 1);
        value = malloc(n + 1);
        if (!value)
            break;
        memcpy(value, close + 1, n);
        value[n] = '\0';
        fv_xml_unescape(value);
        if (value[0]) {
            char *clean = fv_utf8_clean(value, strlen(value) > 4000 ? 4000 : strlen(value), 0);
            if (clean) {
                if (fields)
                    fv_buf_putc(&json, ',');
                fv_buf_json_string(&json, name);
                fv_buf_putc(&json, ':');
                fv_buf_json_string(&json, clean);
                fv_buf_printf(text, "%s: %s\n", name, clean);
                fields++;
            }
            free(clean);
        }
        free(value);
        p = value_end;
    }
    fv_buf_putc(&json, '}');
    if (fields && json.d)
        fv_attrs_raw(attrs, "data", json.d);
    fv_buf_free(&json);
}

static int on_event(const fv_evtx_record *ev, void *user)
{
    struct scan *scan = user;
    fv_attrs *attrs = fv_attrs_new();
    fv_buf text;
    char *provider = fv_xml_attr(ev->xml, "Provider", "Name");
    char *event_id = fv_xml_text(ev->xml, "EventID");
    char *level = fv_xml_text(ev->xml, "Level");
    char *channel = fv_xml_text(ev->xml, "Channel");
    char *computer = fv_xml_text(ev->xml, "Computer");
    char *created = fv_xml_attr(ev->xml, "TimeCreated", "SystemTime");
    char *user_sid = fv_xml_attr(ev->xml, "Security", "UserID");
    char *process = fv_xml_attr(ev->xml, "Execution", "ProcessID");
    long id = event_id ? strtol(event_id, NULL, 10) : -1;
    const char *meaning = fv_evtx_meaning(provider, id);
    long long when = ev->written;
    int has_when = ev->has_written;
    char name[320];

    if (!attrs)
        goto done;
    fv_buf_init(&text);
    if (created && fv_iso_unix(created, &when))
        has_when = 1;
    if (id >= 0)
        fv_note_i64(attrs, &text, "event_id", id);
    fv_note(attrs, &text, "provider", provider);
    fv_note(attrs, &text, "meaning", meaning);
    fv_note(attrs, &text, "channel", channel);
    fv_note(attrs, &text, "computer", computer);
    if (level) {
        static const char *const levels[] = {"always", "critical", "error", "warning", "information", "verbose"};
        long l = strtol(level, NULL, 10);
        fv_note(attrs, &text, "level", l >= 0 && l <= 5 ? levels[l] : level);
    }
    fv_note(attrs, &text, "user_sid", user_sid);
    fv_note(attrs, &text, "process_id", process);
    fv_note_i64(attrs, &text, "record", (long long)ev->id);
    if (has_when) {
        fv_attrs_str(attrs, "event", meaning ? meaning : "event logged");
        fv_note(attrs, &text, "logged", created);
    }
    event_data(ev->xml, attrs, &text);
    fv_buf_printf(&text, "\n%s\n", ev->xml);
    if (meaning)
        snprintf(name, sizeof name, "%ld %s: %s", id, provider ? provider : "", meaning);
    else
        snprintf(name, sizeof name, "%ld %s", id, provider ? provider : "");
    fv_emit_entry(scan->mod, scan->rec, attrs, &text, name, has_when ? &when : NULL);
    scan->hits++;
    fv_buf_free(&text);
done:
    fv_attrs_free(attrs);
    free(provider);
    free(event_id);
    free(level);
    free(channel);
    free(computer);
    free(created);
    free(user_sid);
    free(process);
    return scan->hits >= MAX_RECORDS;
}

static int on_record(const fv_record *rec, void *user)
{
    struct scan *scan = user;
    const unsigned char *data;
    size_t len = 0;
    int before = scan->hits;

    if (!fv_is_file(rec) || !rec->abs_content || !fv_evtx_is(rec->magic, rec->magic_len))
        return 0;
    if (rec->has_size && (unsigned long long)rec->size > MAX_EVTX)
        return 0;
    data = fv_map(rec->abs_content, &len);
    if (!data)
        return 0;
    scan->rec = rec;
    fv_evtx_each(data, len, on_event, scan);
    if (scan->hits - before >= MAX_RECORDS)
        fprintf(stderr, "event-record: %s: stopped after %d records\n", rec->source_path ? rec->source_path : "?",
                MAX_RECORDS);
    fv_unmap(data, len);
    return 0;
}

static int run(const char *export_root, const fv_module *mod)
{
    struct scan scan = {mod, NULL, 0};

    if (fv_walk(export_root, on_record, &scan) != 0) {
        fprintf(stderr, "%s: %s\n", mod->artefact_type, fv_walk_error());
        return -1;
    }
    return scan.hits;
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "event-record",
        .main_category = "Operating System",
        .sub_category = "Windows Event Logs",
        .artefact_type = "event-record",
        .description = "One record of a Windows event log (.evtx), decoded from binary XML: event id, provider, "
                       "channel, computer, user, the event data fields and the full XML.",
        .version = "1",
        .run = run,
        .view = "record",
    };
    return fv_module_main(argc, argv, &mod);
}
