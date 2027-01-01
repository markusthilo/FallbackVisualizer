#include "fv.h"

#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MIN_RUN 6
#define MAX_TEXT (240u * 1024u)
#define MAX_FILE (32u * 1024u * 1024u)

static int printable(unsigned char c)
{
    return c == '\t' || c == '\n' || c == '\r' || (c >= 32 && c < 127);
}

static void add_run(fv_buf *text, const unsigned char *buf, size_t start, size_t end)
{
    if (end - start < MIN_RUN || text->n >= MAX_TEXT)
        return;
    if (text->n)
        fv_buf_putc(text, '\n');
    fv_buf_add(text, (const char *)buf + start, end - start);
}

static void extract_latin(const unsigned char *buf, size_t n, fv_buf *text)
{
    size_t i = 0;

    while (i < n && text->n < MAX_TEXT) {
        size_t start = i;
        while (i < n && printable(buf[i]))
            i++;
        add_run(text, buf, start, i);
        if (i < n)
            i++;
    }
}

static void extract_utf16(const unsigned char *buf, size_t n, fv_buf *text)
{
    size_t i = 0;

    while (i + 1 < n && text->n < MAX_TEXT) {
        size_t start = i;
        fv_buf run;
        fv_buf_init(&run);
        while (i + 1 < n && buf[i + 1] == 0 && printable(buf[i])) {
            fv_buf_putc(&run, (char)buf[i]);
            i += 2;
        }
        if (run.n >= MIN_RUN) {
            if (text->n)
                fv_buf_putc(text, '\n');
            fv_buf_add(text, run.d, run.n);
        }
        fv_buf_free(&run);
        if (i == start)
            i += 2;
    }
}

struct scan {
    const fv_module *mod;
    int hits;
};

static int on_record(const fv_record *rec, void *user)
{
    struct scan *scan = user;
    size_t len = 0;
    const unsigned char *data;
    fv_buf text;
    fv_attrs *attrs;
    fv_hit hit;

    if (!fv_is_file(rec) || !rec->abs_content || fv_is_text(rec))
        return 0;
    if (rec->has_size && (unsigned long long)rec->size > MAX_FILE)
        return 0;
    data = fv_map(rec->abs_content, &len);
    if (!data)
        return 0;
    fv_buf_init(&text);
    extract_latin(data, len, &text);
    extract_utf16(data, len, &text);
    fv_unmap(data, len);
    if (text.n < 24) {
        fv_buf_free(&text);
        return 0;
    }
    attrs = fv_attrs_new();
    if (!attrs) {
        fv_buf_free(&text);
        return -1;
    }
    memset(&hit, 0, sizeof hit);
    fv_enrich_metadata(rec, attrs);
    fv_attrs_i64(attrs, "strings_bytes", (long long)text.n);
    hit.text = text.d;
    fv_emit_hit(scan->mod, rec, attrs, &hit);
    fv_attrs_free(attrs);
    fv_buf_free(&text);
    scan->hits++;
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
        .name = "strings-file",
        .main_category = "Analysis",
        .sub_category = "Keyword",
        .artefact_type = "strings-file",
        .description = "Printable Latin-1 and UTF-16 strings from a file that is not plain text.",
        .version = "1",
        .run = run,
        .view = "text",
    };
    return fv_module_main(argc, argv, &mod);
}
