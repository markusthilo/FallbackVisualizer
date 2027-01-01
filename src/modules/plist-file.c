#define _DEFAULT_SOURCE
#include "fv.h"
#include "util.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct scan {
    const fv_module *mod;
    int hits;
};

static int is_plist(const fv_record *rec)
{
    if (!fv_is_file(rec))
        return 0;
    if (rec->magic_len >= 8 && memcmp(rec->magic, "bplist00", 8) == 0)
        return 1;
    if (rec->magic_len >= 5 && memcmp(rec->magic, "<?xml", 5) == 0 && rec->name && strstr(rec->name, ".plist"))
        return 1;
    return rec->name && strlen(rec->name) > 6 && strcasecmp(rec->name + strlen(rec->name) - 6, ".plist") == 0;
}

static void xml_text(const unsigned char *data, size_t n, fv_buf *text, fv_table *table)
{
    size_t i = 0;
    char key[128] = "";
    while (i < n) {
        if (data[i] == '<') {
            char tag[32];
            size_t t = 0;
            size_t start = ++i;
            while (i < n && data[i] != '>' && t + 1 < sizeof tag)
                tag[t++] = (char)data[i++];
            tag[t] = '\0';
            while (i < n && data[i] != '>')
                i++;
            if (i < n)
                i++;
            if (strcmp(tag, "key") == 0 || strcmp(tag, "string") == 0 || strcmp(tag, "integer") == 0) {
                size_t v0 = i;
                while (i < n && data[i] != '<')
                    i++;
                if (strcmp(tag, "key") == 0) {
                    size_t len = i - v0;
                    if (len >= sizeof key)
                        len = sizeof key - 1;
                    memcpy(key, data + v0, len);
                    key[len] = '\0';
                } else if (key[0]) {
                    char value[256];
                    size_t len = i - v0;
                    const char *cells[2];
                    if (len >= sizeof value)
                        len = sizeof value - 1;
                    memcpy(value, data + v0, len);
                    value[len] = '\0';
                    cells[0] = key;
                    cells[1] = value;
                    fv_table_row(table, cells);
                    fv_buf_printf(text, "%s=%s\n", key, value);
                    key[0] = '\0';
                }
            }
            (void)start;
            continue;
        }
        i++;
    }
}

static uint64_t be_uint(const unsigned char *p, int n)
{
    uint64_t v = 0;
    int i;
    for (i = 0; i < n; i++)
        v = (v << 8) | p[i];
    return v;
}

static void binary_text(const unsigned char *data, size_t n, fv_buf *text, fv_table *table)
{
    unsigned char offset_size, ref_size;
    uint64_t count, top, table_off;
    uint64_t i;

    if (n < 40)
        return;
    offset_size = data[n - 26];
    ref_size = data[n - 25];
    count = be_uint(data + n - 24, 8);
    top = be_uint(data + n - 16, 8);
    table_off = be_uint(data + n - 8, 8);
    if (!offset_size || offset_size > 8 || !ref_size || ref_size > 8 || table_off >= n || count > 100000)
        return;
    (void)top;
    for (i = 0; i < count && table_off + (i + 1) * offset_size <= n; i++) {
        uint64_t off = be_uint(data + table_off + i * offset_size, offset_size);
        unsigned char marker;
        uint64_t len;
        size_t at;
        if (off >= n)
            continue;
        marker = data[off];
        if ((marker & 0xf0) != 0x50 && (marker & 0xf0) != 0x60)
            continue;
        len = marker & 0x0f;
        at = (size_t)off + 1;
        if (len == 0x0f) {
            if (at >= n)
                continue;
            len = data[at] & 0x0f;
            at++;
        }
        if ((marker & 0xf0) == 0x60)
            len *= 2;
        if (at + len > n || len > 200)
            continue;
        {
            char value[256];
            const char *cells[2] = {"string", value};
            size_t k;
            if ((marker & 0xf0) == 0x50) {
                memcpy(value, data + at, (size_t)len);
                value[len] = '\0';
            } else {
                for (k = 0; k < len / 2 && k + 1 < sizeof value; k++)
                    value[k] = data[at + k * 2 + 1] ? '?' : (char)data[at + k * 2];
                value[k] = '\0';
            }
            fv_table_row(table, cells);
            fv_buf_printf(text, "%s\n", value);
        }
    }
}

static int on_record(const fv_record *rec, void *user)
{
    struct scan *scan = user;
    size_t n = 0;
    const unsigned char *data;
    fv_attrs *attrs;
    fv_buf text;
    fv_table *table;
    fv_hit hit;
    const char *cols[] = {"key", "value"};

    if (!is_plist(rec) || !rec->abs_content)
        return 0;
    data = fv_map(rec->abs_content, &n);
    if (!data)
        return 0;
    attrs = fv_attrs_new();
    table = fv_table_new(2, cols);
    fv_buf_init(&text);
    if (!attrs || !table) {
        fv_unmap(data, n);
        fv_attrs_free(attrs);
        fv_table_free(table);
        fv_buf_free(&text);
        return -1;
    }
    fv_enrich_metadata(rec, attrs);
    if (n >= 8 && memcmp(data, "bplist00", 8) == 0) {
        fv_attrs_str(attrs, "plist", "binary");
        binary_text(data, n, &text, table);
    } else {
        fv_attrs_str(attrs, "plist", "xml");
        xml_text(data, n, &text, table);
    }
    fv_unmap(data, n);
    memset(&hit, 0, sizeof hit);
    hit.table = fv_table_json(table);
    hit.text = text.d ? text.d : "";
    fv_emit_hit(scan->mod, rec, attrs, &hit);
    scan->hits++;
    fv_buf_free(&text);
    fv_table_free(table);
    fv_attrs_free(attrs);
    return 0;
}

static int run(const char *export_root, const fv_module *mod)
{
    struct scan scan = {mod, 0};
    if (fv_walk(export_root, on_record, &scan) != 0)
        return -1;
    return scan.hits;
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "plist-file",
        .main_category = "Operating System",
        .sub_category = "macOS",
        .artefact_type = "plist-file",
        .description = "XML or binary property list, with the keys and strings it stores.",
        .version = "1",
        .run = run,
        .view = "table",
    };
    return fv_module_main(argc, argv, &mod);
}
