#include "regf.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *utf16_at(const unsigned char *data, size_t n, size_t off, size_t bytes)
{
    fv_buf text;
    size_t i;

    if (off + bytes > n || bytes < 2)
        return NULL;
    fv_buf_init(&text);
    for (i = 0; i + 1 < bytes; i += 2) {
        unsigned c = data[off + i] | ((unsigned)data[off + i + 1] << 8);
        if (!c)
            break;
        if (c < 128)
            fv_buf_putc(&text, (char)c);
        else
            fv_buf_putc(&text, '?');
    }
    return text.n ? fv_buf_steal(&text) : (fv_buf_free(&text), NULL);
}

static int decode_10ts(const fv_module *mod, const fv_record *rec, const unsigned char *data, size_t n)
{
    size_t off;
    int hits = 0;

    /* Windows 10 and 11: "10ts" entries after a 0x30 or 0x34 byte header. */
    for (off = 0; off + 4 < n; off++) {
        if (memcmp(data + off, "10ts", 4) == 0)
            break;
    }
    if (off + 4 >= n)
        return 0;
    while (off + 12 <= n) {
        uint32_t size;
        uint16_t path_bytes;
        char *path;
        fv_attrs *attrs;
        fv_buf text;
        long long when = 0;
        int has_when = 0;

        if (memcmp(data + off, "10ts", 4) != 0)
            break;
        size = fv_le32(data + off + 8);
        if (size < 12 || off + 12 + size > n)
            break;
        path_bytes = (uint16_t)fv_le16(data + off + 12);
        path = utf16_at(data, n, off + 14, path_bytes);
        if (path) {
            attrs = fv_attrs_new();
            if (!attrs) {
                free(path);
                return -1;
            }
            fv_buf_init(&text);
            fv_note(attrs, &text, "path", path);
            if (off + 14 + path_bytes + 8 <= n)
                has_when = fv_filetime_unix(fv_le64(data + off + 14 + path_bytes), &when);
            if (has_when) {
                fv_attrs_str(attrs, "event", "program recorded");
                fv_note_time(attrs, &text, "modified", when);
            }
            fv_emit_entry(mod, rec, attrs, &text, path, has_when ? &when : NULL);
            hits++;
            fv_buf_free(&text);
            fv_attrs_free(attrs);
            free(path);
        }
        off += 12 + size;
    }
    return hits;
}

static int decode(const fv_module *mod, const fv_record *rec, const fv_hive *h)
{
    uint32_t key;
    fv_reg_value v;
    int hits;

    if (strcmp(fv_hive_kind(h), "SYSTEM") != 0)
        return 0;
    key = fv_hive_find(h, fv_hive_root(h), "ControlSet001\\Control\\Session Manager\\AppCompatCache");
    if (!key) {
        uint32_t set = fv_hive_control_set(h);
        key = fv_hive_find(h, set, "Control\\Session Manager\\AppCompatCache");
    }
    if (!key || fv_hive_value(h, key, "AppCompatCache", &v) != 0)
        return 0;
    hits = decode_10ts(mod, rec, v.data, v.len);
    fv_reg_value_free(&v);
    return hits;
}

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "registry-shimcache",
        .main_category = "Operating System",
        .sub_category = "Program Execution",
        .artefact_type = "registry-shimcache",
        .description = "Program path recorded in the application compatibility cache of the SYSTEM hive.",
        .version = "1",
        .view = "record",
    };
    return fv_hive_module_main(argc, argv, &mod, decode);
}
