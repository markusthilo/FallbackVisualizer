#define _DEFAULT_SOURCE
#include "fv.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

struct scan {
    const fv_module *mod;
    int hits;
};

static int is_usn(const fv_record *rec)
{
    const char *name = rec->name ? rec->name : "";
    const char *path = rec->source_path ? rec->source_path : "";
    if (!fv_is_file(rec))
        return 0;
    if (strcasecmp(name, "$J") == 0 || strcasecmp(name, "$UsnJrnl") == 0 || strcasecmp(name, "UsnJrnl") == 0)
        return 1;
    return strstr(path, "$UsnJrnl") != NULL;
}

static char *utf16_name(const unsigned char *data, size_t n)
{
    fv_buf text;
    size_t i;
    fv_buf_init(&text);
    for (i = 0; i + 1 < n; i += 2) {
        unsigned c = data[i] | ((unsigned)data[i + 1] << 8);
        if (!c)
            break;
        fv_buf_putc(&text, c < 128 ? (char)c : '?');
    }
    return text.n ? fv_buf_steal(&text) : (fv_buf_free(&text), NULL);
}

static const char *reason_text(uint32_t reason)
{
    if (reason & 0x00000100)
        return "file created";
    if (reason & 0x00000200)
        return "file deleted";
    if (reason & 0x00001000)
        return "name changed";
    if (reason & 0x80000000)
        return "file closed";
    if (reason & 0x00000001)
        return "data overwritten";
    return "journal entry";
}

static int on_record(const fv_record *rec, void *user)
{
    struct scan *scan = user;
    size_t n = 0;
    const unsigned char *data;
    size_t off = 0;

    if (!is_usn(rec) || !rec->abs_content)
        return 0;
    data = fv_map(rec->abs_content, &n);
    if (!data)
        return 0;
    while (off + 60 <= n) {
        uint32_t rec_len = fv_le32(data + off);
        uint16_t major = (uint16_t)fv_le16(data + off + 4);
        uint16_t name_len;
        uint16_t name_off;
        uint32_t reason;
        uint64_t stamp;
        char *name;
        fv_attrs *attrs;
        fv_buf text;
        long long when = 0;
        int has_when = 0;

        if (rec_len < 60 || off + rec_len > n) {
            off += 8;
            continue;
        }
        if (major != 2 && major != 3) {
            off += rec_len;
            continue;
        }
        name_len = (uint16_t)fv_le16(data + off + 56);
        name_off = (uint16_t)fv_le16(data + off + 58);
        reason = fv_le32(data + off + 40);
        stamp = fv_le64(data + off + 32);
        if (name_off + name_len > rec_len) {
            off += rec_len;
            continue;
        }
        name = utf16_name(data + off + name_off, name_len);
        if (!name) {
            off += rec_len;
            continue;
        }
        attrs = fv_attrs_new();
        if (!attrs) {
            free(name);
            fv_unmap(data, n);
            return -1;
        }
        fv_buf_init(&text);
        fv_note(attrs, &text, "file", name);
        fv_note(attrs, &text, "reason", reason_text(reason));
        fv_note_i64(attrs, &text, "usn", (long long)fv_le64(data + off + 24));
        has_when = fv_filetime_unix(stamp, &when);
        if (has_when) {
            fv_attrs_str(attrs, "event", reason_text(reason));
            fv_note_time(attrs, &text, "time", when);
        }
        fv_emit_entry(scan->mod, rec, attrs, &text, name, has_when ? &when : NULL);
        scan->hits++;
        fv_buf_free(&text);
        fv_attrs_free(attrs);
        free(name);
        off += rec_len;
        if (scan->hits >= 20000)
            break;
    }
    fv_unmap(data, n);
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
        .name = "usn-journal",
        .main_category = "Operating System",
        .sub_category = "NTFS",
        .artefact_type = "usn-journal",
        .description = "Change recorded in the NTFS USN journal: created, deleted, renamed, or closed.",
        .version = "1",
        .run = run,
        .view = "record",
    };
    return fv_module_main(argc, argv, &mod);
}
