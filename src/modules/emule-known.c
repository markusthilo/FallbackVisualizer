#define _DEFAULT_SOURCE
#include "fv.h"
#include "hash.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

struct scan {
    const fv_module *mod;
    int hits;
};

static int is_known(const fv_record *rec)
{
    return fv_is_file(rec) && rec->name && strcasecmp(rec->name, "known.met") == 0;
}

static int on_record(const fv_record *rec, void *user)
{
    struct scan *scan = user;
    size_t n = 0;
    const unsigned char *data;
    size_t off;
    uint32_t count;
    uint32_t i;

    if (!is_known(rec) || !rec->abs_content)
        return 0;
    data = fv_map(rec->abs_content, &n);
    if (!data || n < 5)
        return 0;
    if (data[0] != 0x0e && data[0] != 0x0f) {
        fv_unmap(data, n);
        return 0;
    }
    count = fv_le32(data + 1);
    off = 5;
    for (i = 0; i < count && off + 20 <= n; i++) {
        char hash[33];
        uint32_t tags;
        uint32_t t;
        char name[256] = "";
        fv_attrs *attrs;
        fv_buf text;
        long long when = 0;

        fv_hex(data + off + 4, 16, hash);
        off += 20;
        if (off + 4 > n)
            break;
        tags = fv_le32(data + off);
        off += 4;
        for (t = 0; t < tags && off + 2 <= n; t++) {
            unsigned char type = data[off];
            unsigned char namelen;
            unsigned char tagname;
            off += 1;
            if (data[off - 1] & 0x80) {
                tagname = data[off];
                off += 1;
                namelen = 1;
            } else {
                if (off + 2 > n)
                    break;
                namelen = (unsigned char)fv_le16(data + off);
                off += 2;
                if (off + namelen > n)
                    break;
                tagname = namelen == 1 ? data[off] : 0;
                off += namelen;
            }
            (void)namelen;
            if ((type & 0x7f) == 2) {
                uint16_t len;
                if (off + 2 > n)
                    break;
                len = (uint16_t)fv_le16(data + off);
                off += 2;
                if (off + len > n)
                    break;
                if (tagname == 1 && len < sizeof name) {
                    memcpy(name, data + off, len);
                    name[len] = '\0';
                }
                off += len;
            } else if ((type & 0x7f) == 3) {
                if (off + 4 > n)
                    break;
                if (tagname == 0x32 || tagname == 0x34)
                    when = (long long)fv_le32(data + off);
                off += 4;
            } else if ((type & 0x7f) == 4) {
                if (off + 4 > n)
                    break;
                off += 4;
            } else if ((type & 0x7f) == 5) {
                if (off + 1 > n)
                    break;
                off += 1;
            } else if ((type & 0x7f) == 8) {
                if (off + 2 > n)
                    break;
                off += 2;
            } else if ((type & 0x7f) == 9) {
                if (off + 8 > n)
                    break;
                off += 8;
            } else {
                break;
            }
        }
        attrs = fv_attrs_new();
        if (!attrs) {
            fv_unmap(data, n);
            return -1;
        }
        fv_buf_init(&text);
        fv_note(attrs, &text, "edonkey", hash);
        fv_note(attrs, &text, "file", name[0] ? name : hash);
        fv_emit_entry(scan->mod, rec, attrs, &text, name[0] ? name : hash, when > 0 ? &when : NULL);
        scan->hits++;
        fv_buf_free(&text);
        fv_attrs_free(attrs);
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
        .name = "emule-known",
        .main_category = "Internet",
        .sub_category = "File Sharing",
        .artefact_type = "emule-known",
        .description = "File known to eMule, from known.met: name and eDonkey hash.",
        .version = "1",
        .run = run,
        .view = "record",
    };
    return fv_module_main(argc, argv, &mod);
}
