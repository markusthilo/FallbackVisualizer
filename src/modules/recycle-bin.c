#include "fv.h"

#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_INDEX (64u * 1024u)
#define MAX_INFO2 (64u * 1024u * 1024u)

struct scan {
    const fv_module *mod;
    int hits;
};

static void emit_deleted(struct scan *scan, const fv_record *rec, const char *path, unsigned long long size,
                         uint64_t filetime, const char *layout, int entry, long long index, int has_index)
{
    fv_attrs *attrs = fv_attrs_new();
    fv_buf text;
    fv_hit hit;
    long long t;
    char iso[40];

    if (!attrs)
        return;
    fv_buf_init(&text);
    memset(&hit, 0, sizeof hit);
    hit.entry = entry;
    if (!entry)
        fv_enrich_metadata(rec, attrs);
    else
        hit.name = path;
    fv_attrs_str(attrs, "original_path", path ? path : "");
    fv_attrs_i64(attrs, "original_size", (long long)size);
    fv_attrs_str(attrs, "layout", layout);
    fv_buf_printf(&text, "original_path: %s\noriginal_size: %llu\n", path ? path : "", size);
    if (has_index)
        fv_attrs_i64(attrs, "record_index", index);
    if (fv_filetime_unix(filetime, &t)) {
        fv_time_iso(t, iso, sizeof iso);
        fv_attrs_str(attrs, "event", "file deleted");
        fv_attrs_str(attrs, "deleted", iso);
        fv_buf_printf(&text, "deleted: %s\n", iso);
        hit.time = t;
        hit.has_time = 1;
    }
    /* The content of the deleted file is beside the index file under the same name with $R for $I. */
    if (!entry && rec->name && rec->name[0] == '$' && rec->name[1] == 'I') {
        char sibling[300];
        snprintf(sibling, sizeof sibling, "$R%s", rec->name + 2);
        fv_attrs_str(attrs, "content_file", sibling);
        fv_buf_printf(&text, "content_file: %s\n", sibling);
    }
    hit.text = text.d ? text.d : "";
    fv_emit_hit(scan->mod, rec, attrs, &hit);
    scan->hits++;
    fv_buf_free(&text);
    fv_attrs_free(attrs);
}

/* $I file of Windows Vista and later: one deleted file per index file. */
static void index_file(struct scan *scan, const fv_record *rec)
{
    size_t len = 0;
    unsigned char *d = fv_read_content(rec, MAX_INDEX, &len);
    uint64_t version;
    char *path = NULL;

    if (!d)
        return;
    if (len < 28) {
        free(d);
        return;
    }
    version = fv_le64(d);
    if (version == 1) {
        size_t n = 0;
        while (24 + n + 1 < len && n < 520 && (d[24 + n] || d[24 + n + 1]))
            n += 2;
        path = fv_utf16le_dup(d + 24, n);
    } else if (version == 2) {
        size_t chars = fv_le32(d + 24);
        size_t bytes = chars * 2;
        if (28 + bytes > len)
            bytes = (len - 28) & ~(size_t)1;
        while (bytes >= 2 && !d[28 + bytes - 2] && !d[28 + bytes - 1])
            bytes -= 2;
        path = fv_utf16le_dup(d + 28, bytes);
    }
    if (path && path[0])
        emit_deleted(scan, rec, path, fv_le64(d + 8), fv_le64(d + 16), version == 1 ? "$I version 1" : "$I version 2", 0,
                     0, 0);
    free(path);
    free(d);
}

/* INFO2 of Windows XP and earlier: one file with a record per deleted file. */
static void info2(struct scan *scan, const fv_record *rec)
{
    size_t len = 0;
    unsigned char *d = fv_read_content(rec, MAX_INFO2, &len);
    size_t record;
    size_t off;

    if (!d)
        return;
    if (len < 20) {
        free(d);
        return;
    }
    /* A 20-byte header, then fixed-size records. */
    record = fv_le32(d + 12);
    if (record != 280 && record != 800) {
        free(d);
        return;
    }
    for (off = 20; off + record <= len; off += record) {
        const unsigned char *r = d + off;
        char *path = NULL;

        if (record == 800) {
            size_t n = 0;
            while (n + 1 < 520 && (r[280 + n] || r[280 + n + 1]))
                n += 2;
            path = fv_utf16le_dup(r + 280, n);
        }
        if (!path || !path[0]) {
            size_t n = 0;
            free(path);
            while (n < 260 && r[n])
                n++;
            path = malloc(n * 2 + 1);
            if (path)
                fv_latin1_utf8(r, n, path, n * 2 + 1);
        }
        /* An emptied slot keeps its record with the first byte of the path cleared. */
        if (path && path[0])
            emit_deleted(scan, rec, path, fv_le32(r + 276), fv_le64(r + 268), "INFO2", 1, fv_le32(r + 260), 1);
        free(path);
    }
    free(d);
}

static int on_record(const fv_record *rec, void *user)
{
    struct scan *scan = user;

    if (!fv_is_file(rec) || !rec->name)
        return 0;
    if (rec->name[0] == '$' && rec->name[1] == 'I' && rec->magic_len >= 28) {
        uint64_t version = fv_le64(rec->magic);
        if (version == 1 || version == 2)
            index_file(scan, rec);
    } else if (fv_ieq(rec->name, "INFO2")) {
        info2(scan, rec);
    }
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
        .name = "recycle-bin",
        .main_category = "Operating System",
        .sub_category = "Deleted Files",
        .artefact_type = "recycle-bin",
        .description = "File put in the Windows recycle bin, from a $I index file or an INFO2 file, with its "
                       "original path, its size and the time it was deleted.",
        .version = "1",
        .run = run,
        .view = "record",
    };
    return fv_module_main(argc, argv, &mod);
}
