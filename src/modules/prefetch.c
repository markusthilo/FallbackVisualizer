#include "fv.h"

#include "util.h"
#include "xpress.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_PREFETCH (64u * 1024u * 1024u)
#define MAX_LISTED_FILES 4000

struct scan {
    const fv_module *mod;
    int hits;
};

static int is_prefetch(const fv_record *rec)
{
    if (rec->magic_len < 8)
        return 0;
    if (memcmp(rec->magic, "MAM\x04", 4) == 0)
        return 1;
    return memcmp(rec->magic + 4, "SCCA", 4) == 0;
}

static void decode(struct scan *scan, const fv_record *rec, const unsigned char *d, size_t n, int compressed)
{
    static const char *const heads[] = {"file"};
    unsigned version;
    size_t run_times_at;
    size_t run_times = 1;
    size_t run_count_at;
    uint32_t names_off;
    uint32_t names_len;
    uint32_t vol_off;
    uint32_t vol_count;
    fv_attrs *attrs;
    fv_table *table;
    fv_buf text;
    fv_buf runs;
    fv_hit hit;
    char *exe;
    char hash[16];
    char iso[40];
    size_t i;
    long long files = 0;

    if (n < 240 || memcmp(d + 4, "SCCA", 4) != 0)
        return;
    version = fv_le32(d);
    switch (version) {
    case 17:
        run_times_at = 120;
        run_count_at = 144;
        break;
    case 23:
        run_times_at = 128;
        run_count_at = 152;
        break;
    case 26:
        run_times_at = 128;
        run_times = 8;
        run_count_at = 208;
        break;
    case 30:
    case 31:
        run_times_at = 128;
        run_times = 8;
        /* Later Windows 10 builds moved the counter; the offset of the first section tells the layouts apart. */
        run_count_at = fv_le32(d + 84) == 296 ? 200 : 208;
        break;
    default:
        return;
    }
    attrs = fv_attrs_new();
    table = fv_table_new(1, heads);
    if (!attrs || !table) {
        fv_attrs_free(attrs);
        fv_table_free(table);
        return;
    }
    fv_buf_init(&text);
    fv_buf_init(&runs);
    memset(&hit, 0, sizeof hit);

    for (i = 0; i < 60 && (d[16 + i] || d[17 + i]); i += 2)
        ;
    exe = fv_utf16le_dup(d + 16, i);
    snprintf(hash, sizeof hash, "%08X", (unsigned)fv_le32(d + 76));
    fv_enrich_metadata(rec, attrs);
    fv_attrs_str(attrs, "executable", exe ? exe : "");
    fv_attrs_str(attrs, "prefetch_hash", hash);
    fv_attrs_i64(attrs, "format_version", version);
    fv_attrs_bool(attrs, "compressed", compressed);
    fv_attrs_i64(attrs, "run_count", fv_le32(d + run_count_at));
    fv_buf_printf(&text, "executable: %s\nprefetch_hash: %s\nrun_count: %u\n", exe ? exe : "", hash,
                  (unsigned)fv_le32(d + run_count_at));

    for (i = 0; i < run_times; i++) {
        long long t;
        if (!fv_filetime_unix(fv_le64(d + run_times_at + i * 8), &t))
            continue;
        fv_time_iso(t, iso, sizeof iso);
        if (!hit.has_time) {
            hit.time = t;
            hit.has_time = 1;
            fv_attrs_str(attrs, "event", "program last run");
            fv_attrs_str(attrs, "last_run", iso);
            fv_buf_printf(&text, "last_run: %s\n", iso);
        } else {
            if (runs.n)
                fv_buf_cstr(&runs, ", ");
            fv_buf_cstr(&runs, iso);
        }
    }
    if (runs.n) {
        fv_attrs_str(attrs, "earlier_runs", runs.d);
        fv_buf_printf(&text, "earlier_runs: %s\n", runs.d);
    }

    /* Volumes the program read from: device path, creation time and serial number. */
    vol_off = fv_le32(d + 108);
    vol_count = fv_le32(d + 112);
    if (vol_count > 0 && vol_count < 64 && (size_t)vol_off + 20 <= n) {
        const unsigned char *v = d + vol_off;
        uint32_t path_off = fv_le32(v);
        uint32_t path_chars = fv_le32(v + 4);
        long long t;
        char serial[16];
        if ((size_t)vol_off + path_off + (size_t)path_chars * 2 <= n && path_chars < 1024) {
            char *path = fv_utf16le_dup(v + path_off, (size_t)path_chars * 2);
            if (path) {
                fv_attrs_str(attrs, "volume_path", path);
                fv_buf_printf(&text, "volume_path: %s\n", path);
            }
            free(path);
        }
        if (fv_filetime_unix(fv_le64(v + 8), &t)) {
            fv_time_iso(t, iso, sizeof iso);
            fv_attrs_str(attrs, "volume_created", iso);
            fv_buf_printf(&text, "volume_created: %s\n", iso);
        }
        snprintf(serial, sizeof serial, "%04X-%04X", (unsigned)(fv_le32(v + 16) >> 16),
                 (unsigned)(fv_le32(v + 16) & 0xffffu));
        fv_attrs_str(attrs, "volume_serial", serial);
        fv_buf_printf(&text, "volume_serial: %s\n", serial);
        fv_attrs_i64(attrs, "volumes", vol_count);
    }

    /* Files the program loaded in its first seconds, as UTF-16 strings one after another. */
    names_off = fv_le32(d + 100);
    names_len = fv_le32(d + 104);
    fv_buf_cstr(&text, "\nfiles loaded:\n");
    if ((size_t)names_off < n && names_len <= n - names_off) {
        size_t off = names_off;
        size_t end = (size_t)names_off + names_len;
        while (off + 2 <= end && files < MAX_LISTED_FILES) {
            size_t len = 0;
            char *name;
            const char *cells[1];
            while (off + len + 1 < end && (d[off + len] || d[off + len + 1]))
                len += 2;
            if (len == 0)
                break;
            name = fv_utf16le_dup(d + off, len);
            if (name) {
                cells[0] = name;
                fv_table_row(table, cells);
                fv_buf_printf(&text, "%s\n", name);
                files++;
            }
            free(name);
            off += len + 2;
        }
    }
    fv_attrs_i64(attrs, "files_loaded", files);

    hit.table = fv_table_json(table);
    hit.text = text.d ? text.d : "";
    fv_emit_hit(scan->mod, rec, attrs, &hit);
    scan->hits++;
    free(exe);
    fv_buf_free(&text);
    fv_buf_free(&runs);
    fv_table_free(table);
    fv_attrs_free(attrs);
}

static int on_record(const fv_record *rec, void *user)
{
    struct scan *scan = user;
    unsigned char *data;
    size_t len = 0;

    if (!fv_is_file(rec) || !is_prefetch(rec))
        return 0;
    data = fv_read_content(rec, MAX_PREFETCH, &len);
    if (!data)
        return 0;
    if (len >= 8 && memcmp(data, "MAM\x04", 4) == 0) {
        size_t full = fv_le32(data + 4);
        unsigned char *plain;
        if (full >= 240 && full <= MAX_PREFETCH && (plain = malloc(full)) != NULL) {
            size_t got = fv_xpress_huffman(data + 8, len - 8, plain, full);
            if (got == full)
                decode(scan, rec, plain, full, 1);
            else
                fprintf(stderr, "prefetch: %s: damaged compressed stream\n", rec->source_path ? rec->source_path : "?");
            free(plain);
        }
    } else {
        decode(scan, rec, data, len, 0);
    }
    free(data);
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
        .name = "prefetch",
        .main_category = "Operating System",
        .sub_category = "Program Execution",
        .artefact_type = "prefetch",
        .description = "Windows prefetch file: the program that ran, how often, when it last ran, the volume it "
                       "ran from and the files it loaded. Compressed Windows 10 and 11 files are unpacked.",
        .version = "1",
        .run = run,
        .view = "table",
    };
    return fv_module_main(argc, argv, &mod);
}
