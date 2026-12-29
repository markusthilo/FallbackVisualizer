#include "fv.h"

#include "util.h"
#include "zip.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct scan {
    const fv_module *mod;
    int hits;
};

static const char *method_name(unsigned method)
{
    switch (method) {
    case 0:
        return "stored";
    case 8:
        return "deflate";
    case 9:
        return "deflate64";
    case 12:
        return "bzip2";
    case 14:
        return "lzma";
    case 93:
        return "zstd";
    case 95:
        return "xz";
    case 99:
        return "AES";
    default:
        return "other";
    }
}

/* What kind of container the member names give away. */
static const char *container_kind(const fv_zip *zip)
{
    if (fv_zip_find(zip, "word/document.xml") >= 0)
        return "Word document";
    if (fv_zip_find(zip, "xl/workbook.xml") >= 0)
        return "Excel workbook";
    if (fv_zip_find(zip, "ppt/presentation.xml") >= 0)
        return "PowerPoint presentation";
    if (fv_zip_find(zip, "AndroidManifest.xml") >= 0)
        return "Android package";
    if (fv_zip_find(zip, "META-INF/MANIFEST.MF") >= 0)
        return "Java archive";
    if (fv_zip_find(zip, "mimetype") >= 0 && fv_zip_find(zip, "content.xml") >= 0)
        return "OpenDocument";
    if (fv_zip_find(zip, "mimetype") >= 0 && fv_zip_find(zip, "META-INF/container.xml") >= 0)
        return "EPUB book";
    return "archive";
}

static int on_record(const fv_record *rec, void *user)
{
    static const char *const heads[] = {"name", "size", "packed", "modified", "method", "encrypted"};
    struct scan *scan = user;
    const unsigned char *data;
    size_t len = 0;
    fv_zip *zip;
    fv_attrs *attrs;
    fv_table *table;
    fv_buf text;
    fv_hit hit;
    size_t i;
    unsigned long long total = 0;
    unsigned long long packed = 0;
    long encrypted = 0;
    long files = 0;

    if (!fv_is_file(rec) || !rec->abs_content || !fv_zip_is(rec->magic, rec->magic_len))
        return 0;
    data = fv_map(rec->abs_content, &len);
    if (!data)
        return 0;
    zip = fv_zip_open(data, len);
    attrs = fv_attrs_new();
    table = fv_table_new(6, heads);
    if (zip && attrs && table) {
        fv_buf_init(&text);
        memset(&hit, 0, sizeof hit);
        for (i = 0; i < zip->count; i++) {
            const fv_zip_entry *e = &zip->entries[i];
            char size[24], pack[24], when[40];
            const char *cells[6];

            if (!e->directory)
                files++;
            total += e->size;
            packed += e->packed;
            encrypted += e->encrypted;
            snprintf(size, sizeof size, "%llu", (unsigned long long)e->size);
            snprintf(pack, sizeof pack, "%llu", (unsigned long long)e->packed);
            when[0] = '\0';
            if (e->has_mtime)
                fv_time_iso(e->mtime, when, sizeof when);
            cells[0] = e->name;
            cells[1] = size;
            cells[2] = pack;
            cells[3] = when;
            cells[4] = method_name(e->method);
            cells[5] = e->encrypted ? "yes" : "";
            fv_table_row(table, cells);
            if (text.n < 400000)
                fv_buf_printf(&text, "%s\n", e->name);
        }
        fv_enrich_metadata(rec, attrs);
        fv_attrs_str(attrs, "container", container_kind(zip));
        fv_attrs_i64(attrs, "members", (long long)zip->count);
        fv_attrs_i64(attrs, "files", files);
        fv_attrs_i64(attrs, "unpacked_bytes", (long long)total);
        fv_attrs_i64(attrs, "packed_bytes", (long long)packed);
        fv_attrs_i64(attrs, "encrypted_members", encrypted);
        fv_attrs_bool(attrs, "encrypted", encrypted > 0);
        if (zip->comment && zip->comment[0])
            fv_attrs_str(attrs, "comment", zip->comment);
        /* A ratio far above what deflate can reach marks an archive built to exhaust a disk. */
        if (packed > 0 && total / packed > 1000)
            fv_attrs_bool(attrs, "suspicious_ratio", 1);
        hit.table = fv_table_json(table);
        hit.text = text.d ? text.d : "";
        fv_emit_hit(scan->mod, rec, attrs, &hit);
        scan->hits++;
        fv_buf_free(&text);
    }
    fv_table_free(table);
    fv_attrs_free(attrs);
    fv_zip_close(zip);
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
        .name = "zip-archive",
        .main_category = "Documents",
        .sub_category = "Archives",
        .artefact_type = "zip-archive",
        .description = "ZIP container (archive, Office document, APK, JAR, EPUB): its members with sizes, times "
                       "and methods, and whether any member is encrypted.",
        .version = "1",
        .run = run,
        .view = "table",
    };
    return fv_module_main(argc, argv, &mod);
}
