#include "fv.h"

#include "categories.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Strings from evidence are cleaned here so one odd file name cannot fail the ingest. */
static int emit_str(fv_buf *b, const char *s)
{
    char *clean;
    int rc;

    if (!s)
        return fv_buf_cstr(b, "null");
    clean = fv_utf8_clean(s, strlen(s), 0);
    if (!clean)
        return -1;
    rc = fv_buf_json_string(b, clean);
    free(clean);
    return rc;
}

static int emit_i64(fv_buf *b, int has, long long v)
{
    if (!has)
        return fv_buf_cstr(b, "null");
    return fv_buf_printf(b, "%lld", v);
}

static void emit_line(const fv_module *mod, const fv_record *rec, const char *attributes_json, const fv_hit *hit)
{
    const char *attrs = attributes_json;
    const char *name = hit && hit->name && hit->name[0] ? hit->name : (rec ? rec->name : NULL);
    int entry = hit && hit->entry;
    int has_time = hit && hit->has_time ? 1 : (rec && rec->has_mtime && !entry);
    long long when = hit && hit->has_time ? hit->time : (rec ? rec->mtime : 0);
    fv_buf b;
    char *line;

    if (!attrs || attrs[0] != '{')
        attrs = "{}";
    {
        const char *main_category = NULL;
        const char *sub_category = NULL;
        fv_iped_categories(mod->artefact_type, mod->main_category, mod->sub_category, &main_category, &sub_category);
        if (hit && hit->main_category && hit->main_category[0])
            main_category = hit->main_category;
        if (hit && hit->sub_category && hit->sub_category[0])
            sub_category = hit->sub_category;
        fv_buf_init(&b);
        if (fv_buf_putc(&b, '{') != 0 || fv_buf_cstr(&b, "\"main_category\":") != 0 ||
            emit_str(&b, main_category) != 0 || fv_buf_cstr(&b, ",\"sub_category\":") != 0 ||
            emit_str(&b, sub_category) != 0 || fv_buf_cstr(&b, ",\"artefact_type\":") != 0 ||
        emit_str(&b, mod->artefact_type) != 0 || fv_buf_cstr(&b, ",\"volume\":") != 0 ||
        emit_str(&b, rec && rec->volume ? rec->volume : NULL) != 0 || fv_buf_cstr(&b, ",\"source_path\":") != 0 ||
        emit_str(&b, rec ? rec->source_path : NULL) != 0 || fv_buf_cstr(&b, ",\"name\":") != 0 ||
        emit_str(&b, name) != 0 || fv_buf_cstr(&b, ",\"meta_path\":") != 0 ||
        emit_str(&b, rec ? rec->meta_path : NULL) != 0 || fv_buf_cstr(&b, ",\"content_path\":") != 0 ||
        emit_str(&b, rec ? rec->content_path : NULL) != 0 || fv_buf_cstr(&b, ",\"size\":") != 0 ||
        emit_i64(&b, rec && rec->has_size && !entry, rec ? rec->size : 0) != 0 || fv_buf_cstr(&b, ",\"md5\":") != 0 ||
        emit_str(&b, rec && !entry ? rec->md5 : NULL) != 0 || fv_buf_cstr(&b, ",\"sha1\":") != 0 ||
        emit_str(&b, rec && !entry ? rec->sha1 : NULL) != 0 || fv_buf_cstr(&b, ",\"mtime\":") != 0 ||
        emit_i64(&b, has_time, when) != 0 || fv_buf_cstr(&b, ",\"attributes\":") != 0 ||
        fv_buf_cstr(&b, attrs) != 0 || fv_buf_cstr(&b, "}\n") != 0) {
            fv_buf_free(&b);
            return;
        }
    }
    line = fv_buf_steal(&b);
    if (!line)
        return;
    fputs(line, stdout);
    fflush(stdout);
    fv_work_write_hit(mod, rec, line, hit);
    free(line);
}

void fv_emit(const fv_module *mod, const fv_record *rec, const char *attributes_json)
{
    emit_line(mod, rec, attributes_json, NULL);
}

/*
 * An entry has no size or hash of its own. The file it came from is named in
 * the attributes so a report can still cite the evidence file.
 */
void fv_emit_hit(const fv_module *mod, const fv_record *rec, fv_attrs *attrs, const fv_hit *hit)
{
    if (!mod || !attrs)
        return;
    if (hit && hit->entry && rec) {
        if (rec->name)
            fv_attrs_str(attrs, "source_file", rec->name);
        if (rec->md5)
            fv_attrs_str(attrs, "source_md5", rec->md5);
        if (rec->carved)
            fv_attrs_bool(attrs, "carved", 1);
    }
    emit_line(mod, rec, fv_attrs_json(attrs), hit);
}

void fv_enrich_metadata(const fv_record *rec, fv_attrs *attrs)
{
    if (!rec || !attrs)
        return;
    fv_attrs_str(attrs, "source", "fv-export");
    if (rec->type)
        fv_attrs_str(attrs, "type", rec->type);
    if (rec->mode)
        fv_attrs_str(attrs, "mode", rec->mode);
    if (rec->permissions)
        fv_attrs_str(attrs, "permissions", rec->permissions);
    if (rec->has_uid)
        fv_attrs_i64(attrs, "uid", rec->uid);
    if (rec->has_gid)
        fv_attrs_i64(attrs, "gid", rec->gid);
    if (rec->has_inode)
        fv_attrs_i64(attrs, "inode", rec->inode);
    if (rec->has_nlink)
        fv_attrs_i64(attrs, "nlink", rec->nlink);
    if (rec->has_atime)
        fv_attrs_i64(attrs, "atime", rec->atime);
    if (rec->has_mtime)
        fv_attrs_i64(attrs, "mtime", rec->mtime);
    if (rec->has_ctime)
        fv_attrs_i64(attrs, "ctime", rec->ctime);
    if (rec->fstype)
        fv_attrs_str(attrs, "fstype", rec->fstype);
    if (rec->link_target)
        fv_attrs_str(attrs, "link", rec->link_target);
    if (rec->error)
        fv_attrs_str(attrs, "error", rec->error);
    if (rec->hash_skipped)
        fv_attrs_str(attrs, "hash_skipped", rec->hash_skipped);
    fv_attrs_bool(attrs, "carved", rec->carved);
    if (rec->puid)
        fv_attrs_str(attrs, "puid", rec->puid);
    if (rec->format_name)
        fv_attrs_str(attrs, "format", rec->format_name);
    if (rec->carve_how)
        fv_attrs_str(attrs, "carve_how", rec->carve_how);
    if (rec->pronom_version)
        fv_attrs_str(attrs, "pronom_version", rec->pronom_version);
    if (rec->has_offset)
        fv_attrs_i64(attrs, "offset", rec->offset);
    if (rec->has_length)
        fv_attrs_i64(attrs, "length", rec->length);
    if (rec->filesystem_json)
        fv_attrs_raw(attrs, "filesystem", rec->filesystem_json);
}

/* ---- table view ---- */

#define FV_TABLE_MAX_ROWS 2000
#define FV_TABLE_MAX_CELL 2000

struct fv_table {
    fv_buf body;
    size_t columns;
    size_t kept;
    size_t total;
    char *json;
    int failed;
};

static int table_cell(fv_buf *b, const char *cell)
{
    size_t n = cell ? strlen(cell) : 0;
    char *clean;
    int rc;

    if (n > FV_TABLE_MAX_CELL)
        n = FV_TABLE_MAX_CELL;
    clean = fv_utf8_clean(cell ? cell : "", n, 0);
    if (!clean)
        return -1;
    rc = fv_buf_json_string(b, clean);
    free(clean);
    return rc;
}

fv_table *fv_table_new(size_t columns, const char *const *names)
{
    fv_table *t;
    size_t i;

    if (columns == 0 || !names)
        return NULL;
    t = calloc(1, sizeof *t);
    if (!t)
        return NULL;
    t->columns = columns;
    fv_buf_init(&t->body);
    if (fv_buf_cstr(&t->body, "{\"columns\":[") != 0)
        t->failed = 1;
    for (i = 0; i < columns && !t->failed; i++) {
        if ((i && fv_buf_putc(&t->body, ',') != 0) || table_cell(&t->body, names[i]) != 0)
            t->failed = 1;
    }
    if (!t->failed && fv_buf_cstr(&t->body, "],\"rows\":[") != 0)
        t->failed = 1;
    return t;
}

void fv_table_row(fv_table *t, const char *const *cells)
{
    size_t i;

    if (!t || !cells)
        return;
    t->total++;
    if (t->failed || t->kept >= FV_TABLE_MAX_ROWS)
        return;
    if ((t->kept && fv_buf_putc(&t->body, ',') != 0) || fv_buf_putc(&t->body, '[') != 0) {
        t->failed = 1;
        return;
    }
    for (i = 0; i < t->columns; i++) {
        if ((i && fv_buf_putc(&t->body, ',') != 0) || table_cell(&t->body, cells[i]) != 0) {
            t->failed = 1;
            return;
        }
    }
    if (fv_buf_putc(&t->body, ']') != 0) {
        t->failed = 1;
        return;
    }
    t->kept++;
}

size_t fv_table_rows(const fv_table *t)
{
    return t ? t->total : 0;
}

const char *fv_table_json(fv_table *t)
{
    fv_buf out;

    if (!t || t->failed)
        return NULL;
    free(t->json);
    t->json = NULL;
    fv_buf_init(&out);
    if (fv_buf_add(&out, t->body.d, t->body.n) != 0 ||
        fv_buf_printf(&out, "],\"total\":%zu,\"truncated\":%s}\n", t->total, t->total > t->kept ? "true" : "false") != 0) {
        fv_buf_free(&out);
        return NULL;
    }
    t->json = fv_buf_steal(&out);
    return t->json;
}

void fv_table_free(fv_table *t)
{
    if (!t)
        return;
    fv_buf_free(&t->body);
    free(t->json);
    free(t);
}

void fv_note(fv_attrs *attrs, struct fv_buf *text, const char *key, const char *value)
{
    if (!key || !value || !value[0])
        return;
    if (attrs)
        fv_attrs_str(attrs, key, value);
    if (text)
        fv_buf_printf(text, "%s: %s\n", key, value);
}

void fv_note_i64(fv_attrs *attrs, struct fv_buf *text, const char *key, long long value)
{
    if (!key)
        return;
    if (attrs)
        fv_attrs_i64(attrs, key, value);
    if (text)
        fv_buf_printf(text, "%s: %lld\n", key, value);
}

void fv_note_time(fv_attrs *attrs, struct fv_buf *text, const char *key, long long unix_seconds)
{
    char iso[40];

    fv_time_iso(unix_seconds, iso, sizeof iso);
    fv_note(attrs, text, key, iso);
}

void fv_emit_entry(const fv_module *mod, const fv_record *rec, fv_attrs *attrs, struct fv_buf *text, const char *name,
                   const long long *when)
{
    fv_hit hit;

    memset(&hit, 0, sizeof hit);
    hit.entry = 1;
    hit.name = name;
    hit.text = text && text->d ? text->d : "";
    if (when) {
        hit.time = *when;
        hit.has_time = 1;
    }
    fv_emit_hit(mod, rec, attrs, &hit);
}
