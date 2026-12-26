#include "fv.h"

#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int emit_str(fv_buf *b, const char *s)
{
    if (!s)
        return fv_buf_cstr(b, "null");
    return fv_buf_json_string(b, s);
}

static int emit_i64(fv_buf *b, int has, long long v)
{
    char tmp[32];

    if (!has)
        return fv_buf_cstr(b, "null");
    snprintf(tmp, sizeof tmp, "%lld", v);
    return fv_buf_cstr(b, tmp);
}

void fv_emit(const fv_module *mod, const fv_record *rec, const char *attributes_json)
{
    const char *attrs = attributes_json;
    fv_buf b;
    char *line;

    if (!attrs || attrs[0] != '{')
        attrs = "{}";
    fv_buf_init(&b);
    if (fv_buf_putc(&b, '{') != 0 || fv_buf_cstr(&b, "\"main_category\":") != 0 ||
        emit_str(&b, mod->main_category) != 0 || fv_buf_cstr(&b, ",\"sub_category\":") != 0 ||
        emit_str(&b, mod->sub_category) != 0 || fv_buf_cstr(&b, ",\"artefact_type\":") != 0 ||
        emit_str(&b, mod->artefact_type) != 0 || fv_buf_cstr(&b, ",\"volume\":") != 0 ||
        emit_str(&b, rec && rec->volume ? rec->volume : NULL) != 0 || fv_buf_cstr(&b, ",\"source_path\":") != 0 ||
        emit_str(&b, rec ? rec->source_path : NULL) != 0 || fv_buf_cstr(&b, ",\"name\":") != 0 ||
        emit_str(&b, rec ? rec->name : NULL) != 0 || fv_buf_cstr(&b, ",\"meta_path\":") != 0 ||
        emit_str(&b, rec ? rec->meta_path : NULL) != 0 || fv_buf_cstr(&b, ",\"content_path\":") != 0 ||
        emit_str(&b, rec ? rec->content_path : NULL) != 0 || fv_buf_cstr(&b, ",\"size\":") != 0 ||
        emit_i64(&b, rec && rec->has_size, rec ? rec->size : 0) != 0 || fv_buf_cstr(&b, ",\"md5\":") != 0 ||
        emit_str(&b, rec ? rec->md5 : NULL) != 0 || fv_buf_cstr(&b, ",\"sha1\":") != 0 ||
        emit_str(&b, rec ? rec->sha1 : NULL) != 0 || fv_buf_cstr(&b, ",\"mtime\":") != 0 ||
        emit_i64(&b, rec && rec->has_mtime, rec ? rec->mtime : 0) != 0 ||
        fv_buf_cstr(&b, ",\"attributes\":") != 0 || fv_buf_cstr(&b, attrs) != 0 || fv_buf_cstr(&b, "}\n") != 0) {
        fv_buf_free(&b);
        return;
    }
    line = fv_buf_steal(&b);
    if (!line)
        return;
    fputs(line, stdout);
    fflush(stdout);
    fv_work_write(mod, rec, line);
    free(line);
}

void fv_enrich_metadata(const fv_record *rec, fv_attrs *attrs)
{
    if (!rec || !attrs)
        return;
    fv_attrs_str(attrs, "source", "fallbackmounter");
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
