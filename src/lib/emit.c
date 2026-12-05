#include "fv.h"

#include <stdio.h>
#include <string.h>

static void emit_str(const char *s)
{
    const unsigned char *p;

    if (!s) {
        fputs("null", stdout);
        return;
    }
    fputc('"', stdout);
    for (p = (const unsigned char *)s; *p; p++) {
        if (*p == '"' || *p == '\\')
            fprintf(stdout, "\\%c", *p);
        else if (*p == '\n')
            fputs("\\n", stdout);
        else if (*p == '\r')
            fputs("\\r", stdout);
        else if (*p == '\t')
            fputs("\\t", stdout);
        else if (*p < 0x20)
            fprintf(stdout, "\\u%04x", *p);
        else
            fputc(*p, stdout);
    }
    fputc('"', stdout);
}

static void emit_i64(int has, long long v)
{
    if (!has)
        fputs("null", stdout);
    else
        fprintf(stdout, "%lld", v);
}

void fv_emit(const fv_module *mod, const fv_record *rec, const char *attributes_json)
{
    const char *attrs = attributes_json;

    if (!attrs || attrs[0] != '{')
        attrs = "{}";
    fputc('{', stdout);
    fputs("\"main_category\":", stdout);
    emit_str(mod->main_category);
    fputs(",\"sub_category\":", stdout);
    emit_str(mod->sub_category);
    fputs(",\"artefact_type\":", stdout);
    emit_str(mod->artefact_type);
    fputs(",\"volume\":", stdout);
    emit_str(rec && rec->volume ? rec->volume : NULL);
    fputs(",\"source_path\":", stdout);
    emit_str(rec ? rec->source_path : NULL);
    fputs(",\"name\":", stdout);
    emit_str(rec ? rec->name : NULL);
    fputs(",\"meta_path\":", stdout);
    emit_str(rec ? rec->meta_path : NULL);
    fputs(",\"content_path\":", stdout);
    emit_str(rec ? rec->content_path : NULL);
    fputs(",\"size\":", stdout);
    emit_i64(rec && rec->has_size, rec ? rec->size : 0);
    fputs(",\"md5\":", stdout);
    emit_str(rec ? rec->md5 : NULL);
    fputs(",\"sha1\":", stdout);
    emit_str(rec ? rec->sha1 : NULL);
    fputs(",\"mtime\":", stdout);
    emit_i64(rec && rec->has_mtime, rec ? rec->mtime : 0);
    fputs(",\"attributes\":", stdout);
    fputs(attrs, stdout);
    fputs("}\n", stdout);
    fflush(stdout);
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
