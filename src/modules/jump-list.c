#include "fv.h"

#include "cfb.h"
#include "lnk.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_JUMP_LIST (256u * 1024u * 1024u)
#define MAX_LINK_STREAM (8u * 1024u * 1024u)

struct scan {
    const fv_module *mod;
    int hits;
};

/* What the DestList stream records about one destination. */
struct dest {
    unsigned long long number;
    long long modified;
    int has_modified;
    int pinned;
    long long access_count;
    int has_access_count;
    char host[40];
    char *path;
};

/* The application identifier is the file name up to the first dot. */
static void app_id(const fv_record *rec, char *out, size_t outlen)
{
    size_t n = rec->name ? strcspn(rec->name, ".") : 0;

    if (n >= outlen)
        n = outlen - 1;
    memcpy(out, rec->name ? rec->name : "", n);
    out[n] = '\0';
}

static void emit_dest(struct scan *scan, const fv_record *rec, const char *kind, const struct dest *dest,
                      const fv_lnk *lnk)
{
    fv_attrs *attrs = fv_attrs_new();
    fv_buf text;
    fv_hit hit;
    char id[64];
    char iso[40];
    const char *name = lnk && lnk->target && lnk->target[0] ? lnk->target : dest ? dest->path : NULL;

    if (!attrs)
        return;
    fv_buf_init(&text);
    memset(&hit, 0, sizeof hit);
    hit.entry = 1;
    hit.name = name;
    app_id(rec, id, sizeof id);
    fv_attrs_str(attrs, "jump_list", kind);
    fv_attrs_str(attrs, "application_id", id);
    fv_buf_printf(&text, "jump_list: %s\napplication_id: %s\n", kind, id);
    if (dest) {
        fv_attrs_i64(attrs, "entry_number", (long long)dest->number);
        fv_attrs_bool(attrs, "pinned", dest->pinned);
        if (dest->path) {
            fv_attrs_str(attrs, "path", dest->path);
            fv_buf_printf(&text, "path: %s\n", dest->path);
        }
        if (dest->host[0]) {
            fv_attrs_str(attrs, "host", dest->host);
            fv_buf_printf(&text, "host: %s\n", dest->host);
        }
        if (dest->has_access_count)
            fv_attrs_i64(attrs, "access_count", dest->access_count);
        if (dest->has_modified) {
            fv_time_iso(dest->modified, iso, sizeof iso);
            fv_attrs_str(attrs, "event", "destination last used");
            fv_attrs_str(attrs, "last_used", iso);
            fv_buf_printf(&text, "last_used: %s\n", iso);
            hit.time = dest->modified;
            hit.has_time = 1;
        }
    }
    if (lnk) {
        fv_lnk_report(lnk, attrs, &text);
        if (!hit.has_time && lnk->has_mtime) {
            fv_attrs_str(attrs, "event", "target modified");
            hit.time = lnk->mtime;
            hit.has_time = 1;
        }
    }
    hit.text = text.d ? text.d : "";
    fv_emit_hit(scan->mod, rec, attrs, &hit);
    scan->hits++;
    fv_buf_free(&text);
    fv_attrs_free(attrs);
}

/* Automatic destinations: a compound file with one link per stream and a DestList that orders them. */
static void automatic(struct scan *scan, const fv_record *rec, const unsigned char *data, size_t len)
{
    fv_cfb *cfb = fv_cfb_open(data, len);
    unsigned char *list;
    size_t list_len = 0;
    int index;
    unsigned version;
    size_t off = 32;
    size_t fixed;

    if (!cfb)
        return;
    index = fv_cfb_find(cfb, "DestList");
    list = index >= 0 ? fv_cfb_read(cfb, (size_t)index, MAX_LINK_STREAM, &list_len) : NULL;
    if (!list || list_len < 32) {
        free(list);
        fv_cfb_close(cfb);
        return;
    }
    version = fv_le32(list);
    fixed = version >= 2 ? 130 : 114;
    while (off + fixed <= list_len) {
        const unsigned char *e = list + off;
        struct dest dest;
        size_t chars = fv_le16(e + fixed - 2);
        size_t bytes = chars * 2;
        size_t n = 0;
        char stream[24];
        int link_index;
        long long t;

        if (off + fixed + bytes > list_len)
            break;
        memset(&dest, 0, sizeof dest);
        while (n < 16 && e[72 + n])
            n++;
        fv_latin1_utf8(e + 72, n, dest.host, sizeof dest.host);
        dest.number = fv_le32(e + 88);
        if (fv_filetime_unix(fv_le64(e + 100), &t)) {
            dest.modified = t;
            dest.has_modified = 1;
        }
        dest.pinned = fv_le32(e + 108) != 0xFFFFFFFFu;
        if (version >= 2) {
            dest.access_count = fv_le32(e + 116);
            dest.has_access_count = 1;
        }
        dest.path = fv_utf16le_dup(e + fixed, bytes);

        snprintf(stream, sizeof stream, "%llx", dest.number);
        link_index = fv_cfb_find(cfb, stream);
        if (link_index >= 0) {
            size_t link_len = 0;
            unsigned char *link = fv_cfb_read(cfb, (size_t)link_index, MAX_LINK_STREAM, &link_len);
            fv_lnk lnk;
            if (link && fv_lnk_parse(link, link_len, &lnk) == 0) {
                emit_dest(scan, rec, "automatic", &dest, &lnk);
                fv_lnk_free(&lnk);
            } else {
                emit_dest(scan, rec, "automatic", &dest, NULL);
            }
            free(link);
        } else {
            emit_dest(scan, rec, "automatic", &dest, NULL);
        }
        free(dest.path);
        off += fixed + bytes + (version >= 2 ? 4 : 0);
    }
    free(list);
    fv_cfb_close(cfb);
}

/* Custom destinations: links written one after another, each found by its header. */
static void custom(struct scan *scan, const fv_record *rec, const unsigned char *data, size_t len)
{
    size_t off = 0;

    while (off + 76 <= len) {
        fv_lnk lnk;
        if (!fv_lnk_is(data + off, len - off)) {
            off++;
            continue;
        }
        if (fv_lnk_parse(data + off, len - off, &lnk) != 0) {
            off++;
            continue;
        }
        emit_dest(scan, rec, "custom", NULL, &lnk);
        off += lnk.used > 76 ? lnk.used : 76;
        fv_lnk_free(&lnk);
    }
}

static int on_record(const fv_record *rec, void *user)
{
    struct scan *scan = user;
    int is_auto;
    int is_custom;
    const unsigned char *data;
    size_t len = 0;

    if (!fv_is_file(rec) || !rec->abs_content || !rec->name)
        return 0;
    is_auto = fv_iends(rec->name, ".automaticDestinations-ms") && fv_cfb_is(rec->magic, rec->magic_len);
    is_custom = fv_iends(rec->name, ".customDestinations-ms");
    if (!is_auto && !is_custom)
        return 0;
    if (rec->has_size && (unsigned long long)rec->size > MAX_JUMP_LIST)
        return 0;
    data = fv_map(rec->abs_content, &len);
    if (!data)
        return 0;
    if (is_auto)
        automatic(scan, rec, data, len);
    else
        custom(scan, rec, data, len);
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
        .name = "jump-list",
        .main_category = "Operating System",
        .sub_category = "Windows Jump Lists",
        .artefact_type = "jump-list",
        .description = "File or folder a Windows program opened, from an automatic or custom jump list, with the "
                       "time it was last used and the shortcut kept for it.",
        .version = "1",
        .run = run,
        .view = "record",
    };
    return fv_module_main(argc, argv, &mod);
}
