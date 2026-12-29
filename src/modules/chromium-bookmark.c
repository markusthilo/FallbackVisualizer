#include "fv.h"

#include "json.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_BOOKMARK_FILE (64u * 1024u * 1024u)
#define MAX_DEPTH 64

/* Chromium writes its 64-bit times as decimal strings. */
static int node_time(const fv_json *node, const char *key, long long *out)
{
    const fv_json *v = fv_json_object_get(node, key);
    const char *s = v ? fv_json_string(v) : NULL;
    long long micros = 0;

    if (s) {
        char *end = NULL;
        micros = strtoll(s, &end, 10);
        if (end == s)
            return 0;
    } else if (!v || !fv_json_i64(v, &micros)) {
        return 0;
    }
    return fv_webkit_unix(micros, out);
}

static int walk_node(const fv_module *mod, const fv_record *rec, const fv_json *node, const char *folder, int depth)
{
    const char *type = fv_json_string(fv_json_object_get(node, "type"));
    const char *name = fv_json_string(fv_json_object_get(node, "name"));
    int count = 0;

    if (!type || depth > MAX_DEPTH)
        return 0;
    if (strcmp(type, "url") == 0) {
        const char *url = fv_json_string(fv_json_object_get(node, "url"));
        fv_attrs *attrs = fv_attrs_new();
        fv_buf text;
        fv_hit hit;
        long long t;
        char iso[40];

        if (!attrs)
            return 0;
        memset(&hit, 0, sizeof hit);
        fv_buf_init(&text);
        hit.entry = 1;
        hit.name = name && name[0] ? name : url;
        fv_attrs_str(attrs, "event", "bookmark added");
        if (name) {
            fv_attrs_str(attrs, "title", name);
            fv_buf_printf(&text, "title: %s\n", name);
        }
        if (url) {
            fv_attrs_str(attrs, "url", url);
            fv_buf_printf(&text, "url: %s\n", url);
        }
        if (folder[0]) {
            fv_attrs_str(attrs, "folder", folder);
            fv_buf_printf(&text, "folder: %s\n", folder);
        }
        if (node_time(node, "date_added", &t)) {
            fv_time_iso(t, iso, sizeof iso);
            fv_attrs_str(attrs, "added", iso);
            fv_buf_printf(&text, "added: %s\n", iso);
            hit.time = t;
            hit.has_time = 1;
        }
        if (node_time(node, "date_last_used", &t)) {
            fv_time_iso(t, iso, sizeof iso);
            fv_attrs_str(attrs, "last_used", iso);
            fv_buf_printf(&text, "last_used: %s\n", iso);
        }
        hit.text = text.d ? text.d : "";
        fv_emit_hit(mod, rec, attrs, &hit);
        fv_buf_free(&text);
        fv_attrs_free(attrs);
        return 1;
    }
    if (strcmp(type, "folder") == 0) {
        const fv_json *children = fv_json_object_get(node, "children");
        size_t n = fv_json_array_len(children);
        size_t i;
        fv_buf path;

        fv_buf_init(&path);
        if (folder[0])
            fv_buf_printf(&path, "%s/", folder);
        fv_buf_cstr(&path, name ? name : "");
        for (i = 0; i < n; i++)
            count += walk_node(mod, rec, fv_json_array_get(children, i), path.d ? path.d : "", depth + 1);
        fv_buf_free(&path);
    }
    return count;
}

struct scan {
    const fv_module *mod;
    int hits;
};

static int on_record(const fv_record *rec, void *user)
{
    static const char *const roots_names[] = {"bookmark_bar", "other", "synced"};
    struct scan *scan = user;
    unsigned char *data;
    size_t len = 0;
    fv_json *json;
    const fv_json *roots;
    size_t i;

    /* The file is JSON that opens with an object holding "roots". The name alone is not trusted. */
    if (!fv_is_file(rec) || rec->magic_len < 2 || rec->magic[0] != '{')
        return 0;
    if (!rec->name || (!fv_istarts(rec->name, "Bookmarks") && !fv_iends(rec->name, ".bak")))
        return 0;
    data = fv_read_content(rec, MAX_BOOKMARK_FILE, &len);
    if (!data)
        return 0;
    json = fv_json_parse((const char *)data, len);
    free(data);
    if (!json)
        return 0;
    roots = fv_json_object_get(json, "roots");
    if (roots && fv_json_is_object(roots)) {
        for (i = 0; i < sizeof roots_names / sizeof roots_names[0]; i++) {
            const fv_json *root = fv_json_object_get(roots, roots_names[i]);
            if (root)
                scan->hits += walk_node(scan->mod, rec, root, "", 0);
        }
    }
    fv_json_free(json);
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
        .name = "chromium-bookmark",
        .main_category = "Internet",
        .sub_category = "Browser Bookmarks",
        .artefact_type = "chromium-bookmark",
        .description = "Bookmark from the Bookmarks file of Chrome, Edge, Brave, Opera or another Chromium browser.",
        .version = "1",
        .run = run,
        .view = "record",
    };
    return fv_module_main(argc, argv, &mod);
}
