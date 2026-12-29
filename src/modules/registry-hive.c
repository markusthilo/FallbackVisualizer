#include "regf.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_DEPTH 200
#define MAX_KEYS 5000000

struct tally {
    const fv_hive *hive;
    fv_table *table;
    fv_buf *text;
    long long keys;
    long long values;
    long long newest;
    int has_newest;
    fv_buf newest_path;
};

static void walk(struct tally *t, uint32_t key, const char *path, int depth)
{
    size_t count = 0;
    uint32_t *subkeys;
    size_t values = fv_hive_value_count(t->hive, key);
    size_t i;
    long long when;
    char iso[40];
    char counts[2][24];
    const char *cells[4];

    if (depth > MAX_DEPTH || t->keys >= MAX_KEYS)
        return;
    t->keys++;
    t->values += (long long)values;
    iso[0] = '\0';
    if (fv_hive_key_time(t->hive, key, &when)) {
        fv_time_iso(when, iso, sizeof iso);
        if (!t->has_newest || when > t->newest) {
            t->newest = when;
            t->has_newest = 1;
            t->newest_path.n = 0;
            fv_buf_cstr(&t->newest_path, path);
        }
    }
    subkeys = fv_hive_subkeys(t->hive, key, &count);
    snprintf(counts[0], sizeof counts[0], "%zu", count);
    snprintf(counts[1], sizeof counts[1], "%zu", values);
    cells[0] = path;
    cells[1] = iso;
    cells[2] = counts[0];
    cells[3] = counts[1];
    fv_table_row(t->table, cells);
    if (t->text->n < 400000)
        fv_buf_printf(t->text, "%s\n", path);
    for (i = 0; i < count; i++) {
        char *name = fv_hive_key_name(t->hive, subkeys[i]);
        fv_buf child;
        fv_buf_init(&child);
        if (path[0])
            fv_buf_printf(&child, "%s\\", path);
        fv_buf_cstr(&child, name ? name : "?");
        if (child.d)
            walk(t, subkeys[i], child.d, depth + 1);
        fv_buf_free(&child);
        free(name);
    }
    free(subkeys);
}

static int decode(const fv_module *mod, const fv_record *rec, const fv_hive *hive)
{
    static const char *const heads[] = {"key", "last written", "subkeys", "values"};
    fv_attrs *attrs = fv_attrs_new();
    fv_table *table = fv_table_new(4, heads);
    fv_buf text;
    struct tally t;
    fv_hit hit;
    char *root;
    const char *kind = fv_hive_kind(hive);

    if (!attrs || !table) {
        fv_attrs_free(attrs);
        fv_table_free(table);
        return -1;
    }
    fv_buf_init(&text);
    memset(&t, 0, sizeof t);
    memset(&hit, 0, sizeof hit);
    t.hive = hive;
    t.table = table;
    t.text = &text;
    fv_buf_init(&t.newest_path);
    walk(&t, fv_hive_root(hive), "", 0);

    root = fv_hive_key_name(hive, fv_hive_root(hive));
    fv_enrich_metadata(rec, attrs);
    fv_attrs_str(attrs, "hive", kind[0] ? kind : "other");
    fv_attrs_str(attrs, "root_key", root ? root : "");
    fv_attrs_i64(attrs, "keys", t.keys);
    fv_attrs_i64(attrs, "values", t.values);
    if (t.has_newest) {
        char iso[40];
        fv_time_iso(t.newest, iso, sizeof iso);
        fv_attrs_str(attrs, "event", "registry last written");
        fv_attrs_str(attrs, "last_written", iso);
        fv_attrs_str(attrs, "last_written_key", t.newest_path.d ? t.newest_path.d : "");
        hit.time = t.newest;
        hit.has_time = 1;
    }
    hit.table = fv_table_json(table);
    hit.text = text.d ? text.d : "";
    fv_emit_hit(mod, rec, attrs, &hit);
    free(root);
    fv_buf_free(&text);
    fv_buf_free(&t.newest_path);
    fv_table_free(table);
    fv_attrs_free(attrs);
    return 1;
}

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "registry-hive",
        .main_category = "Operating System",
        .sub_category = "Windows Registry",
        .artefact_type = "registry-hive",
        .description = "Windows registry hive, recognised by its header: which hive it is, how many keys and "
                       "values it holds, when it was last written, and its keys as a table.",
        .version = "1",
        .view = "table",
    };
    return fv_hive_module_main(argc, argv, &mod, decode);
}
