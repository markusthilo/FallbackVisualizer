#include "regf.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void utf16_runs(const unsigned char *data, size_t n, fv_buf *text)
{
    size_t i = 0;
    int first = 1;

    while (i + 3 < n) {
        size_t start = i;
        while (i + 1 < n && data[i + 1] == 0 && data[i] >= 32 && data[i] < 127)
            i += 2;
        if (i - start >= 6) {
            size_t k;
            if (!first)
                fv_buf_putc(text, '\\');
            for (k = start; k < i; k += 2)
                fv_buf_putc(text, (char)data[k]);
            first = 0;
        }
        if (i == start)
            i++;
    }
}

static int walk_bag(const fv_module *mod, const fv_record *rec, const fv_hive *h, uint32_t key, const char *prefix,
                    int depth, int *hits)
{
    size_t n = 0;
    uint32_t *kids;
    size_t i;

    if (depth > 24)
        return 0;
    kids = fv_hive_subkeys(h, key, &n);
    for (i = 0; i < n; i++) {
        char *slot = fv_hive_key_name(h, kids[i]);
        fv_reg_value v;
        fv_buf path;
        fv_attrs *attrs;
        fv_buf text;
        long long when = 0;
        int has_when = 0;
        char child[1024];

        memset(&v, 0, sizeof v);
        fv_buf_init(&path);
        if (prefix && prefix[0]) {
            fv_buf_cstr(&path, prefix);
            fv_buf_putc(&path, '\\');
        }
        if (fv_hive_value(h, key, slot, &v) == 0 && v.data && v.len) {
            utf16_runs(v.data, v.len, &path);
            fv_reg_value_free(&v);
        } else if (slot) {
            fv_buf_cstr(&path, slot);
        }
        if (path.n) {
            attrs = fv_attrs_new();
            if (!attrs) {
                free(slot);
                fv_buf_free(&path);
                free(kids);
                return -1;
            }
            fv_buf_init(&text);
            fv_note(attrs, &text, "path", path.d);
            fv_note(attrs, &text, "slot", slot);
            has_when = fv_hive_key_time(h, kids[i], &when);
            if (has_when) {
                fv_attrs_str(attrs, "event", "folder opened");
                fv_note_time(attrs, &text, "opened", when);
            }
            fv_emit_entry(mod, rec, attrs, &text, path.d, has_when ? &when : NULL);
            (*hits)++;
            fv_buf_free(&text);
            fv_attrs_free(attrs);
        }
        snprintf(child, sizeof child, "%s", path.d ? path.d : "");
        fv_buf_free(&path);
        if (walk_bag(mod, rec, h, kids[i], child, depth + 1, hits) != 0) {
            free(slot);
            free(kids);
            return -1;
        }
        free(slot);
    }
    free(kids);
    return 0;
}

static int decode(const fv_module *mod, const fv_record *rec, const fv_hive *h)
{
    const char *kind = fv_hive_kind(h);
    uint32_t root = 0;
    int hits = 0;

    if (strcmp(kind, "USRCLASS") == 0)
        root = fv_hive_find(h, fv_hive_root(h), "Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU");
    else if (strcmp(kind, "NTUSER") == 0)
        root = fv_hive_find(h, fv_hive_root(h), "Software\\Microsoft\\Windows\\Shell\\BagMRU");
    if (!root)
        return 0;
    if (walk_bag(mod, rec, h, root, "", 0, &hits) != 0)
        return -1;
    return hits;
}

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "registry-shellbag",
        .main_category = "Operating System",
        .sub_category = "Recent Documents",
        .artefact_type = "registry-shellbag",
        .description = "Folder opened in Explorer, from the BagMRU shellbags of NTUSER.DAT or UsrClass.dat.",
        .version = "1",
        .view = "record",
    };
    return fv_hive_module_main(argc, argv, &mod, decode);
}
