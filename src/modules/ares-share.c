#define _DEFAULT_SOURCE
#include "fv.h"
#include "hash.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

struct scan {
    const fv_module *mod;
    int hits;
};

static int is_share(const fv_record *rec)
{
    if (!fv_is_file(rec) || !rec->name)
        return 0;
    return strcasecmp(rec->name, "shareh.dat") == 0 || strcasecmp(rec->name, "sharel.dat") == 0 ||
           strcasecmp(rec->name, "Ares.dat") == 0;
}

static int on_record(const fv_record *rec, void *user)
{
    struct scan *scan = user;
    size_t n = 0;
    const unsigned char *data;
    size_t i;

    if (!is_share(rec) || !rec->abs_content)
        return 0;
    data = fv_map(rec->abs_content, &n);
    if (!data)
        return 0;
    /* Ares stores SHA-1 hashes of shared files. Report each 20-byte run that sits beside a readable name. */
    for (i = 0; i + 24 < n; i++) {
        size_t name_at;
        size_t name_n = 0;
        char name[256];
        char sha1[41];
        fv_attrs *attrs;
        fv_buf text;

        if (data[i] < 4 || data[i] > 200)
            continue;
        name_n = data[i];
        name_at = i + 1;
        if (name_at + name_n + 20 > n)
            continue;
        if (data[name_at] < 32 || data[name_at] > 126)
            continue;
        memcpy(name, data + name_at, name_n);
        name[name_n] = '\0';
        if (!strchr(name, '.') && !strchr(name, '\\') && !strchr(name, '/'))
            continue;
        fv_hex(data + name_at + name_n, 20, sha1);
        attrs = fv_attrs_new();
        if (!attrs) {
            fv_unmap(data, n);
            return -1;
        }
        fv_buf_init(&text);
        fv_note(attrs, &text, "file", name);
        fv_note(attrs, &text, "sha1", sha1);
        fv_emit_entry(scan->mod, rec, attrs, &text, name, NULL);
        scan->hits++;
        fv_buf_free(&text);
        fv_attrs_free(attrs);
        i = name_at + name_n + 19;
        if (scan->hits >= 5000)
            break;
    }
    fv_unmap(data, n);
    return 0;
}

static int run(const char *export_root, const fv_module *mod)
{
    struct scan scan = {mod, 0};
    if (fv_walk(export_root, on_record, &scan) != 0)
        return -1;
    return scan.hits;
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "ares-share",
        .main_category = "Internet",
        .sub_category = "File Sharing",
        .artefact_type = "ares-share",
        .description = "File shared by Ares, from shareh.dat or sharel.dat.",
        .version = "1",
        .run = run,
        .view = "record",
    };
    return fv_module_main(argc, argv, &mod);
}
