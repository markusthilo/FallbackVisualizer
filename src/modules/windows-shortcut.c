#include "fv.h"

#include "lnk.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_LNK (4u * 1024u * 1024u)

struct scan {
    const fv_module *mod;
    int hits;
};

static int on_record(const fv_record *rec, void *user)
{
    struct scan *scan = user;
    unsigned char *data;
    size_t len = 0;
    fv_lnk lnk;

    if (!fv_is_file(rec) || !fv_lnk_is(rec->magic, rec->magic_len))
        return 0;
    data = fv_read_content(rec, MAX_LNK, &len);
    if (!data)
        return 0;
    if (fv_lnk_parse(data, len, &lnk) == 0) {
        fv_attrs *attrs = fv_attrs_new();
        fv_buf text;
        fv_hit hit;

        fv_buf_init(&text);
        memset(&hit, 0, sizeof hit);
        if (attrs) {
            fv_enrich_metadata(rec, attrs);
            fv_lnk_report(&lnk, attrs, &text);
            hit.text = text.d ? text.d : "";
            fv_emit_hit(scan->mod, rec, attrs, &hit);
            scan->hits++;
        }
        fv_buf_free(&text);
        fv_attrs_free(attrs);
        fv_lnk_free(&lnk);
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
        .name = "windows-shortcut",
        .main_category = "Operating System",
        .sub_category = "Windows Shortcuts",
        .artefact_type = "windows-shortcut",
        .description = "Windows shortcut (LNK) with the target path, target times and size, volume serial, and the "
                       "machine name and network card address of the computer that made it.",
        .version = "1",
        .run = run,
        .view = "record",
    };
    return fv_module_main(argc, argv, &mod);
}
