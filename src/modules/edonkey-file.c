#include "fv.h"

#include "hash.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct scan {
    const fv_module *mod;
    int hits;
};

static int on_record(const fv_record *rec, void *user)
{
    struct scan *scan = user;
    unsigned char digest[16];
    char hex[33];
    fv_attrs *attrs;

    if (!fv_is_file(rec) || !rec->abs_content)
        return 0;
    if (fv_edonkey_file(rec->abs_content, digest) != 0)
        return 0;
    fv_hex(digest, 16, hex);
    attrs = fv_attrs_new();
    if (!attrs)
        return -1;
    fv_enrich_metadata(rec, attrs);
    fv_attrs_str(attrs, "edonkey", hex);
    fv_emit(scan->mod, rec, fv_attrs_json(attrs));
    fv_attrs_free(attrs);
    scan->hits++;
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
        .name = "edonkey-file",
        .main_category = "Analysis",
        .sub_category = "Integrity",
        .artefact_type = "edonkey-file",
        .description = "eDonkey hash of a file, the hash used by eMule and by IPED hash sets.",
        .version = "1",
        .run = run,
    };
    return fv_module_main(argc, argv, &mod);
}
