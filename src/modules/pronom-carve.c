#include "fv.h"

#include <string.h>

static int accept(const fv_record *rec)
{
    return rec->carved && rec->type && strcmp(rec->type, "directory") != 0;
}

static void enrich(const fv_record *rec, fv_attrs *attrs)
{
    (void)rec;
    fv_attrs_str(attrs, "identifier_scheme", "pronom");
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "pronom-carve",
        .main_category = "Carving",
        .sub_category = "Signature",
        .artefact_type = "pronom-carve",
        .description = "Byte range the image exporter carved and labelled with a PRONOM identifier.",
        .version = "1",
        .accept = accept,
        .enrich = enrich,
    };
    return fv_module_main(argc, argv, &mod);
}
