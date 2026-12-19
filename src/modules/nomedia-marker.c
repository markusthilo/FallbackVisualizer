#include "fv.h"

#include <string.h>

static int accept(const fv_record *rec)
{
    return rec->name && strcmp(rec->name, ".nomedia") == 0 && rec->type && strcmp(rec->type, "file") == 0;
}

static void enrich(const fv_record *rec, fv_attrs *attrs)
{
    (void)rec;
    fv_attrs_str(attrs, "platform", "android");
    fv_attrs_str(attrs, "marker", "nomedia");
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "nomedia-marker",
        .main_category = "Operating System",
        .sub_category = "Android",
        .artefact_type = "nomedia-marker",
        .description = "Android .nomedia file, which tells the media scanner to skip a directory.",
        .version = "1",
        .accept = accept,
        .enrich = enrich,
    };
    return fv_module_main(argc, argv, &mod);
}
