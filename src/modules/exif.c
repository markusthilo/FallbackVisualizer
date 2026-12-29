#include "fv.h"

static int accept(const fv_record *rec)
{
    return fv_has_exif(rec);
}

static void enrich(const fv_record *rec, fv_attrs *attrs)
{
    fv_exif_fill(rec, attrs);
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "exif",
        .main_category = "Multimedia",
        .sub_category = "Metadata",
        .artefact_type = "exif",
        .description = "EXIF segment carried inside a JPEG. Kept apart from the picture itself.",
        .version = "1",
        .view = "image",
        .accept = accept,
        .enrich = enrich,
    };
    return fv_module_main(argc, argv, &mod);
}
