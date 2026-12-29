#include "fv.h"

static int accept(const fv_record *rec)
{
    return fv_is_jpeg(rec);
}

static void enrich(const fv_record *rec, fv_attrs *attrs)
{
    int width = 0;
    int height = 0;
    int components = 0;

    if (!fv_jpeg_info(rec, &width, &height, &components))
        return;
    fv_attrs_i64(attrs, "width", width);
    fv_attrs_i64(attrs, "height", height);
    fv_attrs_i64(attrs, "components", components);
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "jpeg-image",
        .main_category = "Multimedia",
        .sub_category = "Image",
        .artefact_type = "jpeg-image",
        .description = "JPEG bitstream identified by the start-of-image marker, with frame size when present.",
        .version = "1",
        .view = "image",
        .accept = accept,
        .enrich = enrich,
    };
    return fv_module_main(argc, argv, &mod);
}
