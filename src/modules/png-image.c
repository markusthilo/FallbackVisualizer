#include "fv.h"

static const char *color_name(int color)
{
    switch (color) {
    case 0:
        return "grayscale";
    case 2:
        return "truecolor";
    case 3:
        return "indexed";
    case 4:
        return "grayscale-alpha";
    case 6:
        return "truecolor-alpha";
    default:
        return "unknown";
    }
}

static int accept(const fv_record *rec)
{
    return fv_is_png(rec);
}

static void enrich(const fv_record *rec, fv_attrs *attrs)
{
    int width = 0;
    int height = 0;
    int depth = 0;
    int color = 0;

    if (!fv_png_info(rec, &width, &height, &depth, &color))
        return;
    fv_attrs_i64(attrs, "width", width);
    fv_attrs_i64(attrs, "height", height);
    fv_attrs_i64(attrs, "bit_depth", depth);
    fv_attrs_str(attrs, "color", color_name(color));
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "png-image",
        .main_category = "Multimedia",
        .sub_category = "Image",
        .artefact_type = "png-image",
        .description = "PNG image identified by its signature, with the IHDR geometry.",
        .version = "1",
        .view = "image",
        .accept = accept,
        .enrich = enrich,
    };
    return fv_module_main(argc, argv, &mod);
}
