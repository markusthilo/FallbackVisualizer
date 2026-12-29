#include "fv.h"

#include <string.h>

static long le32s(const unsigned char *p)
{
    unsigned long v = (unsigned long)p[0] | ((unsigned long)p[1] << 8) | ((unsigned long)p[2] << 16) |
                      ((unsigned long)p[3] << 24);
    return v & 0x80000000ul ? (long)v - 0x100000000l : (long)v;
}

/* "BM" alone is two letters of text. The header size and the plane count make it a bitmap. */
static int accept(const fv_record *rec)
{
    long header;

    if (!rec->type || strcmp(rec->type, "file") != 0 || rec->magic_len < 30 || rec->magic[0] != 'B' ||
        rec->magic[1] != 'M')
        return 0;
    header = le32s(rec->magic + 14);
    if (header != 12 && header != 40 && header != 52 && header != 56 && header != 108 && header != 124)
        return 0;
    if (header == 12)
        return rec->magic[22] == 1 && rec->magic[23] == 0;
    return rec->magic[26] == 1 && rec->magic[27] == 0;
}

static void enrich(const fv_record *rec, fv_attrs *attrs)
{
    const unsigned char *m = rec->magic;
    long header = le32s(m + 14);

    if (header == 12) {
        fv_attrs_i64(attrs, "width", m[18] | (m[19] << 8));
        fv_attrs_i64(attrs, "height", m[20] | (m[21] << 8));
        fv_attrs_i64(attrs, "bits_per_pixel", m[24] | (m[25] << 8));
    } else {
        long height = le32s(m + 22);
        fv_attrs_i64(attrs, "width", le32s(m + 18));
        fv_attrs_i64(attrs, "height", height < 0 ? -height : height);
        fv_attrs_i64(attrs, "bits_per_pixel", m[28] | (m[29] << 8));
    }
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "bmp-image",
        .main_category = "Multimedia",
        .sub_category = "Image",
        .artefact_type = "bmp-image",
        .description = "Windows bitmap identified by its header, with its size and colour depth.",
        .version = "1",
        .accept = accept,
        .enrich = enrich,
        .view = "image",
    };
    return fv_module_main(argc, argv, &mod);
}
