#include "fv.h"

#include <string.h>

static int accept(const fv_record *rec)
{
    return rec->type && strcmp(rec->type, "file") == 0 && rec->magic_len >= 30 &&
           memcmp(rec->magic, "RIFF", 4) == 0 && memcmp(rec->magic + 8, "WEBP", 4) == 0;
}

static void enrich(const fv_record *rec, fv_attrs *attrs)
{
    const unsigned char *m = rec->magic;
    long width = 0;
    long height = 0;

    if (memcmp(m + 12, "VP8 ", 4) == 0 && m[23] == 0x9D && m[24] == 0x01 && m[25] == 0x2A) {
        width = (m[26] | (m[27] << 8)) & 0x3FFF;
        height = (m[28] | (m[29] << 8)) & 0x3FFF;
        fv_attrs_str(attrs, "coding", "lossy");
    } else if (memcmp(m + 12, "VP8L", 4) == 0 && m[20] == 0x2F) {
        unsigned long bits = (unsigned long)m[21] | ((unsigned long)m[22] << 8) | ((unsigned long)m[23] << 16) |
                             ((unsigned long)m[24] << 24);
        width = (long)(bits & 0x3FFF) + 1;
        height = (long)((bits >> 14) & 0x3FFF) + 1;
        fv_attrs_str(attrs, "coding", "lossless");
    } else if (memcmp(m + 12, "VP8X", 4) == 0) {
        width = (long)(m[24] | (m[25] << 8) | (m[26] << 16)) + 1;
        height = (long)(m[27] | (m[28] << 8) | (m[29] << 16)) + 1;
        fv_attrs_str(attrs, "coding", "extended");
        fv_attrs_bool(attrs, "animated", (m[20] & 0x02) != 0);
        fv_attrs_bool(attrs, "exif", (m[20] & 0x08) != 0);
    }
    if (width && height) {
        fv_attrs_i64(attrs, "width", width);
        fv_attrs_i64(attrs, "height", height);
    }
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "webp-image",
        .main_category = "Multimedia",
        .sub_category = "Image",
        .artefact_type = "webp-image",
        .description = "WebP image identified by its signature, with its size and coding.",
        .version = "1",
        .accept = accept,
        .enrich = enrich,
        .view = "image",
    };
    return fv_module_main(argc, argv, &mod);
}
