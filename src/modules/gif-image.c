#include "fv.h"

#include <stdlib.h>
#include <string.h>

static int accept(const fv_record *rec)
{
    return rec->type && strcmp(rec->type, "file") == 0 && rec->magic_len >= 10 &&
           (memcmp(rec->magic, "GIF87a", 6) == 0 || memcmp(rec->magic, "GIF89a", 6) == 0);
}

/* Frames are counted by walking the blocks of the leading megabyte: each image descriptor is one frame. */
static long frames(const unsigned char *d, size_t n)
{
    size_t off = 13;
    long count = 0;

    if (n < 13)
        return 0;
    if (d[10] & 0x80)
        off += (size_t)3 << ((d[10] & 7) + 1);
    while (off < n) {
        unsigned char block = d[off++];
        if (block == 0x3B)
            break;
        if (block == 0x21) {
            off++;
        } else if (block == 0x2C) {
            if (off + 9 > n)
                break;
            count++;
            if (d[off + 8] & 0x80)
                off += (size_t)3 << ((d[off + 8] & 7) + 1);
            off += 10;
        } else {
            break;
        }
        while (off < n && d[off])
            off += (size_t)d[off] + 1;
        off++;
    }
    return count;
}

static void enrich(const fv_record *rec, fv_attrs *attrs)
{
    size_t n = 0;
    unsigned char *d = fv_read_content(rec, 1024 * 1024, &n);
    long count;

    fv_attrs_i64(attrs, "width", rec->magic[6] | (rec->magic[7] << 8));
    fv_attrs_i64(attrs, "height", rec->magic[8] | (rec->magic[9] << 8));
    if (!d)
        return;
    count = frames(d, n);
    if (count) {
        fv_attrs_i64(attrs, "frames", count);
        fv_attrs_bool(attrs, "animated", count > 1);
    }
    free(d);
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "gif-image",
        .main_category = "Multimedia",
        .sub_category = "Image",
        .artefact_type = "gif-image",
        .description = "GIF image identified by its signature, with its size and whether it is animated.",
        .version = "1",
        .accept = accept,
        .enrich = enrich,
        .view = "image",
    };
    return fv_module_main(argc, argv, &mod);
}
