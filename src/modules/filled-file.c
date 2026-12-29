#include "fv.h"

#include "util.h"

#include <stdio.h>
#include <string.h>

#define MIN_BYTES 4096
#define MAX_BYTES (1024ull * 1024ull * 1024ull)

/*
 * A file that repeats one byte from start to end holds no content: a wiped
 * file, a placeholder, or space set aside and never written.
 */
static int filled(const fv_record *rec, unsigned char *fill, size_t *checked)
{
    const unsigned char *d;
    size_t n = 0;
    size_t i;
    int same;

    if (!fv_is_file(rec) || !rec->has_size || rec->size < MIN_BYTES || rec->magic_len < 64)
        return 0;
    /* The leading bytes are already at hand, and they rule out nearly every file. */
    for (i = 1; i < rec->magic_len; i++)
        if (rec->magic[i] != rec->magic[0])
            return 0;
    d = fv_map(rec->abs_content, &n);
    if (!d)
        return 0;
    if ((unsigned long long)n > MAX_BYTES)
        n = (size_t)MAX_BYTES;
    same = n > 1 && memcmp(d, d + 1, n - 1) == 0;
    *fill = d[0];
    *checked = n;
    fv_unmap(d, n);
    return same;
}

static int accept(const fv_record *rec)
{
    unsigned char fill;
    size_t checked;

    return filled(rec, &fill, &checked);
}

static void enrich(const fv_record *rec, fv_attrs *attrs)
{
    unsigned char fill = 0;
    size_t checked = 0;
    char hex[8];

    if (!filled(rec, &fill, &checked))
        return;
    snprintf(hex, sizeof hex, "0x%02X", fill);
    fv_attrs_str(attrs, "fill_byte", hex);
    fv_attrs_i64(attrs, "checked_bytes", (long long)checked);
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "filled-file",
        .main_category = "Analysis",
        .sub_category = "Interesting",
        .artefact_type = "filled-file",
        .description = "File of at least 4096 bytes that repeats a single byte throughout, such as a wiped "
                       "file or a placeholder.",
        .version = "1",
        .accept = accept,
        .enrich = enrich,
        .view = "hex",
    };
    return fv_module_main(argc, argv, &mod);
}
