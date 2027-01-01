#include "fv.h"

#include "hash.h"
#include "util.h"

#include <stdio.h>
#include <string.h>

static int accept(const fv_record *rec)
{
    return rec->type && strcmp(rec->type, "file") == 0 && rec->abs_content;
}

static void enrich(const fv_record *rec, fv_attrs *attrs)
{
    size_t len = 0;
    const unsigned char *data = fv_map(rec->abs_content, &len);
    unsigned char digest[64];
    char hex[129];

    if (!data)
        return;
    fv_sha512_once(data, len, digest);
    fv_unmap(data, len);
    fv_hex(digest, 64, hex);
    fv_attrs_str(attrs, "sha512", hex);
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "sha512-file",
        .main_category = "Analysis",
        .sub_category = "Integrity",
        .artefact_type = "sha512-file",
        .description = "SHA-512 of a file recorded for integrity checks.",
        .version = "1",
        .accept = accept,
        .enrich = enrich,
    };
    return fv_module_main(argc, argv, &mod);
}
