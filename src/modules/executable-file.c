#include "fv.h"

#include <string.h>

static int accept(const fv_record *rec)
{
    if (!rec->type || strcmp(rec->type, "file") != 0)
        return 0;
    if (rec->magic_len >= 2 && rec->magic[0] == 'M' && rec->magic[1] == 'Z')
        return 1;
    if (rec->magic_len >= 4 && rec->magic[0] == 0x7f && rec->magic[1] == 'E' && rec->magic[2] == 'L' &&
        rec->magic[3] == 'F')
        return 1;
    return 0;
}

static void enrich(const fv_record *rec, fv_attrs *attrs)
{
    if (rec->magic_len >= 2 && rec->magic[0] == 'M' && rec->magic[1] == 'Z')
        fv_attrs_str(attrs, "executable", "pe");
    else
        fv_attrs_str(attrs, "executable", "elf");
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "executable-file",
        .main_category = "Analysis",
        .sub_category = "Interesting",
        .artefact_type = "executable-file",
        .description = "Windows PE or ELF executable identified from its signature.",
        .version = "1",
        .accept = accept,
        .enrich = enrich,
    };
    return fv_module_main(argc, argv, &mod);
}
