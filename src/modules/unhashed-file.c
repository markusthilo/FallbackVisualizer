#include "fv.h"

#include <string.h>

static int accept(const fv_record *rec)
{
    if (!rec->type || strcmp(rec->type, "file") != 0)
        return 0;
    return !rec->md5 || !rec->md5[0];
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "unhashed-file",
        .main_category = "Analysis",
        .sub_category = "Integrity",
        .artefact_type = "unhashed-file",
        .description = "File whose MD5 was not stored, because the export skipped the hash or could not read the bytes.",
        .version = "1",
        .accept = accept,
    };
    return fv_module_main(argc, argv, &mod);
}
