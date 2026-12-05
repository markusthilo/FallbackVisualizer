#include "fv.h"

#include <string.h>

static int accept(const fv_record *rec)
{
    return rec->type && strcmp(rec->type, "directory") == 0;
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "directory",
        .main_category = "File System",
        .sub_category = "Metadata",
        .artefact_type = "directory",
        .description = "Directory reconstructed from the FallbackMounter export tree.",
        .version = "1",
        .accept = accept,
    };
    return fv_module_main(argc, argv, &mod);
}
