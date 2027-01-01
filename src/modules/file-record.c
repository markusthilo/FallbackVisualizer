#include "fv.h"

#include <string.h>

static int accept(const fv_record *rec)
{
    if (!rec->type)
        return 0;
    if (strcmp(rec->type, "directory") == 0 || strcmp(rec->type, "link") == 0)
        return 0;
    return 1;
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "file-record",
        .main_category = "File System",
        .sub_category = "Metadata",
        .artefact_type = "file-record",
        .description = "Every file the image exporter recorded, other than a directory or a symbolic link.",
        .version = "1",
        .accept = accept,
    };
    return fv_module_main(argc, argv, &mod);
}
