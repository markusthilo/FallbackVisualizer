#include "fv.h"

#include <string.h>

static int accept(const fv_record *rec)
{
    return rec->type && strcmp(rec->type, "link") == 0;
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "symbolic-link",
        .main_category = "File System",
        .sub_category = "Metadata",
        .artefact_type = "symbolic-link",
        .description = "Symbolic link recorded by the image exporter, with its target.",
        .version = "1",
        .accept = accept,
    };
    return fv_module_main(argc, argv, &mod);
}
