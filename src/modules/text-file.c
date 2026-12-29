#include "fv.h"

#include <string.h>

static int accept(const fv_record *rec)
{
    if (!rec->type || strcmp(rec->type, "file") != 0)
        return 0;
    return fv_is_text(rec);
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "text-file",
        .main_category = "Documents",
        .sub_category = "Plain Text",
        .artefact_type = "text-file",
        .description = "File whose leading bytes look like text, kept for the text viewer.",
        .version = "1",
        .view = "text",
        .accept = accept,
    };
    return fv_module_main(argc, argv, &mod);
}
