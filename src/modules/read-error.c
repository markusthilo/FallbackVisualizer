#include "fv.h"

static int accept(const fv_record *rec)
{
    return rec->error && rec->error[0];
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "read-error",
        .main_category = "Analysis",
        .sub_category = "Acquisition",
        .artefact_type = "read-error",
        .description = "Metadata entry the image exporter could not copy, with the error it recorded.",
        .version = "1",
        .accept = accept,
    };
    return fv_module_main(argc, argv, &mod);
}
