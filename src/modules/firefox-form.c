#include "sql.h"

static const fv_db_query queries[] = {
    {
        .tables = "moz_formhistory",
        .sql = "SELECT fieldname AS field, value AS value, firstUsed AS created, lastUsed AS last_used, timesUsed AS times_used "
               "FROM moz_formhistory ORDER BY firstUsed, id ",
        .name = "value field",
        .time = "created",
        .times = "last_used",
        .event = "form value first used",
        .clock = FV_CLOCK_UNIX_US,
    },
};

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "firefox-form",
        .main_category = "Internet",
        .sub_category = "Browser Form Data",
        .artefact_type = "firefox-form",
        .description = "Form field value remembered in the formhistory.sqlite database of Firefox.",
        .version = "1",
        .view = "record",
    };
    return fv_db_module_main(argc, argv, &mod, queries, sizeof queries / sizeof queries[0]);
}
