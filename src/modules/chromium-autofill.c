#include "sql.h"

static const fv_db_query queries[] = {
    {
        .tables = "autofill",
        .columns = "autofill.date_created",
        .sql = "SELECT name AS field, value AS value, date_created AS created, date_last_used AS last_used, count AS times_used "
               "FROM autofill ORDER BY date_created ",
        .name = "value field",
        .time = "created",
        .times = "last_used",
        .event = "form value first used",
        .clock = FV_CLOCK_UNIX,
    },
};

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "chromium-autofill",
        .main_category = "Internet",
        .sub_category = "Browser Form Data",
        .artefact_type = "chromium-autofill",
        .description = "Form field value remembered in the Web Data database of a Chromium browser.",
        .version = "1",
        .view = "record",
    };
    return fv_db_module_main(argc, argv, &mod, queries, sizeof queries / sizeof queries[0]);
}
