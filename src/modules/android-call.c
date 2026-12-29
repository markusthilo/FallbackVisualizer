#include "sql.h"

static const fv_db_query queries[] = {
    {
        .tables = "calls",
        .columns = "calls.number calls.date calls.duration",
        .sql = "SELECT CASE WHEN type = 2 THEN '(this device)' ELSE number END AS \"from\", "
               "CASE WHEN type = 2 THEN number ELSE '(this device)' END AS \"to\", "
               "name AS contact, date AS started, duration AS seconds, "
               "CASE type WHEN 1 THEN 'incoming' WHEN 2 THEN 'outgoing' WHEN 3 THEN 'missed' WHEN 4 THEN 'voicemail' "
               "WHEN 5 THEN 'rejected' WHEN 6 THEN 'blocked' END AS direction, number AS number "
               "FROM calls ORDER BY date, _id ",
        .name = "number",
        .time = "started",
        .event = "call started",
        .clock = FV_CLOCK_UNIX_MS,
    },
};

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "android-call",
        .main_category = "Communication",
        .sub_category = "Calls",
        .artefact_type = "android-call",
        .description = "Telephone call from the call log of an Android telephone (contacts2.db or calllog.db).",
        .version = "1",
        .view = "record",
    };
    return fv_db_module_main(argc, argv, &mod, queries, sizeof queries / sizeof queries[0]);
}
