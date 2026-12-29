#include "sql.h"

static const fv_db_query queries[] = {
    {
        .tables = "ZCALLRECORD",
        .sql = "SELECT CASE WHEN ZORIGINATED = 1 THEN '(this device)' ELSE CAST(ZADDRESS AS TEXT) END AS \"from\", "
               "CASE WHEN ZORIGINATED = 1 THEN CAST(ZADDRESS AS TEXT) ELSE '(this device)' END AS \"to\", "
               "ZDATE AS started, CAST(ZDURATION AS INTEGER) AS seconds, "
               "CASE WHEN ZORIGINATED = 1 THEN 'outgoing' WHEN ZANSWERED = 1 THEN 'incoming' ELSE 'missed' END AS direction, "
               "CAST(ZADDRESS AS TEXT) AS number, ZSERVICE_PROVIDER AS service "
               "FROM ZCALLRECORD ORDER BY ZDATE, Z_PK ",
        .name = "number",
        .time = "started",
        .event = "call started",
        .clock = FV_CLOCK_MAC,
    },
};

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "ios-call",
        .main_category = "Communication",
        .sub_category = "Calls",
        .artefact_type = "ios-call",
        .description = "Telephone or FaceTime call from the CallHistory.storedata database of an iPhone.",
        .version = "1",
        .view = "record",
    };
    return fv_db_module_main(argc, argv, &mod, queries, sizeof queries / sizeof queries[0]);
}
