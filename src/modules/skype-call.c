#include "sql.h"

static const fv_db_query queries[] = {
    {
        .tables = "Calls",
        .columns = "Calls.begin_timestamp Calls.host_identity",
        .sql = "SELECT host_identity AS \"from\", "
               "(SELECT group_concat(m.identity, ', ') FROM CallMembers m WHERE m.call_db_id = Calls.id "
               "AND m.identity <> Calls.host_identity) AS \"to\", "
               "begin_timestamp AS started, duration AS seconds, is_incoming AS incoming, topic AS topic "
               "FROM Calls ORDER BY begin_timestamp, id ",
        .name = "from",
        .time = "started",
        .event = "call started",
        .clock = FV_CLOCK_UNIX,
    },
};

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "skype-call",
        .main_category = "Communication",
        .sub_category = "Calls",
        .artefact_type = "skype-call",
        .description = "Call from the main.db database of the Skype desktop client.",
        .version = "1",
        .view = "record",
    };
    return fv_db_module_main(argc, argv, &mod, queries, sizeof queries / sizeof queries[0]);
}
