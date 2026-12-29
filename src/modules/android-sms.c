#include "sql.h"

static const fv_db_query queries[] = {
    {
        .tables = "sms",
        .columns = "sms.address sms.body sms.date",
        .sql = "SELECT CASE WHEN type = 1 THEN address ELSE '(this device)' END AS \"from\", "
               "CASE WHEN type = 1 THEN '(this device)' ELSE address END AS \"to\", "
               "body AS body, date AS sent, "
               "CASE type WHEN 1 THEN 'received' WHEN 2 THEN 'sent' WHEN 3 THEN 'draft' WHEN 4 THEN 'outbox' "
               "WHEN 5 THEN 'failed' WHEN 6 THEN 'queued' END AS direction, "
               "read AS read, subject AS subject, service_center AS service_center, thread_id AS thread "
               "FROM sms ORDER BY date, _id ",
        .name = "body",
        .time = "sent",
        .event = "message sent",
        .clock = FV_CLOCK_UNIX_MS,
    },
};

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "android-sms",
        .main_category = "Communication",
        .sub_category = "Messages",
        .artefact_type = "android-sms",
        .description = "Text message from the mmssms.db database of an Android telephone.",
        .version = "1",
        .view = "record",
    };
    return fv_db_module_main(argc, argv, &mod, queries, sizeof queries / sizeof queries[0]);
}
