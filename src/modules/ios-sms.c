#include "sql.h"

static const fv_db_query queries[] = {
    {
        .tables = "message handle",
        .columns = "message.is_from_me message.handle_id",
        .sql = "SELECT CASE WHEN message.is_from_me = 1 THEN '(this device)' ELSE handle.id END AS \"from\", "
               "CASE WHEN message.is_from_me = 1 THEN handle.id ELSE '(this device)' END AS \"to\", "
               "message.text AS body, "
               "CASE WHEN message.date > 100000000000 THEN message.date / 1000000000 ELSE message.date END AS sent, "
               "CASE WHEN message.is_from_me = 1 THEN 'sent' ELSE 'received' END AS direction, "
               "message.service AS service, message.is_read AS read "
               "FROM message LEFT JOIN handle ON handle.ROWID = message.handle_id ORDER BY message.date, message.ROWID ",
        .name = "body",
        .time = "sent",
        .event = "message sent",
        .clock = FV_CLOCK_MAC,
    },
};

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "ios-sms",
        .main_category = "Communication",
        .sub_category = "Messages",
        .artefact_type = "ios-sms",
        .description = "Text message or iMessage from the sms.db database of an iPhone or the chat.db "
                       "database of a Mac.",
        .version = "1",
        .view = "record",
    };
    return fv_db_module_main(argc, argv, &mod, queries, sizeof queries / sizeof queries[0]);
}
