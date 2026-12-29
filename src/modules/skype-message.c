#include "sql.h"

static const fv_db_query queries[] = {
    {
        .tables = "Messages",
        .columns = "Messages.author Messages.body_xml Messages.chatname",
        .sql = "SELECT author AS \"from\", CASE WHEN dialog_partner IS NOT NULL AND dialog_partner <> author THEN dialog_partner "
               "ELSE (SELECT group_concat(p.identity, ', ') FROM Participants p WHERE p.convo_id = Messages.convo_id "
               "AND p.identity <> Messages.author) END AS \"to\", "
               "from_dispname AS sender_name, body_xml AS body, timestamp AS sent, chatname AS chat, "
               "edited_by AS edited_by, edited_timestamp AS edited, type AS message_type "
               "FROM Messages ORDER BY timestamp, id ",
        .name = "body chat",
        .time = "sent",
        .times = "edited",
        .event = "message sent",
        .clock = FV_CLOCK_UNIX,
    },
};

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "skype-message",
        .main_category = "Communication",
        .sub_category = "Chats",
        .artefact_type = "skype-message",
        .description = "Chat message from the main.db database of the Skype desktop client.",
        .version = "1",
        .view = "record",
    };
    return fv_db_module_main(argc, argv, &mod, queries, sizeof queries / sizeof queries[0]);
}
