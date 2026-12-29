#include "sql.h"

static const fv_db_query queries[] = {
    {
        .tables = "message chat jid",
        .columns = "message.chat_row_id message.text_data",
        .sql = "SELECT CASE WHEN message.from_me = 1 THEN '(this device)' "
               "ELSE coalesce((SELECT s.raw_string FROM jid s WHERE s._id = message.sender_jid_row_id), jid.raw_string) END AS \"from\", "
               "CASE WHEN message.from_me = 1 THEN jid.raw_string ELSE '(this device)' END AS \"to\", "
               "jid.raw_string AS chat, message.text_data AS body, message.timestamp AS sent, "
               "CASE WHEN message.from_me = 1 THEN 'sent' ELSE 'received' END AS direction, message.message_type AS message_type "
               "FROM message JOIN chat ON chat._id = message.chat_row_id JOIN jid ON jid._id = chat.jid_row_id "
               "ORDER BY message.timestamp, message._id ",
        .name = "body chat",
        .time = "sent",
        .event = "message sent",
        .clock = FV_CLOCK_UNIX_MS,
    },
    {
        .tables = "messages",
        .columns = "messages.key_remote_jid messages.key_from_me messages.data",
        .sql = "SELECT CASE WHEN key_from_me = 1 THEN '(this device)' ELSE coalesce(nullif(remote_resource, ''), key_remote_jid) END AS \"from\", "
               "CASE WHEN key_from_me = 1 THEN key_remote_jid ELSE '(this device)' END AS \"to\", "
               "key_remote_jid AS chat, data AS body, timestamp AS sent, "
               "CASE WHEN key_from_me = 1 THEN 'sent' ELSE 'received' END AS direction, "
               "media_name AS media_name, media_mime_type AS media_type, media_size AS media_bytes, "
               "nullif(latitude, 0) AS latitude, nullif(longitude, 0) AS longitude "
               "FROM messages WHERE key_remote_jid <> '-1' ORDER BY timestamp, _id ",
        .name = "body media_name chat",
        .time = "sent",
        .event = "message sent",
        .clock = FV_CLOCK_UNIX_MS,
    },
    {
        .tables = "ZWAMESSAGE",
        .sql = "SELECT CASE WHEN ZISFROMME = 1 THEN '(this device)' ELSE ZFROMJID END AS \"from\", "
               "CASE WHEN ZISFROMME = 1 THEN ZTOJID ELSE '(this device)' END AS \"to\", "
               "coalesce(ZFROMJID, ZTOJID) AS chat, ZTEXT AS body, ZMESSAGEDATE AS sent, "
               "CASE WHEN ZISFROMME = 1 THEN 'sent' ELSE 'received' END AS direction, ZPUSHNAME AS sender_name "
               "FROM ZWAMESSAGE ORDER BY ZMESSAGEDATE, Z_PK ",
        .name = "body chat",
        .time = "sent",
        .event = "message sent",
        .clock = FV_CLOCK_MAC,
    },
};

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "whatsapp-message",
        .main_category = "Communication",
        .sub_category = "Chats",
        .artefact_type = "whatsapp-message",
        .description = "WhatsApp message from msgstore.db on Android or ChatStorage.sqlite on an iPhone.",
        .version = "1",
        .view = "record",
    };
    return fv_db_module_main(argc, argv, &mod, queries, sizeof queries / sizeof queries[0]);
}
