#include "sql.h"

static const fv_db_query queries[] = {
    {
        .tables = "Transfers",
        .columns = "Transfers.partner_handle Transfers.filepath",
        .sql = "SELECT CASE WHEN type = 1 THEN partner_handle ELSE '(this device)' END AS \"from\", "
               "CASE WHEN type = 1 THEN '(this device)' ELSE partner_handle END AS \"to\", "
               "filename AS file_name, filepath AS path, filesize AS bytes, bytestransferred AS transferred_bytes, "
               "starttime AS started, finishtime AS ended, partner_dispname AS partner_name, "
               "CASE type WHEN 1 THEN 'received' WHEN 2 THEN 'sent' END AS direction "
               "FROM Transfers ORDER BY starttime, id ",
        .name = "file_name path",
        .time = "started",
        .times = "ended",
        .event = "transfer started",
        .clock = FV_CLOCK_UNIX,
    },
};

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "skype-transfer",
        .main_category = "Communication",
        .sub_category = "File Transfers",
        .artefact_type = "skype-transfer",
        .description = "File sent or received through Skype, from the main.db database of the desktop client.",
        .version = "1",
        .view = "record",
    };
    return fv_db_module_main(argc, argv, &mod, queries, sizeof queries / sizeof queries[0]);
}
