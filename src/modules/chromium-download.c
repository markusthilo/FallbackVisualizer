#include "sql.h"

static const fv_db_query queries[] = {
    {
        .tables = "downloads downloads_url_chains",
        .columns = "downloads.target_path",
        .sql = "SELECT downloads.target_path AS target_path, "
               "(SELECT c.url FROM downloads_url_chains c WHERE c.id = downloads.id ORDER BY c.chain_index DESC LIMIT 1) AS url, "
               "downloads.start_time AS started, downloads.end_time AS ended, "
               "downloads.received_bytes AS received_bytes, downloads.total_bytes AS total_bytes, CASE downloads.state WHEN 0 THEN 'in progress' WHEN 1 THEN 'complete' WHEN 2 THEN 'cancelled' WHEN 3 THEN 'interrupted' WHEN 4 THEN 'interrupted' END AS state, "
               "downloads.referrer AS referrer, downloads.tab_url AS tab_url, downloads.mime_type AS mime_type, "
               "downloads.opened AS opened, downloads.danger_type AS danger_type "
               "FROM downloads ORDER BY downloads.start_time, downloads.id ",
        .name = "target_path url",
        .time = "started",
        .times = "ended",
        .event = "download started",
        .clock = FV_CLOCK_WEBKIT,
    },
    {
        .tables = "downloads",
        .columns = "downloads.full_path downloads.url",
        .sql = "SELECT downloads.full_path AS target_path, downloads.url AS url, downloads.start_time AS started, "
               "downloads.received_bytes AS received_bytes, downloads.total_bytes AS total_bytes, CASE downloads.state WHEN 0 THEN 'in progress' WHEN 1 THEN 'complete' WHEN 2 THEN 'cancelled' WHEN 3 THEN 'interrupted' WHEN 4 THEN 'interrupted' END AS state "
               "FROM downloads ORDER BY downloads.start_time, downloads.id ",
        .name = "target_path url",
        .time = "started",
        .event = "download started",
        .clock = FV_CLOCK_UNIX,
    },
};

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "chromium-download",
        .main_category = "Internet",
        .sub_category = "Browser Downloads",
        .artefact_type = "chromium-download",
        .description = "File download recorded in the History database of a Chromium browser, with its source "
                       "address and target path.",
        .version = "1",
        .view = "record",
    };
    return fv_db_module_main(argc, argv, &mod, queries, sizeof queries / sizeof queries[0]);
}
