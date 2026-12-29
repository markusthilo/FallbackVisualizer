#include "sql.h"

static const fv_db_query queries[] = {
    {
        .tables = "moz_downloads",
        .sql = "SELECT name AS file_name, source AS url, target AS target_path, startTime AS started, endTime AS ended, "
               "currBytes AS received_bytes, maxBytes AS total_bytes, referrer AS referrer, mimeType AS mime_type, "
               "CASE state WHEN 0 THEN 'in progress' WHEN 1 THEN 'complete' WHEN 2 THEN 'failed' WHEN 3 THEN 'cancelled' "
               "WHEN 4 THEN 'paused' END AS state "
               "FROM moz_downloads ORDER BY startTime, id ",
        .name = "file_name target_path url",
        .time = "started",
        .times = "ended",
        .event = "download started",
        .clock = FV_CLOCK_UNIX_US,
    },
    {
        .tables = "moz_places moz_annos moz_anno_attributes",
        .sql = "SELECT moz_places.url AS url, moz_annos.content AS target_path, moz_annos.dateAdded AS started, "
               "(SELECT m.content FROM moz_annos m JOIN moz_anno_attributes ma ON ma.id = m.anno_attribute_id "
               "WHERE m.place_id = moz_annos.place_id AND ma.name = 'downloads/metaData') AS details "
               "FROM moz_annos JOIN moz_anno_attributes ON moz_anno_attributes.id = moz_annos.anno_attribute_id "
               "JOIN moz_places ON moz_places.id = moz_annos.place_id "
               "WHERE moz_anno_attributes.name = 'downloads/destinationFileURI' ORDER BY moz_annos.dateAdded ",
        .name = "target_path url",
        .time = "started",
        .event = "download started",
        .clock = FV_CLOCK_UNIX_US,
    },
};

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "firefox-download",
        .main_category = "Internet",
        .sub_category = "Browser Downloads",
        .artefact_type = "firefox-download",
        .description = "File download recorded by Firefox, in downloads.sqlite or as annotations in "
                       "places.sqlite.",
        .version = "1",
        .view = "record",
    };
    return fv_db_module_main(argc, argv, &mod, queries, sizeof queries / sizeof queries[0]);
}
