#include "sql.h"

static const fv_db_query queries[] = {
    {
        .tables = "moz_places moz_historyvisits",
        .sql = "SELECT moz_places.url AS url, moz_places.title AS title, moz_historyvisits.visit_date AS visited, "
               "CASE moz_historyvisits.visit_type WHEN 1 THEN 'link' WHEN 2 THEN 'typed' WHEN 3 THEN 'bookmark' "
               "WHEN 4 THEN 'embed' WHEN 5 THEN 'permanent redirect' WHEN 6 THEN 'temporary redirect' WHEN 7 THEN 'download' "
               "WHEN 8 THEN 'framed link' WHEN 9 THEN 'reload' END AS transition, "
               "(SELECT p2.url FROM moz_historyvisits v2 JOIN moz_places p2 ON p2.id = v2.place_id "
               "WHERE v2.id = moz_historyvisits.from_visit) AS referrer, "
               "moz_places.visit_count AS visit_count, moz_places.typed AS typed, moz_places.hidden AS hidden "
               "FROM moz_historyvisits JOIN moz_places ON moz_places.id = moz_historyvisits.place_id "
               "ORDER BY moz_historyvisits.visit_date, moz_historyvisits.id ",
        .name = "title url",
        .time = "visited",
        .event = "page visited",
        .clock = FV_CLOCK_UNIX_US,
    },
};

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "firefox-history",
        .main_category = "Internet",
        .sub_category = "Browser History",
        .artefact_type = "firefox-history",
        .description = "Page visit recorded in the places.sqlite database of Firefox or another Gecko browser.",
        .version = "1",
        .view = "record",
    };
    return fv_db_module_main(argc, argv, &mod, queries, sizeof queries / sizeof queries[0]);
}
