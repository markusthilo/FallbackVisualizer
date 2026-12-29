#include "sql.h"

static const fv_db_query queries[] = {
    {
        .tables = "urls visits",
        .sql = "SELECT urls.url AS url, urls.title AS title, visits.visit_time AS visited, "
               "CASE visits.transition & 255 WHEN 0 THEN 'link' WHEN 1 THEN 'typed' WHEN 2 THEN 'bookmark' WHEN 3 THEN 'subframe' WHEN 4 THEN 'manual subframe' WHEN 5 THEN 'generated' WHEN 6 THEN 'start page' WHEN 7 THEN 'form submit' WHEN 8 THEN 'reload' WHEN 9 THEN 'keyword' WHEN 10 THEN 'keyword generated' END AS transition, "
               "(SELECT u2.url FROM visits v2 JOIN urls u2 ON u2.id = v2.url WHERE v2.id = visits.from_visit) AS referrer, "
               "urls.visit_count AS visit_count, urls.typed_count AS typed_count, urls.hidden AS hidden "
               "FROM visits JOIN urls ON urls.id = visits.url ORDER BY visits.visit_time, visits.id ",
        .name = "title url",
        .time = "visited",
        .event = "page visited",
        .clock = FV_CLOCK_WEBKIT,
    },
};

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "chromium-history",
        .main_category = "Internet",
        .sub_category = "Browser History",
        .artefact_type = "chromium-history",
        .description = "Page visit recorded in the History database of Chrome, Edge, Brave, Opera or another "
                       "Chromium browser.",
        .version = "1",
        .view = "record",
    };
    return fv_db_module_main(argc, argv, &mod, queries, sizeof queries / sizeof queries[0]);
}
