#include "sql.h"

static const fv_db_query queries[] = {
    {
        .tables = "history_items history_visits",
        .sql = "SELECT history_items.url AS url, history_visits.title AS title, history_visits.visit_time AS visited, "
               "history_items.visit_count AS visit_count, history_visits.load_successful AS loaded, "
               "history_visits.http_non_get AS http_non_get, "
               "(SELECT i2.url FROM history_visits v2 JOIN history_items i2 ON i2.id = v2.history_item "
               "WHERE v2.id = history_visits.redirect_source) AS referrer "
               "FROM history_visits JOIN history_items ON history_items.id = history_visits.history_item "
               "ORDER BY history_visits.visit_time, history_visits.id ",
        .name = "title url",
        .time = "visited",
        .event = "page visited",
        .clock = FV_CLOCK_MAC,
    },
};

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "safari-history",
        .main_category = "Internet",
        .sub_category = "Browser History",
        .artefact_type = "safari-history",
        .description = "Page visit recorded in the History.db database of Safari.",
        .version = "1",
        .view = "record",
    };
    return fv_db_module_main(argc, argv, &mod, queries, sizeof queries / sizeof queries[0]);
}
