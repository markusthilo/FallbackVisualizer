#include "sql.h"

static const fv_db_query queries[] = {
    {
        .tables = "keyword_search_terms urls",
        .sql = "SELECT keyword_search_terms.term AS term, urls.url AS url, urls.title AS title, "
               "urls.last_visit_time AS visited, urls.visit_count AS visit_count "
               "FROM keyword_search_terms JOIN urls ON urls.id = keyword_search_terms.url_id "
               "ORDER BY urls.last_visit_time, urls.id ",
        .name = "term",
        .time = "visited",
        .event = "search made",
        .clock = FV_CLOCK_WEBKIT,
    },
};

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "chromium-search",
        .main_category = "Internet",
        .sub_category = "Browser Searches",
        .artefact_type = "chromium-search",
        .description = "Search term typed into the address bar or a search engine, kept in the History "
                       "database of a Chromium browser.",
        .version = "1",
        .view = "record",
    };
    return fv_db_module_main(argc, argv, &mod, queries, sizeof queries / sizeof queries[0]);
}
