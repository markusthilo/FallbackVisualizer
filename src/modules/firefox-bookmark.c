#include "sql.h"

static const fv_db_query queries[] = {
    {
        .tables = "moz_places moz_bookmarks",
        .sql = "SELECT moz_bookmarks.title AS title, moz_places.url AS url, "
               "(SELECT f.title FROM moz_bookmarks f WHERE f.id = moz_bookmarks.parent) AS folder, "
               "moz_bookmarks.dateAdded AS added, moz_bookmarks.lastModified AS modified, moz_places.visit_count AS visit_count "
               "FROM moz_bookmarks JOIN moz_places ON moz_places.id = moz_bookmarks.fk "
               "WHERE moz_bookmarks.type = 1 ORDER BY moz_bookmarks.dateAdded, moz_bookmarks.id ",
        .name = "title url",
        .time = "added",
        .times = "modified",
        .event = "bookmark added",
        .clock = FV_CLOCK_UNIX_US,
    },
};

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "firefox-bookmark",
        .main_category = "Internet",
        .sub_category = "Browser Bookmarks",
        .artefact_type = "firefox-bookmark",
        .description = "Bookmark kept in the places.sqlite database of Firefox or another Gecko browser.",
        .version = "1",
        .view = "record",
    };
    return fv_db_module_main(argc, argv, &mod, queries, sizeof queries / sizeof queries[0]);
}
