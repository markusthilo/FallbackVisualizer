#include "sql.h"

static const fv_db_query queries[] = {
    {
        .tables = "logins",
        .columns = "logins.origin_url logins.username_value",
        .sql = "SELECT origin_url AS url, username_value AS username, action_url AS action_url, signon_realm AS realm, "
               "date_created AS created, times_used AS times_used, blacklisted_by_user AS never_save, "
               "length(password_value) AS password_bytes "
               "FROM logins ORDER BY date_created ",
        .name = "username url",
        .time = "created",
        .event = "login saved",
        .clock = FV_CLOCK_WEBKIT,
    },
};

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "chromium-login",
        .main_category = "Internet",
        .sub_category = "Browser Logins",
        .artefact_type = "chromium-login",
        .description = "Saved login in the Login Data database of a Chromium browser: site, user name and "
                       "dates. The password stays encrypted.",
        .version = "1",
        .view = "record",
    };
    return fv_db_module_main(argc, argv, &mod, queries, sizeof queries / sizeof queries[0]);
}
