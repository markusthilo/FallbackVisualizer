#include "sql.h"

static const fv_db_query queries[] = {
    {
        .tables = "cookies",
        .columns = "cookies.host_key cookies.is_secure",
        .sql = "SELECT host_key AS host, name AS cookie, value AS value, path AS path, creation_utc AS created, "
               "last_access_utc AS accessed, expires_utc AS expires, is_secure AS secure, is_httponly AS http_only, "
               "length(encrypted_value) AS encrypted_bytes, 'chromium' AS browser "
               "FROM cookies ORDER BY creation_utc ",
        .name = "host",
        .time = "created",
        .times = "accessed expires",
        .event = "cookie set",
        .clock = FV_CLOCK_WEBKIT,
    },
    {
        .tables = "cookies",
        .columns = "cookies.host_key cookies.secure",
        .sql = "SELECT host_key AS host, name AS cookie, value AS value, path AS path, creation_utc AS created, "
               "last_access_utc AS accessed, expires_utc AS expires, secure AS secure, httponly AS http_only, "
               "'chromium' AS browser "
               "FROM cookies ORDER BY creation_utc ",
        .name = "host",
        .time = "created",
        .times = "accessed expires",
        .event = "cookie set",
        .clock = FV_CLOCK_WEBKIT,
    },
    {
        .tables = "moz_cookies",
        .columns = "moz_cookies.creationTime",
        .sql = "SELECT host AS host, name AS cookie, value AS value, path AS path, creationTime AS created, "
               "lastAccessed AS accessed, expiry AS expires, isSecure AS secure, isHttpOnly AS http_only, 'firefox' AS browser "
               "FROM moz_cookies ORDER BY creationTime, id ",
        .name = "host",
        .time = "created",
        .times = "accessed expires",
        .event = "cookie set",
        .clock = FV_CLOCK_UNIX_ANY,
    },
    {
        .tables = "moz_cookies",
        .sql = "SELECT host AS host, name AS cookie, value AS value, path AS path, lastAccessed AS accessed, expiry AS expires, "
               "isSecure AS secure, isHttpOnly AS http_only, 'firefox' AS browser "
               "FROM moz_cookies ORDER BY lastAccessed, id ",
        .name = "host",
        .time = "accessed",
        .times = "expires",
        .event = "cookie read",
        .clock = FV_CLOCK_UNIX_ANY,
    },
};

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "browser-cookie",
        .main_category = "Internet",
        .sub_category = "Browser Cookies",
        .artefact_type = "browser-cookie",
        .description = "Cookie stored by a Chromium or Gecko browser, with host, name and the times it was "
                       "set, read and expires.",
        .version = "1",
        .view = "record",
    };
    return fv_db_module_main(argc, argv, &mod, queries, sizeof queries / sizeof queries[0]);
}
