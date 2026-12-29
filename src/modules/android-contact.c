#include "sql.h"

static const fv_db_query queries[] = {
    {
        .tables = "raw_contacts data mimetypes",
        .sql = "SELECT raw_contacts.display_name AS contact, data.data1 AS value, "
               "CASE mimetypes.mimetype WHEN 'vnd.android.cursor.item/phone_v2' THEN 'telephone' "
               "WHEN 'vnd.android.cursor.item/email_v2' THEN 'e-mail' END AS kind, "
               "raw_contacts.account_name AS account, raw_contacts.times_contacted AS times_contacted, "
               "raw_contacts.last_time_contacted AS last_contacted "
               "FROM data JOIN raw_contacts ON raw_contacts._id = data.raw_contact_id "
               "JOIN mimetypes ON mimetypes._id = data.mimetype_id "
               "WHERE mimetypes.mimetype IN ('vnd.android.cursor.item/phone_v2', 'vnd.android.cursor.item/email_v2') "
               "AND raw_contacts.deleted = 0 ORDER BY raw_contacts.display_name, data._id ",
        .name = "contact value",
        .time = "last_contacted",
        .event = "contact last used",
        .clock = FV_CLOCK_UNIX_MS,
    },
};

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "android-contact",
        .main_category = "Communication",
        .sub_category = "Contacts",
        .artefact_type = "android-contact",
        .description = "Telephone number or e-mail address of a contact in the contacts2.db database of an "
                       "Android telephone.",
        .version = "1",
        .view = "record",
    };
    return fv_db_module_main(argc, argv, &mod, queries, sizeof queries / sizeof queries[0]);
}
