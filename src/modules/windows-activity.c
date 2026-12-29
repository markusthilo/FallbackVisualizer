#include "sql.h"

static const fv_db_query queries[] = {
    {
        .tables = "Activity",
        .columns = "Activity.AppId Activity.StartTime",
        .sql = "SELECT AppId AS application, AppActivityId AS activity, "
               "CASE ActivityType WHEN 5 THEN 'opened' WHEN 6 THEN 'in focus' WHEN 10 THEN 'clipboard' WHEN 16 THEN 'copy or paste' "
               "ELSE CAST(ActivityType AS TEXT) END AS kind, "
               "StartTime AS started, EndTime AS ended, LastModifiedTime AS modified, ExpirationTime AS expires, "
               "CAST(Payload AS TEXT) AS payload, PlatformDeviceId AS device, \"Group\" AS activity_group "
               "FROM Activity ORDER BY StartTime ",
        .name = "activity application",
        .time = "started",
        .times = "ended modified expires",
        .event = "activity started",
        .clock = FV_CLOCK_UNIX,
    },
};

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "windows-activity",
        .main_category = "Operating System",
        .sub_category = "Windows Timeline",
        .artefact_type = "windows-activity",
        .description = "Program or document activity from the ActivitiesCache.db timeline database of Windows "
                       "10 and 11.",
        .version = "1",
        .view = "record",
    };
    return fv_db_module_main(argc, argv, &mod, queries, sizeof queries / sizeof queries[0]);
}
