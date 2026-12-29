#include "fv.h"

#include <string.h>

static int ends_with(const char *s, const char *suffix)
{
    size_t n;
    size_t m;

    if (!s || !suffix)
        return 0;
    n = strlen(s);
    m = strlen(suffix);
    return n >= m && strcmp(s + n - m, suffix) == 0;
}

static int accept(const fv_record *rec)
{
    if (!rec->type || strcmp(rec->type, "file") != 0)
        return 0;
    if (rec->source_path && strstr(rec->source_path, "/.thumbnails/") != NULL)
        return 1;
    if (rec->name && strncmp(rec->name, "thumbcache", 10) == 0 && ends_with(rec->name, ".db"))
        return 1;
    return 0;
}

static void enrich(const fv_record *rec, fv_attrs *attrs)
{
    if (rec->source_path && strstr(rec->source_path, "/.thumbnails/") != NULL)
        fv_attrs_str(attrs, "cache", "android-thumbnails");
    else
        fv_attrs_str(attrs, "cache", "windows-thumbcache");
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "thumbnail-cache",
        .main_category = "Multimedia",
        .sub_category = "Cache",
        .artefact_type = "thumbnail-cache",
        .description = "File kept in an Android .thumbnails directory or a Windows thumbcache database.",
        .version = "1",
        .view = "image",
        .accept = accept,
        .enrich = enrich,
    };
    return fv_module_main(argc, argv, &mod);
}
