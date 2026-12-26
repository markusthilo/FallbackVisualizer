#include "fv.h"

#include <ctype.h>
#include <string.h>

static const char *file_ext(const char *name)
{
    const char *dot;
    const char *slash;

    if (!name || !name[0])
        return NULL;
    slash = strrchr(name, '/');
    if (slash)
        name = slash + 1;
    dot = strrchr(name, '.');
    if (!dot || dot == name || !dot[1])
        return NULL;
    return dot + 1;
}

static int ext_in(const char *ext, const char *a, const char *b, const char *c)
{
    size_t i;
    const char *opts[3];
    int n = 0;

    if (!ext)
        return 0;
    opts[n++] = a;
    if (b)
        opts[n++] = b;
    if (c)
        opts[n++] = c;
    for (i = 0; i < (size_t)n; i++) {
        size_t j;
        for (j = 0; ext[j] && opts[i][j]; j++) {
            if (tolower((unsigned char)ext[j]) != tolower((unsigned char)opts[i][j]))
                break;
        }
        if (ext[j] == '\0' && opts[i][j] == '\0')
            return 1;
    }
    return 0;
}

static const char *detected(const fv_record *rec)
{
    if (fv_is_jpeg(rec))
        return "jpeg";
    if (fv_is_png(rec))
        return "png";
    if (fv_is_mpeg_audio(rec))
        return "mpeg-audio";
    return NULL;
}

static int matches(const char *kind, const char *ext)
{
    if (!kind || !ext)
        return 1;
    if (strcmp(kind, "jpeg") == 0)
        return ext_in(ext, "jpg", "jpeg", "jpe");
    if (strcmp(kind, "png") == 0)
        return ext_in(ext, "png", NULL, NULL);
    if (strcmp(kind, "mpeg-audio") == 0)
        return ext_in(ext, "mp3", "mp2", NULL);
    return 1;
}

static int accept(const fv_record *rec)
{
    const char *ext;
    const char *kind;

    if (!rec->type || strcmp(rec->type, "file") != 0)
        return 0;
    ext = file_ext(rec->name);
    kind = detected(rec);
    if (!ext || !kind)
        return 0;
    return !matches(kind, ext);
}

static void enrich(const fv_record *rec, fv_attrs *attrs)
{
    const char *ext = file_ext(rec->name);
    const char *kind = detected(rec);

    if (ext)
        fv_attrs_str(attrs, "extension", ext);
    if (kind)
        fv_attrs_str(attrs, "detected", kind);
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "extension-mismatch",
        .main_category = "Analysis",
        .sub_category = "Interesting",
        .artefact_type = "extension-mismatch",
        .description = "File whose extension does not match the JPEG, PNG, or MPEG signature in its leading bytes.",
        .version = "1",
        .accept = accept,
        .enrich = enrich,
    };
    return fv_module_main(argc, argv, &mod);
}
