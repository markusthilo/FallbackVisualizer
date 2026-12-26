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

static int ext_eq(const char *ext, const char *want)
{
    size_t i;

    if (!ext || !want)
        return 0;
    for (i = 0; ext[i] && want[i]; i++) {
        if (tolower((unsigned char)ext[i]) != tolower((unsigned char)want[i]))
            return 0;
    }
    return ext[i] == '\0' && want[i] == '\0';
}

static const char *kind_for(const char *ext)
{
    static const char *docs[] = {"pdf", "doc", "docx", "odt", "rtf", "xls", "xlsx", "ppt", "pptx", "csv", NULL};
    static const char *archives[] = {"zip", "rar", "7z", "tar", "gz", "tgz", "bz2", "xz", NULL};
    static const char *execs[] = {"exe", "dll", "sys", "msi", "bat", "cmd", "ps1", "sh", "so", "elf", NULL};
    static const char *keys[] = {"pem", "key", "p12", "pfx", "kdbx", "ovpn", NULL};
    static const char *mail[] = {"eml", "msg", "pst", "ost", "mbox", NULL};
    size_t i;

    if (!ext)
        return NULL;
    for (i = 0; docs[i]; i++)
        if (ext_eq(ext, docs[i]))
            return "document";
    for (i = 0; archives[i]; i++)
        if (ext_eq(ext, archives[i]))
            return "archive";
    for (i = 0; execs[i]; i++)
        if (ext_eq(ext, execs[i]))
            return "program";
    for (i = 0; keys[i]; i++)
        if (ext_eq(ext, keys[i]))
            return "credential";
    for (i = 0; mail[i]; i++)
        if (ext_eq(ext, mail[i]))
            return "mail";
    return NULL;
}

static int accept(const fv_record *rec)
{
    if (!rec->type || strcmp(rec->type, "file") != 0)
        return 0;
    return kind_for(file_ext(rec->name)) != NULL;
}

static void enrich(const fv_record *rec, fv_attrs *attrs)
{
    const char *ext = file_ext(rec->name);
    const char *kind = kind_for(ext);

    if (ext)
        fv_attrs_str(attrs, "extension", ext);
    if (kind)
        fv_attrs_str(attrs, "interest", kind);
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "interesting-file",
        .main_category = "Analysis",
        .sub_category = "Interesting",
        .artefact_type = "interesting-file",
        .description = "File whose name matches a document, archive, program, credential, or mailbox set.",
        .version = "1",
        .accept = accept,
        .enrich = enrich,
    };
    return fv_module_main(argc, argv, &mod);
}
