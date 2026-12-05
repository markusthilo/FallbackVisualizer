#include "fv.h"

#include <stdlib.h>
#include <string.h>

static const char *role_of(const char *name)
{
    static const struct {
        const char *name;
        const char *role;
    } table[] = {
        {"$MFT", "Master File Table"},
        {"$MFTMirr", "MFT mirror"},
        {"$LogFile", "NTFS log file"},
        {"$Volume", "volume information"},
        {"$AttrDef", "attribute definitions"},
        {"$Bitmap", "cluster bitmap"},
        {"$Boot", "boot sector"},
        {"$BadClus", "bad cluster list"},
        {"$Secure", "security descriptors"},
        {"$UpCase", "upcase table"},
        {"$Extend", "extension index"},
        {"$ObjId", "object identifiers"},
        {"$Quota", "quota index"},
        {"$Reparse", "reparse points"},
    };
    size_t i;

    if (!name)
        return "NTFS system file";
    for (i = 0; i < sizeof table / sizeof table[0]; i++) {
        if (strcmp(name, table[i].name) == 0)
            return table[i].role;
    }
    return "NTFS system file";
}

static void mft_stats(const fv_record *rec, fv_attrs *attrs)
{
    size_t n = 0;
    size_t stride = 1024;
    size_t off;
    long long records = 0;
    long long in_use = 0;
    unsigned char *buf;

    if (!rec->has_size || rec->size < 1024 || rec->size > 64LL * 1024 * 1024)
        return;
    buf = fv_read_content(rec, (size_t)rec->size, &n);
    if (!buf || n < 1024)
        goto done;
    if (memcmp(buf, "FILE", 4) != 0 && memcmp(buf, "BAAD", 4) != 0)
        goto done;
    if (n >= 2048 && memcmp(buf + 1024, "FILE", 4) != 0 && memcmp(buf + 1024, "BAAD", 4) != 0 && n >= 8192 &&
        (memcmp(buf + 4096, "FILE", 4) == 0 || memcmp(buf + 4096, "BAAD", 4) == 0))
        stride = 4096;
    for (off = 0; off + 24 <= n; off += stride) {
        unsigned flags;
        if (memcmp(buf + off, "FILE", 4) != 0 && memcmp(buf + off, "BAAD", 4) != 0)
            continue;
        records++;
        flags = (unsigned)buf[off + 22] | ((unsigned)buf[off + 23] << 8);
        if (flags & 0x1u)
            in_use++;
    }
    if (records > 0) {
        fv_attrs_i64(attrs, "mft_records", records);
        fv_attrs_i64(attrs, "mft_in_use", in_use);
        fv_attrs_i64(attrs, "mft_record_bytes", (long long)stride);
    }
done:
    free(buf);
}

static int accept(const fv_record *rec)
{
    if (!rec->fstype || strcmp(rec->fstype, "ntfs") != 0)
        return 0;
    if (!rec->type || strcmp(rec->type, "file") != 0)
        return 0;
    if (!rec->name || rec->name[0] != '$')
        return 0;
    return 1;
}

static void enrich(const fv_record *rec, fv_attrs *attrs)
{
    fv_attrs_str(attrs, "role", role_of(rec->name));
    if (rec->name && strcmp(rec->name, "$MFT") == 0)
        mft_stats(rec, attrs);
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "ntfs-system-file",
        .main_category = "Operating System",
        .sub_category = "NTFS",
        .artefact_type = "ntfs-system-file",
        .description = "NTFS metadata file whose name begins with $, such as $MFT, $LogFile, or $Bitmap.",
        .version = "1",
        .accept = accept,
        .enrich = enrich,
    };
    return fv_module_main(argc, argv, &mod);
}
