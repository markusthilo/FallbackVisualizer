#include "regf.h"

#include "lnk.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int decode(const fv_module *mod, const fv_record *rec, const fv_hive *h)
{
    uint32_t key = fv_hive_find(h, fv_hive_root(h), "MountedDevices");
    size_t values = fv_hive_value_count(h, key);
    size_t i;
    int hits = 0;
    long long when;
    int has_when = key && fv_hive_key_time(h, key, &when);

    for (i = 0; i < values; i++) {
        fv_reg_value v;
        fv_attrs *attrs;
        fv_buf text;

        if (fv_hive_value_at(h, key, i, &v) != 0)
            continue;
        attrs = fv_attrs_new();
        if (!attrs) {
            fv_reg_value_free(&v);
            continue;
        }
        fv_buf_init(&text);
        fv_note(attrs, &text, "mount_point", v.name);
        if (v.len == 12) {
            /* A disk with an MBR: its signature and the byte offset of the partition. */
            char sig[16];
            snprintf(sig, sizeof sig, "%08X", (unsigned)fv_le32(v.data));
            fv_note(attrs, &text, "layout", "MBR");
            fv_note(attrs, &text, "disk_signature", sig);
            fv_note_i64(attrs, &text, "partition_offset", (long long)fv_le64(v.data + 4));
        } else if (v.len == 24 && memcmp(v.data, "DMIO:ID:", 8) == 0) {
            char guid[40];
            fv_guid_text(v.data + 8, guid);
            fv_note(attrs, &text, "layout", "GPT");
            fv_note(attrs, &text, "partition_guid", guid);
        } else if (v.len >= 8) {
            /* Removable media: the device interface path as UTF-16. */
            char *path = fv_utf16le_dup(v.data, v.len & ~(size_t)1);
            fv_note(attrs, &text, "layout", "device path");
            fv_note(attrs, &text, "device_path", path);
            free(path);
        }
        if (has_when)
            fv_note_time(attrs, &text, "key_written", when);
        fv_emit_entry(mod, rec, attrs, &text, v.name, NULL);
        hits++;
        fv_buf_free(&text);
        fv_attrs_free(attrs);
        fv_reg_value_free(&v);
    }
    return hits;
}

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "registry-mounted-device",
        .main_category = "Operating System",
        .sub_category = "Attached Devices",
        .artefact_type = "registry-mounted-device",
        .description = "Drive letter or volume mount point from the MountedDevices key of the SYSTEM hive, "
                       "with the disk signature, partition or device path behind it.",
        .version = "1",
    };
    return fv_hive_module_main(argc, argv, &mod, decode);
}
