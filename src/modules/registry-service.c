#include "regf.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *start_name(uint64_t start)
{
    switch (start) {
    case 0:
        return "boot";
    case 1:
        return "system";
    case 2:
        return "automatic";
    case 3:
        return "manual";
    case 4:
        return "disabled";
    default:
        return "unknown";
    }
}

static const char *type_name(uint64_t type)
{
    if (type & 0x01)
        return "kernel driver";
    if (type & 0x02)
        return "file system driver";
    if (type & 0x10)
        return "own process";
    if (type & 0x20)
        return "shared process";
    return "other";
}

static int decode(const fv_module *mod, const fv_record *rec, const fv_hive *h)
{
    uint32_t set = fv_hive_control_set(h);
    uint32_t services = fv_hive_find(h, set, "Services");
    size_t count = 0;
    uint32_t *keys;
    size_t i;
    int hits = 0;

    if (!services)
        return 0;
    keys = fv_hive_subkeys(h, services, &count);
    for (i = 0; i < count; i++) {
        uint64_t start = 0;
        uint64_t type = 0;
        fv_attrs *attrs;
        fv_buf text;
        char *name;
        long long when;
        int has_when;

        /* A key that lacks a start mode or a type is a group of settings, not a service. */
        if (!fv_hive_u64(h, keys[i], "Start", &start) || !fv_hive_u64(h, keys[i], "Type", &type))
            continue;
        attrs = fv_attrs_new();
        if (!attrs)
            continue;
        fv_buf_init(&text);
        name = fv_hive_key_name(h, keys[i]);
        fv_note(attrs, &text, "service", name);
        fv_reg_note(h, keys[i], "DisplayName", attrs, &text, "display_name");
        fv_reg_note(h, keys[i], "ImagePath", attrs, &text, "image_path");
        fv_reg_note(h, fv_hive_find(h, keys[i], "Parameters"), "ServiceDll", attrs, &text, "service_dll");
        fv_note(attrs, &text, "start", start_name(start));
        fv_note(attrs, &text, "kind", type_name(type));
        fv_reg_note(h, keys[i], "ObjectName", attrs, &text, "account");
        fv_reg_note(h, keys[i], "Description", attrs, &text, "description");
        has_when = fv_hive_key_time(h, keys[i], &when);
        if (has_when) {
            fv_attrs_str(attrs, "event", "service key written");
            fv_note_time(attrs, &text, "key_written", when);
        }
        fv_emit_entry(mod, rec, attrs, &text, name, has_when ? &when : NULL);
        hits++;
        free(name);
        fv_buf_free(&text);
        fv_attrs_free(attrs);
    }
    free(keys);
    return hits;
}

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "registry-service",
        .main_category = "Operating System",
        .sub_category = "Services",
        .artefact_type = "registry-service",
        .description = "Windows service or driver from the SYSTEM hive: image path, service DLL, start mode, "
                       "the account it runs as and when its key was last written.",
        .version = "1",
    };
    return fv_hive_module_main(argc, argv, &mod, decode);
}
