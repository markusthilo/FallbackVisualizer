#include "regf.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int software(const fv_module *mod, const fv_record *rec, const fv_hive *h)
{
    uint32_t key = fv_hive_find(h, fv_hive_root(h), "Microsoft\\Windows NT\\CurrentVersion");
    fv_attrs *attrs;
    fv_buf text;
    char *product;
    uint64_t installed = 0;
    long long when = 0;
    int has_when = 0;

    if (!key)
        return 0;
    product = fv_hive_text(h, key, "ProductName");
    if (!product)
        return 0;
    attrs = fv_attrs_new();
    if (!attrs) {
        free(product);
        return 0;
    }
    fv_buf_init(&text);
    fv_note(attrs, &text, "product", product);
    fv_reg_note(h, key, "DisplayVersion", attrs, &text, "display_version");
    fv_reg_note(h, key, "ReleaseId", attrs, &text, "release");
    fv_reg_note(h, key, "CurrentVersion", attrs, &text, "version");
    fv_reg_note(h, key, "CurrentBuildNumber", attrs, &text, "build");
    fv_reg_note(h, key, "UBR", attrs, &text, "update_revision");
    fv_reg_note(h, key, "EditionID", attrs, &text, "edition");
    fv_reg_note(h, key, "CSDVersion", attrs, &text, "service_pack");
    fv_reg_note(h, key, "RegisteredOwner", attrs, &text, "registered_owner");
    fv_reg_note(h, key, "RegisteredOrganization", attrs, &text, "registered_organization");
    fv_reg_note(h, key, "ProductId", attrs, &text, "product_id");
    fv_reg_note(h, key, "SystemRoot", attrs, &text, "system_root");
    fv_reg_note(h, key, "PathName", attrs, &text, "path_name");
    if (fv_hive_u64(h, key, "InstallDate", &installed) && installed > 0 && installed < 8000000000ull) {
        when = (long long)installed;
        has_when = 1;
        fv_attrs_str(attrs, "event", "system installed");
        fv_note_time(attrs, &text, "installed", when);
    }
    fv_emit_entry(mod, rec, attrs, &text, product, has_when ? &when : NULL);
    fv_buf_free(&text);
    fv_attrs_free(attrs);
    free(product);
    return 1;
}

static int system_hive(const fv_module *mod, const fv_record *rec, const fv_hive *h)
{
    uint32_t set = fv_hive_control_set(h);
    uint32_t name_key = fv_hive_find(h, set, "Control\\ComputerName\\ComputerName");
    uint32_t zone = fv_hive_find(h, set, "Control\\TimeZoneInformation");
    uint32_t windows = fv_hive_find(h, set, "Control\\Windows");
    uint32_t tcpip = fv_hive_find(h, set, "Services\\Tcpip\\Parameters");
    fv_attrs *attrs;
    fv_buf text;
    char *computer;
    char *set_name;
    uint64_t bias = 0;
    long long when = 0;
    int has_when = 0;

    if (!set)
        return 0;
    attrs = fv_attrs_new();
    if (!attrs)
        return 0;
    fv_buf_init(&text);
    computer = fv_hive_text(h, name_key, "ComputerName");
    set_name = fv_hive_key_name(h, set);
    fv_note(attrs, &text, "computer_name", computer);
    fv_note(attrs, &text, "control_set", set_name);
    fv_reg_note(h, tcpip, "Hostname", attrs, &text, "host_name");
    fv_reg_note(h, tcpip, "Domain", attrs, &text, "domain");
    if (!fv_reg_note(h, zone, "TimeZoneKeyName", attrs, &text, "time_zone"))
        fv_reg_note(h, zone, "StandardName", attrs, &text, "time_zone");
    if (fv_hive_u64(h, zone, "ActiveTimeBias", &bias) || fv_hive_u64(h, zone, "Bias", &bias))
        fv_note_i64(attrs, &text, "utc_offset_minutes", -(long long)(int32_t)(uint32_t)bias);
    if (fv_reg_filetime(h, windows, "ShutdownTime", &when)) {
        has_when = 1;
        fv_attrs_str(attrs, "event", "system shut down");
        fv_note_time(attrs, &text, "last_shutdown", when);
    }
    fv_emit_entry(mod, rec, attrs, &text, computer ? computer : "SYSTEM", has_when ? &when : NULL);
    fv_buf_free(&text);
    fv_attrs_free(attrs);
    free(computer);
    free(set_name);
    return 1;
}

static int decode(const fv_module *mod, const fv_record *rec, const fv_hive *h)
{
    const char *kind = fv_hive_kind(h);

    if (strcmp(kind, "SOFTWARE") == 0)
        return software(mod, rec, h);
    if (strcmp(kind, "SYSTEM") == 0)
        return system_hive(mod, rec, h);
    return 0;
}

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "registry-os-info",
        .main_category = "Operating System",
        .sub_category = "System Information",
        .artefact_type = "registry-os-info",
        .description = "Windows installation read from the SOFTWARE and SYSTEM hives: product, build, owner, "
                       "install date, computer name, time zone and last shutdown.",
        .version = "1",
    };
    return fv_hive_module_main(argc, argv, &mod, decode);
}
