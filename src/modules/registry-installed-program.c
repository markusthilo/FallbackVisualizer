#include "regf.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *const UNINSTALL_KEYS[] = {
    "Microsoft\\Windows\\CurrentVersion\\Uninstall",
    "Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
    "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
    "Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
};

static int decode(const fv_module *mod, const fv_record *rec, const fv_hive *h)
{
    size_t p;
    int hits = 0;

    for (p = 0; p < sizeof UNINSTALL_KEYS / sizeof UNINSTALL_KEYS[0]; p++) {
        uint32_t root = fv_hive_find(h, fv_hive_root(h), UNINSTALL_KEYS[p]);
        size_t count = 0;
        uint32_t *keys;
        size_t i;

        if (!root)
            continue;
        keys = fv_hive_subkeys(h, root, &count);
        for (i = 0; i < count; i++) {
            char *display = fv_hive_text(h, keys[i], "DisplayName");
            char *key_name;
            fv_attrs *attrs;
            fv_buf text;
            long long when;
            int has_when;

            if (!display)
                continue;
            attrs = fv_attrs_new();
            if (!attrs) {
                free(display);
                continue;
            }
            fv_buf_init(&text);
            key_name = fv_hive_key_name(h, keys[i]);
            fv_note(attrs, &text, "program", display);
            fv_reg_note(h, keys[i], "DisplayVersion", attrs, &text, "version");
            fv_reg_note(h, keys[i], "Publisher", attrs, &text, "publisher");
            fv_reg_note(h, keys[i], "InstallDate", attrs, &text, "install_date");
            fv_reg_note(h, keys[i], "InstallLocation", attrs, &text, "install_location");
            fv_reg_note(h, keys[i], "InstallSource", attrs, &text, "install_source");
            fv_reg_note(h, keys[i], "UninstallString", attrs, &text, "uninstall_command");
            fv_reg_note(h, keys[i], "URLInfoAbout", attrs, &text, "url");
            fv_note(attrs, &text, "key", key_name);
            fv_attrs_bool(attrs, "wow64", strstr(UNINSTALL_KEYS[p], "Wow6432Node") != NULL);
            has_when = fv_hive_key_time(h, keys[i], &when);
            if (has_when) {
                fv_attrs_str(attrs, "event", "program installed or updated");
                fv_note_time(attrs, &text, "key_written", when);
            }
            fv_emit_entry(mod, rec, attrs, &text, display, has_when ? &when : NULL);
            hits++;
            free(display);
            free(key_name);
            fv_buf_free(&text);
            fv_attrs_free(attrs);
        }
        free(keys);
    }
    return hits;
}

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "registry-installed-program",
        .main_category = "Operating System",
        .sub_category = "Installed Programs",
        .artefact_type = "registry-installed-program",
        .description = "Program listed under the Uninstall keys of the SOFTWARE or NTUSER hive: name, version, "
                       "publisher, install location and when its key was last written.",
        .version = "1",
    };
    return fv_hive_module_main(argc, argv, &mod, decode);
}
