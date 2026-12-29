#include "regf.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Keys whose values Windows runs at start or at login. Each is tried as it stands and under Software\. */
static const char *const RUN_KEYS[] = {
    "Microsoft\\Windows\\CurrentVersion\\Run",
    "Microsoft\\Windows\\CurrentVersion\\RunOnce",
    "Microsoft\\Windows\\CurrentVersion\\RunOnceEx",
    "Microsoft\\Windows\\CurrentVersion\\RunServices",
    "Microsoft\\Windows\\CurrentVersion\\RunServicesOnce",
    "Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run",
    "Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
    "Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
    "Microsoft\\Windows NT\\CurrentVersion\\Windows\\Run",
    "Microsoft\\Windows NT\\CurrentVersion\\Windows\\Load",
};

/* Single values that name a program to start. */
static const struct {
    const char *key;
    const char *value;
} RUN_VALUES[] = {
    {"Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "Shell"},
    {"Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "Userinit"},
    {"Microsoft\\Windows NT\\CurrentVersion\\Windows", "AppInit_DLLs"},
    {"Microsoft\\Windows NT\\CurrentVersion\\Windows", "Load"},
    {"Microsoft\\Windows NT\\CurrentVersion\\Windows", "Run"},
};

static int emit(const fv_module *mod, const fv_record *rec, const fv_hive *h, uint32_t key, const char *path,
                const char *name, const char *command)
{
    fv_attrs *attrs = fv_attrs_new();
    fv_buf text;
    long long when;
    int has_when;

    if (!attrs)
        return 0;
    fv_buf_init(&text);
    fv_note(attrs, &text, "entry", name);
    fv_note(attrs, &text, "command", command);
    fv_note(attrs, &text, "key", path);
    has_when = fv_hive_key_time(h, key, &when);
    if (has_when) {
        fv_attrs_str(attrs, "event", "autorun key written");
        fv_note_time(attrs, &text, "key_written", when);
    }
    fv_emit_entry(mod, rec, attrs, &text, name && name[0] ? name : command, has_when ? &when : NULL);
    fv_buf_free(&text);
    fv_attrs_free(attrs);
    return 1;
}

static int decode(const fv_module *mod, const fv_record *rec, const fv_hive *h)
{
    static const char *const prefixes[] = {"", "Software\\"};
    uint32_t root = fv_hive_root(h);
    size_t p;
    size_t i;
    int hits = 0;

    for (p = 0; p < 2; p++) {
        for (i = 0; i < sizeof RUN_KEYS / sizeof RUN_KEYS[0]; i++) {
            char path[256];
            uint32_t key;
            size_t count;
            size_t k;

            snprintf(path, sizeof path, "%s%s", prefixes[p], RUN_KEYS[i]);
            key = fv_hive_find(h, root, path);
            if (!key)
                continue;
            count = fv_hive_value_count(h, key);
            for (k = 0; k < count; k++) {
                fv_reg_value v;
                char *command;
                if (fv_hive_value_at(h, key, k, &v) != 0)
                    continue;
                command = fv_reg_text(&v);
                if (command && command[0])
                    hits += emit(mod, rec, h, key, path, v.name, command);
                free(command);
                fv_reg_value_free(&v);
            }
        }
        for (i = 0; i < sizeof RUN_VALUES / sizeof RUN_VALUES[0]; i++) {
            char path[256];
            uint32_t key;
            char *command;

            snprintf(path, sizeof path, "%s%s", prefixes[p], RUN_VALUES[i].key);
            key = fv_hive_find(h, root, path);
            command = key ? fv_hive_text(h, key, RUN_VALUES[i].value) : NULL;
            if (command)
                hits += emit(mod, rec, h, key, path, RUN_VALUES[i].value, command);
            free(command);
        }
    }
    return hits;
}

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "registry-autorun",
        .main_category = "Operating System",
        .sub_category = "Autostart",
        .artefact_type = "registry-autorun",
        .description = "Program Windows starts by itself at boot or login, from the Run keys and the Winlogon "
                       "values of the SOFTWARE and NTUSER hives.",
        .version = "1",
    };
    return fv_hive_module_main(argc, argv, &mod, decode);
}
