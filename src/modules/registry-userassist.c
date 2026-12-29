#include "regf.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Explorer stores the names with every letter moved thirteen places. */
static void rot13(char *s)
{
    for (; *s; s++) {
        if ((*s >= 'a' && *s <= 'm') || (*s >= 'A' && *s <= 'M'))
            *s += 13;
        else if ((*s >= 'n' && *s <= 'z') || (*s >= 'N' && *s <= 'Z'))
            *s -= 13;
    }
}

static int decode(const fv_module *mod, const fv_record *rec, const fv_hive *h)
{
    uint32_t root =
        fv_hive_find(h, fv_hive_root(h), "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist");
    size_t guid_count = 0;
    uint32_t *guids;
    size_t g;
    int hits = 0;

    if (!root)
        return 0;
    guids = fv_hive_subkeys(h, root, &guid_count);
    for (g = 0; g < guid_count; g++) {
        uint32_t count_key = fv_hive_find(h, guids[g], "Count");
        char *guid = fv_hive_key_name(h, guids[g]);
        size_t values = fv_hive_value_count(h, count_key);
        size_t i;

        for (i = 0; i < values; i++) {
            fv_reg_value v;
            fv_attrs *attrs;
            fv_buf text;
            long long when = 0;
            int has_when = 0;

            if (fv_hive_value_at(h, count_key, i, &v) != 0)
                continue;
            rot13(v.name);
            if (strncmp(v.name, "UEME_CTLSESSION", 15) == 0 || strncmp(v.name, "UEME_CTLCUACount", 16) == 0 ||
                (v.len != 72 && v.len != 16) || !(attrs = fv_attrs_new())) {
                fv_reg_value_free(&v);
                continue;
            }
            fv_buf_init(&text);
            fv_note(attrs, &text, "program", v.name);
            fv_note(attrs, &text, "list", guid);
            if (v.len == 72) {
                /* Windows 7 and later. */
                fv_note_i64(attrs, &text, "run_count", fv_le32(v.data + 4));
                fv_note_i64(attrs, &text, "focus_count", fv_le32(v.data + 8));
                fv_note_i64(attrs, &text, "focus_seconds", fv_le32(v.data + 12) / 1000);
                has_when = fv_filetime_unix(fv_le64(v.data + 60), &when);
            } else {
                /* Windows XP and Vista count from five. */
                uint32_t n = fv_le32(v.data + 4);
                fv_note_i64(attrs, &text, "run_count", n > 5 ? n - 5 : n);
                fv_note_i64(attrs, &text, "session", fv_le32(v.data));
                has_when = fv_filetime_unix(fv_le64(v.data + 8), &when);
            }
            if (has_when) {
                fv_attrs_str(attrs, "event", "program last run");
                fv_note_time(attrs, &text, "last_run", when);
            }
            fv_emit_entry(mod, rec, attrs, &text, v.name, has_when ? &when : NULL);
            hits++;
            fv_buf_free(&text);
            fv_attrs_free(attrs);
            fv_reg_value_free(&v);
        }
        free(guid);
    }
    free(guids);
    return hits;
}

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "registry-userassist",
        .main_category = "Operating System",
        .sub_category = "Program Execution",
        .artefact_type = "registry-userassist",
        .description = "Program or shortcut a user started through Explorer, from the UserAssist key of the "
                       "NTUSER hive: decoded name, run count, focus time and last run.",
        .version = "1",
    };
    return fv_hive_module_main(argc, argv, &mod, decode);
}
