#include "regf.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Background activity moderator (bam) and desktop activity moderator (dam) of
 * Windows 10 and 11: under each user SID, one value per program whose first
 * eight bytes are the time it last ran.
 */
static int moderator(const fv_module *mod, const fv_record *rec, const fv_hive *h, uint32_t set, const char *service)
{
    static const char *const layouts[] = {"Services\\%s\\State\\UserSettings", "Services\\%s\\UserSettings"};
    size_t l;
    int hits = 0;

    for (l = 0; l < 2; l++) {
        char path[96];
        uint32_t root;
        size_t sid_count = 0;
        uint32_t *sids;
        size_t s;

        snprintf(path, sizeof path, layouts[l], service);
        root = fv_hive_find(h, set, path);
        if (!root)
            continue;
        sids = fv_hive_subkeys(h, root, &sid_count);
        for (s = 0; s < sid_count; s++) {
            char *sid = fv_hive_key_name(h, sids[s]);
            size_t values = fv_hive_value_count(h, sids[s]);
            size_t i;

            for (i = 0; i < values; i++) {
                fv_reg_value v;
                fv_attrs *attrs;
                fv_buf text;
                long long when;

                if (fv_hive_value_at(h, sids[s], i, &v) != 0)
                    continue;
                if (v.type != FV_REG_BINARY || v.len < 8 || !fv_filetime_unix(fv_le64(v.data), &when) ||
                    !(attrs = fv_attrs_new())) {
                    fv_reg_value_free(&v);
                    continue;
                }
                fv_buf_init(&text);
                fv_note(attrs, &text, "program", v.name);
                fv_note(attrs, &text, "user_sid", sid);
                fv_note(attrs, &text, "source", service);
                fv_attrs_str(attrs, "event", "program last run");
                fv_note_time(attrs, &text, "last_run", when);
                fv_emit_entry(mod, rec, attrs, &text, v.name, &when);
                hits++;
                fv_buf_free(&text);
                fv_attrs_free(attrs);
                fv_reg_value_free(&v);
            }
            free(sid);
        }
        free(sids);
    }
    return hits;
}

/* Amcache.hve: one key per executable Windows has seen, with its path, publisher and SHA-1. */
static int amcache(const fv_module *mod, const fv_record *rec, const fv_hive *h)
{
    uint32_t root = fv_hive_find(h, fv_hive_root(h), "Root\\InventoryApplicationFile");
    size_t count = 0;
    uint32_t *keys;
    size_t i;
    int hits = 0;

    if (!root)
        return 0;
    keys = fv_hive_subkeys(h, root, &count);
    for (i = 0; i < count; i++) {
        fv_attrs *attrs = fv_attrs_new();
        fv_buf text;
        char *path = fv_hive_text(h, keys[i], "LowerCaseLongPath");
        char *file_id = fv_hive_text(h, keys[i], "FileId");
        long long when;
        int has_when;

        if (!attrs) {
            free(path);
            free(file_id);
            continue;
        }
        fv_buf_init(&text);
        fv_note(attrs, &text, "program", path);
        fv_note(attrs, &text, "source", "amcache");
        fv_reg_note(h, keys[i], "Name", attrs, &text, "file_name");
        fv_reg_note(h, keys[i], "Publisher", attrs, &text, "publisher");
        fv_reg_note(h, keys[i], "ProductName", attrs, &text, "product");
        fv_reg_note(h, keys[i], "Version", attrs, &text, "version");
        fv_reg_note(h, keys[i], "LinkDate", attrs, &text, "link_date");
        fv_reg_note(h, keys[i], "Size", attrs, &text, "bytes");
        /* FileId is the SHA-1 of the file behind four zeros. */
        if (file_id && strlen(file_id) == 44)
            fv_note(attrs, &text, "sha1", file_id + 4);
        has_when = fv_hive_key_time(h, keys[i], &when);
        if (has_when) {
            fv_attrs_str(attrs, "event", "program recorded");
            fv_note_time(attrs, &text, "recorded", when);
        }
        fv_emit_entry(mod, rec, attrs, &text, path, has_when ? &when : NULL);
        hits++;
        free(path);
        free(file_id);
        fv_buf_free(&text);
        fv_attrs_free(attrs);
    }
    free(keys);
    return hits;
}

static int decode(const fv_module *mod, const fv_record *rec, const fv_hive *h)
{
    uint32_t set = fv_hive_control_set(h);
    int hits = amcache(mod, rec, h);

    if (set)
        hits += moderator(mod, rec, h, set, "bam") + moderator(mod, rec, h, set, "dam");
    return hits;
}

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "registry-program-run",
        .main_category = "Operating System",
        .sub_category = "Program Execution",
        .artefact_type = "registry-program-run",
        .description = "Program Windows recorded as run or present: the activity moderator keys of the SYSTEM "
                       "hive (per user, with last run time) and the Amcache.hve inventory (path, publisher, SHA-1).",
        .version = "1",
    };
    return fv_hive_module_main(argc, argv, &mod, decode);
}
