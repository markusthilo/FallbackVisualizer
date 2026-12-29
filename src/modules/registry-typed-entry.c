#include "regf.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int emit(const fv_module *mod, const fv_record *rec, const char *kind, const char *typed, const char *value_name,
                const long long *when, const char *event)
{
    fv_attrs *attrs = fv_attrs_new();
    fv_buf text;

    if (!attrs)
        return 0;
    fv_buf_init(&text);
    fv_note(attrs, &text, "typed", typed);
    fv_note(attrs, &text, "kind", kind);
    fv_note(attrs, &text, "value", value_name);
    if (when) {
        fv_attrs_str(attrs, "event", event);
        fv_note_time(attrs, &text, "when", *when);
    }
    fv_emit_entry(mod, rec, attrs, &text, typed, when);
    fv_buf_free(&text);
    fv_attrs_free(attrs);
    return 1;
}

/* Every string value of key. The newest one, named by first, takes the time the key was written. */
static int strings(const fv_module *mod, const fv_record *rec, const fv_hive *h, const char *path, const char *kind,
                   const char *first, const char *times_path)
{
    uint32_t key = fv_hive_find(h, fv_hive_root(h), path);
    uint32_t times = times_path ? fv_hive_find(h, fv_hive_root(h), times_path) : 0;
    size_t values = fv_hive_value_count(h, key);
    size_t i;
    int hits = 0;

    for (i = 0; i < values; i++) {
        fv_reg_value v;
        char *typed;
        long long when;
        int has_when = 0;
        const char *event = "entry typed";

        if (fv_hive_value_at(h, key, i, &v) != 0)
            continue;
        if ((v.type != FV_REG_SZ && v.type != FV_REG_EXPAND_SZ) || fv_ieq(v.name, "MRUList")) {
            fv_reg_value_free(&v);
            continue;
        }
        typed = fv_reg_text(&v);
        if (typed) {
            /* RunMRU ends each command with \1. */
            size_t n = strlen(typed);
            if (n >= 2 && typed[n - 2] == '\\' && typed[n - 1] == '1')
                typed[n - 2] = '\0';
        }
        if (times && fv_reg_filetime(h, times, v.name, &when)) {
            has_when = 1;
        } else if (first && fv_ieq(v.name, first) && fv_hive_key_time(h, key, &when)) {
            has_when = 1;
            event = "list last changed";
        }
        if (typed && typed[0])
            hits += emit(mod, rec, kind, typed, v.name, has_when ? &when : NULL, event);
        free(typed);
        fv_reg_value_free(&v);
    }
    return hits;
}

/* Explorer search box: UTF-16 values numbered in MRUListEx order. */
static int searches(const fv_module *mod, const fv_record *rec, const fv_hive *h)
{
    uint32_t key = fv_hive_find(h, fv_hive_root(h),
                                "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\WordWheelQuery");
    fv_reg_value order;
    size_t values = fv_hive_value_count(h, key);
    uint32_t newest = 0xFFFFFFFFu;
    size_t i;
    int hits = 0;

    if (!key)
        return 0;
    if (fv_hive_value(h, key, "MRUListEx", &order) == 0) {
        if (order.len >= 4)
            newest = fv_le32(order.data);
        fv_reg_value_free(&order);
    }
    for (i = 0; i < values; i++) {
        fv_reg_value v;
        char *typed;
        long long when;
        int has_when = 0;
        size_t n;

        if (fv_hive_value_at(h, key, i, &v) != 0)
            continue;
        if (fv_ieq(v.name, "MRUListEx") || v.type != FV_REG_BINARY) {
            fv_reg_value_free(&v);
            continue;
        }
        n = v.len & ~(size_t)1;
        while (n >= 2 && !v.data[n - 2] && !v.data[n - 1])
            n -= 2;
        typed = fv_utf16le_dup(v.data, n);
        if (newest != 0xFFFFFFFFu && strtoul(v.name, NULL, 10) == newest && fv_hive_key_time(h, key, &when))
            has_when = 1;
        if (typed && typed[0])
            hits += emit(mod, rec, "explorer search", typed, v.name, has_when ? &when : NULL, "list last changed");
        free(typed);
        fv_reg_value_free(&v);
    }
    return hits;
}

static int decode(const fv_module *mod, const fv_record *rec, const fv_hive *h)
{
    int hits = 0;
    char *first_run = NULL;
    uint32_t run = fv_hive_find(h, fv_hive_root(h), "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU");
    char first[2] = {0, 0};

    /* MRUList of RunMRU is a string of value names, newest first. */
    if (run && (first_run = fv_hive_text(h, run, "MRUList")) != NULL)
        first[0] = first_run[0];
    free(first_run);
    hits += strings(mod, rec, h, "Software\\Microsoft\\Internet Explorer\\TypedURLs", "typed address", "url1",
                    "Software\\Microsoft\\Internet Explorer\\TypedURLsTime");
    hits += strings(mod, rec, h, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths", "typed path",
                    "url1", NULL);
    hits += strings(mod, rec, h, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU", "run command",
                    first[0] ? first : NULL, NULL);
    hits += strings(mod, rec, h, "Software\\Microsoft\\Terminal Server Client\\Default", "remote desktop host", "MRU0",
                    NULL);
    hits += searches(mod, rec, h);
    return hits;
}

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "registry-typed-entry",
        .main_category = "Operating System",
        .sub_category = "Typed Entries",
        .artefact_type = "registry-typed-entry",
        .description = "Text a user typed, from the NTUSER hive: addresses in Internet Explorer, paths in "
                       "Explorer, commands in the Run box, Explorer searches and remote desktop hosts.",
        .version = "1",
    };
    return fv_hive_module_main(argc, argv, &mod, decode);
}
