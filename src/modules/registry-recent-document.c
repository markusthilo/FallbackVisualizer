#include "regf.h"

#include "lnk.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define EXPLORER "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\"

/* Position of a numbered value in the MRUListEx order, or -1. Position 0 is the most recent. */
static long mru_position(const fv_reg_value *order, unsigned long number)
{
    size_t i;

    for (i = 0; order->data && i + 4 <= order->len; i += 4) {
        uint32_t n = fv_le32(order->data + i);
        if (n == 0xFFFFFFFFu)
            break;
        if (n == number)
            return (long)(i / 4);
    }
    return -1;
}

static int is_number(const char *s)
{
    if (!*s)
        return 0;
    for (; *s; s++) {
        if (*s < '0' || *s > '9')
            return 0;
    }
    return 1;
}

static void emit(const fv_module *mod, const fv_record *rec, const fv_hive *h, uint32_t key, const char *list,
                 const char *group, const char *document, long position)
{
    fv_attrs *attrs = fv_attrs_new();
    fv_buf text;
    long long when = 0;
    int has_when = 0;

    if (!attrs)
        return;
    fv_buf_init(&text);
    fv_note(attrs, &text, "document", document);
    fv_note(attrs, &text, "list", list);
    fv_note(attrs, &text, "group", group);
    if (position >= 0)
        fv_note_i64(attrs, &text, "position", position);
    /* Only the newest item of a list has a time: the key was last written when it was added. */
    if (position == 0 && fv_hive_key_time(h, key, &when)) {
        has_when = 1;
        fv_attrs_str(attrs, "event", "document opened");
        fv_note_time(attrs, &text, "opened", when);
    }
    fv_emit_entry(mod, rec, attrs, &text, document, has_when ? &when : NULL);
    fv_buf_free(&text);
    fv_attrs_free(attrs);
}

/* RecentDocs: each value is a UTF-16 file name followed by a shell item. */
static int recent_docs(const fv_module *mod, const fv_record *rec, const fv_hive *h, uint32_t key, const char *group,
                       int depth)
{
    fv_reg_value order;
    size_t values = fv_hive_value_count(h, key);
    size_t count = 0;
    uint32_t *subkeys;
    size_t i;
    int hits = 0;

    if (fv_hive_value(h, key, "MRUListEx", &order) != 0)
        memset(&order, 0, sizeof order);
    for (i = 0; i < values; i++) {
        fv_reg_value v;
        size_t n = 0;
        char *name;

        if (fv_hive_value_at(h, key, i, &v) != 0)
            continue;
        if (is_number(v.name) && v.len >= 4) {
            while (n + 1 < v.len && (v.data[n] || v.data[n + 1]))
                n += 2;
            name = fv_utf16le_dup(v.data, n);
            if (name && name[0]) {
                emit(mod, rec, h, key, "RecentDocs", group, name, mru_position(&order, strtoul(v.name, NULL, 10)));
                hits++;
            }
            free(name);
        }
        fv_reg_value_free(&v);
    }
    fv_reg_value_free(&order);
    if (depth == 0) {
        subkeys = fv_hive_subkeys(h, key, &count);
        for (i = 0; i < count; i++) {
            char *name = fv_hive_key_name(h, subkeys[i]);
            hits += recent_docs(mod, rec, h, subkeys[i], name ? name : "", 1);
            free(name);
        }
        free(subkeys);
    }
    return hits;
}

/* Open and save dialogs: each value is a list of shell items that spells a path. */
static int dialog_mru(const fv_module *mod, const fv_record *rec, const fv_hive *h, uint32_t key, const char *list,
                      const char *group, int depth)
{
    fv_reg_value order;
    size_t values = fv_hive_value_count(h, key);
    size_t count = 0;
    uint32_t *subkeys;
    size_t i;
    int hits = 0;

    if (fv_hive_value(h, key, "MRUListEx", &order) != 0)
        memset(&order, 0, sizeof order);
    for (i = 0; i < values; i++) {
        fv_reg_value v;
        char *path;

        if (fv_hive_value_at(h, key, i, &v) != 0)
            continue;
        if (is_number(v.name) && v.len >= 4) {
            path = fv_shell_items_path(v.data, v.len);
            if (path && path[0]) {
                emit(mod, rec, h, key, list, group, path, mru_position(&order, strtoul(v.name, NULL, 10)));
                hits++;
            }
            free(path);
        }
        fv_reg_value_free(&v);
    }
    fv_reg_value_free(&order);
    if (depth == 0) {
        subkeys = fv_hive_subkeys(h, key, &count);
        for (i = 0; i < count; i++) {
            char *name = fv_hive_key_name(h, subkeys[i]);
            hits += dialog_mru(mod, rec, h, subkeys[i], list, name ? name : "", 1);
            free(name);
        }
        free(subkeys);
    }
    return hits;
}

/*
 * Office keeps "Item 1" = "[F00000000][T01D1C5E3A9B4C8D0][O00000000]*C:\path"
 * under File MRU and Place MRU keys. The T field is a FILETIME in hex.
 */
static int office_mru(const fv_module *mod, const fv_record *rec, const fv_hive *h, uint32_t key, const char *path,
                      int depth)
{
    size_t count = 0;
    uint32_t *subkeys;
    size_t i;
    int hits = 0;
    char *name = fv_hive_key_name(h, key);

    if (depth > 6) {
        free(name);
        return 0;
    }
    if (name && (fv_ieq(name, "File MRU") || fv_ieq(name, "Place MRU") || fv_ieq(name, "Recent Files"))) {
        size_t values = fv_hive_value_count(h, key);
        for (i = 0; i < values; i++) {
            fv_reg_value v;
            char *text_value;
            const char *star;

            if (fv_hive_value_at(h, key, i, &v) != 0)
                continue;
            text_value = fv_istarts(v.name, "Item ") || fv_istarts(v.name, "File") ? fv_reg_text(&v) : NULL;
            star = text_value ? strchr(text_value, '*') : NULL;
            if (text_value && text_value[0]) {
                fv_attrs *attrs = fv_attrs_new();
                fv_buf text;
                const char *t_field = strstr(text_value, "[T");
                long long when = 0;
                int has_when = 0;

                fv_buf_init(&text);
                if (attrs) {
                    fv_note(attrs, &text, "document", star ? star + 1 : text_value);
                    fv_note(attrs, &text, "list", name);
                    fv_note(attrs, &text, "group", path);
                    if (t_field && (!star || t_field < star)) {
                        unsigned long long ft = strtoull(t_field + 2, NULL, 16);
                        if (fv_filetime_unix(ft, &when)) {
                            has_when = 1;
                            fv_attrs_str(attrs, "event", "document opened");
                            fv_note_time(attrs, &text, "opened", when);
                        }
                    }
                    fv_emit_entry(mod, rec, attrs, &text, star ? star + 1 : text_value, has_when ? &when : NULL);
                    hits++;
                }
                fv_buf_free(&text);
                fv_attrs_free(attrs);
            }
            free(text_value);
            fv_reg_value_free(&v);
        }
    }
    subkeys = fv_hive_subkeys(h, key, &count);
    for (i = 0; i < count; i++) {
        char *child = fv_hive_key_name(h, subkeys[i]);
        fv_buf next;
        fv_buf_init(&next);
        fv_buf_printf(&next, "%s\\%s", path, child ? child : "");
        hits += office_mru(mod, rec, h, subkeys[i], next.d ? next.d : path, depth + 1);
        fv_buf_free(&next);
        free(child);
    }
    free(subkeys);
    free(name);
    return hits;
}

static int decode(const fv_module *mod, const fv_record *rec, const fv_hive *h)
{
    uint32_t root = fv_hive_root(h);
    uint32_t key;
    int hits = 0;

    if ((key = fv_hive_find(h, root, EXPLORER "RecentDocs")) != 0)
        hits += recent_docs(mod, rec, h, key, "", 0);
    if ((key = fv_hive_find(h, root, EXPLORER "ComDlg32\\OpenSavePidlMRU")) != 0)
        hits += dialog_mru(mod, rec, h, key, "OpenSavePidlMRU", "", 0);
    if ((key = fv_hive_find(h, root, EXPLORER "ComDlg32\\LastVisitedPidlMRU")) != 0)
        hits += dialog_mru(mod, rec, h, key, "LastVisitedPidlMRU", "", 1);
    if ((key = fv_hive_find(h, root, "Software\\Microsoft\\Office")) != 0)
        hits += office_mru(mod, rec, h, key, "Office", 0);
    return hits;
}

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "registry-recent-document",
        .main_category = "Operating System",
        .sub_category = "Recent Documents",
        .artefact_type = "registry-recent-document",
        .description = "Document a user opened or saved, from the RecentDocs, open and save dialog, and "
                       "Office recent file lists of the NTUSER hive.",
        .version = "1",
    };
    return fv_hive_module_main(argc, argv, &mod, decode);
}
