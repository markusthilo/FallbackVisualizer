#include "regf.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* A string of the V value: a 12-byte descriptor gives its offset and length behind the 0xCC-byte header. */
static char *v_string(const fv_reg_value *v, size_t descriptor)
{
    uint32_t off;
    uint32_t len;

    if (descriptor + 8 > v->len)
        return NULL;
    off = fv_le32(v->data + descriptor);
    len = fv_le32(v->data + descriptor + 4);
    if (len == 0 || (uint64_t)off + 0xCC + len > v->len)
        return NULL;
    return fv_utf16le_dup(v->data + 0xCC + off, len & ~(uint32_t)1);
}

static void note_filetime(fv_attrs *attrs, fv_buf *text, const char *key, const unsigned char *p)
{
    long long t;

    if (fv_filetime_unix(fv_le64(p), &t))
        fv_note_time(attrs, text, key, t);
}

static int decode(const fv_module *mod, const fv_record *rec, const fv_hive *h)
{
    uint32_t users = fv_hive_find(h, fv_hive_root(h), "SAM\\Domains\\Account\\Users");
    uint32_t names = fv_hive_find(h, users, "Names");
    size_t count = 0;
    uint32_t *keys;
    size_t i;
    int hits = 0;

    if (!users)
        return 0;
    keys = fv_hive_subkeys(h, users, &count);
    for (i = 0; i < count; i++) {
        fv_reg_value f;
        fv_reg_value v;
        fv_attrs *attrs;
        fv_buf text;
        char *user = NULL;
        char *full = NULL;
        char *comment = NULL;
        long long when = 0;
        int has_when = 0;
        long long created;

        if (keys[i] == names)
            continue;
        if (fv_hive_value(h, keys[i], "F", &f) != 0)
            continue;
        if (fv_hive_value(h, keys[i], "V", &v) != 0)
            memset(&v, 0, sizeof v);
        attrs = fv_attrs_new();
        if (!attrs) {
            fv_reg_value_free(&f);
            fv_reg_value_free(&v);
            continue;
        }
        fv_buf_init(&text);
        if (v.data) {
            user = v_string(&v, 0x0C);
            full = v_string(&v, 0x18);
            comment = v_string(&v, 0x24);
        }
        fv_note(attrs, &text, "user", user);
        fv_note(attrs, &text, "full_name", full);
        fv_note(attrs, &text, "comment", comment);
        if (f.len >= 0x44) {
            unsigned flags = fv_le16(f.data + 56);
            fv_note_i64(attrs, &text, "rid", fv_le32(f.data + 48));
            fv_note_i64(attrs, &text, "login_count", fv_le16(f.data + 66));
            fv_note_i64(attrs, &text, "failed_logins", fv_le16(f.data + 64));
            fv_attrs_bool(attrs, "disabled", (flags & 0x0001u) != 0);
            fv_attrs_bool(attrs, "password_not_required", (flags & 0x0004u) != 0);
            fv_attrs_bool(attrs, "password_never_expires", (flags & 0x0200u) != 0);
            fv_attrs_bool(attrs, "locked_out", (flags & 0x0400u) != 0);
            fv_buf_printf(&text, "disabled: %s\n", (flags & 1u) ? "yes" : "no");
            if (fv_filetime_unix(fv_le64(f.data + 8), &when)) {
                has_when = 1;
                fv_attrs_str(attrs, "event", "last login");
                fv_note_time(attrs, &text, "last_login", when);
            }
            note_filetime(attrs, &text, "password_set", f.data + 24);
            note_filetime(attrs, &text, "account_expires", f.data + 32);
            note_filetime(attrs, &text, "last_failed_login", f.data + 40);
        }
        /* The key under Names was written when the account was made. */
        if (user && names && fv_hive_key_time(h, fv_hive_find(h, names, user), &created))
            fv_note_time(attrs, &text, "created", created);
        fv_emit_entry(mod, rec, attrs, &text, user, has_when ? &when : NULL);
        hits++;
        free(user);
        free(full);
        free(comment);
        fv_buf_free(&text);
        fv_attrs_free(attrs);
        fv_reg_value_free(&f);
        fv_reg_value_free(&v);
    }
    free(keys);
    return hits;
}

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "registry-user-account",
        .main_category = "Operating System",
        .sub_category = "User Accounts",
        .artefact_type = "registry-user-account",
        .description = "Local Windows account from the SAM hive: name, RID, login count, last login, when the "
                       "password was set, and whether the account is disabled.",
        .version = "1",
    };
    return fv_hive_module_main(argc, argv, &mod, decode);
}
