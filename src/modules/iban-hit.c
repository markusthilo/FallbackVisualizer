#include "fv.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int iban_ok(const char *iban, size_t n)
{
    char rearranged[128];
    int remainder = 0;
    size_t i;
    size_t r = 0;

    if (n < 15 || n > 34)
        return 0;
    if (!isalpha((unsigned char)iban[0]) || !isalpha((unsigned char)iban[1]) || !isdigit((unsigned char)iban[2]) ||
        !isdigit((unsigned char)iban[3]))
        return 0;
    for (i = 4; i < n; i++)
        rearranged[r++] = iban[i];
    rearranged[r++] = (char)toupper((unsigned char)iban[0]);
    rearranged[r++] = (char)toupper((unsigned char)iban[1]);
    rearranged[r++] = iban[2];
    rearranged[r++] = iban[3];
    rearranged[r] = '\0';
    for (i = 0; i < r; i++) {
        unsigned char c = (unsigned char)rearranged[i];
        if (isdigit(c)) {
            remainder = (remainder * 10 + (c - '0')) % 97;
        } else if (isalpha(c)) {
            int v = toupper(c) - 'A' + 10;
            remainder = (remainder * 10 + v / 10) % 97;
            remainder = (remainder * 10 + v % 10) % 97;
        } else {
            return 0;
        }
    }
    return remainder == 1;
}

static int emit_hit(const fv_module *mod, const fv_record *rec, const char *value)
{
    fv_attrs *attrs = fv_attrs_new();
    if (!attrs)
        return -1;
    fv_enrich_metadata(rec, attrs);
    fv_attrs_str(attrs, "keyword_kind", "iban");
    fv_attrs_str(attrs, "keyword", value);
    fv_emit(mod, rec, fv_attrs_json(attrs));
    fv_attrs_free(attrs);
    return 0;
}

static int scan_text(const fv_module *mod, const fv_record *rec, const unsigned char *buf, size_t n, int *emitted)
{
    size_t i = 0;
    while (i + 15 <= n) {
        char value[40];
        size_t len = 0;
        size_t start = i;
        if (!isalpha(buf[i]) || (i && isalnum(buf[i - 1]))) {
            i++;
            continue;
        }
        while (i < n && isalnum(buf[i]) && len < sizeof value - 1)
            value[len++] = (char)toupper(buf[i++]);
        value[len] = '\0';
        if (iban_ok(value, len)) {
            if (emit_hit(mod, rec, value) != 0)
                return -1;
            (*emitted)++;
        }
        if (i == start)
            i++;
    }
    return 0;
}

static int on_record(const fv_record *rec, void *user)
{
    struct scan {
        const fv_module *mod;
        int emitted;
        int err;
    } *scan = user;
    unsigned char *buf;
    size_t n = 0;
    if (!rec->type || strcmp(rec->type, "file") != 0 || !fv_is_text(rec))
        return 0;
    buf = fv_read_content(rec, 256 * 1024, &n);
    if (!buf)
        return 0;
    if (scan_text(scan->mod, rec, buf, n, &scan->emitted) != 0)
        scan->err = 1;
    free(buf);
    return scan->err ? -1 : 0;
}

static int run(const char *export_root, const fv_module *mod)
{
    struct {
        const fv_module *mod;
        int emitted;
        int err;
    } scan;
    memset(&scan, 0, sizeof scan);
    scan.mod = mod;
    if (fv_walk(export_root, on_record, &scan) != 0 || scan.err)
        return -1;
    return scan.emitted;
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "iban-hit",
        .main_category = "Analysis",
        .sub_category = "Keyword",
        .artefact_type = "iban-hit",
        .description = "IBAN that passes the modulo 97 check.",
        .version = "1",
        .run = run,
    };
    return fv_module_main(argc, argv, &mod);
}
