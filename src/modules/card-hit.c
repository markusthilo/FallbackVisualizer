#include "fv.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int luhn_ok(const char *digits, size_t n)
{
    int sum = 0;
    int alt = 0;
    size_t i;
    if (n < 13 || n > 19)
        return 0;
    for (i = n; i > 0; i--) {
        int d = digits[i - 1] - '0';
        if (alt) {
            d *= 2;
            if (d > 9)
                d -= 9;
        }
        sum += d;
        alt = !alt;
    }
    return sum % 10 == 0;
}

static int emit_hit(const fv_module *mod, const fv_record *rec, const char *value)
{
    fv_attrs *attrs = fv_attrs_new();
    if (!attrs)
        return -1;
    fv_enrich_metadata(rec, attrs);
    fv_attrs_str(attrs, "keyword_kind", "card");
    fv_attrs_str(attrs, "keyword", value);
    fv_emit(mod, rec, fv_attrs_json(attrs));
    fv_attrs_free(attrs);
    return 0;
}

static int scan_text(const fv_module *mod, const fv_record *rec, const unsigned char *buf, size_t n, int *emitted)
{
    size_t i = 0;
    while (i < n) {
        char digits[20];
        size_t d = 0;
        size_t start = i;
        if (!isdigit(buf[i]) || (i && isdigit(buf[i - 1]))) {
            i++;
            continue;
        }
        while (i < n && (isdigit(buf[i]) || buf[i] == ' ' || buf[i] == '-')) {
            if (isdigit(buf[i]) && d < sizeof digits)
                digits[d++] = (char)buf[i];
            i++;
        }
        if (luhn_ok(digits, d)) {
            char value[20];
            memcpy(value, digits, d);
            value[d] = '\0';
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
        .name = "card-hit",
        .main_category = "Analysis",
        .sub_category = "Keyword",
        .artefact_type = "card-hit",
        .description = "Payment card number that passes the Luhn check.",
        .version = "1",
        .run = run,
    };
    return fv_module_main(argc, argv, &mod);
}
