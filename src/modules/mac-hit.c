#include "fv.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int is_hex(unsigned char c)
{
    return isxdigit(c);
}

static int emit_hit(const fv_module *mod, const fv_record *rec, const char *value)
{
    fv_attrs *attrs = fv_attrs_new();
    if (!attrs)
        return -1;
    fv_enrich_metadata(rec, attrs);
    fv_attrs_str(attrs, "keyword_kind", "mac");
    fv_attrs_str(attrs, "keyword", value);
    fv_emit(mod, rec, fv_attrs_json(attrs));
    fv_attrs_free(attrs);
    return 0;
}

static int scan_text(const fv_module *mod, const fv_record *rec, const unsigned char *buf, size_t n, int *emitted)
{
    size_t i = 0;
    while (i + 17 <= n) {
        unsigned char sep = buf[i + 2];
        char value[18];
        size_t k;
        int ok = (sep == ':' || sep == '-');
        if (ok) {
            for (k = 0; k < 6 && ok; k++) {
                size_t at = i + k * 3;
                if (!is_hex(buf[at]) || !is_hex(buf[at + 1]))
                    ok = 0;
                if (k < 5 && buf[at + 2] != sep)
                    ok = 0;
            }
        }
        if (ok && (i == 0 || !is_hex(buf[i - 1])) && (i + 17 == n || !is_hex(buf[i + 17]))) {
            for (k = 0; k < 17; k++)
                value[k] = (char)tolower(buf[i + k]);
            value[17] = '\0';
            if (emit_hit(mod, rec, value) != 0)
                return -1;
            (*emitted)++;
            i += 17;
            continue;
        }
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
        .name = "mac-hit",
        .main_category = "Analysis",
        .sub_category = "Keyword",
        .artefact_type = "mac-hit",
        .description = "MAC address found in a text file.",
        .version = "1",
        .run = run,
        .view = "text",
    };
    return fv_module_main(argc, argv, &mod);
}
