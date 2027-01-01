#include "fv.h"

#include "util.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int is_currency_code(const char *s)
{
    static const char *const codes[] = {"EUR", "USD", "GBP", "CHF", "BRL", "JPY", "CAD", "AUD", "SEK", "NOK",
                                        "DKK", "PLN", "CZK", "HUF", "RON", "TRY", "CNY", "INR", "MXN", "ZAR",
                                        NULL};
    int i;

    for (i = 0; codes[i]; i++) {
        if (s[0] == codes[i][0] && s[1] == codes[i][1] && s[2] == codes[i][2])
            return 1;
    }
    return 0;
}

static int emit_hit(const fv_module *mod, const fv_record *rec, const char *value)
{
    fv_attrs *attrs = fv_attrs_new();

    if (!attrs)
        return -1;
    fv_enrich_metadata(rec, attrs);
    fv_attrs_str(attrs, "keyword_kind", "money");
    fv_attrs_str(attrs, "keyword", value);
    fv_emit(mod, rec, fv_attrs_json(attrs));
    fv_attrs_free(attrs);
    return 0;
}

static int scan_text(const fv_module *mod, const fv_record *rec, const unsigned char *buf, size_t n, int *emitted)
{
    size_t i = 0;

    while (i < n) {
        size_t start;
        size_t end;
        char value[48];
        size_t len;
        int saw_digit = 0;
        int saw_sep = 0;

        if (buf[i] == '$' || buf[i] == 0xA3 || (i + 2 < n && buf[i] == 0xE2 && buf[i + 1] == 0x82 && buf[i + 2] == 0xAC)) {
            start = i;
            i += buf[i] == '$' || buf[i] == 0xA3 ? 1 : 3;
            while (i < n && (buf[i] == ' ' || buf[i] == '\t'))
                i++;
        } else if (isdigit(buf[i]) && (i == 0 || (!isalnum(buf[i - 1]) && buf[i - 1] != '.' && buf[i - 1] != ','))) {
            start = i;
        } else {
            i++;
            continue;
        }
        end = i;
        while (end < n && (isdigit(buf[end]) || buf[end] == '.' || buf[end] == ',' || buf[end] == ' ' || buf[end] == '\'')) {
            if (isdigit(buf[end]))
                saw_digit = 1;
            if (buf[end] == '.' || buf[end] == ',')
                saw_sep = 1;
            end++;
            if (end - start > 24)
                break;
        }
        while (end > i && (buf[end - 1] == ' ' || buf[end - 1] == '.' || buf[end - 1] == ','))
            end--;
        if (!saw_digit || !saw_sep)
            goto next;
        while (end < n && (buf[end] == ' ' || buf[end] == '\t'))
            end++;
        if (end + 2 < n && is_currency_code((const char *)buf + end) &&
            (end + 3 == n || !isalnum(buf[end + 3])))
            end += 3;
        else if (start == i && !(buf[start] == '$' || buf[start] == 0xA3 || buf[start] == 0xE2))
            goto next;
        len = end - start;
        if (len < 4 || len >= sizeof value)
            goto next;
        memcpy(value, buf + start, len);
        value[len] = '\0';
        if (emit_hit(mod, rec, value) != 0)
            return -1;
        (*emitted)++;
        i = end;
        continue;
    next:
        i = start + 1;
    }
    return 0;
}

static int on_record_scan(const fv_module *mod, const fv_record *rec, int *hits)
{
    size_t len = 0;
    const unsigned char *data;
    int emitted = 0;

    if (!fv_is_file(rec) || !rec->abs_content)
        return 0;
    if (rec->has_size && rec->size > 8 * 1024 * 1024)
        return 0;
    data = fv_map(rec->abs_content, &len);
    if (!data)
        return 0;
    if (scan_text(mod, rec, data, len, &emitted) != 0) {
        fv_unmap(data, len);
        return -1;
    }
    fv_unmap(data, len);
    *hits += emitted;
    return 0;
}

struct scan {
    const fv_module *mod;
    int hits;
    int err;
};

static int on_record(const fv_record *rec, void *user)
{
    struct scan *scan = user;
    if (on_record_scan(scan->mod, rec, &scan->hits) != 0) {
        scan->err = 1;
        return -1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "money-hit",
        .main_category = "Analysis",
        .sub_category = "Keyword",
        .artefact_type = "money-hit",
        .description = "Money amount with a currency mark or a three-letter currency code.",
        .version = "1",
        .run = NULL,
    };
    struct scan scan = {&mod, 0, 0};
    const char *export_root = NULL;
    const char *work_root = NULL;
    int i;

    if (argc == 2 && strcmp(argv[1], "--info") == 0)
        return fv_module_main(argc, argv, &mod);
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--export") == 0 && i + 1 < argc)
            export_root = argv[++i];
        else if (strcmp(argv[i], "--work") == 0 && i + 1 < argc)
            work_root = argv[++i];
    }
    if (!export_root)
        return fv_module_main(argc, argv, &mod);
    if (work_root)
        fv_work_set(work_root);
    if (fv_walk(export_root, on_record, &scan) != 0 || scan.err) {
        fprintf(stderr, "money-hit: %s\n", fv_walk_error());
        return 1;
    }
    fprintf(stderr, "money-hit: %d\n", scan.hits);
    return fv_work_failed() ? 1 : 0;
}
