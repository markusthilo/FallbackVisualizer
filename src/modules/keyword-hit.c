#include "fv.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int is_email_char(unsigned char c)
{
    return isalnum(c) || c == '.' || c == '_' || c == '%' || c == '+' || c == '-';
}

static int is_url_char(unsigned char c)
{
    return c > 32 && c < 127 && c != '"' && c != '\'' && c != '<' && c != '>' && c != ')' && c != ']';
}

static int octet_ok(const char *s, size_t n)
{
    int value = 0;
    size_t i;

    if (n == 0 || n > 3)
        return 0;
    if (n > 1 && s[0] == '0')
        return 0;
    for (i = 0; i < n; i++) {
        if (!isdigit((unsigned char)s[i]))
            return 0;
        value = value * 10 + (s[i] - '0');
    }
    return value <= 255;
}

static int emit_hit(const fv_module *mod, const fv_record *rec, const char *kind, const char *value)
{
    fv_attrs *attrs = fv_attrs_new();

    if (!attrs)
        return -1;
    fv_enrich_metadata(rec, attrs);
    fv_attrs_str(attrs, "keyword_kind", kind);
    fv_attrs_str(attrs, "keyword", value);
    fv_emit(mod, rec, fv_attrs_json(attrs));
    fv_attrs_free(attrs);
    return 0;
}

static int scan_text(const fv_module *mod, const fv_record *rec, const unsigned char *buf, size_t n, int *emitted)
{
    size_t i = 0;

    while (i < n) {
        if (i + 7 < n && (memcmp(buf + i, "http://", 7) == 0 || (i + 8 < n && memcmp(buf + i, "https://", 8) == 0))) {
            size_t start = i;
            size_t end = i + (buf[i + 4] == 's' ? 8 : 7);
            char value[256];
            size_t len;
            while (end < n && is_url_char(buf[end]) && end - start < sizeof value - 1)
                end++;
            len = end - start;
            if (len >= 10) {
                memcpy(value, buf + start, len);
                value[len] = '\0';
                if (emit_hit(mod, rec, "url", value) != 0)
                    return -1;
                (*emitted)++;
            }
            i = end;
            continue;
        }
        if (isdigit(buf[i]) && (i == 0 || !isdigit(buf[i - 1]))) {
            size_t parts[4];
            size_t lens[4];
            size_t p = 0;
            size_t cur = i;
            int ok = 1;
            while (p < 4 && ok) {
                size_t start = cur;
                while (cur < n && isdigit(buf[cur]) && cur - start < 3)
                    cur++;
                if (!octet_ok((const char *)buf + start, cur - start)) {
                    ok = 0;
                    break;
                }
                parts[p] = start;
                lens[p] = cur - start;
                p++;
                if (p < 4) {
                    if (cur >= n || buf[cur] != '.') {
                        ok = 0;
                        break;
                    }
                    cur++;
                }
            }
            if (ok && p == 4 && (cur >= n || !isdigit(buf[cur]))) {
                char value[16];
                snprintf(value, sizeof value, "%.*s.%.*s.%.*s.%.*s", (int)lens[0], buf + parts[0], (int)lens[1],
                         buf + parts[1], (int)lens[2], buf + parts[2], (int)lens[3], buf + parts[3]);
                if (emit_hit(mod, rec, "ipv4", value) != 0)
                    return -1;
                (*emitted)++;
                i = cur;
                continue;
            }
        }
        if (is_email_char(buf[i])) {
            size_t start = i;
            size_t at = 0;
            size_t end = i;
            int saw_dot = 0;
            while (end < n && (is_email_char(buf[end]) || buf[end] == '@')) {
                if (buf[end] == '@') {
                    if (at)
                        break;
                    at = end;
                }
                end++;
            }
            if (at > start && at + 3 < end) {
                size_t j;
                for (j = at + 1; j < end; j++) {
                    if (buf[j] == '.')
                        saw_dot = 1;
                }
                if (saw_dot && buf[end - 1] != '.' && buf[at + 1] != '.') {
                    char value[256];
                    size_t len = end - start;
                    if (len < sizeof value) {
                        memcpy(value, buf + start, len);
                        value[len] = '\0';
                        if (emit_hit(mod, rec, "email", value) != 0)
                            return -1;
                        (*emitted)++;
                    }
                }
            }
            i = end > i ? end : i + 1;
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
    if (fv_walk(export_root, on_record, &scan) != 0 || scan.err) {
        fprintf(stderr, "%s: %s\n", mod->artefact_type, scan.err ? "keyword scan failed" : fv_walk_error());
        return -1;
    }
    return scan.emitted;
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "keyword-hit",
        .main_category = "Analysis",
        .sub_category = "Keyword",
        .artefact_type = "keyword-hit",
        .description = "Email address, URL, or IPv4 address found in a text file.",
        .version = "1",
        .run = run,
    };
    return fv_module_main(argc, argv, &mod);
}
