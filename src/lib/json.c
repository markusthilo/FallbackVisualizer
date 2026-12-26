#include "json.h"

#include "util.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
    FVJ_NULL = 0,
    FVJ_BOOL,
    FVJ_NUM,
    FVJ_STR,
    FVJ_OBJ,
    FVJ_ARR
};

struct fv_pair {
    char *key;
    fv_json *val;
};

struct fv_json {
    int type;
    int bool_val;
    int num_ok;
    long long num;
    char *str;
    const char *raw_start;
    const char *raw_end;
    struct fv_pair *pairs;
    size_t np;
    fv_json **items;
    size_t ni;
    char *src;
};

struct ps {
    const char *p;
    const char *end;
    int depth;
    char err[160];
};

static char g_err[160];

const char *fv_json_error(void)
{
    return g_err;
}

static fv_json *fail(struct ps *ps, const char *msg)
{
    snprintf(ps->err, sizeof ps->err, "%s", msg);
    return NULL;
}

static void skip(struct ps *ps)
{
    while (ps->p < ps->end) {
        char c = *ps->p;
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r')
            break;
        ps->p++;
    }
}

static fv_json *make_node(struct ps *ps, int type)
{
    fv_json *j = calloc(1, sizeof *j);
    if (!j)
        return fail(ps, "out of memory");
    j->type = type;
    return j;
}

void fv_json_free(fv_json *j)
{
    size_t i;

    if (!j)
        return;
    for (i = 0; i < j->np; i++) {
        free(j->pairs[i].key);
        fv_json_free(j->pairs[i].val);
    }
    free(j->pairs);
    for (i = 0; i < j->ni; i++)
        fv_json_free(j->items[i]);
    free(j->items);
    free(j->str);
    free(j->src);
    free(j);
}

static int hex_nibble(int c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static int append_utf8(fv_buf *b, unsigned long cp)
{
    unsigned char tmp[4];
    size_t n = 0;

    if (cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))
        cp = 0xFFFD;
    if (cp < 0x80) {
        tmp[0] = (unsigned char)cp;
        n = 1;
    } else if (cp < 0x800) {
        tmp[0] = (unsigned char)(0xC0 | (cp >> 6));
        tmp[1] = (unsigned char)(0x80 | (cp & 0x3F));
        n = 2;
    } else if (cp < 0x10000) {
        tmp[0] = (unsigned char)(0xE0 | (cp >> 12));
        tmp[1] = (unsigned char)(0x80 | ((cp >> 6) & 0x3F));
        tmp[2] = (unsigned char)(0x80 | (cp & 0x3F));
        n = 3;
    } else {
        tmp[0] = (unsigned char)(0xF0 | (cp >> 18));
        tmp[1] = (unsigned char)(0x80 | ((cp >> 12) & 0x3F));
        tmp[2] = (unsigned char)(0x80 | ((cp >> 6) & 0x3F));
        tmp[3] = (unsigned char)(0x80 | (cp & 0x3F));
        n = 4;
    }
    return fv_buf_add(b, (const char *)tmp, n);
}

static fv_json *parse_value(struct ps *ps);

static fv_json *parse_string(struct ps *ps)
{
    fv_json *j;
    fv_buf b;

    if (ps->p >= ps->end || *ps->p != '"')
        return fail(ps, "expected string");
    ps->p++;
    j = make_node(ps, FVJ_STR);
    if (!j)
        return NULL;
    fv_buf_init(&b);
    while (ps->p < ps->end) {
        unsigned char c = (unsigned char)*ps->p++;
        if (c == '"') {
            j->str = fv_buf_steal(&b);
            if (!j->str) {
                fv_json_free(j);
                return fail(ps, "out of memory");
            }
            return j;
        }
        if (c == '\\') {
            unsigned char e;
            if (ps->p >= ps->end) {
                fv_buf_free(&b);
                fv_json_free(j);
                return fail(ps, "truncated escape");
            }
            e = (unsigned char)*ps->p++;
            if (e == '"' || e == '\\' || e == '/') {
                if (fv_buf_putc(&b, (char)e) != 0) {
                    fv_buf_free(&b);
                    fv_json_free(j);
                    return fail(ps, "out of memory");
                }
            } else if (e == 'b') {
                if (fv_buf_putc(&b, '\b') != 0) {
                    fv_buf_free(&b);
                    fv_json_free(j);
                    return fail(ps, "out of memory");
                }
            } else if (e == 'f') {
                if (fv_buf_putc(&b, '\f') != 0) {
                    fv_buf_free(&b);
                    fv_json_free(j);
                    return fail(ps, "out of memory");
                }
            } else if (e == 'n') {
                if (fv_buf_putc(&b, '\n') != 0) {
                    fv_buf_free(&b);
                    fv_json_free(j);
                    return fail(ps, "out of memory");
                }
            } else if (e == 'r') {
                if (fv_buf_putc(&b, '\r') != 0) {
                    fv_buf_free(&b);
                    fv_json_free(j);
                    return fail(ps, "out of memory");
                }
            } else if (e == 't') {
                if (fv_buf_putc(&b, '\t') != 0) {
                    fv_buf_free(&b);
                    fv_json_free(j);
                    return fail(ps, "out of memory");
                }
            } else if (e == 'u') {
                int i;
                unsigned long cp = 0;
                if (ps->p + 4 > ps->end) {
                    fv_buf_free(&b);
                    fv_json_free(j);
                    return fail(ps, "truncated unicode escape");
                }
                for (i = 0; i < 4; i++) {
                    int h = hex_nibble((unsigned char)ps->p[i]);
                    if (h < 0) {
                        fv_buf_free(&b);
                        fv_json_free(j);
                        return fail(ps, "bad unicode escape");
                    }
                    cp = (cp << 4) | (unsigned)h;
                }
                ps->p += 4;
                if (cp >= 0xD800 && cp <= 0xDBFF && ps->p + 6 <= ps->end && ps->p[0] == '\\' && ps->p[1] == 'u') {
                    unsigned long lo = 0;
                    for (i = 0; i < 4; i++) {
                        int h = hex_nibble((unsigned char)ps->p[2 + i]);
                        if (h < 0) {
                            lo = 0;
                            break;
                        }
                        lo = (lo << 4) | (unsigned)h;
                    }
                    if (lo >= 0xDC00 && lo <= 0xDFFF) {
                        ps->p += 6;
                        cp = 0x10000 + (((cp - 0xD800) << 10) | (lo - 0xDC00));
                    }
                }
                if (append_utf8(&b, cp) != 0) {
                    fv_buf_free(&b);
                    fv_json_free(j);
                    return fail(ps, "out of memory");
                }
            } else {
                fv_buf_free(&b);
                fv_json_free(j);
                return fail(ps, "bad escape");
            }
        } else if (c < 0x20) {
            fv_buf_free(&b);
            fv_json_free(j);
            return fail(ps, "raw control character in string");
        } else if (fv_buf_putc(&b, (char)c) != 0) {
            fv_buf_free(&b);
            fv_json_free(j);
            return fail(ps, "out of memory");
        }
    }
    fv_buf_free(&b);
    fv_json_free(j);
    return fail(ps, "unterminated string");
}

static fv_json *parse_number(struct ps *ps)
{
    const char *start = ps->p;
    int is_int = 1;
    fv_json *j;
    char *end = NULL;

    if (ps->p < ps->end && *ps->p == '-')
        ps->p++;
    if (ps->p >= ps->end || !isdigit((unsigned char)*ps->p))
        return fail(ps, "bad number");
    if (*ps->p == '0') {
        ps->p++;
    } else {
        while (ps->p < ps->end && isdigit((unsigned char)*ps->p))
            ps->p++;
    }
    if (ps->p < ps->end && *ps->p == '.') {
        is_int = 0;
        ps->p++;
        if (ps->p >= ps->end || !isdigit((unsigned char)*ps->p))
            return fail(ps, "bad number");
        while (ps->p < ps->end && isdigit((unsigned char)*ps->p))
            ps->p++;
    }
    if (ps->p < ps->end && (*ps->p == 'e' || *ps->p == 'E')) {
        is_int = 0;
        ps->p++;
        if (ps->p < ps->end && (*ps->p == '+' || *ps->p == '-'))
            ps->p++;
        if (ps->p >= ps->end || !isdigit((unsigned char)*ps->p))
            return fail(ps, "bad number");
        while (ps->p < ps->end && isdigit((unsigned char)*ps->p))
            ps->p++;
    }
    j = make_node(ps, FVJ_NUM);
    if (!j)
        return NULL;
    j->str = malloc((size_t)(ps->p - start) + 1);
    if (!j->str) {
        fv_json_free(j);
        return fail(ps, "out of memory");
    }
    memcpy(j->str, start, (size_t)(ps->p - start));
    j->str[ps->p - start] = '\0';
    if (is_int) {
        long long v = strtoll(j->str, &end, 10);
        if (end && *end == '\0') {
            j->num = v;
            j->num_ok = 1;
        }
    }
    return j;
}

static int literal(struct ps *ps, const char *lit)
{
    size_t n = strlen(lit);
    if ((size_t)(ps->end - ps->p) < n || memcmp(ps->p, lit, n) != 0)
        return 0;
    ps->p += n;
    return 1;
}

static fv_json *parse_object(struct ps *ps)
{
    fv_json *j;

    if (ps->p >= ps->end || *ps->p != '{')
        return fail(ps, "expected object");
    if (++ps->depth > 32)
        return fail(ps, "object nested too deeply");
    ps->p++;
    j = make_node(ps, FVJ_OBJ);
    if (!j)
        return NULL;
    skip(ps);
    if (ps->p < ps->end && *ps->p == '}') {
        ps->p++;
        ps->depth--;
        return j;
    }
    for (;;) {
        fv_json *key;
        fv_json *val;
        struct fv_pair *np;

        skip(ps);
        key = parse_string(ps);
        if (!key) {
            fv_json_free(j);
            return NULL;
        }
        skip(ps);
        if (ps->p >= ps->end || *ps->p != ':') {
            fv_json_free(key);
            fv_json_free(j);
            return fail(ps, "expected colon");
        }
        ps->p++;
        val = parse_value(ps);
        if (!val) {
            fv_json_free(key);
            fv_json_free(j);
            return NULL;
        }
        np = realloc(j->pairs, (j->np + 1) * sizeof *np);
        if (!np) {
            fv_json_free(key);
            fv_json_free(val);
            fv_json_free(j);
            return fail(ps, "out of memory");
        }
        j->pairs = np;
        j->pairs[j->np].key = key->str;
        key->str = NULL;
        fv_json_free(key);
        j->pairs[j->np].val = val;
        j->np++;
        skip(ps);
        if (ps->p < ps->end && *ps->p == ',') {
            ps->p++;
            continue;
        }
        if (ps->p < ps->end && *ps->p == '}') {
            ps->p++;
            ps->depth--;
            return j;
        }
        fv_json_free(j);
        return fail(ps, "expected comma or end of object");
    }
}

static fv_json *parse_array(struct ps *ps)
{
    fv_json *j;

    if (ps->p >= ps->end || *ps->p != '[')
        return fail(ps, "expected array");
    if (++ps->depth > 32)
        return fail(ps, "array nested too deeply");
    ps->p++;
    j = make_node(ps, FVJ_ARR);
    if (!j)
        return NULL;
    skip(ps);
    if (ps->p < ps->end && *ps->p == ']') {
        ps->p++;
        ps->depth--;
        return j;
    }
    for (;;) {
        fv_json *val;
        fv_json **ni;

        val = parse_value(ps);
        if (!val) {
            fv_json_free(j);
            return NULL;
        }
        ni = realloc(j->items, (j->ni + 1) * sizeof *ni);
        if (!ni) {
            fv_json_free(val);
            fv_json_free(j);
            return fail(ps, "out of memory");
        }
        j->items = ni;
        j->items[j->ni++] = val;
        skip(ps);
        if (ps->p < ps->end && *ps->p == ',') {
            ps->p++;
            continue;
        }
        if (ps->p < ps->end && *ps->p == ']') {
            ps->p++;
            ps->depth--;
            return j;
        }
        fv_json_free(j);
        return fail(ps, "expected comma or end of array");
    }
}

static fv_json *parse_value(struct ps *ps)
{
    const char *start;
    fv_json *j = NULL;

    skip(ps);
    if (ps->p >= ps->end)
        return fail(ps, "unexpected end");
    start = ps->p;
    if (*ps->p == '"')
        j = parse_string(ps);
    else if (*ps->p == '{')
        j = parse_object(ps);
    else if (*ps->p == '[')
        j = parse_array(ps);
    else if (*ps->p == 't') {
        if (!literal(ps, "true"))
            return fail(ps, "expected true");
        j = make_node(ps, FVJ_BOOL);
        if (j)
            j->bool_val = 1;
    } else if (*ps->p == 'f') {
        if (!literal(ps, "false"))
            return fail(ps, "expected false");
        j = make_node(ps, FVJ_BOOL);
    } else if (*ps->p == 'n') {
        if (!literal(ps, "null"))
            return fail(ps, "expected null");
        j = make_node(ps, FVJ_NULL);
    } else if (*ps->p == '-' || isdigit((unsigned char)*ps->p)) {
        j = parse_number(ps);
    } else {
        return fail(ps, "invalid value");
    }
    if (j) {
        j->raw_start = start;
        j->raw_end = ps->p;
    }
    return j;
}

fv_json *fv_json_parse(const char *text, size_t len)
{
    struct ps ps;
    char *src;
    fv_json *j;

    g_err[0] = '\0';
    if (!text) {
        snprintf(g_err, sizeof g_err, "empty document");
        return NULL;
    }
    src = malloc(len + 1);
    if (!src) {
        snprintf(g_err, sizeof g_err, "out of memory");
        return NULL;
    }
    memcpy(src, text, len);
    src[len] = '\0';
    memset(&ps, 0, sizeof ps);
    ps.p = src;
    ps.end = src + len;
    j = parse_value(&ps);
    if (!j) {
        snprintf(g_err, sizeof g_err, "%s", ps.err[0] ? ps.err : "invalid json");
        free(src);
        return NULL;
    }
    skip(&ps);
    if (ps.p != ps.end) {
        snprintf(g_err, sizeof g_err, "trailing data");
        fv_json_free(j);
        free(src);
        return NULL;
    }
    j->src = src;
    return j;
}

const fv_json *fv_json_object_get(const fv_json *j, const char *key)
{
    size_t i;

    if (!j || j->type != FVJ_OBJ || !key)
        return NULL;
    for (i = 0; i < j->np; i++) {
        if (strcmp(j->pairs[i].key, key) == 0)
            return j->pairs[i].val;
    }
    return NULL;
}

int fv_json_is_null(const fv_json *j)
{
    return j && j->type == FVJ_NULL;
}

int fv_json_is_object(const fv_json *j)
{
    return j && j->type == FVJ_OBJ;
}

int fv_json_is_array(const fv_json *j)
{
    return j && j->type == FVJ_ARR;
}

int fv_json_bool(const fv_json *j, int *out)
{
    if (!j || j->type != FVJ_BOOL || !out)
        return 0;
    *out = j->bool_val;
    return 1;
}

size_t fv_json_array_len(const fv_json *j)
{
    if (!j || j->type != FVJ_ARR)
        return 0;
    return j->ni;
}

const fv_json *fv_json_array_get(const fv_json *j, size_t i)
{
    if (!j || j->type != FVJ_ARR || i >= j->ni)
        return NULL;
    return j->items[i];
}

const char *fv_json_string(const fv_json *j)
{
    if (!j || j->type != FVJ_STR)
        return NULL;
    return j->str ? j->str : "";
}

int fv_json_i64(const fv_json *j, long long *out)
{
    if (!j || j->type != FVJ_NUM || !j->num_ok || !out)
        return 0;
    *out = j->num;
    return 1;
}

const char *fv_json_raw(const fv_json *j, size_t *len)
{
    if (!j || !j->raw_start || !j->raw_end || j->raw_end < j->raw_start)
        return NULL;
    if (len)
        *len = (size_t)(j->raw_end - j->raw_start);
    return j->raw_start;
}
