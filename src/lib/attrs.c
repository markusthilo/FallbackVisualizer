#include "fv.h"

#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct fv_item {
    char *key;
    char *val;
};

struct fv_attrs {
    struct fv_item *items;
    size_t n;
    size_t cap;
    char *cached;
};

fv_attrs *fv_attrs_new(void)
{
    return calloc(1, sizeof(fv_attrs));
}

void fv_attrs_free(fv_attrs *attrs)
{
    size_t i;

    if (!attrs)
        return;
    for (i = 0; i < attrs->n; i++) {
        free(attrs->items[i].key);
        free(attrs->items[i].val);
    }
    free(attrs->items);
    free(attrs->cached);
    free(attrs);
}

static void fv_attrs_put(fv_attrs *attrs, const char *key, char *val)
{
    size_t i;

    if (!attrs || !key || !val)
        return;
    free(attrs->cached);
    attrs->cached = NULL;
    for (i = 0; i < attrs->n; i++) {
        if (strcmp(attrs->items[i].key, key) == 0) {
            free(attrs->items[i].val);
            attrs->items[i].val = val;
            return;
        }
    }
    if (attrs->n == attrs->cap) {
        size_t cap = attrs->cap ? attrs->cap * 2 : 8;
        struct fv_item *ni = realloc(attrs->items, cap * sizeof *ni);
        if (!ni) {
            free(val);
            return;
        }
        attrs->items = ni;
        attrs->cap = cap;
    }
    attrs->items[attrs->n].key = fv_strdup(key);
    if (!attrs->items[attrs->n].key) {
        free(val);
        return;
    }
    attrs->items[attrs->n].val = val;
    attrs->n++;
}

void fv_attrs_str(fv_attrs *attrs, const char *key, const char *value)
{
    fv_buf b;
    char *clean;

    if (!value)
        return;
    clean = fv_utf8_clean(value, strlen(value), 0);
    if (!clean)
        return;
    fv_buf_init(&b);
    if (fv_buf_json_string(&b, clean) != 0) {
        free(clean);
        fv_buf_free(&b);
        return;
    }
    free(clean);
    fv_attrs_put(attrs, key, fv_buf_steal(&b));
}

void fv_attrs_i64(fv_attrs *attrs, const char *key, long long value)
{
    char tmp[32];

    snprintf(tmp, sizeof tmp, "%lld", value);
    fv_attrs_put(attrs, key, fv_strdup(tmp));
}

void fv_attrs_bool(fv_attrs *attrs, const char *key, int value)
{
    fv_attrs_put(attrs, key, fv_strdup(value ? "true" : "false"));
}

void fv_attrs_raw(fv_attrs *attrs, const char *key, const char *raw_json)
{
    const char *p;

    if (!raw_json)
        return;
    p = raw_json;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
        p++;
    if (*p != '{' && *p != '[' && *p != '"' && *p != '-' && *p != 't' && *p != 'f' && *p != 'n' &&
        !(*p >= '0' && *p <= '9'))
        return;
    fv_attrs_put(attrs, key, fv_strdup(raw_json));
}

const char *fv_attrs_json(fv_attrs *attrs)
{
    fv_buf b;
    size_t i;

    if (!attrs)
        return "{}";
    if (attrs->cached)
        return attrs->cached;
    fv_buf_init(&b);
    if (fv_buf_putc(&b, '{') != 0) {
        fv_buf_free(&b);
        return "{}";
    }
    for (i = 0; i < attrs->n; i++) {
        if (i && fv_buf_putc(&b, ',') != 0) {
            fv_buf_free(&b);
            return "{}";
        }
        if (fv_buf_json_string(&b, attrs->items[i].key) != 0 || fv_buf_putc(&b, ':') != 0 ||
            fv_buf_cstr(&b, attrs->items[i].val) != 0) {
            fv_buf_free(&b);
            return "{}";
        }
    }
    if (fv_buf_putc(&b, '}') != 0) {
        fv_buf_free(&b);
        return "{}";
    }
    attrs->cached = fv_buf_steal(&b);
    return attrs->cached ? attrs->cached : "{}";
}
