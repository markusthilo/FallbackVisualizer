#include "util.h"

#include "fv.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void fv_buf_init(fv_buf *b)
{
    b->d = NULL;
    b->n = 0;
    b->cap = 0;
}

void fv_buf_free(fv_buf *b)
{
    free(b->d);
    fv_buf_init(b);
}

static int fv_buf_reserve(fv_buf *b, size_t extra)
{
    size_t need;
    size_t cap;
    char *d;

    if (extra > (size_t)-1 - b->n - 1)
        return -1;
    need = b->n + extra + 1;
    if (need <= b->cap)
        return 0;
    cap = b->cap ? b->cap : 64;
    while (cap < need) {
        if (cap > ((size_t)-1) / 2)
            return -1;
        cap *= 2;
    }
    d = realloc(b->d, cap);
    if (!d)
        return -1;
    b->d = d;
    b->cap = cap;
    return 0;
}

int fv_buf_add(fv_buf *b, const char *s, size_t n)
{
    if (fv_buf_reserve(b, n) != 0)
        return -1;
    if (n)
        memcpy(b->d + b->n, s, n);
    b->n += n;
    b->d[b->n] = '\0';
    return 0;
}

int fv_buf_cstr(fv_buf *b, const char *s)
{
    return fv_buf_add(b, s ? s : "", s ? strlen(s) : 0);
}

int fv_buf_putc(fv_buf *b, char c)
{
    return fv_buf_add(b, &c, 1);
}

int fv_buf_json_string(fv_buf *b, const char *s)
{
    const unsigned char *p;

    if (fv_buf_putc(b, '"') != 0)
        return -1;
    for (p = (const unsigned char *)(s ? s : ""); *p; p++) {
        char tmp[8];
        if (*p == '"' || *p == '\\') {
            if (fv_buf_putc(b, '\\') != 0 || fv_buf_putc(b, (char)*p) != 0)
                return -1;
        } else if (*p == '\n') {
            if (fv_buf_add(b, "\\n", 2) != 0)
                return -1;
        } else if (*p == '\r') {
            if (fv_buf_add(b, "\\r", 2) != 0)
                return -1;
        } else if (*p == '\t') {
            if (fv_buf_add(b, "\\t", 2) != 0)
                return -1;
        } else if (*p < 0x20) {
            snprintf(tmp, sizeof tmp, "\\u%04x", *p);
            if (fv_buf_add(b, tmp, 6) != 0)
                return -1;
        } else if (fv_buf_putc(b, (char)*p) != 0) {
            return -1;
        }
    }
    return fv_buf_putc(b, '"');
}

char *fv_buf_steal(fv_buf *b)
{
    char *d;

    if (!b->d) {
        d = malloc(1);
        if (d)
            d[0] = '\0';
        return d;
    }
    b->d[b->n] = '\0';
    d = b->d;
    b->d = NULL;
    b->n = 0;
    b->cap = 0;
    return d;
}

char *fv_strdup(const char *s)
{
    size_t n;
    char *d;

    if (!s)
        return NULL;
    n = strlen(s);
    d = malloc(n + 1);
    if (!d)
        return NULL;
    memcpy(d, s, n + 1);
    return d;
}

unsigned char *fv_read_content(const fv_record *rec, size_t limit, size_t *out_len)
{
    int fd;
    unsigned char *buf;
    size_t got = 0;

    if (out_len)
        *out_len = 0;
    if (!rec || !rec->abs_content || !rec->abs_content[0] || limit == 0)
        return NULL;
    fd = open(rec->abs_content, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    buf = malloc(limit);
    if (!buf) {
        close(fd);
        return NULL;
    }
    while (got < limit) {
        ssize_t n = read(fd, buf + got, limit - got);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            free(buf);
            close(fd);
            return NULL;
        }
        if (n == 0)
            break;
        got += (size_t)n;
    }
    close(fd);
    if (out_len)
        *out_len = got;
    return buf;
}
