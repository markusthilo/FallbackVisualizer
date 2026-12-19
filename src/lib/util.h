#ifndef FV_UTIL_H
#define FV_UTIL_H

#include <stddef.h>

typedef struct fv_buf {
    char *d;
    size_t n;
    size_t cap;
} fv_buf;

void fv_buf_init(fv_buf *b);
void fv_buf_free(fv_buf *b);
int fv_buf_add(fv_buf *b, const char *s, size_t n);
int fv_buf_cstr(fv_buf *b, const char *s);
int fv_buf_putc(fv_buf *b, char c);
int fv_buf_json_string(fv_buf *b, const char *s);
char *fv_buf_steal(fv_buf *b);

char *fv_strdup(const char *s);

#endif
