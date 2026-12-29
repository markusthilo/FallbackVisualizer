#ifndef FV_UTIL_H
#define FV_UTIL_H

#include <stddef.h>
#include <stdint.h>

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
int fv_buf_printf(fv_buf *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
char *fv_buf_steal(fv_buf *b);

char *fv_strdup(const char *s);

/* Integers as they are stored in evidence. The caller checks the bounds. */
unsigned fv_le16(const unsigned char *p);
uint32_t fv_le32(const unsigned char *p);
uint64_t fv_le64(const unsigned char *p);
unsigned fv_be16(const unsigned char *p);
uint32_t fv_be32(const unsigned char *p);
uint64_t fv_be64(const unsigned char *p);

/* Clocks found in evidence, converted to unix seconds. Each returns 0 for a value that is unset or absurd. */
int fv_filetime_unix(uint64_t filetime, long long *out);   /* 100 ns since 1601 */
int fv_webkit_unix(long long micros, long long *out);      /* microseconds since 1601 */
int fv_prtime_unix(long long micros, long long *out);      /* microseconds since 1970 */
int fv_mactime_unix(double seconds, long long *out);       /* seconds since 2001 */
int fv_dostime_unix(unsigned date, unsigned time, long long *out);
int fv_iso_unix(const char *text, long long *out);         /* 2024-01-31T12:00:00Z */
long long fv_timegm(int year, int mon, int day, int hour, int min, int sec);
void fv_time_iso(long long unix_seconds, char *out, size_t outlen);

/* Text from evidence. Output is always terminated and always valid UTF-8. */
size_t fv_utf16le_utf8(const unsigned char *s, size_t nbytes, char *out, size_t outlen);
char *fv_utf16le_dup(const unsigned char *s, size_t nbytes);
size_t fv_latin1_utf8(const unsigned char *s, size_t n, char *out, size_t outlen);
char *fv_utf8_clean(const char *s, size_t n, int plain_text);

int fv_ieq(const char *a, const char *b);
int fv_iends(const char *s, const char *suffix);
int fv_istarts(const char *s, const char *prefix);
const char *fv_ifind(const char *haystack, const char *needle);
const char *fv_ext(const char *name);
const unsigned char *fv_memfind(const unsigned char *hay, size_t hay_len, const char *needle, size_t needle_len);

/* The content of a file. fv_slurp refuses files above the limit. fv_map does not copy. */
unsigned char *fv_slurp(const char *path, size_t limit, size_t *len);
const unsigned char *fv_map(const char *path, size_t *len);
void fv_unmap(const unsigned char *data, size_t len);

#endif
