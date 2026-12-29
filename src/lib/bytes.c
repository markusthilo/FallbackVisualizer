#include "util.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define FV_EPOCH_1601 11644473600LL
#define FV_EPOCH_2001 978307200LL
#define FV_TIME_MAX 8000000000LL /* year 2223: later than any clock worth showing */

int fv_buf_printf(fv_buf *b, const char *fmt, ...)
{
    char small[512];
    char *big;
    va_list ap;
    int n;
    int rc;

    va_start(ap, fmt);
    n = vsnprintf(small, sizeof small, fmt, ap);
    va_end(ap);
    if (n < 0)
        return -1;
    if ((size_t)n < sizeof small)
        return fv_buf_add(b, small, (size_t)n);
    big = malloc((size_t)n + 1);
    if (!big)
        return -1;
    va_start(ap, fmt);
    vsnprintf(big, (size_t)n + 1, fmt, ap);
    va_end(ap);
    rc = fv_buf_add(b, big, (size_t)n);
    free(big);
    return rc;
}

unsigned fv_le16(const unsigned char *p)
{
    return (unsigned)p[0] | ((unsigned)p[1] << 8);
}

uint32_t fv_le32(const unsigned char *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

uint64_t fv_le64(const unsigned char *p)
{
    return (uint64_t)fv_le32(p) | ((uint64_t)fv_le32(p + 4) << 32);
}

unsigned fv_be16(const unsigned char *p)
{
    return ((unsigned)p[0] << 8) | (unsigned)p[1];
}

uint32_t fv_be32(const unsigned char *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

uint64_t fv_be64(const unsigned char *p)
{
    return ((uint64_t)fv_be32(p) << 32) | (uint64_t)fv_be32(p + 4);
}

static int time_ok(long long t, long long *out)
{
    if (t <= 0 || t > FV_TIME_MAX)
        return 0;
    *out = t;
    return 1;
}

int fv_filetime_unix(uint64_t filetime, long long *out)
{
    if (filetime == 0 || filetime > (uint64_t)INT64_MAX)
        return 0;
    return time_ok((long long)(filetime / 10000000ULL) - FV_EPOCH_1601, out);
}

int fv_webkit_unix(long long micros, long long *out)
{
    if (micros <= 0)
        return 0;
    return time_ok(micros / 1000000LL - FV_EPOCH_1601, out);
}

int fv_prtime_unix(long long micros, long long *out)
{
    if (micros <= 0)
        return 0;
    return time_ok(micros / 1000000LL, out);
}

int fv_mactime_unix(double seconds, long long *out)
{
    if (!(seconds > -FV_EPOCH_2001) || seconds > (double)FV_TIME_MAX)
        return 0;
    return time_ok((long long)seconds + FV_EPOCH_2001, out);
}

/* Days from 1970-01-01 to a proleptic Gregorian date. */
static long long days_from_civil(long long y, int m, int d)
{
    long long era;
    long long yoe;
    long long doy;
    long long doe;

    y -= m <= 2;
    era = (y >= 0 ? y : y - 399) / 400;
    yoe = y - era * 400;
    doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

long long fv_timegm(int year, int mon, int day, int hour, int min, int sec)
{
    return days_from_civil(year, mon, day) * 86400LL + hour * 3600LL + min * 60LL + sec;
}

int fv_dostime_unix(unsigned date, unsigned time, long long *out)
{
    int year = 1980 + (int)((date >> 9) & 0x7f);
    int mon = (int)((date >> 5) & 0x0f);
    int day = (int)(date & 0x1f);
    int hour = (int)((time >> 11) & 0x1f);
    int min = (int)((time >> 5) & 0x3f);
    int sec = (int)(time & 0x1f) * 2;

    if (date == 0 || mon < 1 || mon > 12 || day < 1 || day > 31 || hour > 23 || min > 59 || sec > 59)
        return 0;
    return time_ok(fv_timegm(year, mon, day, hour, min, sec), out);
}

static int digits(const char *s, int n, int *out)
{
    int v = 0;
    int i;

    for (i = 0; i < n; i++) {
        if (!isdigit((unsigned char)s[i]))
            return 0;
        v = v * 10 + (s[i] - '0');
    }
    *out = v;
    return 1;
}

int fv_iso_unix(const char *text, long long *out)
{
    int year, mon, day;
    int hour = 0, min = 0, sec = 0;
    long long t;
    const char *p = text;

    if (!p)
        return 0;
    while (*p == ' ' || *p == '\t')
        p++;
    if (strlen(p) < 10 || !digits(p, 4, &year) || p[4] != '-' || !digits(p + 5, 2, &mon) || p[7] != '-' ||
        !digits(p + 8, 2, &day))
        return 0;
    if (mon < 1 || mon > 12 || day < 1 || day > 31)
        return 0;
    p += 10;
    if ((*p == 'T' || *p == ' ') && strlen(p) >= 6 && digits(p + 1, 2, &hour) && p[3] == ':' && digits(p + 4, 2, &min)) {
        p += 6;
        if (*p == ':' && strlen(p) >= 3 && digits(p + 1, 2, &sec))
            p += 3;
        if (*p == '.' || *p == ',') {
            p++;
            while (isdigit((unsigned char)*p))
                p++;
        }
    }
    if (hour > 23 || min > 59 || sec > 60)
        return 0;
    t = fv_timegm(year, mon, day, hour, min, sec);
    if ((*p == '+' || *p == '-') && strlen(p) >= 3) {
        int oh = 0, om = 0;
        int sign = *p == '-' ? -1 : 1;
        if (digits(p + 1, 2, &oh)) {
            const char *q = p + 3;
            if (*q == ':')
                q++;
            if (strlen(q) >= 2)
                digits(q, 2, &om);
            t -= sign * (oh * 3600LL + om * 60LL);
        }
    }
    return time_ok(t, out);
}

void fv_time_iso(long long unix_seconds, char *out, size_t outlen)
{
    time_t t = (time_t)unix_seconds;
    struct tm tm;

    if (!out || outlen == 0)
        return;
    out[0] = '\0';
    if (!gmtime_r(&t, &tm))
        return;
    if (strftime(out, outlen, "%Y-%m-%dT%H:%M:%SZ", &tm) == 0)
        out[0] = '\0';
}

static size_t put_utf8(uint32_t cp, char *out, size_t room)
{
    if (cp < 0x80) {
        if (room < 1)
            return 0;
        out[0] = (char)cp;
        return 1;
    }
    if (cp < 0x800) {
        if (room < 2)
            return 0;
        out[0] = (char)(0xC0 | (cp >> 6));
        out[1] = (char)(0x80 | (cp & 0x3F));
        return 2;
    }
    if (cp < 0x10000) {
        if (room < 3)
            return 0;
        out[0] = (char)(0xE0 | (cp >> 12));
        out[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[2] = (char)(0x80 | (cp & 0x3F));
        return 3;
    }
    if (room < 4)
        return 0;
    out[0] = (char)(0xF0 | (cp >> 18));
    out[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
    out[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
    out[3] = (char)(0x80 | (cp & 0x3F));
    return 4;
}

size_t fv_utf16le_utf8(const unsigned char *s, size_t nbytes, char *out, size_t outlen)
{
    size_t i = 0;
    size_t o = 0;

    if (!out || outlen == 0)
        return 0;
    while (s && i + 1 < nbytes) {
        uint32_t cp = fv_le16(s + i);
        size_t wrote;

        i += 2;
        if (cp == 0)
            break;
        if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < nbytes) {
            uint32_t lo = fv_le16(s + i);
            if (lo >= 0xDC00 && lo <= 0xDFFF) {
                cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                i += 2;
            } else {
                cp = 0xFFFD;
            }
        } else if (cp >= 0xD800 && cp <= 0xDFFF) {
            cp = 0xFFFD;
        }
        if (cp < 0x20 && cp != '\n' && cp != '\r' && cp != '\t')
            cp = ' ';
        wrote = put_utf8(cp, out + o, outlen - 1 - o);
        if (wrote == 0)
            break;
        o += wrote;
    }
    out[o] = '\0';
    return o;
}

char *fv_utf16le_dup(const unsigned char *s, size_t nbytes)
{
    size_t room = nbytes / 2 * 3 + 1;
    char *out = malloc(room);

    if (!out)
        return NULL;
    fv_utf16le_utf8(s, nbytes, out, room);
    return out;
}

size_t fv_latin1_utf8(const unsigned char *s, size_t n, char *out, size_t outlen)
{
    size_t i;
    size_t o = 0;

    if (!out || outlen == 0)
        return 0;
    for (i = 0; s && i < n && s[i]; i++) {
        uint32_t cp = s[i];
        size_t wrote;
        if (cp < 0x20 && cp != '\n' && cp != '\r' && cp != '\t')
            cp = ' ';
        wrote = put_utf8(cp, out + o, outlen - 1 - o);
        if (wrote == 0)
            break;
        o += wrote;
    }
    out[o] = '\0';
    return o;
}

/* Length of a well-formed UTF-8 sequence at p, or 0. */
static size_t utf8_seq(const unsigned char *p, size_t n)
{
    unsigned char c = p[0];

    if (c < 0x80)
        return 1;
    if (c >= 0xC2 && c <= 0xDF)
        return n >= 2 && (p[1] & 0xC0) == 0x80 ? 2 : 0;
    if ((c & 0xF0) == 0xE0) {
        if (n < 3 || (p[1] & 0xC0) != 0x80 || (p[2] & 0xC0) != 0x80)
            return 0;
        if ((c == 0xE0 && p[1] < 0xA0) || (c == 0xED && p[1] >= 0xA0))
            return 0;
        return 3;
    }
    if (c >= 0xF0 && c <= 0xF4) {
        if (n < 4 || (p[1] & 0xC0) != 0x80 || (p[2] & 0xC0) != 0x80 || (p[3] & 0xC0) != 0x80)
            return 0;
        if ((c == 0xF0 && p[1] < 0x90) || (c == 0xF4 && p[1] >= 0x90))
            return 0;
        return 4;
    }
    return 0;
}

/*
 * PostgreSQL refuses text that is not UTF-8, and one refused row fails the
 * whole ingest. Every string taken from evidence goes through here.
 */
char *fv_utf8_clean(const char *s, size_t n, int plain_text)
{
    const unsigned char *p = (const unsigned char *)s;
    char *out;
    size_t i = 0;
    size_t o = 0;

    if (!s)
        n = 0;
    if (n > ((size_t)-1 - 1) / 3)
        return NULL;
    out = malloc(n * 3 + 1);
    if (!out)
        return NULL;
    while (i < n) {
        unsigned char c = p[i];
        size_t len;

        if (c == 0 || c == 0x7f || (plain_text && c < 0x20 && c != '\n' && c != '\r' && c != '\t')) {
            out[o++] = ' ';
            i++;
            continue;
        }
        len = utf8_seq(p + i, n - i);
        if (len == 0) {
            out[o++] = (char)0xEF;
            out[o++] = (char)0xBF;
            out[o++] = (char)0xBD;
            i++;
            continue;
        }
        memcpy(out + o, p + i, len);
        o += len;
        i += len;
    }
    out[o] = '\0';
    return out;
}

int fv_ieq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b))
            return 0;
        a++;
        b++;
    }
    return *a == *b;
}

int fv_istarts(const char *s, const char *prefix)
{
    if (!s || !prefix)
        return 0;
    while (*prefix) {
        if (tolower((unsigned char)*s) != tolower((unsigned char)*prefix))
            return 0;
        s++;
        prefix++;
    }
    return 1;
}

int fv_iends(const char *s, const char *suffix)
{
    size_t a;
    size_t b;

    if (!s || !suffix)
        return 0;
    a = strlen(s);
    b = strlen(suffix);
    return a >= b && fv_ieq(s + a - b, suffix);
}

const char *fv_ifind(const char *haystack, const char *needle)
{
    size_t n;

    if (!haystack || !needle)
        return NULL;
    n = strlen(needle);
    if (n == 0)
        return haystack;
    for (; *haystack; haystack++) {
        size_t i;
        for (i = 0; i < n; i++) {
            if (!haystack[i] || tolower((unsigned char)haystack[i]) != tolower((unsigned char)needle[i]))
                break;
        }
        if (i == n)
            return haystack;
    }
    return NULL;
}

const char *fv_ext(const char *name)
{
    const char *slash;
    const char *dot;

    if (!name)
        return "";
    slash = strrchr(name, '/');
    if (slash)
        name = slash + 1;
    dot = strrchr(name, '.');
    if (!dot || dot == name)
        return "";
    return dot + 1;
}

const unsigned char *fv_memfind(const unsigned char *hay, size_t hay_len, const char *needle, size_t needle_len)
{
    const unsigned char *p = hay;
    size_t left = hay_len;

    if (!hay || !needle || needle_len == 0)
        return NULL;
    while (left >= needle_len) {
        const unsigned char *hit = memchr(p, (unsigned char)needle[0], left - needle_len + 1);
        if (!hit)
            return NULL;
        if (memcmp(hit, needle, needle_len) == 0)
            return hit;
        left -= (size_t)(hit - p) + 1;
        p = hit + 1;
    }
    return NULL;
}

unsigned char *fv_slurp(const char *path, size_t limit, size_t *len)
{
    struct stat st;
    unsigned char *buf;
    size_t got = 0;
    int fd;

    if (len)
        *len = 0;
    if (!path)
        return NULL;
    fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)limit) {
        close(fd);
        return NULL;
    }
    buf = malloc((size_t)st.st_size + 1);
    if (!buf) {
        close(fd);
        return NULL;
    }
    while (got < (size_t)st.st_size) {
        ssize_t n = read(fd, buf + got, (size_t)st.st_size - got);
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
    buf[got] = 0;
    if (len)
        *len = got;
    return buf;
}

const unsigned char *fv_map(const char *path, size_t *len)
{
    struct stat st;
    void *map;
    int fd;

    if (len)
        *len = 0;
    if (!path)
        return NULL;
    fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
        close(fd);
        return NULL;
    }
    map = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (map == MAP_FAILED)
        return NULL;
    if (len)
        *len = (size_t)st.st_size;
    return map;
}

void fv_unmap(const unsigned char *data, size_t len)
{
    if (data && len)
        munmap((void *)data, len);
}
