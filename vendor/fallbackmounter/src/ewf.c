#include "internal.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <zlib.h>

/*
 * Read-only decoder for EnCase EWF disk images (.E01, .S01) and EnCase 7
 * EWF2 disk images (.Ex01). Compressed chunks use zlib. Logical evidence
 * files and encrypted images are not a raw disk, so they are refused.
 */

#define EWF_MAX_SEGMENTS 20000
#define EWF_MAX_CHUNK (64u * 1024u * 1024u)
#define EWF2_ENCRYPTED 0x00000002u
#define EWF2_COMPRESSED 0x00000001u
#define EWF2_CHECKSUM 0x00000002u
#define EWF2_PATTERN 0x00000004u

struct ewf_run {
    int fd;
    uint64_t entries;
    uint32_t count;
    uint64_t first;
    uint64_t base;
    uint64_t end_limit;
    int wide;
};

struct fm_ewf {
    int *fds;
    int nfd;
    uint64_t media_size;
    uint32_t chunk_size;
    uint32_t bytes_per_sector;
    uint32_t sectors_per_chunk;
    struct ewf_run *runs;
    int nruns;
    int cap_runs;
    uint64_t next_chunk;
    int have_volume;
    int have_device;
    int have_case;
    int method;
    uint8_t *cache;
    uint32_t cache_len;
    uint64_t cache_idx;
    char md5[33];
    char sha1[41];
    char *meta;
    size_t meta_len;
    size_t meta_cap;
    pthread_mutex_t lock;
    int lock_ready;
};

static int read_at(int fd, void *buf, size_t n, uint64_t off)
{
    uint8_t *p = buf;
    size_t got = 0;

    while (got < n) {
        ssize_t r = pread(fd, p + got, n - got, (off_t)(off + got));
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (r == 0)
            return -1;
        got += (size_t)r;
    }
    return 0;
}

static int add_fd(struct fm_ewf *e, int fd)
{
    int *next = realloc(e->fds, (size_t)(e->nfd + 1) * sizeof(int));
    if (!next)
        return -1;
    e->fds = next;
    e->fds[e->nfd++] = fd;
    return e->nfd - 1;
}

static int add_run(struct fm_ewf *e, const struct ewf_run *run)
{
    if (e->nruns == e->cap_runs) {
        int cap = e->cap_runs ? e->cap_runs * 2 : 8;
        struct ewf_run *next = realloc(e->runs, (size_t)cap * sizeof(*next));
        if (!next)
            return -1;
        e->runs = next;
        e->cap_runs = cap;
    }
    e->runs[e->nruns++] = *run;
    return 0;
}

static int zlib_out(const uint8_t *in, size_t inlen, uint8_t *out, size_t outlen, size_t *produced)
{
    z_stream zs;
    int r;

    memset(&zs, 0, sizeof zs);
    if (inflateInit(&zs) != Z_OK)
        return -1;
    zs.next_in = (Bytef *)in;
    zs.avail_in = (uInt)inlen;
    zs.next_out = out;
    zs.avail_out = (uInt)outlen;
    r = inflate(&zs, Z_FINISH);
    if (produced)
        *produced = zs.total_out;
    inflateEnd(&zs);
    if (r != Z_STREAM_END && zs.total_out == 0)
        return -1;
    return 0;
}

static int set_chunk_size(struct fm_ewf *e, uint32_t spc, uint32_t bps, char *err, size_t errlen)
{
    uint64_t chunk;

    if (bps < 256 || bps > 8192 || spc == 0 || spc > (1024u * 1024u)) {
        snprintf(err, errlen, "EWF geometry is not usable");
        return -1;
    }
    chunk = (uint64_t)spc * bps;
    if (chunk == 0 || chunk > EWF_MAX_CHUNK) {
        snprintf(err, errlen, "EWF chunk size is not usable");
        return -1;
    }
    e->bytes_per_sector = bps;
    e->sectors_per_chunk = spc;
    e->chunk_size = (uint32_t)chunk;
    return 0;
}

static int parse_volume(struct fm_ewf *e, int fd, uint64_t data_off, uint64_t data_len, char *err,
                        size_t errlen)
{
    uint8_t buf[1052];
    uint32_t spc;
    uint32_t bps;
    uint64_t sectors;

    if (e->have_volume)
        return 0;
    if (data_len < 24) {
        snprintf(err, errlen, "EWF volume section is truncated");
        return -1;
    }
    if (data_len > sizeof buf)
        data_len = sizeof buf;
    memset(buf, 0, sizeof buf);
    if (read_at(fd, buf, (size_t)data_len, data_off) != 0) {
        snprintf(err, errlen, "cannot read EWF volume section");
        return -1;
    }
    if (data_len >= 1052 || (data_len >= 68 && data_len != 94)) {
        if (buf[0] == 0x0e) {
            snprintf(err, errlen, "logical evidence files (L01) are not a disk image");
            return -1;
        }
        spc = fm_le32(buf + 8);
        bps = fm_le32(buf + 12);
        sectors = fm_le64(buf + 16);
    } else {
        spc = fm_le32(buf + 8);
        bps = fm_le32(buf + 12);
        sectors = fm_le32(buf + 16);
    }
    if (sectors == 0 || (bps != 0 && sectors > UINT64_MAX / bps)) {
        snprintf(err, errlen, "EWF image contains no sectors");
        return -1;
    }
    if (set_chunk_size(e, spc, bps, err, errlen) != 0)
        return -1;
    e->media_size = sectors * bps;
    e->have_volume = 1;
    return 0;
}

static int hex_ok(const char *s)
{
    size_t i;
    if (!s || strlen(s) != 32)
        return 0;
    for (i = 0; i < 32; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
            return 0;
    }
    return 1;
}

static void store_md5(struct fm_ewf *e, const uint8_t raw[16])
{
    static const char *hexd = "0123456789abcdef";
    int i;
    int zero = 1;
    if (e->md5[0])
        return;
    for (i = 0; i < 16; i++) {
        if (raw[i])
            zero = 0;
        e->md5[i * 2] = hexd[raw[i] >> 4];
        e->md5[i * 2 + 1] = hexd[raw[i] & 0x0f];
    }
    e->md5[32] = '\0';
    if (zero)
        e->md5[0] = '\0';
}

static int meta_has(const struct fm_ewf *e, const char *key)
{
    size_t klen;
    const char *p;
    if (!e->meta || !key)
        return 0;
    klen = strlen(key);
    p = e->meta;
    while (*p) {
        if ((p == e->meta || p[-1] == '\n') && strncmp(p, key, klen) == 0 && p[klen] == '\t')
            return 1;
        p = strchr(p, '\n');
        if (!p)
            break;
        p++;
    }
    return 0;
}

static void meta_add(struct fm_ewf *e, const char *key, const char *value)
{
    size_t need;
    char *next;
    size_t cap;
    if (!e || !key || !key[0] || meta_has(e, key))
        return;
    if (!value)
        value = "";
    need = strlen(key) + 1 + strlen(value) + 1;
    if (e->meta_len + need + 1 > 12000)
        return;
    if (e->meta_len + need + 1 > e->meta_cap) {
        cap = e->meta_cap ? e->meta_cap * 2 : 1024;
        while (cap < e->meta_len + need + 1)
            cap *= 2;
        next = realloc(e->meta, cap);
        if (!next)
            return;
        e->meta = next;
        e->meta_cap = cap;
    }
    memcpy(e->meta + e->meta_len, key, strlen(key));
    e->meta_len += strlen(key);
    e->meta[e->meta_len++] = '\t';
    memcpy(e->meta + e->meta_len, value, strlen(value));
    e->meta_len += strlen(value);
    e->meta[e->meta_len++] = '\n';
    e->meta[e->meta_len] = '\0';
}

static void meta_add_stamp(struct fm_ewf *e, const char *key, const char *value)
{
    char shown[80];
    char *end = NULL;
    unsigned long long v;
    time_t sec;
    struct tm tm;
    if (!value || !value[0]) {
        meta_add(e, key, value);
        return;
    }
    v = strtoull(value, &end, 10);
    if (!end || *end || end == value || strlen(value) < 10 || v < 631152000ull || v > 4102444800ull) {
        meta_add(e, key, value);
        return;
    }
    sec = (time_t)v;
    if (!gmtime_r(&sec, &tm)) {
        meta_add(e, key, value);
        return;
    }
    snprintf(shown, sizeof shown, "%s (%04d-%02d-%02d %02d:%02d:%02d UTC)", value, tm.tm_year + 1900, tm.tm_mon + 1,
             tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);
    meta_add(e, key, shown);
}

static const char *meta_key(const char *section, const char *id, char *buf, size_t buflen)
{
    if (strcmp(section, "main") == 0) {
        if (strcmp(id, "a") == 0)
            return "description";
        if (strcmp(id, "c") == 0)
            return "case_number";
        if (strcmp(id, "n") == 0)
            return "evidence_number";
        if (strcmp(id, "e") == 0)
            return "examiner_name";
        if (strcmp(id, "t") == 0)
            return "notes";
        if (strcmp(id, "md") == 0)
            return "model";
        if (strcmp(id, "sn") == 0)
            return "serial_number";
        if (strcmp(id, "av") == 0)
            return "acquiry_software_version";
        if (strcmp(id, "ov") == 0)
            return "acquiry_operating_system";
        if (strcmp(id, "m") == 0)
            return "acquiry_date";
        if (strcmp(id, "u") == 0)
            return "system_date";
        if (strcmp(id, "p") == 0)
            return "password";
        if (strcmp(id, "dc") == 0)
            return "error";
        if (strcmp(id, "ts") == 0)
            return "sector_count";
        if (strcmp(id, "bp") == 0)
            return "bytes_per_sector";
        if (strcmp(id, "sb") == 0)
            return "sectors_per_chunk";
        if (strcmp(id, "md5") == 0)
            return "md5";
    }
    snprintf(buf, buflen, "%s.%s", section, id);
    return buf;
}

static int field_at(const char *line, int index, char *dst, size_t dstlen)
{
    int i = 0;
    const char *p = line;
    dst[0] = '\0';
    while (*p && i < index) {
        if (*p == '\t')
            i++;
        p++;
    }
    if (i != index)
        return -1;
    i = 0;
    while (p[i] && p[i] != '\t' && (size_t)i + 1 < dstlen) {
        dst[i] = p[i];
        i++;
    }
    dst[i] = '\0';
    return 0;
}

static int line_number(const char *s)
{
    if (!s || !s[0])
        return 0;
    while (*s) {
        if (*s < '0' || *s > '9')
            return 0;
        s++;
    }
    return 1;
}

static void parse_header_pairs(struct fm_ewf *e, char *text)
{
    char *lines[160];
    int n = 0;
    int i = 0;
    char *p = text;
    if (!text)
        return;
    while (n < (int)(sizeof lines / sizeof lines[0]) && p && *p) {
        char *nl = strchr(p, '\n');
        size_t len;
        if (nl)
            *nl = '\0';
        if (p[0] == '\r')
            p++;
        len = strlen(p);
        if (len && p[len - 1] == '\r')
            p[len - 1] = '\0';
        lines[n++] = p;
        if (!nl)
            break;
        p = nl + 1;
    }
    if (n > 0 && line_number(lines[0]))
        i = 1;
    while (i < n) {
        const char *section = lines[i++];
        char *ids;
        char *vals;
        int k;
        if (!section[0])
            continue;
        while (i < n && !strchr(lines[i], '\t'))
            i++;
        if (i >= n)
            break;
        ids = lines[i++];
        while (i < n && !strchr(lines[i], '\t'))
            i++;
        if (i >= n)
            break;
        vals = lines[i++];
        for (k = 0; k < 64; k++) {
            char id[64];
            char val[512];
            char keybuf[96];
            const char *key;
            if (field_at(ids, k, id, sizeof id) != 0)
                break;
            if (!id[0])
                continue;
            if (field_at(vals, k, val, sizeof val) != 0)
                val[0] = '\0';
            key = meta_key(section, id, keybuf, sizeof keybuf);
            if (strcmp(key, "acquiry_date") == 0 || strcmp(key, "system_date") == 0 ||
                strcmp(key, "srce.aq") == 0)
                meta_add_stamp(e, key, val);
            else
                meta_add(e, key, val);
        }
    }
}

static int utf16_ascii(const uint8_t *in, size_t n, char **out);
static int inflate_meta(int method, const uint8_t *in, size_t inlen, uint8_t **out, size_t *outlen, char *err,
                        size_t errlen);

static int header_text(const uint8_t *plain, size_t n, char **out)
{
    size_t zeros = 0;
    size_t i;
    char *text;
    for (i = 0; i < n; i++) {
        if (plain[i] == 0)
            zeros++;
    }
    if ((n >= 2 && plain[0] == 0xff && plain[1] == 0xfe) || (n > 8 && zeros > n / 4))
        return utf16_ascii(plain, n, out);
    text = malloc(n + 1);
    if (!text)
        return -1;
    if (n)
        memcpy(text, plain, n);
    text[n] = '\0';
    *out = text;
    return 0;
}

static void parse_header_section(struct fm_ewf *e, int fd, uint64_t data_off, uint64_t data_len)
{
    uint8_t *raw = NULL;
    uint8_t *plain = NULL;
    size_t plain_len = 0;
    char *text = NULL;
    char err[64];
    if (data_len == 0 || data_len > 8u * 1024u * 1024u)
        return;
    raw = malloc((size_t)data_len);
    if (!raw)
        return;
    if (read_at(fd, raw, (size_t)data_len, data_off) != 0)
        goto done;
    if (inflate_meta(1, raw, (size_t)data_len, &plain, &plain_len, err, sizeof err) != 0 &&
        inflate_meta(0, raw, (size_t)data_len, &plain, &plain_len, err, sizeof err) != 0)
        goto done;
    if (header_text(plain, plain_len, &text) != 0)
        goto done;
    parse_header_pairs(e, text);
done:
    free(raw);
    free(plain);
    free(text);
}

static void meta_finish(struct fm_ewf *e)
{
    char buf[64];
    if (e->md5[0])
        meta_add(e, "md5", e->md5);
    if (e->sha1[0])
        meta_add(e, "sha1", e->sha1);
    if (e->bytes_per_sector) {
        snprintf(buf, sizeof buf, "%u", e->bytes_per_sector);
        meta_add(e, "bytes_per_sector", buf);
    }
    if (e->sectors_per_chunk) {
        snprintf(buf, sizeof buf, "%u", e->sectors_per_chunk);
        meta_add(e, "sectors_per_chunk", buf);
    }
    if (e->chunk_size) {
        snprintf(buf, sizeof buf, "%u", e->chunk_size);
        meta_add(e, "chunk_size", buf);
    }
    if (e->media_size) {
        snprintf(buf, sizeof buf, "%llu", (unsigned long long)e->media_size);
        meta_add(e, "media_size", buf);
    }
    if (e->have_device || e->have_case) {
        if (e->method == 0)
            meta_add(e, "compression", "none");
        else if (e->method == 1)
            meta_add(e, "compression", "zlib");
    }
}

static void store_sha1(struct fm_ewf *e, const uint8_t raw[20])
{
    static const char *hexd = "0123456789abcdef";
    int i;
    int zero = 1;
    if (e->sha1[0])
        return;
    for (i = 0; i < 20; i++) {
        if (raw[i])
            zero = 0;
        e->sha1[i * 2] = hexd[raw[i] >> 4];
        e->sha1[i * 2 + 1] = hexd[raw[i] & 0x0f];
    }
    e->sha1[40] = '\0';
    if (zero)
        e->sha1[0] = '\0';
}

static int parse_media_hash(struct fm_ewf *e, int fd, uint64_t data_off, uint64_t data_len)
{
    uint8_t raw[36];
    if (data_len < 16)
        return 0;
    memset(raw, 0, sizeof raw);
    if (read_at(fd, raw, data_len >= sizeof raw ? sizeof raw : 16, data_off) != 0)
        return -1;
    store_md5(e, raw);
    if (data_len >= 36)
        store_sha1(e, raw + 16);
    return 0;
}

static int parse_table(struct fm_ewf *e, int fd, uint64_t section, uint64_t section_end, uint64_t sectors_lo,
                       uint64_t sectors_hi, char *err, size_t errlen)
{
    uint8_t hdr[24];
    uint8_t ent[4];
    uint32_t count;
    uint32_t first_ent;
    uint64_t base;
    uint64_t first_off;
    struct ewf_run run;

    if (read_at(fd, hdr, sizeof hdr, section + 76) != 0) {
        snprintf(err, errlen, "cannot read EWF chunk table");
        return -1;
    }
    count = fm_le32(hdr);
    base = fm_le64(hdr + 8);
    if (count == 0)
        return 0;
    if (count > 100000000u) {
        snprintf(err, errlen, "EWF chunk table is unreasonably large");
        return -1;
    }
    if (read_at(fd, ent, sizeof ent, section + 76 + 24) != 0) {
        snprintf(err, errlen, "cannot read EWF chunk table");
        return -1;
    }
    first_ent = fm_le32(ent);
    first_off = base + (uint64_t)(first_ent & 0x7fffffffu);
    memset(&run, 0, sizeof run);
    run.fd = fd;
    run.entries = section + 76 + 24;
    run.count = count;
    run.first = e->next_chunk;
    run.base = base;
    if (sectors_hi > sectors_lo && first_off >= sectors_lo && first_off < sectors_hi)
        run.end_limit = sectors_hi;
    else
        run.end_limit = section_end;
    if (add_run(e, &run) != 0) {
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    e->next_chunk += count;
    return 0;
}

static int parse_ewf1(struct fm_ewf *e, int fd, int *more, char *err, size_t errlen)
{
    uint8_t sig[13];
    struct stat st;
    uint64_t pos;
    uint64_t sectors_lo = 0;
    uint64_t sectors_hi = 0;
    int have_table = 0;

    if (fstat(fd, &st) != 0) {
        snprintf(err, errlen, "stat: %s", strerror(errno));
        return -1;
    }
    if (read_at(fd, sig, sizeof sig, 0) != 0) {
        snprintf(err, errlen, "truncated EWF segment");
        return -1;
    }
    if (memcmp(sig, "LVF\x09\x0d\x0a\xff\x00", 8) == 0) {
        snprintf(err, errlen, "logical evidence files (L01) are not a disk image");
        return -1;
    }
    if (memcmp(sig, "EVF\x09\x0d\x0a\xff\x00", 8) != 0) {
        snprintf(err, errlen, "not an EWF segment");
        return -1;
    }
    *more = 0;
    pos = 13;
    while (pos + 76 <= (uint64_t)st.st_size) {
        uint8_t desc[76];
        char type[17];
        uint64_t next;
        uint64_t size;
        uint64_t end;

        if (read_at(fd, desc, sizeof desc, pos) != 0) {
            snprintf(err, errlen, "truncated EWF section");
            return -1;
        }
        memcpy(type, desc, 16);
        type[16] = '\0';
        if (type[0] == '\0' || strnlen(type, 16) == 16) {
            snprintf(err, errlen, "corrupt EWF section");
            return -1;
        }
        next = fm_le64(desc + 16);
        size = fm_le64(desc + 24);
        if (size >= 76 && pos <= UINT64_MAX - size)
            end = pos + size;
        else if (next > pos)
            end = next;
        else
            end = pos + 76;
        if (strcmp(type, "done") == 0)
            return 0;
        if (strcmp(type, "next") == 0) {
            *more = 1;
            return 0;
        }
        if (strcmp(type, "volume") == 0 || strcmp(type, "disk") == 0 || strcmp(type, "data") == 0) {
            uint64_t data_len = end > pos + 76 ? end - (pos + 76) : 0;
            if (parse_volume(e, fd, pos + 76, data_len, err, errlen) != 0)
                return -1;
        } else if (strcmp(type, "sectors") == 0) {
            sectors_lo = pos + 76;
            sectors_hi = end;
            have_table = 0;
        } else if (strcmp(type, "table") == 0 || (strcmp(type, "table2") == 0 && !have_table)) {
            if (parse_table(e, fd, pos, end, sectors_lo, sectors_hi, err, errlen) != 0)
                return -1;
            have_table = 1;
        } else if (strcmp(type, "header") == 0 || strcmp(type, "header2") == 0) {
            uint64_t data_len = end > pos + 76 ? end - (pos + 76) : 0;
            parse_header_section(e, fd, pos + 76, data_len);
        } else if (strcmp(type, "hash") == 0 || strcmp(type, "digest") == 0) {
            uint64_t data_len = end > pos + 76 ? end - (pos + 76) : 0;
            if (parse_media_hash(e, fd, pos + 76, data_len) != 0) {
                snprintf(err, errlen, "cannot read EWF hash section");
                return -1;
            }
        }
        if (next <= pos)
            break;
        if (next > (uint64_t)st.st_size) {
            snprintf(err, errlen, "EWF section points outside the segment");
            return -1;
        }
        pos = next;
    }
    return 0;
}

static int utf16_ascii(const uint8_t *in, size_t n, char **out)
{
    size_t i = 0;
    size_t o = 0;
    char *text;

    if (n >= 2 && in[0] == 0xff && in[1] == 0xfe)
        i = 2;
    text = malloc(n + 1);
    if (!text)
        return -1;
    while (i + 1 < n) {
        uint16_t c = (uint16_t)(in[i] | ((uint16_t)in[i + 1] << 8));
        i += 2;
        if (c == 0)
            break;
        text[o++] = c < 128 ? (char)c : '?';
    }
    text[o] = '\0';
    *out = text;
    return 0;
}

static int token_at(const char *line, int index, char *dst, size_t dstlen)
{
    int i = 0;
    const char *p = line;

    dst[0] = '\0';
    while (*p && i < index) {
        if (*p == '\t')
            i++;
        p++;
    }
    if (i != index)
        return -1;
    i = 0;
    while (p[i] && p[i] != '\t' && (size_t)i + 1 < dstlen) {
        dst[i] = p[i];
        i++;
    }
    dst[i] = '\0';
    return dst[0] ? 0 : -1;
}

static int token_index(const char *line, const char *key)
{
    int index = 0;
    const char *p = line;
    size_t klen = strlen(key);

    while (*p) {
        size_t n = strcspn(p, "\t");
        if (n == klen && strncmp(p, key, klen) == 0)
            return index;
        if (p[n] == '\0')
            break;
        p += n + 1;
        index++;
    }
    return -1;
}

static int lookup_field(char *text, const char *key, char *dst, size_t dstlen)
{
    char *save = NULL;
    char *line;
    char *prev = NULL;

    for (line = strtok_r(text, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        int idx;
        if (prev && prev[0] == '\r')
            prev++;
        if (line[0] == '\r')
            line++;
        if (prev) {
            idx = token_index(prev, key);
            if (idx >= 0 && token_at(line, idx, dst, dstlen) == 0)
                return 0;
        }
        prev = line;
    }
    return -1;
}

static int take_number(char *text, const char *key, uint64_t *out)
{
    char value[64];
    char copy[8192];
    char *end = NULL;
    unsigned long long v;

    if (strlen(text) >= sizeof copy)
        return -1;
    memcpy(copy, text, strlen(text) + 1);
    if (lookup_field(copy, key, value, sizeof value) != 0)
        return -1;
    v = strtoull(value, &end, 10);
    if (!end || end == value)
        return -1;
    *out = (uint64_t)v;
    return 0;
}

static int inflate_meta(int method, const uint8_t *in, size_t inlen, uint8_t **out, size_t *outlen, char *err,
                        size_t errlen)
{
    size_t cap;
    uint8_t *buf;
    size_t produced = 0;

    if (method == 2) {
        snprintf(err, errlen, "this EWF image uses bzip2 compression");
        return -1;
    }
    if (method == 0) {
        buf = malloc(inlen ? inlen : 1);
        if (!buf) {
            snprintf(err, errlen, "out of memory");
            return -1;
        }
        if (inlen)
            memcpy(buf, in, inlen);
        *out = buf;
        *outlen = inlen;
        return 0;
    }
    cap = inlen * 8 + 4096;
    if (cap > 4u * 1024u * 1024u)
        cap = 4u * 1024u * 1024u;
    buf = malloc(cap ? cap : 1);
    if (!buf) {
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    if (zlib_out(in, inlen, buf, cap, &produced) != 0) {
        free(buf);
        snprintf(err, errlen, "cannot decompress EWF metadata");
        return -1;
    }
    *out = buf;
    *outlen = produced;
    return 0;
}

static int parse_ewf2_text(struct fm_ewf *e, int fd, uint64_t data_off, uint64_t data_len, int device,
                           char *err, size_t errlen)
{
    uint8_t *raw = NULL;
    uint8_t *plain = NULL;
    size_t plain_len = 0;
    char *text = NULL;
    uint64_t number = 0;
    int rc = -1;

    if (data_len == 0 || data_len > 8u * 1024u * 1024u) {
        snprintf(err, errlen, "EWF2 metadata section has an unexpected size");
        return -1;
    }
    raw = malloc((size_t)data_len);
    if (!raw) {
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    if (read_at(fd, raw, (size_t)data_len, data_off) != 0) {
        snprintf(err, errlen, "cannot read EWF2 metadata");
        goto done;
    }
    if (inflate_meta(e->method, raw, (size_t)data_len, &plain, &plain_len, err, errlen) != 0)
        goto done;
    if (utf16_ascii(plain, plain_len, &text) != 0) {
        snprintf(err, errlen, "out of memory");
        goto done;
    }
    if (device) {
        uint64_t bps = 512;
        if (take_number(text, "ts", &number) != 0 || number == 0) {
            snprintf(err, errlen, "EWF2 image is missing its sector count");
            goto done;
        }
        take_number(text, "bp", &bps);
        if (bps < 256 || bps > 8192 || number > UINT64_MAX / bps) {
            snprintf(err, errlen, "EWF2 sector size is not usable");
            goto done;
        }
        e->bytes_per_sector = (uint32_t)bps;
        e->media_size = number * bps;
        e->have_device = 1;
    } else {
        uint64_t spc = 64;
        if (take_number(text, "sb", &spc) != 0)
            spc = 64;
        if (spc == 0 || spc > 1024u * 1024u) {
            snprintf(err, errlen, "EWF2 chunk size is not usable");
            goto done;
        }
        e->sectors_per_chunk = (uint32_t)spc;
        e->have_case = 1;
        if (!e->md5[0]) {
            char value[80];
            char copy[8192];
            size_t n = strlen(text);
            if (n < sizeof copy) {
                memcpy(copy, text, n + 1);
                if (lookup_field(copy, "md5", value, sizeof value) == 0 && hex_ok(value)) {
                    size_t i;
                    for (i = 0; i < 32; i++) {
                        char c = value[i];
                        if (c >= 'A' && c <= 'F')
                            c = (char)(c - 'A' + 'a');
                        e->md5[i] = c;
                    }
                    e->md5[32] = '\0';
                }
            }
        }
    }
    parse_header_pairs(e, text);
    rc = 0;
done:
    free(raw);
    free(plain);
    free(text);
    return rc;
}

static int parse_ewf2_table(struct fm_ewf *e, int fd, uint64_t data_off, uint64_t data_len, char *err,
                            size_t errlen)
{
    uint8_t hdr[20];
    uint32_t count;
    uint64_t first;
    struct ewf_run run;

    if (data_len < 32) {
        snprintf(err, errlen, "truncated EWF2 chunk table");
        return -1;
    }
    if (read_at(fd, hdr, sizeof hdr, data_off) != 0) {
        snprintf(err, errlen, "cannot read EWF2 chunk table");
        return -1;
    }
    first = fm_le64(hdr);
    count = fm_le32(hdr + 8);
    if (count == 0)
        return 0;
    if ((uint64_t)count > (data_len / 16)) {
        snprintf(err, errlen, "EWF2 chunk table does not fit in its section");
        return -1;
    }
    memset(&run, 0, sizeof run);
    run.fd = fd;
    run.entries = data_off + 20 + 12;
    run.count = count;
    run.first = first;
    run.wide = 1;
    if (run.first + count > e->next_chunk)
        e->next_chunk = run.first + count;
    if (add_run(e, &run) != 0) {
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    return 0;
}

static int parse_ewf2(struct fm_ewf *e, int fd, int *more, char *err, size_t errlen)
{
    uint8_t sig[32];
    struct stat st;
    uint64_t pos;
    int guard = 0;

    if (fstat(fd, &st) != 0) {
        snprintf(err, errlen, "stat: %s", strerror(errno));
        return -1;
    }
    if (st.st_size < 32 + 64) {
        snprintf(err, errlen, "truncated EWF2 segment");
        return -1;
    }
    if (read_at(fd, sig, sizeof sig, 0) != 0) {
        snprintf(err, errlen, "truncated EWF2 segment");
        return -1;
    }
    if (memcmp(sig, "LEF2\r\n\x81\x00", 8) == 0) {
        snprintf(err, errlen, "logical evidence files (Lx01) are not a disk image");
        return -1;
    }
    if (memcmp(sig, "EVF2\r\n\x81\x00", 8) != 0) {
        snprintf(err, errlen, "not an EWF2 segment");
        return -1;
    }
    e->method = (int)fm_le16(sig + 10);
    if (e->method == 2) {
        snprintf(err, errlen, "this EWF image uses bzip2 compression");
        return -1;
    }
    *more = 0;
    pos = (uint64_t)st.st_size - 64;
    while (pos >= 32 && guard++ < 100000) {
        uint8_t desc[64];
        uint32_t type;
        uint32_t flags;
        uint64_t prev;
        uint64_t data_size;
        uint64_t data_off;

        if (read_at(fd, desc, sizeof desc, pos) != 0) {
            snprintf(err, errlen, "truncated EWF2 section");
            return -1;
        }
        type = fm_le32(desc);
        flags = fm_le32(desc + 4);
        prev = fm_le64(desc + 8);
        data_size = fm_le64(desc + 16);
        if (flags & EWF2_ENCRYPTED || type == 0x0b) {
            snprintf(err, errlen, "encrypted EWF images are not supported");
            return -1;
        }
        if (data_size > pos) {
            snprintf(err, errlen, "EWF2 section points outside the segment");
            return -1;
        }
        data_off = pos - data_size;
        if (guard == 1)
            *more = type == 0x0d;
        if (type == 0x01) {
            if (parse_ewf2_text(e, fd, data_off, data_size, 1, err, errlen) != 0)
                return -1;
        } else if (type == 0x02) {
            if (parse_ewf2_text(e, fd, data_off, data_size, 0, err, errlen) != 0)
                return -1;
        } else if (type == 0x04) {
            if (parse_ewf2_table(e, fd, data_off, data_size, err, errlen) != 0)
                return -1;
        }
        if (prev == 0 || prev >= pos)
            break;
        pos = prev;
    }
    return 0;
}

static int classic_ext(char lead, int segment, char out[4])
{
    int n;
    char letter = (lead >= 'a' && lead <= 'z') ? 'a' : 'A';
    char base = (letter == 'a') ? (char)(lead - ('a' - 'a')) : lead;

    if (segment <= 99) {
        snprintf(out, 4, "%c%02d", lead, segment);
        return 0;
    }
    n = segment - 100;
    out[2] = (char)(letter + (n % 26));
    n /= 26;
    out[1] = (char)(letter + (n % 26));
    n /= 26;
    if (lead >= 'a' && lead <= 'z')
        base = (char)('a' + (lead - 'a') + (n % 26));
    else
        base = (char)(lead + (n % 26));
    out[0] = base;
    out[3] = '\0';
    return 0;
}

static int ex_ext(char e, char x, int segment, char out[6])
{
    char a = (e >= 'a' && e <= 'z') ? 'a' : 'A';
    int n;

    if (segment <= 99) {
        snprintf(out, 6, "%c%c%02d", e, x, segment);
        return 0;
    }
    n = segment - 100;
    out[3] = (char)(a + (n % 26));
    n /= 26;
    out[2] = (char)(a + (n % 26));
    n /= 26;
    out[1] = (char)(x + (n % 26));
    out[0] = e;
    out[4] = '\0';
    return 0;
}

static int name_kind(const char *path, char *stem, size_t stemlen, char *lead, char *second, int *ewf2)
{
    const char *slash = strrchr(path, '/');
    const char *base = slash ? slash + 1 : path;
    const char *dot = strrchr(base, '.');
    const char *ext;
    size_t elen;
    size_t prefix;

    *ewf2 = 0;
    *lead = 'E';
    *second = 'x';
    if (!dot || dot == base)
        return -1;
    ext = dot + 1;
    elen = strlen(ext);
    prefix = (size_t)(dot - path);
    if (prefix + 1 > stemlen)
        return -1;
    memcpy(stem, path, prefix);
    stem[prefix] = '\0';
    if (elen == 3 && (ext[0] == 'E' || ext[0] == 'e' || ext[0] == 'S' || ext[0] == 's')) {
        *lead = ext[0];
        return 0;
    }
    if (elen == 4 && (ext[0] == 'E' || ext[0] == 'e') && (ext[1] == 'X' || ext[1] == 'x')) {
        *ewf2 = 1;
        *lead = ext[0];
        *second = ext[1];
        return 0;
    }
    return -1;
}

static int open_one(struct fm_ewf *e, const char *path, int ewf2, int *more, char *err, size_t errlen)
{
    int fd;
    int idx;

    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        snprintf(err, errlen, "open %s: %s", path, strerror(errno));
        return -1;
    }
    idx = add_fd(e, fd);
    if (idx < 0) {
        close(fd);
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    if (ewf2)
        return parse_ewf2(e, fd, more, err, errlen);
    return parse_ewf1(e, fd, more, err, errlen);
}

static int segment_path(const char *stem, int ewf2, char lead, char second, int segment, char *out, size_t outlen)
{
    char ext[8];

    if (ewf2)
        ex_ext(lead, second, segment, ext);
    else
        classic_ext(lead, segment, ext);
    if (snprintf(out, outlen, "%s.%s", stem, ext) >= (int)outlen)
        return -1;
    return 0;
}

static int load_image(struct fm_ewf *e, const char *path, char *err, size_t errlen)
{
    uint8_t sig[16];
    int fd;
    int ewf2 = 0;
    int named = 0;
    int more = 0;
    char stem[4096];
    char lead = 'E';
    char second = 'x';
    int seg;

    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        snprintf(err, errlen, "open %s: %s", path, strerror(errno));
        return -1;
    }
    if (read_at(fd, sig, sizeof sig, 0) != 0) {
        close(fd);
        snprintf(err, errlen, "truncated EWF image");
        return -1;
    }
    close(fd);
    if (memcmp(sig, "LVF\x09\x0d\x0a\xff\x00", 8) == 0 || memcmp(sig, "LEF2\r\n\x81\x00", 8) == 0) {
        snprintf(err, errlen, "logical evidence files are not a disk image");
        return -1;
    }
    if (memcmp(sig, "EVF2\r\n\x81\x00", 8) == 0)
        ewf2 = 1;
    else if (memcmp(sig, "EVF\x09\x0d\x0a\xff\x00", 8) != 0) {
        snprintf(err, errlen, "not an EWF image");
        return -1;
    }
    if (name_kind(path, stem, sizeof stem, &lead, &second, &named) == 0 && named == ewf2)
        named = 1;
    else
        named = 0;
    if (!named) {
        if (open_one(e, path, ewf2, &more, err, errlen) != 0)
            return -1;
        meta_finish(e);
        return 0;
    }

    for (seg = 1; seg <= EWF_MAX_SEGMENTS; seg++) {
        char part[4096];
        if (segment_path(stem, ewf2, lead, second, seg, part, sizeof part) != 0) {
            snprintf(err, errlen, "EWF segment path is too long");
            return -1;
        }
        if (access(part, R_OK) != 0) {
            if (seg == 1) {
                snprintf(err, errlen, "open %s: %s", part, strerror(errno));
                return -1;
            }
            if (more) {
                snprintf(err, errlen, "EWF image is missing segment %d", seg);
                return -1;
            }
            break;
        }
        more = 0;
        if (open_one(e, part, ewf2, &more, err, errlen) != 0)
            return -1;
        if (!more)
            break;
    }
    if (more) {
        snprintf(err, errlen, "EWF image has too many segments");
        return -1;
    }
    if (ewf2) {
        if (!e->have_device || e->media_size == 0) {
            snprintf(err, errlen, "EWF2 image is missing its device information");
            return -1;
        }
        if (!e->have_case)
            e->sectors_per_chunk = 64;
        if (e->bytes_per_sector == 0)
            e->bytes_per_sector = 512;
        if (set_chunk_size(e, e->sectors_per_chunk, e->bytes_per_sector, err, errlen) != 0)
            return -1;
    }
    if (!e->have_volume && !ewf2) {
        snprintf(err, errlen, "EWF image is missing its volume description");
        return -1;
    }
    if (e->nruns == 0 || e->chunk_size == 0) {
        snprintf(err, errlen, "EWF image has no readable chunks");
        return -1;
    }
    e->cache = malloc(e->chunk_size);
    if (!e->cache) {
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    e->cache_idx = UINT64_MAX;
    meta_finish(e);
    return 0;
}

static const struct ewf_run *find_run(const struct fm_ewf *e, uint64_t index)
{
    int i;

    for (i = 0; i < e->nruns; i++) {
        if (index >= e->runs[i].first && index - e->runs[i].first < e->runs[i].count)
            return &e->runs[i];
    }
    return NULL;
}

static int chunk_location(const struct ewf_run *run, uint32_t local, int compressed_hint, uint64_t *off,
                          uint32_t *stored, int *compressed)
{
    uint8_t ent[4];
    uint8_t nxt[4];
    uint32_t cur;
    uint32_t next = 0;
    uint64_t start;
    uint64_t end;

    if (read_at(run->fd, ent, sizeof ent, run->entries + (uint64_t)local * 4) != 0)
        return -1;
    cur = fm_le32(ent);
    *compressed = (cur & 0x80000000u) != 0;
    start = run->base + (uint64_t)(cur & 0x7fffffffu);
    if (local + 1 < run->count) {
        if (read_at(run->fd, nxt, sizeof nxt, run->entries + (uint64_t)(local + 1) * 4) != 0)
            return -1;
        next = fm_le32(nxt);
        end = run->base + (uint64_t)(next & 0x7fffffffu);
    } else {
        end = run->end_limit;
    }
    if (end > start && end - start <= EWF_MAX_CHUNK) {
        *off = start;
        *stored = (uint32_t)(end - start);
        (void)compressed_hint;
        return 0;
    }
    start = run->base + cur;
    if (local + 1 < run->count)
        end = run->base + next;
    else
        end = run->end_limit;
    if (end <= start || end - start > EWF_MAX_CHUNK)
        return -1;
    *off = start;
    *stored = (uint32_t)(end - start);
    *compressed = 0;
    return 0;
}

static int load_chunk(struct fm_ewf *e, uint64_t index)
{
    const struct ewf_run *run;
    uint32_t local;
    uint64_t off = 0;
    uint32_t stored = 0;
    int compressed = 0;
    uint32_t expect;
    uint64_t start;
    uint8_t *raw = NULL;
    uint8_t wide[16];

    if (index == e->cache_idx)
        return 0;
    run = find_run(e, index);
    if (!run)
        return -1;
    start = index * e->chunk_size;
    if (start >= e->media_size)
        return -1;
    expect = e->chunk_size;
    if (start + expect > e->media_size)
        expect = (uint32_t)(e->media_size - start);
    memset(e->cache, 0, expect);
    local = (uint32_t)(index - run->first);
    if (run->wide) {
        uint32_t flags;
        if (read_at(run->fd, wide, sizeof wide, run->entries + (uint64_t)local * 16) != 0)
            return -1;
        off = fm_le64(wide);
        stored = fm_le32(wide + 8);
        flags = fm_le32(wide + 12);
        if (flags & EWF2_PATTERN) {
            uint32_t i;
            for (i = 0; i < expect; i++)
                e->cache[i] = wide[i % 8];
            e->cache_len = expect;
            e->cache_idx = index;
            return 0;
        }
        compressed = (flags & EWF2_COMPRESSED) != 0;
    } else if (chunk_location(run, local, 0, &off, &stored, &compressed) != 0) {
        return -1;
    }
    if (stored == 0) {
        e->cache_len = expect;
        e->cache_idx = index;
        return 0;
    }
    if (stored > EWF_MAX_CHUNK)
        return -1;
    raw = malloc(stored);
    if (!raw)
        return -1;
    if (read_at(run->fd, raw, stored, off) != 0) {
        free(raw);
        return -1;
    }
    if (compressed) {
        size_t produced = 0;
        if (zlib_out(raw, stored, e->cache, expect, &produced) != 0) {
            free(raw);
            return -1;
        }
        if (produced < expect)
            memset(e->cache + produced, 0, expect - produced);
    } else {
        uint32_t copy = stored < expect ? stored : expect;
        memcpy(e->cache, raw, copy);
    }
    free(raw);
    e->cache_len = expect;
    e->cache_idx = index;
    return 0;
}

int fm_ewf_media_md5(const char *path, char out[33], char *err, size_t errlen)
{
    fm_ewf *ewf;
    uint64_t size = 0;
    if (!out)
        return -1;
    out[0] = '\0';
    ewf = fm_ewf_open(path, &size, err, errlen);
    if (!ewf)
        return -1;
    if (fm_ewf_md5(ewf, out) != 0) {
        fm_ewf_close(ewf);
        if (err && errlen)
            snprintf(err, errlen, "%s has no MD5 in its EWF metadata", path ? path : "image");
        return -1;
    }
    fm_ewf_close(ewf);
    return 0;
}

int fm_ewf_meta(const fm_ewf *ewf, char *out, size_t outlen)
{
    if (!out || outlen == 0)
        return -1;
    out[0] = '\0';
    if (!ewf || !ewf->meta || !ewf->meta[0])
        return -1;
    snprintf(out, outlen, "%s", ewf->meta);
    return 0;
}

int fm_ewf_md5(const fm_ewf *ewf, char out[33])
{
    if (!ewf || !out || !ewf->md5[0])
        return -1;
    memcpy(out, ewf->md5, 33);
    return 0;
}

void fm_ewf_close(fm_ewf *ewf)
{
    int i;

    if (!ewf)
        return;
    for (i = 0; i < ewf->nfd; i++) {
        if (ewf->fds[i] >= 0)
            close(ewf->fds[i]);
    }
    free(ewf->fds);
    free(ewf->runs);
    free(ewf->cache);
    free(ewf->meta);
    if (ewf->lock_ready)
        pthread_mutex_destroy(&ewf->lock);
    free(ewf);
}

fm_ewf *fm_ewf_open(const char *path, uint64_t *size, char *err, size_t errlen)
{
    fm_ewf *ewf;

    if (err && errlen)
        err[0] = '\0';
    ewf = calloc(1, sizeof *ewf);
    if (!ewf) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    ewf->cache_idx = UINT64_MAX;
    pthread_mutex_init(&ewf->lock, NULL);
    ewf->lock_ready = 1;
    if (load_image(ewf, path, err, errlen) != 0) {
        fm_ewf_close(ewf);
        return NULL;
    }
    if (size)
        *size = ewf->media_size;
    return ewf;
}

int fm_ewf_pread(fm_ewf *ewf, void *buf, size_t n, uint64_t off)
{
    uint8_t *p = buf;
    size_t got = 0;

    if (!ewf || (!buf && n))
        return -1;
    if (n == 0)
        return 0;
    if (off >= ewf->media_size)
        return 0;
    if (n > ewf->media_size - off)
        n = (size_t)(ewf->media_size - off);
    pthread_mutex_lock(&ewf->lock);
    while (got < n) {
        uint64_t index = (off + got) / ewf->chunk_size;
        uint32_t inner = (uint32_t)((off + got) % ewf->chunk_size);
        size_t take;
        if (load_chunk(ewf, index) != 0) {
            pthread_mutex_unlock(&ewf->lock);
            return -1;
        }
        take = ewf->cache_len - inner;
        if (take > n - got)
            take = n - got;
        memcpy(p + got, ewf->cache + inner, take);
        got += take;
    }
    pthread_mutex_unlock(&ewf->lock);
    return (int)got;
}
