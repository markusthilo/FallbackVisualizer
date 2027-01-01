/* Expand archive members into the export so every module can walk them.
 *
 *   fv-expand EXPORT
 *
 * ZIP archives that are not Office or OpenDocument packages, gzip streams,
 * tar archives, RAR archives, 7z archives, and mail attachments are opened.
 * Members are written under __expanded__ beside the container. Nested
 * containers are opened up to a fixed depth.
 */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include "fv.h"
#include "hash.h"
#include "util.h"
#include "zip.h"

#include "unarr.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>

#define MAX_DEPTH 6
#define MAX_MEMBERS 20000
#define MAX_MEMBER (64u * 1024u * 1024u)
#define MAX_TOTAL (2ull * 1024ull * 1024ull * 1024ull)

struct state {
    int members;
    unsigned long long bytes;
};

static int mkdir_p(const char *path)
{
    char tmp[4096];
    size_t n;
    size_t i;

    if (!path || !path[0] || strlen(path) >= sizeof tmp)
        return -1;
    snprintf(tmp, sizeof tmp, "%s", path);
    n = strlen(tmp);
    for (i = 1; i < n; i++) {
        if (tmp[i] != '/')
            continue;
        tmp[i] = '\0';
        if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
            return -1;
        tmp[i] = '/';
    }
    return mkdir(tmp, 0755) == 0 || errno == EEXIST ? 0 : -1;
}

static int write_file(const char *path, const unsigned char *data, size_t n)
{
    FILE *fp = fopen(path, "wb");
    if (!fp)
        return -1;
    if (n && fwrite(data, 1, n, fp) != n) {
        fclose(fp);
        return -1;
    }
    fclose(fp);
    return 0;
}

/* Older exports keep metadata beside the content tree. The walker reads that tree. */
static int write_meta_for(const char *content_path, const unsigned char *data, size_t n)
{
    char meta[4096];
    char parent[4096];
    char md5[33];
    char sha1[41];
    unsigned char md5b[16];
    fv_sha1 sha;
    unsigned char sha1b[20];
    const char *mark;
    const char *name;
    FILE *fp;
    char *slash;

    mark = strstr(content_path, "_content_");
    if (!mark)
        return 0;
    if (snprintf(meta, sizeof meta, "%.*s_meta_%s", (int)(mark - content_path), content_path, mark + 9) >=
        (int)sizeof meta)
        return -1;
    snprintf(parent, sizeof parent, "%s", meta);
    slash = strrchr(parent, '/');
    if (slash) {
        *slash = '\0';
        if (mkdir_p(parent) != 0)
            return -1;
    }
    fv_md5_once(data, n, md5b);
    fv_hex(md5b, 16, md5);
    fv_sha1_init(&sha);
    fv_sha1_update(&sha, data, n);
    fv_sha1_final(&sha, sha1b);
    fv_hex(sha1b, 20, sha1);
    name = strrchr(content_path, '/');
    name = name ? name + 1 : content_path;
    {
        const char *rel = strchr(mark, '/');
        fp = fopen(meta, "w");
        if (!fp)
            return -1;
        fprintf(fp,
                "{\"volume\":\"p1\",\"path\":\"%s\",\"name\":\"%s\",\"type\":\"file\",\"mode\":\"0100644\","
                "\"permissions\":\"rw-r--r--\",\"size\":%zu,\"md5\":\"%s\",\"sha1\":\"%s\"}\n",
                rel ? rel : "/", name, n, md5, sha1);
        fclose(fp);
    }
    return 0;
}

static int safe_member(const char *name, char *out, size_t outlen)
{
    size_t n = 0;
    const char *p = name;

    if (!name || !name[0] || name[0] == '/' || strstr(name, ".."))
        return -1;
    while (*p && n + 1 < outlen) {
        unsigned char c = (unsigned char)*p++;
        if (c < 32 || c == '\\')
            out[n++] = '_';
        else
            out[n++] = (char)c;
    }
    out[n] = '\0';
    return n ? 0 : -1;
}

static int volume_root(const fv_record *rec, char *out, size_t outlen)
{
    size_t abs_n;
    size_t src_n;
    const char *src;

    if (!rec->abs_content || !rec->source_path)
        return -1;
    abs_n = strlen(rec->abs_content);
    src = rec->source_path[0] == '/' ? rec->source_path + 1 : rec->source_path;
    src_n = strlen(src);
    if (src_n + 1 > abs_n)
        return -1;
    if (strcmp(rec->abs_content + abs_n - src_n, src) != 0)
        return -1;
    if (abs_n - src_n - 1 >= outlen)
        return -1;
    memcpy(out, rec->abs_content, abs_n - src_n - 1);
    out[abs_n - src_n - 1] = '\0';
    return 0;
}

static int office_zip(const fv_zip *zip)
{
    return fv_zip_find(zip, "word/document.xml") >= 0 || fv_zip_find(zip, "xl/workbook.xml") >= 0 ||
           fv_zip_find(zip, "ppt/presentation.xml") >= 0 ||
           (fv_zip_find(zip, "mimetype") >= 0 && fv_zip_find(zip, "content.xml") >= 0);
}

static unsigned char *gunzip(const unsigned char *data, size_t len, size_t limit, size_t *out_len)
{
    z_stream z;
    size_t cap = len * 4 + 1024;
    unsigned char *out;
    int rc;

    *out_len = 0;
    if (len < 2 || data[0] != 0x1f || data[1] != 0x8b)
        return NULL;
    if (cap > limit)
        cap = limit;
    out = malloc(cap + 1);
    if (!out)
        return NULL;
    memset(&z, 0, sizeof z);
    if (inflateInit2(&z, 15 + 16) != Z_OK) {
        free(out);
        return NULL;
    }
    z.next_in = (unsigned char *)data;
    z.avail_in = len > 0xFFFFFFFFu ? 0xFFFFFFFFu : (uInt)len;
    for (;;) {
        if (z.total_out == cap) {
            size_t ncap = cap * 2;
            unsigned char *grown;
            if (ncap > limit)
                ncap = limit;
            if (ncap == cap) {
                inflateEnd(&z);
                free(out);
                return NULL;
            }
            grown = realloc(out, ncap + 1);
            if (!grown) {
                inflateEnd(&z);
                free(out);
                return NULL;
            }
            out = grown;
            cap = ncap;
        }
        z.next_out = out + z.total_out;
        z.avail_out = (uInt)(cap - z.total_out);
        rc = inflate(&z, Z_NO_FLUSH);
        if (rc == Z_STREAM_END)
            break;
        if (rc != Z_OK) {
            inflateEnd(&z);
            free(out);
            return NULL;
        }
    }
    *out_len = z.total_out;
    out[*out_len] = 0;
    inflateEnd(&z);
    return out;
}

static int expand_path(const char *path, const char *dest_dir, int depth, struct state *st);

static int store_member(const char *dest_dir, const char *name, const unsigned char *data, size_t n, int depth,
                        struct state *st)
{
    char safe[4096];
    char path[4096];
    char parent[4096];
    char *slash;

    if (st->members >= MAX_MEMBERS || st->bytes + n > MAX_TOTAL)
        return 0;
    if (safe_member(name, safe, sizeof safe) != 0)
        return 0;
    if (snprintf(path, sizeof path, "%s/%s", dest_dir, safe) >= (int)sizeof path)
        return -1;
    snprintf(parent, sizeof parent, "%s", path);
    slash = strrchr(parent, '/');
    if (slash) {
        *slash = '\0';
        if (mkdir_p(parent) != 0)
            return -1;
    }
    if (write_file(path, data, n) != 0)
        return -1;
    if (write_meta_for(path, data, n) != 0)
        return -1;
    st->members++;
    st->bytes += n;
    if (depth + 1 < MAX_DEPTH)
        return expand_path(path, dest_dir, depth + 1, st);
    return 0;
}

static int expand_zip(const unsigned char *data, size_t len, const char *dest_dir, int depth, struct state *st)
{
    fv_zip *zip = fv_zip_open(data, len);
    size_t i;

    if (!zip)
        return 0;
    if (office_zip(zip)) {
        fv_zip_close(zip);
        return 0;
    }
    if (mkdir_p(dest_dir) != 0) {
        fv_zip_close(zip);
        return -1;
    }
    for (i = 0; i < zip->count; i++) {
        size_t n = 0;
        unsigned char *member;
        if (zip->entries[i].directory || zip->entries[i].encrypted)
            continue;
        if (zip->entries[i].size > MAX_MEMBER)
            continue;
        member = fv_zip_read(zip, i, MAX_MEMBER, &n);
        if (!member)
            continue;
        if (store_member(dest_dir, zip->entries[i].name, member, n, depth, st) != 0) {
            free(member);
            fv_zip_close(zip);
            return -1;
        }
        free(member);
    }
    fv_zip_close(zip);
    return 0;
}

static unsigned long tar_octal(const char *s, size_t n)
{
    unsigned long v = 0;
    size_t i;
    for (i = 0; i < n && s[i]; i++) {
        if (s[i] == ' ')
            continue;
        if (s[i] < '0' || s[i] > '7')
            break;
        v = (v << 3) + (unsigned long)(s[i] - '0');
    }
    return v;
}

static int expand_tar(const unsigned char *data, size_t len, const char *dest_dir, int depth, struct state *st)
{
    size_t off = 0;

    if (len < 512)
        return 0;
    if (mkdir_p(dest_dir) != 0)
        return -1;
    while (off + 512 <= len) {
        const unsigned char *h = data + off;
        char name[512];
        unsigned long size;
        size_t padded;
        int empty = 1;
        size_t i;

        for (i = 0; i < 512; i++) {
            if (h[i]) {
                empty = 0;
                break;
            }
        }
        if (empty)
            break;
        memcpy(name, h, 100);
        name[100] = '\0';
        if (h[345]) {
            char prefix[156];
            memcpy(prefix, h + 345, 155);
            prefix[155] = '\0';
            if (prefix[0]) {
                char joined[512];
                if (snprintf(joined, sizeof joined, "%s/%s", prefix, name) >= (int)sizeof joined)
                    break;
                snprintf(name, sizeof name, "%s", joined);
            }
        }
        size = tar_octal((const char *)h + 124, 12);
        padded = ((size_t)size + 511u) & ~(size_t)511u;
        off += 512;
        if (off + size > len)
            break;
        if (h[156] == '0' || h[156] == '\0') {
            if (size <= MAX_MEMBER && store_member(dest_dir, name, data + off, size, depth, st) != 0)
                return -1;
        }
        off += padded;
    }
    return 0;
}

static int expand_unarr(const unsigned char *data, size_t len, const char *dest_dir, int depth, struct state *st,
                       int seven)
{
    ar_stream *stream = ar_open_memory(data, len);
    ar_archive *ar;
    int rc = 0;

    if (!stream)
        return 0;
    ar = seven ? ar_open_7z_archive(stream) : ar_open_rar_archive(stream);
    if (!ar) {
        ar_close(stream);
        return 0;
    }
    if (mkdir_p(dest_dir) != 0) {
        ar_close_archive(ar);
        ar_close(stream);
        return -1;
    }
    while (ar_parse_entry(ar)) {
        const char *name = ar_entry_get_name(ar);
        size_t n = ar_entry_get_size(ar);
        unsigned char *member;
        if (!name || n == 0 || n > MAX_MEMBER)
            continue;
        member = malloc(n);
        if (!member) {
            rc = -1;
            break;
        }
        if (!ar_entry_uncompress(ar, member, n)) {
            free(member);
            continue;
        }
        if (store_member(dest_dir, name, member, n, depth, st) != 0) {
            free(member);
            rc = -1;
            break;
        }
        free(member);
    }
    ar_close_archive(ar);
    ar_close(stream);
    return rc;
}

static int b64_val(unsigned char c)
{
    if (c >= 'A' && c <= 'Z')
        return c - 'A';
    if (c >= 'a' && c <= 'z')
        return c - 'a' + 26;
    if (c >= '0' && c <= '9')
        return c - '0' + 52;
    if (c == '+' || c == '-')
        return 62;
    if (c == '/' || c == '_')
        return 63;
    return -1;
}

static unsigned char *b64_decode(const char *in, size_t n, size_t *out_n)
{
    unsigned char *out = malloc(n);
    size_t o = 0;
    int val = 0;
    int bits = 0;
    size_t i;

    *out_n = 0;
    if (!out)
        return NULL;
    for (i = 0; i < n; i++) {
        int v = b64_val((unsigned char)in[i]);
        if (in[i] == '=' )
            break;
        if (v < 0)
            continue;
        val = (val << 6) | v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[o++] = (unsigned char)((val >> bits) & 0xff);
        }
    }
    *out_n = o;
    return out;
}

static int looks_mail(const unsigned char *data, size_t len)
{
    size_t n = len < 400 ? len : 400;
    size_t i;
    int headers = 0;
    for (i = 0; i + 6 < n; i++) {
        if ((i == 0 || data[i - 1] == '\n') &&
            (strncasecmp((const char *)data + i, "From:", 5) == 0 ||
             strncasecmp((const char *)data + i, "Subject:", 8) == 0 ||
             strncasecmp((const char *)data + i, "MIME-Version:", 13) == 0 ||
             strncasecmp((const char *)data + i, "Content-Type:", 13) == 0))
            headers++;
    }
    return headers >= 2;
}

static int expand_mail(const unsigned char *data, size_t len, const char *dest_dir, int depth, struct state *st)
{
    const char *text = (const char *)data;
    const char *end = text + len;
    const char *p = text;
    int found = 0;

    while (p < end) {
        const char *line = p;
        const char *nl = memchr(p, '\n', (size_t)(end - p));
        size_t llen = nl ? (size_t)(nl - p) : (size_t)(end - p);
        if (llen && line[llen - 1] == '\r')
            llen--;
        if (llen >= 20 && strncasecmp(line, "Content-Disposition:", 20) == 0 &&
            (strstr(line, "attachment") || strstr(line, "filename"))) {
            char name[256] = "attachment";
            const char *fn = strstr(line, "filename=");
            const char *body;
            const char *bound;
            size_t body_n;
            unsigned char *plain = NULL;
            size_t plain_n = 0;
            int base64 = 0;
            if (fn) {
                fn += 9;
                if (*fn == '"')
                    fn++;
                {
                    size_t i = 0;
                    while (fn[i] && fn[i] != '"' && fn[i] != ';' && fn[i] != '\r' && fn[i] != '\n' && i + 1 < sizeof name)
                        name[i] = fn[i], i++;
                    name[i] = '\0';
                }
            }
            body = nl ? nl + 1 : end;
            while (body < end) {
                const char *bnl = memchr(body, '\n', (size_t)(end - body));
                size_t bl = bnl ? (size_t)(bnl - body) : (size_t)(end - body);
                if (bl && body[bl - 1] == '\r')
                    bl--;
                if (bl == 0)
                    break;
                if (bl >= 26 && strncasecmp(body, "Content-Transfer-Encoding:", 26) == 0 && strstr(body, "base64"))
                    base64 = 1;
                body = bnl ? bnl + 1 : end;
            }
            if (body < end && *body == '\n')
                body++;
            else if (body + 1 < end && body[0] == '\r' && body[1] == '\n')
                body += 2;
            bound = body;
            while (bound < end) {
                if ((bound == text || bound[-1] == '\n') && bound[0] == '-' && bound[1] == '-')
                    break;
                bound++;
            }
            body_n = bound > body ? (size_t)(bound - body) : 0;
            if (body_n > 2 && body[body_n - 1] == '\n')
                body_n--;
            if (body_n > 2 && body[body_n - 1] == '\r')
                body_n--;
            if (base64)
                plain = b64_decode(body, body_n, &plain_n);
            if (!found && mkdir_p(dest_dir) != 0) {
                free(plain);
                return -1;
            }
            found = 1;
            if (plain) {
                if (store_member(dest_dir, name, plain, plain_n, depth, st) != 0) {
                    free(plain);
                    return -1;
                }
                free(plain);
            } else if (body_n && body_n <= MAX_MEMBER) {
                if (store_member(dest_dir, name, (const unsigned char *)body, body_n, depth, st) != 0)
                    return -1;
            }
        }
        p = nl ? nl + 1 : end;
    }
    return 0;
}

static int expand_bytes(const unsigned char *data, size_t len, const char *dest_dir, int depth, struct state *st)
{
    if (len >= 6 && data[0] == 'R' && data[1] == 'a' && data[2] == 'r' && data[3] == '!' && data[4] == 0x1a &&
        data[5] == 0x07)
        return expand_unarr(data, len, dest_dir, depth, st, 0);
    if (len >= 6 && data[0] == '7' && data[1] == 'z' && data[2] == 0xbc && data[3] == 0xaf && data[4] == 0x27 &&
        data[5] == 0x1c)
        return expand_unarr(data, len, dest_dir, depth, st, 1);
    if (looks_mail(data, len) && expand_mail(data, len, dest_dir, depth, st) != 0)
        return -1;
    if (fv_zip_is(data, len))
        return expand_zip(data, len, dest_dir, depth, st);
    if (len >= 2 && data[0] == 0x1f && data[1] == 0x8b) {
        size_t n = 0;
        unsigned char *plain = gunzip(data, len, MAX_MEMBER, &n);
        int rc = 0;
        if (!plain)
            return 0;
        if (n >= 512 && (memcmp(plain + 257, "ustar", 5) == 0))
            rc = expand_tar(plain, n, dest_dir, depth, st);
        else
            rc = store_member(dest_dir, "content", plain, n, depth, st);
        free(plain);
        return rc;
    }
    if (len >= 512 && memcmp(data + 257, "ustar", 5) == 0)
        return expand_tar(data, len, dest_dir, depth, st);
    return 0;
}

static int expand_path(const char *path, const char *dest_dir, int depth, struct state *st)
{
    size_t len = 0;
    const unsigned char *data = fv_map(path, &len);
    char nested[4096];
    const char *base;
    int rc;

    if (!data)
        return 0;
    base = strrchr(path, '/');
    base = base ? base + 1 : path;
    if (snprintf(nested, sizeof nested, "%s/%s.d", dest_dir, base) >= (int)sizeof nested) {
        fv_unmap(data, len);
        return -1;
    }
    rc = expand_bytes(data, len, nested, depth, st);
    fv_unmap(data, len);
    return rc;
}

static int on_record(const fv_record *rec, void *user)
{
    struct state *st = user;
    char root[4096];
    char dest[4096];
    const char *rel;

    if (!fv_is_file(rec) || !rec->abs_content || !rec->source_path)
        return 0;
    if (strstr(rec->source_path, "/__expanded__/"))
        return 0;
    if (volume_root(rec, root, sizeof root) != 0)
        return 0;
    rel = rec->source_path[0] == '/' ? rec->source_path + 1 : rec->source_path;
    if (snprintf(dest, sizeof dest, "%s/__expanded__/%s", root, rel) >= (int)sizeof dest)
        return -1;
    return expand_path(rec->abs_content, dest, 0, st);
}

int main(int argc, char **argv)
{
    struct state st = {0, 0};

    if (argc != 2) {
        fprintf(stderr, "usage: fv-expand EXPORT\n");
        return 2;
    }
    if (fv_walk(argv[1], on_record, &st) != 0) {
        fprintf(stderr, "fv-expand: %s\n", fv_walk_error());
        return 1;
    }
    printf("{\"expanded\":%d}\n", st.members);
    return 0;
}
