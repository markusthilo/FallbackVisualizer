#include "zip.h"

#include "util.h"

#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#define ZIP_MAX_ENTRIES 1000000u

int fv_zip_is(const unsigned char *data, size_t len)
{
    return len >= 4 && data[0] == 'P' && data[1] == 'K' &&
           ((data[2] == 3 && data[3] == 4) || (data[2] == 5 && data[3] == 6));
}

unsigned char *fv_inflate(const unsigned char *data, size_t len, int raw, size_t limit, size_t *out_len)
{
    z_stream z;
    size_t cap = len * 4 + 1024;
    unsigned char *out;
    int rc;

    *out_len = 0;
    if (cap > limit)
        cap = limit;
    out = malloc(cap + 1);
    if (!out)
        return NULL;
    memset(&z, 0, sizeof z);
    if (inflateInit2(&z, raw ? -15 : 15) != Z_OK) {
        free(out);
        return NULL;
    }
    z.next_in = (unsigned char *)data;
    z.avail_in = len > 0xFFFFFFFFu ? 0xFFFFFFFFu : (uInt)len;
    for (;;) {
        z.next_out = out + z.total_out;
        z.avail_out = (uInt)(cap - z.total_out);
        rc = inflate(&z, Z_NO_FLUSH);
        if (rc == Z_STREAM_END)
            break;
        if (rc != Z_OK && rc != Z_BUF_ERROR)
            break;
        if (z.avail_out == 0) {
            size_t ncap;
            unsigned char *grown;
            if (cap >= limit)
                break;
            ncap = cap * 2 > limit ? limit : cap * 2;
            grown = realloc(out, ncap + 1);
            if (!grown)
                break;
            out = grown;
            cap = ncap;
        } else if (z.avail_in == 0) {
            break;
        }
    }
    *out_len = z.total_out;
    inflateEnd(&z);
    /* A stream that ended early still gave what it had: damaged evidence is read as far as it goes. */
    if (*out_len == 0 && rc != Z_STREAM_END) {
        free(out);
        return NULL;
    }
    out[*out_len] = '\0';
    return out;
}

static int find_directory(const unsigned char *d, size_t len, uint64_t *offset, uint64_t *size, uint64_t *count,
                          size_t *comment_at, size_t *comment_len)
{
    size_t floor = len > 65557 ? len - 65557 : 0;
    size_t i;

    if (len < 22)
        return -1;
    for (i = len - 22;; i--) {
        if (fv_le32(d + i) == 0x06054b50u) {
            *count = fv_le16(d + i + 10);
            *size = fv_le32(d + i + 12);
            *offset = fv_le32(d + i + 16);
            *comment_len = fv_le16(d + i + 20);
            *comment_at = i + 22;
            if (*comment_at + *comment_len > len)
                *comment_len = len - *comment_at;
            /* ZIP64: a locator right before this record points at the 64-bit one. */
            if (i >= 20 && fv_le32(d + i - 20) == 0x07064b50u) {
                uint64_t at = fv_le64(d + i - 20 + 8);
                if (at + 56 <= len && fv_le32(d + at) == 0x06064b50u) {
                    *count = fv_le64(d + at + 32);
                    *size = fv_le64(d + at + 40);
                    *offset = fv_le64(d + at + 48);
                }
            }
            return 0;
        }
        if (i == floor)
            break;
    }
    return -1;
}

fv_zip *fv_zip_open(const unsigned char *data, size_t len)
{
    uint64_t offset = 0, size = 0, count = 0;
    size_t comment_at = 0, comment_len = 0;
    fv_zip *zip;
    uint64_t pos;
    uint64_t i;

    if (find_directory(data, len, &offset, &size, &count, &comment_at, &comment_len) != 0)
        return NULL;
    if (offset > len || count > ZIP_MAX_ENTRIES)
        return NULL;
    zip = calloc(1, sizeof *zip);
    if (!zip)
        return NULL;
    zip->data = data;
    zip->len = len;
    if (comment_len)
        zip->comment = fv_utf8_clean((const char *)data + comment_at, comment_len, 1);
    zip->entries = calloc(count ? (size_t)count : 1, sizeof *zip->entries);
    if (!zip->entries) {
        fv_zip_close(zip);
        return NULL;
    }
    pos = offset;
    for (i = 0; i < count; i++) {
        const unsigned char *h;
        fv_zip_entry *e = &zip->entries[zip->count];
        size_t name_len, extra_len, note_len;
        size_t x;

        if (pos + 46 > len || fv_le32(data + pos) != 0x02014b50u)
            break;
        h = data + pos;
        name_len = fv_le16(h + 28);
        extra_len = fv_le16(h + 30);
        note_len = fv_le16(h + 32);
        if (pos + 46 + name_len + extra_len + note_len > len)
            break;
        e->flags = fv_le16(h + 8);
        e->method = fv_le16(h + 10);
        e->packed = fv_le32(h + 20);
        e->size = fv_le32(h + 24);
        e->offset = fv_le32(h + 42);
        e->encrypted = (e->flags & 1u) != 0;
        e->has_mtime = fv_dostime_unix(fv_le16(h + 14), fv_le16(h + 12), &e->mtime);
        if (e->flags & 0x800u) {
            e->name = fv_utf8_clean((const char *)h + 46, name_len, 0);
        } else {
            e->name = malloc(name_len * 2 + 1);
            if (e->name)
                fv_latin1_utf8(h + 46, name_len, e->name, name_len * 2 + 1);
        }
        if (!e->name)
            break;
        e->directory = name_len > 0 && h[46 + name_len - 1] == '/';
        /* Extra fields: 64-bit sizes, and the marker of AES encryption. */
        for (x = 0; x + 4 <= extra_len;) {
            const unsigned char *f = h + 46 + name_len + x;
            unsigned id = fv_le16(f);
            size_t flen = fv_le16(f + 2);
            if (x + 4 + flen > extra_len)
                break;
            if (id == 0x0001) {
                size_t at = 4;
                if (e->size == 0xFFFFFFFFu && at + 8 <= 4 + flen) {
                    e->size = fv_le64(f + at);
                    at += 8;
                }
                if (e->packed == 0xFFFFFFFFu && at + 8 <= 4 + flen) {
                    e->packed = fv_le64(f + at);
                    at += 8;
                }
                if (e->offset == 0xFFFFFFFFu && at + 8 <= 4 + flen)
                    e->offset = fv_le64(f + at);
            } else if (id == 0x9901) {
                e->encrypted = 1;
            }
            x += 4 + flen;
        }
        zip->count++;
        pos += 46 + name_len + extra_len + note_len;
    }
    return zip;
}

void fv_zip_close(fv_zip *zip)
{
    size_t i;

    if (!zip)
        return;
    for (i = 0; i < zip->count; i++)
        free(zip->entries[i].name);
    free(zip->entries);
    free(zip->comment);
    free(zip);
}

int fv_zip_find(const fv_zip *zip, const char *name)
{
    size_t i;

    for (i = 0; zip && i < zip->count; i++) {
        if (strcmp(zip->entries[i].name, name) == 0)
            return (int)i;
    }
    return -1;
}

unsigned char *fv_zip_read(const fv_zip *zip, size_t index, size_t limit, size_t *len)
{
    const fv_zip_entry *e;
    const unsigned char *local;
    uint64_t start;
    unsigned char *out;

    *len = 0;
    if (!zip || index >= zip->count)
        return NULL;
    e = &zip->entries[index];
    if (e->encrypted || e->size > limit || e->offset + 30 > zip->len)
        return NULL;
    local = zip->data + e->offset;
    if (fv_le32(local) != 0x04034b50u)
        return NULL;
    start = e->offset + 30 + fv_le16(local + 26) + fv_le16(local + 28);
    if (start > zip->len || e->packed > zip->len - start)
        return NULL;
    if (e->method == 0) {
        out = malloc((size_t)e->packed + 1);
        if (!out)
            return NULL;
        memcpy(out, zip->data + start, (size_t)e->packed);
        out[e->packed] = '\0';
        *len = (size_t)e->packed;
        return out;
    }
    if (e->method == 8)
        return fv_inflate(zip->data + start, (size_t)e->packed, 1, limit, len);
    return NULL;
}
