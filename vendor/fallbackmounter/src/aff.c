#include "internal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <zlib.h>

#define AFF_MAX_PAGES 1048576

typedef struct aff_seg {
    char name[64];
    uint64_t off;
    uint32_t len;
    uint32_t flags;
} aff_seg;

typedef struct fm_aff {
    int fd;
    uint64_t size;
    uint32_t page_size;
    aff_seg *segs;
    int nsegs;
} fm_aff;

static int pread_all(int fd, void *buf, size_t n, uint64_t off)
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

static int inflate_seg(const uint8_t *in, size_t inlen, uint8_t *out, size_t outlen)
{
    z_stream zs;
    int rc;
    memset(&zs, 0, sizeof zs);
    zs.next_in = (Bytef *)in;
    zs.avail_in = (uInt)inlen;
    zs.next_out = out;
    zs.avail_out = (uInt)outlen;
    if (inflateInit(&zs) != Z_OK)
        return -1;
    rc = inflate(&zs, Z_FINISH);
    inflateEnd(&zs);
    return (rc == Z_STREAM_END || rc == Z_OK) ? 0 : -1;
}

fm_aff *fm_aff_open(const char *path, uint64_t *size_out, char *err, size_t errlen)
{
    fm_aff *a = calloc(1, sizeof *a);
    uint8_t hdr[16];
    uint64_t pos = 0;
    off_t end;

    if (!a) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    a->fd = open(path, O_RDONLY | O_CLOEXEC);
    if (a->fd < 0) {
        snprintf(err, errlen, "open %s: %s", path, strerror(errno));
        free(a);
        return NULL;
    }
    end = lseek(a->fd, 0, SEEK_END);
    if (pread_all(a->fd, hdr, 8, 0) != 0 || memcmp(hdr, "AFF", 3) != 0) {
        snprintf(err, errlen, "not an AFF image");
        close(a->fd);
        free(a);
        return NULL;
    }
    a->page_size = 16u * 1024u * 1024u;
    pos = 8;
    while (end > 0 && pos + 16 < (uint64_t)end && a->nsegs < AFF_MAX_PAGES) {
        uint8_t sh[16];
        uint32_t namelen, datalen, flags;
        aff_seg *ns;
        if (pread_all(a->fd, sh, 16, pos) != 0)
            break;
        if (memcmp(sh, "AFF", 3) != 0 && memcmp(sh, "ATT", 3) != 0) {
            /* AFF segment header: magic 4, namelen 4, datalen 4, flag 4 in some versions.
               Classic AFF: "AFF\0" then name length. */
        }
        namelen = fm_be32(sh + 4);
        datalen = fm_be32(sh + 8);
        flags = fm_be32(sh + 12);
        if (namelen == 0 || namelen > 63 || datalen > 64u * 1024u * 1024u)
            break;
        ns = realloc(a->segs, (size_t)(a->nsegs + 1) * sizeof *a->segs);
        if (!ns)
            break;
        a->segs = ns;
        memset(&a->segs[a->nsegs], 0, sizeof a->segs[0]);
        if (pread_all(a->fd, a->segs[a->nsegs].name, namelen, pos + 16) != 0)
            break;
        a->segs[a->nsegs].name[namelen] = '\0';
        a->segs[a->nsegs].off = pos + 16 + namelen;
        a->segs[a->nsegs].len = datalen;
        a->segs[a->nsegs].flags = flags;
        if (strcmp(a->segs[a->nsegs].name, "pagesize") == 0 && datalen == 4) {
            uint8_t v[4];
            if (pread_all(a->fd, v, 4, a->segs[a->nsegs].off) == 0)
                a->page_size = fm_be32(v);
        }
        if (strcmp(a->segs[a->nsegs].name, "imagesize") == 0 && datalen == 8) {
            uint8_t v[8];
            if (pread_all(a->fd, v, 8, a->segs[a->nsegs].off) == 0)
                a->size = fm_be64(v);
        }
        a->nsegs++;
        pos += 16 + namelen + datalen;
        /* segments are often padded to 8? keep walking by header scan if needed */
        if (pos + 8 < (uint64_t)end) {
            uint8_t mag[4];
            if (pread_all(a->fd, mag, 4, pos) == 0 && memcmp(mag, "AFF", 3) != 0) {
                uint64_t scan;
                for (scan = pos; scan + 8 < (uint64_t)end && scan < pos + 16; scan++) {
                    if (pread_all(a->fd, mag, 4, scan) == 0 && memcmp(mag, "AFF", 3) == 0) {
                        pos = scan;
                        break;
                    }
                }
            }
        }
    }
    if (a->size == 0) {
        int i;
        uint64_t maxpage = 0;
        for (i = 0; i < a->nsegs; i++) {
            unsigned long pg;
            if (sscanf(a->segs[i].name, "page%lu", &pg) == 1 && pg + 1 > maxpage)
                maxpage = pg + 1;
        }
        a->size = maxpage * a->page_size;
    }
    if (a->size == 0) {
        snprintf(err, errlen, "AFF image has no pages");
        fm_aff_close(a);
        return NULL;
    }
    if (size_out)
        *size_out = a->size;
    return a;
}

int fm_aff_pread(fm_aff *a, void *buf, size_t n, uint64_t off)
{
    uint8_t *out = buf;
    size_t done = 0;
    if (!a)
        return -1;
    if (off >= a->size)
        return 0;
    if (off + n > a->size)
        n = (size_t)(a->size - off);
    memset(buf, 0, n);
    while (done < n) {
        uint64_t pos = off + done;
        uint64_t page = pos / a->page_size;
        uint32_t in_page = (uint32_t)(pos % a->page_size);
        size_t chunk = a->page_size - in_page;
        char name[32];
        int i, found = -1;
        if (chunk > n - done)
            chunk = n - done;
        snprintf(name, sizeof name, "page%llu", (unsigned long long)page);
        for (i = 0; i < a->nsegs; i++) {
            if (strcmp(a->segs[i].name, name) == 0) {
                found = i;
                break;
            }
        }
        if (found >= 0) {
            uint8_t *raw = malloc(a->segs[found].len ? a->segs[found].len : 1);
            uint8_t *plain = malloc(a->page_size);
            if (!raw || !plain) {
                free(raw);
                free(plain);
                return -1;
            }
            if (pread_all(a->fd, raw, a->segs[found].len, a->segs[found].off) != 0) {
                free(raw);
                free(plain);
                return -1;
            }
            if (a->segs[found].flags & 1) {
                if (inflate_seg(raw, a->segs[found].len, plain, a->page_size) != 0) {
                    /* a damaged page is an error, not a page of zeros */
                    free(raw);
                    free(plain);
                    return -1;
                }
            } else if (a->segs[found].len >= a->page_size) {
                memcpy(plain, raw, a->page_size);
            } else {
                memset(plain, 0, a->page_size);
                memcpy(plain, raw, a->segs[found].len);
            }
            memcpy(out + done, plain + in_page, chunk);
            free(raw);
            free(plain);
        }
        done += chunk;
    }
    return (int)n;
}

void fm_aff_close(fm_aff *a)
{
    if (!a)
        return;
    if (a->fd >= 0)
        close(a->fd);
    free(a->segs);
    free(a);
}
