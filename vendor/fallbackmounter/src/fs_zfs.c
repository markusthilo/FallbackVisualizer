#include "internal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <zlib.h>
#include <lz4.h>
#include <zstd.h>

#define ZFS_LABEL (256 * 1024)
#define ZFS_UB_OFF (128 * 1024)
#define ZFS_UB_SIZE 1024
#define ZFS_UB_COUNT 128
#define ZFS_MAGIC 0x00bab10cULL
#define ZFS_COMPRESS_LZJB 3
#define ZFS_COMPRESS_OFF 2
#define ZFS_COMPRESS_EMPTY 4
#define ZFS_COMPRESS_GZIP1 5
#define ZFS_COMPRESS_GZIP9 13
#define ZFS_COMPRESS_ZLE 14
#define ZFS_COMPRESS_LZ4 15
#define ZFS_COMPRESS_ZSTD 16
#define ZFS_OT_ZNODE 17
#define ZFS_OT_SA 44
#define ZFS_DIRENT_OBJ(v) ((v) & 0xffffffffffffULL)
#define ZFS_ZBT_MICRO ((1ULL << 63) + 3)
#define ZFS_ZBT_HEADER ((1ULL << 63) + 1)
#define ZFS_ZBT_LEAF (1ULL << 63)
#define ZFS_ZAP_MAGIC 0x2F52AB2ABull
#define ZFS_LEAF_MAGIC 0x2AB1EAFu
#define ZFS_SA_MAGIC 0x2F505A

typedef struct zfile {
    uint8_t dnode[512];
    uint64_t size;
} zfile;

typedef struct zfs_sa_attr {
    char name[24];
    uint16_t num;
    uint16_t length;
} zfs_sa_attr;

typedef struct zfs_sa_layout {
    uint16_t num;
    uint16_t ids[32];
    int nids;
} zfs_sa_layout;

typedef struct zfs_fs {
    int fd;
    uint8_t meta[512];
    uint64_t root_obj;
    zfile *open[64];
    int nopen;
    int sa_ready;
    zfs_sa_attr attrs[32];
    int nattrs;
    zfs_sa_layout layouts[64];
    int nlayouts;
} zfs_fs;

static int pread_full(int fd, void *buf, size_t n, off_t off)
{
    uint8_t *p = buf;
    size_t got = 0;
    while (got < n) {
        ssize_t r = pread(fd, p + got, n - got, off + (off_t)got);
        if (r <= 0)
            return -1;
        got += (size_t)r;
    }
    return 0;
}

static int lz4_block(const uint8_t *src, size_t slen, uint8_t *dst, size_t dlen)
{
    size_t si = 0;
    size_t di = 0;
    while (di < dlen) {
        uint8_t token;
        size_t lit;
        size_t match;
        uint16_t offset;
        uint8_t s;
        size_t i;
        if (si >= slen)
            return -1;
        token = src[si++];
        lit = token >> 4;
        if (lit == 15) {
            do {
                if (si >= slen)
                    return -1;
                s = src[si++];
                lit += s;
            } while (s == 255);
        }
        if (si + lit > slen || di + lit > dlen)
            return -1;
        memcpy(dst + di, src + si, lit);
        si += lit;
        di += lit;
        if (di == dlen)
            return 0;
        if (si + 2 > slen)
            return -1;
        offset = (uint16_t)(src[si] | (src[si + 1] << 8));
        si += 2;
        if (offset == 0 || offset > di)
            return -1;
        match = (size_t)(token & 15) + 4;
        if ((token & 15) == 15) {
            do {
                if (si >= slen)
                    return -1;
                s = src[si++];
                match += s;
            } while (s == 255);
        }
        if (di + match > dlen)
            return -1;
        for (i = 0; i < match; i++)
            dst[di + i] = dst[di - offset + i];
        di += match;
    }
    return 0;
}

static int lzjb_decompress(const uint8_t *src, size_t slen, uint8_t *dst, size_t dlen)
{
    size_t si = 0;
    size_t di = 0;
    uint8_t copymap = 0;
    int copymask = 1 << 7;
    while (di < dlen) {
        copymask <<= 1;
        if (copymask == (1 << 8)) {
            copymask = 1;
            if (si >= slen)
                return -1;
            copymap = src[si++];
        }
        if (copymap & copymask) {
            int mlen;
            int offset;
            size_t cpy;
            if (si + 2 > slen)
                return -1;
            mlen = (src[si] >> 2) + 3;
            offset = ((src[si] << 8) | src[si + 1]) & 0x3ff;
            si += 2;
            if (offset == 0 || (size_t)offset > di)
                return -1;
            cpy = di - (size_t)offset;
            while (mlen-- > 0 && di < dlen)
                dst[di++] = dst[cpy++];
        } else {
            if (si >= slen)
                return -1;
            dst[di++] = src[si++];
        }
    }
    return 0;
}

static int zle_decompress(const uint8_t *src, size_t slen, uint8_t *dst, size_t dlen)
{
    size_t si = 0;
    size_t di = 0;
    const int n = 64;
    while (si < slen && di < dlen) {
        int len = 1 + src[si++];
        if (len <= n) {
            if (si + (size_t)len > slen || di + (size_t)len > dlen)
                return -1;
            memcpy(dst + di, src + si, (size_t)len);
            si += (size_t)len;
            di += (size_t)len;
        } else {
            len -= n;
            if (di + (size_t)len > dlen)
                return -1;
            memset(dst + di, 0, (size_t)len);
            di += (size_t)len;
        }
    }
    return di == dlen ? 0 : -1;
}

static uint64_t bp_lsize(const uint8_t *bp)
{
    uint64_t prop = fm_le64(bp + 48);
    return ((prop & 0xffff) + 1) << 9;
}

static uint64_t bp_psize(const uint8_t *bp)
{
    uint64_t prop = fm_le64(bp + 48);
    return (((prop >> 16) & 0xffff) + 1) << 9;
}

static int bp_compress(const uint8_t *bp)
{
    uint64_t prop = fm_le64(bp + 48);
    return (int)((prop >> 32) & 0x7f);
}

static int bp_level(const uint8_t *bp)
{
    uint64_t prop = fm_le64(bp + 48);
    return (int)((prop >> 56) & 0x1f);
}

static int bp_empty(const uint8_t *bp)
{
    uint64_t birth = fm_le64(bp + 80);
    return birth == 0;
}

static int read_bp(zfs_fs *z, const uint8_t *bp, uint8_t **out, size_t *outlen, int depth);

static int materialise(zfs_fs *z, const uint8_t *bp, uint8_t **out, size_t *outlen)
{
    uint64_t word0 = fm_le64(bp);
    uint64_t word1 = fm_le64(bp + 8);
    uint64_t vdev = word0 >> 32;
    uint64_t asize = (word0 & 0xffffff) << 9;
    uint64_t offset = (word1 & ((1ULL << 63) - 1)) << 9;
    int gang = (word1 >> 63) & 1;
    uint64_t lsize = bp_lsize(bp);
    uint64_t psize = bp_psize(bp);
    int comp = bp_compress(bp);
    uint8_t *phys;
    uint8_t *logical;
    if (gang)
        return -1;
    if (vdev != 0 || asize == 0 || psize == 0 || lsize == 0 || lsize > 16 * 1024 * 1024)
        return -1;
    phys = malloc((size_t)psize);
    logical = malloc((size_t)lsize);
    if (!phys || !logical) {
        free(phys);
        free(logical);
        return -1;
    }
    if (pread_full(z->fd, phys, (size_t)psize, (off_t)offset) != 0) {
        free(phys);
        free(logical);
        return -1;
    }
    if (comp == ZFS_COMPRESS_OFF || comp == 0) {
        memcpy(logical, phys, lsize < psize ? (size_t)lsize : (size_t)psize);
        if (lsize > psize)
            memset(logical + psize, 0, (size_t)(lsize - psize));
    } else if (comp == ZFS_COMPRESS_EMPTY) {
        memset(logical, 0, (size_t)lsize);
    } else if (comp == ZFS_COMPRESS_LZ4) {
        int ok = -1;
        if (psize >= 4) {
            uint32_t csz = fm_be32(phys);
            if (csz > 0 && (uint64_t)csz + 4u <= psize) {
                int got = LZ4_decompress_safe((const char *)phys + 4, (char *)logical, (int)csz, (int)lsize);
                if (got == (int)lsize)
                    ok = 0;
            }
        }
        if (ok != 0 && lz4_block(phys, (size_t)psize, logical, (size_t)lsize) != 0) {
            free(phys);
            free(logical);
            return -1;
        }
    } else if (comp >= ZFS_COMPRESS_GZIP1 && comp <= ZFS_COMPRESS_GZIP9) {
        uLongf dest = (uLongf)lsize;
        if (uncompress(logical, &dest, phys, (uLong)psize) != Z_OK || dest != lsize) {
            free(phys);
            free(logical);
            return -1;
        }
    } else if (comp == ZFS_COMPRESS_ZSTD) {
        size_t got;
        const uint8_t *src = phys;
        size_t slen = (size_t)psize;
        if (psize >= 8) {
            uint32_t csz = fm_be32(phys);
            if (csz > 0 && (uint64_t)csz + 8u <= psize) {
                src = phys + 8;
                slen = csz;
            }
        }
        got = ZSTD_decompress(logical, (size_t)lsize, src, slen);
        if (ZSTD_isError(got) || got != lsize) {
            free(phys);
            free(logical);
            return -1;
        }
    } else if (comp == ZFS_COMPRESS_LZJB) {
        if (lzjb_decompress(phys, (size_t)psize, logical, (size_t)lsize) != 0) {
            free(phys);
            free(logical);
            return -1;
        }
    } else if (comp == ZFS_COMPRESS_ZLE) {
        if (zle_decompress(phys, (size_t)psize, logical, (size_t)lsize) != 0) {
            free(phys);
            free(logical);
            return -1;
        }
    } else {
        free(phys);
        free(logical);
        return -1;
    }
    free(phys);
    *out = logical;
    *outlen = (size_t)lsize;
    return 0;
}

static int read_bp(zfs_fs *z, const uint8_t *bp, uint8_t **out, size_t *outlen, int depth)
{
    int level;
    uint8_t *block = NULL;
    size_t len = 0;
    if (depth > 6)
        return -1;
    if (bp_empty(bp)) {
        size_t lsize = (size_t)bp_lsize(bp);
        if (lsize == 512)
            lsize = 0;
        *out = calloc(1, lsize ? lsize : 1);
        if (!*out)
            return -1;
        *outlen = lsize;
        return 0;
    }
    level = bp_level(bp);
    if (materialise(z, bp, &block, &len) != 0)
        return -1;
    if (level == 0) {
        *out = block;
        *outlen = len;
        return 0;
    }
    {
        size_t count = len / 128;
        size_t i;
        size_t total = 0;
        uint8_t *joined = NULL;
        for (i = 0; i < count; i++) {
            uint8_t *part = NULL;
            size_t plen = 0;
            uint8_t *grown;
            if (bp_empty(block + i * 128) && bp_lsize(block + i * 128) <= 512)
                continue;
            if (read_bp(z, block + i * 128, &part, &plen, depth + 1) != 0) {
                free(block);
                free(joined);
                return -1;
            }
            grown = realloc(joined, total + plen);
            if (!grown) {
                free(part);
                free(block);
                free(joined);
                return -1;
            }
            joined = grown;
            memcpy(joined + total, part, plen);
            total += plen;
            free(part);
        }
        free(block);
        *out = joined ? joined : calloc(1, 1);
        *outlen = total;
        return *out ? 0 : -1;
    }
}

static const uint8_t *dnode_bonus(const uint8_t *dn, uint16_t *bonuslen)
{
    uint8_t nblkptr = dn[3];
    size_t off;
    *bonuslen = fm_le16(dn + 10);
    if (nblkptr > 3)
        nblkptr = 3;
    off = 64 + (size_t)nblkptr * 128;
    if (off > 512)
        off = 512;
    if (*bonuslen > 512 - off)
        *bonuslen = (uint16_t)(512 - off);
    return dn + off;
}

static int dnode_block(const uint8_t *dn, uint64_t blkid, uint8_t *bp_out)
{
    uint8_t nlevels = dn[2];
    uint8_t nblkptr = dn[3];
    uint8_t shift = dn[1];
    if (nblkptr > 3)
        nblkptr = 3;
    if (nlevels <= 1) {
        if (blkid >= nblkptr)
            return -1;
        memcpy(bp_out, dn + 64 + (size_t)blkid * 128, 128);
        return 0;
    }
    if (nlevels == 2 && shift >= 7 && shift < 32 && nblkptr > 0) {
        uint32_t per = (1u << shift) / 128;
        uint32_t which = per ? (uint32_t)(blkid / per) : 0;
        uint32_t idx = per ? (uint32_t)(blkid % per) : 0;
        uint8_t *indirect = NULL;
        size_t len = 0;
        if (which >= nblkptr)
            return -1;
        /* The indirect block is addressed by the dnode blkptr. A zfs_fs is
           required to read it, so callers with nlevels > 1 use dnode_read. */
        (void)indirect;
        (void)len;
        (void)idx;
        return -1;
    }
    return -1;
}

static int dnode_data_bp(zfs_fs *z, const uint8_t *dn, uint64_t blkid, uint8_t bp[128])
{
    uint8_t nlevels = dn[2];
    uint8_t nblkptr = dn[3];
    uint8_t shift = dn[1];
    uint64_t epb;
    uint64_t idx;
    int lvl;
    uint8_t cur[128];
    if (nblkptr > 3)
        nblkptr = 3;
    if (nlevels == 0 || nlevels > 6 || nblkptr == 0)
        return -1;
    if (nlevels == 1)
        return dnode_block(dn, blkid, bp);
    if (shift < 7 || shift >= 32)
        return -1;
    epb = 1ULL << (shift - 7);
    if (epb == 0)
        return -1;
    idx = blkid;
    for (lvl = 1; lvl < nlevels; lvl++)
        idx /= epb;
    if (idx >= nblkptr)
        return -1;
    memcpy(cur, dn + 64 + (size_t)idx * 128, 128);
    for (lvl = nlevels - 1; lvl >= 1; lvl--) {
        uint8_t *indirect = NULL;
        size_t ilen = 0;
        uint64_t div = 1;
        uint64_t sub;
        int k;
        for (k = 1; k < lvl; k++) {
            if (div > UINT64_MAX / epb)
                return -1;
            div *= epb;
        }
        sub = (blkid / div) % epb;
        if (read_bp(z, cur, &indirect, &ilen, 0) != 0)
            return -1;
        if ((sub + 1) * 128 > ilen) {
            free(indirect);
            return -1;
        }
        memcpy(cur, indirect + (size_t)sub * 128, 128);
        free(indirect);
    }
    memcpy(bp, cur, 128);
    return 0;
}

static int dnode_read(zfs_fs *z, const uint8_t *dn, void *dst, size_t n, uint64_t off)
{
    uint16_t sectors = fm_le16(dn + 8);
    uint32_t blksz = sectors ? ((uint32_t)sectors << 9) : 512;
    uint8_t *out = dst;
    size_t done = 0;
    if (dn[2] > 6)
        return -1;
    while (done < n) {
        uint64_t blkid = (off + done) / blksz;
        uint32_t skip = (uint32_t)((off + done) % blksz);
        uint8_t bp[128];
        uint8_t *block = NULL;
        size_t len = 0;
        size_t take;
        if (dnode_data_bp(z, dn, blkid, bp) != 0)
            return -1;
        if (read_bp(z, bp, &block, &len, 0) != 0)
            return -1;
        if (skip >= len) {
            free(block);
            return -1;
        }
        take = len - skip;
        if (take > n - done)
            take = n - done;
        memcpy(out + done, block + skip, take);
        free(block);
        done += take;
    }
    return 0;
}

static uint64_t zap_crc64(uint64_t salt, const char *name)
{
    static uint64_t table[256];
    static int ready;
    uint64_t crc = salt;
    const uint8_t *p = (const uint8_t *)name;
    if (!ready) {
        unsigned i, j;
        for (i = 0; i < 256; i++) {
            uint64_t c = i;
            for (j = 0; j < 8; j++)
                c = (c & 1) ? (0xC96C5795D7870F42ull ^ (c >> 1)) : (c >> 1);
            table[i] = c;
        }
        ready = 1;
    }
    while (*p) {
        crc = table[(crc ^ *p) & 0xff] ^ (crc >> 8);
        p++;
    }
    return crc;
}

static int zap_leaf_scan(const uint8_t *leaf, uint32_t blksz, const char *want, uint64_t *value,
                         int (*cb)(void *, const char *, uint64_t), void *ctx)
{
    uint32_t nchunks;
    uint32_t i;
    if (blksz < 48 || fm_le64(leaf) != ZFS_ZBT_LEAF || fm_le32(leaf + 24) != ZFS_LEAF_MAGIC)
        return -1;
    nchunks = (blksz - 48) / 24;
    for (i = 0; i < nchunks; i++) {
        const uint8_t *ch = leaf + 48 + i * 24;
        char name[256];
        uint16_t nlen, nchn, vchn, vlen;
        uint32_t npos;
        uint64_t val = 0;
        if (ch[0] != 252)
            continue;
        nchn = fm_le16(ch + 4);
        nlen = fm_le16(ch + 6);
        vchn = fm_le16(ch + 8);
        vlen = fm_le16(ch + 10);
        if (nlen == 0 || nlen >= sizeof name || nchn >= nchunks)
            continue;
        npos = 0;
        while (npos < nlen && nchn < nchunks) {
            const uint8_t *arr = leaf + 48 + nchn * 24;
            unsigned k;
            if (arr[0] != 251)
                break;
            for (k = 0; k < 21 && npos < nlen; k++)
                name[npos++] = (char)arr[1 + k];
            nchn = fm_le16(arr + 22);
        }
        if (npos && name[npos - 1] == '\0')
            npos--;
        name[npos] = '\0';
        if (ch[1] == 8 && vlen >= 1 && vchn < nchunks) {
            const uint8_t *arr = leaf + 48 + vchn * 24;
            if (arr[0] == 251)
                val = fm_le64(arr + 1);
        }
        if (want) {
            if (strcmp(name, want) == 0) {
                if (value)
                    *value = val;
                return 0;
            }
        } else if (cb && name[0] && cb(ctx, name, val) != 0) {
            return -1;
        }
    }
    return want ? -1 : 0;
}

static int zap_fat(zfs_fs *z, const uint8_t *dn, const uint8_t *hdr, uint32_t blksz, const char *want, uint64_t *value,
                   int (*cb)(void *, const char *, uint64_t), void *ctx)
{
    uint64_t nblks = fm_le64(hdr + 24);
    uint64_t shift = fm_le64(hdr + 32);
    uint64_t salt = fm_le64(hdr + 80);
    uint64_t hash;
    uint64_t idx;
    uint8_t ptr[8];
    uint8_t *leaf;
    uint64_t leafblk;
    if (fm_le64(hdr) != ZFS_ZBT_HEADER || fm_le64(hdr + 8) != ZFS_ZAP_MAGIC)
        return -1;
    if (nblks == 0 || nblks > 65536 || shift > 16 || blksz < 8)
        return -1;
    leaf = malloc(blksz);
    if (!leaf)
        return -1;
    if (want) {
        hash = zap_crc64(salt, want);
        idx = shift ? (hash >> (64 - shift)) : 0;
        if (idx >= nblks * (blksz / 8)) {
            free(leaf);
            return -1;
        }
        if (dnode_read(z, dn, ptr, 8, blksz + idx * 8) != 0) {
            free(leaf);
            return -1;
        }
        leafblk = fm_le64(ptr);
        if (dnode_read(z, dn, leaf, blksz, leafblk * blksz) != 0 ||
            zap_leaf_scan(leaf, blksz, want, value, NULL, NULL) != 0) {
            free(leaf);
            return -1;
        }
        free(leaf);
        return 0;
    }
    {
        uint64_t nptr = nblks * (blksz / 8);
        uint64_t *seen;
        uint64_t nseen = 0;
        if (nptr == 0 || nptr > 65536) {
            free(leaf);
            return -1;
        }
        seen = calloc((size_t)nptr, sizeof *seen);
        if (!seen) {
            free(leaf);
            return -1;
        }
        for (idx = 0; idx < nptr; idx++) {
            uint64_t j;
            int dup = 0;
            if (dnode_read(z, dn, ptr, 8, blksz + idx * 8) != 0)
                continue;
            leafblk = fm_le64(ptr);
            for (j = 0; j < nseen; j++) {
                if (seen[j] == leafblk)
                    dup = 1;
            }
            if (dup)
                continue;
            seen[nseen++] = leafblk;
            if (dnode_read(z, dn, leaf, blksz, leafblk * blksz) != 0)
                continue;
            if (zap_leaf_scan(leaf, blksz, NULL, NULL, cb, ctx) != 0) {
                free(seen);
                free(leaf);
                return -1;
            }
        }
        free(seen);
    }
    free(leaf);
    return 0;
}

static int zap_lookup(zfs_fs *z, const uint8_t *dn, const char *key, uint64_t *value)
{
    uint16_t sectors = fm_le16(dn + 8);
    uint32_t blksz = sectors ? ((uint32_t)sectors << 9) : 512;
    uint8_t *block = malloc(blksz);
    size_t i;
    if (!block)
        return -1;
    if (dnode_read(z, dn, block, blksz, 0) != 0) {
        free(block);
        return -1;
    }
    if (fm_le64(block) == ZFS_ZBT_HEADER) {
        int rc = zap_fat(z, dn, block, blksz, key, value, NULL, NULL);
        free(block);
        return rc;
    }
    if (fm_le64(block) != ZFS_ZBT_MICRO) {
        free(block);
        return -1;
    }
    for (i = 40; i + 64 <= blksz; i += 64) {
        const char *name = (const char *)(block + i + 14);
        size_t nmax = 64 - 14;
        if (name[0] && strnlen(name, nmax) < nmax && strcmp(name, key) == 0) {
            *value = fm_le64(block + i);
            free(block);
            return 0;
        }
    }
    free(block);
    return -1;
}

static int zap_leaf_raw(const uint8_t *leaf, uint32_t blksz, const char *want, uint8_t *out, size_t outcap,
                        size_t *outlen)
{
    uint32_t nchunks;
    uint32_t i;
    if (blksz < 48 || fm_le64(leaf) != ZFS_ZBT_LEAF || fm_le32(leaf + 24) != ZFS_LEAF_MAGIC)
        return -1;
    nchunks = (blksz - 48) / 24;
    for (i = 0; i < nchunks; i++) {
        const uint8_t *ch = leaf + 48 + i * 24;
        char name[256];
        uint16_t nlen, nchn, vchn, vlen;
        uint8_t isize;
        uint32_t npos;
        size_t nbytes;
        size_t copied = 0;
        if (ch[0] != 252)
            continue;
        isize = ch[1];
        nchn = fm_le16(ch + 4);
        nlen = fm_le16(ch + 6);
        vchn = fm_le16(ch + 8);
        vlen = fm_le16(ch + 10);
        if (nlen == 0 || nlen >= sizeof name || nchn >= nchunks)
            continue;
        npos = 0;
        while (npos < nlen && nchn < nchunks) {
            const uint8_t *arr = leaf + 48 + nchn * 24;
            unsigned k;
            if (arr[0] != 251)
                break;
            for (k = 0; k < 21 && npos < nlen; k++)
                name[npos++] = (char)arr[1 + k];
            nchn = fm_le16(arr + 22);
        }
        if (npos && name[npos - 1] == '\0')
            npos--;
        name[npos] = '\0';
        if (strcmp(name, want) != 0)
            continue;
        if (isize == 0 || vchn >= nchunks)
            return -1;
        nbytes = (size_t)vlen * isize;
        if (nbytes > outcap)
            nbytes = outcap;
        while (copied < nbytes && vchn < nchunks) {
            const uint8_t *arr = leaf + 48 + vchn * 24;
            size_t take = nbytes - copied;
            if (arr[0] != 251)
                break;
            if (take > 21)
                take = 21;
            memcpy(out + copied, arr + 1, take);
            copied += take;
            vchn = fm_le16(arr + 22);
        }
        *outlen = copied;
        return copied ? 0 : -1;
    }
    return -1;
}

static int zap_lookup_raw(zfs_fs *z, const uint8_t *dn, const char *key, uint8_t *out, size_t outcap, size_t *outlen)
{
    uint16_t sectors = fm_le16(dn + 8);
    uint32_t blksz = sectors ? ((uint32_t)sectors << 9) : 512;
    uint8_t *block = malloc(blksz);
    if (!block)
        return -1;
    if (dnode_read(z, dn, block, blksz, 0) != 0) {
        free(block);
        return -1;
    }
    if (fm_le64(block) == ZFS_ZBT_HEADER) {
        uint64_t nblks = fm_le64(block + 24);
        uint64_t shift = fm_le64(block + 32);
        uint64_t salt = fm_le64(block + 80);
        uint64_t hash;
        uint64_t idx;
        uint8_t ptr[8];
        uint8_t *leaf;
        uint64_t leafblk;
        int rc;
        free(block);
        if (nblks == 0 || nblks > 65536 || shift > 16 || blksz < 8)
            return -1;
        leaf = malloc(blksz);
        if (!leaf)
            return -1;
        hash = zap_crc64(salt, key);
        idx = shift ? (hash >> (64 - shift)) : 0;
        if (idx >= nblks * (blksz / 8) || dnode_read(z, dn, ptr, 8, blksz + idx * 8) != 0) {
            free(leaf);
            return -1;
        }
        leafblk = fm_le64(ptr);
        rc = dnode_read(z, dn, leaf, blksz, leafblk * blksz) == 0
                 ? zap_leaf_raw(leaf, blksz, key, out, outcap, outlen)
                 : -1;
        free(leaf);
        return rc;
    }
    if (fm_le64(block) == ZFS_ZBT_MICRO) {
        size_t i;
        for (i = 40; i + 64 <= blksz; i += 64) {
            const char *name = (const char *)(block + i + 14);
            size_t nmax = 64 - 14;
            if (name[0] && strnlen(name, nmax) < nmax && strcmp(name, key) == 0) {
                size_t n = outcap < 8 ? outcap : 8;
                memcpy(out, block + i, n);
                *outlen = n;
                free(block);
                return 0;
            }
        }
    }
    free(block);
    return -1;
}

static int load_object(zfs_fs *z, uint64_t obj, uint8_t dn[512])
{
    return dnode_read(z, z->meta, dn, 512, obj * 512);
}

static int zap_u64(const uint8_t *bonus, size_t bonuslen, size_t index, uint64_t *out)
{
    if ((index + 1) * 8 > bonuslen)
        return -1;
    *out = fm_le64(bonus + index * 8);
    return 0;
}

static int zap_foreach(zfs_fs *z, const uint8_t *dn, int (*cb)(void *, const char *, uint64_t), void *ctx)
{
    uint16_t sectors = fm_le16(dn + 8);
    uint32_t blksz = sectors ? ((uint32_t)sectors << 9) : 512;
    uint8_t *block = malloc(blksz);
    size_t i;
    if (!block)
        return -1;
    if (dnode_read(z, dn, block, blksz, 0) != 0) {
        free(block);
        return -1;
    }
    if (fm_le64(block) == ZFS_ZBT_HEADER) {
        int rc = zap_fat(z, dn, block, blksz, NULL, NULL, cb, ctx);
        free(block);
        return rc;
    }
    if (fm_le64(block) != ZFS_ZBT_MICRO) {
        free(block);
        return -1;
    }
    for (i = 40; i + 64 <= blksz; i += 64) {
        const char *name = (const char *)(block + i + 14);
        uint64_t value = fm_le64(block + i);
        size_t nmax = 64 - 14;
        if (name[0] && strnlen(name, nmax) < nmax && cb(ctx, name, value) != 0) {
            free(block);
            return -1;
        }
    }
    free(block);
    return 0;
}

static int zfs_load_mos(zfs_fs *z, char *err, size_t errlen)
{
    off_t size;
    off_t labels[4];
    int best_set = 0;
    uint64_t best_txg = 0;
    uint8_t rootbp[128];
    uint8_t *mos = NULL;
    size_t moslen = 0;
    int l;
    int u;

    size = lseek(z->fd, 0, SEEK_END);
    if (size < (off_t)ZFS_LABEL * 4) {
        snprintf(err, errlen, "ZFS vdev is too small");
        return -1;
    }
    labels[0] = 0;
    labels[1] = ZFS_LABEL;
    labels[2] = size - 2 * ZFS_LABEL;
    labels[3] = size - ZFS_LABEL;
    memset(rootbp, 0, sizeof rootbp);
    for (l = 0; l < 4; l++) {
        for (u = 0; u < ZFS_UB_COUNT; u++) {
            uint8_t ub[168];
            uint64_t txg;
            if (pread_full(z->fd, ub, sizeof ub, labels[l] + ZFS_UB_OFF + (off_t)u * ZFS_UB_SIZE) != 0)
                continue;
            if (fm_le64(ub) != ZFS_MAGIC)
                continue;
            txg = fm_le64(ub + 16);
            if (!best_set || txg >= best_txg) {
                best_set = 1;
                best_txg = txg;
                memcpy(rootbp, ub + 40, 128);
            }
        }
    }
    if (!best_set) {
        snprintf(err, errlen, "ZFS uberblock was not found");
        return -1;
    }
    if (read_bp(z, rootbp, &mos, &moslen, 0) != 0 || moslen < 1024) {
        snprintf(err, errlen, "ZFS pool object set cannot be read");
        free(mos);
        return -1;
    }
    memcpy(z->meta, mos, 512);
    free(mos);
    return 0;
}

static int zfs_open_dataset(zfs_fs *z, uint64_t dsl_dir_obj, char *err, size_t errlen)
{
    uint8_t dir[512];
    uint8_t ds[512];
    uint8_t master[512];
    uint16_t bonuslen = 0;
    const uint8_t *bonus;
    uint64_t head = 0;
    uint64_t root_obj = 0;
    uint8_t *mos = NULL;
    size_t moslen = 0;

    if (load_object(z, dsl_dir_obj, dir) != 0) {
        snprintf(err, errlen, "ZFS dataset directory cannot be read");
        return -1;
    }
    bonus = dnode_bonus(dir, &bonuslen);
    if (zap_u64(bonus, bonuslen, 1, &head) != 0 || load_object(z, head, ds) != 0) {
        snprintf(err, errlen, "ZFS dataset cannot be read");
        return -1;
    }
    bonus = dnode_bonus(ds, &bonuslen);
    if (bonuslen < 128 + 128) {
        snprintf(err, errlen, "ZFS dataset bonus is too small");
        return -1;
    }
    if (read_bp(z, bonus + 128, &mos, &moslen, 0) != 0 || moslen < 512) {
        snprintf(err, errlen, "ZFS filesystem object set cannot be read");
        free(mos);
        return -1;
    }
    memcpy(z->meta, mos, 512);
    free(mos);
    if (load_object(z, 1, master) != 0 || zap_lookup(z, master, "ROOT", &root_obj) != 0 || root_obj == 0) {
        snprintf(err, errlen, "ZFS master node cannot be read");
        return -1;
    }
    z->root_obj = root_obj;
    z->sa_ready = 0;
    z->nattrs = 0;
    z->nlayouts = 0;
    {
        uint64_t sa_obj = 0;
        uint8_t sadn[512];
        uint8_t raw[8];
        size_t rawlen = 0;
        uint64_t registry = 0;
        uint64_t layouts = 0;
        if (zap_lookup(z, master, "SA_ATTRS", &sa_obj) == 0 && sa_obj && load_object(z, sa_obj, sadn) == 0 &&
            zap_lookup_raw(z, sadn, "REGISTRY", raw, sizeof raw, &rawlen) == 0 && rawlen >= 8) {
            uint8_t rdn[512];
            uint8_t ldn[512];
            registry = fm_le64(raw);
            if (zap_lookup_raw(z, sadn, "LAYOUTS", raw, sizeof raw, &rawlen) == 0 && rawlen >= 8)
                layouts = fm_le64(raw);
            if (registry && load_object(z, registry, rdn) == 0) {
                static const char *names[] = {"ZPL_ATIME", "ZPL_MTIME", "ZPL_CTIME", "ZPL_CRTIME", "ZPL_GEN",
                                              "ZPL_MODE",  "ZPL_SIZE",  "ZPL_PARENT", "ZPL_LINKS",  "ZPL_XATTR",
                                              "ZPL_RDEV",  "ZPL_FLAGS", "ZPL_UID",    "ZPL_GID",    "ZPL_SYMLINK",
                                              NULL};
                int n;
                for (n = 0; names[n] && z->nattrs < 32; n++) {
                    uint64_t packed = 0;
                    if (zap_lookup(z, rdn, names[n], &packed) != 0)
                        continue;
                    snprintf(z->attrs[z->nattrs].name, sizeof z->attrs[z->nattrs].name, "%s", names[n]);
                    z->attrs[z->nattrs].num = (uint16_t)(packed & 0xffffu);
                    z->attrs[z->nattrs].length = (uint16_t)((packed >> 24) & 0xffffu);
                    z->nattrs++;
                }
            }
            if (layouts && load_object(z, layouts, ldn) == 0) {
                unsigned layout;
                for (layout = 0; layout < 64 && z->nlayouts < 64; layout++) {
                    char key[8];
                    uint8_t buf[64];
                    size_t got = 0;
                    unsigned i;
                    snprintf(key, sizeof key, "%u", layout);
                    if (zap_lookup_raw(z, ldn, key, buf, sizeof buf, &got) != 0 || got < 2)
                        continue;
                    z->layouts[z->nlayouts].num = (uint16_t)layout;
                    z->layouts[z->nlayouts].nids = 0;
                    for (i = 0; i + 1 < got && z->layouts[z->nlayouts].nids < 32; i += 2)
                        z->layouts[z->nlayouts].ids[z->layouts[z->nlayouts].nids++] = fm_le16(buf + i);
                    z->nlayouts++;
                }
            }
            if (z->nattrs && z->nlayouts)
                z->sa_ready = 1;
        }
    }
    return 0;
}

static int zfs_find_dir(zfs_fs *z, uint64_t dsl_dir_obj, const char *path, uint64_t *out)
{
    char copy[256];
    char *save = NULL;
    char *part;
    uint64_t cur = dsl_dir_obj;

    *out = dsl_dir_obj;
    if (!path || !path[0] || strcmp(path, "ROOT") == 0 || strcmp(path, "default") == 0)
        return 0;
    snprintf(copy, sizeof copy, "%s", path);
    for (part = strtok_r(copy, "/", &save); part; part = strtok_r(NULL, "/", &save)) {
        uint8_t dir[512];
        uint8_t zapdn[512];
        uint16_t bonuslen = 0;
        const uint8_t *bonus;
        uint64_t childzap = 0;
        uint64_t child = 0;
        if (load_object(z, cur, dir) != 0)
            return -1;
        bonus = dnode_bonus(dir, &bonuslen);
        if (zap_u64(bonus, bonuslen, 4, &childzap) != 0 || childzap == 0)
            return -1;
        if (load_object(z, childzap, zapdn) != 0 || zap_lookup(z, zapdn, part, &child) != 0 || child == 0)
            return -1;
        cur = child;
    }
    *out = cur;
    return 0;
}

static void *zfs_open_view(const char *dev, const char *view, char *err, size_t errlen)
{
    zfs_fs *z = calloc(1, sizeof *z);
    uint8_t dir[512];
    uint64_t root_dataset = 0;
    uint64_t chosen = 0;
    if (!z) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    z->fd = open(dev, O_RDONLY | O_CLOEXEC);
    if (z->fd < 0) {
        snprintf(err, errlen, "cannot open ZFS vdev");
        free(z);
        return NULL;
    }
    if (zfs_load_mos(z, err, errlen) != 0) {
        close(z->fd);
        free(z);
        return NULL;
    }
    if (load_object(z, 1, dir) != 0 || zap_lookup(z, dir, "root_dataset", &root_dataset) != 0) {
        snprintf(err, errlen, "ZFS pool directory cannot be read");
        close(z->fd);
        free(z);
        return NULL;
    }
    if (zfs_find_dir(z, root_dataset, view, &chosen) != 0 || zfs_open_dataset(z, chosen, err, errlen) != 0) {
        if (!err[0])
            snprintf(err, errlen, "ZFS dataset cannot be read");
        close(z->fd);
        free(z);
        return NULL;
    }
    return z;
}

static void *zfs_open(const char *dev, char *err, size_t errlen)
{
    return zfs_open_view(dev, NULL, err, errlen);
}

struct zfs_list {
    zfs_fs *z;
    char (*names)[80];
    int max;
    int n;
    char prefix[80];
    int depth;
};

static int zfs_list_cb(void *ctx, const char *name, uint64_t obj);

static void zfs_list_dir(struct zfs_list *ls, uint64_t dsl_dir_obj, const char *prefix, int depth)
{
    uint8_t dir[512];
    uint8_t zapdn[512];
    uint16_t bonuslen = 0;
    const uint8_t *bonus;
    uint64_t childzap = 0;

    if (depth > 8 || ls->n >= ls->max)
        return;
    ls->depth = depth;
    if (load_object(ls->z, dsl_dir_obj, dir) != 0)
        return;
    bonus = dnode_bonus(dir, &bonuslen);
    if (zap_u64(bonus, bonuslen, 4, &childzap) != 0 || childzap == 0)
        return;
    if (load_object(ls->z, childzap, zapdn) != 0)
        return;
    snprintf(ls->prefix, sizeof ls->prefix, "%s", prefix ? prefix : "");
    zap_foreach(ls->z, zapdn, zfs_list_cb, ls);
    (void)depth;
}

static int zfs_list_cb(void *ctx, const char *name, uint64_t obj)
{
    struct zfs_list *ls = ctx;
    char path[80];
    char saved[80];
    if (ls->n >= ls->max)
        return 0;
    if (ls->prefix[0])
        snprintf(path, sizeof path, "%s/%s", ls->prefix, name);
    else
        snprintf(path, sizeof path, "%s", name);
    snprintf(ls->names[ls->n++], 80, "%s", path);
    snprintf(saved, sizeof saved, "%s", ls->prefix);
    zfs_list_dir(ls, obj, path, ls->depth + 1);
    snprintf(ls->prefix, sizeof ls->prefix, "%s", saved);
    return 0;
}

int fm_zfs_list(const char *dev, char names[][80], int max)
{
    zfs_fs z;
    uint8_t dir[512];
    uint64_t root_dataset = 0;
    struct zfs_list ls;
    char err[128];

    memset(&z, 0, sizeof z);
    z.fd = open(dev, O_RDONLY | O_CLOEXEC);
    if (z.fd < 0)
        return 0;
    err[0] = '\0';
    if (zfs_load_mos(&z, err, sizeof err) != 0) {
        close(z.fd);
        return 0;
    }
    if (load_object(&z, 1, dir) != 0 || zap_lookup(&z, dir, "root_dataset", &root_dataset) != 0) {
        close(z.fd);
        return 0;
    }
    ls.z = &z;
    ls.names = names;
    ls.max = max;
    ls.n = 0;
    ls.prefix[0] = '\0';
    if (max > 0)
        snprintf(names[ls.n++], 80, "default");
    zfs_list_dir(&ls, root_dataset, "", 0);
    close(z.fd);
    return ls.n;
}

static void zfs_close(void *priv)
{
    zfs_fs *z = priv;
    int i;
    if (!z)
        return;
    for (i = 0; i < z->nopen; i++)
        free(z->open[i]);
    if (z->fd >= 0)
        close(z->fd);
    free(z);
}

static const zfs_sa_attr *sa_attr_by_num(const zfs_fs *z, uint16_t num)
{
    int i;
    for (i = 0; i < z->nattrs; i++) {
        if (z->attrs[i].num == num)
            return &z->attrs[i];
    }
    return NULL;
}

static const zfs_sa_layout *sa_layout_by_num(const zfs_fs *z, uint16_t num)
{
    int i;
    for (i = 0; i < z->nlayouts; i++) {
        if (z->layouts[i].num == num)
            return &z->layouts[i];
    }
    return NULL;
}

static int sa_find(const zfs_fs *z, const uint8_t *buf, size_t buflen, const char *name, const uint8_t **val,
                   uint16_t *vlen)
{
    uint16_t info;
    uint16_t layout_num;
    uint16_t hdrsz;
    const zfs_sa_layout *layout;
    size_t off;
    int vari = 0;
    int i;
    if (!z->sa_ready || buflen < 8 || fm_le32(buf) != ZFS_SA_MAGIC)
        return -1;
    info = fm_le16(buf + 4);
    layout_num = info & 0x3ffu;
    hdrsz = (uint16_t)(((info >> 10) & 0x3fu) * 8u);
    if (layout_num == 0)
        layout_num = 1;
    if (hdrsz < 8 || hdrsz > buflen)
        return -1;
    layout = sa_layout_by_num(z, layout_num);
    if (!layout)
        return -1;
    off = hdrsz;
    for (i = 0; i < layout->nids; i++) {
        const zfs_sa_attr *attr = sa_attr_by_num(z, layout->ids[i]);
        uint16_t len;
        if (!attr)
            return -1;
        len = attr->length;
        if (len == 0) {
            if (8u + (size_t)vari * 2u + 2u > hdrsz)
                return -1;
            len = fm_le16(buf + 6 + vari * 2);
            vari++;
        }
        if (off + len > buflen)
            return -1;
        if (strcmp(attr->name, name) == 0) {
            *val = buf + off;
            *vlen = len;
            return 0;
        }
        off += len;
        off = (off + 7u) & ~7u;
    }
    return -1;
}

static int znode_info(zfs_fs *z, const uint8_t *dn, int *mode, uint64_t *size)
{
    uint16_t bonuslen = 0;
    const uint8_t *bonus = dnode_bonus(dn, &bonuslen);
    if (dn[4] == ZFS_OT_SA || (bonuslen >= 8 && fm_le32(bonus) == ZFS_SA_MAGIC)) {
        const uint8_t *val = NULL;
        uint16_t vlen = 0;
        uint8_t *spill = NULL;
        size_t splen = 0;
        int rc = -1;
        if (sa_find(z, bonus, bonuslen, "ZPL_MODE", &val, &vlen) == 0 && vlen >= 8)
            *mode = (int)fm_le64(val);
        else
            *mode = (dn[0] == 20 || dn[0] == 21) ? S_IFDIR | 0555 : S_IFREG | 0444;
        if (sa_find(z, bonus, bonuslen, "ZPL_SIZE", &val, &vlen) == 0 && vlen >= 8) {
            *size = fm_le64(val);
            rc = 0;
        } else if (!bp_empty(dn + 384) && read_bp(z, dn + 384, &spill, &splen, 0) == 0) {
            if (sa_find(z, spill, splen, "ZPL_SIZE", &val, &vlen) == 0 && vlen >= 8) {
                *size = fm_le64(val);
                rc = 0;
            }
            if (sa_find(z, spill, splen, "ZPL_MODE", &val, &vlen) == 0 && vlen >= 8)
                *mode = (int)fm_le64(val);
            free(spill);
        }
        if (rc != 0) {
            *size = 0;
            rc = 0;
        }
        return rc;
    }
    if (bonuslen >= 88) {
        *mode = (int)fm_le64(bonus + 72);
        *size = fm_le64(bonus + 80);
        return 0;
    }
    *mode = (dn[0] == 20 || dn[0] == 21) ? S_IFDIR | 0555 : S_IFREG | 0444;
    *size = 0;
    return 0;
}

static int walk(zfs_fs *z, const char *path, uint8_t dn[512], int *root)
{
    char copy[4096];
    char *save = NULL;
    char *part;
    uint64_t obj = z->root_obj;
    *root = 1;
    if (load_object(z, obj, dn) != 0)
        return -1;
    if (!path || !path[0])
        return 0;
    snprintf(copy, sizeof copy, "%s", path);
    for (part = strtok_r(copy, "/", &save); part; part = strtok_r(NULL, "/", &save)) {
        uint64_t child = 0;
        *root = 0;
        if (zap_lookup(z, dn, part, &child) != 0 || child == 0)
            return -1;
        child = ZFS_DIRENT_OBJ(child);
        if (child == 0)
            return -1;
        obj = child;
        if (load_object(z, obj, dn) != 0)
            return -1;
    }
    return 0;
}

static int zfs_getattr(void *priv, const char *path, struct stat *st)
{
    zfs_fs *z = priv;
    uint8_t dn[512];
    int root = 0;
    int mode = 0;
    uint64_t size = 0;
    if (walk(z, path, dn, &root) != 0)
        return -ENOENT;
    if (znode_info(z, dn, &mode, &size) != 0)
        return -EIO;
    memset(st, 0, sizeof *st);
    st->st_mode = mode ? mode : (S_IFREG | 0444);
    if (root || dn[0] == 20 || dn[0] == 21)
        st->st_mode = (st->st_mode & ~S_IFMT) | S_IFDIR;
    st->st_nlink = 1;
    st->st_size = S_ISDIR(st->st_mode) ? 0 : (off_t)size;
    st->st_ino = 1;
    {
        uint16_t bonuslen = 0;
        const uint8_t *bonus = dnode_bonus(dn, &bonuslen);
        if (bonus && bonuslen >= 88) {
            st->st_atim.tv_sec = (time_t)fm_le64(bonus);
            st->st_atim.tv_nsec = (long)fm_le64(bonus + 8);
            st->st_mtim.tv_sec = (time_t)fm_le64(bonus + 16);
            st->st_mtim.tv_nsec = (long)fm_le64(bonus + 24);
            st->st_ctim.tv_sec = (time_t)fm_le64(bonus + 32);
            st->st_ctim.tv_nsec = (long)fm_le64(bonus + 40);
        }
    }
    return 0;
}

struct zlist {
    char **names;
    int n;
    int cap;
};

struct zdir_list {
    int (*cb)(void *, const char *);
    void *user;
};

static int zdir_zap_cb(void *ctx, const char *name, uint64_t value)
{
    struct zdir_list *d = ctx;
    (void)value;
    if (!name[0] || strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
        return 0;
    return d->cb(d->user, name);
}

static int zfs_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user)
{
    zfs_fs *z = priv;
    uint8_t dn[512];
    int root = 0;
    struct zdir_list ls;
    if (walk(z, path, dn, &root) != 0)
        return -ENOENT;
    if (!root && dn[0] != 20 && dn[0] != 21 && dn[0] != 17 && dn[4] != ZFS_OT_SA)
        return -ENOTDIR;
    ls.cb = cb;
    ls.user = user;
    return zap_foreach(z, dn, zdir_zap_cb, &ls) == 0 ? 0 : -EIO;
}

static int zfs_readlink(void *priv, const char *path, char *buf, size_t buflen)
{
    zfs_fs *z = priv;
    uint8_t dn[512];
    int root = 0;
    int mode = 0;
    uint64_t size = 0;
    size_t n;
    if (buflen == 0)
        return -EINVAL;
    if (walk(z, path, dn, &root) != 0)
        return -ENOENT;
    if (znode_info(z, dn, &mode, &size) != 0 || !S_ISLNK(mode))
        return -EINVAL;
    n = size < buflen - 1 ? (size_t)size : buflen - 1;
    if (n) {
        uint16_t bonuslen = 0;
        const uint8_t *bonus = dnode_bonus(dn, &bonuslen);
        const uint8_t *val = NULL;
        uint16_t vlen = 0;
        if (sa_find(z, bonus, bonuslen, "ZPL_SYMLINK", &val, &vlen) == 0 && vlen) {
            if (n > vlen)
                n = vlen;
            memcpy(buf, val, n);
        } else if (dnode_read(z, dn, buf, n, 0) != 0) {
            return -EIO;
        }
    }
    buf[n] = '\0';
    return 0;
}

static int zfs_open_file(void *priv, const char *path, uint64_t *fh)
{
    zfs_fs *z = priv;
    uint8_t dn[512];
    int root = 0;
    int mode = 0;
    uint64_t size = 0;
    zfile *slot;
    int i;
    if (walk(z, path, dn, &root) != 0)
        return -ENOENT;
    if (znode_info(z, dn, &mode, &size) != 0)
        return -EIO;
    if (S_ISDIR(mode) || root || dn[0] == 20 || dn[0] == 21)
        return -EISDIR;
    if (S_ISLNK(mode) || !S_ISREG(mode))
        return -EPERM;
    for (i = 0; i < z->nopen; i++) {
        if (!z->open[i])
            break;
    }
    if (i == z->nopen) {
        if (z->nopen >= (int)(sizeof z->open / sizeof z->open[0]))
            return -EMFILE;
        z->nopen++;
    }
    slot = calloc(1, sizeof *slot);
    if (!slot)
        return -ENOMEM;
    memcpy(slot->dnode, dn, 512);
    slot->size = size;
    z->open[i] = slot;
    *fh = (uint64_t)i + 1;
    return 0;
}

static int zfs_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off)
{
    zfs_fs *z = priv;
    zfile *slot;
    if (fh == 0 || fh > (uint64_t)z->nopen || !z->open[fh - 1])
        return -EBADF;
    slot = z->open[fh - 1];
    if (off < 0 || (uint64_t)off >= slot->size)
        return 0;
    if ((uint64_t)off + n > slot->size)
        n = (size_t)(slot->size - (uint64_t)off);
    if (dnode_read(z, slot->dnode, buf, n, (uint64_t)off) != 0)
        return -EIO;
    return (int)n;
}

static void zfs_release(void *priv, uint64_t fh)
{
    zfs_fs *z = priv;
    if (fh == 0 || fh > (uint64_t)z->nopen)
        return;
    free(z->open[fh - 1]);
    z->open[fh - 1] = NULL;
}

static const char *zfs_names[] = {"zfs", "zfs_member", NULL};

const char **fm_zfs_names(void)
{
    return zfs_names;
}
void *fm_zfs_open(const char *dev, char *err, size_t errlen)
{
    return zfs_open(dev, err, errlen);
}
void *fm_zfs_open_named(const char *dev, const char *view, char *err, size_t errlen)
{
    return zfs_open_view(dev, view, err, errlen);
}
void fm_zfs_close(void *p)
{
    zfs_close(p);
}
int fm_zfs_getattr(void *p, const char *path, struct stat *st)
{
    return zfs_getattr(p, path, st);
}
int fm_zfs_readdir(void *p, const char *path, int (*cb)(void *, const char *), void *u)
{
    return zfs_readdir(p, path, cb, u);
}
int fm_zfs_readlink(void *p, const char *path, char *b, size_t n)
{
    return zfs_readlink(p, path, b, n);
}
int fm_zfs_open_file(void *p, const char *path, uint64_t *fh)
{
    return zfs_open_file(p, path, fh);
}
int fm_zfs_pread(void *p, uint64_t fh, void *b, size_t n, off_t off)
{
    return zfs_pread(p, fh, b, n, off);
}
void fm_zfs_release(void *p, uint64_t fh)
{
    zfs_release(p, fh);
}
void fm_zfs_meta(void *priv, const char *path, FILE *fp)
{
    zfs_fs *z = priv;
    uint8_t dn[512];
    int root = 0;
    uint16_t bonuslen = 0;
    const uint8_t *bonus;
    if (walk(z, path, dn, &root) != 0)
        return;
    bonus = dnode_bonus(dn, &bonuslen);
    if (!bonus || bonuslen < 88)
        return;
    fprintf(fp, ",\"crtime\":%llu,\"crtime_nsec\":%llu", (unsigned long long)fm_le64(bonus + 48),
            (unsigned long long)fm_le64(bonus + 56));
}
