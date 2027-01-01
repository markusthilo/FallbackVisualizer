#include "internal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* In-tree APFS reader for unencrypted version-2 containers. Layout follows
   the public APFS object, object-map, and file-system B-tree description.
   Every unencrypted volume is shown. Checksums are not required, so a
   damaged object can still be walked. Encrypted volumes are left unopened. */

#define NX_MAGIC 0x4253584eu
#define APFS_MAGIC 0x42535041u
#define BTNODE_ROOT 0x0001u
#define BTNODE_LEAF 0x0002u
#define BTNODE_FIXED 0x0004u
#define TYPE_INODE 3u
#define TYPE_XATTR 4u
#define TYPE_FILE_EXTENT 8u
#define TYPE_DIR_REC 9u
#define ROOT_INO 2ull
#define MAX_PATH 64
#define MAX_NODES 65536

typedef struct apfs_file {
    uint64_t ino;
    uint64_t dstream;
    uint64_t size;
} apfs_file;

typedef struct apfs_fs {
    int fd;
    uint32_t bsize;
    uint64_t nblocks;
    uint64_t size;
    uint64_t xid;
    uint64_t omap_tree;
    uint64_t fs_tree;
    uint64_t vol_xid;
    apfs_file *open[64];
    int nopen;
} apfs_fs;

static int pread_full(int fd, void *buf, size_t n, off_t off)
{
    uint8_t *p = buf;
    size_t got = 0;
    while (got < n) {
        ssize_t r = pread(fd, p + got, n - got, off + (off_t)got);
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

static int read_block(const apfs_fs *fs, uint64_t block, uint8_t *buf)
{
    uint64_t off;
    if (block >= fs->nblocks)
        return -1;
    off = block * (uint64_t)fs->bsize;
    if (off + fs->bsize > fs->size)
        return -1;
    return pread_full(fs->fd, buf, fs->bsize, (off_t)off);
}

static uint64_t jkey_id(const uint8_t *key)
{
    return fm_le64(key) & 0x0fffffffffffffffull;
}

static unsigned jkey_type(const uint8_t *key)
{
    return (unsigned)(fm_le64(key) >> 60);
}

typedef struct bt_iter {
    const uint8_t *node;
    uint32_t bsize;
    uint16_t flags;
    uint32_t nkeys;
    uint32_t toc;
    uint32_t key_base;
    uint32_t val_end;
    uint32_t i;
} bt_iter;

static int bt_begin(const uint8_t *node, uint32_t bsize, bt_iter *it)
{
    uint16_t flags = fm_le16(node + 32);
    uint32_t nkeys = fm_le32(node + 36);
    uint16_t toc_off = fm_le16(node + 40);
    uint16_t toc_len = fm_le16(node + 42);
    uint32_t toc = 56 + toc_off;
    memset(it, 0, sizeof *it);
    if (bsize < 96 || nkeys > 4096 || toc + toc_len > bsize)
        return -1;
    it->node = node;
    it->bsize = bsize;
    it->flags = flags;
    it->nkeys = nkeys;
    it->toc = toc;
    it->key_base = toc + toc_len;
    it->val_end = bsize - ((flags & BTNODE_ROOT) ? 40 : 0);
    return 0;
}

static int bt_item(const bt_iter *it, uint32_t i, const uint8_t **key, uint16_t *klen, const uint8_t **val,
                   uint16_t *vlen)
{
    uint32_t ent;
    uint16_t koff;
    uint16_t voff;
    if (i >= it->nkeys)
        return -1;
    if (it->flags & BTNODE_FIXED) {
        ent = it->toc + i * 4;
        if (ent + 4 > it->bsize)
            return -1;
        koff = fm_le16(it->node + ent);
        voff = fm_le16(it->node + ent + 2);
        *klen = 16;
        *vlen = (it->flags & BTNODE_LEAF) ? 16 : 8;
    } else {
        ent = it->toc + i * 8;
        if (ent + 8 > it->bsize)
            return -1;
        koff = fm_le16(it->node + ent);
        *klen = fm_le16(it->node + ent + 2);
        voff = fm_le16(it->node + ent + 4);
        *vlen = fm_le16(it->node + ent + 6);
    }
    if (it->key_base + koff + *klen > it->bsize || voff > it->val_end || *vlen > voff)
        return -1;
    *key = it->node + it->key_base + koff;
    *val = it->node + it->val_end - voff;
    return 0;
}

static int omap_lookup(apfs_fs *fs, uint64_t tree, uint64_t oid, uint64_t xid, uint64_t *paddr)
{
    uint8_t *node = malloc(fs->bsize);
    uint64_t block = tree;
    int depth;
    if (!node)
        return -1;
    for (depth = 0; depth < 16; depth++) {
        bt_iter it;
        uint32_t i;
        int found = -1;
        if (read_block(fs, block, node) != 0 || bt_begin(node, fs->bsize, &it) != 0) {
            free(node);
            return -1;
        }
        if (it.flags & BTNODE_LEAF) {
            uint64_t best_xid = 0;
            int have = 0;
            for (i = 0; i < it.nkeys; i++) {
                const uint8_t *key, *val;
                uint16_t klen, vlen;
                uint64_t koid, kxid;
                if (bt_item(&it, i, &key, &klen, &val, &vlen) != 0 || klen < 16 || vlen < 16)
                    continue;
                koid = fm_le64(key);
                kxid = fm_le64(key + 8);
                if (koid != oid || kxid > xid)
                    continue;
                if (!have || kxid >= best_xid) {
                    *paddr = fm_le64(val + 8);
                    best_xid = kxid;
                    have = 1;
                }
            }
            free(node);
            return have ? 0 : -1;
        }
        for (i = 0; i < it.nkeys; i++) {
            const uint8_t *key, *val;
            uint16_t klen, vlen;
            if (bt_item(&it, i, &key, &klen, &val, &vlen) != 0 || klen < 16 || vlen < 8)
                continue;
            if (fm_le64(key) < oid || (fm_le64(key) == oid && fm_le64(key + 8) <= xid))
                found = (int)i;
        }
        if (found < 0)
            found = 0;
        {
            const uint8_t *key, *val;
            uint16_t klen, vlen;
            if (bt_item(&it, (uint32_t)found, &key, &klen, &val, &vlen) != 0 || vlen < 8) {
                free(node);
                return -1;
            }
            block = fm_le64(val);
        }
    }
    free(node);
    return -1;
}

static int fs_find_leaf(apfs_fs *fs, uint64_t oid, unsigned type, uint64_t extra, uint8_t *node, bt_iter *it)
{
    uint64_t block = 0;
    int depth;
    if (omap_lookup(fs, fs->omap_tree, fs->fs_tree, fs->vol_xid, &block) != 0)
        return -1;
    for (depth = 0; depth < 16; depth++) {
        uint32_t i;
        int found = 0;
        if (read_block(fs, block, node) != 0 || bt_begin(node, fs->bsize, it) != 0)
            return -1;
        if (it->flags & BTNODE_LEAF)
            return 0;
        for (i = 0; i < it->nkeys; i++) {
            const uint8_t *key, *val;
            uint16_t klen, vlen;
            uint64_t kid;
            unsigned ktype;
            if (bt_item(it, i, &key, &klen, &val, &vlen) != 0 || klen < 8 || vlen < 8)
                continue;
            kid = jkey_id(key);
            ktype = jkey_type(key);
            if (kid < oid || (kid == oid && ktype < type) ||
                (kid == oid && ktype == type && klen >= 16 && fm_le64(key + 8) <= extra))
                found = (int)i;
        }
        {
            const uint8_t *key, *val;
            uint16_t klen, vlen;
            if (bt_item(it, (uint32_t)found, &key, &klen, &val, &vlen) != 0 || vlen < 8)
                return -1;
            if (omap_lookup(fs, fs->omap_tree, fm_le64(val), fs->vol_xid, &block) != 0)
                return -1;
        }
    }
    return -1;
}

static int load_inode(apfs_fs *fs, uint64_t ino, uint8_t *val, uint16_t *vlen)
{
    uint8_t *node = malloc(fs->bsize);
    bt_iter it;
    uint32_t i;
    if (!node)
        return -1;
    if (fs_find_leaf(fs, ino, TYPE_INODE, 0, node, &it) != 0) {
        free(node);
        return -1;
    }
    for (i = 0; i < it.nkeys; i++) {
        const uint8_t *key, *v;
        uint16_t klen, len;
        if (bt_item(&it, i, &key, &klen, &v, &len) != 0)
            continue;
        if (jkey_id(key) == ino && jkey_type(key) == TYPE_INODE && len >= 92) {
            memcpy(val, v, len > 512 ? 512 : len);
            *vlen = len > 512 ? 512 : len;
            free(node);
            return 0;
        }
    }
    free(node);
    return -1;
}

static uint64_t inode_dstream_size(const uint8_t *ino, uint16_t vlen, uint64_t *dstream)
{
    uint16_t n;
    uint16_t i;
    uint32_t desc;
    uint32_t data;
    *dstream = fm_le64(ino + 8);
    if (vlen < 96)
        return 0;
    n = fm_le16(ino + 92);
    if (n > 64)
        return 0;
    desc = 96;
    if (desc + (uint32_t)n * 4u > vlen)
        return 0;
    data = desc + (uint32_t)n * 4;
    for (i = 0; i < n; i++) {
        uint8_t type = ino[desc + i * 4];
        uint16_t sz = fm_le16(ino + desc + i * 4 + 2);
        uint32_t aligned = (sz + 7u) & ~7u;
        if (data + sz > vlen)
            break;
        if (type == 8 && sz >= 8)
            return fm_le64(ino + data);
        data += aligned;
    }
    return 0;
}

static int drec_name(const uint8_t *key, uint16_t klen, char *name, size_t namelen)
{
    unsigned nlen;
    const uint8_t *src;
    if (klen < 12)
        return -1;
    if (klen >= 12 && (fm_le16(key + 8) + 10 == klen || fm_le16(key + 8) + 10 < klen)) {
        nlen = fm_le16(key + 8);
        src = key + 10;
        if (nlen == 0 || 10 + nlen > klen)
            goto hashed;
        if (nlen >= namelen)
            nlen = (unsigned)namelen - 1;
        memcpy(name, src, nlen);
        if (nlen && name[nlen - 1] == '\0')
            nlen--;
        name[nlen] = '\0';
        return 0;
    }
hashed:
    nlen = fm_le32(key + 8) & 0x3ffu;
    src = key + 12;
    if (nlen == 0 || 12 + nlen > klen)
        return -1;
    if (nlen >= namelen)
        nlen = (unsigned)namelen - 1;
    memcpy(name, src, nlen);
    if (nlen && name[nlen - 1] == '\0')
        nlen--;
    name[nlen] = '\0';
    return 0;
}

static int key_cmp_raw(const uint8_t *a, uint16_t alen, const uint8_t *b, uint16_t blen)
{
    uint16_t n = alen < blen ? alen : blen;
    int c = n ? memcmp(a, b, n) : 0;
    if (c)
        return c;
    if (alen < blen)
        return -1;
    if (alen > blen)
        return 1;
    return 0;
}

static int fs_leaf_after(apfs_fs *fs, const uint8_t *after, uint16_t afterlen, uint8_t *node, bt_iter *it,
                         uint32_t *start)
{
    uint64_t block = 0;
    int depth;
    if (omap_lookup(fs, fs->omap_tree, fs->fs_tree, fs->vol_xid, &block) != 0)
        return -1;
    for (depth = 0; depth < 16; depth++) {
        uint32_t i;
        uint32_t found = 0;
        int any = 0;
        if (read_block(fs, block, node) != 0 || bt_begin(node, fs->bsize, it) != 0)
            return -1;
        if (it->flags & BTNODE_LEAF) {
            uint32_t slot = 0;
            while (slot < it->nkeys) {
                const uint8_t *key, *val;
                uint16_t klen, vlen;
                if (bt_item(it, slot, &key, &klen, &val, &vlen) != 0)
                    break;
                if (key_cmp_raw(key, klen, after, afterlen) > 0)
                    break;
                slot++;
            }
            if (slot >= it->nkeys)
                return -1;
            *start = slot;
            return 0;
        }
        for (i = 0; i < it->nkeys; i++) {
            const uint8_t *key, *val;
            uint16_t klen, vlen;
            if (bt_item(it, i, &key, &klen, &val, &vlen) != 0)
                continue;
            if (!any || key_cmp_raw(key, klen, after, afterlen) <= 0) {
                found = i;
                any = 1;
            }
        }
        {
            const uint8_t *key, *val;
            uint16_t klen, vlen;
            if (!any || bt_item(it, found, &key, &klen, &val, &vlen) != 0 || vlen < 8)
                return -1;
            if (omap_lookup(fs, fs->omap_tree, fm_le64(val), fs->vol_xid, &block) != 0)
                return -1;
        }
    }
    return -1;
}

static int lookup_child(apfs_fs *fs, uint64_t dir, const char *want, uint64_t *out)
{
    uint8_t *node = malloc(fs->bsize);
    bt_iter it;
    uint32_t start = 0;
    uint32_t hops = 0;
    if (!node)
        return -1;
    if (fs_find_leaf(fs, dir, TYPE_DIR_REC, 0, node, &it) != 0) {
        free(node);
        return -1;
    }
    while (hops++ < MAX_NODES) {
        uint32_t i;
        uint8_t saved[512];
        uint16_t savedlen = 0;
        int saw = 0;
        for (i = start; i < it.nkeys; i++) {
            const uint8_t *key, *val;
            uint16_t klen, vlen;
            char name[256];
            if (bt_item(&it, i, &key, &klen, &val, &vlen) != 0)
                continue;
            if (klen <= sizeof saved) {
                memcpy(saved, key, klen);
                savedlen = klen;
            }
            if (vlen < 8)
                continue;
            if (jkey_id(key) != dir || jkey_type(key) != TYPE_DIR_REC) {
                if (saw) {
                    free(node);
                    return -1;
                }
                continue;
            }
            saw = 1;
            if (drec_name(key, klen, name, sizeof name) != 0)
                continue;
            if (strcmp(name, want) == 0) {
                *out = fm_le64(val);
                free(node);
                return 0;
            }
        }
        if (!savedlen || fs_leaf_after(fs, saved, savedlen, node, &it, &start) != 0)
            break;
    }
    free(node);
    return -1;
}

static int resolve_path(apfs_fs *fs, const char *path, uint64_t *ino)
{
    char tmp[4096];
    char *save = NULL;
    char *tok;
    uint64_t cur = ROOT_INO;
    int depth = 0;
    if (!path || !path[0] || strcmp(path, "/") == 0) {
        *ino = ROOT_INO;
        return 0;
    }
    if (strlen(path) >= sizeof tmp)
        return -1;
    snprintf(tmp, sizeof tmp, "%s", path);
    tok = strtok_r(tmp, "/", &save);
    while (tok) {
        if (++depth > MAX_PATH)
            return -1;
        if (strcmp(tok, ".") != 0 && strcmp(tok, "..") != 0 && lookup_child(fs, cur, tok, &cur) != 0)
            return -1;
        tok = strtok_r(NULL, "/", &save);
    }
    *ino = cur;
    return 0;
}

static int read_extent(apfs_fs *fs, uint64_t dstream, uint64_t off, void *buf, size_t n, uint64_t size)
{
    uint8_t *out = buf;
    uint8_t *node;
    size_t done = 0;
    if (off >= size)
        return 0;
    if (off + n > size)
        n = (size_t)(size - off);
    node = malloc(fs->bsize);
    if (!node)
        return -1;
    while (done < n) {
        bt_iter it;
        uint32_t i;
        uint64_t pos = off + done;
        int found = 0;
        if (fs_find_leaf(fs, dstream, TYPE_FILE_EXTENT, pos, node, &it) != 0) {
            /* the extent tree cannot be read here: an error, not the end of the file */
            free(node);
            return -1;
        }
        for (i = 0; i < it.nkeys; i++) {
            const uint8_t *key, *val;
            uint16_t klen, vlen;
            uint64_t logical, len, phys;
            if (bt_item(&it, i, &key, &klen, &val, &vlen) != 0 || klen < 16 || vlen < 16)
                continue;
            if (jkey_id(key) != dstream || jkey_type(key) != TYPE_FILE_EXTENT)
                continue;
            logical = fm_le64(key + 8);
            len = fm_le64(val) & 0x00ffffffffffffffull;
            phys = fm_le64(val + 8);
            if (pos < logical || pos >= logical + len)
                continue;
            {
                uint64_t inner = pos - logical;
                size_t chunk = (size_t)(len - inner);
                if (chunk > n - done)
                    chunk = n - done;
                if (phys == 0) {
                    memset(out + done, 0, chunk);
                } else {
                    uint64_t disk = phys * fs->bsize + inner;
                    if (disk + chunk > fs->size || pread_full(fs->fd, out + done, chunk, (off_t)disk) != 0) {
                        /* an extent that cannot be read is an error, not zeros */
                        free(node);
                        return -1;
                    }
                }
                done += chunk;
                found = 1;
                break;
            }
        }
        if (!found) {
            memset(out + done, 0, n - done);
            done = n;
        }
    }
    free(node);
    return (int)done;
}

static int latest_nx(apfs_fs *fs, uint8_t *nx)
{
    uint8_t block0[4096];
    uint32_t desc_blocks;
    uint64_t desc_base;
    uint32_t i;
    uint64_t best = 0;
    if (pread_full(fs->fd, block0, 4096, 0) != 0 || fm_le32(block0 + 32) != NX_MAGIC)
        return -1;
    memcpy(nx, block0, 4096);
    best = fm_le64(block0 + 16);
    fs->bsize = fm_le32(block0 + 36);
    if (fs->bsize < 4096 || fs->bsize > 65536)
        return -1;
    desc_blocks = fm_le32(block0 + 104) & 0x7fffffffu;
    desc_base = fm_le64(block0 + 112);
    if (desc_blocks > 1024)
        desc_blocks = 1024;
    for (i = 0; i < desc_blocks; i++) {
        uint8_t *blk = malloc(fs->bsize);
        if (!blk)
            break;
        if (read_block(fs, desc_base + i, blk) == 0 && fm_le32(blk + 32) == NX_MAGIC && fm_le64(blk + 16) >= best) {
            memcpy(nx, blk, fs->bsize > 4096 ? 4096 : fs->bsize);
            best = fm_le64(blk + 16);
        }
        free(blk);
    }
    fs->xid = best;
    fs->nblocks = fm_le64(nx + 40);
    return 0;
}

static void apfs_volname(const uint8_t *vol, char *out, size_t outlen)
{
    size_t i;
    size_t n = 0;
    if (!out || outlen == 0)
        return;
    out[0] = '\0';
    for (i = 0; i < 256 && n + 1 < outlen; i++) {
        unsigned char c = vol[704 + i];
        if (c == 0)
            break;
        if (c < 32)
            continue;
        out[n++] = (char)c;
    }
    out[n] = '\0';
}

static int apfs_prepare(apfs_fs *fs, uint8_t nx[4096], char *err, size_t errlen)
{
    uint8_t omap[4096];
    uint64_t omap_block;
    if (latest_nx(fs, nx) != 0) {
        snprintf(err, errlen, "not an APFS container");
        return -1;
    }
    omap_block = fm_le64(nx + 160);
    if (read_block(fs, omap_block, omap) != 0) {
        snprintf(err, errlen, "APFS container object map cannot be read");
        return -1;
    }
    fs->omap_tree = fm_le64(omap + 48);
    return 0;
}

static int apfs_select_volume(apfs_fs *fs, const uint8_t *nx, const char *want, char *err, size_t errlen)
{
    uint8_t vol[4096];
    uint32_t maxfs = fm_le32(nx + 180);
    uint32_t i;
    int seen = 0;
    int want_index = -1;

    if (maxfs > 100)
        maxfs = 100;
    if (want && want[0] && want[0] >= '0' && want[0] <= '9')
        want_index = atoi(want);
    for (i = 0; i < maxfs; i++) {
        uint64_t void_ = fm_le64(nx + 184 + i * 8);
        uint64_t vpaddr = 0;
        uint8_t vomap[4096];
        char name[80];
        if (void_ == 0)
            continue;
        if (omap_lookup(fs, fs->omap_tree, void_, fs->xid, &vpaddr) != 0)
            continue;
        if (read_block(fs, vpaddr, vol) != 0 || fm_le32(vol + 32) != APFS_MAGIC)
            continue;
        if ((fm_le64(vol + 264) & 1ull) == 0) {
            snprintf(err, errlen, "APFS volume is encrypted");
            continue;
        }
        if (read_block(fs, fm_le64(vol + 128), vomap) != 0)
            continue;
        apfs_volname(vol, name, sizeof name);
        if (want && want[0]) {
            char idx[16];
            snprintf(idx, sizeof idx, "%u", seen);
            if (strcmp(name, want) != 0 && !(want_index >= 0 && strcmp(idx, want) == 0)) {
                seen++;
                continue;
            }
        }
        fs->omap_tree = fm_le64(vomap + 48);
        fs->fs_tree = fm_le64(vol + 136);
        fs->vol_xid = fm_le64(vol + 16);
        return 0;
    }
    if (!err[0])
        snprintf(err, errlen, "no readable APFS volume");
    return -1;
}

static void *apfs_open_view(const char *dev, const char *view, char *err, size_t errlen)
{
    apfs_fs *fs = calloc(1, sizeof *fs);
    uint8_t nx[4096];
    off_t end;
    if (!fs) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    fs->fd = open(dev, O_RDONLY | O_CLOEXEC);
    if (fs->fd < 0) {
        snprintf(err, errlen, "cannot open %s: %s", dev, strerror(errno));
        free(fs);
        return NULL;
    }
    end = lseek(fs->fd, 0, SEEK_END);
    fs->size = end > 0 ? (uint64_t)end : 0;
    fs->bsize = 4096;
    fs->nblocks = fs->size / 4096;
    if (apfs_prepare(fs, nx, err, errlen) != 0 || apfs_select_volume(fs, nx, view, err, errlen) != 0) {
        close(fs->fd);
        free(fs);
        return NULL;
    }
    return fs;
}

static void *apfs_open(const char *dev, char *err, size_t errlen)
{
    return apfs_open_view(dev, NULL, err, errlen);
}

int fm_apfs_list(const char *dev, char names[][80], int max)
{
    apfs_fs fs;
    uint8_t nx[4096];
    uint8_t vol[4096];
    uint32_t maxfs;
    uint32_t i;
    int n = 0;
    off_t end;
    char err[128];

    memset(&fs, 0, sizeof fs);
    fs.fd = open(dev, O_RDONLY | O_CLOEXEC);
    if (fs.fd < 0)
        return 0;
    end = lseek(fs.fd, 0, SEEK_END);
    fs.size = end > 0 ? (uint64_t)end : 0;
    fs.bsize = 4096;
    fs.nblocks = fs.size / 4096;
    err[0] = '\0';
    if (apfs_prepare(&fs, nx, err, sizeof err) != 0) {
        close(fs.fd);
        return 0;
    }
    maxfs = fm_le32(nx + 180);
    if (maxfs > 100)
        maxfs = 100;
    for (i = 0; i < maxfs && n < max; i++) {
        uint64_t void_ = fm_le64(nx + 184 + i * 8);
        uint64_t vpaddr = 0;
        if (void_ == 0)
            continue;
        if (omap_lookup(&fs, fs.omap_tree, void_, fs.xid, &vpaddr) != 0)
            continue;
        if (read_block(&fs, vpaddr, vol) != 0 || fm_le32(vol + 32) != APFS_MAGIC)
            continue;
        if ((fm_le64(vol + 264) & 1ull) == 0)
            continue;
        apfs_volname(vol, names[n], 80);
        if (!names[n][0])
            snprintf(names[n], 80, "%d", n);
        n++;
    }
    close(fs.fd);
    return n;
}

static void apfs_close(void *priv)
{
    apfs_fs *fs = priv;
    int i;
    if (!fs)
        return;
    for (i = 0; i < fs->nopen; i++)
        free(fs->open[i]);
    close(fs->fd);
    free(fs);
}

static int apfs_getattr(void *priv, const char *path, struct stat *st)
{
    apfs_fs *fs = priv;
    uint64_t ino;
    uint8_t val[512];
    uint16_t vlen = 0;
    uint64_t dstream = 0;
    if (resolve_path(fs, path, &ino) != 0 || load_inode(fs, ino, val, &vlen) != 0)
        return -ENOENT;
    memset(st, 0, sizeof *st);
    st->st_ino = ino;
    st->st_mode = fm_le16(val + 80);
    st->st_nlink = fm_le32(val + 56) ? fm_le32(val + 56) : 1;
    st->st_uid = fm_le32(val + 72);
    st->st_gid = fm_le32(val + 76);
    st->st_size = (off_t)inode_dstream_size(val, vlen, &dstream);
    st->st_blksize = (blksize_t)fs->bsize;
    st->st_atim.tv_sec = (time_t)(fm_le64(val + 40) / 1000000000ull);
    st->st_mtim.tv_sec = (time_t)(fm_le64(val + 24) / 1000000000ull);
    st->st_ctim.tv_sec = (time_t)(fm_le64(val + 32) / 1000000000ull);
    return 0;
}

static int apfs_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user)
{
    apfs_fs *fs = priv;
    uint64_t dir;
    uint8_t ino[512];
    uint16_t vlen = 0;
    uint8_t *node;
    bt_iter it;
    uint32_t i;
    struct stat st;
    if (apfs_getattr(priv, path, &st) != 0)
        return -ENOENT;
    if (!S_ISDIR(st.st_mode))
        return -ENOTDIR;
    if (resolve_path(fs, path, &dir) != 0 || load_inode(fs, dir, ino, &vlen) != 0)
        return -ENOENT;
    node = malloc(fs->bsize);
    if (!node)
        return -ENOMEM;
    if (fs_find_leaf(fs, dir, TYPE_DIR_REC, 0, node, &it) != 0) {
        free(node);
        return 0;
    }
    {
        uint32_t start = 0;
        uint32_t hops = 0;
        while (hops++ < MAX_NODES) {
            uint8_t saved[512];
            uint16_t savedlen = 0;
            int saw = 0;
            for (i = start; i < it.nkeys; i++) {
                const uint8_t *key, *val;
                uint16_t klen, vallen;
                char name[256];
                if (bt_item(&it, i, &key, &klen, &val, &vallen) != 0)
                    continue;
                if (klen <= sizeof saved) {
                    memcpy(saved, key, klen);
                    savedlen = klen;
                }
                if (jkey_id(key) != dir || jkey_type(key) != TYPE_DIR_REC) {
                    if (saw)
                        goto done_readdir;
                    continue;
                }
                saw = 1;
                if (drec_name(key, klen, name, sizeof name) != 0)
                    continue;
                if (strcmp(name, ".") != 0 && strcmp(name, "..") != 0 && cb(user, name) != 0)
                    goto done_readdir;
            }
            if (!savedlen || fs_leaf_after(fs, saved, savedlen, node, &it, &start) != 0)
                break;
        }
    }
done_readdir:
    free(node);
    return 0;
}

static int apfs_readlink(void *priv, const char *path, char *buf, size_t buflen)
{
    apfs_fs *fs = priv;
    uint64_t ino;
    uint8_t val[512];
    uint16_t vlen = 0;
    uint64_t dstream = 0;
    uint64_t size;
    struct stat st;
    if (buflen == 0)
        return -EINVAL;
    if (apfs_getattr(priv, path, &st) != 0)
        return -ENOENT;
    if (!S_ISLNK(st.st_mode))
        return -EINVAL;
    if (resolve_path(fs, path, &ino) != 0 || load_inode(fs, ino, val, &vlen) != 0)
        return -ENOENT;
    size = inode_dstream_size(val, vlen, &dstream);
    if (size >= buflen)
        size = buflen - 1;
    if (read_extent(fs, dstream, 0, buf, (size_t)size, size) < 0)
        return -EIO;
    buf[size] = '\0';
    return 0;
}

static int apfs_open_file(void *priv, const char *path, uint64_t *fh)
{
    apfs_fs *fs = priv;
    uint64_t ino;
    uint8_t val[512];
    uint16_t vlen = 0;
    apfs_file *slot;
    struct stat st;
    int i;
    if (apfs_getattr(priv, path, &st) != 0)
        return -ENOENT;
    if (S_ISDIR(st.st_mode))
        return -EISDIR;
    if (resolve_path(fs, path, &ino) != 0 || load_inode(fs, ino, val, &vlen) != 0)
        return -ENOENT;
    for (i = 0; i < fs->nopen; i++) {
        if (!fs->open[i])
            break;
    }
    if (i == fs->nopen) {
        if (fs->nopen >= (int)(sizeof fs->open / sizeof fs->open[0]))
            return -EMFILE;
        fs->nopen++;
    }
    slot = calloc(1, sizeof *slot);
    if (!slot)
        return -ENOMEM;
    slot->ino = ino;
    slot->size = inode_dstream_size(val, vlen, &slot->dstream);
    fs->open[i] = slot;
    *fh = (uint64_t)i + 1;
    return 0;
}

static int apfs_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off)
{
    apfs_fs *fs = priv;
    apfs_file *slot;
    if (fh == 0 || fh > (uint64_t)fs->nopen || !fs->open[fh - 1])
        return -EBADF;
    if (off < 0)
        return -EINVAL;
    slot = fs->open[fh - 1];
    return read_extent(fs, slot->dstream, (uint64_t)off, buf, n, slot->size);
}

static void apfs_release(void *priv, uint64_t fh)
{
    apfs_fs *fs = priv;
    if (fh == 0 || fh > (uint64_t)fs->nopen)
        return;
    free(fs->open[fh - 1]);
    fs->open[fh - 1] = NULL;
}

static const char *apfs_names[] = {"apfs", NULL};

const char **fm_apfs_names(void)
{
    return apfs_names;
}
void *fm_apfs_open(const char *dev, char *err, size_t errlen)
{
    return apfs_open(dev, err, errlen);
}
void *fm_apfs_open_named(const char *dev, const char *view, char *err, size_t errlen)
{
    return apfs_open_view(dev, view, err, errlen);
}
void fm_apfs_close(void *priv)
{
    apfs_close(priv);
}
int fm_apfs_getattr(void *priv, const char *path, struct stat *st)
{
    return apfs_getattr(priv, path, st);
}
int fm_apfs_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user)
{
    return apfs_readdir(priv, path, cb, user);
}
int fm_apfs_readlink(void *priv, const char *path, char *buf, size_t buflen)
{
    return apfs_readlink(priv, path, buf, buflen);
}
int fm_apfs_open_file(void *priv, const char *path, uint64_t *fh)
{
    return apfs_open_file(priv, path, fh);
}
int fm_apfs_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off)
{
    return apfs_pread(priv, fh, buf, n, off);
}
void fm_apfs_release(void *priv, uint64_t fh)
{
    apfs_release(priv, fh);
}
void fm_apfs_meta(void *priv, const char *path, FILE *fp)
{
    uint8_t val[512];
    uint16_t vlen = 0;
    uint64_t ino;
    apfs_fs *fs = priv;
    if (resolve_path(fs, path, &ino) != 0 || load_inode(fs, ino, val, &vlen) != 0)
        return;
    fprintf(fp, ",\"parent\":%llu,\"private_id\":%llu,\"bsd_flags\":%u", (unsigned long long)fm_le64(val),
            (unsigned long long)fm_le64(val + 8), fm_le32(val + 68));
}
