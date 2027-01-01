#include "internal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>
#include <zstd.h>

#define BT_SUPER 0x10000u
#define BT_HEADER 101u
#define BT_INODE 160u
#define BT_DIR 30u
#define BT_FS_TREE 5ull
#define BT_ROOT_DIR 6ull
#define BT_FIRST_INO 256ull
#define BT_INODE_ITEM 1u
#define BT_DIR_ITEM 84u
#define BT_DIR_INDEX 96u
#define BT_EXTENT_DATA 108u
#define BT_ROOT_ITEM 132u
#define BT_CHUNK_ITEM 228u
#define BT_RAID_STRIPE ((1ull << 3) | (1ull << 6) | (1ull << 7) | (1ull << 8) | (1ull << 9) | (1ull << 10))

typedef struct bt_chunk {
    uint64_t logical;
    uint64_t length;
    uint64_t physical;
} bt_chunk;

typedef struct bt_file {
    uint64_t ino;
    uint64_t size;
} bt_file;

typedef struct bt_fs {
    int fd;
    uint32_t nodesize;
    uint64_t fs_root;
    bt_chunk *chunks;
    int nchunks;
    int cchunks;
    bt_file *open[64];
    int nopen;
} bt_fs;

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

static int key_cmp(uint64_t o1, unsigned t1, uint64_t f1, uint64_t o2, unsigned t2, uint64_t f2)
{
    if (o1 != o2)
        return o1 < o2 ? -1 : 1;
    if (t1 != t2)
        return t1 < t2 ? -1 : 1;
    if (f1 != f2)
        return f1 < f2 ? -1 : 1;
    return 0;
}

static void leaf_key(const uint8_t *node, uint32_t slot, uint64_t *obj, unsigned *type, uint64_t *off)
{
    const uint8_t *item = node + BT_HEADER + (size_t)slot * 25u;
    *obj = fm_le64(item);
    *type = item[8];
    *off = fm_le64(item + 9);
}

static int add_chunk(bt_fs *b, uint64_t logical, const uint8_t *chunk, size_t avail)
{
    uint64_t length;
    uint64_t type;
    uint16_t stripes;
    bt_chunk *grown;
    int i;
    if (avail < 80)
        return -1;
    length = fm_le64(chunk);
    type = fm_le64(chunk + 24);
    stripes = fm_le16(chunk + 44);
    if (length == 0 || stripes == 0 || (size_t)48 + (size_t)stripes * 32u > avail)
        return -1;
    if (type & BT_RAID_STRIPE)
        return -1;
    for (i = 0; i < b->nchunks; i++) {
        if (b->chunks[i].logical == logical)
            return 0;
    }
    if (b->nchunks == b->cchunks) {
        int cap = b->cchunks ? b->cchunks * 2 : 16;
        grown = realloc(b->chunks, (size_t)cap * sizeof *grown);
        if (!grown)
            return -1;
        b->chunks = grown;
        b->cchunks = cap;
    }
    b->chunks[b->nchunks].logical = logical;
    b->chunks[b->nchunks].length = length;
    b->chunks[b->nchunks].physical = fm_le64(chunk + 56);
    b->nchunks++;
    return 0;
}

static int map_phys(const bt_fs *b, uint64_t logical, uint64_t *phys)
{
    int i;
    for (i = 0; i < b->nchunks; i++) {
        if (logical >= b->chunks[i].logical && logical - b->chunks[i].logical < b->chunks[i].length) {
            *phys = b->chunks[i].physical + (logical - b->chunks[i].logical);
            return 0;
        }
    }
    return -1;
}

static int read_logical(const bt_fs *b, uint64_t logical, void *buf, size_t n)
{
    uint8_t *p = buf;
    while (n > 0) {
        uint64_t phys = 0;
        uint64_t room;
        size_t take;
        int i;
        if (map_phys(b, logical, &phys) != 0)
            return -1;
        room = 0;
        for (i = 0; i < b->nchunks; i++) {
            if (logical >= b->chunks[i].logical && logical - b->chunks[i].logical < b->chunks[i].length) {
                room = b->chunks[i].length - (logical - b->chunks[i].logical);
                break;
            }
        }
        take = n < room ? n : (size_t)room;
        if (take == 0 || pread_full(b->fd, p, take, (off_t)phys) != 0)
            return -1;
        p += take;
        logical += take;
        n -= take;
    }
    return 0;
}

static int read_node(const bt_fs *b, uint64_t logical, uint8_t **out)
{
    uint8_t *node = malloc(b->nodesize);
    if (!node)
        return -1;
    if (read_logical(b, logical, node, b->nodesize) != 0 || fm_le64(node + 48) != logical) {
        free(node);
        return -1;
    }
    *out = node;
    return 0;
}

static int parse_chunks(bt_fs *b, const uint8_t *array, uint32_t size)
{
    uint32_t pos = 0;
    while (pos + 17 + 48 <= size) {
        uint64_t logical = fm_le64(array + pos + 9);
        unsigned type = array[pos + 8];
        uint16_t stripes = fm_le16(array + pos + 17 + 44);
        uint32_t csz = 48u + (uint32_t)stripes * 32u;
        if (stripes == 0 || pos + 17u + csz > size)
            return -1;
        if (type == BT_CHUNK_ITEM && add_chunk(b, logical, array + pos + 17, csz) != 0)
            return -1;
        pos += 17u + csz;
    }
    return 0;
}

static int collect_chunks_at(bt_fs *b, uint64_t bytenr, int depth)
{
    uint8_t *node = NULL;
    uint32_t nitems;
    uint32_t level;
    uint32_t i;
    if (depth > 16)
        return -1;
    if (read_node(b, bytenr, &node) != 0)
        return -1;
    nitems = fm_le32(node + 96);
    level = node[100];
    if ((uint64_t)BT_HEADER + (level ? (uint64_t)nitems * 33u : (uint64_t)nitems * 25u) > b->nodesize) {
        free(node);
        return -1;
    }
    if (level > 0) {
        for (i = 0; i < nitems; i++) {
            uint64_t child = fm_le64(node + BT_HEADER + (size_t)i * 33u + 17u);
            if (collect_chunks_at(b, child, depth + 1) != 0) {
                free(node);
                return -1;
            }
        }
        free(node);
        return 0;
    }
    for (i = 0; i < nitems; i++) {
        uint64_t obj;
        unsigned type;
        uint64_t off;
        uint32_t doff;
        uint32_t dsz;
        const uint8_t *item = node + BT_HEADER + (size_t)i * 25u;
        leaf_key(node, i, &obj, &type, &off);
        (void)obj;
        if (type != BT_CHUNK_ITEM)
            continue;
        doff = fm_le32(item + 17);
        dsz = fm_le32(item + 21);
        if ((uint64_t)BT_HEADER + doff + dsz > b->nodesize) {
            free(node);
            return -1;
        }
        if (add_chunk(b, off, node + BT_HEADER + doff, dsz) != 0) {
            free(node);
            return -1;
        }
    }
    free(node);
    return 0;
}

static int search_leaf(const bt_fs *b, uint64_t root, uint64_t obj, unsigned type, uint64_t off, uint8_t **node_out,
                       uint32_t *slot_out)
{
    uint64_t at = root;
    int guard;
    for (guard = 0; guard < 16; guard++) {
        uint8_t *node = NULL;
        uint32_t nitems;
        uint32_t level;
        uint32_t slot;
        if (read_node(b, at, &node) != 0)
            return -1;
        nitems = fm_le32(node + 96);
        level = node[100];
        if (level == 0) {
            if ((uint64_t)BT_HEADER + (uint64_t)nitems * 25u > b->nodesize) {
                free(node);
                return -1;
            }
            slot = 0;
            while (slot < nitems) {
                uint64_t io;
                unsigned it;
                uint64_t ifo;
                leaf_key(node, slot, &io, &it, &ifo);
                if (key_cmp(io, it, ifo, obj, type, off) >= 0)
                    break;
                slot++;
            }
            *node_out = node;
            *slot_out = slot;
            return 0;
        }
        if ((uint64_t)BT_HEADER + (uint64_t)nitems * 33u > b->nodesize || nitems == 0) {
            free(node);
            return -1;
        }
        slot = 0;
        for (uint32_t i = 0; i < nitems; i++) {
            const uint8_t *p = node + BT_HEADER + (size_t)i * 33u;
            if (key_cmp(fm_le64(p), p[8], fm_le64(p + 9), obj, type, off) <= 0)
                slot = i;
        }
        at = fm_le64(node + BT_HEADER + (size_t)slot * 33u + 17u);
        free(node);
    }
    return -1;
}

static const uint8_t *item_data(const uint8_t *node, uint32_t nodesize, uint32_t slot, uint32_t *size)
{
    const uint8_t *item = node + BT_HEADER + (size_t)slot * 25u;
    uint32_t doff = fm_le32(item + 17);
    uint32_t dsz = fm_le32(item + 21);
    if ((uint64_t)BT_HEADER + doff + dsz > nodesize)
        return NULL;
    *size = dsz;
    return node + BT_HEADER + doff;
}

static int next_item(const bt_fs *b, uint64_t root, uint8_t **node, uint32_t *slot)
{
    uint32_t nitems = fm_le32((*node) + 96);
    uint64_t obj;
    unsigned type;
    uint64_t off;
    if (*slot + 1 < nitems) {
        (*slot)++;
        return 0;
    }
    if (nitems == 0) {
        free(*node);
        *node = NULL;
        return 0;
    }
    leaf_key(*node, nitems - 1, &obj, &type, &off);
    free(*node);
    *node = NULL;
    if (off == UINT64_MAX)
        return 0;
    return search_leaf(b, root, obj, type, off + 1, node, slot);
}

static int scan_dir(const bt_fs *b, uint64_t ino, const char *want, uint64_t *child, unsigned *ftype,
                    int (*cb)(void *, const char *), void *user)
{
    uint8_t *node = NULL;
    uint32_t slot = 0;
    if (search_leaf(b, b->fs_root, ino, BT_DIR_INDEX, 0, &node, &slot) != 0)
        return -1;
    while (node) {
        uint32_t nitems = fm_le32(node + 96);
        uint64_t obj;
        unsigned type;
        uint64_t off;
        uint32_t dsz = 0;
        const uint8_t *data;
        uint16_t nlen;
        char name[256];
        if (slot >= nitems)
            break;
        leaf_key(node, slot, &obj, &type, &off);
        (void)off;
        if (obj != ino || type != BT_DIR_INDEX)
            break;
        data = item_data(node, b->nodesize, slot, &dsz);
        if (!data || dsz < BT_DIR) {
            free(node);
            return -1;
        }
        nlen = fm_le16(data + 27);
        if ((uint32_t)BT_DIR + nlen > dsz || nlen >= sizeof name) {
            free(node);
            return -1;
        }
        memcpy(name, data + BT_DIR, nlen);
        name[nlen] = '\0';
        if (want) {
            if (strcmp(name, want) == 0) {
                *child = fm_le64(data);
                if (ftype)
                    *ftype = data[29];
                free(node);
                return 0;
            }
        } else if (cb && name[0] && cb(user, name) != 0) {
            free(node);
            return 0;
        }
        if (next_item(b, b->fs_root, &node, &slot) != 0)
            return -1;
    }
    free(node);
    return want ? -1 : 0;
}

static int lookup(const bt_fs *b, const char *path, uint64_t *ino)
{
    char copy[4096];
    char *save = NULL;
    char *part;
    uint64_t cur = BT_FIRST_INO;
    *ino = cur;
    if (!path || !path[0])
        return 0;
    snprintf(copy, sizeof copy, "%s", path);
    for (part = strtok_r(copy, "/", &save); part; part = strtok_r(NULL, "/", &save)) {
        uint64_t child = 0;
        if (scan_dir(b, cur, part, &child, NULL, NULL, NULL) != 0 || child == 0)
            return -1;
        cur = child;
    }
    *ino = cur;
    return 0;
}

static int load_inode(const bt_fs *b, uint64_t ino, uint8_t out[BT_INODE])
{
    uint8_t *node = NULL;
    uint32_t slot = 0;
    uint32_t dsz = 0;
    const uint8_t *data;
    uint64_t obj;
    unsigned type;
    uint64_t off;
    if (search_leaf(b, b->fs_root, ino, BT_INODE_ITEM, 0, &node, &slot) != 0)
        return -1;
    if (slot >= fm_le32(node + 96)) {
        free(node);
        return -1;
    }
    leaf_key(node, slot, &obj, &type, &off);
    data = item_data(node, b->nodesize, slot, &dsz);
    if (obj != ino || type != BT_INODE_ITEM || off != 0 || !data || dsz < BT_INODE) {
        free(node);
        return -1;
    }
    memcpy(out, data, BT_INODE);
    free(node);
    return 0;
}

static void stat_from_inode(const uint8_t *ino, uint64_t number, struct stat *st)
{
    memset(st, 0, sizeof *st);
    st->st_ino = number;
    st->st_mode = (mode_t)fm_le32(ino + 52);
    st->st_nlink = fm_le32(ino + 40);
    if (st->st_nlink == 0)
        st->st_nlink = 1;
    st->st_uid = fm_le32(ino + 44);
    st->st_gid = fm_le32(ino + 48);
    st->st_size = (off_t)fm_le64(ino + 16);
    st->st_rdev = (dev_t)fm_le64(ino + 56);
    st->st_atim.tv_sec = (time_t)fm_le64(ino + 112);
    st->st_atim.tv_nsec = (long)fm_le32(ino + 120);
    st->st_ctim.tv_sec = (time_t)fm_le64(ino + 124);
    st->st_ctim.tv_nsec = (long)fm_le32(ino + 132);
    st->st_mtim.tv_sec = (time_t)fm_le64(ino + 136);
    st->st_mtim.tv_nsec = (long)fm_le32(ino + 144);
}

static int find_root_id(bt_fs *b, const uint8_t *super, uint64_t want)
{
    uint64_t root_at = fm_le64(super + 80);
    uint8_t *node = NULL;
    uint32_t slot = 0;
    uint64_t best_off = 0;
    int have = 0;
    uint64_t bytenr = 0;
    if (search_leaf(b, root_at, want, BT_ROOT_ITEM, 0, &node, &slot) != 0)
        return -1;
    while (node) {
        uint32_t nitems = fm_le32(node + 96);
        uint64_t obj;
        unsigned type;
        uint64_t off;
        uint32_t dsz = 0;
        const uint8_t *data;
        if (slot >= nitems)
            break;
        leaf_key(node, slot, &obj, &type, &off);
        if (obj != want || type != BT_ROOT_ITEM)
            break;
        data = item_data(node, b->nodesize, slot, &dsz);
        if (data && dsz >= 184 && (!have || off >= best_off)) {
            best_off = off;
            bytenr = fm_le64(data + 176);
            have = 1;
        }
        if (next_item(b, root_at, &node, &slot) != 0)
            return -1;
    }
    free(node);
    if (!have || bytenr == 0)
        return -1;
    b->fs_root = bytenr;
    return 0;
}

static int btrfs_load(bt_fs *b, uint8_t super[4096], char *err, size_t errlen)
{
    uint32_t nodesize;
    uint32_t sys_size;
    if (pread_full(b->fd, super, 4096, BT_SUPER) != 0 || memcmp(super + 64, "_BHRfS_M", 8) != 0) {
        snprintf(err, errlen, "btrfs superblock was not found");
        return -1;
    }
    nodesize = fm_le32(super + 148);
    if (nodesize < 4096 || nodesize > 65536 || (nodesize & (nodesize - 1)) != 0) {
        snprintf(err, errlen, "btrfs node size is not usable");
        return -1;
    }
    b->nodesize = nodesize;
    sys_size = fm_le32(super + 160);
    if (sys_size > 2048 || 811u + sys_size > 4096 || parse_chunks(b, super + 811, sys_size) != 0 ||
        collect_chunks_at(b, fm_le64(super + 88), 0) != 0) {
        snprintf(err, errlen, "btrfs trees cannot be read");
        return -1;
    }
    return 0;
}

static uint64_t btrfs_subvol_id(bt_fs *b, const uint8_t *super, const char *want)
{
    uint64_t root_at = fm_le64(super + 80);
    uint8_t *node = NULL;
    uint32_t slot = 0;
    if (!want || !want[0])
        return BT_FS_TREE;
    if (want[0] >= '0' && want[0] <= '9')
        return strtoull(want, NULL, 10);
    if (search_leaf(b, root_at, 0, BT_ROOT_ITEM, 0, &node, &slot) != 0)
        return 0;
    while (node) {
        uint32_t nitems = fm_le32(node + 96);
        uint64_t obj;
        unsigned type;
        uint64_t off;
        if (slot >= nitems)
            break;
        leaf_key(node, slot, &obj, &type, &off);
        if (type == 156u) { /* ROOT_REF */
            uint32_t dsz = 0;
            const uint8_t *data = item_data(node, b->nodesize, slot, &dsz);
            if (data && dsz >= 18) {
                uint16_t nlen = fm_le16(data + 16);
                if ((uint32_t)18 + nlen <= dsz && nlen < 80) {
                    char name[80];
                    memcpy(name, data + 18, nlen);
                    name[nlen] = '\0';
                    if (strcmp(name, want) == 0) {
                        free(node);
                        return off;
                    }
                }
            }
        }
        if (next_item(b, root_at, &node, &slot) != 0)
            return 0;
    }
    free(node);
    return 0;
}

static void *btrfs_open_view(const char *dev, const char *view, char *err, size_t errlen)
{
    bt_fs *b = calloc(1, sizeof *b);
    uint8_t super[4096];
    uint64_t want;
    if (!b) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    b->fd = open(dev, O_RDONLY | O_CLOEXEC);
    if (b->fd < 0) {
        snprintf(err, errlen, "cannot open btrfs volume");
        free(b);
        return NULL;
    }
    if (btrfs_load(b, super, err, errlen) != 0) {
        close(b->fd);
        free(b->chunks);
        free(b);
        return NULL;
    }
    want = btrfs_subvol_id(b, super, view);
    if (want == 0 || find_root_id(b, super, want) != 0) {
        snprintf(err, errlen, "btrfs subvolume cannot be read");
        close(b->fd);
        free(b->chunks);
        free(b);
        return NULL;
    }
    return b;
}

static void *btrfs_open(const char *dev, char *err, size_t errlen)
{
    return btrfs_open_view(dev, NULL, err, errlen);
}

int fm_btrfs_list(const char *dev, char names[][80], int max)
{
    bt_fs b;
    uint8_t super[4096];
    uint8_t *node = NULL;
    uint32_t slot = 0;
    uint64_t root_at;
    int n = 0;
    char err[128];

    memset(&b, 0, sizeof b);
    b.fd = open(dev, O_RDONLY | O_CLOEXEC);
    if (b.fd < 0)
        return 0;
    err[0] = '\0';
    if (btrfs_load(&b, super, err, sizeof err) != 0) {
        close(b.fd);
        free(b.chunks);
        return 0;
    }
    if (n < max)
        snprintf(names[n++], 80, "default");
    root_at = fm_le64(super + 80);
    if (search_leaf(&b, root_at, BT_FIRST_INO, BT_ROOT_ITEM, 0, &node, &slot) == 0) {
        while (node && n < max) {
            uint32_t nitems = fm_le32(node + 96);
            uint64_t obj;
            unsigned type;
            uint64_t off;
            if (slot >= nitems)
                break;
            leaf_key(node, slot, &obj, &type, &off);
            if (obj >= BT_FIRST_INO && type == BT_ROOT_ITEM) {
                int i;
                int seen = 0;
                char id[80];
                snprintf(id, sizeof id, "%llu", (unsigned long long)obj);
                for (i = 0; i < n; i++) {
                    if (strcmp(names[i], id) == 0)
                        seen = 1;
                }
                if (!seen)
                    snprintf(names[n++], 80, "%s", id);
            }
            if (next_item(&b, root_at, &node, &slot) != 0)
                break;
        }
        free(node);
    }
    close(b.fd);
    free(b.chunks);
    return n;
}

static void btrfs_close(void *priv)
{
    bt_fs *b = priv;
    int i;
    if (!b)
        return;
    for (i = 0; i < b->nopen; i++)
        free(b->open[i]);
    if (b->fd >= 0)
        close(b->fd);
    free(b->chunks);
    free(b);
}

static int btrfs_getattr(void *priv, const char *path, struct stat *st)
{
    bt_fs *b = priv;
    uint64_t ino = 0;
    uint8_t raw[BT_INODE];
    if (lookup(b, path, &ino) != 0 || load_inode(b, ino, raw) != 0)
        return -ENOENT;
    stat_from_inode(raw, ino, st);
    st->st_blksize = b->nodesize;
    return 0;
}

static int btrfs_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user)
{
    bt_fs *b = priv;
    uint64_t ino = 0;
    uint8_t raw[BT_INODE];
    if (lookup(b, path, &ino) != 0 || load_inode(b, ino, raw) != 0)
        return -ENOENT;
    if (!S_ISDIR(fm_le32(raw + 52)))
        return -ENOTDIR;
    return scan_dir(b, ino, NULL, NULL, NULL, cb, user) == 0 ? 0 : -EIO;
}

static int lzo1x_decode(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len, size_t *got)
{
    const uint8_t *ip = in;
    const uint8_t *ip_end = in + in_len;
    uint8_t *op = out;
    uint8_t *op_end = out + out_len;
    const uint8_t *m_pos;
    size_t t;
    size_t next;
    size_t state = 0;

    if (in_len < 3)
        return -1;
    if (in_len >= 5 && *ip == 17)
        ip += 2;
    if (ip >= ip_end)
        return -1;
    if (*ip > 17) {
        t = (size_t)(*ip++ - 17);
        if (t < 4) {
            next = t;
            goto match_next;
        }
        goto copy_literal_run;
    }
    for (;;) {
        if (ip >= ip_end)
            return -1;
        t = *ip++;
        if (t < 16) {
            if (state == 0) {
                if (t == 0) {
                    const uint8_t *ip_last = ip;
                    size_t offset;
                    while (ip < ip_end && *ip == 0)
                        ip++;
                    if (ip >= ip_end)
                        return -1;
                    offset = (size_t)(ip - ip_last);
                    t += (offset << 8) - offset + 15u + *ip++;
                }
                t += 3;
copy_literal_run:
                if (t > (size_t)(op_end - op) || t > (size_t)(ip_end - ip))
                    return -1;
                memcpy(op, ip, t);
                op += t;
                ip += t;
                state = 4;
                continue;
            }
            if (state != 4) {
                if (ip >= ip_end)
                    return -1;
                next = t & 3u;
                m_pos = op - 1 - (t >> 2) - ((size_t)*ip++ << 2);
                if (m_pos < out || op + 2 > op_end)
                    return -1;
                op[0] = m_pos[0];
                op[1] = m_pos[1];
                op += 2;
                goto match_next;
            }
            if (ip >= ip_end)
                return -1;
            next = t & 3u;
            m_pos = op - (1 + 0x0800) - (t >> 2) - ((size_t)*ip++ << 2);
            t = 3;
        } else if (t >= 64) {
            if (ip >= ip_end)
                return -1;
            next = t & 3u;
            m_pos = op - 1 - ((t >> 2) & 7u) - ((size_t)*ip++ << 3);
            t = (t >> 5) + 1u;
        } else if (t >= 32) {
            uint16_t packed;
            t = (t & 31u) + 2u;
            if (t == 2) {
                const uint8_t *ip_last = ip;
                size_t offset;
                while (ip < ip_end && *ip == 0)
                    ip++;
                if (ip >= ip_end)
                    return -1;
                offset = (size_t)(ip - ip_last);
                t += (offset << 8) - offset + 31u + *ip++;
            }
            if (ip + 2 > ip_end)
                return -1;
            packed = (uint16_t)(ip[0] | ((uint16_t)ip[1] << 8));
            ip += 2;
            m_pos = op - 1 - (packed >> 2);
            next = packed & 3u;
        } else {
            unsigned token = (unsigned)t;
            uint16_t packed;
            t = (token & 7u) + 2u;
            if (t == 2) {
                const uint8_t *ip_last = ip;
                size_t offset;
                while (ip < ip_end && *ip == 0)
                    ip++;
                if (ip >= ip_end)
                    return -1;
                offset = (size_t)(ip - ip_last);
                t += (offset << 8) - offset + 7u + *ip++;
            }
            if (ip + 2 > ip_end)
                return -1;
            packed = (uint16_t)(ip[0] | ((uint16_t)ip[1] << 8));
            ip += 2;
            m_pos = op - ((token & 8u) << 11) - (packed >> 2);
            next = packed & 3u;
            if (m_pos == op) {
                *got = (size_t)(op - out);
                return 0;
            }
            m_pos -= 0x4000;
        }
        if (m_pos < out || t > (size_t)(op_end - op))
            return -1;
        while (t--) {
            *op = *m_pos;
            op++;
            m_pos++;
        }
match_next:
        state = next;
        if (next > (size_t)(ip_end - ip) || next > (size_t)(op_end - op))
            return -1;
        memcpy(op, ip, next);
        op += next;
        ip += next;
    }
}

static int lzo_btrfs(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len, size_t *got)
{
    size_t ip = 0;
    size_t op = 0;
    if (in_len < 4)
        return -1;
    ip = 4;
    while (ip + 4 <= in_len && op < out_len) {
        uint32_t seglen = fm_le32(in + ip);
        size_t chunk = 0;
        ip += 4;
        if (seglen == 0 || ip + seglen > in_len)
            break;
        if (lzo1x_decode(in + ip, seglen, out + op, out_len - op, &chunk) != 0)
            return -1;
        op += chunk;
        ip += seglen;
    }
    *got = op;
    return op ? 0 : -1;
}

static int decompress_extent(unsigned alg, const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len, size_t *got)
{
    if (alg == 1) {
        uLongf destlen = (uLongf)out_len;
        if (uncompress(out, &destlen, in, (uLong)in_len) != Z_OK)
            return -1;
        *got = (size_t)destlen;
        return 0;
    }
    if (alg == 2)
        return lzo_btrfs(in, in_len, out, out_len, got);
    if (alg == 3) {
        size_t frame = ZSTD_findFrameCompressedSize(in, in_len);
        size_t n;
        if (!ZSTD_isError(frame) && frame > 0 && frame <= in_len)
            in_len = frame;
        n = ZSTD_decompress(out, out_len, in, in_len);
        if (ZSTD_isError(n))
            return -1;
        *got = n;
        return 0;
    }
    return -1;
}

static int read_extent_bytes(const bt_fs *b, const uint8_t *data, uint32_t dsz, uint64_t key_off, uint64_t pos,
                             uint8_t *dst, size_t n, size_t *took)
{
    unsigned type = data[20];
    uint64_t ram = fm_le64(data + 8);
    uint64_t logical;
    size_t inside;
    if (dsz < 21 || pos < key_off)
        return -1;
    inside = (size_t)(pos - key_off);
    if (type == 0) {
        uint32_t have = dsz - 21;
        if (data[16] == 0) {
            if (inside >= have)
                return -1;
            *took = have - inside < n ? have - inside : n;
            memcpy(dst, data + 21 + inside, *took);
            return 0;
        }
        if (ram == 0 || ram > 1024ull * 1024ull || inside >= ram)
            return -1;
        {
            uint8_t *plain = malloc((size_t)ram);
            size_t destlen = 0;
            if (!plain)
                return -1;
            if (decompress_extent(data[16], data + 21, have, plain, (size_t)ram, &destlen) != 0 || inside >= destlen) {
                free(plain);
                return -1;
            }
            *took = destlen - inside < n ? destlen - inside : n;
            memcpy(dst, plain + inside, *took);
            free(plain);
            return 0;
        }
    }
    if (type != 1 || dsz < 53)
        return -1;
    logical = fm_le64(data + 45);
    if (inside >= logical)
        return -1;
    *took = logical - inside < n ? (size_t)(logical - inside) : n;
    if (fm_le64(data + 21) == 0) {
        memset(dst, 0, *took);
        return 0;
    }
    if (data[16] == 0) {
        uint64_t disk = fm_le64(data + 21) + fm_le64(data + 37) + inside;
        return read_logical(b, disk, dst, *took);
    }
    if (ram == 0 || ram > 1024ull * 1024ull)
        return -1;
    {
        uint64_t disk_len = fm_le64(data + 29);
        uint8_t *comp;
        uint8_t *plain;
        size_t destlen = 0;
        uint64_t skip = fm_le64(data + 37) + inside;
        if (disk_len == 0 || disk_len > 1024ull * 1024ull || skip >= ram)
            return -1;
        comp = malloc((size_t)disk_len);
        plain = malloc((size_t)ram);
        if (!comp || !plain) {
            free(comp);
            free(plain);
            return -1;
        }
        if (read_logical(b, fm_le64(data + 21), comp, (size_t)disk_len) != 0 ||
            decompress_extent(data[16], comp, (size_t)disk_len, plain, (size_t)ram, &destlen) != 0 || skip >= destlen) {
            free(comp);
            free(plain);
            return -1;
        }
        *took = destlen - (size_t)skip < *took ? destlen - (size_t)skip : *took;
        memcpy(dst, plain + skip, *took);
        free(comp);
        free(plain);
        return 0;
    }
}

static int read_file(const bt_fs *b, uint64_t ino, uint64_t size, uint64_t pos, void *buf, size_t n, size_t *got)
{
    uint8_t *dst = buf;
    size_t done = 0;
    if (pos >= size) {
        *got = 0;
        return 0;
    }
    if (pos + n > size)
        n = (size_t)(size - pos);
    while (done < n) {
        uint8_t *node = NULL;
        uint32_t slot = 0;
        uint64_t here = pos + done;
        uint64_t obj = 0;
        unsigned type = 0;
        uint64_t off = 0;
        uint64_t next_off = 0;
        uint32_t dsz = 0;
        const uint8_t *data = NULL;
        uint64_t data_off = 0;
        size_t took = 0;
        if (search_leaf(b, b->fs_root, ino, BT_EXTENT_DATA, here, &node, &slot) != 0)
            return -1;
        if (slot > 0) {
            leaf_key(node, slot - 1, &obj, &type, &off);
            data = item_data(node, b->nodesize, slot - 1, &dsz);
            if (obj == ino && type == BT_EXTENT_DATA && data && dsz >= 21 && off <= here) {
                uint64_t len = data[20] == 1 && dsz >= 53 ? fm_le64(data + 45) : (data[20] == 0 ? dsz - 21 : 0);
                if (here - off < len) {
                    data_off = off;
                } else {
                    data = NULL;
                }
            } else {
                data = NULL;
            }
        }
        if (!data && slot < fm_le32(node + 96)) {
            leaf_key(node, slot, &obj, &type, &off);
            if (obj == ino && type == BT_EXTENT_DATA) {
                next_off = off;
                if (off == here) {
                    data = item_data(node, b->nodesize, slot, &dsz);
                    data_off = off;
                }
            }
        }
        if (data && read_extent_bytes(b, data, dsz, data_off, here, dst + done, n - done, &took) != 0)
            data = NULL;
        if (!data || took == 0) {
            size_t gap = n - done;
            if (next_off > here && next_off - here < gap)
                gap = (size_t)(next_off - here);
            if (gap == 0)
                gap = 1;
            memset(dst + done, 0, gap);
            done += gap;
            free(node);
            continue;
        }
        done += took;
        free(node);
    }
    *got = done;
    return 0;
}

static int btrfs_readlink(void *priv, const char *path, char *buf, size_t buflen)
{
    bt_fs *b = priv;
    uint64_t ino = 0;
    uint8_t raw[BT_INODE];
    size_t got = 0;
    if (buflen == 0 || lookup(b, path, &ino) != 0 || load_inode(b, ino, raw) != 0)
        return -ENOENT;
    if (!S_ISLNK(fm_le32(raw + 52)))
        return -EINVAL;
    if (read_file(b, ino, fm_le64(raw + 16), 0, buf, buflen - 1, &got) != 0)
        return -EIO;
    buf[got] = '\0';
    return 0;
}

static int btrfs_open_file(void *priv, const char *path, uint64_t *fh)
{
    bt_fs *b = priv;
    uint64_t ino = 0;
    uint8_t raw[BT_INODE];
    bt_file *slot;
    int i;
    if (lookup(b, path, &ino) != 0 || load_inode(b, ino, raw) != 0)
        return -ENOENT;
    if (S_ISDIR(fm_le32(raw + 52)))
        return -EISDIR;
    for (i = 0; i < b->nopen; i++) {
        if (!b->open[i])
            break;
    }
    if (i == b->nopen) {
        if (b->nopen >= (int)(sizeof b->open / sizeof b->open[0]))
            return -EMFILE;
        b->nopen++;
    }
    slot = calloc(1, sizeof *slot);
    if (!slot)
        return -ENOMEM;
    slot->ino = ino;
    slot->size = fm_le64(raw + 16);
    b->open[i] = slot;
    *fh = (uint64_t)i + 1;
    return 0;
}

static int btrfs_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off)
{
    bt_fs *b = priv;
    bt_file *slot;
    size_t got = 0;
    if (fh == 0 || fh > (uint64_t)b->nopen || !b->open[fh - 1] || off < 0)
        return -EBADF;
    slot = b->open[fh - 1];
    if (read_file(b, slot->ino, slot->size, (uint64_t)off, buf, n, &got) != 0)
        return -EIO;
    return (int)got;
}

static void btrfs_release(void *priv, uint64_t fh)
{
    bt_fs *b = priv;
    if (fh == 0 || fh > (uint64_t)b->nopen)
        return;
    free(b->open[fh - 1]);
    b->open[fh - 1] = NULL;
}

static const char *btrfs_names[] = {"btrfs", NULL};

const char **fm_btrfs_names(void)
{
    return btrfs_names;
}
void *fm_btrfs_open(const char *dev, char *err, size_t errlen)
{
    return btrfs_open(dev, err, errlen);
}
void *fm_btrfs_open_named(const char *dev, const char *view, char *err, size_t errlen)
{
    return btrfs_open_view(dev, view, err, errlen);
}
void fm_btrfs_close(void *priv)
{
    btrfs_close(priv);
}
int fm_btrfs_getattr(void *priv, const char *path, struct stat *st)
{
    return btrfs_getattr(priv, path, st);
}
int fm_btrfs_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user)
{
    return btrfs_readdir(priv, path, cb, user);
}
int fm_btrfs_readlink(void *priv, const char *path, char *buf, size_t buflen)
{
    return btrfs_readlink(priv, path, buf, buflen);
}
int fm_btrfs_open_file(void *priv, const char *path, uint64_t *fh)
{
    return btrfs_open_file(priv, path, fh);
}
int fm_btrfs_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off)
{
    return btrfs_pread(priv, fh, buf, n, off);
}
void fm_btrfs_release(void *priv, uint64_t fh)
{
    btrfs_release(priv, fh);
}
void fm_btrfs_meta(void *priv, const char *path, FILE *fp)
{
    bt_fs *b = priv;
    uint64_t ino = 0;
    uint8_t raw[BT_INODE];
    if (lookup(b, path, &ino) != 0 || load_inode(b, ino, raw) != 0)
        return;
    fprintf(fp, ",\"otime\":%llu,\"otime_nsec\":%u,\"flags\":\"0x%llx\"", (unsigned long long)fm_le64(raw + 148),
            fm_le32(raw + 156), (unsigned long long)fm_le64(raw + 64));
}
