#include "internal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define HFS_EPOCH 2082844800u
#define HFS_ROOT 2u
#define HFS_MAX_NAME 768
#define HFS_NODE_MAX 32768
#define HFS_MAX_EXT 128

typedef struct hfs_ext {
    uint32_t start;
    uint32_t count;
} hfs_ext;

typedef struct hfs_node {
    uint32_t cnid;
    uint32_t parent;
    uint64_t size;
    uint32_t mode;
    uint32_t uid;
    uint32_t gid;
    uint32_t nlink;
    time_t mtime;
    int dir;
    int n_ext;
    hfs_ext ext[HFS_MAX_EXT];
    char name[HFS_MAX_NAME];
} hfs_node;

typedef struct hfs_file {
    hfs_node node;
} hfs_file;

typedef struct hfs_fs {
    int fd;
    int plus;
    uint32_t bsize;
    uint64_t vol_off;
    uint32_t cat_node;
    uint32_t cat_root;
    uint32_t cat_head;
    uint32_t ext_node;
    uint32_t ext_root;
    uint32_t ext_head;
    int cat_bigkeys;
    int ext_bigkeys;
    int n_cat_ext;
    hfs_ext cat_ext[HFS_MAX_EXT];
    int n_ext_ext;
    hfs_ext ext_ext[HFS_MAX_EXT];
    uint32_t alblksz;
    uint16_t alblst;
    hfs_file *open[32];
    int nopen;
} hfs_fs;

static int pread_full(int fd, void *buf, size_t n, off_t off)
{
    uint8_t *p = buf;
    size_t got = 0;
    while (got < n) {
        ssize_t r = pread(fd, p + got, n - got, off + (off_t)got);
        if (r == 0)
            break;
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        got += (size_t)r;
    }
    if (got < n)
        memset(p + got, 0, n - got);
    return 0;
}

static time_t hfs_time(uint32_t t)
{
    if (t < HFS_EPOCH)
        return 0;
    return (time_t)(t - HFS_EPOCH);
}

static void utf16be_to_utf8(const uint8_t *src, unsigned nchars, char *out, size_t outlen)
{
    size_t o = 0;
    unsigned i;
    if (!outlen)
        return;
    for (i = 0; i < nchars && o + 4 < outlen; i++) {
        unsigned cp = ((unsigned)src[i * 2] << 8) | src[i * 2 + 1];
        if (cp == 0)
            continue;
        if (cp < 0x80) {
            out[o++] = (char)cp;
        } else if (cp < 0x800) {
            out[o++] = (char)(0xc0 | (cp >> 6));
            out[o++] = (char)(0x80 | (cp & 0x3f));
        } else {
            out[o++] = (char)(0xe0 | (cp >> 12));
            out[o++] = (char)(0x80 | ((cp >> 6) & 0x3f));
            out[o++] = (char)(0x80 | (cp & 0x3f));
        }
    }
    out[o] = '\0';
}

static int map_fork(const hfs_ext *ext, int n_ext, uint32_t bsize, uint64_t vol_off, uint64_t file_off,
                    uint64_t *disk_off, uint32_t *contig)
{
    uint64_t skip = file_off / bsize;
    uint32_t inner = (uint32_t)(file_off % bsize);
    int i;
    for (i = 0; i < n_ext; i++) {
        if (skip < ext[i].count) {
            *disk_off = vol_off + (uint64_t)(ext[i].start + (uint32_t)skip) * bsize + inner;
            *contig = (ext[i].count - (uint32_t)skip) * bsize - inner;
            return 0;
        }
        skip -= ext[i].count;
    }
    return -1;
}

static int read_fork(hfs_fs *fs, const hfs_ext *ext, int n_ext, uint64_t off, void *buf, size_t n)
{
    uint8_t *p = buf;
    size_t left = n;
    while (left) {
        uint64_t disk;
        uint32_t contig;
        size_t chunk;
        if (map_fork(ext, n_ext, fs->bsize, fs->vol_off, off, &disk, &contig) != 0)
            return -1;
        chunk = left < contig ? left : contig;
        if (pread_full(fs->fd, p, chunk, (off_t)disk) != 0)
            return -1;
        p += chunk;
        off += chunk;
        left -= chunk;
    }
    return 0;
}

static int read_node(hfs_fs *fs, int catalog, uint32_t node, uint8_t *buf, uint32_t nsize)
{
    const hfs_ext *ext = catalog ? fs->cat_ext : fs->ext_ext;
    int n_ext = catalog ? fs->n_cat_ext : fs->n_ext_ext;
    return read_fork(fs, ext, n_ext, (uint64_t)node * nsize, buf, nsize);
}

static int rec_off(const uint8_t *node, uint32_t nsize, unsigned rec, uint16_t *start, uint16_t *end)
{
    uint16_t nrec = fm_be16(node + 10);
    uint32_t table;
    if (rec >= nrec || nsize < 16)
        return -1;
    if ((uint32_t)(nrec + 1) * 2u > nsize)
        return -1;
    table = nsize - (uint32_t)(nrec + 1) * 2u;
    if (table < 14)
        return -1;
    *start = fm_be16(node + nsize - (rec + 1) * 2u);
    *end = fm_be16(node + nsize - (rec + 2) * 2u);
    if (*start < 14 || *end > table || *end < *start)
        return -1;
    return 0;
}

static unsigned key_bytes(int plus, int bigkeys, const uint8_t *rec)
{
    if (plus || bigkeys)
        return (unsigned)fm_be16(rec) + 2u;
    return (unsigned)rec[0] + 1u;
}

static void parse_plus_exts(const uint8_t *p, hfs_ext *ext, int *n)
{
    int i;
    *n = 0;
    for (i = 0; i < 8; i++) {
        uint32_t start = fm_be32(p + i * 8);
        uint32_t count = fm_be32(p + i * 8 + 4);
        if (!count)
            break;
        ext[*n].start = start;
        ext[*n].count = count;
        (*n)++;
    }
}

static void parse_hfs_exts(const uint8_t *p, hfs_ext *ext, int *n)
{
    int i;
    *n = 0;
    for (i = 0; i < 3; i++) {
        uint16_t start = fm_be16(p + i * 4);
        uint16_t count = fm_be16(p + i * 4 + 2);
        if (!count)
            break;
        ext[*n].start = start;
        ext[*n].count = count;
        (*n)++;
    }
}

static int load_overflow(hfs_fs *fs, uint32_t cnid, int rsrc, uint32_t start_block, hfs_node *nd)
{
    uint8_t *node;
    uint32_t cur;
    unsigned hops = 0;
    if (!fs->ext_node || !fs->ext_root)
        return 0;
    node = malloc(fs->ext_node);
    if (!node)
        return -1;
    cur = fs->ext_head ? fs->ext_head : fs->ext_root;
    while (cur && hops++ < 65536) {
        uint16_t nrec, i;
        if (read_node(fs, 0, cur, node, fs->ext_node) != 0)
            break;
        if (node[8] != 0xff)
            break;
        nrec = fm_be16(node + 10);
        for (i = 0; i < nrec && nd->n_ext < HFS_MAX_EXT; i++) {
            uint16_t a, b;
            const uint8_t *rec;
            unsigned klen;
            uint32_t key_cnid, key_start;
            uint8_t fork;
            if (rec_off(node, fs->ext_node, i, &a, &b) != 0)
                continue;
            rec = node + a;
            klen = key_bytes(fs->plus, fs->ext_bigkeys, rec);
            if (a + klen + 8 > b)
                continue;
            if (fs->plus) {
                fork = rec[2];
                key_cnid = fm_be32(rec + 4);
                key_start = fm_be32(rec + 8);
            } else {
                fork = rec[1];
                key_cnid = fm_be32(rec + 2);
                key_start = fm_be16(rec + 6);
            }
            if (key_cnid != cnid)
                continue;
            if (rsrc ? fork != 0xff : fork != 0)
                continue;
            if (key_start < start_block)
                continue;
            {
                int added = 0;
                if (fs->plus)
                    parse_plus_exts(rec + klen, nd->ext + nd->n_ext, &added);
                else
                    parse_hfs_exts(rec + ((klen + 1) & ~1u), nd->ext + nd->n_ext, &added);
                if (nd->n_ext + added > HFS_MAX_EXT)
                    added = HFS_MAX_EXT - nd->n_ext;
                nd->n_ext += added;
            }
        }
        cur = fm_be32(node);
    }
    free(node);
    return 0;
}

static int parse_cat_rec(hfs_fs *fs, const uint8_t *rec, unsigned klen, unsigned reclen, hfs_node *nd)
{
    const uint8_t *data;
    unsigned dlen;
    memset(nd, 0, sizeof *nd);
    if (fs->plus) {
        unsigned nlen;
        if (klen < 8 || reclen < klen + 2)
            return -1;
        nd->parent = fm_be32(rec + 2);
        nlen = fm_be16(rec + 6);
        if (8u + nlen * 2u > klen)
            nlen = (klen - 8u) / 2u;
        utf16be_to_utf8(rec + 8, nlen, nd->name, sizeof nd->name);
        data = rec + klen;
        dlen = reclen - klen;
        if (dlen < 2)
            return -1;
        if (fm_be16(data) == 1) {
            if (dlen < 88)
                return -1;
            nd->dir = 1;
            nd->cnid = fm_be32(data + 8);
            nd->mode = S_IFDIR | (fm_be16(data + 42) & 07777);
            if (!(nd->mode & 07777))
                nd->mode = S_IFDIR | 0755;
            nd->uid = fm_be32(data + 32);
            nd->gid = fm_be32(data + 36);
            nd->nlink = 2;
            nd->mtime = hfs_time(fm_be32(data + 16));
            return nd->name[0] ? 0 : -1;
        }
        if (fm_be16(data) == 2) {
            if (dlen < 168)
                return -1;
            nd->dir = 0;
            nd->cnid = fm_be32(data + 8);
            nd->mode = S_IFREG | (fm_be16(data + 42) & 07777);
            if (!(nd->mode & 07777))
                nd->mode = S_IFREG | 0644;
            if ((fm_be16(data + 42) & 0170000) == 0120000)
                nd->mode = S_IFLNK | 0777;
            nd->uid = fm_be32(data + 32);
            nd->gid = fm_be32(data + 36);
            nd->nlink = 1;
            nd->mtime = hfs_time(fm_be32(data + 16));
            nd->size = fm_be64(data + 88);
            parse_plus_exts(data + 104, nd->ext, &nd->n_ext);
            if (nd->n_ext == 8)
                load_overflow(fs, nd->cnid, 0, nd->ext[7].start + nd->ext[7].count, nd);
            return nd->name[0] ? 0 : -1;
        }
        return -1;
    }
    if (klen < 8 || reclen < klen)
        return -1;
    nd->parent = fm_be32(rec + 2);
    {
        unsigned nlen = rec[6];
        if (nlen > 31)
            nlen = 31;
        if (7u + nlen > klen)
            nlen = klen > 7 ? klen - 7 : 0;
        memcpy(nd->name, rec + 7, nlen);
        nd->name[nlen] = '\0';
    }
    data = rec + ((klen + 1) & ~1u);
    if (data < rec + klen)
        data = rec + klen;
    dlen = reclen - (unsigned)(data - rec);
    if (dlen < 1)
        return -1;
    if (data[0] == 1) {
        if (dlen < 16)
            return -1;
        nd->dir = 1;
        nd->cnid = fm_be32(data + 6);
        nd->mode = S_IFDIR | 0755;
        nd->nlink = 2;
        nd->mtime = hfs_time(fm_be32(data + 16));
        return nd->name[0] ? 0 : -1;
    }
    if (data[0] == 2) {
        if (dlen < 102)
            return -1;
        nd->dir = 0;
        nd->cnid = fm_be32(data + 20);
        nd->mode = S_IFREG | 0644;
        nd->nlink = 1;
        nd->size = fm_be32(data + 26);
        nd->mtime = hfs_time(fm_be32(data + 48));
        parse_hfs_exts(data + 74, nd->ext, &nd->n_ext);
        if (nd->n_ext == 3)
            load_overflow(fs, nd->cnid, 0, nd->ext[2].start + nd->ext[2].count, nd);
        return nd->name[0] ? 0 : -1;
    }
    return -1;
}

static int walk_catalog(hfs_fs *fs, int (*cb)(void *, const hfs_node *), void *ctx)
{
    uint8_t *node;
    uint32_t cur;
    unsigned hops = 0;
    if (!fs->cat_node)
        return -1;
    node = malloc(fs->cat_node);
    if (!node)
        return -1;
    cur = fs->cat_head ? fs->cat_head : fs->cat_root;
    while (cur && hops++ < 65536) {
        uint16_t nrec, i;
        if (read_node(fs, 1, cur, node, fs->cat_node) != 0) {
            free(node);
            return -1;
        }
        if (node[8] != 0xff)
            break;
        nrec = fm_be16(node + 10);
        if (nrec > 512)
            nrec = 512;
        for (i = 0; i < nrec; i++) {
            uint16_t a, b;
            unsigned klen;
            hfs_node nd;
            if (rec_off(node, fs->cat_node, i, &a, &b) != 0)
                continue;
            klen = key_bytes(fs->plus, fs->cat_bigkeys, node + a);
            if (klen < 6 || a + klen > b)
                continue;
            if (parse_cat_rec(fs, node + a, klen, b - a, &nd) != 0)
                continue;
            if (cb(ctx, &nd) != 0) {
                free(node);
                return 0;
            }
        }
        cur = fm_be32(node);
    }
    free(node);
    return 0;
}

typedef struct find_ctx {
    uint32_t parent;
    const char *name;
    hfs_node *out;
    int found;
} find_ctx;

static int find_cb(void *ctx, const hfs_node *nd)
{
    find_ctx *f = ctx;
    if (nd->parent == f->parent && strcmp(nd->name, f->name) == 0) {
        *f->out = *nd;
        f->found = 1;
        return 1;
    }
    return 0;
}

typedef struct root_ctx {
    hfs_node *out;
    int found;
} root_ctx;

static int root_cb(void *ctx, const hfs_node *nd)
{
    root_ctx *r = ctx;
    if (nd->cnid == HFS_ROOT && nd->dir) {
        *r->out = *nd;
        r->found = 1;
        return 1;
    }
    return 0;
}

static int lookup_root(hfs_fs *fs, hfs_node *out)
{
    root_ctx r;
    memset(out, 0, sizeof *out);
    r.out = out;
    r.found = 0;
    if (walk_catalog(fs, root_cb, &r) != 0)
        return -1;
    if (r.found)
        return 0;
    out->cnid = HFS_ROOT;
    out->dir = 1;
    out->mode = S_IFDIR | 0755;
    out->nlink = 2;
    snprintf(out->name, sizeof out->name, "/");
    return 0;
}

static int lookup_child(hfs_fs *fs, uint32_t parent, const char *name, hfs_node *out)
{
    find_ctx f;
    f.parent = parent;
    f.name = name;
    f.out = out;
    f.found = 0;
    if (walk_catalog(fs, find_cb, &f) != 0)
        return -1;
    return f.found ? 0 : -1;
}

static int lookup_path(hfs_fs *fs, const char *path, hfs_node *out)
{
    char tmp[4096];
    char *save = NULL;
    char *tok;
    hfs_node cur;
    if (lookup_root(fs, &cur) != 0)
        return -1;
    if (!path || !path[0] || strcmp(path, "/") == 0) {
        *out = cur;
        return 0;
    }
    snprintf(tmp, sizeof tmp, "%s", path);
    tok = strtok_r(tmp, "/", &save);
    while (tok) {
        if (strcmp(tok, ".") == 0) {
            tok = strtok_r(NULL, "/", &save);
            continue;
        }
        if (!cur.dir)
            return -1;
        if (lookup_child(fs, cur.cnid, tok, &cur) != 0)
            return -1;
        tok = strtok_r(NULL, "/", &save);
    }
    *out = cur;
    return 0;
}

static int read_file_bytes(hfs_fs *fs, const hfs_node *nd, uint64_t off, void *buf, size_t n, size_t *got)
{
    size_t want = n;
    *got = 0;
    if (off >= nd->size)
        return 0;
    if (off + want > nd->size)
        want = (size_t)(nd->size - off);
    if (!want)
        return 0;
    if (read_fork(fs, nd->ext, nd->n_ext, off, buf, want) != 0)
        return -1;
    *got = want;
    return 0;
}

static int load_btree(hfs_fs *fs, int catalog, const hfs_ext *ext, int n_ext)
{
    uint8_t hdr[512];
    uint32_t nsize;
    uint8_t *node;
    if (n_ext <= 0)
        return -1;
    if (read_fork(fs, ext, n_ext, 0, hdr, sizeof hdr) != 0)
        return -1;
    nsize = fs->plus ? 4096 : 512;
    node = malloc(HFS_NODE_MAX);
    if (!node)
        return -1;
    if (read_fork(fs, ext, n_ext, 0, node, nsize) != 0) {
        free(node);
        return -1;
    }
    if (node[8] != 1) {
        free(node);
        return -1;
    }
    {
        uint16_t a, b;
        const uint8_t *h;
        if (rec_off(node, nsize, 0, &a, &b) != 0 || b - a < 32) {
            /* node size may not be 512/4096; try header node size later */
        } else {
            h = node + a;
            nsize = fm_be16(h + 18);
        }
    }
    free(node);
    if (nsize < 512 || nsize > HFS_NODE_MAX || (nsize & (nsize - 1)))
        return -1;
    node = malloc(nsize);
    if (!node)
        return -1;
    if (read_fork(fs, ext, n_ext, 0, node, nsize) != 0 || node[8] != 1) {
        free(node);
        return -1;
    }
    {
        uint16_t a, b;
        const uint8_t *h;
        uint32_t attr;
        if (rec_off(node, nsize, 0, &a, &b) != 0 || b - a < 32) {
            free(node);
            return -1;
        }
        h = node + a;
        if (catalog) {
            fs->cat_node = nsize;
            fs->cat_root = fm_be32(h + 2);
            fs->cat_head = fm_be32(h + 10);
            attr = fm_be32(h + 32);
            fs->cat_bigkeys = (attr & 2) != 0 || fs->plus;
            memcpy(fs->cat_ext, ext, (size_t)n_ext * sizeof *ext);
            fs->n_cat_ext = n_ext;
        } else {
            fs->ext_node = nsize;
            fs->ext_root = fm_be32(h + 2);
            fs->ext_head = fm_be32(h + 10);
            attr = fm_be32(h + 32);
            fs->ext_bigkeys = (attr & 2) != 0 || fs->plus;
            memcpy(fs->ext_ext, ext, (size_t)n_ext * sizeof *ext);
            fs->n_ext_ext = n_ext;
        }
    }
    free(node);
    return 0;
}

static int open_plus(hfs_fs *fs, uint64_t off)
{
    uint8_t vh[512];
    hfs_ext ext[HFS_MAX_EXT];
    int n = 0;
    if (pread_full(fs->fd, vh, sizeof vh, (off_t)(off + 1024)) != 0)
        return -1;
    if (!((vh[0] == 'H' && (vh[1] == '+' || vh[1] == 'X'))))
        return -1;
    fs->plus = 1;
    fs->vol_off = off;
    fs->bsize = fm_be32(vh + 40);
    if (fs->bsize < 512 || fs->bsize > (1u << 20) || (fs->bsize & (fs->bsize - 1)))
        return -1;
    parse_plus_exts(vh + 144, ext, &n); /* unused: alloc file at 112 */
    parse_plus_exts(vh + 192 + 16, ext, &n);
    if (load_btree(fs, 0, ext, n) != 0)
        return -1;
    parse_plus_exts(vh + 272 + 16, ext, &n);
    if (load_btree(fs, 1, ext, n) != 0)
        return -1;
    if (fs->n_ext_ext == 8) {
        hfs_node nd;
        memset(&nd, 0, sizeof nd);
        nd.cnid = 3;
        nd.n_ext = fs->n_ext_ext;
        memcpy(nd.ext, fs->ext_ext, (size_t)nd.n_ext * sizeof nd.ext[0]);
        load_overflow(fs, 3, 0, nd.ext[7].start + nd.ext[7].count, &nd);
        memcpy(fs->ext_ext, nd.ext, (size_t)nd.n_ext * sizeof nd.ext[0]);
        fs->n_ext_ext = nd.n_ext;
    }
    if (fs->n_cat_ext == 8) {
        hfs_node nd;
        memset(&nd, 0, sizeof nd);
        nd.cnid = 4;
        nd.n_ext = fs->n_cat_ext;
        memcpy(nd.ext, fs->cat_ext, (size_t)nd.n_ext * sizeof nd.ext[0]);
        load_overflow(fs, 4, 0, nd.ext[7].start + nd.ext[7].count, &nd);
        memcpy(fs->cat_ext, nd.ext, (size_t)nd.n_ext * sizeof nd.ext[0]);
        fs->n_cat_ext = nd.n_ext;
    }
    return 0;
}

static int open_hfs(hfs_fs *fs, uint64_t off)
{
    uint8_t mdb[512];
    hfs_ext ext[HFS_MAX_EXT];
    int n = 0;
    uint16_t sig;
    if (pread_full(fs->fd, mdb, sizeof mdb, (off_t)(off + 1024)) != 0)
        return -1;
    sig = fm_be16(mdb);
    if (sig == 0x482b || sig == 0x4858)
        return open_plus(fs, off);
    if (sig != 0x4244)
        return -1;
    if (fm_be16(mdb + 0x7c) == 0x482b || fm_be16(mdb + 0x7c) == 0x4858) {
        uint16_t alblst = fm_be16(mdb + 0x1c);
        uint32_t alblksz = fm_be32(mdb + 0x14);
        uint16_t start = fm_be16(mdb + 0x7e);
        uint64_t embed = off + (uint64_t)alblst * 512u + (uint64_t)start * alblksz;
        return open_plus(fs, embed);
    }
    fs->plus = 0;
    fs->vol_off = off;
    fs->alblksz = fm_be32(mdb + 20);
    fs->alblst = fm_be16(mdb + 28);
    fs->bsize = fs->alblksz;
    if (fs->bsize < 512 || fs->bsize > (1u << 20))
        return -1;
    parse_hfs_exts(mdb + 134, ext, &n);
    /* classic extents live at allocation-block addresses; convert by using
       allocation block size and adding the allocation area later in map */
    fs->vol_off = off + (uint64_t)fs->alblst * 512u;
    if (load_btree(fs, 0, ext, n) != 0)
        return -1;
    parse_hfs_exts(mdb + 150, ext, &n);
    if (load_btree(fs, 1, ext, n) != 0)
        return -1;
    return 0;
}

static void *hfs_open_dev(const char *dev, char *err, size_t errlen)
{
    hfs_fs *fs = calloc(1, sizeof *fs);
    if (!fs) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    fs->fd = open(dev, O_RDONLY | O_CLOEXEC);
    if (fs->fd < 0) {
        snprintf(err, errlen, "cannot open %s", dev);
        free(fs);
        return NULL;
    }
    if (open_hfs(fs, 0) != 0 && open_plus(fs, 0) != 0) {
        snprintf(err, errlen, "hfs filesystem cannot be read");
        close(fs->fd);
        free(fs);
        return NULL;
    }
    return fs;
}

static void hfs_close_dev(void *priv)
{
    hfs_fs *fs = priv;
    int i;
    if (!fs)
        return;
    for (i = 0; i < fs->nopen; i++)
        free(fs->open[i]);
    if (fs->fd >= 0)
        close(fs->fd);
    free(fs);
}

static int hfs_getattr_dev(void *priv, const char *path, struct stat *st)
{
    hfs_node nd;
    if (lookup_path(priv, path, &nd) != 0)
        return -ENOENT;
    memset(st, 0, sizeof *st);
    st->st_mode = nd.mode;
    st->st_nlink = nd.nlink ? nd.nlink : 1;
    st->st_uid = nd.uid;
    st->st_gid = nd.gid;
    st->st_size = nd.dir ? 0 : (off_t)nd.size;
    st->st_ino = nd.cnid;
    st->st_blksize = (blksize_t)((hfs_fs *)priv)->bsize;
    st->st_mtime = nd.mtime;
    st->st_ctime = nd.mtime;
    st->st_atime = nd.mtime;
    return 0;
}

typedef struct list_ctx {
    uint32_t parent;
    int (*cb)(void *, const char *);
    void *user;
} list_ctx;

static int list_cb(void *ctx, const hfs_node *nd)
{
    list_ctx *l = ctx;
    if (nd->parent != l->parent)
        return 0;
    if (!nd->name[0] || strcmp(nd->name, ".") == 0 || strcmp(nd->name, "..") == 0)
        return 0;
    return l->cb(l->user, nd->name);
}

static int hfs_readdir_dev(void *priv, const char *path, int (*cb)(void *, const char *), void *user)
{
    hfs_node nd;
    list_ctx l;
    if (lookup_path(priv, path, &nd) != 0)
        return -ENOENT;
    if (!nd.dir)
        return -ENOTDIR;
    l.parent = nd.cnid;
    l.cb = cb;
    l.user = user;
    return walk_catalog(priv, list_cb, &l) == 0 ? 0 : -EIO;
}

static int hfs_readlink_dev(void *priv, const char *path, char *buf, size_t buflen)
{
    hfs_node nd;
    size_t got = 0;
    if (!buflen)
        return -EINVAL;
    if (lookup_path(priv, path, &nd) != 0)
        return -ENOENT;
    if (!S_ISLNK(nd.mode))
        return -EINVAL;
    if (read_file_bytes(priv, &nd, 0, buf, buflen - 1, &got) != 0)
        return -EIO;
    buf[got] = '\0';
    return 0;
}

static int hfs_open_file_dev(void *priv, const char *path, uint64_t *fh)
{
    hfs_fs *fs = priv;
    hfs_node nd;
    hfs_file *slot;
    int i;
    if (lookup_path(fs, path, &nd) != 0)
        return -ENOENT;
    if (nd.dir)
        return -EISDIR;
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
    slot->node = nd;
    fs->open[i] = slot;
    *fh = (uint64_t)i + 1;
    return 0;
}

static int hfs_pread_dev(void *priv, uint64_t fh, void *buf, size_t n, off_t off)
{
    hfs_fs *fs = priv;
    size_t got = 0;
    if (fh == 0 || fh > (uint64_t)fs->nopen || !fs->open[fh - 1] || off < 0)
        return -EBADF;
    if (read_file_bytes(fs, &fs->open[fh - 1]->node, (uint64_t)off, buf, n, &got) != 0)
        return -EIO;
    return (int)got;
}

static void hfs_release_dev(void *priv, uint64_t fh)
{
    hfs_fs *fs = priv;
    if (fh == 0 || fh > (uint64_t)fs->nopen)
        return;
    free(fs->open[fh - 1]);
    fs->open[fh - 1] = NULL;
}

static void hfs_meta_dev(void *priv, const char *path, FILE *fp)
{
    hfs_node nd;
    if (lookup_path(priv, path, &nd) != 0)
        return;
    fprintf(fp, ",\"cnid\":%u,\"forks\":%d", nd.cnid, nd.n_ext);
}

static const char *hfs_names[] = {"hfsplus", "hfs", "hfsx", "hfs+", NULL};

const char **fm_hfs_names(void)
{
    return hfs_names;
}
void *fm_hfs_open(const char *dev, char *err, size_t errlen)
{
    return hfs_open_dev(dev, err, errlen);
}
void fm_hfs_close(void *priv)
{
    hfs_close_dev(priv);
}
int fm_hfs_getattr(void *priv, const char *path, struct stat *st)
{
    return hfs_getattr_dev(priv, path, st);
}
int fm_hfs_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user)
{
    return hfs_readdir_dev(priv, path, cb, user);
}
int fm_hfs_readlink(void *priv, const char *path, char *buf, size_t buflen)
{
    return hfs_readlink_dev(priv, path, buf, buflen);
}
int fm_hfs_open_file(void *priv, const char *path, uint64_t *fh)
{
    return hfs_open_file_dev(priv, path, fh);
}
int fm_hfs_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off)
{
    return hfs_pread_dev(priv, fh, buf, n, off);
}
void fm_hfs_release(void *priv, uint64_t fh)
{
    hfs_release_dev(priv, fh);
}
void fm_hfs_meta(void *priv, const char *path, FILE *fp)
{
    hfs_meta_dev(priv, path, fp);
}
