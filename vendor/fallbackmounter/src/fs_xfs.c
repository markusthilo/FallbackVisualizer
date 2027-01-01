#include "internal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define XFS_MAX_EXT 256
#define XFS_NAME 256

typedef struct xfs_ext {
    uint64_t off;
    uint64_t blk;
    uint32_t len;
    int hole;
} xfs_ext;

typedef struct xfs_file {
    uint64_t ino;
    uint64_t size;
} xfs_file;

typedef struct xfs_fs {
    int fd;
    uint32_t blocksize;
    uint32_t agblocks;
    uint16_t inodesize;
    uint64_t root;
    uint8_t blocklog;
    uint8_t agblklog;
    uint8_t inopblog;
    int v5;
    int ftype;
    int nrext64;
    int bigtime;
    int nopen;
    xfs_file *open[32];
} xfs_fs;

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

static int core_size(const xfs_fs *x, const uint8_t *ino)
{
    return ino[4] >= 3 || x->v5 ? 176 : 100;
}

static uint64_t extent_count(const xfs_fs *x, const uint8_t *ino)
{
    if (x->nrext64 || (ino[4] >= 3 && (fm_be64(ino + 120) & 16)))
        return fm_be64(ino + 24);
    return fm_be32(ino + 76);
}

static const uint8_t *data_fork(const xfs_fs *x, const uint8_t *ino, uint32_t *len)
{
    int core = core_size(x, ino);
    uint32_t lit = x->inodesize - (uint32_t)core;
    uint32_t dsize = lit;
    /* di_forkoff counts 8-byte units from the start of the literal area. */
    if (ino[82])
        dsize = (uint32_t)ino[82] << 3;
    if (dsize > lit)
        dsize = lit;
    *len = dsize;
    return ino + core;
}

static void unpack_ext(const uint8_t *p, xfs_ext *e)
{
    uint64_t l0 = fm_be64(p);
    uint64_t l1 = fm_be64(p + 8);
    e->off = (l0 >> 9) & ((1ull << 54) - 1);
    e->blk = ((l0 & 0x1ffull) << 43) | (l1 >> 21);
    e->len = (uint32_t)(l1 & ((1ull << 21) - 1));
    e->hole = (l0 >> 63) ? 1 : 0;
}

static int parse_extents(const xfs_fs *x, const uint8_t *ino, xfs_ext *out, int max)
{
    uint32_t flen = 0;
    const uint8_t *fork = data_fork(x, ino, &flen);
    uint64_t count = extent_count(x, ino);
    uint32_t start = 0;
    int n = 0;
    uint64_t i;
    if (ino[5] == 3) {
        if (flen < 4)
            return -1;
        if (fm_be16(fork) != 0)
            return -1;
        count = fm_be16(fork + 2);
        start = 4;
    } else if (ino[5] != 2) {
        return 0;
    }
    if (count > (uint64_t)max)
        count = (uint64_t)max;
    for (i = 0; i < count; i++) {
        if (start + 16 > flen)
            break;
        unpack_ext(fork + start, &out[n]);
        start += 16;
        n++;
    }
    return n;
}

static int map_block(const xfs_fs *x, const uint8_t *ino, uint64_t fblock, uint64_t *phys, int *hole)
{
    xfs_ext ext[XFS_MAX_EXT];
    int n = parse_extents(x, ino, ext, XFS_MAX_EXT);
    int i;
    *hole = 1;
    *phys = 0;
    if (n < 0)
        return -1;
    for (i = 0; i < n; i++) {
        if (fblock >= ext[i].off && fblock < ext[i].off + ext[i].len) {
            *hole = ext[i].hole;
            *phys = ext[i].blk + (fblock - ext[i].off);
            return 0;
        }
    }
    return 0;
}

static int load_inode(const xfs_fs *x, uint64_t ino, uint8_t *buf)
{
    unsigned shift = (unsigned)x->agblklog + x->inopblog;
    uint64_t agno;
    uint64_t agino;
    uint64_t agbno;
    uint64_t idx;
    off_t off;
    if (shift >= 63)
        return -1;
    agno = ino >> shift;
    agino = ino & ((1ull << shift) - 1);
    agbno = agino >> x->inopblog;
    idx = agino & ((1ull << x->inopblog) - 1);
    off = (off_t)((agno * x->agblocks + agbno) << x->blocklog) + (off_t)(idx * x->inodesize);
    if (pread_full(x->fd, buf, x->inodesize, off) != 0)
        return -1;
    return fm_be16(buf) == 0x494e ? 0 : -1;
}

static void stamp(const xfs_fs *x, const uint8_t *p, time_t *sec, long *nsec)
{
    if (x->bigtime) {
        uint64_t v = fm_be64(p);
        *nsec = (long)(v % 1000000000ull);
        *sec = (time_t)((int64_t)(v / 1000000000ull) - (int64_t)2147483648ll);
    } else {
        *sec = (time_t)fm_be32(p);
        *nsec = (long)fm_be32(p + 4);
    }
}

static int read_inode_bytes(const xfs_fs *x, const uint8_t *ino, uint64_t pos, void *buf, size_t n, size_t *got)
{
    uint8_t *dst = buf;
    uint64_t size = fm_be64(ino + 56);
    size_t done = 0;
    uint32_t flen = 0;
    const uint8_t *fork;
    if (pos >= size) {
        *got = 0;
        return 0;
    }
    if (pos + n > size)
        n = (size_t)(size - pos);
    if (ino[5] == 1) {
        fork = data_fork(x, ino, &flen);
        if (pos > flen)
            return -1;
        if (pos + n > flen)
            n = (size_t)(flen - pos);
        memcpy(dst, fork + pos, n);
        *got = n;
        return 0;
    }
    while (done < n) {
        uint64_t here = pos + done;
        uint64_t fblock = here >> x->blocklog;
        uint32_t boff = (uint32_t)(here & (x->blocksize - 1));
        size_t chunk = x->blocksize - boff;
        uint64_t phys = 0;
        int hole = 1;
        if (chunk > n - done)
            chunk = n - done;
        if (map_block(x, ino, fblock, &phys, &hole) != 0)
            return -1;
        if (hole) {
            memset(dst + done, 0, chunk);
        } else if (pread_full(x->fd, dst + done, chunk, (off_t)((phys << x->blocklog) + boff)) != 0) {
            return -1;
        }
        done += chunk;
    }
    *got = done;
    return 0;
}

static int sf_find(const xfs_fs *x, const uint8_t *ino, const char *name, uint64_t *child)
{
    uint32_t flen = 0;
    const uint8_t *fork = data_fork(x, ino, &flen);
    const uint8_t *p;
    const uint8_t *end;
    int count;
    int eight;
    int i;
    if (flen < 2 || ino[5] != 1)
        return -1;
    count = fork[0];
    eight = fork[1] != 0;
    p = fork + 2 + (eight ? 8 : 4);
    end = fork + flen;
    for (i = 0; i < count && p < end; i++) {
        int nlen = p[0];
        int inosz = eight ? 8 : 4;
        int fsz = x->ftype ? 1 : 0;
        char ent[XFS_NAME];
        if (nlen <= 0 || nlen >= XFS_NAME || p + 3 + nlen + fsz + inosz > end)
            return -1;
        memcpy(ent, p + 3, (size_t)nlen);
        ent[nlen] = '\0';
        p += 3 + nlen + fsz;
        if (strcmp(ent, name) == 0) {
            *child = eight ? fm_be64(p) : fm_be32(p);
            return 0;
        }
        p += inosz;
    }
    return -1;
}

static int block_find(const xfs_fs *x, const uint8_t *raw, const char *name, uint64_t *child)
{
    uint64_t size = fm_be64(raw + 56);
    uint8_t *data;
    size_t got = 0;
    size_t off = 0;
    if (size == 0 || size > (16u << 20))
        return -1;
    data = malloc((size_t)size);
    if (!data)
        return -1;
    if (read_inode_bytes(x, raw, 0, data, (size_t)size, &got) != 0) {
        free(data);
        return -1;
    }
    while (off + 10 < got) {
        uint32_t magic;
        size_t bsize = x->blocksize;
        size_t end;
        size_t pos;
        if (off + bsize > got)
            bsize = got - off;
        magic = fm_be32(data + off);
        if (magic == 0x58444433u || magic == 0x58444233u)
            pos = 64;
        else if (magic == 0x58443244u || magic == 0x58443242u)
            pos = 16;
        else {
            free(data);
            return -1;
        }
        end = off + bsize;
        while (pos + 10 < end) {
            uint16_t nlen;
            int fsz = x->ftype ? 1 : 0;
            size_t entsz;
            char ent[XFS_NAME];
            if (fm_be16(data + off + pos) == 0xffff) {
                uint16_t skip = fm_be16(data + off + pos + 2);
                if (skip < 4)
                    break;
                pos += skip;
                continue;
            }
            nlen = data[off + pos + 8];
            entsz = (9u + nlen + (unsigned)fsz + 2u + 7u) & ~7u;
            if (nlen == 0 || nlen >= XFS_NAME || pos + entsz > bsize)
                break;
            memcpy(ent, data + off + pos + 9, nlen);
            ent[nlen] = '\0';
            if (strcmp(ent, name) == 0) {
                *child = fm_be64(data + off + pos);
                free(data);
                return 0;
            }
            pos += entsz;
        }
        off += x->blocksize;
    }
    free(data);
    return -1;
}

static int dir_find(const xfs_fs *x, const uint8_t *ino, const char *name, uint64_t *child)
{
    if (!S_ISDIR(fm_be16(ino + 2)))
        return -1;
    if (ino[5] == 1)
        return sf_find(x, ino, name, child);
    return block_find(x, ino, name, child);
}

static int lookup(const xfs_fs *x, const char *path, uint8_t *ino, uint64_t *nr)
{
    uint64_t cur = x->root;
    const char *p = path ? path : "";
    if (load_inode(x, cur, ino) != 0)
        return -1;
    while (*p == '/')
        p++;
    while (*p) {
        char name[XFS_NAME];
        size_t n = 0;
        uint64_t child = 0;
        while (p[n] && p[n] != '/' && n + 1 < sizeof name) {
            name[n] = p[n];
            n++;
        }
        name[n] = '\0';
        p += n;
        while (*p == '/')
            p++;
        if (n == 0)
            continue;
        if (dir_find(x, ino, name, &child) != 0 || load_inode(x, child, ino) != 0)
            return -1;
        cur = child;
    }
    if (nr)
        *nr = cur;
    return 0;
}

static void fill_stat(const xfs_fs *x, const uint8_t *ino, struct stat *st)
{
    memset(st, 0, sizeof *st);
    st->st_mode = fm_be16(ino + 2);
    st->st_nlink = fm_be32(ino + 16);
    if (st->st_nlink == 0)
        st->st_nlink = 1;
    st->st_uid = fm_be32(ino + 8);
    st->st_gid = fm_be32(ino + 12);
    st->st_size = (off_t)fm_be64(ino + 56);
    st->st_ino = ino[4] >= 3 ? fm_be64(ino + 152) : 1;
    st->st_blksize = (blksize_t)x->blocksize;
    st->st_blocks = (blkcnt_t)(fm_be64(ino + 64) * (x->blocksize / 512));
    stamp(x, ino + 32, &st->st_atime, &st->st_atim.tv_nsec);
    stamp(x, ino + 40, &st->st_mtime, &st->st_mtim.tv_nsec);
    stamp(x, ino + 48, &st->st_ctime, &st->st_ctim.tv_nsec);
    if (S_ISCHR(st->st_mode) || S_ISBLK(st->st_mode)) {
        uint32_t flen = 0;
        const uint8_t *fork = data_fork(x, ino, &flen);
        if (flen >= 4)
            st->st_rdev = fm_be32(fork);
    }
}

static int xfs_getattr(void *priv, const char *path, struct stat *st)
{
    uint8_t *ino = malloc(((xfs_fs *)priv)->inodesize);
    int rc;
    if (!ino)
        return -ENOMEM;
    rc = lookup(priv, path, ino, NULL);
    if (rc == 0)
        fill_stat(priv, ino, st);
    free(ino);
    return rc == 0 ? 0 : -ENOENT;
}

static int sf_readdir(const xfs_fs *x, const uint8_t *ino, int (*cb)(void *, const char *), void *user)
{
    uint32_t flen = 0;
    const uint8_t *fork = data_fork(x, ino, &flen);
    const uint8_t *p;
    const uint8_t *end;
    int count;
    int eight;
    int i;
    if (flen < 2)
        return 0;
    count = fork[0];
    eight = fork[1] != 0;
    p = fork + 2 + (eight ? 8 : 4);
    end = fork + flen;
    for (i = 0; i < count && p < end; i++) {
        int nlen = p[0];
        int inosz = eight ? 8 : 4;
        int fsz = x->ftype ? 1 : 0;
        char ent[XFS_NAME];
        if (nlen <= 0 || nlen >= XFS_NAME || p + 3 + nlen + fsz + inosz > end)
            return -EIO;
        memcpy(ent, p + 3, (size_t)nlen);
        ent[nlen] = '\0';
        if (strcmp(ent, ".") != 0 && strcmp(ent, "..") != 0 && cb(user, ent) != 0)
            return 0;
        p += 3 + nlen + fsz + inosz;
    }
    return 0;
}

static int block_readdir(const xfs_fs *x, const uint8_t *raw, int (*cb)(void *, const char *), void *user)
{
    uint64_t size = fm_be64(raw + 56);
    uint8_t *data;
    size_t got = 0;
    size_t off = 0;
    if (size == 0)
        return 0;
    if (size > (16u << 20))
        return -EIO;
    data = malloc((size_t)size);
    if (!data)
        return -ENOMEM;
    if (read_inode_bytes(x, raw, 0, data, (size_t)size, &got) != 0) {
        free(data);
        return -EIO;
    }
    while (off + 10 < got) {
        uint32_t magic = fm_be32(data + off);
        size_t bsize = x->blocksize;
        size_t pos;
        if (off + bsize > got)
            bsize = got - off;
        if (magic == 0x58444433u || magic == 0x58444233u)
            pos = 64;
        else if (magic == 0x58443244u || magic == 0x58443242u)
            pos = 16;
        else
            break;
        while (pos + 10 < bsize) {
            uint16_t nlen;
            int fsz = x->ftype ? 1 : 0;
            size_t entsz;
            char ent[XFS_NAME];
            if (fm_be16(data + off + pos) == 0xffff) {
                uint16_t skip = fm_be16(data + off + pos + 2);
                if (skip < 4)
                    break;
                pos += skip;
                continue;
            }
            nlen = data[off + pos + 8];
            entsz = (9u + nlen + (unsigned)fsz + 2u + 7u) & ~7u;
            if (nlen == 0 || nlen >= XFS_NAME || pos + entsz > bsize)
                break;
            memcpy(ent, data + off + pos + 9, nlen);
            ent[nlen] = '\0';
            if (strcmp(ent, ".") != 0 && strcmp(ent, "..") != 0 && cb(user, ent) != 0) {
                free(data);
                return 0;
            }
            pos += entsz;
        }
        off += x->blocksize;
    }
    free(data);
    return 0;
}

static int xfs_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user)
{
    xfs_fs *x = priv;
    uint8_t *ino = malloc(x->inodesize);
    int rc;
    if (!ino)
        return -ENOMEM;
    if (lookup(x, path, ino, NULL) != 0) {
        free(ino);
        return -ENOENT;
    }
    if (!S_ISDIR(fm_be16(ino + 2))) {
        free(ino);
        return -ENOTDIR;
    }
    rc = ino[5] == 1 ? sf_readdir(x, ino, cb, user) : block_readdir(x, ino, cb, user);
    free(ino);
    return rc;
}

static int xfs_readlink(void *priv, const char *path, char *buf, size_t buflen)
{
    xfs_fs *x = priv;
    uint8_t *ino = malloc(x->inodesize);
    size_t got = 0;
    if (!ino || buflen == 0)
        return -ENOMEM;
    if (lookup(x, path, ino, NULL) != 0) {
        free(ino);
        return -ENOENT;
    }
    if (!S_ISLNK(fm_be16(ino + 2))) {
        free(ino);
        return -EINVAL;
    }
    if (read_inode_bytes(x, ino, 0, buf, buflen - 1, &got) != 0) {
        free(ino);
        return -EIO;
    }
    buf[got] = '\0';
    free(ino);
    return 0;
}

static int xfs_open_file(void *priv, const char *path, uint64_t *fh)
{
    xfs_fs *x = priv;
    uint8_t *ino = malloc(x->inodesize);
    xfs_file *slot;
    int i;
    if (!ino)
        return -ENOMEM;
    uint64_t nr = 0;
    if (lookup(x, path, ino, &nr) != 0) {
        free(ino);
        return -ENOENT;
    }
    if (S_ISDIR(fm_be16(ino + 2))) {
        free(ino);
        return -EISDIR;
    }
    for (i = 0; i < x->nopen; i++) {
        if (!x->open[i])
            break;
    }
    if (i == x->nopen) {
        if (x->nopen >= (int)(sizeof x->open / sizeof x->open[0])) {
            free(ino);
            return -EMFILE;
        }
        x->nopen++;
    }
    slot = calloc(1, sizeof *slot);
    if (!slot) {
        free(ino);
        return -ENOMEM;
    }
    slot->ino = nr;
    slot->size = fm_be64(ino + 56);
    x->open[i] = slot;
    *fh = (uint64_t)i + 1;
    free(ino);
    return 0;
}

static int xfs_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off)
{
    xfs_fs *x = priv;
    xfs_file *slot;
    uint8_t *ino;
    size_t got = 0;
    if (fh == 0 || fh > (uint64_t)x->nopen || !x->open[fh - 1] || off < 0)
        return -EBADF;
    slot = x->open[fh - 1];
    ino = malloc(x->inodesize);
    if (!ino)
        return -ENOMEM;
    if (load_inode(x, slot->ino, ino) != 0 || read_inode_bytes(x, ino, (uint64_t)off, buf, n, &got) != 0) {
        free(ino);
        return -EIO;
    }
    free(ino);
    return (int)got;
}

static void xfs_release(void *priv, uint64_t fh)
{
    xfs_fs *x = priv;
    if (fh == 0 || fh > (uint64_t)x->nopen)
        return;
    free(x->open[fh - 1]);
    x->open[fh - 1] = NULL;
}

static void xfs_meta(void *priv, const char *path, FILE *fp)
{
    xfs_fs *x = priv;
    uint8_t *ino = malloc(x->inodesize);
    time_t sec = 0;
    long nsec = 0;
    if (!ino || lookup(x, path, ino, NULL) != 0) {
        free(ino);
        return;
    }
    if (ino[4] >= 3)
        stamp(x, ino + 144, &sec, &nsec);
    fprintf(fp, ",\"generation\":%u,\"flags\":\"0x%x\",\"flags2\":\"0x%llx\",\"crtime\":%lld,\"crtime_nsec\":%ld",
            fm_be32(ino + 92), fm_be16(ino + 90), (unsigned long long)(ino[4] >= 3 ? fm_be64(ino + 120) : 0),
            (long long)sec, nsec);
    free(ino);
}

static void *xfs_open(const char *dev, char *err, size_t errlen)
{
    uint8_t sb[512];
    xfs_fs *x;
    int fd = open(dev, O_RDONLY);
    unsigned ver;
    if (fd < 0) {
        snprintf(err, errlen, "cannot open %s", dev);
        return NULL;
    }
    if (pread_full(fd, sb, sizeof sb, 0) != 0 || fm_be32(sb) != 0x58465342u) {
        close(fd);
        snprintf(err, errlen, "xfs superblock was not found");
        return NULL;
    }
    ver = fm_be16(sb + 100) & 0xf;
    if (ver < 4 || ver > 5 || sb[120] == 0 || sb[120] > 16) {
        close(fd);
        snprintf(err, errlen, "xfs filesystem cannot be read");
        return NULL;
    }
    x = calloc(1, sizeof *x);
    if (!x) {
        close(fd);
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    x->fd = fd;
    x->blocksize = fm_be32(sb + 4);
    x->agblocks = fm_be32(sb + 84);
    x->root = fm_be64(sb + 56);
    x->inodesize = fm_be16(sb + 104);
    x->blocklog = sb[120];
    x->inopblog = sb[123];
    x->agblklog = sb[124];
    x->v5 = ver == 5;
    if (x->v5) {
        uint32_t incompat = fm_be32(sb + 216);
        x->ftype = (incompat & 1u) != 0;
        x->bigtime = (incompat & 8u) != 0;
        x->nrext64 = (incompat & 32u) != 0;
    }
    if (x->blocksize != (1u << x->blocklog) || x->inodesize < 128 || x->inodesize > 2048 || x->inopblog > 8 ||
        x->agblklog > 32 || x->agblocks == 0) {
        close(fd);
        free(x);
        snprintf(err, errlen, "xfs filesystem cannot be read");
        return NULL;
    }
    return x;
}

static void xfs_close(void *priv)
{
    xfs_fs *x = priv;
    int i;
    if (!x)
        return;
    for (i = 0; i < x->nopen; i++)
        free(x->open[i]);
    if (x->fd >= 0)
        close(x->fd);
    free(x);
}

static const char *xfs_names[] = {"xfs", NULL};

const char **fm_xfs_names(void)
{
    return xfs_names;
}
void *fm_xfs_open(const char *dev, char *err, size_t errlen)
{
    return xfs_open(dev, err, errlen);
}
void fm_xfs_close(void *priv)
{
    xfs_close(priv);
}
int fm_xfs_getattr(void *priv, const char *path, struct stat *st)
{
    return xfs_getattr(priv, path, st);
}
int fm_xfs_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user)
{
    return xfs_readdir(priv, path, cb, user);
}
int fm_xfs_readlink(void *priv, const char *path, char *buf, size_t buflen)
{
    return xfs_readlink(priv, path, buf, buflen);
}
int fm_xfs_open_file(void *priv, const char *path, uint64_t *fh)
{
    return xfs_open_file(priv, path, fh);
}
int fm_xfs_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off)
{
    return xfs_pread(priv, fh, buf, n, off);
}
void fm_xfs_release(void *priv, uint64_t fh)
{
    xfs_release(priv, fh);
}
void fm_xfs_meta(void *priv, const char *path, FILE *fp)
{
    xfs_meta(priv, path, fp);
}
