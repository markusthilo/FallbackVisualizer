#include "internal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define F2_BLK 4096
#define F2_NAME 256
#define F2_INLINE 364
#define F2_ADDR 360
#define F2_NAT_PER 455
#define F2_DIR_MAX 214

typedef struct f2_nat {
    uint32_t nid;
    uint32_t blk;
} f2_nat;

typedef struct f2_file {
    uint32_t nid;
    uint64_t size;
} f2_file;

typedef struct f2_fs {
    int fd;
    uint32_t bps;
    uint32_t cp;
    uint32_t nat;
    uint32_t root;
    uint8_t nat_bitmap[256];
    uint32_t nat_bitmap_bytes;
    int compact;
    int njournal;
    f2_nat journal[64];
    int nopen;
    f2_file *open[32];
} f2_fs;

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

static int read_blk(const f2_fs *f, uint32_t blk, uint8_t *buf)
{
    if (blk == 0 || blk == 0xffffffffu)
        return -1;
    return pread_full(f->fd, buf, F2_BLK, (off_t)blk * F2_BLK);
}

static int bit_set(const uint8_t *bm, uint32_t bit)
{
    return (bm[bit / 8] >> (bit % 8)) & 1;
}

static uint32_t extra_bytes(const uint8_t *ino)
{
    uint32_t extra;
    if (!(ino[3] & 0x20))
        return 0;
    extra = fm_le16(ino + F2_ADDR);
    if (extra > F2_BLK - F2_ADDR - 4)
        return 0;
    return extra;
}

static uint32_t xattr_addrs(const uint8_t *ino)
{
    if (ino[3] & 0x20 && extra_bytes(ino) >= 4)
        return fm_le16(ino + F2_ADDR + 2);
    if (ino[3] & 0x05)
        return 50;
    return 0;
}

static uint32_t *addr_ptr(const uint8_t *ino, uint32_t index)
{
    uint32_t off = F2_ADDR + extra_bytes(ino) + (xattr_addrs(ino) + index) * 4;
    if (off + 4 > F2_BLK)
        return NULL;
    return (uint32_t *)(uintptr_t)(ino + off);
}

static uint32_t data_addr(const uint8_t *ino, uint32_t index)
{
    uint32_t *p = addr_ptr(ino, index);
    uint32_t addr;
    if (!p)
        return 0;
    addr = fm_le32((const uint8_t *)p);
    if (addr == 0 || addr == 0xffffffffu)
        return 0;
    return addr;
}

static int load_nat_journal(f2_fs *f, const uint8_t *sum)
{
    uint32_t n = fm_le16(sum);
    uint32_t i;
    if (n > 64)
        n = 64;
    f->njournal = 0;
    for (i = 0; i < n; i++) {
        const uint8_t *e = sum + 2 + i * 13;
        uint32_t blk = fm_le32(e + 9);
        if (2 + (i + 1) * 13 > F2_BLK)
            break;
        if (blk == 0 || blk == 0xffffffffu)
            continue;
        f->journal[f->njournal].nid = fm_le32(e);
        f->journal[f->njournal].blk = blk;
        f->njournal++;
    }
    return f->njournal ? 0 : -1;
}

static int node_block(const f2_fs *f, uint32_t nid, uint32_t *blk)
{
    uint32_t off;
    uint32_t ent;
    uint32_t addr;
    uint8_t raw[9];
    int i;
    for (i = 0; i < f->njournal; i++) {
        if (f->journal[i].nid == nid) {
            *blk = f->journal[i].blk;
            return 0;
        }
    }
    off = nid / F2_NAT_PER;
    ent = nid % F2_NAT_PER;
    addr = f->nat + (off << 1) - (off & (f->bps - 1));
    if (f->nat_bitmap_bytes && off / 8 < f->nat_bitmap_bytes && bit_set(f->nat_bitmap, off))
        addr += f->bps;
    if (pread_full(f->fd, raw, sizeof raw, (off_t)addr * F2_BLK + (off_t)ent * 9) != 0)
        return -1;
    *blk = fm_le32(raw + 5);
    return (*blk == 0 || *blk == 0xffffffffu) ? -1 : 0;
}

static int load_node(const f2_fs *f, uint32_t nid, uint8_t *buf)
{
    uint32_t blk = 0;
    if (node_block(f, nid, &blk) != 0)
        return -1;
    return read_blk(f, blk, buf);
}

static int dir_slots(int inline_dir, const uint8_t *ino, int *max, int *bitmap, int *reserved, const uint8_t **base)
{
    if (inline_dir) {
        uint32_t extra = extra_bytes(ino);
        uint32_t xattr = xattr_addrs(ino);
        uint32_t used;
        uint32_t bytes;
        int entries;
        if (xattr > 922u || extra / 4u > 922u - xattr)
            return -1;
        used = xattr + extra / 4u + 1u;
        if (used > 923u)
            return -1;
        bytes = 4u * (923u - used);
        if (bytes < 40)
            return -1;
        entries = (int)((bytes * 8u) / ((11u + 8u) * 8u + 1u));
        *max = entries;
        *bitmap = (entries + 7) / 8;
        *reserved = (int)bytes - ((11 + 8) * entries + *bitmap);
        if ((uint64_t)F2_INLINE + extra + bytes > F2_BLK)
            return -1;
        *base = ino + F2_INLINE + extra;
        return 0;
    }
    *max = F2_DIR_MAX;
    *bitmap = (F2_DIR_MAX + 7) / 8;
    *reserved = 3;
    *base = NULL;
    return 0;
}

static int dir_find_block(const uint8_t *base, int max, int bitmap, int reserved, const char *name, uint32_t *nid)
{
    const uint8_t *ents = base + bitmap + reserved;
    const uint8_t *names = ents + (size_t)max * 11;
    int i;
    for (i = 0; i < max; i++) {
        unsigned nlen;
        char ent[F2_NAME];
        if (!bit_set(base, (uint32_t)i))
            continue;
        nlen = fm_le16(ents + (size_t)i * 11 + 8);
        if (nlen == 0 || nlen >= F2_NAME)
            continue;
        if ((size_t)(names - base) + (size_t)i * 8 + nlen > F2_BLK)
            continue;
        memcpy(ent, names + (size_t)i * 8, nlen);
        ent[nlen] = '\0';
        if (strcmp(ent, name) == 0) {
            *nid = fm_le32(ents + (size_t)i * 11 + 4);
            return 0;
        }
    }
    return -1;
}

static int dir_find(const f2_fs *f, const uint8_t *ino, const char *name, uint32_t *nid)
{
    int max = 0;
    int bitmap = 0;
    int reserved = 0;
    const uint8_t *base = NULL;
    if (!S_ISDIR(fm_le16(ino)))
        return -1;
    if (ino[3] & 0x04) {
        if (dir_slots(1, ino, &max, &bitmap, &reserved, &base) != 0)
            return -1;
        return dir_find_block(base, max, bitmap, reserved, name, nid);
    }
    {
        uint64_t size = fm_le64(ino + 16);
        uint32_t blocks = (uint32_t)((size + F2_BLK - 1) / F2_BLK);
        uint32_t b;
        uint8_t *data = malloc(F2_BLK);
        if (!data)
            return -1;
        if (blocks > 923)
            blocks = 923;
        dir_slots(0, ino, &max, &bitmap, &reserved, &base);
        for (b = 0; b < blocks; b++) {
            uint32_t addr = data_addr(ino, b);
            if (!addr)
                continue;
            if (read_blk(f, addr, data) != 0)
                continue;
            if (dir_find_block(data, max, bitmap, reserved, name, nid) == 0) {
                free(data);
                return 0;
            }
        }
        free(data);
    }
    return -1;
}

static int lookup(const f2_fs *f, const char *path, uint8_t *ino, uint32_t *nid)
{
    uint32_t cur = f->root;
    const char *p = path ? path : "";
    if (load_node(f, cur, ino) != 0)
        return -1;
    while (*p == '/')
        p++;
    while (*p) {
        char name[F2_NAME];
        size_t n = 0;
        uint32_t child = 0;
        while (p[n] && p[n] != '/' && n + 1 < sizeof name) {
            name[n] = p[n];
            n++;
        }
        name[n] = '\0';
        p += n;
        while (*p == '/')
            p++;
        if (!n)
            continue;
        if (dir_find(f, ino, name, &child) != 0 || load_node(f, child, ino) != 0)
            return -1;
        cur = child;
    }
    if (nid)
        *nid = cur;
    return 0;
}

static int read_bytes(const f2_fs *f, const uint8_t *ino, uint64_t pos, void *buf, size_t n, size_t *got)
{
    uint8_t *dst = buf;
    uint64_t size = fm_le64(ino + 16);
    size_t done = 0;
    if (pos >= size) {
        *got = 0;
        return 0;
    }
    if (pos + n > size)
        n = (size_t)(size - pos);
    if (ino[3] & 0x02) {
        const uint8_t *src = ino + F2_INLINE + extra_bytes(ino);
        if (F2_INLINE + extra_bytes(ino) + pos + n > F2_BLK)
            return -1;
        memcpy(dst, src + pos, n);
        *got = n;
        return 0;
    }
    while (done < n) {
        uint64_t here = pos + done;
        uint32_t bno = (uint32_t)(here / F2_BLK);
        uint32_t boff = (uint32_t)(here % F2_BLK);
        size_t chunk = F2_BLK - boff;
        uint32_t addr;
        if (chunk > n - done)
            chunk = n - done;
        addr = data_addr(ino, bno);
        if (!addr)
            memset(dst + done, 0, chunk);
        else if (pread_full(f->fd, dst + done, chunk, (off_t)addr * F2_BLK + boff) != 0)
            return -1;
        done += chunk;
    }
    *got = done;
    return 0;
}

static void fill_stat(const uint8_t *ino, struct stat *st)
{
    memset(st, 0, sizeof *st);
    st->st_mode = fm_le16(ino);
    st->st_uid = fm_le32(ino + 4);
    st->st_gid = fm_le32(ino + 8);
    st->st_nlink = fm_le32(ino + 12);
    if (!st->st_nlink)
        st->st_nlink = 1;
    st->st_size = (off_t)fm_le64(ino + 16);
    st->st_blocks = (blkcnt_t)(fm_le64(ino + 24) * (F2_BLK / 512));
    st->st_blksize = F2_BLK;
    st->st_ino = fm_le32(ino + F2_BLK - 20);
    st->st_atime = (time_t)fm_le64(ino + 32);
    st->st_mtime = (time_t)fm_le64(ino + 48);
    st->st_ctime = (time_t)fm_le64(ino + 40);
    st->st_atim.tv_nsec = (long)fm_le32(ino + 56);
    st->st_ctim.tv_nsec = (long)fm_le32(ino + 60);
    st->st_mtim.tv_nsec = (long)fm_le32(ino + 64);
}

static int each_dir(const uint8_t *base, int max, int bitmap, int reserved, int (*cb)(void *, const char *),
                    void *user)
{
    const uint8_t *ents = base + bitmap + reserved;
    const uint8_t *names = ents + (size_t)max * 11;
    int i;
    for (i = 0; i < max; i++) {
        unsigned nlen;
        char ent[F2_NAME];
        if (!bit_set(base, (uint32_t)i))
            continue;
        nlen = fm_le16(ents + (size_t)i * 11 + 8);
        if (nlen == 0 || nlen >= F2_NAME)
            continue;
        if ((size_t)(names - base) + (size_t)i * 8 + nlen > F2_BLK)
            continue;
        memcpy(ent, names + (size_t)i * 8, nlen);
        ent[nlen] = '\0';
        if (strcmp(ent, ".") == 0 || strcmp(ent, "..") == 0)
            continue;
        if (cb(user, ent) != 0)
            return 0;
    }
    return 0;
}

static int f2_getattr(void *priv, const char *path, struct stat *st)
{
    uint8_t *ino = malloc(F2_BLK);
    int rc;
    if (!ino)
        return -ENOMEM;
    rc = lookup(priv, path, ino, NULL);
    if (rc == 0)
        fill_stat(ino, st);
    free(ino);
    return rc == 0 ? 0 : -ENOENT;
}

static int f2_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user)
{
    f2_fs *f = priv;
    uint8_t *ino = malloc(F2_BLK);
    int max = 0;
    int bitmap = 0;
    int reserved = 0;
    const uint8_t *base = NULL;
    int rc = 0;
    if (!ino)
        return -ENOMEM;
    if (lookup(f, path, ino, NULL) != 0) {
        free(ino);
        return -ENOENT;
    }
    if (!S_ISDIR(fm_le16(ino))) {
        free(ino);
        return -ENOTDIR;
    }
    if (ino[3] & 0x04) {
        if (dir_slots(1, ino, &max, &bitmap, &reserved, &base) != 0)
            rc = -EIO;
        else
            rc = each_dir(base, max, bitmap, reserved, cb, user);
        free(ino);
        return rc;
    }
    {
        uint64_t size = fm_le64(ino + 16);
        uint32_t blocks = (uint32_t)((size + F2_BLK - 1) / F2_BLK);
        uint32_t b;
        uint8_t *data = malloc(F2_BLK);
        if (!data) {
            free(ino);
            return -ENOMEM;
        }
        if (blocks > 923)
            blocks = 923;
        dir_slots(0, ino, &max, &bitmap, &reserved, &base);
        for (b = 0; b < blocks; b++) {
            uint32_t addr = data_addr(ino, b);
            if (!addr || read_blk(f, addr, data) != 0)
                continue;
            if (each_dir(data, max, bitmap, reserved, cb, user) != 0)
                break;
        }
        free(data);
    }
    free(ino);
    return 0;
}

static int f2_readlink(void *priv, const char *path, char *buf, size_t buflen)
{
    uint8_t *ino = malloc(F2_BLK);
    size_t got = 0;
    if (!ino || !buflen) {
        free(ino);
        return -ENOMEM;
    }
    if (lookup(priv, path, ino, NULL) != 0) {
        free(ino);
        return -ENOENT;
    }
    if (!S_ISLNK(fm_le16(ino))) {
        free(ino);
        return -EINVAL;
    }
    if (read_bytes(priv, ino, 0, buf, buflen - 1, &got) != 0) {
        free(ino);
        return -EIO;
    }
    buf[got] = '\0';
    free(ino);
    return 0;
}

static int f2_open_file(void *priv, const char *path, uint64_t *fh)
{
    f2_fs *f = priv;
    uint8_t *ino = malloc(F2_BLK);
    f2_file *slot;
    uint32_t nid = 0;
    int i;
    if (!ino)
        return -ENOMEM;
    if (lookup(f, path, ino, &nid) != 0) {
        free(ino);
        return -ENOENT;
    }
    if (S_ISDIR(fm_le16(ino))) {
        free(ino);
        return -EISDIR;
    }
    for (i = 0; i < f->nopen; i++) {
        if (!f->open[i])
            break;
    }
    if (i == f->nopen) {
        if (f->nopen >= (int)(sizeof f->open / sizeof f->open[0])) {
            free(ino);
            return -EMFILE;
        }
        f->nopen++;
    }
    slot = calloc(1, sizeof *slot);
    if (!slot) {
        free(ino);
        return -ENOMEM;
    }
    slot->nid = nid;
    slot->size = fm_le64(ino + 16);
    f->open[i] = slot;
    *fh = (uint64_t)i + 1;
    free(ino);
    return 0;
}

static int f2_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off)
{
    f2_fs *f = priv;
    f2_file *slot;
    uint8_t *ino;
    size_t got = 0;
    if (fh == 0 || fh > (uint64_t)f->nopen || !f->open[fh - 1] || off < 0)
        return -EBADF;
    slot = f->open[fh - 1];
    ino = malloc(F2_BLK);
    if (!ino)
        return -ENOMEM;
    if (load_node(f, slot->nid, ino) != 0 || read_bytes(f, ino, (uint64_t)off, buf, n, &got) != 0) {
        free(ino);
        return -EIO;
    }
    free(ino);
    return (int)got;
}

static void f2_release(void *priv, uint64_t fh)
{
    f2_fs *f = priv;
    if (fh == 0 || fh > (uint64_t)f->nopen)
        return;
    free(f->open[fh - 1]);
    f->open[fh - 1] = NULL;
}

static void f2_meta(void *priv, const char *path, FILE *fp)
{
    uint8_t *ino = malloc(F2_BLK);
    if (!ino || lookup(priv, path, ino, NULL) != 0) {
        free(ino);
        return;
    }
    fprintf(fp, ",\"inline\":\"0x%x\",\"flags\":\"0x%x\",\"links\":%u", ino[3], fm_le32(ino + 80), fm_le32(ino + 12));
    free(ino);
}

static int pick_checkpoint(f2_fs *f, uint8_t *cp)
{
    uint8_t a[F2_BLK];
    uint8_t b[F2_BLK];
    uint64_t va = 0;
    uint64_t vb = 0;
    int have_a = pread_full(f->fd, a, F2_BLK, (off_t)f->cp * F2_BLK) == 0;
    int have_b = pread_full(f->fd, b, F2_BLK, (off_t)(f->cp + f->bps) * F2_BLK) == 0;
    if (have_a)
        va = fm_le64(a);
    if (have_b)
        vb = fm_le64(b);
    if (!have_a && !have_b)
        return -1;
    if (vb > va) {
        memcpy(cp, b, F2_BLK);
        f->cp += f->bps;
    } else {
        memcpy(cp, a, F2_BLK);
    }
    return 0;
}

static void *f2_open(const char *dev, char *err, size_t errlen)
{
    uint8_t sb[1024];
    uint8_t cp[F2_BLK];
    uint8_t sum[F2_BLK];
    f2_fs *f;
    int fd = open(dev, O_RDONLY);
    uint32_t sit_bytes;
    uint32_t nat_bytes;
    uint32_t pack;
    uint32_t flags;
    if (fd < 0) {
        snprintf(err, errlen, "cannot open %s", dev);
        return NULL;
    }
    if (pread_full(fd, sb, sizeof sb, 1024) != 0 || fm_le32(sb) != 0xF2F52010u) {
        close(fd);
        snprintf(err, errlen, "f2fs superblock was not found");
        return NULL;
    }
    f = calloc(1, sizeof *f);
    if (!f) {
        close(fd);
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    f->fd = fd;
    {
        uint32_t log_bps = fm_le32(sb + 20);
        if (log_bps >= 32) {
            close(fd);
            free(f);
            snprintf(err, errlen, "f2fs filesystem cannot be read");
            return NULL;
        }
        f->bps = 1u << log_bps;
    }
    f->cp = fm_le32(sb + 76);
    f->nat = fm_le32(sb + 84);
    f->root = fm_le32(sb + 96);
    if (f->bps == 0 || f->bps > 4096 || f->root == 0) {
        close(fd);
        free(f);
        snprintf(err, errlen, "f2fs filesystem cannot be read");
        return NULL;
    }
    if (pick_checkpoint(f, cp) != 0) {
        close(fd);
        free(f);
        snprintf(err, errlen, "f2fs filesystem cannot be read");
        return NULL;
    }
    flags = fm_le32(cp + 132);
    pack = fm_le32(cp + 140);
    sit_bytes = fm_le32(cp + 156);
    nat_bytes = fm_le32(cp + 160);
    if (nat_bytes > sizeof f->nat_bitmap)
        nat_bytes = sizeof f->nat_bitmap;
    if (sit_bytes <= F2_BLK - 192u && nat_bytes <= F2_BLK - 192u - sit_bytes) {
        memcpy(f->nat_bitmap, cp + 192 + sit_bytes, nat_bytes);
        f->nat_bitmap_bytes = nat_bytes;
    }
    f->compact = (flags & 4u) != 0;
    if (read_blk(f, f->cp + pack, sum) == 0) {
        if (f->compact)
            load_nat_journal(f, sum);
        else if (3584 + 2 < F2_BLK)
            load_nat_journal(f, sum + 7 * 512);
    }
    return f;
}

static void f2_close(void *priv)
{
    f2_fs *f = priv;
    int i;
    if (!f)
        return;
    for (i = 0; i < f->nopen; i++)
        free(f->open[i]);
    if (f->fd >= 0)
        close(f->fd);
    free(f);
}

static const char *f2_names[] = {"f2fs", NULL};

const char **fm_f2fs_names(void)
{
    return f2_names;
}
void *fm_f2fs_open(const char *dev, char *err, size_t errlen)
{
    return f2_open(dev, err, errlen);
}
void fm_f2fs_close(void *priv)
{
    f2_close(priv);
}
int fm_f2fs_getattr(void *priv, const char *path, struct stat *st)
{
    return f2_getattr(priv, path, st);
}
int fm_f2fs_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user)
{
    return f2_readdir(priv, path, cb, user);
}
int fm_f2fs_readlink(void *priv, const char *path, char *buf, size_t buflen)
{
    return f2_readlink(priv, path, buf, buflen);
}
int fm_f2fs_open_file(void *priv, const char *path, uint64_t *fh)
{
    return f2_open_file(priv, path, fh);
}
int fm_f2fs_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off)
{
    return f2_pread(priv, fh, buf, n, off);
}
void fm_f2fs_release(void *priv, uint64_t fh)
{
    f2_release(priv, fh);
}
void fm_f2fs_meta(void *priv, const char *path, FILE *fp)
{
    f2_meta(priv, path, fp);
}
