#include "internal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MX_NAME 256

typedef struct mx_file {
    uint32_t ino;
    uint32_t size;
} mx_file;

typedef struct mx_fs {
    int fd;
    uint32_t bsize;
    uint32_t ninodes;
    uint16_t imap;
    uint16_t zmap;
    uint16_t first;
    uint16_t log_zone;
    int v3;
    int namelen;
    int dirent;
    int nopen;
    mx_file *open[32];
} mx_fs;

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

static int read_inode(const mx_fs *m, uint32_t ino, uint8_t *buf)
{
    uint64_t index;
    uint64_t block;
    uint32_t inner;
    if (ino == 0 || ino > m->ninodes)
        return -1;
    index = (uint64_t)(ino - 1) * 64u;
    block = 2u + m->imap + m->zmap + index / m->bsize;
    inner = (uint32_t)(index % m->bsize);
    return pread_full(m->fd, buf, 64, (off_t)block * m->bsize + inner);
}

static uint32_t zone_shift(const mx_fs *m)
{
    if (m->log_zone >= 16)
        return 0;
    return m->bsize << m->log_zone;
}

static int map_block(const mx_fs *m, const uint8_t *ino, uint32_t file_block, uint32_t *phys)
{
    uint32_t zone = file_block;
    uint32_t per = zone_shift(m) / 4;
    uint32_t z;
    uint8_t ind[4096];
    uint32_t zshift = zone_shift(m);
    *phys = 0;
    if (!zshift)
        return -1;
    per = zshift / 4;
    if (m->log_zone)
        zone >>= m->log_zone;
    if (zone < 7) {
        *phys = fm_le32(ino + 24 + zone * 4);
        return *phys ? 0 : -1;
    }
    zone -= 7;
    if (zone < per) {
        z = fm_le32(ino + 24 + 7 * 4);
        if (!z || (zone + 1) * 4 > sizeof ind ||
            pread_full(m->fd, ind, zshift > sizeof ind ? sizeof ind : zshift, (off_t)z * m->bsize) != 0)
            return -1;
        *phys = fm_le32(ind + zone * 4);
        return *phys ? 0 : -1;
    }
    return -1;
}

static int read_bytes(const mx_fs *m, const uint8_t *ino, uint32_t pos, void *buf, size_t n, size_t *got)
{
    uint8_t *dst = buf;
    uint32_t size = fm_le32(ino + 8);
    uint32_t zsize = zone_shift(m);
    size_t done = 0;
    if (pos >= size) {
        *got = 0;
        return 0;
    }
    if (pos + n > size)
        n = size - pos;
    while (done < n) {
        uint32_t here = pos + (uint32_t)done;
        uint32_t bno = here / zsize;
        uint32_t boff = here % zsize;
        size_t chunk = zsize - boff;
        uint32_t phys = 0;
        if (chunk > n - done)
            chunk = n - done;
        if (map_block(m, ino, bno, &phys) != 0)
            return -1;
        if (pread_full(m->fd, dst + done, chunk, (off_t)phys * m->bsize + boff) != 0)
            return -1;
        done += chunk;
    }
    *got = done;
    return 0;
}

static int dir_find(const mx_fs *m, const uint8_t *ino, const char *name, uint32_t *child)
{
    uint32_t size = fm_le32(ino + 8);
    uint8_t *data;
    uint32_t off;
    if (!S_ISDIR(fm_le16(ino)) || size > (8u << 20))
        return -1;
    data = malloc(size ? size : 1);
    if (!data)
        return -1;
    if (size) {
        size_t got = 0;
        if (read_bytes(m, ino, 0, data, size, &got) != 0) {
            free(data);
            return -1;
        }
    }
    for (off = 0; off + (uint32_t)m->dirent <= size; off += (uint32_t)m->dirent) {
        uint32_t ino_n = m->v3 ? fm_le32(data + off) : fm_le16(data + off);
        char ent[MX_NAME];
        unsigned nlen;
        if (!ino_n)
            continue;
        nlen = (unsigned)strnlen((char *)data + off + (m->v3 ? 4 : 2), (size_t)m->namelen);
        if (nlen >= sizeof ent)
            nlen = sizeof ent - 1;
        memcpy(ent, data + off + (m->v3 ? 4 : 2), nlen);
        ent[nlen] = '\0';
        if (strcmp(ent, name) == 0) {
            *child = ino_n;
            free(data);
            return 0;
        }
    }
    free(data);
    return -1;
}

static int lookup(const mx_fs *m, const char *path, uint8_t *ino, uint32_t *nr)
{
    uint32_t cur = 1;
    const char *p = path ? path : "";
    if (read_inode(m, cur, ino) != 0)
        return -1;
    while (*p == '/')
        p++;
    while (*p) {
        char name[MX_NAME];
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
        if (dir_find(m, ino, name, &child) != 0 || read_inode(m, child, ino) != 0)
            return -1;
        cur = child;
    }
    if (nr)
        *nr = cur;
    return 0;
}

static void fill_stat(const uint8_t *ino, uint32_t nr, struct stat *st)
{
    memset(st, 0, sizeof *st);
    st->st_mode = fm_le16(ino);
    st->st_nlink = fm_le16(ino + 2);
    st->st_uid = fm_le16(ino + 4);
    st->st_gid = fm_le16(ino + 6);
    st->st_size = fm_le32(ino + 8);
    st->st_atime = (time_t)fm_le32(ino + 12);
    st->st_mtime = (time_t)fm_le32(ino + 16);
    st->st_ctime = (time_t)fm_le32(ino + 20);
    st->st_ino = nr;
    st->st_blksize = 1024;
    if (!st->st_nlink)
        st->st_nlink = 1;
}

static int mx_getattr(void *priv, const char *path, struct stat *st)
{
    uint8_t ino[64];
    uint32_t nr = 0;
    if (lookup(priv, path, ino, &nr) != 0)
        return -ENOENT;
    fill_stat(ino, nr, st);
    return 0;
}

static int mx_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user)
{
    mx_fs *m = priv;
    uint8_t ino[64];
    uint32_t size;
    uint8_t *data;
    uint32_t off;
    if (lookup(m, path, ino, NULL) != 0)
        return -ENOENT;
    if (!S_ISDIR(fm_le16(ino)))
        return -ENOTDIR;
    size = fm_le32(ino + 8);
    if (size > (8u << 20))
        return -EIO;
    data = malloc(size ? size : 1);
    if (!data)
        return -ENOMEM;
    if (size) {
        size_t got = 0;
        if (read_bytes(m, ino, 0, data, size, &got) != 0) {
            free(data);
            return -EIO;
        }
    }
    for (off = 0; off + (uint32_t)m->dirent <= size; off += (uint32_t)m->dirent) {
        uint32_t ino_n = m->v3 ? fm_le32(data + off) : fm_le16(data + off);
        char ent[MX_NAME];
        unsigned nlen;
        if (!ino_n)
            continue;
        nlen = (unsigned)strnlen((char *)data + off + (m->v3 ? 4 : 2), (size_t)m->namelen);
        if (!nlen || nlen >= sizeof ent)
            continue;
        memcpy(ent, data + off + (m->v3 ? 4 : 2), nlen);
        ent[nlen] = '\0';
        if ((strcmp(ent, ".") == 0 || strcmp(ent, "..") == 0))
            continue;
        if (cb(user, ent) != 0)
            break;
    }
    free(data);
    return 0;
}

static int mx_readlink(void *priv, const char *path, char *buf, size_t buflen)
{
    uint8_t ino[64];
    size_t got = 0;
    if (!buflen)
        return -EINVAL;
    if (lookup(priv, path, ino, NULL) != 0)
        return -ENOENT;
    if (!S_ISLNK(fm_le16(ino)))
        return -EINVAL;
    if (read_bytes(priv, ino, 0, buf, buflen - 1, &got) != 0)
        return -EIO;
    buf[got] = '\0';
    return 0;
}

static int mx_open_file(void *priv, const char *path, uint64_t *fh)
{
    mx_fs *m = priv;
    uint8_t ino[64];
    uint32_t nr = 0;
    mx_file *slot;
    int i;
    if (lookup(m, path, ino, &nr) != 0)
        return -ENOENT;
    if (S_ISDIR(fm_le16(ino)))
        return -EISDIR;
    for (i = 0; i < m->nopen; i++) {
        if (!m->open[i])
            break;
    }
    if (i == m->nopen) {
        if (m->nopen >= (int)(sizeof m->open / sizeof m->open[0]))
            return -EMFILE;
        m->nopen++;
    }
    slot = calloc(1, sizeof *slot);
    if (!slot)
        return -ENOMEM;
    slot->ino = nr;
    slot->size = fm_le32(ino + 8);
    m->open[i] = slot;
    *fh = (uint64_t)i + 1;
    return 0;
}

static int mx_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off)
{
    mx_fs *m = priv;
    uint8_t ino[64];
    size_t got = 0;
    if (fh == 0 || fh > (uint64_t)m->nopen || !m->open[fh - 1] || off < 0)
        return -EBADF;
    if (read_inode(m, m->open[fh - 1]->ino, ino) != 0)
        return -EIO;
    if (read_bytes(m, ino, (uint32_t)off, buf, n, &got) != 0)
        return -EIO;
    return (int)got;
}

static void mx_release(void *priv, uint64_t fh)
{
    mx_fs *m = priv;
    if (fh == 0 || fh > (uint64_t)m->nopen)
        return;
    free(m->open[fh - 1]);
    m->open[fh - 1] = NULL;
}

static void mx_meta(void *priv, const char *path, FILE *fp)
{
    uint8_t ino[64];
    if (lookup(priv, path, ino, NULL) != 0)
        return;
    fprintf(fp, ",\"links\":%u,\"zones\":%u", fm_le16(ino + 2), fm_le32(ino + 24));
}

static void *mx_open(const char *dev, char *err, size_t errlen)
{
    uint8_t sb[32];
    mx_fs *m;
    int fd = open(dev, O_RDONLY);
    uint16_t magic16;
    uint16_t magic24;
    if (fd < 0) {
        snprintf(err, errlen, "cannot open %s", dev);
        return NULL;
    }
    if (pread_full(fd, sb, sizeof sb, 1024) != 0) {
        close(fd);
        snprintf(err, errlen, "minix superblock was not found");
        return NULL;
    }
    magic16 = fm_le16(sb + 16);
    magic24 = fm_le16(sb + 24);
    if (magic24 != 0x4d5a && magic16 != 0x2478 && magic16 != 0x2468) {
        close(fd);
        snprintf(err, errlen, "minix superblock was not found");
        return NULL;
    }
    m = calloc(1, sizeof *m);
    if (!m) {
        close(fd);
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    m->fd = fd;
    m->v3 = magic24 == 0x4d5a;
    if (m->v3) {
        m->ninodes = fm_le32(sb);
        m->imap = fm_le16(sb + 6);
        m->zmap = fm_le16(sb + 8);
        m->first = fm_le16(sb + 10);
        m->log_zone = fm_le16(sb + 12);
        m->bsize = fm_le16(sb + 28);
        m->namelen = 60;
        m->dirent = 64;
    } else {
        m->ninodes = fm_le16(sb);
        m->imap = fm_le16(sb + 4);
        m->zmap = fm_le16(sb + 6);
        m->first = fm_le16(sb + 8);
        m->log_zone = fm_le16(sb + 10);
        m->bsize = 1024;
        m->namelen = magic16 == 0x2478 ? 30 : 14;
        m->dirent = m->namelen + 2;
    }
    if (m->log_zone >= 16 || m->bsize < 1024 || m->bsize > 4096 || m->ninodes == 0) {
        close(fd);
        free(m);
        snprintf(err, errlen, "minix filesystem cannot be read");
        return NULL;
    }
    (void)m->first;
    return m;
}

static void mx_close(void *priv)
{
    mx_fs *m = priv;
    int i;
    if (!m)
        return;
    for (i = 0; i < m->nopen; i++)
        free(m->open[i]);
    if (m->fd >= 0)
        close(m->fd);
    free(m);
}

static const char *mx_names[] = {"minix", NULL};

const char **fm_minix_names(void)
{
    return mx_names;
}
void *fm_minix_open(const char *dev, char *err, size_t errlen)
{
    return mx_open(dev, err, errlen);
}
void fm_minix_close(void *priv)
{
    mx_close(priv);
}
int fm_minix_getattr(void *priv, const char *path, struct stat *st)
{
    return mx_getattr(priv, path, st);
}
int fm_minix_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user)
{
    return mx_readdir(priv, path, cb, user);
}
int fm_minix_readlink(void *priv, const char *path, char *buf, size_t buflen)
{
    return mx_readlink(priv, path, buf, buflen);
}
int fm_minix_open_file(void *priv, const char *path, uint64_t *fh)
{
    return mx_open_file(priv, path, fh);
}
int fm_minix_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off)
{
    return mx_pread(priv, fh, buf, n, off);
}
void fm_minix_release(void *priv, uint64_t fh)
{
    mx_release(priv, fh);
}
void fm_minix_meta(void *priv, const char *path, FILE *fp)
{
    mx_meta(priv, path, fp);
}
