#include "internal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define UFS_NDADDR 12
#define UFS_ROOT 2u

typedef struct ufs_inode {
    uint16_t mode;
    uint16_t nlink;
    uint32_t uid;
    uint32_t gid;
    uint64_t size;
    uint64_t blocks;
    time_t mtime;
    uint64_t db[UFS_NDADDR];
    uint64_t ib[3];
    uint8_t symlink[120];
} ufs_inode;

typedef struct ufs_file {
    uint32_t ino;
    uint64_t size;
} ufs_file;

typedef struct ufs_fs {
    int fd;
    int swap;
    int ufs2;
    int dir44;
    uint32_t bsize;
    uint32_t fsize;
    uint32_t frag;
    uint32_t ipg;
    uint32_t fpg;
    uint32_t iblkno;
    uint32_t cgoffset;
    uint32_t cgmask;
    uint32_t ncg;
    uint32_t nindir;
    uint32_t inopb;
    uint32_t maxsymlink;
    uint64_t sb_off;
    ufs_file *open[32];
    int nopen;
} ufs_fs;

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

static uint16_t ufs16(const ufs_fs *fs, const uint8_t *p)
{
    return fs->swap ? fm_be16(p) : fm_le16(p);
}

static uint32_t ufs32(const ufs_fs *fs, const uint8_t *p)
{
    return fs->swap ? fm_be32(p) : fm_le32(p);
}

static uint64_t ufs64(const ufs_fs *fs, const uint8_t *p)
{
    return fs->swap ? fm_be64(p) : fm_le64(p);
}

static uint64_t cgstart(const ufs_fs *fs, uint32_t cg)
{
    uint64_t base = (uint64_t)fs->fpg * cg;
    if (fs->ufs2)
        return base;
    return base + (uint64_t)fs->cgoffset * (cg & ~fs->cgmask);
}

static int read_inode(ufs_fs *fs, uint32_t ino, ufs_inode *out)
{
    uint32_t cg, idx, isize;
    uint64_t table, off;
    uint8_t raw[256];
    memset(out, 0, sizeof *out);
    if (ino < 2 || !fs->ipg)
        return -1;
    cg = ino / fs->ipg;
    idx = ino % fs->ipg;
    if (cg >= fs->ncg && fs->ncg)
        return -1;
    isize = fs->ufs2 ? 256 : 128;
    table = (cgstart(fs, cg) + fs->iblkno) * fs->fsize;
    off = table + (uint64_t)idx * isize;
    if (pread_full(fs->fd, raw, isize, (off_t)off) != 0)
        return -1;
    out->mode = ufs16(fs, raw);
    out->nlink = ufs16(fs, raw + 2);
    if (fs->ufs2) {
        int i;
        out->uid = ufs32(fs, raw + 4);
        out->gid = ufs32(fs, raw + 8);
        out->size = ufs64(fs, raw + 16);
        out->blocks = ufs64(fs, raw + 24);
        out->mtime = (time_t)ufs64(fs, raw + 40);
        for (i = 0; i < UFS_NDADDR; i++)
            out->db[i] = ufs64(fs, raw + 112 + i * 8);
        for (i = 0; i < 3; i++)
            out->ib[i] = ufs64(fs, raw + 208 + i * 8);
        memcpy(out->symlink, raw + 112, 120);
    } else {
        int i;
        out->size = ufs64(fs, raw + 8);
        out->mtime = (time_t)ufs32(fs, raw + 24);
        for (i = 0; i < UFS_NDADDR; i++)
            out->db[i] = ufs32(fs, raw + 40 + i * 4);
        for (i = 0; i < 3; i++)
            out->ib[i] = ufs32(fs, raw + 88 + i * 4);
        out->blocks = ufs32(fs, raw + 104);
        out->uid = ufs32(fs, raw + 112);
        out->gid = ufs32(fs, raw + 116);
        memcpy(out->symlink, raw + 40, 60);
    }
    return out->mode ? 0 : -1;
}

static int read_ptr(ufs_fs *fs, uint64_t frag, uint32_t index, uint64_t *out)
{
    uint8_t buf[8];
    uint32_t entsz = fs->ufs2 ? 8 : 4;
    uint64_t off = frag * fs->fsize + (uint64_t)index * entsz;
    if (!frag)
        return -1;
    if (pread_full(fs->fd, buf, entsz, (off_t)off) != 0)
        return -1;
    *out = fs->ufs2 ? ufs64(fs, buf) : ufs32(fs, buf);
    return 0;
}

static int map_frag(ufs_fs *fs, const ufs_inode *ino, uint64_t file_frag, uint64_t *phys)
{
    uint32_t nindir = fs->nindir ? fs->nindir : (fs->bsize / (fs->ufs2 ? 8 : 4));
    uint64_t nindir2 = (uint64_t)nindir * nindir;
    *phys = 0;
    if (file_frag < UFS_NDADDR) {
        *phys = ino->db[file_frag];
        return 0;
    }
    file_frag -= UFS_NDADDR;
    if (file_frag < nindir)
        return read_ptr(fs, ino->ib[0], (uint32_t)file_frag, phys);
    file_frag -= nindir;
    if (file_frag < nindir2) {
        uint64_t mid = 0;
        if (read_ptr(fs, ino->ib[1], (uint32_t)(file_frag / nindir), &mid) != 0)
            return -1;
        return read_ptr(fs, mid, (uint32_t)(file_frag % nindir), phys);
    }
    file_frag -= nindir2;
    {
        uint64_t d = 0, mid = 0;
        if (read_ptr(fs, ino->ib[2], (uint32_t)(file_frag / nindir2), &d) != 0)
            return -1;
        if (read_ptr(fs, d, (uint32_t)((file_frag / nindir) % nindir), &mid) != 0)
            return -1;
        return read_ptr(fs, mid, (uint32_t)(file_frag % nindir), phys);
    }
}

static int read_bytes(ufs_fs *fs, const ufs_inode *ino, uint64_t off, void *buf, size_t n, size_t *got)
{
    uint8_t *p = buf;
    size_t left;
    *got = 0;
    if (off >= ino->size)
        return 0;
    if (off + n > ino->size)
        n = (size_t)(ino->size - off);
    left = n;
    if (S_ISLNK(ino->mode) && ino->blocks == 0 && ino->size <= fs->maxsymlink) {
        if (off < ino->size) {
            size_t chunk = left;
            if (off + chunk > ino->size)
                chunk = (size_t)(ino->size - off);
            memcpy(p, ino->symlink + off, chunk);
            *got = chunk;
        }
        return 0;
    }
    while (left) {
        uint64_t fragno = off / fs->fsize;
        uint32_t inner = (uint32_t)(off % fs->fsize);
        uint64_t phys = 0;
        size_t chunk = fs->fsize - inner;
        if (chunk > left)
            chunk = left;
        if (map_frag(fs, ino, fragno, &phys) != 0)
            return -1;
        if (!phys)
            memset(p, 0, chunk);
        else if (pread_full(fs->fd, p, chunk, (off_t)(phys * fs->fsize + inner)) != 0)
            return -1;
        p += chunk;
        off += chunk;
        left -= chunk;
    }
    *got = n;
    return 0;
}

static int walk_dir(ufs_fs *fs, const ufs_inode *dir, const char *want, uint32_t *ino_out,
                    int (*cb)(void *, const char *), void *user)
{
    uint8_t *data;
    size_t got = 0;
    uint32_t off = 0;
    if (!S_ISDIR(dir->mode))
        return -1;
    if (dir->size > (32u << 20))
        return -1;
    data = malloc(dir->size ? (size_t)dir->size : 1);
    if (!data)
        return -1;
    if (dir->size && read_bytes(fs, dir, 0, data, (size_t)dir->size, &got) != 0) {
        free(data);
        return -1;
    }
    while (off + 8 <= got) {
        uint32_t ino = ufs32(fs, data + off);
        uint16_t reclen = ufs16(fs, data + off + 4);
        unsigned namlen;
        char name[256];
        if (reclen < 8 || off + reclen > got)
            break;
        if (fs->dir44)
            namlen = data[off + 7];
        else
            namlen = ufs16(fs, data + off + 6);
        if (ino && namlen && namlen < sizeof name && 8u + namlen <= reclen) {
            memcpy(name, data + off + 8, namlen);
            name[namlen] = '\0';
            if (strcmp(name, ".") != 0 && strcmp(name, "..") != 0) {
                if (want) {
                    if (strcmp(name, want) == 0) {
                        *ino_out = ino;
                        free(data);
                        return 0;
                    }
                } else if (cb && cb(user, name) != 0) {
                    break;
                }
            }
        }
        off += reclen;
    }
    free(data);
    return want ? -1 : 0;
}

static int lookup_path(ufs_fs *fs, const char *path, ufs_inode *ino, uint32_t *nr)
{
    char tmp[4096];
    char *save = NULL;
    char *tok;
    uint32_t cur = UFS_ROOT;
    if (read_inode(fs, cur, ino) != 0)
        return -1;
    if (!path || !path[0] || strcmp(path, "/") == 0) {
        if (nr)
            *nr = cur;
        return 0;
    }
    snprintf(tmp, sizeof tmp, "%s", path);
    tok = strtok_r(tmp, "/", &save);
    while (tok) {
        uint32_t next = 0;
        if (strcmp(tok, ".") == 0) {
            tok = strtok_r(NULL, "/", &save);
            continue;
        }
        if (walk_dir(fs, ino, tok, &next, NULL, NULL) != 0)
            return -1;
        cur = next;
        if (read_inode(fs, cur, ino) != 0)
            return -1;
        tok = strtok_r(NULL, "/", &save);
    }
    if (nr)
        *nr = cur;
    return 0;
}

static int try_sb(ufs_fs *fs, uint64_t off)
{
    uint8_t sb[8192];
    uint32_t mag_le, mag_be;
    if (pread_full(fs->fd, sb, sizeof sb, (off_t)off) != 0)
        return -1;
    mag_le = fm_le32(sb + 1372);
    mag_be = fm_be32(sb + 1372);
    if (mag_le == 0x00011954u || mag_le == 0x19540119u) {
        fs->swap = 0;
        fs->ufs2 = mag_le == 0x19540119u;
    } else if (mag_be == 0x00011954u || mag_be == 0x19540119u) {
        fs->swap = 1;
        fs->ufs2 = mag_be == 0x19540119u;
    } else {
        return -1;
    }
    fs->sb_off = off;
    fs->iblkno = ufs32(fs, sb + 16);
    fs->bsize = ufs32(fs, sb + 48);
    fs->fsize = ufs32(fs, sb + 52);
    fs->frag = ufs32(fs, sb + 56);
    fs->cgoffset = ufs32(fs, sb + 24);
    fs->cgmask = ufs32(fs, sb + 28);
    fs->ncg = ufs32(fs, sb + 44);
    fs->nindir = ufs32(fs, sb + 116);
    fs->inopb = ufs32(fs, sb + 120);
    fs->ipg = ufs32(fs, sb + 184);
    fs->fpg = ufs32(fs, sb + 188);
    fs->maxsymlink = fs->ufs2 ? 120 : 60;
    {
        uint32_t inodefmt = ufs32(fs, sb + 1320);
        fs->dir44 = fs->ufs2 || inodefmt == 2;
    }
    if (fs->bsize < 4096 || fs->bsize > 65536 || fs->fsize < 512 || fs->fsize > fs->bsize)
        return -1;
    if (!fs->ipg || !fs->fpg || !fs->frag)
        return -1;
    if (!fs->nindir)
        fs->nindir = fs->bsize / (fs->ufs2 ? 8 : 4);
    (void)fs->inopb;
    return 0;
}

static void *ufs_open_dev(const char *dev, char *err, size_t errlen)
{
    static const uint64_t offs[] = {65536, 8192, 0, 262144};
    ufs_fs *fs = calloc(1, sizeof *fs);
    unsigned i;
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
    for (i = 0; i < 4; i++) {
        if (try_sb(fs, offs[i]) == 0)
            return fs;
    }
    snprintf(err, errlen, "ufs filesystem cannot be read");
    close(fs->fd);
    free(fs);
    return NULL;
}

static void ufs_close_dev(void *priv)
{
    ufs_fs *fs = priv;
    int i;
    if (!fs)
        return;
    for (i = 0; i < fs->nopen; i++)
        free(fs->open[i]);
    if (fs->fd >= 0)
        close(fs->fd);
    free(fs);
}

static int ufs_getattr_dev(void *priv, const char *path, struct stat *st)
{
    ufs_inode ino;
    uint32_t nr = 0;
    if (lookup_path(priv, path, &ino, &nr) != 0)
        return -ENOENT;
    memset(st, 0, sizeof *st);
    st->st_mode = ino.mode;
    st->st_nlink = ino.nlink ? ino.nlink : 1;
    st->st_uid = ino.uid;
    st->st_gid = ino.gid;
    st->st_size = (off_t)ino.size;
    st->st_ino = nr;
    st->st_blksize = (blksize_t)((ufs_fs *)priv)->bsize;
    st->st_mtime = ino.mtime;
    st->st_ctime = ino.mtime;
    st->st_atime = ino.mtime;
    return 0;
}

static int ufs_readdir_dev(void *priv, const char *path, int (*cb)(void *, const char *), void *user)
{
    ufs_inode ino;
    if (lookup_path(priv, path, &ino, NULL) != 0)
        return -ENOENT;
    if (!S_ISDIR(ino.mode))
        return -ENOTDIR;
    return walk_dir(priv, &ino, NULL, NULL, cb, user) == 0 ? 0 : -EIO;
}

static int ufs_readlink_dev(void *priv, const char *path, char *buf, size_t buflen)
{
    ufs_inode ino;
    size_t got = 0;
    if (!buflen)
        return -EINVAL;
    if (lookup_path(priv, path, &ino, NULL) != 0)
        return -ENOENT;
    if (!S_ISLNK(ino.mode))
        return -EINVAL;
    if (read_bytes(priv, &ino, 0, buf, buflen - 1, &got) != 0)
        return -EIO;
    buf[got] = '\0';
    return 0;
}

static int ufs_open_file_dev(void *priv, const char *path, uint64_t *fh)
{
    ufs_fs *fs = priv;
    ufs_inode ino;
    uint32_t nr = 0;
    ufs_file *slot;
    int i;
    if (lookup_path(fs, path, &ino, &nr) != 0)
        return -ENOENT;
    if (S_ISDIR(ino.mode))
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
    slot->ino = nr;
    slot->size = ino.size;
    fs->open[i] = slot;
    *fh = (uint64_t)i + 1;
    return 0;
}

static int ufs_pread_dev(void *priv, uint64_t fh, void *buf, size_t n, off_t off)
{
    ufs_fs *fs = priv;
    ufs_inode ino;
    size_t got = 0;
    if (fh == 0 || fh > (uint64_t)fs->nopen || !fs->open[fh - 1] || off < 0)
        return -EBADF;
    if (read_inode(fs, fs->open[fh - 1]->ino, &ino) != 0)
        return -EIO;
    if (read_bytes(fs, &ino, (uint64_t)off, buf, n, &got) != 0)
        return -EIO;
    return (int)got;
}

static void ufs_release_dev(void *priv, uint64_t fh)
{
    ufs_fs *fs = priv;
    if (fh == 0 || fh > (uint64_t)fs->nopen)
        return;
    free(fs->open[fh - 1]);
    fs->open[fh - 1] = NULL;
}

static void ufs_meta_dev(void *priv, const char *path, FILE *fp)
{
    ufs_inode ino;
    uint32_t nr = 0;
    if (lookup_path(priv, path, &ino, &nr) != 0)
        return;
    fprintf(fp, ",\"ino\":%u,\"links\":%u", nr, ino.nlink);
}

static const char *ufs_names[] = {"ufs", "ufs1", "ufs2", NULL};

const char **fm_ufs_names(void)
{
    return ufs_names;
}
void *fm_ufs_open(const char *dev, char *err, size_t errlen)
{
    return ufs_open_dev(dev, err, errlen);
}
void fm_ufs_close(void *priv)
{
    ufs_close_dev(priv);
}
int fm_ufs_getattr(void *priv, const char *path, struct stat *st)
{
    return ufs_getattr_dev(priv, path, st);
}
int fm_ufs_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user)
{
    return ufs_readdir_dev(priv, path, cb, user);
}
int fm_ufs_readlink(void *priv, const char *path, char *buf, size_t buflen)
{
    return ufs_readlink_dev(priv, path, buf, buflen);
}
int fm_ufs_open_file(void *priv, const char *path, uint64_t *fh)
{
    return ufs_open_file_dev(priv, path, fh);
}
int fm_ufs_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off)
{
    return ufs_pread_dev(priv, fh, buf, n, off);
}
void fm_ufs_release(void *priv, uint64_t fh)
{
    ufs_release_dev(priv, fh);
}
void fm_ufs_meta(void *priv, const char *path, FILE *fp)
{
    ufs_meta_dev(priv, path, fp);
}
