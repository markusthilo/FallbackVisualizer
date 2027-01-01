#include "internal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define NILFS_ROOT 2u
#define NILFS_BMAP_SIZE 56
#define NILFS_DIRECT_MAX 5
#define NILFS_BTREE_ROOT_MAX 3

typedef struct nilfs_inode {
    uint64_t size;
    uint64_t blocks;
    uint32_t uid;
    uint32_t gid;
    uint16_t mode;
    uint16_t nlink;
    uint32_t flags;
    uint64_t bmap[7];
    time_t mtime;
} nilfs_inode;

typedef struct nilfs_file {
    uint64_t ino;
    uint64_t size;
} nilfs_file;

typedef struct nilfs_fs {
    int fd;
    uint32_t bsize;
    uint32_t inode_size;
    uint32_t dat_entry;
    uint32_t cp_size;
    uint64_t last_cno;
    uint64_t last_pseg;
    nilfs_inode dat;
    nilfs_inode cpfile;
    nilfs_inode ifile;
    int dat_phys;
    nilfs_file *open[32];
    int nopen;
} nilfs_fs;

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

static void parse_inode(const uint8_t *raw, nilfs_inode *ino)
{
    int i;
    memset(ino, 0, sizeof *ino);
    ino->blocks = fm_le64(raw);
    ino->size = fm_le64(raw + 8);
    ino->mtime = (time_t)fm_le64(raw + 24);
    ino->uid = fm_le32(raw + 40);
    ino->gid = fm_le32(raw + 44);
    ino->mode = fm_le16(raw + 48);
    ino->nlink = fm_le16(raw + 50);
    ino->flags = fm_le32(raw + 52);
    for (i = 0; i < 7; i++)
        ino->bmap[i] = fm_le64(raw + 56 + i * 8);
}

static int read_phys(nilfs_fs *fs, uint64_t blk, uint8_t *buf)
{
    return pread_full(fs->fd, buf, fs->bsize, (off_t)blk * fs->bsize);
}

static int bmap_lookup(nilfs_fs *fs, const nilfs_inode *ino, int phys_ok, uint64_t key, uint64_t *ptr);

static int dat_translate(nilfs_fs *fs, uint64_t vbn, uint64_t *phys)
{
    uint32_t epg, epb, bpg, gpd, bpd;
    uint64_t group, goff, desc, bitmap, entry_blk, file_blk;
    uint8_t *blk;
    if (!vbn) {
        *phys = 0;
        return -1;
    }
    epg = fs->bsize * 8u;
    epb = fs->bsize / fs->dat_entry;
    if (!epb)
        return -1;
    bpg = (epg + epb - 1) / epb + 1;
    gpd = fs->bsize / 4u;
    bpd = gpd * bpg + 1;
    group = vbn / epg;
    goff = vbn % epg;
    desc = (group / gpd) * bpd;
    bitmap = desc + 1 + (group % gpd) * bpg;
    entry_blk = bitmap + 1 + goff / epb;
    if (bmap_lookup(fs, &fs->dat, 1, entry_blk, &file_blk) != 0)
        return -1;
    blk = malloc(fs->bsize);
    if (!blk)
        return -1;
    if (read_phys(fs, file_blk, blk) != 0) {
        free(blk);
        return -1;
    }
    *phys = fm_le64(blk + (goff % epb) * fs->dat_entry);
    free(blk);
    return *phys ? 0 : -1;
}

static int resolve_ptr(nilfs_fs *fs, int phys_ok, uint64_t ptr, uint64_t *phys)
{
    if (!ptr)
        return -1;
    if (phys_ok) {
        *phys = ptr;
        return 0;
    }
    return dat_translate(fs, ptr, phys);
}

/* Block lookups return 0 when the block is mapped, 1 when it is a hole and -1 when the
   mapping cannot be read. Only a hole may be presented as zeros. */
static int btree_lookup(nilfs_fs *fs, const uint8_t *node, int root, int phys_ok, uint64_t key, uint64_t *ptr,
                        int depth)
{
    uint16_t nch = fm_le16(node + 2);
    uint8_t level = node[1];
    int ncmax;
    const uint8_t *keys;
    const uint8_t *ptrs;
    int i, pick = -1;
    if (depth > 14)
        return -1;
    if (!nch)
        return 1;
    if (root)
        ncmax = NILFS_BTREE_ROOT_MAX;
    else
        ncmax = (int)((fs->bsize - 8 - 8) / 16);
    if (nch > (uint16_t)ncmax)
        nch = (uint16_t)ncmax;
    keys = node + 8 + (root ? 0 : 8);
    ptrs = keys + (size_t)ncmax * 8;
    for (i = 0; i < nch; i++) {
        uint64_t k = fm_le64(keys + i * 8);
        if (k <= key)
            pick = i;
        else
            break;
    }
    if (pick < 0)
        return 1;
    *ptr = fm_le64(ptrs + pick * 8);
    if (level == 1) {
        /* a leaf maps single blocks: another key means this block is a hole */
        if (fm_le64(keys + pick * 8) != key || !*ptr)
            return 1;
        return 0;
    }
    {
        uint64_t child_phys = 0;
        uint8_t *child;
        int rc;
        if (resolve_ptr(fs, phys_ok, *ptr, &child_phys) != 0)
            return -1;
        child = malloc(fs->bsize);
        if (!child)
            return -1;
        if (read_phys(fs, child_phys, child) != 0) {
            free(child);
            return -1;
        }
        rc = btree_lookup(fs, child, 0, phys_ok, key, ptr, depth + 1);
        free(child);
        return rc;
    }
}

static int bmap_lookup(nilfs_fs *fs, const nilfs_inode *ino, int phys_ok, uint64_t key, uint64_t *ptr)
{
    const uint8_t *raw = (const uint8_t *)ino->bmap;
    if (raw[0] & 1) {
        return btree_lookup(fs, raw, 1, phys_ok, key, ptr, 0);
    }
    if (key > NILFS_DIRECT_MAX)
        return 1;
    *ptr = ino->bmap[1 + key];
    return *ptr ? 0 : 1;
}

static int read_file_block(nilfs_fs *fs, const nilfs_inode *ino, int phys_ok, uint64_t blkoff, uint8_t *buf)
{
    uint64_t ptr = 0, phys = 0;
    int rc = bmap_lookup(fs, ino, phys_ok, blkoff, &ptr);
    if (rc < 0)
        return -1;
    if (rc > 0) {
        memset(buf, 0, fs->bsize); /* hole */
        return 0;
    }
    if (resolve_ptr(fs, phys_ok, ptr, &phys) != 0)
        return -1;
    return read_phys(fs, phys, buf);
}

static int read_mdt_bytes(nilfs_fs *fs, const nilfs_inode *ino, int phys_ok, uint64_t off, void *buf, size_t n)
{
    uint8_t *p = buf;
    size_t left = n;
    uint8_t *blk = malloc(fs->bsize);
    if (!blk)
        return -1;
    while (left) {
        uint64_t b = off / fs->bsize;
        uint32_t inner = (uint32_t)(off % fs->bsize);
        size_t chunk = fs->bsize - inner;
        if (chunk > left)
            chunk = left;
        if (read_file_block(fs, ino, phys_ok, b, blk) != 0) {
            free(blk);
            return -1;
        }
        memcpy(p, blk + inner, chunk);
        p += chunk;
        off += chunk;
        left -= chunk;
    }
    free(blk);
    return 0;
}

static int ifile_inode(nilfs_fs *fs, uint64_t ino, nilfs_inode *out)
{
    uint32_t epg, epb, bpg, gpd, bpd;
    uint64_t group, goff, desc, bitmap, entry_blk, ptr, phys;
    uint8_t *blk;
    epg = fs->bsize * 8u;
    epb = fs->bsize / fs->inode_size;
    if (!epb)
        return -1;
    bpg = (epg + epb - 1) / epb + 1;
    gpd = fs->bsize / 4u;
    bpd = gpd * bpg + 1;
    group = ino / epg;
    goff = ino % epg;
    desc = (group / gpd) * bpd;
    bitmap = desc + 1 + (group % gpd) * bpg;
    entry_blk = bitmap + 1 + goff / epb;
    if (bmap_lookup(fs, &fs->ifile, 0, entry_blk, &ptr) != 0)
        return -1;
    if (dat_translate(fs, ptr, &phys) != 0)
        return -1;
    blk = malloc(fs->bsize);
    if (!blk)
        return -1;
    if (read_phys(fs, phys, blk) != 0) {
        free(blk);
        return -1;
    }
    parse_inode(blk + (goff % epb) * fs->inode_size, out);
    free(blk);
    return out->mode ? 0 : -1;
}

static int read_user_bytes(nilfs_fs *fs, const nilfs_inode *ino, uint64_t off, void *buf, size_t n, size_t *got)
{
    uint8_t *p = buf;
    size_t left;
    *got = 0;
    if (off >= ino->size)
        return 0;
    if (off + n > ino->size)
        n = (size_t)(ino->size - off);
    left = n;
    while (left) {
        uint8_t *blk = malloc(fs->bsize);
        uint64_t b = off / fs->bsize;
        uint32_t inner = (uint32_t)(off % fs->bsize);
        size_t chunk = fs->bsize - inner;
        if (!blk)
            return -1;
        if (chunk > left)
            chunk = left;
        if (read_file_block(fs, ino, 0, b, blk) != 0) {
            free(blk);
            return -1;
        }
        memcpy(p, blk + inner, chunk);
        free(blk);
        p += chunk;
        off += chunk;
        left -= chunk;
    }
    *got = n;
    return 0;
}

static int walk_dir(nilfs_fs *fs, const nilfs_inode *dir, const char *want, uint64_t *ino_out,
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
    if (dir->size && read_user_bytes(fs, dir, 0, data, (size_t)dir->size, &got) != 0) {
        free(data);
        return -1;
    }
    while (off + 8 <= got) {
        uint64_t ino = fm_le64(data + off);
        uint16_t reclen = fm_le16(data + off + 8);
        uint8_t namlen = data[off + 10];
        char name[256];
        if (reclen < 12 || off + reclen > got)
            break;
        if (ino && namlen && (unsigned)namlen + 1u < sizeof name && 12u + namlen <= reclen) {
            memcpy(name, data + off + 12, namlen);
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

static int lookup_path(nilfs_fs *fs, const char *path, nilfs_inode *ino, uint64_t *nr)
{
    char tmp[4096];
    char *save = NULL;
    char *tok;
    uint64_t cur = NILFS_ROOT;
    if (ifile_inode(fs, cur, ino) != 0)
        return -1;
    if (!path || !path[0] || strcmp(path, "/") == 0) {
        if (nr)
            *nr = cur;
        return 0;
    }
    snprintf(tmp, sizeof tmp, "%s", path);
    tok = strtok_r(tmp, "/", &save);
    while (tok) {
        uint64_t next = 0;
        if (strcmp(tok, ".") == 0) {
            tok = strtok_r(NULL, "/", &save);
            continue;
        }
        if (walk_dir(fs, ino, tok, &next, NULL, NULL) != 0)
            return -1;
        cur = next;
        if (ifile_inode(fs, cur, ino) != 0)
            return -1;
        tok = strtok_r(NULL, "/", &save);
    }
    if (nr)
        *nr = cur;
    return 0;
}

static int load_checkpoint(nilfs_fs *fs)
{
    uint32_t epb = fs->bsize / fs->cp_size;
    uint32_t first = (24 + fs->cp_size - 1) / fs->cp_size;
    uint64_t tcno, blkoff, idx;
    uint8_t *raw;
    if (!epb || !fs->last_cno)
        return -1;
    tcno = fs->last_cno + first - 1;
    blkoff = tcno / epb;
    idx = tcno % epb;
    raw = malloc(fs->cp_size);
    if (!raw)
        return -1;
    if (read_mdt_bytes(fs, &fs->cpfile, 0, blkoff * fs->bsize + idx * fs->cp_size, raw, fs->cp_size) != 0) {
        free(raw);
        return -1;
    }
    parse_inode(raw + 64, &fs->ifile);
    free(raw);
    return fs->ifile.mode || fs->ifile.size ? 0 : -1;
}

static int open_nilfs(nilfs_fs *fs)
{
    uint8_t sb[1024];
    uint8_t sum[128];
    uint8_t *sr;
    uint32_t nblocks;
    uint16_t flags;
    uint64_t sr_blk;
    if (pread_full(fs->fd, sb, sizeof sb, 1024) != 0)
        return -1;
    if (fm_le16(sb + 6) != 0x3434)
        return -1;
    {
        uint32_t log_bsize = fm_le32(sb + 20);
        if (log_bsize > 6)
            return -1;
        fs->bsize = 1u << (log_bsize + 10);
    }
    fs->last_cno = fm_le64(sb + 56);
    fs->last_pseg = fm_le64(sb + 64);
    fs->inode_size = fm_le16(sb + 144);
    fs->dat_entry = fm_le16(sb + 146);
    fs->cp_size = fm_le16(sb + 148);
    if (fs->bsize < 1024 || fs->bsize > 65536)
        return -1;
    if (fs->inode_size < 128)
        fs->inode_size = 128;
    if (fs->inode_size > fs->bsize || 16u + 2u * fs->inode_size > fs->bsize)
        return -1;
    if (fs->dat_entry < 32)
        fs->dat_entry = 32;
    if (fs->dat_entry > fs->bsize)
        return -1;
    if (fs->cp_size < 192)
        fs->cp_size = 192;
    if (fs->cp_size > fs->bsize)
        return -1;
    if (pread_full(fs->fd, sum, sizeof sum, (off_t)fs->last_pseg * fs->bsize) != 0)
        return -1;
    if (fm_le32(sum + 8) != 0x1eaffa11u)
        return -1;
    flags = fm_le16(sum + 14);
    nblocks = fm_le32(sum + 40);
    if (!(flags & 4) || nblocks < 2)
        return -1;
    sr_blk = fs->last_pseg + nblocks - 1;
    sr = malloc(fs->bsize);
    if (!sr)
        return -1;
    if (read_phys(fs, sr_blk, sr) != 0) {
        free(sr);
        return -1;
    }
    parse_inode(sr + 16, &fs->dat);
    parse_inode(sr + 16 + fs->inode_size, &fs->cpfile);
    free(sr);
    fs->dat_phys = 1;
    return load_checkpoint(fs);
}

static void *nilfs_open_dev(const char *dev, char *err, size_t errlen)
{
    nilfs_fs *fs = calloc(1, sizeof *fs);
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
    if (open_nilfs(fs) != 0) {
        snprintf(err, errlen, "nilfs2 filesystem cannot be read");
        close(fs->fd);
        free(fs);
        return NULL;
    }
    return fs;
}

static void nilfs_close_dev(void *priv)
{
    nilfs_fs *fs = priv;
    int i;
    if (!fs)
        return;
    for (i = 0; i < fs->nopen; i++)
        free(fs->open[i]);
    if (fs->fd >= 0)
        close(fs->fd);
    free(fs);
}

static int nilfs_getattr_dev(void *priv, const char *path, struct stat *st)
{
    nilfs_inode ino;
    uint64_t nr = 0;
    if (lookup_path(priv, path, &ino, &nr) != 0)
        return -ENOENT;
    memset(st, 0, sizeof *st);
    st->st_mode = ino.mode;
    st->st_nlink = ino.nlink ? ino.nlink : 1;
    st->st_uid = ino.uid;
    st->st_gid = ino.gid;
    st->st_size = (off_t)ino.size;
    st->st_ino = (ino_t)nr;
    st->st_blksize = (blksize_t)((nilfs_fs *)priv)->bsize;
    st->st_mtime = ino.mtime;
    st->st_ctime = ino.mtime;
    st->st_atime = ino.mtime;
    return 0;
}

static int nilfs_readdir_dev(void *priv, const char *path, int (*cb)(void *, const char *), void *user)
{
    nilfs_inode ino;
    if (lookup_path(priv, path, &ino, NULL) != 0)
        return -ENOENT;
    if (!S_ISDIR(ino.mode))
        return -ENOTDIR;
    return walk_dir(priv, &ino, NULL, NULL, cb, user) == 0 ? 0 : -EIO;
}

static int nilfs_readlink_dev(void *priv, const char *path, char *buf, size_t buflen)
{
    nilfs_inode ino;
    size_t got = 0;
    if (!buflen)
        return -EINVAL;
    if (lookup_path(priv, path, &ino, NULL) != 0)
        return -ENOENT;
    if (!S_ISLNK(ino.mode))
        return -EINVAL;
    if (read_user_bytes(priv, &ino, 0, buf, buflen - 1, &got) != 0)
        return -EIO;
    buf[got] = '\0';
    return 0;
}

static int nilfs_open_file_dev(void *priv, const char *path, uint64_t *fh)
{
    nilfs_fs *fs = priv;
    nilfs_inode ino;
    uint64_t nr = 0;
    nilfs_file *slot;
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

static int nilfs_pread_dev(void *priv, uint64_t fh, void *buf, size_t n, off_t off)
{
    nilfs_fs *fs = priv;
    nilfs_inode ino;
    size_t got = 0;
    if (fh == 0 || fh > (uint64_t)fs->nopen || !fs->open[fh - 1] || off < 0)
        return -EBADF;
    if (ifile_inode(fs, fs->open[fh - 1]->ino, &ino) != 0)
        return -EIO;
    if (read_user_bytes(fs, &ino, (uint64_t)off, buf, n, &got) != 0)
        return -EIO;
    return (int)got;
}

static void nilfs_release_dev(void *priv, uint64_t fh)
{
    nilfs_fs *fs = priv;
    if (fh == 0 || fh > (uint64_t)fs->nopen)
        return;
    free(fs->open[fh - 1]);
    fs->open[fh - 1] = NULL;
}

static void nilfs_meta_dev(void *priv, const char *path, FILE *fp)
{
    nilfs_inode ino;
    uint64_t nr = 0;
    if (lookup_path(priv, path, &ino, &nr) != 0)
        return;
    fprintf(fp, ",\"ino\":%llu,\"links\":%u", (unsigned long long)nr, ino.nlink);
}

static const char *nilfs_names[] = {"nilfs2", "nilfs", NULL};

const char **fm_nilfs_names(void)
{
    return nilfs_names;
}
void *fm_nilfs_open(const char *dev, char *err, size_t errlen)
{
    return nilfs_open_dev(dev, err, errlen);
}
void fm_nilfs_close(void *priv)
{
    nilfs_close_dev(priv);
}
int fm_nilfs_getattr(void *priv, const char *path, struct stat *st)
{
    return nilfs_getattr_dev(priv, path, st);
}
int fm_nilfs_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user)
{
    return nilfs_readdir_dev(priv, path, cb, user);
}
int fm_nilfs_readlink(void *priv, const char *path, char *buf, size_t buflen)
{
    return nilfs_readlink_dev(priv, path, buf, buflen);
}
int fm_nilfs_open_file(void *priv, const char *path, uint64_t *fh)
{
    return nilfs_open_file_dev(priv, path, fh);
}
int fm_nilfs_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off)
{
    return nilfs_pread_dev(priv, fh, buf, n, off);
}
void fm_nilfs_release(void *priv, uint64_t fh)
{
    nilfs_release_dev(priv, fh);
}
void fm_nilfs_meta(void *priv, const char *path, FILE *fp)
{
    nilfs_meta_dev(priv, path, fp);
}
