#include "internal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* In-tree ext2/ext3/ext4 reader. Layout follows the public ext4 on-disk
   specification. The volume is opened read-only. The journal is not replayed.
   A damaged inode, extent, or directory entry is skipped instead of aborting
   the rest of the volume. */

#define EXT_MAGIC 0xef53u
#define EXT_ROOT 2u
#define EXTENTS_FL 0x00080000u
#define INLINE_FL 0x10000000u
#define EXT_MAGIC_EXT 0xf30au
#define INCOMPAT_FILETYPE 0x0002u
#define INCOMPAT_EXTENTS 0x0040u
#define INCOMPAT_64BIT 0x0080u
#define RO_HUGE_FILE 0x0008u
#define MAX_DEPTH 5
#define MAX_PATH 64
#define MAX_GROUPS 1048576u

typedef struct ext_inode {
    uint16_t mode;
    uint16_t uid;
    uint32_t size_lo;
    uint32_t atime;
    uint32_t ctime;
    uint32_t mtime;
    uint32_t dtime;
    uint16_t gid;
    uint16_t links;
    uint32_t blocks_lo;
    uint32_t flags;
    uint32_t block[15];
    uint32_t generation;
    uint32_t file_acl;
    uint32_t size_hi;
    uint16_t extra_isize;
    uint32_t ctime_extra;
    uint32_t mtime_extra;
    uint32_t atime_extra;
    uint32_t crtime;
    uint32_t crtime_extra;
    uint16_t blocks_hi;
    uint16_t file_acl_hi;
    uint16_t uid_hi;
    uint16_t gid_hi;
    uint32_t projid;
    uint8_t raw[256];
    uint16_t raw_len;
} ext_inode;

typedef struct ext_file {
    uint32_t ino;
    uint64_t size;
} ext_file;

typedef struct ext_fs {
    int fd;
    uint32_t bsize;
    uint32_t inodes_count;
    uint64_t blocks_count;
    uint32_t first_data;
    uint32_t blocks_per_group;
    uint32_t inodes_per_group;
    uint16_t inode_size;
    uint16_t desc_size;
    uint32_t groups;
    uint32_t incompat;
    uint32_t ro_compat;
    uint64_t size;
    ext_file *open[64];
    int nopen;
} ext_fs;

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

static int read_block(const ext_fs *e, uint64_t block, uint8_t *buf)
{
    uint64_t off;
    if (block >= e->blocks_count)
        return -1;
    off = block * (uint64_t)e->bsize;
    if (off + e->bsize > e->size)
        return -1;
    return pread_full(e->fd, buf, e->bsize, (off_t)off);
}

static uint64_t inode_size_of(const ext_fs *e, const ext_inode *ino)
{
    uint64_t size = ino->size_lo;
    if ((ino->mode & S_IFMT) == S_IFREG && (e->ro_compat & RO_HUGE_FILE))
        size |= (uint64_t)ino->size_hi << 32;
    return size;
}

static int read_inode(const ext_fs *e, uint32_t ino, ext_inode *out)
{
    uint32_t group;
    uint32_t index;
    uint8_t gd[64];
    uint64_t table;
    uint64_t off;
    uint8_t raw[256];
    uint16_t nread;

    memset(out, 0, sizeof *out);
    if (ino == 0 || ino > e->inodes_count)
        return -1;
    group = (ino - 1) / e->inodes_per_group;
    index = (ino - 1) % e->inodes_per_group;
    if (group >= e->groups)
        return -1;
    off = (uint64_t)(e->first_data + 1) * e->bsize + (uint64_t)group * e->desc_size;
    if (e->bsize == 1024)
        off = 2048 + (uint64_t)group * e->desc_size;
    if (off + e->desc_size > e->size || e->desc_size > sizeof gd)
        return -1;
    if (pread_full(e->fd, gd, e->desc_size, (off_t)off) != 0)
        return -1;
    table = fm_le32(gd + 8);
    if (e->desc_size >= 64)
        table |= (uint64_t)fm_le32(gd + 40) << 32;
    if (table == 0 || table >= e->blocks_count)
        return -1;
    off = table * (uint64_t)e->bsize + (uint64_t)index * e->inode_size;
    nread = e->inode_size > sizeof raw ? (uint16_t)sizeof raw : e->inode_size;
    if (off + nread > e->size || pread_full(e->fd, raw, nread, (off_t)off) != 0)
        return -1;
    memcpy(out->raw, raw, nread);
    out->raw_len = nread;
    out->mode = fm_le16(raw);
    out->uid = fm_le16(raw + 2);
    out->size_lo = fm_le32(raw + 4);
    out->atime = fm_le32(raw + 8);
    out->ctime = fm_le32(raw + 12);
    out->mtime = fm_le32(raw + 16);
    out->dtime = fm_le32(raw + 20);
    out->gid = fm_le16(raw + 24);
    out->links = fm_le16(raw + 26);
    out->blocks_lo = fm_le32(raw + 28);
    out->flags = fm_le32(raw + 32);
    memcpy(out->block, raw + 40, 60);
    {
        int i;
        for (i = 0; i < 15; i++)
            out->block[i] = fm_le32(raw + 40 + i * 4);
    }
    out->generation = fm_le32(raw + 100);
    out->file_acl = fm_le32(raw + 104);
    out->size_hi = fm_le32(raw + 108);
    if (nread >= 132) {
        out->blocks_hi = fm_le16(raw + 116);
        out->file_acl_hi = fm_le16(raw + 118);
        out->uid_hi = fm_le16(raw + 120);
        out->gid_hi = fm_le16(raw + 122);
        out->extra_isize = fm_le16(raw + 128);
        if (out->extra_isize >= 8 && nread >= 136)
            out->ctime_extra = fm_le32(raw + 132);
        if (out->extra_isize >= 12 && nread >= 140)
            out->mtime_extra = fm_le32(raw + 136);
        if (out->extra_isize >= 16 && nread >= 144)
            out->atime_extra = fm_le32(raw + 140);
        if (out->extra_isize >= 24 && nread >= 152) {
            out->crtime = fm_le32(raw + 144);
            out->crtime_extra = fm_le32(raw + 148);
        }
        if (out->extra_isize >= 32 && nread >= 160)
            out->projid = fm_le32(raw + 156);
    }
    return 0;
}

static void ext_time(uint32_t base, uint32_t extra, int have, time_t *sec, long *nsec)
{
    uint64_t t = base;
    if (have) {
        t |= (uint64_t)(extra & 3u) << 32;
        *nsec = (long)(extra >> 2);
    } else {
        *nsec = 0;
    }
    *sec = (time_t)t;
}

static void fill_stat(const ext_fs *e, uint32_t ino, const ext_inode *inode, struct stat *st)
{
    memset(st, 0, sizeof *st);
    st->st_ino = ino;
    st->st_mode = inode->mode;
    st->st_nlink = inode->links ? inode->links : 1;
    st->st_uid = inode->uid | ((uint32_t)inode->uid_hi << 16);
    st->st_gid = inode->gid | ((uint32_t)inode->gid_hi << 16);
    st->st_size = (off_t)inode_size_of(e, inode);
    st->st_blocks = (blkcnt_t)(inode->blocks_lo | ((uint64_t)inode->blocks_hi << 32));
    st->st_blksize = (blksize_t)e->bsize;
    ext_time(inode->atime, inode->atime_extra, inode->extra_isize >= 16, &st->st_atim.tv_sec, &st->st_atim.tv_nsec);
    ext_time(inode->mtime, inode->mtime_extra, inode->extra_isize >= 12, &st->st_mtim.tv_sec, &st->st_mtim.tv_nsec);
    ext_time(inode->ctime, inode->ctime_extra, inode->extra_isize >= 8, &st->st_ctim.tv_sec, &st->st_ctim.tv_nsec);
}

static int map_extent(const ext_fs *e, const uint8_t *node, size_t nlen, uint32_t file_block, uint64_t *phys,
                      int depth)
{
    uint16_t magic;
    uint16_t entries;
    uint16_t i;
    if (depth > MAX_DEPTH || nlen < 12)
        return -1;
    magic = fm_le16(node);
    entries = fm_le16(node + 2);
    if (magic != EXT_MAGIC_EXT || entries > (nlen - 12) / 12)
        return -1;
    if (fm_le16(node + 6) == 0) {
        for (i = 0; i < entries; i++) {
            const uint8_t *ex = node + 12 + i * 12;
            uint32_t start = fm_le32(ex);
            uint16_t len = fm_le16(ex + 4);
            uint64_t dest = fm_le32(ex + 8) | ((uint64_t)fm_le16(ex + 6) << 32);
            if (len > 32768)
                len = (uint16_t)(len - 32768);
            if (file_block >= start && (uint32_t)(file_block - start) < len) {
                *phys = dest + (file_block - start);
                return dest ? 0 : 1;
            }
        }
        *phys = 0;
        return 1;
    }
    for (i = 0; i < entries; i++) {
        const uint8_t *ix = node + 12 + i * 12;
        uint32_t start = fm_le32(ix);
        uint64_t leaf = fm_le32(ix + 4) | ((uint64_t)fm_le16(ix + 8) << 32);
        uint32_t next = i + 1 < entries ? fm_le32(node + 12 + (i + 1) * 12) : 0xffffffffu;
        uint8_t *child;
        int rc;
        if (file_block < start || file_block >= next)
            continue;
        if (leaf == 0 || leaf >= e->blocks_count)
            return -1;
        child = malloc(e->bsize);
        if (!child)
            return -1;
        if (read_block(e, leaf, child) != 0) {
            free(child);
            return -1;
        }
        rc = map_extent(e, child, e->bsize, file_block, phys, depth + 1);
        free(child);
        return rc;
    }
    *phys = 0;
    return 1;
}

static int map_indirect(const ext_fs *e, uint32_t block, uint32_t index, int level, uint64_t *phys)
{
    uint8_t *buf;
    uint32_t per;
    uint32_t slot;
    uint32_t next;
    int rc;
    if (block == 0 || block >= e->blocks_count || level < 1 || level > 3)
        return -1;
    buf = malloc(e->bsize);
    if (!buf)
        return -1;
    if (read_block(e, block, buf) != 0) {
        free(buf);
        return -1;
    }
    per = e->bsize / 4;
    if (level == 1) {
        if (index >= per) {
            free(buf);
            return -1;
        }
        *phys = fm_le32(buf + index * 4);
        free(buf);
        return *phys ? 0 : 1;
    }
    {
        uint32_t span = 1;
        int i;
        for (i = 1; i < level; i++)
            span *= per;
        if (span == 0) {
            free(buf);
            return -1;
        }
        slot = index / span;
        next = index % span;
    }
    if (slot >= per) {
        free(buf);
        return -1;
    }
    rc = map_indirect(e, fm_le32(buf + slot * 4), next, level - 1, phys);
    free(buf);
    return rc;
}

static int map_file_block(const ext_fs *e, const ext_inode *ino, uint32_t file_block, uint64_t *phys)
{
    uint32_t per = e->bsize / 4;
    *phys = 0;
    if (ino->flags & EXTENTS_FL)
        return map_extent(e, ino->raw + 40, 60, file_block, phys, 0);
    if (file_block < 12) {
        *phys = ino->block[file_block];
        return *phys ? 0 : 1;
    }
    file_block -= 12;
    if (file_block < per)
        return map_indirect(e, ino->block[12], file_block, 1, phys);
    file_block -= per;
    if (file_block < per * per)
        return map_indirect(e, ino->block[13], file_block, 2, phys);
    file_block -= per * per;
    return map_indirect(e, ino->block[14], file_block, 3, phys);
}

static int read_inode_bytes(const ext_fs *e, const ext_inode *ino, uint64_t off, void *buf, size_t n)
{
    uint8_t *out = buf;
    uint8_t *block;
    uint64_t size = inode_size_of(e, ino);
    if (off >= size)
        return 0;
    if (off + n > size)
        n = (size_t)(size - off);
    if ((ino->flags & INLINE_FL) && ino->raw_len > 40) {
        size_t avail = ino->raw_len > 160 ? 60 : (size_t)(ino->raw_len - 40);
        if (off >= avail)
            return 0;
        if (off + n > avail)
            n = avail - (size_t)off;
        memcpy(out, ino->raw + 40 + off, n);
        return (int)n;
    }
    block = malloc(e->bsize);
    if (!block)
        return -1;
    {
        size_t done = 0;
        while (done < n) {
            uint64_t pos = off + done;
            uint64_t fb64 = pos / e->bsize;
            uint32_t fb;
            if (fb64 > 0xffffffffull) {
                free(block);
                return -1;
            }
            fb = (uint32_t)fb64;
            uint32_t inner = (uint32_t)(pos % e->bsize);
            size_t chunk = e->bsize - inner;
            uint64_t phys = 0;
            int mapped;
            if (chunk > n - done)
                chunk = n - done;
            mapped = map_file_block(e, ino, fb, &phys);
            if (mapped < 0) {
                free(block);
                return -1;
            }
            if (mapped > 0 || phys == 0) {
                memset(out + done, 0, chunk); /* hole */
            } else if (phys >= e->blocks_count || read_block(e, phys, block) != 0) {
                /* A block that cannot be read is an error, never a run of zeros. */
                free(block);
                return -1;
            } else {
                memcpy(out + done, block + inner, chunk);
            }
            done += chunk;
        }
        free(block);
        return (int)done;
    }
}

static int lookup_name(const ext_fs *e, uint32_t dir_ino, const char *name, uint32_t *out)
{
    ext_inode dir;
    uint8_t *block;
    uint64_t size;
    uint64_t off = 0;
    if (read_inode(e, dir_ino, &dir) != 0 || (dir.mode & S_IFMT) != S_IFDIR)
        return -1;
    size = inode_size_of(e, &dir);
    block = malloc(e->bsize);
    if (!block)
        return -1;
    while (off < size) {
        uint32_t inner = 0;
        int got = read_inode_bytes(e, &dir, off, block, e->bsize);
        if (got <= 0)
            break;
        while (inner + 8 <= (uint32_t)got) {
            uint32_t ino = fm_le32(block + inner);
            uint16_t rec = fm_le16(block + inner + 4);
            uint8_t nlen = block[inner + 6];
            if (rec < 8 || inner + rec > (uint32_t)got)
                break;
            if (ino && nlen && inner + 8 + nlen <= (uint32_t)got && nlen == strlen(name) &&
                memcmp(block + inner + 8, name, nlen) == 0) {
                *out = ino;
                free(block);
                return 0;
            }
            inner += rec;
        }
        off += e->bsize;
    }
    free(block);
    return -1;
}

static int resolve_path(const ext_fs *e, const char *path, uint32_t *ino, ext_inode *inode)
{
    char tmp[4096];
    char *save = NULL;
    char *tok;
    uint32_t cur = EXT_ROOT;
    int depth = 0;
    if (!path || !path[0] || strcmp(path, "/") == 0) {
        *ino = EXT_ROOT;
        return read_inode(e, EXT_ROOT, inode);
    }
    if (strlen(path) >= sizeof tmp)
        return -1;
    snprintf(tmp, sizeof tmp, "%s", path);
    tok = strtok_r(tmp, "/", &save);
    while (tok) {
        if (++depth > MAX_PATH || strcmp(tok, ".") == 0) {
            tok = strtok_r(NULL, "/", &save);
            continue;
        }
        if (strcmp(tok, "..") == 0) {
            tok = strtok_r(NULL, "/", &save);
            continue;
        }
        if (lookup_name(e, cur, tok, &cur) != 0)
            return -1;
        tok = strtok_r(NULL, "/", &save);
    }
    *ino = cur;
    return read_inode(e, cur, inode);
}

static void *ext_open(const char *dev, char *err, size_t errlen)
{
    ext_fs *e = calloc(1, sizeof *e);
    uint8_t sb[1024];
    off_t end;
    uint32_t log_bsize;
    if (!e) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    e->fd = open(dev, O_RDONLY | O_CLOEXEC);
    if (e->fd < 0) {
        snprintf(err, errlen, "cannot open %s: %s", dev, strerror(errno));
        free(e);
        return NULL;
    }
    end = lseek(e->fd, 0, SEEK_END);
    if (end < 2048 || pread_full(e->fd, sb, sizeof sb, 1024) != 0 || fm_le16(sb + 56) != EXT_MAGIC) {
        snprintf(err, errlen, "not an ext2/ext3/ext4 volume");
        close(e->fd);
        free(e);
        return NULL;
    }
    e->size = (uint64_t)end;
    e->inodes_count = fm_le32(sb);
    e->blocks_count = fm_le32(sb + 4);
    e->first_data = fm_le32(sb + 20);
    log_bsize = fm_le32(sb + 24);
    e->blocks_per_group = fm_le32(sb + 32);
    e->inodes_per_group = fm_le32(sb + 40);
    e->inode_size = fm_le16(sb + 88);
    e->incompat = fm_le32(sb + 96);
    e->ro_compat = fm_le32(sb + 100);
    if (fm_le32(sb + 76) >= 1 && e->inode_size == 0)
        e->inode_size = 128;
    if (e->inode_size < 128)
        e->inode_size = 128;
    e->desc_size = 32;
    if ((e->incompat & INCOMPAT_64BIT) && fm_le16(sb + 254) >= 64)
        e->desc_size = fm_le16(sb + 254);
    if (log_bsize > 6) {
        snprintf(err, errlen, "ext block size is not usable");
        close(e->fd);
        free(e);
        return NULL;
    }
    e->bsize = 1024u << log_bsize;
    if (e->incompat & INCOMPAT_64BIT)
        e->blocks_count |= (uint64_t)fm_le32(sb + 336) << 32;
    if (e->bsize < 1024 || e->bsize > 65536 || e->inodes_per_group == 0 || e->blocks_per_group == 0 ||
        e->inode_size > 256 || e->desc_size > 64 || e->inodes_count == 0) {
        snprintf(err, errlen, "ext superblock fields are not usable");
        close(e->fd);
        free(e);
        return NULL;
    }
    if (e->blocks_count <= e->first_data) {
        snprintf(err, errlen, "ext block count is not usable");
        close(e->fd);
        free(e);
        return NULL;
    }
    e->groups = (uint32_t)((e->blocks_count - e->first_data + e->blocks_per_group - 1) / e->blocks_per_group);
    if (e->groups == 0 || e->groups > MAX_GROUPS) {
        snprintf(err, errlen, "ext group count is not usable");
        close(e->fd);
        free(e);
        return NULL;
    }
    return e;
}

static void ext_close(void *priv)
{
    ext_fs *e = priv;
    int i;
    if (!e)
        return;
    for (i = 0; i < e->nopen; i++)
        free(e->open[i]);
    close(e->fd);
    free(e);
}

static int ext_getattr(void *priv, const char *path, struct stat *st)
{
    ext_fs *e = priv;
    ext_inode inode;
    uint32_t ino;
    if (resolve_path(e, path, &ino, &inode) != 0)
        return -ENOENT;
    fill_stat(e, ino, &inode, st);
    return 0;
}

static int ext_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user)
{
    ext_fs *e = priv;
    ext_inode dir;
    uint32_t ino;
    uint8_t *block;
    uint64_t size;
    uint64_t off = 0;
    if (resolve_path(e, path, &ino, &dir) != 0)
        return -ENOENT;
    if ((dir.mode & S_IFMT) != S_IFDIR)
        return -ENOTDIR;
    size = inode_size_of(e, &dir);
    block = malloc(e->bsize);
    if (!block)
        return -ENOMEM;
    while (off < size) {
        uint32_t inner = 0;
        int got = read_inode_bytes(e, &dir, off, block, e->bsize);
        if (got <= 0)
            break;
        while (inner + 8 <= (uint32_t)got) {
            uint32_t child = fm_le32(block + inner);
            uint16_t rec = fm_le16(block + inner + 4);
            uint8_t nlen = block[inner + 6];
            char name[256];
            if (rec < 8 || inner + rec > (uint32_t)got)
                break;
            if (child && nlen && inner + 8 + nlen <= (uint32_t)got) {
                memcpy(name, block + inner + 8, nlen);
                name[nlen] = '\0';
                if (strcmp(name, ".") != 0 && strcmp(name, "..") != 0 && cb(user, name) != 0) {
                    free(block);
                    return 0;
                }
            }
            inner += rec;
        }
        off += e->bsize;
    }
    free(block);
    return 0;
}

static int ext_readlink(void *priv, const char *path, char *buf, size_t buflen)
{
    ext_fs *e = priv;
    ext_inode inode;
    uint32_t ino;
    uint64_t size;
    int n;
    if (buflen == 0)
        return -EINVAL;
    if (resolve_path(e, path, &ino, &inode) != 0)
        return -ENOENT;
    if ((inode.mode & S_IFMT) != S_IFLNK)
        return -EINVAL;
    size = inode_size_of(e, &inode);
    if (size >= buflen)
        size = buflen - 1;
    if (size < 60 && !(inode.flags & EXTENTS_FL) && inode.blocks_lo == 0) {
        memcpy(buf, inode.raw + 40, (size_t)size);
        buf[size] = '\0';
        return 0;
    }
    n = read_inode_bytes(e, &inode, 0, buf, (size_t)size);
    if (n < 0)
        return -EIO;
    buf[n] = '\0';
    return 0;
}

static int ext_open_file(void *priv, const char *path, uint64_t *fh)
{
    ext_fs *e = priv;
    ext_inode inode;
    uint32_t ino;
    ext_file *slot;
    int i;
    if (resolve_path(e, path, &ino, &inode) != 0)
        return -ENOENT;
    if ((inode.mode & S_IFMT) == S_IFDIR)
        return -EISDIR;
    if ((inode.mode & S_IFMT) != S_IFREG)
        return -EPERM;
    for (i = 0; i < e->nopen; i++) {
        if (!e->open[i])
            break;
    }
    if (i == e->nopen) {
        if (e->nopen >= (int)(sizeof e->open / sizeof e->open[0]))
            return -EMFILE;
        e->nopen++;
    }
    slot = calloc(1, sizeof *slot);
    if (!slot)
        return -ENOMEM;
    slot->ino = ino;
    slot->size = inode_size_of(e, &inode);
    e->open[i] = slot;
    *fh = (uint64_t)i + 1;
    return 0;
}

static int ext_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off)
{
    ext_fs *e = priv;
    ext_file *slot;
    ext_inode inode;
    if (fh == 0 || fh > (uint64_t)e->nopen || !e->open[fh - 1])
        return -EBADF;
    slot = e->open[fh - 1];
    if (off < 0)
        return -EINVAL;
    if (read_inode(e, slot->ino, &inode) != 0)
        return -EIO;
    return read_inode_bytes(e, &inode, (uint64_t)off, buf, n);
}

static void ext_release(void *priv, uint64_t fh)
{
    ext_fs *e = priv;
    if (fh == 0 || fh > (uint64_t)e->nopen)
        return;
    free(e->open[fh - 1]);
    e->open[fh - 1] = NULL;
}

static const char *ext_names[] = {"ext2", "ext3", "ext4", NULL};

const char **fm_ext_names(void)
{
    return ext_names;
}
void *fm_ext_open(const char *dev, char *err, size_t errlen)
{
    return ext_open(dev, err, errlen);
}
void fm_ext_close(void *priv)
{
    ext_close(priv);
}
int fm_ext_getattr(void *priv, const char *path, struct stat *st)
{
    return ext_getattr(priv, path, st);
}
int fm_ext_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user)
{
    return ext_readdir(priv, path, cb, user);
}
int fm_ext_readlink(void *priv, const char *path, char *buf, size_t buflen)
{
    return ext_readlink(priv, path, buf, buflen);
}
int fm_ext_open_file(void *priv, const char *path, uint64_t *fh)
{
    return ext_open_file(priv, path, fh);
}
int fm_ext_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off)
{
    return ext_pread(priv, fh, buf, n, off);
}
void fm_ext_release(void *priv, uint64_t fh)
{
    ext_release(priv, fh);
}
void fm_ext_meta(void *priv, const char *path, FILE *fp)
{
    ext_fs *e = priv;
    ext_inode inode;
    uint32_t ino;
    time_t sec;
    long nsec;
    uint64_t blocks;
    if (resolve_path(e, path, &ino, &inode) != 0)
        return;
    blocks = inode.blocks_lo | ((uint64_t)inode.blocks_hi << 32);
    fprintf(fp,
            ",\"flags\":\"0x%x\",\"generation\":%u,\"links\":%u,\"blocks\":%llu,\"block_size\":%u,\"dtime\":%u,"
            "\"file_acl\":%u",
            inode.flags, inode.generation, inode.links, (unsigned long long)blocks, e->bsize, inode.dtime,
            inode.file_acl | ((uint32_t)inode.file_acl_hi << 16));
    if (inode.extra_isize >= 24) {
        ext_time(inode.crtime, inode.crtime_extra, 1, &sec, &nsec);
        fprintf(fp, ",\"crtime\":%lld,\"crtime_nsec\":%ld", (long long)sec, nsec);
    }
    if (inode.extra_isize >= 32)
        fprintf(fp, ",\"projid\":%u", inode.projid);
}
