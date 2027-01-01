#include "internal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define RS_ROOT 2u
#define RS_MAX_ITEMS 65536

typedef struct rs_item {
    uint32_t dir_id;
    uint32_t objectid;
    uint64_t offset;
    int type;
    uint16_t len;
    uint16_t loc;
    uint16_t version;
    uint32_t block;
} rs_item;

typedef struct rs_file {
    uint32_t dir_id;
    uint32_t objectid;
    uint64_t size;
    uint16_t mode;
} rs_file;

typedef struct rs_fs {
    int fd;
    uint32_t bsize;
    uint32_t root;
    uint32_t nblocks;
    int v36;
    rs_item *items;
    int nitems;
    rs_file *open[32];
    int nopen;
} rs_fs;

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

static int key_type(int v36, const uint8_t *key)
{
    if (v36) {
        uint64_t v = fm_le64(key + 8);
        unsigned t = (unsigned)(v >> 60);
        return t <= 3 ? (int)t : 15;
    }
    {
        uint32_t u = fm_le32(key + 12);
        if (u == 0)
            return 0;
        if (u == 0xfffffffeu)
            return 1;
        if (u == 0xffffffffu)
            return 2;
        if (u == 500)
            return 3;
        return 15;
    }
}

static uint64_t key_off(int v36, const uint8_t *key)
{
    if (v36)
        return fm_le64(key + 8) & ((1ull << 60) - 1);
    return fm_le32(key + 8);
}

static int read_block(rs_fs *fs, uint32_t blk, uint8_t *buf)
{
    if (!blk || blk >= fs->nblocks)
        return -1;
    return pread_full(fs->fd, buf, fs->bsize, (off_t)blk * fs->bsize);
}

static int add_item(rs_fs *fs, const rs_item *it)
{
    rs_item *nitems;
    if (fs->nitems >= RS_MAX_ITEMS)
        return 0;
    nitems = realloc(fs->items, (size_t)(fs->nitems + 1) * sizeof *nitems);
    if (!nitems)
        return -1;
    fs->items = nitems;
    fs->items[fs->nitems++] = *it;
    return 0;
}

static int walk_tree(rs_fs *fs, uint32_t blk, int depth)
{
    uint8_t *buf;
    uint16_t level, nitems, i;
    if (depth > 8)
        return 0;
    buf = malloc(fs->bsize);
    if (!buf)
        return -1;
    if (read_block(fs, blk, buf) != 0) {
        free(buf);
        return 0;
    }
    level = fm_le16(buf);
    nitems = fm_le16(buf + 2);
    if (nitems > 512) {
        free(buf);
        return 0;
    }
    if (level == 1) {
        for (i = 0; i < nitems; i++) {
            const uint8_t *ih = buf + 24 + i * 24;
            rs_item it;
            if (24u + ((uint32_t)i + 1u) * 24u > fs->bsize)
                break;
            it.dir_id = fm_le32(ih);
            it.objectid = fm_le32(ih + 4);
            it.offset = key_off(fs->v36, ih);
            it.type = key_type(fs->v36, ih);
            it.version = fm_le16(ih + 22);
            it.len = fm_le16(ih + 18);
            it.loc = fm_le16(ih + 20);
            it.block = blk;
            if (it.loc + it.len <= fs->bsize)
                add_item(fs, &it);
        }
    } else if (level > 1 && level < 6) {
        uint32_t children = (uint32_t)nitems + 1;
        uint32_t base = 24 + (uint32_t)nitems * 16;
        for (i = 0; i < children; i++) {
            uint32_t child;
            if (base + (i + 1) * 8 > fs->bsize)
                break;
            child = fm_le32(buf + base + i * 8);
            walk_tree(fs, child, depth + 1);
        }
    }
    free(buf);
    return 0;
}

static int find_stat(rs_fs *fs, uint32_t objectid, rs_file *out)
{
    int i;
    memset(out, 0, sizeof *out);
    for (i = 0; i < fs->nitems; i++) {
        rs_item *it = &fs->items[i];
        uint8_t buf[4096];
        uint8_t *blk;
        if (it->objectid != objectid || it->type != 0)
            continue;
        blk = fs->bsize <= sizeof buf ? buf : malloc(fs->bsize);
        if (!blk)
            return -1;
        if (read_block(fs, it->block, blk) != 0) {
            if (blk != buf)
                free(blk);
            continue;
        }
        out->dir_id = it->dir_id;
        out->objectid = objectid;
        if (it->len < 12 || it->loc + it->len > fs->bsize) {
            if (blk != buf)
                free(blk);
            continue;
        }
        if (it->version == 0 || it->len == 32) {
            out->mode = fm_le16(blk + it->loc);
            out->size = fm_le32(blk + it->loc + 8);
        } else if (it->len >= 16) {
            out->mode = fm_le16(blk + it->loc);
            out->size = fm_le64(blk + it->loc + 8);
        } else {
            if (blk != buf)
                free(blk);
            continue;
        }
        if (blk != buf)
            free(blk);
        return out->mode ? 0 : -1;
    }
    return -1;
}

static int lookup_name(rs_fs *fs, uint32_t dir_id, const char *name, uint32_t *obj)
{
    int i;
    (void)dir_id;
    for (i = 0; i < fs->nitems; i++) {
        rs_item *it = &fs->items[i];
        uint8_t *blk;
        uint16_t nent, e;
        if (it->objectid != dir_id || it->type != 3)
            continue;
        blk = malloc(fs->bsize);
        if (!blk)
            return -1;
        if (read_block(fs, it->block, blk) != 0) {
            free(blk);
            continue;
        }
        nent = fm_le16(blk + 24 + /* cannot, use item */ 0);
        (void)nent;
        nent = 0;
        {
            /* entry count lives in item head; recover from scanned item by reading header */
            uint16_t n = fm_le16(blk + 2);
            uint16_t h;
            if (n > 512 || 24u + (uint32_t)n * 24u > fs->bsize) {
                free(blk);
                continue;
            }
            for (h = 0; h < n; h++) {
                const uint8_t *ih = blk + 24 + h * 24;
                if (fm_le32(ih + 4) == it->objectid && key_type(fs->v36, ih) == 3 &&
                    fm_le16(ih + 20) == it->loc) {
                    nent = fm_le16(ih + 16);
                    break;
                }
            }
        }
        if (nent > 256)
            nent = 256;
        if (it->loc + (uint32_t)nent * 16u > fs->bsize || it->loc + it->len > fs->bsize) {
            free(blk);
            continue;
        }
        for (e = 0; e < nent; e++) {
            const uint8_t *deh = blk + it->loc + e * 16;
            uint16_t loc = fm_le16(deh + 12);
            uint16_t state = fm_le16(deh + 14);
            uint16_t nlen;
            char ent[256];
            if (state & 4)
                continue;
            {
                uint16_t end = e ? fm_le16(blk + it->loc + (e - 1) * 16 + 12) : it->len;
                if (end < loc)
                    continue;
                nlen = end - loc;
            }
            if (!nlen || nlen >= sizeof ent)
                continue;
            if ((uint32_t)it->loc + loc + nlen > fs->bsize)
                continue;
            memcpy(ent, blk + it->loc + loc, nlen);
            ent[nlen] = '\0';
            {
                size_t z = strnlen(ent, nlen);
                ent[z] = '\0';
            }
            if (strcmp(ent, name) == 0) {
                *obj = fm_le32(deh + 8);
                free(blk);
                return 0;
            }
        }
        free(blk);
    }
    return -1;
}

static int list_dir(rs_fs *fs, uint32_t dir_id, int (*cb)(void *, const char *), void *user)
{
    int i;
    for (i = 0; i < fs->nitems; i++) {
        rs_item *it = &fs->items[i];
        uint8_t *blk;
        uint16_t nent = 0, e, n, h;
        if (it->objectid != dir_id || it->type != 3)
            continue;
        blk = malloc(fs->bsize);
        if (!blk)
            return -1;
        if (read_block(fs, it->block, blk) != 0) {
            free(blk);
            continue;
        }
        n = fm_le16(blk + 2);
        if (n > 512 || 24u + (uint32_t)n * 24u > fs->bsize) {
            free(blk);
            continue;
        }
        for (h = 0; h < n; h++) {
            const uint8_t *ih = blk + 24 + h * 24;
            if (fm_le16(ih + 20) == it->loc) {
                nent = fm_le16(ih + 16);
                break;
            }
        }
        if (nent > 256)
            nent = 256;
        if (it->loc + (uint32_t)nent * 16u > fs->bsize || it->loc + it->len > fs->bsize) {
            free(blk);
            continue;
        }
        for (e = 0; e < nent; e++) {
            const uint8_t *deh = blk + it->loc + e * 16;
            uint16_t loc = fm_le16(deh + 12);
            uint16_t state = fm_le16(deh + 14);
            uint16_t end = e ? fm_le16(blk + it->loc + (e - 1) * 16 + 12) : it->len;
            uint16_t nlen;
            char ent[256];
            if (state & 4)
                continue;
            if (end < loc)
                continue;
            nlen = end - loc;
            if (!nlen || nlen >= sizeof ent)
                continue;
            if ((uint32_t)it->loc + loc + nlen > fs->bsize)
                continue;
            memcpy(ent, blk + it->loc + loc, nlen);
            ent[nlen] = '\0';
            ent[strnlen(ent, nlen)] = '\0';
            if (!ent[0] || strcmp(ent, ".") == 0 || strcmp(ent, "..") == 0)
                continue;
            if (cb(user, ent) != 0) {
                free(blk);
                return 0;
            }
        }
        free(blk);
    }
    return 0;
}

static int lookup_path(rs_fs *fs, const char *path, rs_file *out)
{
    char tmp[4096];
    char *save = NULL;
    char *tok;
    uint32_t obj = RS_ROOT;
    if (find_stat(fs, obj, out) != 0)
        return -1;
    if (!path || !path[0] || strcmp(path, "/") == 0)
        return 0;
    snprintf(tmp, sizeof tmp, "%s", path);
    tok = strtok_r(tmp, "/", &save);
    while (tok) {
        uint32_t next = 0;
        if (strcmp(tok, ".") == 0) {
            tok = strtok_r(NULL, "/", &save);
            continue;
        }
        if (!S_ISDIR(out->mode))
            return -1;
        if (lookup_name(fs, obj, tok, &next) != 0)
            return -1;
        obj = next;
        if (find_stat(fs, obj, out) != 0)
            return -1;
        tok = strtok_r(NULL, "/", &save);
    }
    return 0;
}

static int read_file(rs_fs *fs, const rs_file *f, uint64_t off, void *buf, size_t n, size_t *got)
{
    uint8_t *out = buf;
    size_t left;
    int i;
    *got = 0;
    if (off >= f->size)
        return 0;
    if (off + n > f->size)
        n = (size_t)(f->size - off);
    left = n;
    memset(out, 0, n);
    for (i = 0; i < fs->nitems && left; i++) {
        rs_item *it = &fs->items[i];
        uint8_t *blk;
        if (it->objectid != f->objectid)
            continue;
        if (it->type != 1 && it->type != 2)
            continue;
        blk = malloc(fs->bsize);
        if (!blk)
            return -1;
        if (read_block(fs, it->block, blk) != 0) {
            /* the item that maps this file cannot be read: an error, not a hole */
            free(blk);
            return -1;
        }
        if (it->type == 2) {
            uint64_t start = it->offset ? it->offset - 1 : 0;
            uint64_t end = start + it->len;
            if (off < end && off + left > start) {
                uint64_t a = off > start ? off : start;
                uint64_t b = off + left < end ? off + left : end;
                memcpy(out + (a - off), blk + it->loc + (a - start), (size_t)(b - a));
            }
        } else {
            uint32_t nptr = it->len / 4;
            uint32_t p;
            uint64_t start = it->offset ? it->offset - 1 : 0;
            for (p = 0; p < nptr; p++) {
                uint32_t phys = fm_le32(blk + it->loc + p * 4);
                uint64_t b0 = start + (uint64_t)p * fs->bsize;
                uint64_t b1 = b0 + fs->bsize;
                if (off < b1 && off + left > b0 && phys) {
                    uint8_t *db = malloc(fs->bsize);
                    uint64_t a = off > b0 ? off : b0;
                    uint64_t b = off + left < b1 ? off + left : b1;
                    if (!db) {
                        free(blk);
                        return -1;
                    }
                    if (read_block(fs, phys, db) != 0) {
                        /* a data block that cannot be read is an error, not zeros */
                        free(db);
                        free(blk);
                        return -1;
                    }
                    memcpy(out + (a - off), db + (a - b0), (size_t)(b - a));
                    free(db);
                }
            }
        }
        free(blk);
    }
    *got = n;
    return 0;
}

static void *rs_open_dev(const char *dev, char *err, size_t errlen)
{
    uint8_t sb[256];
    rs_fs *fs = calloc(1, sizeof *fs);
    uint64_t offs[] = {65536, 8192};
    unsigned i;
    int found = 0;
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
    for (i = 0; i < 2; i++) {
        if (pread_full(fs->fd, sb, sizeof sb, (off_t)offs[i]) != 0)
            continue;
        if (memcmp(sb + 52, "ReIsEr3Fs", 9) == 0 || memcmp(sb + 52, "ReIsEr2Fs", 9) == 0 ||
            memcmp(sb + 52, "ReIsErFs", 8) == 0) {
            found = 1;
            fs->v36 = memcmp(sb + 52, "ReIsEr3Fs", 9) == 0 || fm_le16(sb + 72) == 2;
            break;
        }
    }
    if (!found) {
        snprintf(err, errlen, "reiserfs filesystem cannot be read");
        close(fs->fd);
        free(fs);
        return NULL;
    }
    fs->nblocks = fm_le32(sb);
    fs->root = fm_le32(sb + 8);
    fs->bsize = fm_le16(sb + 44);
    if (fs->bsize < 512 || fs->bsize > 8192 || !fs->root || !fs->nblocks) {
        snprintf(err, errlen, "reiserfs filesystem cannot be read");
        close(fs->fd);
        free(fs);
        return NULL;
    }
    if (walk_tree(fs, fs->root, 0) != 0) {
        snprintf(err, errlen, "reiserfs tree cannot be read");
        close(fs->fd);
        free(fs->items);
        free(fs);
        return NULL;
    }
    return fs;
}

static void rs_close_dev(void *priv)
{
    rs_fs *fs = priv;
    int i;
    if (!fs)
        return;
    for (i = 0; i < fs->nopen; i++)
        free(fs->open[i]);
    free(fs->items);
    if (fs->fd >= 0)
        close(fs->fd);
    free(fs);
}

static int rs_getattr_dev(void *priv, const char *path, struct stat *st)
{
    rs_file f;
    if (lookup_path(priv, path, &f) != 0)
        return -ENOENT;
    memset(st, 0, sizeof *st);
    st->st_mode = f.mode;
    st->st_nlink = 1;
    st->st_size = (off_t)f.size;
    st->st_ino = f.objectid;
    st->st_blksize = (blksize_t)((rs_fs *)priv)->bsize;
    return 0;
}

static int rs_readdir_dev(void *priv, const char *path, int (*cb)(void *, const char *), void *user)
{
    rs_file f;
    if (lookup_path(priv, path, &f) != 0)
        return -ENOENT;
    if (!S_ISDIR(f.mode))
        return -ENOTDIR;
    return list_dir(priv, f.objectid, cb, user);
}

static int rs_readlink_dev(void *priv, const char *path, char *buf, size_t buflen)
{
    rs_file f;
    size_t got = 0;
    if (!buflen)
        return -EINVAL;
    if (lookup_path(priv, path, &f) != 0)
        return -ENOENT;
    if (!S_ISLNK(f.mode))
        return -EINVAL;
    if (read_file(priv, &f, 0, buf, buflen - 1, &got) != 0)
        return -EIO;
    buf[got] = '\0';
    return 0;
}

static int rs_open_file_dev(void *priv, const char *path, uint64_t *fh)
{
    rs_fs *fs = priv;
    rs_file f;
    rs_file *slot;
    int i;
    if (lookup_path(fs, path, &f) != 0)
        return -ENOENT;
    if (S_ISDIR(f.mode))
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
    *slot = f;
    fs->open[i] = slot;
    *fh = (uint64_t)i + 1;
    return 0;
}

static int rs_pread_dev(void *priv, uint64_t fh, void *buf, size_t n, off_t off)
{
    rs_fs *fs = priv;
    size_t got = 0;
    if (fh == 0 || fh > (uint64_t)fs->nopen || !fs->open[fh - 1] || off < 0)
        return -EBADF;
    if (read_file(fs, fs->open[fh - 1], (uint64_t)off, buf, n, &got) != 0)
        return -EIO;
    return (int)got;
}

static void rs_release_dev(void *priv, uint64_t fh)
{
    rs_fs *fs = priv;
    if (fh == 0 || fh > (uint64_t)fs->nopen)
        return;
    free(fs->open[fh - 1]);
    fs->open[fh - 1] = NULL;
}

static void rs_meta_dev(void *priv, const char *path, FILE *fp)
{
    rs_file f;
    if (lookup_path(priv, path, &f) != 0)
        return;
    fprintf(fp, ",\"objectid\":%u,\"dir_id\":%u", f.objectid, f.dir_id);
}

static const char *rs_names[] = {"reiserfs", "reiser", NULL};

const char **fm_reiser_names(void)
{
    return rs_names;
}
void *fm_reiser_open(const char *dev, char *err, size_t errlen)
{
    return rs_open_dev(dev, err, errlen);
}
void fm_reiser_close(void *priv)
{
    rs_close_dev(priv);
}
int fm_reiser_getattr(void *priv, const char *path, struct stat *st)
{
    return rs_getattr_dev(priv, path, st);
}
int fm_reiser_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user)
{
    return rs_readdir_dev(priv, path, cb, user);
}
int fm_reiser_readlink(void *priv, const char *path, char *buf, size_t buflen)
{
    return rs_readlink_dev(priv, path, buf, buflen);
}
int fm_reiser_open_file(void *priv, const char *path, uint64_t *fh)
{
    return rs_open_file_dev(priv, path, fh);
}
int fm_reiser_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off)
{
    return rs_pread_dev(priv, fh, buf, n, off);
}
void fm_reiser_release(void *priv, uint64_t fh)
{
    rs_release_dev(priv, fh);
}
void fm_reiser_meta(void *priv, const char *path, FILE *fp)
{
    rs_meta_dev(priv, path, fp);
}
