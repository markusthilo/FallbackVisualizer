#include "internal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

typedef struct iso_ent {
    char name[256];
    uint32_t extent;
    uint32_t size;
    int dir;
    uint8_t flags;
    time_t recorded;
} iso_ent;

typedef struct iso_file {
    uint32_t extent;
    uint32_t size;
} iso_file;

typedef struct iso_fs {
    int fd;
    uint32_t block;
    uint32_t root_extent;
    uint32_t root_size;
    int joliet;
    iso_file *open[64];
    int nopen;
} iso_fs;

static int pread_full(int fd, void *buf, size_t n, off_t off)
{
    uint8_t *p = buf;
    size_t got = 0;
    while (got < n) {
        ssize_t r = pread(fd, p + got, n - got, off + (off_t)got);
        if (r <= 0)
            return -1;
        got += (size_t)r;
    }
    return 0;
}

static uint32_t both32(const uint8_t *p)
{
    return fm_le32(p);
}

static time_t iso_recorded(const uint8_t *p)
{
    struct tm tm;
    if (!p[0] && !p[1] && !p[2])
        return 0;
    memset(&tm, 0, sizeof tm);
    tm.tm_year = p[0];
    tm.tm_mon = p[1] > 0 ? p[1] - 1 : 0;
    tm.tm_mday = p[2] ? p[2] : 1;
    tm.tm_hour = p[3];
    tm.tm_min = p[4];
    tm.tm_sec = p[5];
    return timegm(&tm);
}

static void iso_name(const uint8_t *n, int len, int joliet, char *out, size_t outlen)
{
    size_t o = 0;
    int i;
    if (joliet) {
        for (i = 0; i + 1 < len && o + 1 < outlen; i += 2) {
            unsigned c = (n[i] << 8) | n[i + 1];
            if (c == 0)
                break;
            if (c == ';')
                break;
            if (c < 128)
                out[o++] = (char)c;
        }
    } else {
        for (i = 0; i < len && o + 1 < outlen; i++) {
            char c = (char)n[i];
            if (c == ';')
                break;
            if (c >= 'A' && c <= 'Z')
                c = (char)(c - 'A' + 'a');
            out[o++] = c;
        }
        if (o > 0 && out[o - 1] == '.')
            o--;
    }
    out[o] = '\0';
}

struct iso_list {
    iso_ent *items;
    int n;
    int cap;
};

static int iso_add(struct iso_list *list, const iso_ent *ent)
{
    if (list->n == list->cap) {
        int cap = list->cap ? list->cap * 2 : 16;
        iso_ent *grown = realloc(list->items, (size_t)cap * sizeof *grown);
        if (!grown)
            return -1;
        list->items = grown;
        list->cap = cap;
    }
    list->items[list->n++] = *ent;
    return 0;
}

static int read_dir(iso_fs *iso, uint32_t extent, uint32_t size, struct iso_list *list)
{
    uint8_t *buf = malloc(size ? size : 1);
    uint32_t pos = 0;
    if (!buf)
        return -1;
    memset(list, 0, sizeof *list);
    if (size && pread_full(iso->fd, buf, size, (off_t)extent * iso->block) != 0) {
        free(buf);
        return -1;
    }
    while (pos + 33 < size) {
        uint8_t len = buf[pos];
        uint8_t nlen;
        iso_ent ent;
        if (len == 0) {
            uint32_t next = (pos + iso->block) & ~(iso->block - 1);
            if (next <= pos)
                break;
            pos = next;
            continue;
        }
        if (pos + len > size)
            break;
        nlen = buf[pos + 32];
        if ((uint32_t)33 + nlen > len || pos + 33 + nlen > size)
            break;
        memset(&ent, 0, sizeof ent);
        ent.extent = both32(buf + pos + 2);
        ent.size = both32(buf + pos + 10);
        ent.flags = buf[pos + 25];
        ent.dir = (ent.flags & 0x02) != 0;
        ent.recorded = iso_recorded(buf + pos + 18);
        if (nlen == 1 && buf[pos + 33] <= 1) {
            pos += len;
            continue;
        }
        iso_name(buf + pos + 33, nlen, iso->joliet, ent.name, sizeof ent.name);
        if (ent.name[0] && iso_add(list, &ent) != 0) {
            free(buf);
            free(list->items);
            return -1;
        }
        pos += len;
    }
    free(buf);
    return 0;
}

static void list_free(struct iso_list *list)
{
    free(list->items);
}

static int walk(iso_fs *iso, const char *path, iso_ent *found, int *root)
{
    char copy[4096];
    char *save = NULL;
    char *part;
    uint32_t extent = iso->root_extent;
    uint32_t size = iso->root_size;
    *root = 1;
    if (!path || !path[0]) {
        memset(found, 0, sizeof *found);
        found->dir = 1;
        found->extent = extent;
        found->size = size;
        return 0;
    }
    snprintf(copy, sizeof copy, "%s", path);
    for (part = strtok_r(copy, "/", &save); part; part = strtok_r(NULL, "/", &save)) {
        struct iso_list list;
        int i;
        int hit = 0;
        if (read_dir(iso, extent, size, &list) != 0)
            return -1;
        for (i = 0; i < list.n; i++) {
            if (strcasecmp(list.items[i].name, part) == 0) {
                *found = list.items[i];
                extent = found->extent;
                size = found->size;
                hit = 1;
                *root = 0;
                break;
            }
        }
        list_free(&list);
        if (!hit)
            return -1;
    }
    return 0;
}

static void *iso_open(const char *dev, char *err, size_t errlen)
{
    iso_fs *iso = calloc(1, sizeof *iso);
    uint8_t sec[2048];
    int i;
    int found = 0;
    if (!iso) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    iso->fd = open(dev, O_RDONLY | O_CLOEXEC);
    iso->block = 2048;
    if (iso->fd < 0) {
        snprintf(err, errlen, "cannot open ISO image");
        free(iso);
        return NULL;
    }
    for (i = 16; i < 32; i++) {
        if (pread_full(iso->fd, sec, sizeof sec, (off_t)i * 2048) != 0)
            break;
        if (memcmp(sec + 1, "CD001", 5) != 0)
            continue;
        if (sec[0] == 2 && sec[88] == 0x25 && sec[89] == 0x2f) {
            iso->joliet = 1;
            iso->root_extent = both32(sec + 156 + 2);
            iso->root_size = both32(sec + 156 + 10);
            found = 1;
        } else if (sec[0] == 1 && !found) {
            iso->root_extent = both32(sec + 156 + 2);
            iso->root_size = both32(sec + 156 + 10);
            found = 1;
        } else if (sec[0] == 255) {
            break;
        }
    }
    if (!found || !iso->root_size) {
        snprintf(err, errlen, "ISO 9660 primary descriptor was not found");
        close(iso->fd);
        free(iso);
        return NULL;
    }
    return iso;
}

static void iso_close(void *priv)
{
    iso_fs *iso = priv;
    int i;
    if (!iso)
        return;
    for (i = 0; i < iso->nopen; i++)
        free(iso->open[i]);
    if (iso->fd >= 0)
        close(iso->fd);
    free(iso);
}

static int iso_getattr(void *priv, const char *path, struct stat *st)
{
    iso_fs *iso = priv;
    iso_ent ent;
    int root = 0;
    if (walk(iso, path, &ent, &root) != 0)
        return -ENOENT;
    memset(st, 0, sizeof *st);
    st->st_nlink = 1;
    st->st_mode = (root || ent.dir) ? S_IFDIR | 0555 : S_IFREG | 0444;
    st->st_size = (root || ent.dir) ? 0 : ent.size;
    st->st_ino = ent.extent ? ent.extent : 1;
    st->st_blksize = iso->block ? (blksize_t)iso->block : 2048;
    st->st_atim.tv_sec = ent.recorded;
    st->st_mtim.tv_sec = ent.recorded;
    st->st_ctim.tv_sec = ent.recorded;
    return 0;
}

static int iso_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user)
{
    iso_fs *iso = priv;
    iso_ent ent;
    int root = 0;
    struct iso_list list;
    int i;
    if (walk(iso, path, &ent, &root) != 0)
        return -ENOENT;
    if (!root && !ent.dir)
        return -ENOTDIR;
    if (read_dir(iso, root ? iso->root_extent : ent.extent, root ? iso->root_size : ent.size, &list) != 0)
        return -EIO;
    for (i = 0; i < list.n; i++) {
        if (cb(user, list.items[i].name) != 0)
            break;
    }
    list_free(&list);
    return 0;
}

static int iso_readlink(void *priv, const char *path, char *buf, size_t buflen)
{
    (void)priv;
    (void)path;
    (void)buf;
    (void)buflen;
    return -EINVAL;
}

static int iso_open_file(void *priv, const char *path, uint64_t *fh)
{
    iso_fs *iso = priv;
    iso_ent ent;
    int root = 0;
    iso_file *slot;
    int i;
    if (walk(iso, path, &ent, &root) != 0)
        return -ENOENT;
    if (root || ent.dir)
        return -EISDIR;
    for (i = 0; i < iso->nopen; i++) {
        if (!iso->open[i])
            break;
    }
    if (i == iso->nopen) {
        if (iso->nopen >= (int)(sizeof iso->open / sizeof iso->open[0]))
            return -EMFILE;
        iso->nopen++;
    }
    slot = calloc(1, sizeof *slot);
    if (!slot)
        return -ENOMEM;
    slot->extent = ent.extent;
    slot->size = ent.size;
    iso->open[i] = slot;
    *fh = (uint64_t)i + 1;
    return 0;
}

static int iso_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off)
{
    iso_fs *iso = priv;
    iso_file *slot;
    if (fh == 0 || fh > (uint64_t)iso->nopen || !iso->open[fh - 1])
        return -EBADF;
    slot = iso->open[fh - 1];
    if (off < 0 || (uint64_t)off >= slot->size)
        return 0;
    if ((uint64_t)off + n > slot->size)
        n = (size_t)(slot->size - (uint32_t)off);
    if (pread_full(iso->fd, buf, n, (off_t)slot->extent * iso->block + off) != 0)
        return -EIO;
    return (int)n;
}

static void iso_release(void *priv, uint64_t fh)
{
    iso_fs *iso = priv;
    if (fh == 0 || fh > (uint64_t)iso->nopen)
        return;
    free(iso->open[fh - 1]);
    iso->open[fh - 1] = NULL;
}

static const char *iso_names[] = {"iso9660", NULL};

const char **fm_iso_names(void)
{
    return iso_names;
}
void *fm_iso_open(const char *dev, char *err, size_t errlen)
{
    return iso_open(dev, err, errlen);
}
void fm_iso_close(void *p)
{
    iso_close(p);
}
int fm_iso_getattr(void *p, const char *path, struct stat *st)
{
    return iso_getattr(p, path, st);
}
int fm_iso_readdir(void *p, const char *path, int (*cb)(void *, const char *), void *u)
{
    return iso_readdir(p, path, cb, u);
}
int fm_iso_readlink(void *p, const char *path, char *b, size_t n)
{
    return iso_readlink(p, path, b, n);
}
int fm_iso_open_file(void *p, const char *path, uint64_t *fh)
{
    return iso_open_file(p, path, fh);
}
int fm_iso_pread(void *p, uint64_t fh, void *b, size_t n, off_t off)
{
    return iso_pread(p, fh, b, n, off);
}
void fm_iso_release(void *p, uint64_t fh)
{
    iso_release(p, fh);
}
void fm_iso_meta(void *priv, const char *path, FILE *fp)
{
    iso_fs *iso = priv;
    iso_ent ent;
    int root = 0;
    if (walk(iso, path, &ent, &root) != 0 || root)
        return;
    fprintf(fp, ",\"flags\":\"0x%02x\",\"recorded\":%lld", ent.flags, (long long)ent.recorded);
}
