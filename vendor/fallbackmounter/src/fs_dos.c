#include "internal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

typedef struct dos_file {
    uint32_t cluster;
    uint32_t size;
    int nofat;
} dos_file;

typedef struct dos_fs {
    int fd;
    int exfat;
    uint32_t bps;
    uint32_t spc;
    uint32_t cluster_bytes;
    uint32_t fat_off;
    uint32_t data_off;
    uint32_t root_cluster;
    uint32_t root_entries;
    uint32_t fat_size;
    uint32_t total_sec;
    int fat_bits;
    uint8_t *fat;
    dos_file *open[64];
    int nopen;
} dos_fs;

static int pread_full(int fd, void *buf, size_t n, off_t off)
{
    uint8_t *p = buf;
    size_t got = 0;
    while (got < n) {
        ssize_t r = pread(fd, p + got, n - got, off + (off_t)got);
        if (r < 0)
            return -1;
        if (r == 0)
            break;
        got += (size_t)r;
    }
    return got == n ? 0 : -1;
}

/* A FAT entry that cannot be read is not the end of the chain: the file would silently end
   early. fat_next() reports it with this value. */
#define FAT_IOERR 0xffffffffu

static uint32_t fat_next(dos_fs *d, uint32_t cluster)
{
    if (d->exfat || d->fat_bits == 32) {
        uint32_t v;
        if (pread_full(d->fd, &v, 4, (off_t)d->fat_off + (off_t)cluster * 4) != 0)
            return FAT_IOERR;
        v &= 0x0fffffff;
        return v;
    }
    if (d->fat_bits == 16) {
        uint16_t v;
        if (pread_full(d->fd, &v, 2, (off_t)d->fat_off + (off_t)cluster * 2) != 0)
            return FAT_IOERR;
        return v;
    }
    {
        uint32_t pos = cluster + (cluster / 2);
        uint8_t b[2];
        uint32_t v;
        if (pread_full(d->fd, b, 2, (off_t)d->fat_off + pos) != 0)
            return FAT_IOERR;
        v = b[0] | (b[1] << 8);
        if (cluster & 1)
            v >>= 4;
        else
            v &= 0x0fff;
        return v;
    }
}

static int fat_eof(dos_fs *d, uint32_t v)
{
    if (d->exfat || d->fat_bits == 32)
        return v >= 0x0ffffff8 || v == 0;
    if (d->fat_bits == 16)
        return v >= 0xfff8 || v == 0;
    return v >= 0x0ff8 || v == 0;
}

static int read_cluster(dos_fs *d, uint32_t cluster, void *buf)
{
    off_t off;
    if (cluster < 2)
        return -1;
    off = (off_t)d->data_off + (off_t)(cluster - 2) * d->cluster_bytes;
    return pread_full(d->fd, buf, d->cluster_bytes, off);
}

static int read_chain(dos_fs *d, uint32_t cluster, uint32_t size, int nofat, void *dst, size_t n, off_t off)
{
    uint8_t *out = dst;
    size_t done = 0;
    uint32_t index = 0;
    uint32_t want = (uint32_t)((off + (off_t)n) / d->cluster_bytes + 1);
    if ((uint64_t)off >= size)
        return 0;
    if ((uint64_t)off + n > size)
        n = (size_t)(size - (uint32_t)off);
    while (cluster >= 2 && !fat_eof(d, cluster) && index <= want && done < n) {
        uint64_t start = (uint64_t)index * d->cluster_bytes;
        uint64_t end = start + d->cluster_bytes;
        if ((uint64_t)off < end) {
            uint8_t *block = malloc(d->cluster_bytes);
            size_t skip;
            size_t take;
            if (!block)
                return -1;
            if (read_cluster(d, cluster, block) != 0) {
                free(block);
                return -1;
            }
            skip = (uint64_t)off > start ? (size_t)((uint64_t)off - start) : 0;
            take = d->cluster_bytes - skip;
            if (take > n - done)
                take = n - done;
            memcpy(out + done, block + skip, take);
            free(block);
            done += take;
        }
        index++;
        if (nofat)
            cluster++;
        else
            cluster = fat_next(d, cluster);
        if (cluster == FAT_IOERR)
            return -1;
        if (index > 1000000)
            break;
    }
    /* The chain ended before the size in the directory entry was reached. What was read is
       returned; the next read then fails instead of pretending the file ends here. */
    if (done < n && done == 0)
        return -1;
    return (int)done;
}

typedef struct dos_ent {
    char name[256];
    uint32_t cluster;
    uint32_t size;
    int dir;
    int nofat;
    uint16_t attr;
    time_t ctime;
    time_t mtime;
    time_t atime;
    long ctime_nsec;
    long mtime_nsec;
} dos_ent;

struct dos_list {
    dos_ent *items;
    int n;
    int cap;
};

static int list_add(struct dos_list *list, const dos_ent *ent)
{
    if (list->n == list->cap) {
        int cap = list->cap ? list->cap * 2 : 16;
        dos_ent *grown = realloc(list->items, (size_t)cap * sizeof *grown);
        if (!grown)
            return -1;
        list->items = grown;
        list->cap = cap;
    }
    list->items[list->n++] = *ent;
    return 0;
}

static void parse_lfn(const uint8_t *e, uint16_t *utf, int *nchars)
{
    static const int pos[] = {1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30};
    int i;
    int ord = e[0] & 0x1f;
    int base = (ord - 1) * 13;
    if (ord < 1 || ord > 20)
        return;
    for (i = 0; i < 13; i++) {
        int o = base + i;
        uint16_t c;
        if (o >= 255)
            break;
        c = (uint16_t)(e[pos[i]] | (e[pos[i] + 1] << 8));
        if (c == 0 || c == 0xffff)
            break;
        utf[o] = c;
        if (o + 1 > *nchars)
            *nchars = o + 1;
    }
}

static void utf16_to_utf8(const uint16_t *in, int n, char *out, size_t outlen)
{
    size_t o = 0;
    int i;
    for (i = 0; i < n && o + 1 < outlen; i++) {
        unsigned c = in[i];
        if (c == 0)
            break;
        if (c < 0x80)
            out[o++] = (char)c;
        else if (c < 0x800 && o + 2 < outlen) {
            out[o++] = (char)(0xC0 | (c >> 6));
            out[o++] = (char)(0x80 | (c & 0x3F));
        } else if (o + 3 < outlen) {
            out[o++] = (char)(0xE0 | (c >> 12));
            out[o++] = (char)(0x80 | ((c >> 6) & 0x3F));
            out[o++] = (char)(0x80 | (c & 0x3F));
        }
    }
    out[o] = '\0';
}

static void short_name(const uint8_t *e, char *out, size_t outlen)
{
    char base[9];
    char ext[4];
    int i;
    int n = 0;
    memcpy(base, e, 8);
    base[8] = '\0';
    for (i = 7; i >= 0 && base[i] == ' '; i--)
        base[i] = '\0';
    memcpy(ext, e + 8, 3);
    ext[3] = '\0';
    for (i = 2; i >= 0 && ext[i] == ' '; i--)
        ext[i] = '\0';
    for (i = 0; base[i]; i++) {
        char c = base[i];
        if (c >= 'A' && c <= 'Z')
            c = (char)(c - 'A' + 'a');
        if (n + 1 < (int)outlen)
            out[n++] = c;
    }
    if (ext[0]) {
        if (n + 1 < (int)outlen)
            out[n++] = '.';
        for (i = 0; ext[i]; i++) {
            char c = ext[i];
            if (c >= 'A' && c <= 'Z')
                c = (char)(c - 'A' + 'a');
            if (n + 1 < (int)outlen)
                out[n++] = c;
        }
    }
    out[n] = '\0';
}

static int read_dir_bytes(dos_fs *d, uint32_t cluster, uint32_t fixed_off, uint32_t fixed_bytes, uint8_t **out,
                          size_t *outlen)
{
    if (cluster >= 2) {
        size_t cap = d->cluster_bytes;
        uint8_t *buf = malloc(cap);
        uint32_t c = cluster;
        size_t used = 0;
        int guard = 0;
        if (!buf)
            return -1;
        while (c >= 2 && !fat_eof(d, c) && guard++ < 100000) {
            if (used + d->cluster_bytes > cap) {
                uint8_t *grown = realloc(buf, cap * 2);
                if (!grown) {
                    free(buf);
                    return -1;
                }
                buf = grown;
                cap *= 2;
            }
            if (read_cluster(d, c, buf + used) != 0) {
                free(buf);
                return -1;
            }
            used += d->cluster_bytes;
            c = fat_next(d, c);
            if (c == FAT_IOERR) {
                free(buf);
                return -1;
            }
        }
        *out = buf;
        *outlen = used;
        return 0;
    }
    *out = malloc(fixed_bytes ? fixed_bytes : 512);
    if (!*out)
        return -1;
    *outlen = fixed_bytes;
    return pread_full(d->fd, *out, fixed_bytes, (off_t)fixed_off);
}

static time_t dos_time(uint16_t date, uint16_t time, int tenth, long *nsec)
{
    struct tm tm;
    if (date == 0) {
        if (nsec)
            *nsec = 0;
        return 0;
    }
    memset(&tm, 0, sizeof tm);
    tm.tm_sec = (time & 0x1f) * 2;
    if (tenth >= 100 && tenth < 200) {
        tm.tm_sec++;
        tenth -= 100;
    }
    tm.tm_min = (time >> 5) & 63;
    tm.tm_hour = (time >> 11) & 31;
    tm.tm_mday = date & 31;
    tm.tm_mon = ((date >> 5) & 15) - 1;
    tm.tm_year = ((date >> 9) & 127) + 80;
    if (nsec)
        *nsec = (tenth > 0 && tenth < 100) ? (long)tenth * 10000000L : 0;
    return timegm(&tm);
}

static int parse_fat_dir(dos_fs *d, const uint8_t *buf, size_t len, struct dos_list *list)
{
    size_t i;
    uint16_t lfn[260];
    int lfn_n = 0;
    memset(lfn, 0, sizeof lfn);
    for (i = 0; i + 32 <= len; i += 32) {
        const uint8_t *e = buf + i;
        dos_ent ent;
        if (e[0] == 0x00)
            break;
        if (e[0] == 0xe5)
            continue;
        if ((e[11] & 0x0f) == 0x0f) {
            parse_lfn(e, lfn, &lfn_n);
            continue;
        }
        if (e[11] & 0x08)
            continue;
        memset(&ent, 0, sizeof ent);
        if (lfn_n > 0)
            utf16_to_utf8(lfn, lfn_n, ent.name, sizeof ent.name);
        else
            short_name(e, ent.name, sizeof ent.name);
        lfn_n = 0;
        memset(lfn, 0, sizeof lfn);
        if (!ent.name[0] || strcmp(ent.name, ".") == 0 || strcmp(ent.name, "..") == 0)
            continue;
        ent.cluster = e[26] | (e[27] << 8);
        if (d->fat_bits == 32)
            ent.cluster |= (uint32_t)(e[20] | (e[21] << 8)) << 16;
        ent.size = fm_le32(e + 28);
        ent.dir = (e[11] & 0x10) != 0;
        ent.attr = e[11];
        ent.ctime = dos_time(fm_le16(e + 16), fm_le16(e + 14), e[13], &ent.ctime_nsec);
        ent.mtime = dos_time(fm_le16(e + 24), fm_le16(e + 22), 0, &ent.mtime_nsec);
        ent.atime = dos_time(fm_le16(e + 18), 0, 0, NULL);
        if (list_add(list, &ent) != 0)
            return -1;
    }
    return 0;
}

static int parse_exfat_dir(const uint8_t *buf, size_t len, struct dos_list *list)
{
    size_t i;
    dos_ent cur;
    int have = 0;
    uint16_t name[256];
    int name_n = 0;
    memset(&cur, 0, sizeof cur);
    memset(name, 0, sizeof name);
    for (i = 0; i + 32 <= len; i += 32) {
        const uint8_t *e = buf + i;
        uint8_t type = e[0];
        if (type == 0x00)
            break;
        if (type == 0x85) {
            if (have && cur.name[0] && list_add(list, &cur) != 0)
                return -1;
            memset(&cur, 0, sizeof cur);
            memset(name, 0, sizeof name);
            name_n = 0;
            have = 1;
            cur.dir = (e[4] & 0x10) != 0;
            cur.attr = fm_le16(e + 4);
            cur.ctime = dos_time((uint16_t)(fm_le32(e + 8) >> 16), (uint16_t)fm_le32(e + 8), e[20], &cur.ctime_nsec);
            cur.mtime = dos_time((uint16_t)(fm_le32(e + 12) >> 16), (uint16_t)fm_le32(e + 12), e[21], &cur.mtime_nsec);
            cur.atime = dos_time((uint16_t)(fm_le32(e + 16) >> 16), (uint16_t)fm_le32(e + 16), 0, NULL);
        } else if (type == 0xc0 && have) {
            cur.nofat = (e[1] & 0x02) != 0;
            cur.cluster = fm_le32(e + 20);
            cur.size = fm_le32(e + 24);
        } else if (type == 0xc1 && have) {
            int k;
            for (k = 0; k < 15 && name_n < 255; k++) {
                uint16_t c = (uint16_t)(e[2 + k * 2] | (e[3 + k * 2] << 8));
                if (c == 0)
                    break;
                name[name_n++] = c;
            }
            utf16_to_utf8(name, name_n, cur.name, sizeof cur.name);
        }
    }
    if (have && cur.name[0] && strcmp(cur.name, ".") != 0 && strcmp(cur.name, "..") != 0)
        return list_add(list, &cur);
    return 0;
}

static int load_dir(dos_fs *d, uint32_t cluster, struct dos_list *list)
{
    uint8_t *buf = NULL;
    size_t len = 0;
    int rc;
    memset(list, 0, sizeof *list);
    if (!d->exfat && cluster < 2) {
        uint32_t root_bytes = d->root_entries * 32;
        if (root_bytes > d->data_off)
            return -1;
        if (read_dir_bytes(d, 0, d->data_off - root_bytes, root_bytes, &buf, &len) != 0)
            return -1;
    } else if (read_dir_bytes(d, cluster, 0, 0, &buf, &len) != 0) {
        return -1;
    }
    rc = d->exfat ? parse_exfat_dir(buf, len, list) : parse_fat_dir(d, buf, len, list);
    free(buf);
    return rc;
}

static void list_free(struct dos_list *list)
{
    free(list->items);
    list->items = NULL;
    list->n = 0;
}

static int walk(dos_fs *d, const char *path, dos_ent *found, int *is_root)
{
    char copy[4096];
    char *save = NULL;
    char *part;
    uint32_t cluster = d->root_cluster;
    *is_root = 1;
    if (!path || !path[0]) {
        memset(found, 0, sizeof *found);
        found->dir = 1;
        found->cluster = d->root_cluster;
        return 0;
    }
    snprintf(copy, sizeof copy, "%s", path);
    for (part = strtok_r(copy, "/", &save); part; part = strtok_r(NULL, "/", &save)) {
        struct dos_list list;
        int i;
        int hit = 0;
        if (load_dir(d, cluster, &list) != 0)
            return -1;
        for (i = 0; i < list.n; i++) {
            if (strcasecmp(list.items[i].name, part) == 0) {
                *found = list.items[i];
                cluster = found->cluster;
                hit = 1;
                *is_root = 0;
                break;
            }
        }
        list_free(&list);
        if (!hit)
            return -1;
    }
    return 0;
}

static void *dos_open_common(const char *dev, int exfat, char *err, size_t errlen)
{
    dos_fs *d = calloc(1, sizeof *d);
    uint8_t bpb[512];
    uint32_t reserved;
    uint32_t fats;
    uint16_t root_ents;
    uint32_t tot;
    uint32_t data_sec;
    uint32_t clusters;
    if (!d) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    d->fd = open(dev, O_RDONLY | O_CLOEXEC);
    d->exfat = exfat;
    if (d->fd < 0 || pread_full(d->fd, bpb, sizeof bpb, 0) != 0) {
        snprintf(err, errlen, "cannot read boot sector");
        if (d->fd >= 0)
            close(d->fd);
        free(d);
        return NULL;
    }
    if (exfat) {
        uint32_t fat_len;
        uint32_t heap;
        if (memcmp(bpb + 3, "EXFAT   ", 8) != 0) {
            snprintf(err, errlen, "not an exFAT volume");
            close(d->fd);
            free(d);
            return NULL;
        }
        if (bpb[108] < 9 || bpb[108] > 12 || bpb[109] > 25) {
            snprintf(err, errlen, "exFAT geometry is not usable");
            close(d->fd);
            free(d);
            return NULL;
        }
        d->bps = 1u << bpb[108];
        d->spc = 1u << bpb[109];
        {
            uint64_t cluster_bytes = (uint64_t)d->bps * d->spc;
            if (cluster_bytes == 0 || cluster_bytes > 32u * 1024u * 1024u) {
                snprintf(err, errlen, "exFAT geometry is not usable");
                close(d->fd);
                free(d);
                return NULL;
            }
            d->cluster_bytes = (uint32_t)cluster_bytes;
        }
        d->fat_off = fm_le32(bpb + 80) * d->bps;
        fat_len = fm_le32(bpb + 84);
        heap = fm_le32(bpb + 88);
        d->data_off = heap * d->bps;
        d->root_cluster = fm_le32(bpb + 96);
        d->fat_bits = 32;
        (void)fat_len;
        return d;
    }
    if (bpb[510] != 0x55 || bpb[511] != 0xaa) {
        snprintf(err, errlen, "not a FAT volume");
        close(d->fd);
        free(d);
        return NULL;
    }
    d->bps = fm_le16(bpb + 11);
    d->spc = bpb[13] ? bpb[13] : 1;
    if (d->bps < 512 || d->bps > 4096) {
        snprintf(err, errlen, "unexpected FAT sector size");
        close(d->fd);
        free(d);
        return NULL;
    }
    d->cluster_bytes = d->bps * d->spc;
    reserved = fm_le16(bpb + 14);
    fats = bpb[16] ? bpb[16] : 2;
    root_ents = fm_le16(bpb + 17);
    tot = fm_le16(bpb + 19);
    if (!tot)
        tot = fm_le32(bpb + 32);
    d->fat_size = fm_le16(bpb + 22);
    if (!d->fat_size)
        d->fat_size = fm_le32(bpb + 36);
    d->fat_off = reserved * d->bps;
    d->root_entries = root_ents;
    d->data_off = d->fat_off + fats * d->fat_size * d->bps + root_ents * 32;
    data_sec = tot > (d->data_off / d->bps) ? tot - d->data_off / d->bps : 0;
    clusters = data_sec / d->spc;
    if (root_ents == 0) {
        d->fat_bits = 32;
        d->root_cluster = fm_le32(bpb + 44);
    } else if (clusters < 4085) {
        d->fat_bits = 12;
        d->root_cluster = 0;
    } else {
        d->fat_bits = 16;
        d->root_cluster = 0;
    }
    d->total_sec = tot;
    return d;
}

static void dos_close(void *priv)
{
    dos_fs *d = priv;
    int i;
    if (!d)
        return;
    for (i = 0; i < d->nopen; i++)
        free(d->open[i]);
    if (d->fd >= 0)
        close(d->fd);
    free(d);
}

static int dos_getattr(void *priv, const char *path, struct stat *st)
{
    dos_fs *d = priv;
    dos_ent ent;
    int root = 0;
    if (walk(d, path, &ent, &root) != 0)
        return -ENOENT;
    memset(st, 0, sizeof *st);
    st->st_nlink = 1;
    st->st_mode = ent.dir || root ? S_IFDIR | 0555 : S_IFREG | 0444;
    st->st_size = ent.dir || root ? 0 : ent.size;
    st->st_ino = ent.cluster ? ent.cluster : 1;
    st->st_blksize = d->cluster_bytes > 0 ? (blksize_t)d->cluster_bytes : 512;
    st->st_atim.tv_sec = ent.atime;
    st->st_mtim.tv_sec = ent.mtime;
    st->st_mtim.tv_nsec = ent.mtime_nsec;
    st->st_ctim.tv_sec = ent.mtime;
    st->st_ctim.tv_nsec = ent.mtime_nsec;
    return 0;
}

static int dos_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user)
{
    dos_fs *d = priv;
    dos_ent ent;
    int root = 0;
    struct dos_list list;
    int i;
    if (walk(d, path, &ent, &root) != 0)
        return -ENOENT;
    if (!root && !ent.dir)
        return -ENOTDIR;
    if (load_dir(d, root ? d->root_cluster : ent.cluster, &list) != 0)
        return -EIO;
    for (i = 0; i < list.n; i++) {
        if (cb(user, list.items[i].name) != 0)
            break;
    }
    list_free(&list);
    return 0;
}

static int dos_readlink(void *priv, const char *path, char *buf, size_t buflen)
{
    (void)priv;
    (void)path;
    (void)buf;
    (void)buflen;
    return -EINVAL;
}

static int dos_open_file(void *priv, const char *path, uint64_t *fh)
{
    dos_fs *d = priv;
    dos_ent ent;
    int root = 0;
    dos_file *slot;
    int i;
    if (walk(d, path, &ent, &root) != 0)
        return -ENOENT;
    if (root || ent.dir)
        return -EISDIR;
    for (i = 0; i < d->nopen; i++) {
        if (!d->open[i])
            break;
    }
    if (i == d->nopen) {
        if (d->nopen >= (int)(sizeof d->open / sizeof d->open[0]))
            return -EMFILE;
        d->nopen++;
    }
    slot = calloc(1, sizeof *slot);
    if (!slot)
        return -ENOMEM;
    slot->cluster = ent.cluster;
    slot->size = ent.size;
    slot->nofat = ent.nofat;
    d->open[i] = slot;
    *fh = (uint64_t)i + 1;
    return 0;
}

static int dos_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off)
{
    dos_fs *d = priv;
    dos_file *slot;
    int got;
    if (fh == 0 || fh > (uint64_t)d->nopen || !d->open[fh - 1])
        return -EBADF;
    slot = d->open[fh - 1];
    if (off < 0)
        return -EINVAL;
    got = read_chain(d, slot->cluster, slot->size, slot->nofat, buf, n, off);
    if (got < 0)
        return -EIO;
    return got;
}

static void dos_release(void *priv, uint64_t fh)
{
    dos_fs *d = priv;
    if (fh == 0 || fh > (uint64_t)d->nopen)
        return;
    free(d->open[fh - 1]);
    d->open[fh - 1] = NULL;
}

static void *fat_open(const char *dev, char *err, size_t errlen)
{
    return dos_open_common(dev, 0, err, errlen);
}
static void *exfat_open(const char *dev, char *err, size_t errlen)
{
    return dos_open_common(dev, 1, err, errlen);
}

static const char *fat_names[] = {"vfat", "fat", "fat32", "fat16", "fat12", "msdos", NULL};
static const char *exfat_names[] = {"exfat", NULL};

const char **fm_fat_names(void)
{
    return fat_names;
}
const char **fm_exfat_names(void)
{
    return exfat_names;
}
void *fm_fat_open(const char *dev, char *err, size_t errlen)
{
    return fat_open(dev, err, errlen);
}
void *fm_exfat_open(const char *dev, char *err, size_t errlen)
{
    return exfat_open(dev, err, errlen);
}
void fm_dos_close(void *p)
{
    dos_close(p);
}
int fm_dos_getattr(void *p, const char *path, struct stat *st)
{
    return dos_getattr(p, path, st);
}
int fm_dos_readdir(void *p, const char *path, int (*cb)(void *, const char *), void *u)
{
    return dos_readdir(p, path, cb, u);
}
int fm_dos_readlink(void *p, const char *path, char *b, size_t n)
{
    return dos_readlink(p, path, b, n);
}
int fm_dos_open_file(void *p, const char *path, uint64_t *fh)
{
    return dos_open_file(p, path, fh);
}
int fm_dos_pread(void *p, uint64_t fh, void *b, size_t n, off_t off)
{
    return dos_pread(p, fh, b, n, off);
}
void fm_dos_release(void *p, uint64_t fh)
{
    dos_release(p, fh);
}
void fm_dos_meta(void *p, const char *path, FILE *fp)
{
    dos_fs *d = p;
    dos_ent ent;
    int root = 0;
    if (walk(d, path, &ent, &root) != 0 || root)
        return;
    fprintf(fp, ",\"attr\":\"0x%04x\",\"create_time\":%lld,\"create_time_nsec\":%ld", ent.attr, (long long)ent.ctime,
            ent.ctime_nsec);
}
