#include "internal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define UDF_MAX_AD 4096

typedef struct udf_ad {
    uint32_t len;
    uint32_t loc;
    uint16_t part;
    uint16_t type;
} udf_ad;

typedef struct udf_icb {
    uint32_t loc;
    uint16_t part;
    uint64_t size;
    uint32_t mode;
    uint32_t uid;
    uint32_t gid;
    uint32_t nlink;
    time_t mtime;
    int dir;
    int in_icb;
    uint16_t ad_type;
    uint32_t ea_len;
    uint32_t ad_len;
    uint32_t block;
    uint8_t *raw;
    uint32_t raw_len;
} udf_icb;

typedef struct udf_file {
    udf_icb icb;
} udf_file;

typedef struct udf_map {
    int kind; /* 0 phys, 1 metadata, 2 sparable, 3 virtual */
    uint16_t part_num;
    uint32_t start;
    uint32_t length;
    uint32_t meta_loc;
    uint32_t meta_mirror;
    uint16_t packet;
    uint32_t spare[4];
    uint8_t nspare;
} udf_map;

typedef struct udf_fs {
    int fd;
    uint32_t bsize;
    uint32_t nmaps;
    udf_map maps[8];
    uint32_t root_loc;
    uint16_t root_part;
    udf_file *open[32];
    int nopen;
} udf_fs;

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

static time_t udf_stamp(const uint8_t *p)
{
    struct tm tm;
    int year = (int)fm_le16(p + 2);
    memset(&tm, 0, sizeof tm);
    if (year < 1970 || year > 2100)
        return 0;
    tm.tm_year = year - 1900;
    tm.tm_mon = p[4] ? p[4] - 1 : 0;
    tm.tm_mday = p[5] ? p[5] : 1;
    tm.tm_hour = p[6];
    tm.tm_min = p[7];
    tm.tm_sec = p[8];
    return timegm(&tm);
}

static void cs0_name(const uint8_t *src, unsigned n, char *out, size_t outlen)
{
    size_t o = 0;
    unsigned i = 0;
    if (!outlen)
        return;
    if (!n) {
        out[0] = '\0';
        return;
    }
    if (src[0] == 16) {
        i = 1;
        while (i + 1 < n && o + 4 < outlen) {
            unsigned cp = ((unsigned)src[i] << 8) | src[i + 1];
            i += 2;
            if (!cp)
                continue;
            if (cp < 0x80)
                out[o++] = (char)cp;
            else if (cp < 0x800) {
                out[o++] = (char)(0xc0 | (cp >> 6));
                out[o++] = (char)(0x80 | (cp & 0x3f));
            } else {
                out[o++] = (char)(0xe0 | (cp >> 12));
                out[o++] = (char)(0x80 | ((cp >> 6) & 0x3f));
                out[o++] = (char)(0x80 | (cp & 0x3f));
            }
        }
    } else {
        i = (src[0] == 8) ? 1 : 0;
        while (i < n && o + 1 < outlen) {
            unsigned char c = src[i++];
            if (c)
                out[o++] = (char)c;
        }
    }
    out[o] = '\0';
}

static int tag_ok(const uint8_t *b, uint16_t want)
{
    uint16_t id = fm_le16(b);
    uint8_t sum = 0;
    int i;
    if (want && id != want)
        return 0;
    for (i = 0; i < 16; i++) {
        if (i != 4)
            sum = (uint8_t)(sum + b[i]);
    }
    return sum == b[4];
}

static uint32_t ad_len(uint32_t raw)
{
    return raw & 0x3fffffffu;
}

static uint16_t ad_kind(uint32_t raw)
{
    return (uint16_t)(raw >> 30);
}

static int read_block(udf_fs *fs, uint32_t loc, uint16_t part, uint8_t *buf)
{
    uint32_t i;
    uint64_t disk;
    if (part >= fs->nmaps)
        part = 0;
    if (fs->maps[part].kind == 1) {
        /* metadata partition: loc is a block of the metadata file */
        udf_icb meta;
        memset(&meta, 0, sizeof meta);
        if (fs->maps[part].meta_loc == 0xffffffffu)
            return -1;
        /* filled later after read_icb exists; handled in map_block */
    }
    disk = ((uint64_t)fs->maps[part].start + loc) * fs->bsize;
    if (fs->maps[part].kind == 2 && fs->maps[part].packet) {
        uint32_t pkt = fs->maps[part].packet;
        uint32_t orig = loc;
        uint8_t tbl[4096];
        uint16_t nent, e;
        uint32_t tloc = fs->maps[part].spare[0];
        if (tloc && pread_full(fs->fd, tbl, fs->bsize > sizeof tbl ? sizeof tbl : fs->bsize,
                               (off_t)tloc * fs->bsize) == 0) {
            uint32_t got = fs->bsize > sizeof tbl ? (uint32_t)sizeof tbl : fs->bsize;
            nent = fm_le16(tbl + 48);
            if (nent > 200)
                nent = 200;
            if (got < 56 || 56u + (uint32_t)nent * 8u > got)
                nent = got > 56 ? (uint16_t)((got - 56u) / 8u) : 0;
            for (e = 0; e < nent; e++) {
                uint32_t o = fm_le32(tbl + 56 + e * 8);
                uint32_t m = fm_le32(tbl + 56 + e * 8 + 4);
                if (o == (orig / pkt) * pkt) {
                    loc = m + (orig % pkt);
                    disk = (uint64_t)loc * fs->bsize;
                    return pread_full(fs->fd, buf, fs->bsize, (off_t)disk);
                }
            }
        }
        (void)i;
    }
    return pread_full(fs->fd, buf, fs->bsize, (off_t)disk);
}

static int read_icb(udf_fs *fs, uint32_t loc, uint16_t part, udf_icb *icb);

static int map_block(udf_fs *fs, uint32_t loc, uint16_t part, uint8_t *buf)
{
    if (part < fs->nmaps && fs->maps[part].kind == 1) {
        udf_icb meta;
        uint32_t left = loc;
        uint32_t i;
        uint8_t *ads;
        uint32_t adsz;
        if (read_icb(fs, fs->maps[part].meta_loc, fs->maps[part].part_num, &meta) != 0) {
            if (read_icb(fs, fs->maps[part].meta_mirror, fs->maps[part].part_num, &meta) != 0)
                return -1;
        }
        ads = meta.raw + 176 + meta.ea_len;
        if (fm_le16(meta.raw) == 0x010a)
            ads = meta.raw + 216 + meta.ea_len;
        adsz = meta.ad_type == 0 ? 8 : (meta.ad_type == 1 ? 16 : 20);
        for (i = 0; i + adsz <= meta.ad_len && i < UDF_MAX_AD * adsz; i += adsz) {
            uint32_t raw = fm_le32(ads + i);
            uint32_t len = ad_len(raw);
            uint32_t blocks = (len + fs->bsize - 1) / fs->bsize;
            uint32_t pos;
            uint16_t pref = fs->maps[part].part_num;
            if (meta.ad_type == 0)
                pos = fm_le32(ads + i + 4);
            else {
                pos = fm_le32(ads + i + 4);
                pref = fm_le16(ads + i + 8);
            }
            if (left < blocks) {
                int rc = map_block(fs, pos + left, pref, buf);
                free(meta.raw);
                return rc;
            }
            left -= blocks;
        }
        free(meta.raw);
        return -1;
    }
    return read_block(fs, loc, part, buf);
}

static int parse_fe(udf_fs *fs, uint8_t *raw, uint32_t raw_len, udf_icb *icb)
{
    uint16_t tag = fm_le16(raw);
    uint32_t fe_base;
    uint16_t flags;
    uint8_t ftype;
    if (tag != 0x0105 && tag != 0x010a)
        return -1;
    fe_base = tag == 0x010a ? 216 : 176;
    flags = fm_le16(raw + 34);
    ftype = raw[27];
    icb->ad_type = flags & 7;
    icb->in_icb = icb->ad_type == 3;
    icb->size = fm_le64(raw + 56);
    icb->uid = fm_le32(raw + 36);
    icb->gid = fm_le32(raw + 40);
    icb->nlink = fm_le16(raw + 48);
    icb->mtime = udf_stamp(raw + (tag == 0x010a ? 92 : 84));
    icb->ea_len = fm_le32(raw + (tag == 0x010a ? 208 : 168));
    icb->ad_len = fm_le32(raw + (tag == 0x010a ? 212 : 172));
    icb->dir = ftype == 4;
    icb->mode = icb->dir ? (S_IFDIR | 0555) : (ftype == 12 ? (S_IFLNK | 0777) : (S_IFREG | 0444));
    icb->raw = raw;
    icb->raw_len = raw_len;
    icb->block = fs->bsize;
    if (fe_base > raw_len || icb->ea_len > raw_len - fe_base)
        return -1;
    if (icb->ad_len > raw_len - fe_base - icb->ea_len)
        icb->ad_len = raw_len - fe_base - icb->ea_len;
    return 0;
}

static int read_icb(udf_fs *fs, uint32_t loc, uint16_t part, udf_icb *icb)
{
    uint8_t *raw;
    int hops = 0;
    memset(icb, 0, sizeof *icb);
    icb->loc = loc;
    icb->part = part;
    raw = malloc(fs->bsize);
    if (!raw)
        return -1;
    while (hops++ < 8) {
        if (map_block(fs, loc, part, raw) != 0) {
            free(raw);
            return -1;
        }
        if (fm_le16(raw) == 0x0103) {
            loc = fm_le32(raw + 20);
            part = fm_le16(raw + 24);
            continue;
        }
        if (parse_fe(fs, raw, fs->bsize, icb) != 0) {
            free(raw);
            return -1;
        }
        icb->loc = loc;
        icb->part = part;
        return 0;
    }
    free(raw);
    return -1;
}

static int collect_ads(udf_fs *fs, const udf_icb *icb, udf_ad *ads, int max, int *n)
{
    const uint8_t *p;
    uint32_t off = 0;
    uint32_t adsz;
    uint16_t tag;
    *n = 0;
    if (icb->in_icb)
        return 0;
    tag = fm_le16(icb->raw);
    p = icb->raw + (tag == 0x010a ? 216 : 176) + icb->ea_len;
    adsz = icb->ad_type == 0 ? 8 : (icb->ad_type == 1 ? 16 : 20);
    while (off + adsz <= icb->ad_len && *n < max) {
        uint32_t raw = fm_le32(p + off);
        uint16_t kind = ad_kind(raw);
        ads[*n].len = ad_len(raw);
        ads[*n].type = kind;
        if (icb->ad_type == 0) {
            ads[*n].loc = fm_le32(p + off + 4);
            ads[*n].part = icb->part;
        } else {
            ads[*n].loc = fm_le32(p + off + 4);
            ads[*n].part = fm_le16(p + off + 8);
        }
        off += adsz;
        if (kind == 3) {
            uint8_t *blk = malloc(fs->bsize);
            uint32_t alen, aoff;
            if (!blk)
                return -1;
            if (map_block(fs, ads[*n].loc, ads[*n].part, blk) != 0) {
                free(blk);
                return -1;
            }
            alen = fm_le32(blk + 20);
            aoff = 24;
            if (fs->bsize < 24 || alen > fs->bsize - 24) {
                free(blk);
                return -1;
            }
            while (aoff + adsz <= 24 + alen && aoff + adsz <= fs->bsize && *n < max) {
                uint32_t r2 = fm_le32(blk + aoff);
                ads[*n].len = ad_len(r2);
                ads[*n].type = ad_kind(r2);
                if (icb->ad_type == 0) {
                    ads[*n].loc = fm_le32(blk + aoff + 4);
                    ads[*n].part = icb->part;
                } else {
                    ads[*n].loc = fm_le32(blk + aoff + 4);
                    ads[*n].part = fm_le16(blk + aoff + 8);
                }
                if (ads[*n].type != 3)
                    (*n)++;
                aoff += adsz;
            }
            free(blk);
            continue;
        }
        if (ads[*n].len)
            (*n)++;
    }
    return 0;
}

static int read_icb_bytes(udf_fs *fs, const udf_icb *icb, uint64_t off, void *buf, size_t n, size_t *got)
{
    uint8_t *out = buf;
    size_t left;
    *got = 0;
    if (off >= icb->size)
        return 0;
    if (off + n > icb->size)
        n = (size_t)(icb->size - off);
    left = n;
    if (icb->in_icb) {
        uint16_t tag = fm_le16(icb->raw);
        const uint8_t *p = icb->raw + (tag == 0x010a ? 216 : 176) + icb->ea_len;
        uint32_t avail = icb->ad_len;
        if (off >= avail)
            return 0;
        if (off + left > avail)
            left = avail - (size_t)off;
        memcpy(out, p + off, left);
        *got = left;
        return 0;
    }
    {
        udf_ad ads[UDF_MAX_AD];
        int nads = 0, i;
        uint64_t skip = off;
        if (collect_ads(fs, icb, ads, UDF_MAX_AD, &nads) != 0)
            return -1;
        for (i = 0; i < nads && left; i++) {
            uint32_t alen = ads[i].len;
            uint32_t pos = 0;
            if (skip >= alen) {
                skip -= alen;
                continue;
            }
            pos = (uint32_t)skip;
            skip = 0;
            while (pos < alen && left) {
                uint8_t *blk = malloc(fs->bsize);
                uint32_t inner = pos % fs->bsize;
                uint32_t chunk;
                if (!blk)
                    return -1;
                if (ads[i].type == 1) {
                    memset(blk, 0, fs->bsize);
                } else if (map_block(fs, ads[i].loc + pos / fs->bsize, ads[i].part, blk) != 0) {
                    free(blk);
                    return -1;
                }
                chunk = fs->bsize - inner;
                if (chunk > alen - pos)
                    chunk = alen - pos;
                if (chunk > left)
                    chunk = (uint32_t)left;
                memcpy(out, blk + inner, chunk);
                free(blk);
                out += chunk;
                left -= chunk;
                pos += chunk;
            }
        }
    }
    *got = n - left;
    return 0;
}

static int walk_dir(udf_fs *fs, const udf_icb *dir, const char *want, udf_icb *found,
                    int (*cb)(void *, const char *), void *user)
{
    uint8_t *data;
    size_t got = 0;
    uint32_t off = 0;
    if (!dir->dir)
        return -1;
    if (dir->size > (32u << 20))
        return -1;
    data = malloc(dir->size ? (size_t)dir->size : 1);
    if (!data)
        return -1;
    if (dir->size && read_icb_bytes(fs, dir, 0, data, (size_t)dir->size, &got) != 0) {
        free(data);
        return -1;
    }
    while (off + 38 <= got) {
        uint8_t lfi = data[off + 19];
        uint16_t liu = fm_le16(data + off + 36);
        uint32_t reclen = 38u + liu + lfi;
        char name[768];
        uint8_t chars;
        reclen = (reclen + 3u) & ~3u;
        if (reclen < 40 || off + reclen > got)
            break;
        chars = data[off + 18];
        if (!(chars & 8) && !(chars & 4) && lfi) {
            cs0_name(data + off + 38 + liu, lfi, name, sizeof name);
            if (name[0] && strcmp(name, ".") != 0 && strcmp(name, "..") != 0) {
                if (want) {
                    if (strcmp(name, want) == 0) {
                        uint32_t loc = fm_le32(data + off + 24);
                        uint16_t part = fm_le16(data + off + 28);
                        free(data);
                        return read_icb(fs, loc, part, found);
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

static int lookup_path(udf_fs *fs, const char *path, udf_icb *out)
{
    char tmp[4096];
    char *save = NULL;
    char *tok;
    udf_icb cur;
    if (read_icb(fs, fs->root_loc, fs->root_part, &cur) != 0)
        return -1;
    if (!path || !path[0] || strcmp(path, "/") == 0) {
        *out = cur;
        return 0;
    }
    snprintf(tmp, sizeof tmp, "%s", path);
    tok = strtok_r(tmp, "/", &save);
    while (tok) {
        udf_icb next;
        if (strcmp(tok, ".") == 0) {
            tok = strtok_r(NULL, "/", &save);
            continue;
        }
        if (!cur.dir) {
            free(cur.raw);
            return -1;
        }
        if (walk_dir(fs, &cur, tok, &next, NULL, NULL) != 0) {
            free(cur.raw);
            return -1;
        }
        free(cur.raw);
        cur = next;
        tok = strtok_r(NULL, "/", &save);
    }
    *out = cur;
    return 0;
}

static int find_vds(udf_fs *fs, uint32_t loc, uint32_t len)
{
    uint32_t i, n = (len + fs->bsize - 1) / fs->bsize;
    uint8_t *blk;
    uint32_t got;
    int got_pd = 0, got_lvd = 0;
    if (n > 256)
        n = 256;
    got = fs->bsize;
    blk = malloc(fs->bsize);
    if (!blk)
        return -1;
    for (i = 0; i < n; i++) {
        uint16_t tag;
        if (pread_full(fs->fd, blk, got, (off_t)(loc + i) * got) != 0)
            break;
        tag = fm_le16(blk);
        if (tag == 8)
            break;
        if (tag == 5 && !got_pd) {
            if (got < 196)
                continue;
            fs->maps[0].kind = 0;
            fs->maps[0].part_num = fm_le16(blk + 22);
            fs->maps[0].start = fm_le32(blk + 188);
            fs->maps[0].length = fm_le32(blk + 192);
            fs->nmaps = 1;
            got_pd = 1;
        }
        if (tag == 6) {
            uint32_t maplen;
            uint32_t nmaps;
            uint32_t off = 440;
            uint32_t m;
            uint32_t pd_start = fs->maps[0].start;
            uint32_t pd_len = fs->maps[0].length;
            uint16_t pd_num = fs->maps[0].part_num;
            uint32_t new_bsize;
            if (got < 272)
                continue;
            maplen = fm_le32(blk + 264);
            nmaps = fm_le32(blk + 268);
            new_bsize = fm_le32(blk + 212);
            if (new_bsize >= 512 && new_bsize <= 65536)
                fs->bsize = new_bsize;
            else
                fs->bsize = 2048;
            fs->root_loc = fm_le32(blk + 252);
            fs->root_part = fm_le16(blk + 256);
            if (nmaps > 8)
                nmaps = 8;
            fs->nmaps = 0;
            for (m = 0; m < nmaps && off + 2 <= 440 + maplen && off + 2 <= got; m++) {
                uint8_t type = blk[off];
                uint8_t mlen = blk[off + 1];
                if (mlen < 2 || off + mlen > got)
                    break;
                memset(&fs->maps[fs->nmaps], 0, sizeof fs->maps[0]);
                if (type == 1 && mlen >= 6) {
                    fs->maps[fs->nmaps].kind = 0;
                    fs->maps[fs->nmaps].part_num = fm_le16(blk + off + 4);
                } else if (type == 2 && mlen >= 64) {
                    const char *id = (const char *)blk + off + 5;
                    fs->maps[fs->nmaps].part_num = fm_le16(blk + off + 38);
                    if (memcmp(id, "*UDF Metadata Partition", 23) == 0) {
                        fs->maps[fs->nmaps].kind = 1;
                        fs->maps[fs->nmaps].meta_loc = fm_le32(blk + off + 40);
                        fs->maps[fs->nmaps].meta_mirror = fm_le32(blk + off + 44);
                    } else if (memcmp(id, "*UDF Sparable Partition", 23) == 0) {
                        fs->maps[fs->nmaps].kind = 2;
                        fs->maps[fs->nmaps].packet = fm_le16(blk + off + 40);
                        fs->maps[fs->nmaps].nspare = blk[off + 42];
                        fs->maps[fs->nmaps].spare[0] = fm_le32(blk + off + 48);
                    } else if (memcmp(id, "*UDF Virtual Partition", 22) == 0) {
                        fs->maps[fs->nmaps].kind = 3;
                    }
                }
                fs->nmaps++;
                off += mlen;
            }
            for (m = 0; m < fs->nmaps; m++) {
                fs->maps[m].start = pd_start;
                fs->maps[m].length = pd_len;
                if (!fs->maps[m].part_num)
                    fs->maps[m].part_num = pd_num;
            }
            got_lvd = 1;
        }
    }
    free(blk);
    if (!got_pd || !got_lvd || !fs->nmaps)
        return -1;
    return 0;
}

static int read_fsd(udf_fs *fs, uint32_t loc, uint16_t part)
{
    uint8_t *blk = malloc(fs->bsize);
    if (!blk)
        return -1;
    if (map_block(fs, loc, part, blk) != 0 || fm_le16(blk) != 0x0100) {
        free(blk);
        return -1;
    }
    fs->root_loc = fm_le32(blk + 404);
    fs->root_part = fm_le16(blk + 408);
    free(blk);
    return 0;
}

static int open_udf(udf_fs *fs)
{
    uint32_t sizes[] = {2048, 512, 1024, 4096};
    unsigned s;
    uint8_t avdp[512];
    for (s = 0; s < 4; s++) {
        uint32_t b = sizes[s];
        uint32_t loc, len;
        fs->bsize = b;
        if (pread_full(fs->fd, avdp, 512, (off_t)256 * b) != 0)
            continue;
        if (!tag_ok(avdp, 2) && fm_le16(avdp) != 2)
            continue;
        loc = fm_le32(avdp + 20);
        len = fm_le32(avdp + 16);
        if (find_vds(fs, loc, len) != 0) {
            loc = fm_le32(avdp + 28);
            len = fm_le32(avdp + 24);
            if (find_vds(fs, loc, len) != 0)
                continue;
        }
        /* LVD stored FSD address temporarily in root_loc */
        if (read_fsd(fs, fs->root_loc, fs->root_part) != 0)
            continue;
        return 0;
    }
    return -1;
}

static void *udf_open_dev(const char *dev, char *err, size_t errlen)
{
    udf_fs *fs = calloc(1, sizeof *fs);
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
    if (open_udf(fs) != 0) {
        snprintf(err, errlen, "udf filesystem cannot be read");
        close(fs->fd);
        free(fs);
        return NULL;
    }
    return fs;
}

static void udf_close_dev(void *priv)
{
    udf_fs *fs = priv;
    int i;
    if (!fs)
        return;
    for (i = 0; i < fs->nopen; i++) {
        if (fs->open[i])
            free(fs->open[i]->icb.raw);
        free(fs->open[i]);
    }
    if (fs->fd >= 0)
        close(fs->fd);
    free(fs);
}

static int udf_getattr_dev(void *priv, const char *path, struct stat *st)
{
    udf_icb icb;
    if (lookup_path(priv, path, &icb) != 0)
        return -ENOENT;
    memset(st, 0, sizeof *st);
    st->st_mode = icb.mode;
    st->st_nlink = icb.nlink ? icb.nlink : 1;
    st->st_uid = icb.uid;
    st->st_gid = icb.gid;
    st->st_size = icb.dir ? 0 : (off_t)icb.size;
    st->st_ino = icb.loc + 1;
    st->st_blksize = (blksize_t)((udf_fs *)priv)->bsize;
    st->st_mtime = icb.mtime;
    st->st_ctime = icb.mtime;
    st->st_atime = icb.mtime;
    free(icb.raw);
    return 0;
}

static int udf_readdir_dev(void *priv, const char *path, int (*cb)(void *, const char *), void *user)
{
    udf_icb icb;
    int rc;
    if (lookup_path(priv, path, &icb) != 0)
        return -ENOENT;
    if (!icb.dir) {
        free(icb.raw);
        return -ENOTDIR;
    }
    rc = walk_dir(priv, &icb, NULL, NULL, cb, user);
    free(icb.raw);
    return rc == 0 ? 0 : -EIO;
}

static int udf_readlink_dev(void *priv, const char *path, char *buf, size_t buflen)
{
    udf_icb icb;
    size_t got = 0;
    uint8_t *data;
    size_t o = 0, i = 0;
    if (!buflen)
        return -EINVAL;
    if (lookup_path(priv, path, &icb) != 0)
        return -ENOENT;
    if (!S_ISLNK(icb.mode)) {
        free(icb.raw);
        return -EINVAL;
    }
    data = malloc(icb.size ? (size_t)icb.size : 1);
    if (!data) {
        free(icb.raw);
        return -ENOMEM;
    }
    if (icb.size && read_icb_bytes(priv, &icb, 0, data, (size_t)icb.size, &got) != 0) {
        free(data);
        free(icb.raw);
        return -EIO;
    }
    while (i + 4 <= got && o + 1 < buflen) {
        uint8_t ctype = data[i];
        uint8_t clen = data[i + 3];
        if (ctype == 3 || ctype == 4) {
            if (o + 1 < buflen)
                buf[o++] = '/';
        } else if (ctype == 5 && i + 4 + clen <= got) {
            unsigned k;
            for (k = 0; k < clen && o + 1 < buflen; k++)
                buf[o++] = (char)data[i + 4 + k];
        }
        i += 4u + clen;
    }
    buf[o] = '\0';
    free(data);
    free(icb.raw);
    return 0;
}

static int udf_open_file_dev(void *priv, const char *path, uint64_t *fh)
{
    udf_fs *fs = priv;
    udf_icb icb;
    udf_file *slot;
    int i;
    if (lookup_path(fs, path, &icb) != 0)
        return -ENOENT;
    if (icb.dir) {
        free(icb.raw);
        return -EISDIR;
    }
    for (i = 0; i < fs->nopen; i++) {
        if (!fs->open[i])
            break;
    }
    if (i == fs->nopen) {
        if (fs->nopen >= (int)(sizeof fs->open / sizeof fs->open[0])) {
            free(icb.raw);
            return -EMFILE;
        }
        fs->nopen++;
    }
    slot = calloc(1, sizeof *slot);
    if (!slot) {
        free(icb.raw);
        return -ENOMEM;
    }
    slot->icb = icb;
    fs->open[i] = slot;
    *fh = (uint64_t)i + 1;
    return 0;
}

static int udf_pread_dev(void *priv, uint64_t fh, void *buf, size_t n, off_t off)
{
    udf_fs *fs = priv;
    size_t got = 0;
    if (fh == 0 || fh > (uint64_t)fs->nopen || !fs->open[fh - 1] || off < 0)
        return -EBADF;
    if (read_icb_bytes(fs, &fs->open[fh - 1]->icb, (uint64_t)off, buf, n, &got) != 0)
        return -EIO;
    return (int)got;
}

static void udf_release_dev(void *priv, uint64_t fh)
{
    udf_fs *fs = priv;
    if (fh == 0 || fh > (uint64_t)fs->nopen)
        return;
    if (fs->open[fh - 1])
        free(fs->open[fh - 1]->icb.raw);
    free(fs->open[fh - 1]);
    fs->open[fh - 1] = NULL;
}

static void udf_meta_dev(void *priv, const char *path, FILE *fp)
{
    udf_icb icb;
    if (lookup_path(priv, path, &icb) != 0)
        return;
    fprintf(fp, ",\"icb\":%u,\"links\":%u", icb.loc, icb.nlink);
    free(icb.raw);
}

static const char *udf_names[] = {"udf", NULL};

const char **fm_udf_names(void)
{
    return udf_names;
}
void *fm_udf_open(const char *dev, char *err, size_t errlen)
{
    return udf_open_dev(dev, err, errlen);
}
void fm_udf_close(void *priv)
{
    udf_close_dev(priv);
}
int fm_udf_getattr(void *priv, const char *path, struct stat *st)
{
    return udf_getattr_dev(priv, path, st);
}
int fm_udf_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user)
{
    return udf_readdir_dev(priv, path, cb, user);
}
int fm_udf_readlink(void *priv, const char *path, char *buf, size_t buflen)
{
    return udf_readlink_dev(priv, path, buf, buflen);
}
int fm_udf_open_file(void *priv, const char *path, uint64_t *fh)
{
    return udf_open_file_dev(priv, path, fh);
}
int fm_udf_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off)
{
    return udf_pread_dev(priv, fh, buf, n, off);
}
void fm_udf_release(void *priv, uint64_t fh)
{
    udf_release_dev(priv, fh);
}
void fm_udf_meta(void *priv, const char *path, FILE *fp)
{
    udf_meta_dev(priv, path, fp);
}
