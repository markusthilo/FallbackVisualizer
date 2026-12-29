#include "cfb.h"

#include "util.h"

#include <stdlib.h>
#include <string.h>

#define CFB_END 0xFFFFFFFEu
#define CFB_MAX_SECTORS (1u << 24)
#define CFB_MAX_ENTRIES 65536u

struct cfb_entry {
    char name[200];
    int type;
    uint32_t start;
    uint64_t size;
};

struct fv_cfb {
    const unsigned char *data;
    size_t len;
    unsigned sector_shift;
    unsigned mini_shift;
    uint32_t mini_cutoff;
    uint32_t *fat;
    size_t fat_n;
    uint32_t *minifat;
    size_t minifat_n;
    unsigned char *ministream;
    size_t ministream_n;
    struct cfb_entry *entries;
    size_t entry_n;
};

static const unsigned char CFB_SIG[8] = {0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1};

int fv_cfb_is(const unsigned char *data, size_t len)
{
    return len >= 8 && memcmp(data, CFB_SIG, 8) == 0;
}

static const unsigned char *sector(const fv_cfb *c, uint32_t n)
{
    uint64_t size = (uint64_t)1 << c->sector_shift;
    uint64_t off = ((uint64_t)n + 1) * size;

    if (off + size > c->len)
        return NULL;
    return c->data + off;
}

/* Follow a chain through the FAT and return its bytes. The chain length is bounded so a loop cannot hang. */
static unsigned char *read_chain(const fv_cfb *c, uint32_t start, uint64_t want, size_t *out_len)
{
    size_t size = (size_t)1 << c->sector_shift;
    size_t cap = 0;
    size_t used = 0;
    unsigned char *buf = NULL;
    uint32_t s = start;
    size_t hops = 0;

    while (s < CFB_END && s < c->fat_n && hops++ <= c->fat_n) {
        const unsigned char *p = sector(c, s);
        if (!p)
            break;
        if (used + size > cap) {
            size_t ncap = cap ? cap * 2 : size * 8;
            unsigned char *nb = realloc(buf, ncap);
            if (!nb) {
                free(buf);
                return NULL;
            }
            buf = nb;
            cap = ncap;
        }
        memcpy(buf + used, p, size);
        used += size;
        if (want && used >= want)
            break;
        s = c->fat[s];
    }
    if (want && used > want)
        used = (size_t)want;
    *out_len = used;
    if (!buf)
        buf = calloc(1, 1);
    return buf;
}

static int load_fat(fv_cfb *c)
{
    size_t per = ((size_t)1 << c->sector_shift) / 4;
    uint32_t fat_sectors = fv_le32(c->data + 44);
    uint32_t difat_next = fv_le32(c->data + 68);
    uint32_t difat_count = fv_le32(c->data + 72);
    uint32_t *list;
    size_t n = 0;
    size_t i;
    size_t hops = 0;

    if (fat_sectors == 0 || fat_sectors > CFB_MAX_SECTORS / per)
        return -1;
    list = malloc((size_t)fat_sectors * sizeof *list);
    if (!list)
        return -1;
    for (i = 0; i < 109 && n < fat_sectors; i++) {
        uint32_t s = fv_le32(c->data + 76 + i * 4);
        if (s >= CFB_END)
            break;
        list[n++] = s;
    }
    while (n < fat_sectors && difat_next < CFB_END && hops++ <= difat_count + 1) {
        const unsigned char *p = sector(c, difat_next);
        if (!p)
            break;
        for (i = 0; i + 1 < per && n < fat_sectors; i++) {
            uint32_t s = fv_le32(p + i * 4);
            if (s >= CFB_END)
                continue;
            list[n++] = s;
        }
        difat_next = fv_le32(p + (per - 1) * 4);
    }
    c->fat = calloc(n ? n * per : 1, sizeof *c->fat);
    if (!c->fat) {
        free(list);
        return -1;
    }
    c->fat_n = n * per;
    for (i = 0; i < n; i++) {
        const unsigned char *p = sector(c, list[i]);
        size_t k;
        for (k = 0; k < per; k++)
            c->fat[i * per + k] = p ? fv_le32(p + k * 4) : CFB_END;
    }
    free(list);
    return n ? 0 : -1;
}

fv_cfb *fv_cfb_open(const unsigned char *data, size_t len)
{
    fv_cfb *c;
    unsigned char *dir;
    size_t dir_len = 0;
    size_t i;
    unsigned major;

    if (len < 512 || !fv_cfb_is(data, len))
        return NULL;
    c = calloc(1, sizeof *c);
    if (!c)
        return NULL;
    c->data = data;
    c->len = len;
    major = fv_le16(data + 26);
    c->sector_shift = fv_le16(data + 30);
    c->mini_shift = fv_le16(data + 32);
    c->mini_cutoff = fv_le32(data + 56);
    if ((c->sector_shift != 9 && c->sector_shift != 12) || c->mini_shift != 6 || load_fat(c) != 0) {
        fv_cfb_close(c);
        return NULL;
    }
    dir = read_chain(c, fv_le32(data + 48), 0, &dir_len);
    if (!dir || dir_len < 128) {
        free(dir);
        fv_cfb_close(c);
        return NULL;
    }
    c->entry_n = dir_len / 128;
    if (c->entry_n > CFB_MAX_ENTRIES)
        c->entry_n = CFB_MAX_ENTRIES;
    c->entries = calloc(c->entry_n, sizeof *c->entries);
    if (!c->entries) {
        free(dir);
        fv_cfb_close(c);
        return NULL;
    }
    for (i = 0; i < c->entry_n; i++) {
        const unsigned char *e = dir + i * 128;
        unsigned name_bytes = fv_le16(e + 64);
        struct cfb_entry *ent = &c->entries[i];

        ent->type = e[66];
        if (name_bytes >= 2 && name_bytes <= 64)
            fv_utf16le_utf8(e, name_bytes - 2, ent->name, sizeof ent->name);
        ent->start = fv_le32(e + 116);
        ent->size = major >= 4 ? fv_le64(e + 120) : fv_le32(e + 120);
    }
    free(dir);

    /* Streams below the cutoff live in the mini stream, which the root entry holds. */
    if (c->entries[0].type == FV_CFB_ROOT && c->entries[0].size > 0 && c->entries[0].size < (1u << 30)) {
        unsigned char *mf;
        size_t mf_len = 0;
        c->ministream = read_chain(c, c->entries[0].start, c->entries[0].size, &c->ministream_n);
        mf = read_chain(c, fv_le32(data + 60), 0, &mf_len);
        if (mf && mf_len >= 4) {
            c->minifat_n = mf_len / 4;
            c->minifat = malloc(c->minifat_n * sizeof *c->minifat);
            if (c->minifat) {
                for (i = 0; i < c->minifat_n; i++)
                    c->minifat[i] = fv_le32(mf + i * 4);
            } else {
                c->minifat_n = 0;
            }
        }
        free(mf);
    }
    return c;
}

void fv_cfb_close(fv_cfb *c)
{
    if (!c)
        return;
    free(c->fat);
    free(c->minifat);
    free(c->ministream);
    free(c->entries);
    free(c);
}

size_t fv_cfb_count(const fv_cfb *c)
{
    return c ? c->entry_n : 0;
}

const char *fv_cfb_name(const fv_cfb *c, size_t i)
{
    return c && i < c->entry_n ? c->entries[i].name : "";
}

int fv_cfb_type(const fv_cfb *c, size_t i)
{
    return c && i < c->entry_n ? c->entries[i].type : 0;
}

uint64_t fv_cfb_size(const fv_cfb *c, size_t i)
{
    return c && i < c->entry_n ? c->entries[i].size : 0;
}

int fv_cfb_find(const fv_cfb *c, const char *name)
{
    size_t i;

    if (!c || !name)
        return -1;
    for (i = 0; i < c->entry_n; i++) {
        if (c->entries[i].type && fv_ieq(c->entries[i].name, name))
            return (int)i;
    }
    return -1;
}

unsigned char *fv_cfb_read(const fv_cfb *c, size_t index, size_t limit, size_t *len)
{
    const struct cfb_entry *e;

    *len = 0;
    if (!c || index >= c->entry_n)
        return NULL;
    e = &c->entries[index];
    if (e->type != FV_CFB_STREAM || e->size > limit)
        return NULL;
    if (e->size < c->mini_cutoff) {
        size_t mini = (size_t)1 << c->mini_shift;
        unsigned char *buf = malloc((size_t)e->size + 1);
        size_t used = 0;
        uint32_t s = e->start;
        size_t hops = 0;

        if (!buf)
            return NULL;
        while (used < e->size && s < CFB_END && s < c->minifat_n && hops++ <= c->minifat_n) {
            size_t off = (size_t)s * mini;
            size_t take = (size_t)e->size - used < mini ? (size_t)e->size - used : mini;
            if (off + take > c->ministream_n)
                break;
            memcpy(buf + used, c->ministream + off, take);
            used += take;
            s = c->minifat[s];
        }
        *len = used;
        return buf;
    }
    return read_chain(c, e->start, e->size, len);
}
