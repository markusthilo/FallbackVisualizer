#include "internal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <linux/fs.h>

#ifndef BLKGETSIZE64
#define BLKGETSIZE64 _IOR(0x12, 114, size_t)
#endif

/*
 * Reconstruct NTFS volume shadow copies from the Microsoft software provider
 * store on the volume. Each snapshot is the current volume with the copy-on-write
 * blocks from that snapshot and every newer snapshot applied back.
 *
 * The volume header lives at byte 7680. Catalog and store blocks are 16 KiB.
 * Block descriptors record where the previous contents of a 16 KiB volume block
 * were saved. A forwarder sends the read to the next newer snapshot. An overlay
 * bitmap selects 512-byte sectors inside one saved block.
 */

#define VSS_BLOCK 16384u
#define VSS_HEADER 7680u
#define VSS_FLAG_FORWARDER 0x1u
#define VSS_FLAG_OVERLAY 0x2u
#define VSS_FLAG_UNUSED 0x4u
#define VSS_MAX_STORES 128
#define VSS_MAX_DESCS 4000000

static const uint8_t VSS_GUID[16] = {0x6b, 0x87, 0x08, 0x38, 0x76, 0xc1, 0x48, 0x4e,
                                    0xb7, 0xae, 0x04, 0x04, 0x6e, 0x6c, 0xc7, 0x52};

struct vss_desc {
    uint64_t original;
    uint64_t relative;
    uint64_t at;
    uint32_t flags;
    uint32_t bitmap;
    int overlay;
    int live;
    int reversed;
};

struct vss_store {
    uint8_t id[16];
    int has_id;
    int has_meta;
    int has_loc;
    uint64_t created;
    uint64_t list_off;
    uint64_t bitmap_off;
    uint64_t prev_bitmap_off;
    struct vss_desc *desc;
    int ndesc;
    int desc_cap;
    int *forward;
    int nforward;
    int fwd_cap;
    int *reverse;
    int nreverse;
    int rev_cap;
    uint8_t *cur_bits;
    uint8_t *prev_bits;
    int has_prev;
};

struct fm_vss {
    int fd;
    uint64_t size;
    uint64_t nblocks;
    struct vss_store *stores;
    int nstores;
};

static int dev_read(fm_vss *v, void *buf, size_t n, uint64_t off)
{
    uint8_t *p = buf;

    if (off >= v->size) {
        memset(buf, 0, n);
        return 0;
    }
    if (n > v->size - off) {
        size_t keep = (size_t)(v->size - off);
        if (dev_read(v, buf, keep, off) != 0)
            return -1;
        memset(p + keep, 0, n - keep);
        return 0;
    }
    while (n > 0) {
        ssize_t r = pread(v->fd, p, n, (off_t)off);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (r == 0) {
            memset(p, 0, n);
            return 0;
        }
        p += r;
        off += (uint64_t)r;
        n -= (size_t)r;
    }
    return 0;
}

static int lower_bound(const struct vss_store *s, const int *arr, int n, uint64_t key, int relative)
{
    int lo = 0;
    int hi = n;

    while (lo < hi) {
        int mid = lo + (hi - lo) / 2;
        uint64_t value = relative ? s->desc[arr[mid]].relative : s->desc[arr[mid]].original;
        if (value < key)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo;
}

static int find_key(const struct vss_store *s, const int *arr, int n, uint64_t key, int relative)
{
    int pos = lower_bound(s, arr, n, key, relative);
    if (pos >= n)
        return -1;
    if ((relative ? s->desc[arr[pos]].relative : s->desc[arr[pos]].original) != key)
        return -1;
    return pos;
}

static int grow_ints(int **arr, int *cap, int need)
{
    int next;
    int *fresh;

    if (need <= *cap)
        return 0;
    next = *cap ? *cap * 2 : 64;
    while (next < need) {
        if (next > 100000000)
            return -1;
        next *= 2;
    }
    fresh = realloc(*arr, (size_t)next * sizeof *fresh);
    if (!fresh)
        return -1;
    *arr = fresh;
    *cap = next;
    return 0;
}

static int insert_at(int **arr, int *n, int *cap, int pos, int value)
{
    if (grow_ints(arr, cap, *n + 1) != 0)
        return -1;
    memmove(*arr + pos + 1, *arr + pos, (size_t)(*n - pos) * sizeof **arr);
    (*arr)[pos] = value;
    (*n)++;
    return 0;
}

static void remove_at(int *arr, int *n, int pos)
{
    memmove(arr + pos, arr + pos + 1, (size_t)(*n - pos - 1) * sizeof *arr);
    (*n)--;
}

static int new_desc(struct vss_store *s, char *err, size_t errlen)
{
    struct vss_desc *fresh;

    if (s->ndesc >= VSS_MAX_DESCS) {
        snprintf(err, errlen, "shadow copy has too many blocks");
        return -1;
    }
    if (s->ndesc >= s->desc_cap) {
        int cap = s->desc_cap ? s->desc_cap * 2 : 256;
        fresh = realloc(s->desc, (size_t)cap * sizeof *fresh);
        if (!fresh) {
            snprintf(err, errlen, "out of memory");
            return -1;
        }
        s->desc = fresh;
        s->desc_cap = cap;
    }
    memset(&s->desc[s->ndesc], 0, sizeof s->desc[0]);
    s->desc[s->ndesc].overlay = -1;
    return s->ndesc++;
}

static int desc_insert(struct vss_store *s, uint64_t original, uint64_t relative, uint64_t at, uint32_t flags,
                       uint32_t bitmap, char *err, size_t errlen)
{
    uint64_t placed = original;
    int id;
    int pos;
    int existing;
    int rev_pos;

    if (flags & VSS_FLAG_UNUSED)
        return 0;
    if ((flags & VSS_FLAG_OVERLAY) == 0) {
        rev_pos = find_key(s, s->reverse, s->nreverse, original, 1);
        if (rev_pos >= 0) {
            int rev = s->reverse[rev_pos];
            placed = s->desc[rev].original;
            remove_at(s->reverse, &s->nreverse, rev_pos);
            s->desc[rev].reversed = 0;
        }
    }
    if ((flags & VSS_FLAG_FORWARDER) && placed == relative)
        return 0;
    id = new_desc(s, err, errlen);
    if (id < 0)
        return -1;
    s->desc[id].original = placed;
    s->desc[id].relative = relative;
    s->desc[id].at = at;
    s->desc[id].flags = flags;
    s->desc[id].bitmap = bitmap;

    pos = lower_bound(s, s->forward, s->nforward, placed, 0);
    if (pos < s->nforward && s->desc[s->forward[pos]].original == placed) {
        existing = s->forward[pos];
        if (flags & VSS_FLAG_OVERLAY) {
            int overlay = (s->desc[existing].flags & VSS_FLAG_OVERLAY) ? existing : s->desc[existing].overlay;
            if (overlay >= 0)
                s->desc[overlay].bitmap |= bitmap;
            else
                s->desc[existing].overlay = id;
            return 0;
        }
        s->forward[pos] = id;
        s->desc[id].live = 1;
        s->desc[existing].live = 0;
        if (s->desc[existing].flags & VSS_FLAG_OVERLAY) {
            if (s->desc[existing].overlay >= 0) {
                snprintf(err, errlen, "shadow copy overlay is inconsistent");
                return -1;
            }
            if (s->desc[existing].reversed) {
                int rp = find_key(s, s->reverse, s->nreverse, s->desc[existing].relative, 1);
                if (rp >= 0) {
                    remove_at(s->reverse, &s->nreverse, rp);
                    s->desc[existing].reversed = 0;
                }
            }
            s->desc[id].overlay = existing;
        } else {
            s->desc[id].overlay = s->desc[existing].overlay;
            s->desc[existing].overlay = -1;
        }
    } else if (insert_at(&s->forward, &s->nforward, &s->fwd_cap, pos, id) != 0) {
        snprintf(err, errlen, "out of memory");
        return -1;
    } else {
        s->desc[id].live = 1;
    }

    if (flags & VSS_FLAG_FORWARDER) {
        int rpos = lower_bound(s, s->reverse, s->nreverse, relative, 1);
        if (rpos < s->nreverse && s->desc[s->reverse[rpos]].relative == relative) {
            int old = s->reverse[rpos];
            s->reverse[rpos] = id;
            s->desc[old].reversed = 0;
        } else if (insert_at(&s->reverse, &s->nreverse, &s->rev_cap, rpos, id) != 0) {
            snprintf(err, errlen, "out of memory");
            return -1;
        }
        s->desc[id].reversed = 1;
    }
    return 0;
}

static int load_bitmap(fm_vss *v, uint64_t off, uint8_t **out, char *err, size_t errlen)
{
    size_t bytes;
    uint8_t *bits;
    uint64_t bit = 0;
    int hops = 0;

    *out = NULL;
    if (off == 0)
        return 0;
    if (v->nblocks > (512ull << 20)) {
        snprintf(err, errlen, "volume is too large to map shadow-copy allocation bits");
        return -1;
    }
    bytes = (size_t)((v->nblocks + 7) / 8);
    bits = calloc(1, bytes ? bytes : 1);
    if (!bits) {
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    while (off != 0 && bit < v->nblocks) {
        uint8_t block[VSS_BLOCK];
        uint32_t type;
        uint64_t next;
        size_t i;

        if (++hops > 100000 || off > v->size || v->size - off < VSS_BLOCK) {
            free(bits);
            snprintf(err, errlen, "shadow copy bitmap is truncated or cyclic");
            return -1;
        }
        if (dev_read(v, block, sizeof block, off) != 0) {
            free(bits);
            snprintf(err, errlen, "cannot read shadow copy bitmap");
            return -1;
        }
        if (memcmp(block, VSS_GUID, sizeof VSS_GUID) != 0) {
            free(bits);
            snprintf(err, errlen, "shadow copy bitmap has a bad identifier");
            return -1;
        }
        type = fm_le32(block + 20);
        next = fm_le64(block + 40);
        if (type != 6) {
            free(bits);
            snprintf(err, errlen, "shadow copy bitmap has record type %u", type);
            return -1;
        }
        for (i = 128; i < VSS_BLOCK && bit < v->nblocks; i++) {
            int b;
            for (b = 0; b < 8 && bit < v->nblocks; b++, bit++) {
                if ((block[i] >> b) & 1)
                    bits[bit / 8] |= (uint8_t)(1u << (bit % 8));
            }
        }
        if (next == off) {
            free(bits);
            snprintf(err, errlen, "shadow copy bitmap loops");
            return -1;
        }
        off = next;
    }
    *out = bits;
    return 0;
}

static int load_list(fm_vss *v, struct vss_store *s, char *err, size_t errlen)
{
    uint64_t off = s->list_off;
    int hops = 0;

    while (off != 0) {
        uint8_t block[VSS_BLOCK];
        uint32_t type;
        uint64_t next;
        size_t at;

        if (++hops > 1000000 || off > v->size || v->size - off < VSS_BLOCK) {
            snprintf(err, errlen, "shadow copy block list is truncated or cyclic");
            return -1;
        }
        if (dev_read(v, block, sizeof block, off) != 0) {
            snprintf(err, errlen, "cannot read shadow copy block list");
            return -1;
        }
        if (memcmp(block, VSS_GUID, sizeof VSS_GUID) != 0) {
            snprintf(err, errlen, "shadow copy block list has a bad identifier");
            return -1;
        }
        type = fm_le32(block + 20);
        next = fm_le64(block + 40);
        if (type != 3) {
            snprintf(err, errlen, "shadow copy block list has record type %u", type);
            return -1;
        }
        for (at = 128; at + 32 <= VSS_BLOCK; at += 32) {
            const uint8_t *ent = block + at;
            int zero = 1;
            size_t i;
            for (i = 0; i < 32; i++) {
                if (ent[i]) {
                    zero = 0;
                    break;
                }
            }
            if (zero)
                continue;
            if (desc_insert(s, fm_le64(ent), fm_le64(ent + 8), fm_le64(ent + 16), fm_le32(ent + 24),
                            fm_le32(ent + 28), err, errlen) != 0)
                return -1;
        }
        if (next == off) {
            snprintf(err, errlen, "shadow copy block list loops");
            return -1;
        }
        off = next;
    }
    return 0;
}

static struct vss_store *store_by_id(struct vss_store *stores, int n, const uint8_t *id)
{
    int i;
    for (i = 0; i < n; i++) {
        if (stores[i].has_id && memcmp(stores[i].id, id, 16) == 0)
            return &stores[i];
    }
    return NULL;
}

static struct vss_store *add_store(struct vss_store **stores, int *n, int *cap, const uint8_t *id, char *err,
                                   size_t errlen)
{
    struct vss_store *found = store_by_id(*stores, *n, id);
    struct vss_store *fresh;

    if (found)
        return found;
    if (*n >= VSS_MAX_STORES) {
        snprintf(err, errlen, "too many volume shadow copies");
        return NULL;
    }
    if (*n >= *cap) {
        int next = *cap ? *cap * 2 : 8;
        fresh = realloc(*stores, (size_t)next * sizeof *fresh);
        if (!fresh) {
            snprintf(err, errlen, "out of memory");
            return NULL;
        }
        *stores = fresh;
        *cap = next;
    }
    found = &(*stores)[*n];
    memset(found, 0, sizeof *found);
    memcpy(found->id, id, 16);
    found->has_id = 1;
    (*n)++;
    return found;
}

static int parse_catalog(fm_vss *v, uint64_t catalog, struct vss_store **out, int *nout, int *external, char *err,
                         size_t errlen)
{
    struct vss_store *stores = NULL;
    int n = 0;
    int cap = 0;
    uint64_t off = catalog;
    int hops = 0;

    *out = NULL;
    *nout = 0;
    *external = 0;
    while (off != 0) {
        uint8_t block[VSS_BLOCK];
        uint64_t next;
        size_t at;

        if (++hops > 4096 || off > v->size || v->size - off < VSS_BLOCK) {
            snprintf(err, errlen, "shadow copy catalog is truncated or cyclic");
            goto fail;
        }
        if (dev_read(v, block, sizeof block, off) != 0) {
            snprintf(err, errlen, "cannot read shadow copy catalog");
            goto fail;
        }
        if (memcmp(block, VSS_GUID, sizeof VSS_GUID) != 0 || fm_le32(block + 20) != 2) {
            snprintf(err, errlen, "shadow copy catalog is not a catalog block");
            goto fail;
        }
        next = fm_le64(block + 40);
        for (at = 128; at + 128 <= VSS_BLOCK; at += 128) {
            uint64_t kind = fm_le64(block + at);
            struct vss_store *st;
            if (kind == 0 || kind == 1)
                continue;
            if (kind != 2 && kind != 3) {
                snprintf(err, errlen, "shadow copy catalog entry type %llu is not supported",
                         (unsigned long long)kind);
                goto fail;
            }
            st = add_store(&stores, &n, &cap, block + at + 16, err, errlen);
            if (!st)
                goto fail;
            if (kind == 2) {
                st->has_meta = 1;
                st->created = fm_le64(block + at + 48);
            } else {
                st->has_loc = 1;
                st->list_off = fm_le64(block + at + 8);
                st->bitmap_off = fm_le64(block + at + 48);
                st->prev_bitmap_off = fm_le64(block + at + 72);
            }
        }
        if (next == off) {
            snprintf(err, errlen, "shadow copy catalog loops");
            goto fail;
        }
        off = next;
    }
    *out = stores;
    *nout = n;
    return 0;
fail:
    free(stores);
    return -1;
}

static void store_clear(struct vss_store *s)
{
    free(s->desc);
    free(s->forward);
    free(s->reverse);
    free(s->cur_bits);
    free(s->prev_bits);
    memset(s, 0, sizeof *s);
}

static void sort_stores(struct vss_store *stores, int n)
{
    int i;
    for (i = 1; i < n; i++) {
        struct vss_store key = stores[i];
        int j = i;
        while (j > 0 && stores[j - 1].created > key.created) {
            stores[j] = stores[j - 1];
            j--;
        }
        stores[j] = key;
    }
}

static int bit_on(const fm_vss *v, const uint8_t *bits, uint64_t off)
{
    uint64_t block;

    if (!bits)
        return 0;
    block = off / VSS_BLOCK;
    if (block >= v->nblocks)
        return 0;
    return (bits[block / 8] >> (block % 8)) & 1;
}

static int lookup_forward(const struct vss_store *s, uint64_t off)
{
    uint64_t base = off & ~((uint64_t)VSS_BLOCK - 1);
    int pos = find_key(s, s->forward, s->nforward, base, 0);
    return pos < 0 ? -1 : s->forward[pos];
}

static int read_store(fm_vss *v, int store, int active, uint8_t *buf, size_t len, uint64_t off, int depth)
{
    if (depth > VSS_MAX_STORES)
        return -1;
    while (len > 0) {
        struct vss_store *s = &v->stores[store];
        uint64_t rel = off % VSS_BLOCK;
        size_t chunk = (size_t)(VSS_BLOCK - rel);
        int id = lookup_forward(s, off);
        int use = id;
        int in_list = id >= 0;
        uint64_t data_off = 0;
        int in_rev = 0;
        int in_cur = 0;
        int in_prev = 0;

        if (chunk > len)
            chunk = len;
        if (in_list) {
            struct vss_desc *d = &s->desc[id];
            int overlay = (d->flags & VSS_FLAG_OVERLAY) ? id : d->overlay;
            data_off = (d->flags & VSS_FLAG_FORWARDER) ? d->relative : d->at;
            if (overlay >= 0) {
                if (store != active) {
                    if (use == overlay)
                        in_list = 0;
                } else {
                    uint32_t map = s->desc[overlay].bitmap;
                    uint32_t sector = (uint32_t)(rel / 512u);
                    uint32_t sector_off = (uint32_t)(rel % 512u);
                    int left = 32 - (int)sector;
                    if (sector < 32)
                        map >>= sector;
                    else
                        left = 0;
                    chunk = 0;
                    if (left > 0 && (map & 1u)) {
                        data_off = s->desc[overlay].at;
                        use = overlay;
                        chunk = 512u - sector_off;
                        map >>= 1;
                        left--;
                        while ((map & 1u) && left > 0) {
                            map >>= 1;
                            chunk += 512;
                            left--;
                        }
                    } else {
                        if (use == overlay)
                            in_list = 0;
                        chunk = 512u - sector_off;
                        if (left > 0) {
                            map >>= 1;
                            left--;
                        }
                        while (left > 0 && (map & 1u) == 0) {
                            map >>= 1;
                            chunk += 512;
                            left--;
                        }
                    }
                }
            }
            if (in_list)
                data_off += rel;
        }
        if (chunk > len)
            chunk = len;
        if (chunk == 0) {
            chunk = len < 512 ? len : 512;
            in_list = 0;
        }
        if (!in_list && store + 1 == v->nstores && store == active) {
            uint64_t base = off & ~((uint64_t)VSS_BLOCK - 1);
            if (find_key(s, s->reverse, s->nreverse, base, 1) >= 0)
                in_rev = 1;
            if (bit_on(v, s->cur_bits, off))
                in_cur = 1;
            in_prev = !s->has_prev || bit_on(v, s->prev_bits, off);
        }
        if (in_list) {
            if ((s->desc[use].flags & VSS_FLAG_FORWARDER) && store + 1 < v->nstores) {
                if (read_store(v, store + 1, active, buf, chunk, data_off, depth + 1) != 0)
                    return -1;
            } else if (dev_read(v, buf, chunk, data_off) != 0) {
                return -1;
            }
        } else if (store + 1 < v->nstores) {
            if (read_store(v, store + 1, active, buf, chunk, off, depth + 1) != 0)
                return -1;
        } else if (!in_rev && in_cur && in_prev) {
            memset(buf, 0, chunk);
        } else if (dev_read(v, buf, chunk, off) != 0) {
            return -1;
        }
        buf += chunk;
        off += chunk;
        len -= chunk;
    }
    return 0;
}

static int block_inside(uint64_t size, uint64_t off)
{
    return off != 0 && off <= size && size - off >= VSS_BLOCK;
}

int fm_vss_open(const char *path, fm_vss **out, char *err, size_t errlen)
{
    fm_vss *v;
    uint8_t header[512];
    struct vss_store *found = NULL;
    struct vss_store *kept = NULL;
    int nfound = 0;
    int external = 0;
    int located = 0;
    int i;
    uint64_t catalog;
    off_t end;

    if (out)
        *out = NULL;
    if (!path || !out) {
        snprintf(err, errlen, "missing shadow copy source");
        return -1;
    }
    err[0] = '\0';
    v = calloc(1, sizeof *v);
    if (!v) {
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    v->fd = open(path, O_RDONLY | O_CLOEXEC);
    if (v->fd < 0) {
        snprintf(err, errlen, "open %s: %s", path, strerror(errno));
        free(v);
        return -1;
    }
    {
        struct stat st;
        uint64_t bytes = 0;
        if (fstat(v->fd, &st) == 0 && S_ISBLK(st.st_mode) && ioctl(v->fd, BLKGETSIZE64, &bytes) == 0)
            v->size = bytes;
        else {
            end = lseek(v->fd, 0, SEEK_END);
            if (end < 0) {
                snprintf(err, errlen, "cannot size %s: %s", path, strerror(errno));
                goto fail;
            }
            v->size = (uint64_t)end;
        }
    }
    v->nblocks = v->size / VSS_BLOCK;
    if (v->size < VSS_HEADER + sizeof header) {
        fm_vss_close(v);
        return 0;
    }
    if (dev_read(v, header, sizeof header, VSS_HEADER) != 0) {
        snprintf(err, errlen, "cannot read volume shadow copy header");
        goto fail;
    }
    if (memcmp(header, VSS_GUID, sizeof VSS_GUID) != 0 || fm_le32(header + 20) != 1) {
        fm_vss_close(v);
        return 0;
    }
    catalog = fm_le64(header + 48);
    if (catalog == 0) {
        fm_vss_close(v);
        return 0;
    }
    if (!block_inside(v->size, catalog)) {
        snprintf(err, errlen, "shadow copy catalog offset is outside the volume");
        goto fail;
    }
    if (parse_catalog(v, catalog, &found, &nfound, &external, err, errlen) != 0)
        goto fail;
    for (i = 0; i < nfound; i++) {
        if (found[i].has_meta && found[i].has_loc && found[i].list_off != 0)
            located++;
        else if (found[i].has_meta && !found[i].has_loc)
            external++;
    }
    if (located == 0) {
        free(found);
        if (external > 0) {
            snprintf(err, errlen, "shadow copy storage is on another volume");
            goto fail;
        }
        fm_vss_close(v);
        return 0;
    }
    kept = calloc((size_t)located, sizeof *kept);
    if (!kept) {
        snprintf(err, errlen, "out of memory");
        free(found);
        goto fail;
    }
    located = 0;
    for (i = 0; i < nfound; i++) {
        if (found[i].has_meta && found[i].has_loc && found[i].list_off != 0)
            kept[located++] = found[i];
    }
    free(found);
    found = NULL;
    sort_stores(kept, located);
    v->stores = kept;
    v->nstores = located;
    for (i = 0; i < located; i++) {
        struct vss_store *s = &v->stores[i];
        if (!block_inside(v->size, s->list_off) ||
            (s->bitmap_off && !block_inside(v->size, s->bitmap_off)) ||
            (s->prev_bitmap_off && !block_inside(v->size, s->prev_bitmap_off))) {
            snprintf(err, errlen, "shadow copy store points outside the volume");
            goto fail;
        }
        if (load_list(v, s, err, errlen) != 0)
            goto fail;
        if (load_bitmap(v, s->bitmap_off, &s->cur_bits, err, errlen) != 0)
            goto fail;
        s->has_prev = s->prev_bitmap_off != 0;
        if (s->has_prev && load_bitmap(v, s->prev_bitmap_off, &s->prev_bits, err, errlen) != 0)
            goto fail;
    }
    *out = v;
    return 0;
fail:
    fm_vss_close(v);
    return -1;
}

int fm_vss_count(const fm_vss *vss)
{
    return vss ? vss->nstores : 0;
}

uint64_t fm_vss_size(const fm_vss *vss)
{
    return vss ? vss->size : 0;
}

int fm_vss_created(const fm_vss *vss, int index, char *buf, size_t len)
{
    uint64_t ticks;
    time_t sec;
    struct tm tm;

    if (!vss || index < 0 || index >= vss->nstores || !buf || len == 0)
        return -1;
    ticks = vss->stores[index].created;
    if (ticks < 116444736000000000ull) {
        snprintf(buf, len, "unknown time");
        return 0;
    }
    sec = (time_t)((ticks - 116444736000000000ull) / 10000000ull);
    if (!gmtime_r(&sec, &tm)) {
        snprintf(buf, len, "unknown time");
        return 0;
    }
    if (strftime(buf, len, "%Y-%m-%d %H:%M:%S UTC", &tm) == 0)
        snprintf(buf, len, "unknown time");
    return 0;
}

int fm_vss_pread(fm_vss *vss, int index, void *buf, size_t n, uint64_t off)
{
    if (!vss || index < 0 || index >= vss->nstores || (!buf && n))
        return -1;
    if (n == 0)
        return 0;
    if (off >= vss->size) {
        memset(buf, 0, n);
        return 0;
    }
    if (n > vss->size - off) {
        size_t keep = (size_t)(vss->size - off);
        if (read_store(vss, index, index, buf, keep, off, 0) != 0)
            return -1;
        memset((uint8_t *)buf + keep, 0, n - keep);
        return 0;
    }
    return read_store(vss, index, index, buf, n, off, 0);
}

void fm_vss_close(fm_vss *vss)
{
    int i;
    if (!vss)
        return;
    for (i = 0; i < vss->nstores; i++)
        store_clear(&vss->stores[i]);
    free(vss->stores);
    if (vss->fd >= 0)
        close(vss->fd);
    free(vss);
}
