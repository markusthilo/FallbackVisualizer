/* Read-only LVM2: the logical volumes of every volume group found on the given devices.
 *
 * What is understood:
 *   - the label and header of a physical volume, its metadata areas, and the text metadata in
 *     their ring buffer (including text that wraps around the end of the buffer)
 *   - several volume groups at once; physical volumes are matched by UUID, not by the order
 *     in which the devices were given, and of several copies of the metadata the one with the
 *     highest sequence number counts
 *   - logical volumes with any number of segments: linear and striped, "mirror", the raid
 *     types raid0, raid1, raid4, raid5, raid6 and raid10 (also with images missing, as far as
 *     the level allows), thin volumes, "zero"
 *   - hidden sub-volumes (raid images, mirror legs, pool data) are used, not listed
 *
 * What is not: snapshots with a copy-on-write store, cache, writecache, VDO, integrity.
 * Such a volume is listed with the reason, never served as if it were a plain mapping.
 *
 * Nothing is ever filled in: a read that needs a physical volume that is not there fails.
 */
#include "internal.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <linux/fs.h>

#define LVM_DEPTH_MAX 8
#define LVM_TEXT_MAX ((uint64_t)64 * 1024 * 1024)
#define THIN_BLOCK 4096u
#define THIN_MAGIC 27022010ull
#define DM_RAID_MAGIC 0x64526d44u

/* ---- the configuration-file format of the metadata ---- */

typedef struct cfg_val {
    int is_str;
    char *s;
    uint64_t n;
} cfg_val;

typedef struct cfg_node {
    char *key;
    int section;
    struct cfg_node *child;
    struct cfg_node *next;
    cfg_val *val;
    int nval;
} cfg_node;

static void cfg_free(cfg_node *n)
{
    while (n) {
        cfg_node *next = n->next;
        cfg_free(n->child);
        free(n->val);
        free(n);
        n = next;
    }
}

static char *cfg_skip(char *p)
{
    for (;;) {
        while (*p && isspace((unsigned char)*p))
            p++;
        if (*p != '#')
            return p;
        while (*p && *p != '\n')
            p++;
    }
}

static int cfg_ident(int c)
{
    return isalnum(c) || c == '_' || c == '-' || c == '.' || c == '+';
}

static int cfg_value(char **pp, cfg_node *node)
{
    char *p = *pp;
    cfg_val v;
    cfg_val *grown;

    memset(&v, 0, sizeof v);
    if (*p == '"') {
        char *out = ++p;
        v.is_str = 1;
        v.s = out;
        while (*p && *p != '"') {
            if (*p == '\\' && p[1])
                p++;
            *out++ = *p++;
        }
        if (*p != '"')
            return -1;
        p++;
        *out = '\0';
    } else {
        char *end = p;
        if (!*p || *p == ',' || *p == ']' || *p == '}')
            return -1;
        v.n = strtoull(p, &end, 10);
        while (*end && !isspace((unsigned char)*end) && *end != ',' && *end != ']' && *end != '}')
            end++;
        if (end == p)
            return -1;
        p = end;
    }
    grown = realloc(node->val, (size_t)(node->nval + 1) * sizeof *grown);
    if (!grown)
        return -1;
    node->val = grown;
    node->val[node->nval++] = v;
    *pp = p;
    return 0;
}

/* The text is cut up in place. */
static cfg_node *cfg_parse(char **pp, int depth, int *bad)
{
    cfg_node *head = NULL;
    cfg_node **tail = &head;
    char *p = *pp;

    for (;;) {
        cfg_node *node;
        char *key;
        char *kend;
        char c;

        p = cfg_skip(p);
        if (!*p || *p == '}')
            break;
        key = p;
        while (cfg_ident((unsigned char)*p))
            p++;
        kend = p;
        if (kend == key) {
            *bad = 1;
            break;
        }
        p = cfg_skip(p);
        c = *p;
        if (c != '{' && c != '=') {
            *bad = 1;
            break;
        }
        node = calloc(1, sizeof *node);
        if (!node) {
            *bad = 1;
            break;
        }
        *kend = '\0';
        node->key = key;
        *tail = node;
        tail = &node->next;
        p++;
        if (c == '{') {
            node->section = 1;
            if (depth >= 16) {
                *bad = 1;
                break;
            }
            node->child = cfg_parse(&p, depth + 1, bad);
            if (*bad)
                break;
            p = cfg_skip(p);
            if (*p != '}') {
                *bad = 1;
                break;
            }
            p++;
        } else {
            p = cfg_skip(p);
            if (*p == '[') {
                p++;
                for (;;) {
                    p = cfg_skip(p);
                    if (*p == ']') {
                        p++;
                        break;
                    }
                    if (cfg_value(&p, node) != 0) {
                        *bad = 1;
                        break;
                    }
                    p = cfg_skip(p);
                    if (*p == ',')
                        p++;
                }
            } else if (cfg_value(&p, node) != 0) {
                *bad = 1;
            }
            if (*bad)
                break;
        }
    }
    *pp = p;
    return head;
}

static const cfg_node *cfg_find(const cfg_node *list, const char *key)
{
    for (; list; list = list->next) {
        if (strcmp(list->key, key) == 0)
            return list;
    }
    return NULL;
}

static uint64_t cfg_u64(const cfg_node *list, const char *key, uint64_t def)
{
    const cfg_node *n = cfg_find(list, key);
    if (!n || n->section || n->nval < 1 || n->val[0].is_str)
        return def;
    return n->val[0].n;
}

static const char *cfg_str(const cfg_node *list, const char *key)
{
    const cfg_node *n = cfg_find(list, key);
    if (!n || n->section || n->nval < 1 || !n->val[0].is_str)
        return "";
    return n->val[0].s;
}

static int cfg_flag(const cfg_node *list, const char *key, const char *flag)
{
    const cfg_node *n = cfg_find(list, key);
    int i;
    if (!n || n->section)
        return 0;
    for (i = 0; i < n->nval; i++) {
        if (n->val[i].is_str && strcmp(n->val[i].s, flag) == 0)
            return 1;
    }
    return 0;
}

/* ---- volume groups ---- */

enum { SEG_STRIPED, SEG_MIRROR, SEG_RAID, SEG_THIN, SEG_ZERO, SEG_OTHER };

typedef struct lvm_area {
    int pv;       /* index of the physical volume, or -1 */
    int lv;       /* index of the logical volume, or -1 */
    uint64_t ext; /* first extent used there */
    char name[128];
} lvm_area;

struct lvm_vg;

typedef struct lvm_seg {
    struct lvm_vg *vg;
    uint64_t start; /* extents */
    uint64_t count;
    int type;
    char type_name[40];
    lvm_area *area; /* stripes, mirror legs, or raid images */
    int narea;
    lvm_area *meta; /* raid metadata volumes, one per image, when there are any */
    uint64_t stripe; /* bytes */
    /* raid */
    int level;
    int layout;
    uint64_t data_offset;
    fm_raid *raid;
    /* thin */
    int pool;          /* the thin-pool volume */
    int thin_meta;     /* its metadata volume */
    int thin_data;     /* its data volume */
    int origin;        /* external origin, or -1 */
    uint64_t device_id;
    uint64_t thin_root; /* mapping tree of this device */
    uint64_t thin_chunk; /* bytes */
} lvm_seg;

typedef struct lvm_lv {
    char name[128];
    int visible;
    uint64_t extents;
    lvm_seg *seg;
    int nseg;
    int state; /* 0 not looked at, 1 being looked at, 2 readable, 3 not readable */
    char problem[200];
    char note[96];
} lvm_lv;

typedef struct lvm_pv {
    char name[64];
    char uuid[33];
    uint64_t pe_start; /* bytes */
    uint64_t pe_count;
    int fd; /* -1: the physical volume is not among the devices */
} lvm_pv;

typedef struct lvm_vg {
    char name[128];
    char id[48];
    uint64_t seqno;
    uint64_t extent; /* bytes */
    lvm_pv *pv;
    int npv;
    lvm_lv *lv;
    int nlv;
    int missing; /* physical volumes that are not among the devices */
    int first_dev; /* lowest index of a device that belongs to the group */
    char *text;
    cfg_node *tree;
} lvm_vg;

typedef struct lvm_dev {
    int fd;
    char uuid[33];
    int vg; /* group the device was placed in, or -1 */
} lvm_dev;

typedef struct lvm_ref {
    int vg;
    int lv;
} lvm_ref;

struct fm_lvm {
    lvm_dev *dev;
    int ndev;
    lvm_vg *vg;
    int nvg;
    lvm_ref *ref; /* the volumes that are listed */
    int nref;
};

static int pread_all(int fd, void *buf, size_t n, uint64_t off)
{
    uint8_t *p = buf;
    size_t got = 0;
    while (got < n) {
        ssize_t r = pread(fd, p + got, n - got, (off_t)(off + got));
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

static uint64_t fd_bytes(int fd)
{
    struct stat st;
    uint64_t bytes = 0;
    if (fstat(fd, &st) != 0)
        return 0;
    if (S_ISBLK(st.st_mode)) {
        if (ioctl(fd, BLKGETSIZE64, &bytes) != 0)
            return 0;
        return bytes;
    }
    return (uint64_t)st.st_size;
}

/* "abcdef-ghij-..." as written in the metadata -> the 32 characters of the header */
static void uuid_plain(const char *in, char *out, size_t outlen)
{
    size_t n = 0;
    for (; *in && n + 1 < outlen; in++) {
        if (*in != '-')
            out[n++] = *in;
    }
    out[n] = '\0';
}

static void vg_free(lvm_vg *vg)
{
    int i, s;
    for (i = 0; i < vg->nlv; i++) {
        for (s = 0; s < vg->lv[i].nseg; s++) {
            fm_raid_close(vg->lv[i].seg[s].raid);
            free(vg->lv[i].seg[s].area);
            free(vg->lv[i].seg[s].meta);
        }
        free(vg->lv[i].seg);
    }
    free(vg->lv);
    free(vg->pv);
    cfg_free(vg->tree);
    free(vg->text);
    memset(vg, 0, sizeof *vg);
}

/* ---- reading the metadata of one physical volume ---- */

/* The committed metadata text of one metadata area, or NULL. */
static char *mda_text(int fd, uint64_t mda_off, uint64_t mda_size)
{
    uint8_t h[512];
    uint64_t off, size, own;
    uint32_t flags;
    char *text;

    if (pread_all(fd, h, sizeof h, mda_off) != 0 || memcmp(h + 4, " LVM2 x[5A%r0N*>", 16) != 0)
        return NULL;
    own = fm_le64(h + 32);
    if (own >= 1024 && (mda_size == 0 || own < mda_size))
        mda_size = own;
    off = fm_le64(h + 40);
    size = fm_le64(h + 48);
    flags = fm_le32(h + 60);
    if ((flags & 1u) || off < 512 || size < 8 || size > LVM_TEXT_MAX || mda_size < 1024 || off >= mda_size ||
        size > mda_size - 512)
        return NULL;
    text = malloc((size_t)size + 1);
    if (!text)
        return NULL;
    if (off + size <= mda_size) {
        if (pread_all(fd, text, (size_t)size, mda_off + off) != 0) {
            free(text);
            return NULL;
        }
    } else {
        /* the ring buffer: the text runs to the end of the area and goes on behind the header */
        uint64_t first = mda_size - off;
        if (pread_all(fd, text, (size_t)first, mda_off + off) != 0 ||
            pread_all(fd, text + first, (size_t)(size - first), mda_off + 512) != 0) {
            free(text);
            return NULL;
        }
    }
    text[size] = '\0';
    return text;
}

/* Take over one copy of the metadata of a group: a new group, a newer copy of a known one
   (the older one is dropped), or nothing new. text is consumed. */
static void vg_offer(fm_lvm *lvm, char *text)
{
    char *p = text;
    int bad = 0;
    cfg_node *tree = cfg_parse(&p, 0, &bad);
    const cfg_node *root = tree;
    const char *id;
    uint64_t seqno;
    lvm_vg *vg = NULL;
    int i;

    /* the group is the first section; what follows it are notes of the tool that wrote it */
    while (root && !root->section)
        root = root->next;
    if (!root) {
        cfg_free(tree);
        free(text);
        return;
    }
    id = cfg_str(root->child, "id");
    seqno = cfg_u64(root->child, "seqno", 0);
    for (i = 0; i < lvm->nvg; i++) {
        if (strcmp(lvm->vg[i].id, id) == 0 && strcmp(lvm->vg[i].name, root->key) == 0) {
            vg = &lvm->vg[i];
            break;
        }
    }
    if (vg && vg->seqno >= seqno) {
        cfg_free(tree);
        free(text);
        return;
    }
    if (!vg) {
        lvm_vg *grown = realloc(lvm->vg, (size_t)(lvm->nvg + 1) * sizeof *grown);
        if (!grown) {
            cfg_free(tree);
            free(text);
            return;
        }
        lvm->vg = grown;
        vg = &lvm->vg[lvm->nvg++];
        memset(vg, 0, sizeof *vg);
    } else {
        cfg_free(vg->tree);
        free(vg->text);
    }
    snprintf(vg->name, sizeof vg->name, "%s", root->key);
    snprintf(vg->id, sizeof vg->id, "%s", id);
    vg->seqno = seqno;
    vg->tree = tree;
    vg->text = text;
}

/* Label and header of a physical volume; the metadata it carries is offered to the groups. */
static int dev_scan(fm_lvm *lvm, lvm_dev *dev)
{
    uint8_t head[2048];
    const uint8_t *label = NULL;
    const uint8_t *pvh;
    uint64_t size = fd_bytes(dev->fd);
    uint32_t hoff;
    size_t p;
    int i;
    int lists = 0;

    if (pread_all(dev->fd, head, sizeof head, 0) != 0)
        return -1;
    for (i = 0; i < 4; i++) {
        const uint8_t *l = head + i * 512;
        if (memcmp(l, "LABELONE", 8) == 0 && memcmp(l + 24, "LVM2 001", 8) == 0) {
            label = l;
            break;
        }
    }
    if (!label)
        return -1;
    hoff = fm_le32(label + 20);
    if (hoff < 32 || hoff > 512 - 72)
        return -1;
    pvh = label + hoff;
    memcpy(dev->uuid, pvh, 32);
    dev->uuid[32] = '\0';
    /* two lists of areas, each closed by an empty entry: data, then metadata */
    for (p = hoff + 40; p + 16 <= 512; p += 16) {
        uint64_t off = fm_le64(label + p);
        uint64_t len = fm_le64(label + p + 8);
        if (off == 0) {
            if (++lists == 2)
                break;
            continue;
        }
        if (lists == 1 && (size == 0 || off < size)) {
            char *text = mda_text(dev->fd, off, len);
            if (text)
                vg_offer(lvm, text);
        }
    }
    return 0;
}

/* ---- building the volumes of a group from its metadata ---- */

struct raid_kind {
    const char *name;
    int level;
    int layout;
};

/* dm-raid.c raid_types[] */
static const struct raid_kind raid_kinds[] = {
    {"raid0", 0, 0},        {"raid0_meta", 0, 0},   {"raid1", 1, 0},        {"raid10", 10, 0x102},
    {"raid10_near", 10, 0x102}, {"raid4", 4, 0},    {"raid5", 5, 2},        {"raid5_n", 5, 5},
    {"raid5_ls", 5, 2},     {"raid5_rs", 5, 3},     {"raid5_la", 5, 0},     {"raid5_ra", 5, 1},
    {"raid6", 6, 8},        {"raid6_zr", 6, 8},     {"raid6_nr", 6, 9},     {"raid6_nc", 6, 10},
    {"raid6_n_6", 6, 5},    {"raid6_ls_6", 6, 18},  {"raid6_rs_6", 6, 19},  {"raid6_la_6", 6, 16},
    {"raid6_ra_6", 6, 17},
};

static int vg_find_pv(const lvm_vg *vg, const char *name)
{
    int i;
    for (i = 0; i < vg->npv; i++) {
        if (strcmp(vg->pv[i].name, name) == 0)
            return i;
    }
    return -1;
}

static int vg_find_lv(const lvm_vg *vg, const char *name)
{
    int i;
    if (!name[0])
        return -1;
    for (i = 0; i < vg->nlv; i++) {
        if (strcmp(vg->lv[i].name, name) == 0)
            return i;
    }
    return -1;
}

static void area_set(const lvm_vg *vg, lvm_area *a, const char *name, uint64_t ext)
{
    snprintf(a->name, sizeof a->name, "%s", name);
    a->ext = ext;
    a->pv = vg_find_pv(vg, name);
    a->lv = a->pv < 0 ? vg_find_lv(vg, name) : -1;
}

/* A list of ("name", extent) pairs, or of names only when pairs is 0. */
static int areas_from(const lvm_vg *vg, const cfg_node *list, int pairs, int step, int first, lvm_area **out)
{
    int per = pairs ? 2 : 1;
    int n;
    int i;
    lvm_area *a;

    *out = NULL;
    if (!list || list->section || list->nval < per * step)
        return 0;
    n = list->nval / (per * step);
    a = calloc((size_t)n, sizeof *a);
    if (!a)
        return 0;
    for (i = 0; i < n; i++) {
        const cfg_val *v = &list->val[(i * step + first) * per];
        if (!v->is_str) {
            free(a);
            return 0;
        }
        area_set(vg, &a[i], v->s, pairs && !v[1].is_str ? v[1].n : 0);
    }
    *out = a;
    return n;
}

static void seg_build(lvm_vg *vg, lvm_lv *lv, lvm_seg *seg, const cfg_node *c)
{
    const char *type = cfg_str(c, "type");
    size_t k;

    seg->vg = vg;
    seg->start = cfg_u64(c, "start_extent", 0);
    seg->count = cfg_u64(c, "extent_count", 0);
    seg->pool = seg->thin_meta = seg->thin_data = seg->origin = -1;
    seg->type = SEG_OTHER;
    snprintf(seg->type_name, sizeof seg->type_name, "%s", type);
    if (strcmp(type, "striped") == 0 || strcmp(type, "linear") == 0) {
        seg->type = SEG_STRIPED;
        seg->narea = areas_from(vg, cfg_find(c, "stripes"), 1, 1, 0, &seg->area);
        seg->stripe = cfg_u64(c, "stripe_size", 0) * 512ull;
        return;
    }
    if (strcmp(type, "mirror") == 0) {
        seg->type = SEG_MIRROR;
        seg->narea = areas_from(vg, cfg_find(c, "mirrors"), 1, 1, 0, &seg->area);
        return;
    }
    if (strcmp(type, "zero") == 0) {
        seg->type = SEG_ZERO;
        return;
    }
    if (strcmp(type, "thin") == 0) {
        seg->type = SEG_THIN;
        seg->pool = vg_find_lv(vg, cfg_str(c, "thin_pool"));
        seg->origin = vg_find_lv(vg, cfg_str(c, "external_origin"));
        seg->device_id = cfg_u64(c, "device_id", 0);
        return;
    }
    if (strcmp(type, "thin-pool") == 0) {
        seg->thin_meta = vg_find_lv(vg, cfg_str(c, "metadata"));
        seg->thin_data = vg_find_lv(vg, cfg_str(c, "pool"));
        lv->visible = 0; /* the pool has no content of its own */
        return;
    }
    if (strcmp(type, "cache-pool") == 0 || strcmp(type, "vdo-pool") == 0) {
        lv->visible = 0;
        return;
    }
    for (k = 0; k < sizeof raid_kinds / sizeof raid_kinds[0]; k++) {
        if (strcmp(type, raid_kinds[k].name) != 0)
            continue;
        seg->type = SEG_RAID;
        seg->level = raid_kinds[k].level;
        seg->layout = raid_kinds[k].layout;
        if (seg->level == 10) {
            uint64_t copies = cfg_u64(c, "data_copies", 2);
            seg->layout = 0x100 | (int)(copies >= 2 && copies <= 16 ? copies : 2);
        }
        seg->stripe = cfg_u64(c, "stripe_size", 0) * 512ull;
        seg->data_offset = cfg_u64(c, "data_offset", 0) * 512ull;
        if (cfg_find(c, "raids")) {
            /* pairs of metadata volume and image */
            seg->narea = areas_from(vg, cfg_find(c, "raids"), 0, 2, 1, &seg->area);
            if (areas_from(vg, cfg_find(c, "raids"), 0, 2, 0, &seg->meta) != seg->narea) {
                free(seg->meta);
                seg->meta = NULL;
            }
        } else {
            seg->narea = areas_from(vg, cfg_find(c, "raid0_lvs"), 0, 1, 0, &seg->area);
        }
        return;
    }
}

static int vg_build(lvm_vg *vg)
{
    const cfg_node *root = vg->tree;
    const cfg_node *n;
    int i;

    while (root && !root->section)
        root = root->next;
    if (!root)
        return -1;
    vg->extent = cfg_u64(root->child, "extent_size", 0) * 512ull;
    if (!vg->extent)
        return -1;

    n = cfg_find(root->child, "physical_volumes");
    for (n = n && n->section ? n->child : NULL; n; n = n->next) {
        if (n->section)
            vg->npv++;
    }
    vg->pv = calloc((size_t)(vg->npv ? vg->npv : 1), sizeof *vg->pv);
    if (!vg->pv)
        return -1;
    i = 0;
    n = cfg_find(root->child, "physical_volumes");
    for (n = n && n->section ? n->child : NULL; n; n = n->next) {
        lvm_pv *pv;
        if (!n->section)
            continue;
        pv = &vg->pv[i++];
        snprintf(pv->name, sizeof pv->name, "%s", n->key);
        uuid_plain(cfg_str(n->child, "id"), pv->uuid, sizeof pv->uuid);
        pv->pe_start = cfg_u64(n->child, "pe_start", 0) * 512ull;
        pv->pe_count = cfg_u64(n->child, "pe_count", 0);
        pv->fd = -1;
    }

    n = cfg_find(root->child, "logical_volumes");
    for (n = n && n->section ? n->child : NULL; n; n = n->next) {
        if (n->section)
            vg->nlv++;
    }
    vg->lv = calloc((size_t)(vg->nlv ? vg->nlv : 1), sizeof *vg->lv);
    if (!vg->lv)
        return -1;
    /* names first: segments refer to volumes that come later in the text */
    i = 0;
    n = cfg_find(root->child, "logical_volumes");
    for (n = n && n->section ? n->child : NULL; n; n = n->next) {
        if (!n->section)
            continue;
        snprintf(vg->lv[i].name, sizeof vg->lv[i].name, "%s", n->key);
        vg->lv[i].visible = cfg_flag(n->child, "status", "VISIBLE");
        i++;
    }
    i = 0;
    n = cfg_find(root->child, "logical_volumes");
    for (n = n && n->section ? n->child : NULL; n; n = n->next) {
        lvm_lv *lv;
        const cfg_node *c;
        int s = 0;
        if (!n->section)
            continue;
        lv = &vg->lv[i++];
        for (c = n->child; c; c = c->next) {
            if (c->section && strncmp(c->key, "segment", 7) == 0)
                lv->nseg++;
        }
        lv->seg = calloc((size_t)(lv->nseg ? lv->nseg : 1), sizeof *lv->seg);
        if (!lv->seg)
            return -1;
        for (c = n->child; c; c = c->next) {
            lvm_seg *seg;
            if (!c->section || strncmp(c->key, "segment", 7) != 0)
                continue;
            seg = &lv->seg[s++];
            seg_build(vg, lv, seg, c->child);
            if (seg->start + seg->count > lv->extents)
                lv->extents = seg->start + seg->count;
        }
    }
    /* A snapshot ties an origin to a copy-on-write store. The origin reads as it is; the
       store is a list of exceptions and means nothing when read from start to end. */
    n = cfg_find(root->child, "logical_volumes");
    for (n = n && n->section ? n->child : NULL; n; n = n->next) {
        const cfg_node *c;
        if (!n->section)
            continue;
        for (c = n->child; c; c = c->next) {
            int cow;
            if (!c->section || strcmp(cfg_str(c->child, "type"), "snapshot") != 0)
                continue;
            cow = vg_find_lv(vg, cfg_str(c->child, "cow_store"));
            if (cow >= 0 && !vg->lv[cow].problem[0]) {
                vg->lv[cow].state = 3;
                snprintf(vg->lv[cow].problem, sizeof vg->lv[cow].problem,
                         "snapshot of %s with a copy-on-write store; only the origin can be read",
                         cfg_str(c->child, "origin"));
            }
        }
    }
    return 0;
}

/* ---- reading ---- */

static int lv_read(lvm_vg *vg, int index, uint8_t *buf, size_t n, uint64_t off, int depth);

static int area_read(lvm_vg *vg, const lvm_area *a, uint8_t *buf, size_t n, uint64_t off, int depth)
{
    if (a->pv >= 0) {
        const lvm_pv *pv = &vg->pv[a->pv];
        if (pv->fd < 0)
            return -1;
        return pread_all(pv->fd, buf, n, pv->pe_start + a->ext * vg->extent + off);
    }
    if (a->lv >= 0)
        return lv_read(vg, a->lv, buf, n, a->ext * vg->extent + off, depth + 1);
    return -1;
}

static int raid_member_read(void *ctx, int slot, void *buf, size_t n, uint64_t off)
{
    lvm_seg *seg = ctx;
    if (slot < 0 || slot >= seg->narea)
        return -1;
    return area_read(seg->vg, &seg->area[slot], buf, n, off, 1);
}

/* dm-btree: 0 found, 1 no such key, -1 cannot be read */
static int thin_lookup(lvm_vg *vg, int meta, uint64_t root, uint64_t key, uint64_t *val)
{
    uint8_t node[THIN_BLOCK];
    uint64_t blk = root;
    int level;

    for (level = 0; level < 24; level++) {
        uint32_t flags, nr, max, vsize;
        int lo, hi;
        if (lv_read(vg, meta, node, sizeof node, blk * THIN_BLOCK, 1) != 0)
            return -1;
        flags = fm_le32(node + 4);
        nr = fm_le32(node + 16);
        max = fm_le32(node + 20);
        vsize = fm_le32(node + 24);
        if (fm_le64(node + 8) != blk || vsize != 8 || nr > max || max > (THIN_BLOCK - 32) / 16)
            return -1;
        lo = -1;
        hi = (int)nr;
        while (hi - lo > 1) {
            int mid = lo + (hi - lo) / 2;
            if (fm_le64(node + 32 + (size_t)mid * 8) <= key)
                lo = mid;
            else
                hi = mid;
        }
        if (lo < 0)
            return 1;
        *val = fm_le64(node + 32 + (size_t)max * 8 + (size_t)lo * 8);
        if (flags & 1u) {
            blk = *val;
            continue;
        }
        if (!(flags & 2u))
            return -1;
        return fm_le64(node + 32 + (size_t)lo * 8) == key ? 0 : 1;
    }
    return -1;
}

static int thin_read(lvm_vg *vg, const lvm_seg *seg, uint8_t *buf, size_t n, uint64_t off, uint64_t lv_off, int depth)
{
    while (n) {
        uint64_t block = off / seg->thin_chunk;
        uint64_t in = off % seg->thin_chunk;
        size_t part = (size_t)(seg->thin_chunk - in);
        uint64_t val = 0;
        int rc;

        if (part > n)
            part = n;
        rc = thin_lookup(vg, seg->thin_meta, seg->thin_root, block, &val);
        if (rc < 0)
            return -1;
        if (rc == 0) {
            if (lv_read(vg, seg->thin_data, buf, part, (val >> 24) * seg->thin_chunk + in, depth + 1) != 0)
                return -1;
        } else if (seg->origin >= 0 && lv_off < vg->lv[seg->origin].extents * vg->extent) {
            /* never written here: the block of the volume this one was taken from */
            uint64_t have = vg->lv[seg->origin].extents * vg->extent - lv_off;
            size_t take = part < have ? part : (size_t)have;
            if (lv_read(vg, seg->origin, buf, take, lv_off, depth + 1) != 0)
                return -1;
            memset(buf + take, 0, part - take);
        } else {
            memset(buf, 0, part); /* never written: reads as zeros */
        }
        buf += part;
        off += part;
        lv_off += part;
        n -= part;
    }
    return 0;
}

static int seg_read(lvm_vg *vg, const lvm_seg *seg, uint8_t *buf, size_t n, uint64_t off, int depth)
{
    int i;

    switch (seg->type) {
    case SEG_ZERO:
        memset(buf, 0, n);
        return 0;
    case SEG_STRIPED:
        if (seg->narea == 1)
            return area_read(vg, &seg->area[0], buf, n, off, depth);
        if (seg->narea < 1 || !seg->stripe)
            return -1;
        while (n) {
            uint64_t chunk = off / seg->stripe;
            uint64_t in = off % seg->stripe;
            size_t part = (size_t)(seg->stripe - in);
            if (part > n)
                part = n;
            if (area_read(vg, &seg->area[chunk % (uint64_t)seg->narea], buf, part,
                          chunk / (uint64_t)seg->narea * seg->stripe + in, depth) != 0)
                return -1;
            buf += part;
            off += part;
            n -= part;
        }
        return 0;
    case SEG_MIRROR:
        for (i = 0; i < seg->narea; i++) {
            if (area_read(vg, &seg->area[i], buf, n, off, depth) == 0)
                return 0;
        }
        return -1;
    case SEG_RAID:
        if (!seg->raid)
            return -1;
        return fm_raid_pread(seg->raid, buf, n, off) == 0 ? 0 : -1;
    case SEG_THIN:
        if (seg->thin_meta < 0 || seg->thin_data < 0 || !seg->thin_chunk)
            return -1;
        return thin_read(vg, seg, buf, n, off, seg->start * vg->extent + off, depth);
    default:
        return -1;
    }
}

static int lv_read(lvm_vg *vg, int index, uint8_t *buf, size_t n, uint64_t off, int depth)
{
    const lvm_lv *lv;

    if (index < 0 || index >= vg->nlv || depth > LVM_DEPTH_MAX)
        return -1;
    lv = &vg->lv[index];
    if (off > lv->extents * vg->extent || n > lv->extents * vg->extent - off)
        return -1;
    while (n) {
        uint64_t ext = off / vg->extent;
        const lvm_seg *seg = NULL;
        uint64_t in;
        uint64_t left;
        size_t part;
        int s;

        for (s = 0; s < lv->nseg; s++) {
            if (ext >= lv->seg[s].start && ext < lv->seg[s].start + lv->seg[s].count) {
                seg = &lv->seg[s];
                break;
            }
        }
        if (!seg)
            return -1; /* no segment covers this extent */
        in = off - seg->start * vg->extent;
        left = seg->count * vg->extent - in;
        part = n < left ? n : (size_t)left;
        if (seg_read(vg, seg, buf, part, in, depth) != 0)
            return -1;
        buf += part;
        off += part;
        n -= part;
    }
    return 0;
}

/* ---- can a volume be read with the physical volumes that are there? ---- */

static int lv_check(lvm_vg *vg, int index, int depth);

static int area_check(lvm_vg *vg, const lvm_area *a, int depth, char *why, size_t whylen)
{
    if (a->pv >= 0) {
        if (vg->pv[a->pv].fd >= 0)
            return 0;
        snprintf(why, whylen, "physical volume %s (%.6s...) is missing", vg->pv[a->pv].name, vg->pv[a->pv].uuid);
        return -1;
    }
    if (a->lv >= 0) {
        if (lv_check(vg, a->lv, depth + 1) == 0)
            return 0;
        snprintf(why, whylen, "%s", vg->lv[a->lv].problem);
        return -1;
    }
    snprintf(why, whylen, "%s is neither a physical nor a logical volume of the group", a->name);
    return -1;
}

/* The superblock dm-raid keeps in front of each image says which images had failed or were
   still being rebuilt when the volume was last in use. Such an image is not read. */
static void raid_images_state(lvm_vg *vg, const lvm_seg *seg, uint8_t *have)
{
    uint64_t events[FM_RAID_MAX];
    uint64_t failed = 0;
    uint64_t newest = 0;
    uint8_t known[FM_RAID_MAX];
    int i;

    if (!seg->meta)
        return;
    memset(known, 0, sizeof known);
    for (i = 0; i < seg->narea; i++) {
        uint8_t sb[64];
        char why[8];
        if (!have[i] || area_check(vg, &seg->meta[i], 1, why, sizeof why) != 0 ||
            area_read(vg, &seg->meta[i], sb, sizeof sb, 0, 1) != 0 || fm_le32(sb) != DM_RAID_MAGIC)
            continue;
        known[i] = 1;
        events[i] = fm_le64(sb + 16);
        if (events[i] >= newest) {
            newest = events[i];
            failed = fm_le64(sb + 24);
        }
        if (fm_le64(sb + 40) != UINT64_MAX && seg->level != 0)
            have[i] = 0; /* was being rebuilt */
    }
    for (i = 0; i < seg->narea; i++) {
        if (!known[i] || seg->level == 0)
            continue;
        if (events[i] + 1 < newest || (i < 64 && (failed >> i & 1u)))
            have[i] = 0;
    }
}

static int raid_check(lvm_vg *vg, lvm_lv *lv, lvm_seg *seg, int depth)
{
    fm_raid_geo geo;
    uint8_t have[FM_RAID_MAX];
    char why[200] = "";
    char err[200] = "";
    uint64_t bytes = seg->count * vg->extent;
    uint64_t image = 0;
    uint64_t per;
    int n = seg->narea;
    int copies = seg->layout & 0xff;
    int out = 0;
    int allowed;
    int i;

    if (n < 1 || n > FM_RAID_MAX) {
        snprintf(lv->problem, sizeof lv->problem, "%s volume with %d images cannot be read", seg->type_name, n);
        return -1;
    }
    for (i = 0; i < n; i++) {
        char w[200] = "";
        have[i] = area_check(vg, &seg->area[i], depth, w, sizeof w) == 0;
        if (!have[i] && !why[0])
            snprintf(why, sizeof why, "%s", w);
        if (have[i] && seg->area[i].lv >= 0) {
            uint64_t sz = vg->lv[seg->area[i].lv].extents * vg->extent;
            if (!image || sz < image)
                image = sz;
        }
    }
    raid_images_state(vg, seg, have);
    for (i = 0; i < n; i++)
        out += !have[i];
    switch (seg->level) {
    case 1:
        allowed = n - 1;
        per = bytes;
        break;
    case 4:
    case 5:
        allowed = 1;
        per = n > 1 ? bytes / (uint64_t)(n - 1) : 0;
        break;
    case 6:
        allowed = 2;
        per = n > 2 ? bytes / (uint64_t)(n - 2) : 0;
        break;
    case 10:
        allowed = n - (n + copies - 1) / copies; /* at most; which ones matters as well */
        per = bytes * (uint64_t)copies / (uint64_t)n;
        if (seg->stripe && per % seg->stripe)
            per += seg->stripe - per % seg->stripe;
        break;
    default:
        allowed = 0;
        per = bytes / (uint64_t)n;
        break;
    }
    if (seg->level == 10 && out <= allowed) {
        /* every chunk lies on `copies` neighbouring images; one of each such set must be there */
        int g, k;
        for (g = 0; g < n && out <= allowed; g++) {
            int alive = 0;
            for (k = 0; k < copies; k++)
                alive += have[(g * copies + k) % n];
            if (!alive)
                allowed = -1;
        }
    }
    if (out > allowed) {
        snprintf(lv->problem, sizeof lv->problem, "%d of %d %s images cannot be read%s%s", out, n, seg->type_name,
                 why[0] ? ": " : "", why);
        return -1;
    }
    if (image > seg->data_offset && (!per || per > image - seg->data_offset))
        per = image - seg->data_offset;
    memset(&geo, 0, sizeof geo);
    geo.level = seg->level;
    geo.layout = seg->layout;
    geo.chunk = (uint32_t)seg->stripe;
    geo.raid_disks = n;
    geo.data_offset = seg->data_offset;
    geo.data_size = per;
    if (!per || fm_raid_open_members(&geo, have, raid_member_read, seg, &seg->raid, err, sizeof err) != 0 ||
        fm_raid_size(seg->raid) < bytes) {
        snprintf(lv->problem, sizeof lv->problem, "%s volume: %s", seg->type_name,
                 err[0] ? err : "the images are smaller than the volume");
        fm_raid_close(seg->raid);
        seg->raid = NULL;
        return -1;
    }
    if (out)
        snprintf(lv->note, sizeof lv->note, "%s, %d of %d images missing", seg->type_name, out, n);
    else
        snprintf(lv->note, sizeof lv->note, "%s, %d images", seg->type_name, n);
    return 0;
}

static int thin_check(lvm_vg *vg, lvm_lv *lv, lvm_seg *seg, int depth)
{
    uint8_t sb[THIN_BLOCK];
    const lvm_lv *pool;
    uint64_t root = 0;
    int s;
    int rc;

    if (seg->pool < 0) {
        snprintf(lv->problem, sizeof lv->problem, "the pool of the thin volume is not in the group");
        return -1;
    }
    pool = &vg->lv[seg->pool];
    for (s = 0; s < pool->nseg; s++) {
        if (pool->seg[s].thin_meta >= 0 && pool->seg[s].thin_data >= 0) {
            seg->thin_meta = pool->seg[s].thin_meta;
            seg->thin_data = pool->seg[s].thin_data;
            break;
        }
    }
    if (seg->thin_meta < 0) {
        snprintf(lv->problem, sizeof lv->problem, "thin pool %s names no metadata and data volume", pool->name);
        return -1;
    }
    if (lv_check(vg, seg->thin_meta, depth + 1) != 0 || lv_check(vg, seg->thin_data, depth + 1) != 0) {
        const lvm_lv *bad = vg->lv[seg->thin_meta].state == 3 ? &vg->lv[seg->thin_meta] : &vg->lv[seg->thin_data];
        snprintf(lv->problem, sizeof lv->problem, "thin pool %s: %s", pool->name, bad->problem);
        return -1;
    }
    if (seg->origin >= 0 && lv_check(vg, seg->origin, depth + 1) != 0) {
        snprintf(lv->problem, sizeof lv->problem, "origin %s: %s", vg->lv[seg->origin].name,
                 vg->lv[seg->origin].problem);
        return -1;
    }
    if (lv_read(vg, seg->thin_meta, sb, sizeof sb, 0, 1) != 0 || fm_le64(sb + 32) != THIN_MAGIC) {
        snprintf(lv->problem, sizeof lv->problem, "thin pool %s: the pool metadata cannot be read", pool->name);
        return -1;
    }
    seg->thin_chunk = (uint64_t)fm_le32(sb + 336) * 512ull;
    rc = seg->thin_chunk ? thin_lookup(vg, seg->thin_meta, fm_le64(sb + 320), seg->device_id, &root) : -1;
    if (rc != 0) {
        snprintf(lv->problem, sizeof lv->problem, "thin pool %s: %s", pool->name,
                 rc == 1 ? "the pool does not know this volume" : "the pool metadata cannot be read");
        return -1;
    }
    seg->thin_root = root;
    snprintf(lv->note, sizeof lv->note, "thin volume in pool %s", pool->name);
    return 0;
}

static int lv_check(lvm_vg *vg, int index, int depth)
{
    lvm_lv *lv = &vg->lv[index];
    int s;
    int i;

    if (lv->state == 2)
        return 0;
    if (lv->state == 3)
        return -1;
    if (lv->state == 1 || depth > LVM_DEPTH_MAX) {
        snprintf(lv->problem, sizeof lv->problem, "the volume refers to itself");
        lv->state = 3;
        return -1;
    }
    lv->state = 1;
    if (lv->nseg == 0 || lv->extents == 0)
        snprintf(lv->problem, sizeof lv->problem, "the volume has no segments");
    for (s = 0; s < lv->nseg && !lv->problem[0]; s++) {
        lvm_seg *seg = &lv->seg[s];
        char why[200] = "";
        int ok = 0;
        switch (seg->type) {
        case SEG_ZERO:
            break;
        case SEG_STRIPED:
            if (seg->narea < 1 || (seg->narea > 1 && !seg->stripe))
                snprintf(lv->problem, sizeof lv->problem, "segment %d names no place for its data", s + 1);
            for (i = 0; i < seg->narea && !lv->problem[0]; i++) {
                if (area_check(vg, &seg->area[i], depth, why, sizeof why) != 0)
                    snprintf(lv->problem, sizeof lv->problem, "%s", why);
            }
            break;
        case SEG_MIRROR:
            for (i = 0; i < seg->narea; i++) {
                if (area_check(vg, &seg->area[i], depth, why, sizeof why) == 0)
                    ok++;
            }
            if (!ok)
                snprintf(lv->problem, sizeof lv->problem, "no leg of the mirror can be read%s%s", why[0] ? ": " : "",
                         why);
            else if (ok < seg->narea)
                snprintf(lv->note, sizeof lv->note, "mirror, %d of %d legs missing", seg->narea - ok, seg->narea);
            else
                snprintf(lv->note, sizeof lv->note, "mirror, %d legs", seg->narea);
            break;
        case SEG_RAID:
            raid_check(vg, lv, seg, depth);
            break;
        case SEG_THIN:
            thin_check(vg, lv, seg, depth);
            break;
        default:
            snprintf(lv->problem, sizeof lv->problem, "volumes of type %s are not supported",
                     seg->type_name[0] ? seg->type_name : "(none)");
            break;
        }
    }
    lv->state = lv->problem[0] ? 3 : 2;
    return lv->problem[0] ? -1 : 0;
}

/* ---- interface ---- */

fm_lvm *fm_lvm_open(const char **devs, int ndevs, char *err, size_t errlen)
{
    fm_lvm *lvm = calloc(1, sizeof *lvm);
    int i, v, p;

    if (err && errlen)
        err[0] = '\0';
    if (!lvm || ndevs <= 0) {
        snprintf(err, errlen, "no LVM physical volume");
        free(lvm);
        return NULL;
    }
    lvm->dev = calloc((size_t)ndevs, sizeof *lvm->dev);
    if (!lvm->dev) {
        snprintf(err, errlen, "out of memory");
        free(lvm);
        return NULL;
    }
    lvm->ndev = ndevs;
    for (i = 0; i < ndevs; i++) {
        lvm->dev[i].vg = -1;
        lvm->dev[i].fd = open(devs[i], O_RDONLY | O_CLOEXEC);
        if (lvm->dev[i].fd < 0)
            continue;
        if (dev_scan(lvm, &lvm->dev[i]) != 0) {
            close(lvm->dev[i].fd);
            lvm->dev[i].fd = -1;
        }
    }
    for (v = 0; v < lvm->nvg; v++) {
        lvm_vg *vg = &lvm->vg[v];
        vg->first_dev = -1;
        if (vg_build(vg) != 0) {
            vg->nlv = 0;
            continue;
        }
        for (p = 0; p < vg->npv; p++) {
            for (i = 0; i < ndevs; i++) {
                if (lvm->dev[i].fd < 0 || lvm->dev[i].vg >= 0 || strcmp(lvm->dev[i].uuid, vg->pv[p].uuid) != 0)
                    continue;
                vg->pv[p].fd = lvm->dev[i].fd;
                lvm->dev[i].vg = v;
                if (vg->first_dev < 0 || i < vg->first_dev)
                    vg->first_dev = i;
                break;
            }
            if (vg->pv[p].fd < 0)
                vg->missing++;
        }
    }
    for (v = 0; v < lvm->nvg; v++) {
        lvm_vg *vg = &lvm->vg[v];
        for (i = 0; i < vg->nlv; i++) {
            lvm_ref *grown;
            if (!vg->lv[i].visible)
                continue;
            lv_check(vg, i, 0);
            grown = realloc(lvm->ref, (size_t)(lvm->nref + 1) * sizeof *grown);
            if (!grown)
                break;
            lvm->ref = grown;
            lvm->ref[lvm->nref].vg = v;
            lvm->ref[lvm->nref].lv = i;
            lvm->nref++;
        }
    }
    if (lvm->nvg == 0) {
        snprintf(err, errlen, "no LVM metadata can be read");
        fm_lvm_close(lvm);
        return NULL;
    }
    return lvm;
}

static const lvm_lv *ref_lv(const fm_lvm *lvm, int index, const lvm_vg **vg_out)
{
    if (!lvm || index < 0 || index >= lvm->nref)
        return NULL;
    if (vg_out)
        *vg_out = &lvm->vg[lvm->ref[index].vg];
    return &lvm->vg[lvm->ref[index].vg].lv[lvm->ref[index].lv];
}

int fm_lvm_count(const fm_lvm *lvm)
{
    return lvm ? lvm->nref : 0;
}

const char *fm_lvm_name(const fm_lvm *lvm, int index)
{
    const lvm_lv *lv = ref_lv(lvm, index, NULL);
    return lv ? lv->name : "";
}

/* Why the volume cannot be read, or "" when it can. */
const char *fm_lvm_problem(const fm_lvm *lvm, int index)
{
    const lvm_lv *lv = ref_lv(lvm, index, NULL);
    return lv ? lv->problem : "";
}

/* What the volume is made of when that is worth telling, or "". */
const char *fm_lvm_note(const fm_lvm *lvm, int index)
{
    const lvm_lv *lv = ref_lv(lvm, index, NULL);
    return lv ? lv->note : "";
}

uint64_t fm_lvm_size(const fm_lvm *lvm, int index)
{
    const lvm_vg *vg = NULL;
    const lvm_lv *lv = ref_lv(lvm, index, &vg);
    return lv ? lv->extents * vg->extent : 0;
}

/* The volume group a listed volume belongs to, as an index below fm_lvm_groups(). */
int fm_lvm_group(const fm_lvm *lvm, int index)
{
    if (!lvm || index < 0 || index >= lvm->nref)
        return -1;
    return lvm->ref[index].vg;
}

int fm_lvm_groups(const fm_lvm *lvm)
{
    return lvm ? lvm->nvg : 0;
}

const char *fm_lvm_group_name(const fm_lvm *lvm, int group)
{
    if (!lvm || group < 0 || group >= lvm->nvg)
        return "";
    return lvm->vg[group].name;
}

/* Physical volumes of the group that are not among the devices. */
int fm_lvm_group_missing(const fm_lvm *lvm, int group)
{
    if (!lvm || group < 0 || group >= lvm->nvg)
        return 0;
    return lvm->vg[group].missing;
}

int fm_lvm_group_pvs(const fm_lvm *lvm, int group)
{
    if (!lvm || group < 0 || group >= lvm->nvg)
        return 0;
    return lvm->vg[group].npv;
}

/* The group the device with this index (in the list given to fm_lvm_open) belongs to, or -1
   when it is not a physical volume of any group whose metadata was found. */
int fm_lvm_device_group(const fm_lvm *lvm, int dev)
{
    if (!lvm || dev < 0 || dev >= lvm->ndev)
        return -1;
    return lvm->dev[dev].vg;
}

/* n bytes or -1. A read that cannot be satisfied completely fails; nothing is filled in. */
int fm_lvm_pread(fm_lvm *lvm, int index, void *buf, size_t n, uint64_t off)
{
    lvm_vg *vg;
    uint64_t size;

    if (!lvm || index < 0 || index >= lvm->nref)
        return -1;
    vg = &lvm->vg[lvm->ref[index].vg];
    size = vg->lv[lvm->ref[index].lv].extents * vg->extent;
    if (vg->lv[lvm->ref[index].lv].state != 2)
        return -1;
    if (off >= size)
        return 0;
    if (n > size - off)
        n = (size_t)(size - off);
    if (lv_read(vg, lvm->ref[index].lv, buf, n, off, 0) != 0)
        return -1;
    return (int)n;
}

void fm_lvm_close(fm_lvm *lvm)
{
    int i;
    if (!lvm)
        return;
    for (i = 0; i < lvm->nvg; i++)
        vg_free(&lvm->vg[i]);
    free(lvm->vg);
    for (i = 0; i < lvm->ndev; i++) {
        if (lvm->dev[i].fd >= 0)
            close(lvm->dev[i].fd);
    }
    free(lvm->dev);
    free(lvm->ref);
    free(lvm);
}
