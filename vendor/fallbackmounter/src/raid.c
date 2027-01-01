#include "internal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <linux/fs.h>

/* Read-only reconstruction of Linux md arrays. The address arithmetic follows the kernel
   (drivers/md: md-linear.c, raid0.c, raid1.c, raid5.c, raid10.c) so that an array is read
   exactly as the kernel would present it. */

#define MD_MAGIC 0xa92b4efcu
#define RAID_IO 65536u

#define MD_FEATURE_RECOVERY_OFFSET 2u
#define MD_FEATURE_RESHAPE_ACTIVE 4u

#define RAID0_ALT_MULTIZONE_LAYOUT 2

struct raid0_zone {
    uint64_t start;     /* first array byte of the zone */
    uint64_t end;       /* first array byte after the zone */
    uint64_t dev_start; /* offset of the zone inside each of its members */
    int nb;
    int dev[FM_RAID_MAX];
};

struct fm_raid {
    fm_raid_geo geo;
    int fd[FM_RAID_MAX];
    uint8_t have[FM_RAID_MAX]; /* the member can be read */
    fm_raid_member_fn rd;      /* members that are not devices: read through this */
    void *rd_ctx;
    uint64_t doff[FM_RAID_MAX];  /* data offset of each member */
    uint64_t avail[FM_RAID_MAX]; /* usable data bytes of each member */
    int nmembers;
    uint64_t size;     /* array size */
    uint64_t dev_size; /* bytes used on each member (levels 1, 4, 5, 6, 10) */
    struct raid0_zone zone[FM_RAID_MAX];
    int nzones;
    uint64_t lin_start[FM_RAID_MAX + 1];
    int near;
    int far;
    int far_offset;
    int far_set_size;
    uint64_t stride;
};

static uint8_t gf_exp[512];
static uint8_t gf_log[256];
static int gf_ready;

static void gf_init(void)
{
    unsigned x = 1;
    int i;

    if (gf_ready)
        return;
    for (i = 0; i < 255; i++) {
        gf_exp[i] = (uint8_t)x;
        gf_log[x] = (uint8_t)i;
        x <<= 1;
        if (x & 0x100)
            x ^= 0x11d;
    }
    for (i = 255; i < 512; i++)
        gf_exp[i] = gf_exp[i - 255];
    gf_ready = 1;
}

static uint8_t gf_mul(uint8_t a, uint8_t b)
{
    if (!a || !b)
        return 0;
    return gf_exp[gf_log[a] + gf_log[b]];
}

static uint8_t gf_div(uint8_t a, uint8_t b)
{
    if (!a || !b)
        return 0;
    return gf_exp[gf_log[a] + 255 - gf_log[b]];
}

static uint8_t gf_pow2(int n)
{
    return gf_exp[n % 255];
}

static int pread_full(int fd, void *buf, size_t n, uint64_t off)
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

static uint64_t device_bytes(int fd)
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
    return st.st_size > 0 ? (uint64_t)st.st_size : 0;
}

/* Locate the md superblock. A version 1 superblock records its own position, which keeps a
   superblock that belongs to a nested or neighbouring device from being taken for this one. */
static int find_sb(int fd, uint64_t size, uint8_t *sb, size_t sblen, uint64_t *off_out, int *meta_out)
{
    uint8_t mag[8];
    uint64_t try_off[3];
    int try_meta[3];
    int ntry = 0;
    int i;

    if (sblen < 4096)
        return -1;
    memset(sb, 0, sblen);
    try_off[ntry] = 0;
    try_meta[ntry++] = 11;
    try_off[ntry] = 4096;
    try_meta[ntry++] = 12;
    if (size >= 16 * 512) {
        try_off[ntry] = ((size / 512 - 16) & ~7ull) * 512ull;
        try_meta[ntry++] = 10;
    }
    for (i = 0; i < ntry; i++) {
        uint64_t off = try_off[i];
        size_t n = sblen;
        if (off + 256 > size)
            continue;
        if (pread_full(fd, mag, 8, off) != 0 || fm_le32(mag) != MD_MAGIC || fm_le32(mag + 4) != 1)
            continue;
        if (off + n > size)
            n = (size_t)(size - off);
        if (pread_full(fd, sb, n, off) != 0)
            continue;
        if (fm_le64(sb + 144) * 512ull != off) {
            memset(sb, 0, sblen);
            continue;
        }
        *off_out = off;
        *meta_out = try_meta[i];
        return 0;
    }
    if (size >= 128 * 1024) {
        uint64_t off = (size & ~((uint64_t)65536 - 1)) - 65536;
        if (pread_full(fd, mag, 8, off) == 0 && (fm_le32(mag) == MD_MAGIC || fm_be32(mag) == MD_MAGIC)) {
            int be = fm_le32(mag) != MD_MAGIC;
            uint32_t major = be ? fm_be32(mag + 4) : fm_le32(mag + 4);
            if (major == 0 && pread_full(fd, sb, 4096, off) == 0) {
                *off_out = off;
                *meta_out = be ? 91 : 90;
                return 0;
            }
        }
    }
    return -1;
}

/* Fill geo from the superblock of an open member. Returns -1 without a superblock and -2
   when the array is in a state this reader does not reproduce. */
static int sb_load(int fd, fm_raid_geo *geo)
{
    uint8_t sb[4096];
    uint64_t size;
    uint64_t off = 0;
    int meta = 0;

    memset(geo, 0, sizeof *geo);
    geo->role = -1;
    size = device_bytes(fd);
    if (find_sb(fd, size, sb, sizeof sb, &off, &meta) != 0)
        return -1;
    if (meta == 90 || meta == 91) {
        int be = meta == 91;
        uint32_t (*r32)(const uint8_t *) = be ? fm_be32 : fm_le32;
        uint32_t state = r32(sb + 3984);
        geo->level = (int)(int32_t)r32(sb + 28);
        geo->data_size = (uint64_t)r32(sb + 32) * 1024ull;
        geo->raid_disks = (int)r32(sb + 40);
        geo->layout = (int)r32(sb + 256);
        geo->chunk = r32(sb + 260);
        geo->data_offset = 0;
        geo->dev_size = off;
        geo->events = be ? fm_be64(sb + 156) : fm_le64(sb + 156);
        geo->role = (int)r32(sb + 3980);
        /* this_disk.state: bit 0 faulty, 1 active, 2 in sync, 3 removed */
        if ((state & 0x9u) || (state & 0x6u) != 0x6u || geo->role < 0 || geo->role >= geo->raid_disks)
            geo->role = -1;
        snprintf(geo->uuid, sizeof geo->uuid, "%08x:%08x:%08x:%08x", r32(sb + 20), r32(sb + 52), r32(sb + 56),
                 r32(sb + 60));
        if (geo->level == 0 || geo->level == -1)
            geo->data_size = 0;
    } else {
        uint32_t feature = fm_le32(sb + 8);
        uint32_t desc = fm_le32(sb + 160);
        uint32_t max_dev = fm_le32(sb + 220);
        geo->level = (int)(int32_t)fm_le32(sb + 72);
        geo->layout = (int)fm_le32(sb + 76);
        geo->data_size = fm_le64(sb + 80) * 512ull; /* used size of every member */
        geo->chunk = fm_le32(sb + 88) * 512u;
        geo->raid_disks = (int)fm_le32(sb + 92);
        geo->data_offset = fm_le64(sb + 128) * 512ull;
        geo->dev_size = fm_le64(sb + 136) * 512ull; /* data area of this member */
        geo->events = fm_le64(sb + 200);
        if (!geo->dev_size && size > geo->data_offset)
            geo->dev_size = size - geo->data_offset;
        if (desc < max_dev && desc < 1920 && 256 + desc * 2 + 2 <= sizeof sb)
            geo->role = (int)fm_le16(sb + 256 + desc * 2);
        if (geo->role >= 0xfffd || geo->role >= geo->raid_disks)
            geo->role = -1; /* spare, faulty or journal */
        /* A member that was still being rebuilt holds valid data only up to its recovery
           offset. It is left out; the array is then read through its redundancy. */
        if ((feature & MD_FEATURE_RECOVERY_OFFSET) && fm_le64(sb + 152) * 512ull < geo->data_size)
            geo->role = -1;
        snprintf(geo->uuid, sizeof geo->uuid, "%02x%02x%02x%02x:%02x%02x%02x%02x:%02x%02x%02x%02x:%02x%02x%02x%02x",
                 sb[16], sb[17], sb[18], sb[19], sb[20], sb[21], sb[22], sb[23], sb[24], sb[25], sb[26], sb[27],
                 sb[28], sb[29], sb[30], sb[31]);
        if (geo->level == 0 || geo->level == -1)
            geo->data_size = 0;
        if (feature & MD_FEATURE_RESHAPE_ACTIVE)
            return -2;
    }
    return 0;
}

int fm_raid_read_member(const char *dev, fm_raid_geo *geo, char *err, size_t errlen)
{
    int fd;
    int rc;

    memset(geo, 0, sizeof *geo);
    geo->role = -1;
    fd = open(dev, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        snprintf(err, errlen, "cannot read RAID member %s: %s", dev, strerror(errno));
        return -1;
    }
    rc = sb_load(fd, geo);
    close(fd);
    if (rc == -2) {
        snprintf(err, errlen, "the array of %s was being reshaped; this state is not supported", dev);
        return -1;
    }
    if (rc != 0) {
        snprintf(err, errlen, "no md superblock on %s", dev);
        return -1;
    }
    if (geo->raid_disks < 1 || geo->raid_disks > FM_RAID_MAX) {
        snprintf(err, errlen, "RAID member count on %s is not usable", dev);
        return -1;
    }
    if (geo->chunk == 0 && geo->level != 1 && geo->level != -1)
        geo->chunk = 65536;
    return 0;
}

/* Reads the superblocks of the candidate members of one array. geo receives the geometry of
   the member that was updated last. role[i] receives the slot of devs[i], -1 when it has none
   (no superblock, spare, still being rebuilt, or the slot is already taken) and -2 when its
   update counter is behind: such a member was dropped from the array earlier and holds stale
   data, so the array has to be read without it. Returns the number of members with a slot,
   or -1 when no superblock could be read. */
int fm_raid_arrange(const char **devs, int ndevs, fm_raid_geo *geo, int *role, char *err, size_t errlen)
{
    fm_raid_geo *all;
    char *ok;
    char first_err[FM_ERR_MAX];
    int taken[FM_RAID_MAX];
    uint64_t newest = 0;
    int have = 0;
    int placed = 0;
    int i;

    memset(geo, 0, sizeof *geo);
    geo->role = -1;
    first_err[0] = '\0';
    all = calloc((size_t)(ndevs > 0 ? ndevs : 1), sizeof *all);
    ok = calloc((size_t)(ndevs > 0 ? ndevs : 1), 1);
    if (!all || !ok) {
        free(all);
        free(ok);
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    for (i = 0; i < FM_RAID_MAX; i++)
        taken[i] = 0;
    for (i = 0; i < ndevs; i++) {
        char local[FM_ERR_MAX];
        local[0] = '\0';
        role[i] = -1;
        if (fm_raid_read_member(devs[i], &all[i], local, sizeof local) != 0) {
            if (!first_err[0])
                snprintf(first_err, sizeof first_err, "%s", local);
            continue;
        }
        ok[i] = 1;
        if (!have || all[i].events > newest) {
            *geo = all[i];
            newest = all[i].events;
            have = 1;
        }
    }
    for (i = 0; have && i < ndevs; i++) {
        if (!ok[i])
            continue;
        if (all[i].events + 1 < newest) {
            role[i] = -2;
            continue;
        }
        if (all[i].role < 0 || all[i].role >= FM_RAID_MAX || taken[all[i].role])
            continue;
        taken[all[i].role] = 1;
        role[i] = all[i].role;
        placed++;
    }
    free(all);
    free(ok);
    geo->role = -1;
    if (!have) {
        snprintf(err, errlen, "%s", first_err[0] ? first_err : "cannot read the md superblock");
        return -1;
    }
    return placed;
}

const char *fm_raid_level_name(int level, char *buf, size_t len)
{
    if (level == -1)
        snprintf(buf, len, "linear");
    else
        snprintf(buf, len, "raid%d", level);
    return buf;
}

int fm_raid_write_spec(const char *path, const fm_raid_geo *geo, const char **members, int nmembers, char *err,
                       size_t errlen)
{
    FILE *f;
    int i;

    f = fopen(path, "w");
    if (!f) {
        snprintf(err, errlen, "cannot write %s: %s", path, strerror(errno));
        return -1;
    }
    /* data_size is the size used on each member; 0 lets the reader take it from the members. */
    fprintf(f, "level=%d\nlayout=%d\nchunk=%u\ndisks=%d\ndata_offset=%llu\ndata_size=%llu\n", geo->level, geo->layout,
            geo->chunk, geo->raid_disks, (unsigned long long)geo->data_offset, (unsigned long long)geo->data_size);
    for (i = 0; i < nmembers; i++)
        fprintf(f, "member=%s\n", members[i] && members[i][0] ? members[i] : "missing");
    if (fclose(f) != 0) {
        snprintf(err, errlen, "cannot write %s", path);
        return -1;
    }
    return 0;
}

static int present(const fm_raid *raid, int slot)
{
    return slot >= 0 && slot < raid->nmembers && raid->have[slot];
}

static uint64_t round_down(uint64_t v, uint32_t unit)
{
    return unit ? v - v % unit : v;
}

/* raid0.c create_strip_zones(): members of different size form several zones. */
static int raid0_setup(fm_raid *raid)
{
    int disks = raid->geo.raid_disks;
    uint64_t done = 0; /* member offset up to which all zones so far reach */
    uint64_t end = 0;

    raid->nzones = 0;
    for (;;) {
        struct raid0_zone *z;
        uint64_t smallest = 0;
        int i;

        if (raid->nzones >= FM_RAID_MAX)
            return -1;
        z = &raid->zone[raid->nzones];
        z->nb = 0;
        for (i = 0; i < disks; i++) {
            if (raid->avail[i] <= done)
                continue;
            z->dev[z->nb++] = i;
            if (!smallest || raid->avail[i] < smallest)
                smallest = raid->avail[i];
        }
        if (!z->nb)
            break;
        z->dev_start = done;
        z->start = end;
        end += (smallest - done) * (uint64_t)z->nb;
        z->end = end;
        done = smallest;
        raid->nzones++;
    }
    raid->size = end;
    return raid->nzones ? 0 : -1;
}

/* raid10.c setup_geo() and calc_sectors() */
static int raid10_setup(fm_raid *raid)
{
    int disks = raid->geo.raid_disks;
    int layout = raid->geo.layout;
    uint32_t chunk = raid->geo.chunk;
    uint64_t chunks;
    uint64_t used;

    raid->near = layout & 0xff;
    raid->far = (layout >> 8) & 0xff;
    raid->far_offset = (layout & 0x10000) != 0;
    if (raid->near < 1 && raid->far < 1)
        raid->near = 2;
    if (raid->near < 1)
        raid->near = 1;
    if (raid->far < 1)
        raid->far = 1;
    switch (layout >> 17) {
    case 0:
        raid->far_set_size = disks;
        break;
    case 1:
        raid->far_set_size = disks / raid->far;
        break;
    case 2:
        raid->far_set_size = raid->far * raid->near;
        break;
    default:
        return -1;
    }
    if (raid->near * raid->far > disks || raid->far_set_size < 1 || chunk == 0)
        return -1;
    chunks = raid->dev_size / chunk;
    chunks /= (uint64_t)raid->far;
    chunks *= (uint64_t)disks;
    chunks /= (uint64_t)raid->near; /* chunks in the array */
    used = chunks * (uint64_t)(raid->near * raid->far);
    used = (used + (uint64_t)disks - 1) / (uint64_t)disks; /* chunks used on each member */
    if (raid->far_offset)
        raid->stride = chunk;
    else
        raid->stride = used / (uint64_t)raid->far * chunk;
    chunks = used / (uint64_t)raid->far;
    chunks *= (uint64_t)disks;
    chunks /= (uint64_t)raid->near;
    raid->size = chunks * chunk;
    return 0;
}

static void raid_free(fm_raid *raid);

/* Work out the size of the array and the tables of its level. avail[] holds the data bytes
   of every member, 0 for a member that is not there. Frees the array on failure. */
static int raid_finish(fm_raid *raid, char *err, size_t errlen)
{
    int level = raid->geo.level;
    int disks = raid->geo.raid_disks;
    uint64_t min = 0;
    int i;

    for (i = 0; i < disks; i++) {
        if (raid->avail[i] && (!min || raid->avail[i] < min))
            min = raid->avail[i];
    }
    raid->dev_size = raid->geo.data_size ? raid->geo.data_size : min;
    if (!raid->dev_size) {
        snprintf(err, errlen, "no RAID member can be read");
        raid_free(raid);
        return -1;
    }

    if (level == 1) {
        raid->size = raid->dev_size;
    } else if (level == 4 || level == 5 || level == 6) {
        int parity = level == 6 ? 2 : 1;
        if (disks <= parity) {
            snprintf(err, errlen, "RAID%d needs more than %d members", level, parity);
            raid_free(raid);
            return -1;
        }
        raid->dev_size = round_down(raid->dev_size, raid->geo.chunk);
        raid->size = raid->dev_size * (uint64_t)(disks - parity);
    } else if (level == 10) {
        if (raid10_setup(raid) != 0) {
            snprintf(err, errlen, "RAID10 layout 0x%x is not usable", (unsigned)raid->geo.layout);
            raid_free(raid);
            return -1;
        }
    } else if (level == 0 || level == -1) {
        /* These levels have no redundancy, and the size of a missing member is recorded
           nowhere. Only the part of the array whose place does not depend on that size is
           served; inside it, reads that fall on the missing member fail. */
        int first_missing = -1;
        int uneven = 0;
        for (i = 0; i < disks; i++) {
            if (!raid->avail[i]) {
                if (first_missing < 0)
                    first_missing = i;
                raid->avail[i] = raid->dev_size;
            }
            raid->avail[i] = round_down(raid->avail[i], raid->geo.chunk);
            if (raid->avail[i] != round_down(raid->dev_size, raid->geo.chunk))
                uneven = 1;
        }
        if (level == 0 && first_missing >= 0 && uneven) {
            /* Members of different size are striped in several zones, and where the zones
               begin depends on the size of every member. Nothing can be placed safely. */
            snprintf(err, errlen, "RAID0 member %d is missing and the other members differ in size; "
                                  "the layout of the array cannot be determined", first_missing);
            raid_free(raid);
            return -1;
        }
        if (level == 0) {
            if (raid0_setup(raid) != 0) {
                snprintf(err, errlen, "RAID0 members are too small");
                raid_free(raid);
                return -1;
            }
            if (first_missing >= 0) {
                /* Up to the end of the smallest member every member takes part, whatever the
                   size of the missing one, as long as it was not smaller still. */
                raid->nzones = 1;
                raid->size = raid->zone[0].end;
                fprintf(stderr, "RAID0 member %d is missing: its size is assumed to be at least %llu bytes, "
                                "and only the first %llu bytes of the array are served\n",
                        first_missing, (unsigned long long)raid->dev_size, (unsigned long long)raid->size);
            } else if (raid->nzones > 1 && raid->geo.layout != 1 &&
                       raid->geo.layout != RAID0_ALT_MULTIZONE_LAYOUT) {
                fprintf(stderr, "RAID0 with members of different size records no layout; the original layout "
                                "is assumed\n");
            }
        } else {
            int upto = first_missing >= 0 ? first_missing : disks;
            if (first_missing == 0) {
                snprintf(err, errlen, "the first member of the linear array is missing; where the data of the "
                                      "other members belong cannot be determined");
                raid_free(raid);
                return -1;
            }
            raid->lin_start[0] = 0;
            for (i = 0; i < disks; i++)
                raid->lin_start[i + 1] = raid->lin_start[i] + (i < upto ? raid->avail[i] : 0);
            raid->size = raid->lin_start[upto];
            if (first_missing > 0)
                fprintf(stderr, "linear member %d is missing: only the first %llu bytes of the array are served\n",
                        first_missing, (unsigned long long)raid->size);
        }
    } else {
        snprintf(err, errlen, "RAID level %d is not supported", level);
        raid_free(raid);
        return -1;
    }
    if (!raid->size) {
        snprintf(err, errlen, "RAID array has no size");
        raid_free(raid);
        return -1;
    }
    return 0;
}

int fm_raid_open_spec(const char *path, fm_raid **out, char *err, size_t errlen)
{
    FILE *f;
    char line[FM_PATH_MAX];
    fm_raid *raid;
    int level;
    int disks;
    int i;

    *out = NULL;
    gf_init();
    raid = calloc(1, sizeof *raid);
    if (!raid) {
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    for (i = 0; i < FM_RAID_MAX; i++)
        raid->fd[i] = -1;
    f = fopen(path, "r");
    if (!f) {
        snprintf(err, errlen, "cannot read %s: %s", path, strerror(errno));
        free(raid);
        return -1;
    }
    while (fgets(line, sizeof line, f)) {
        fm_trim_trailing(line);
        if (strncmp(line, "level=", 6) == 0)
            raid->geo.level = atoi(line + 6);
        else if (strncmp(line, "layout=", 7) == 0)
            raid->geo.layout = atoi(line + 7);
        else if (strncmp(line, "chunk=", 6) == 0)
            raid->geo.chunk = (uint32_t)strtoul(line + 6, NULL, 10);
        else if (strncmp(line, "disks=", 6) == 0)
            raid->geo.raid_disks = atoi(line + 6);
        else if (strncmp(line, "data_offset=", 12) == 0)
            raid->geo.data_offset = strtoull(line + 12, NULL, 10);
        else if (strncmp(line, "data_size=", 10) == 0)
            raid->geo.data_size = strtoull(line + 10, NULL, 10);
        else if (strncmp(line, "member=", 7) == 0 && raid->nmembers < FM_RAID_MAX) {
            const char *dev = line + 7;
            if (strcmp(dev, "missing") == 0 || !dev[0]) {
                raid->fd[raid->nmembers++] = -1;
            } else {
                int fd = open(dev, O_RDONLY | O_CLOEXEC);
                if (fd < 0) {
                    snprintf(err, errlen, "cannot open RAID member %s: %s", dev, strerror(errno));
                    fclose(f);
                    fm_raid_close(raid);
                    return -1;
                }
                raid->have[raid->nmembers] = 1;
                raid->fd[raid->nmembers++] = fd;
            }
        }
    }
    fclose(f);
    if (raid->geo.raid_disks <= 0)
        raid->geo.raid_disks = raid->nmembers;
    level = raid->geo.level;
    disks = raid->geo.raid_disks;
    if (disks < 1 || disks > FM_RAID_MAX) {
        snprintf(err, errlen, "RAID member count is not usable");
        fm_raid_close(raid);
        return -1;
    }
    if (raid->geo.chunk == 0 && level != 1 && level != -1)
        raid->geo.chunk = 65536;

    /* Every member states where its data begins and how much of it there is; both can differ
       between the members of one array. Members without a superblock use the given offset. */
    for (i = 0; i < disks; i++) {
        fm_raid_geo own;
        uint64_t bytes;

        raid->doff[i] = raid->geo.data_offset;
        raid->avail[i] = 0;
        if (!present(raid, i))
            continue;
        bytes = device_bytes(raid->fd[i]);
        if (sb_load(raid->fd[i], &own) == 0 && own.dev_size) {
            raid->doff[i] = own.data_offset;
            raid->avail[i] = own.dev_size;
        } else if (bytes > raid->doff[i]) {
            raid->avail[i] = bytes - raid->doff[i];
        }
    }
    if (raid_finish(raid, err, errlen) != 0)
        return -1;
    *out = raid;
    return 0;
}

/* An array whose members are not devices with a superblock: the geometry is given, and the
   members are read through rd. geo->data_size is the size of the data on each member and
   geo->data_offset where it begins. have[i] is 0 for a member that is missing. */
int fm_raid_open_members(const fm_raid_geo *geo, const uint8_t *have, fm_raid_member_fn rd, void *ctx,
                         fm_raid **out, char *err, size_t errlen)
{
    fm_raid *raid;
    int i;

    *out = NULL;
    gf_init();
    if (geo->raid_disks < 1 || geo->raid_disks > FM_RAID_MAX || !geo->data_size) {
        snprintf(err, errlen, "RAID member count is not usable");
        return -1;
    }
    raid = calloc(1, sizeof *raid);
    if (!raid) {
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    raid->geo = *geo;
    raid->rd = rd;
    raid->rd_ctx = ctx;
    raid->nmembers = geo->raid_disks;
    for (i = 0; i < FM_RAID_MAX; i++)
        raid->fd[i] = -1;
    for (i = 0; i < geo->raid_disks; i++) {
        raid->have[i] = have[i] ? 1 : 0;
        raid->doff[i] = geo->data_offset;
        raid->avail[i] = have[i] ? geo->data_size : 0;
    }
    if (raid->geo.chunk == 0 && geo->level != 1 && geo->level != -1)
        raid->geo.chunk = 65536;
    if (raid_finish(raid, err, errlen) != 0)
        return -1;
    *out = raid;
    return 0;
}

uint64_t fm_raid_size(const fm_raid *raid)
{
    return raid ? raid->size : 0;
}

static void raid_free(fm_raid *raid)
{
    fm_raid_close(raid);
}

void fm_raid_close(fm_raid *raid)
{
    int i;
    if (!raid)
        return;
    for (i = 0; i < FM_RAID_MAX; i++) {
        if (raid->fd[i] >= 0)
            close(raid->fd[i]);
    }
    free(raid);
}

static int member_read(const fm_raid *raid, int slot, void *buf, size_t n, uint64_t off)
{
    if (!present(raid, slot))
        return -1;
    if (raid->rd)
        return raid->rd(raid->rd_ctx, slot, buf, n, raid->doff[slot] + off) == 0 ? 0 : -1;
    return pread_full(raid->fd[slot], buf, n, raid->doff[slot] + off);
}

/* raid5.c raid5_compute_sector(): where one data chunk of a stripe lives, and where the
   parity blocks are. ddf is set for the layouts whose Q syndrome runs over all devices. */
static int stripe_map(const fm_raid *raid, uint64_t stripe, int data_idx, int *dd_out, int *pd_out, int *qd_out,
                      int *ddf)
{
    int disks = raid->geo.raid_disks;
    int level = raid->geo.level;
    int layout = raid->geo.layout;
    int data_disks = disks - (level == 6 ? 2 : 1);
    int dd = data_idx;
    int pd;
    int qd = -1;
    int rot = (int)(stripe % (uint64_t)disks);

    *ddf = 0;
    if (data_disks < 1 || data_idx < 0 || data_idx >= data_disks)
        return -1;
    if (level == 4) {
        pd = data_disks;
    } else if (level == 5) {
        switch (layout) {
        case 0: /* left asymmetric */
            pd = data_disks - rot;
            if (dd >= pd)
                dd++;
            break;
        case 1: /* right asymmetric */
            pd = rot;
            if (dd >= pd)
                dd++;
            break;
        case 2: /* left symmetric */
            pd = data_disks - rot;
            dd = (pd + 1 + dd) % disks;
            break;
        case 3: /* right symmetric */
            pd = rot;
            dd = (pd + 1 + dd) % disks;
            break;
        case 4: /* parity first */
            pd = 0;
            dd++;
            break;
        case 5: /* parity last */
            pd = data_disks;
            break;
        default:
            return -1;
        }
    } else {
        int rot5 = (int)(stripe % (uint64_t)(disks - 1));
        switch (layout) {
        case 0: /* left asymmetric */
        case 1: /* right asymmetric */
        case 8: /* DDF rotating, zero restart */
        case 9: /* DDF rotating, N restart */
            if (layout == 0)
                pd = disks - 1 - rot;
            else if (layout == 9)
                pd = disks - 1 - (int)((stripe + 1) % (uint64_t)disks);
            else
                pd = rot;
            qd = pd + 1;
            if (pd == disks - 1) {
                dd++;
                qd = 0;
            } else if (dd >= pd) {
                dd += 2;
            }
            *ddf = layout >= 8;
            break;
        case 2: /* left symmetric */
            pd = disks - 1 - rot;
            qd = (pd + 1) % disks;
            dd = (pd + 2 + dd) % disks;
            break;
        case 3: /* right symmetric */
            pd = rot;
            qd = (pd + 1) % disks;
            dd = (pd + 2 + dd) % disks;
            break;
        case 4: /* parity first */
            pd = 0;
            qd = 1;
            dd += 2;
            break;
        case 5: /* parity last */
            pd = data_disks;
            qd = data_disks + 1;
            break;
        case 10: /* DDF rotating, N continue: Q before P */
            pd = disks - 1 - rot;
            qd = (pd + disks - 1) % disks;
            dd = (pd + 1 + dd) % disks;
            *ddf = 1;
            break;
        case 16: /* RAID5 left asymmetric with Q on the last device */
            pd = data_disks - rot5;
            if (dd >= pd)
                dd++;
            qd = disks - 1;
            break;
        case 17: /* RAID5 right asymmetric with Q last */
            pd = rot5;
            if (dd >= pd)
                dd++;
            qd = disks - 1;
            break;
        case 18: /* RAID5 left symmetric with Q last */
            pd = data_disks - rot5;
            dd = (pd + 1 + dd) % (disks - 1);
            qd = disks - 1;
            break;
        case 19: /* RAID5 right symmetric with Q last */
            pd = rot5;
            dd = (pd + 1 + dd) % (disks - 1);
            qd = disks - 1;
            break;
        case 20: /* parity first with Q last */
            pd = 0;
            dd++;
            qd = disks - 1;
            break;
        default:
            return -1;
        }
    }
    *dd_out = dd;
    *pd_out = pd;
    *qd_out = qd;
    return 0;
}

/* Exponent of the generator that the Q syndrome gives to the data block on device d. */
static int syndrome_exp(int disks, int pd, int qd, int ddf, int d)
{
    int idx = 0;
    int i;

    if (ddf)
        return d;
    for (i = (qd + 1) % disks; i != d; i = (i + 1) % disks) {
        if (i != pd && i != qd)
            idx++;
    }
    return idx;
}

/* Rebuild one piece of the data block on device dd from the other devices of the stripe.
   fail[] lists the devices that cannot be used, dd among them. Returns 0, -1 when the stripe
   cannot be rebuilt, or 1 with *bad set when a further device failed to read. */
static int stripe_recover(const fm_raid *raid, int dd, int pd, int qd, int ddf, const int *fail, int nfail,
                          uint8_t *dst, size_t n, uint64_t off, int *bad)
{
    static _Thread_local uint8_t tmp[RAID_IO];
    static _Thread_local uint8_t psyn[RAID_IO];
    static _Thread_local uint8_t qsyn[RAID_IO];
    int disks = raid->geo.raid_disks;
    int other = -1;
    int use_p;
    int use_q;
    size_t done = 0;
    int i;

    for (i = 0; i < nfail; i++) {
        if (fail[i] != dd)
            other = fail[i];
    }
    if (qd < 0) {
        if (nfail > 1)
            return -1;
        use_p = 1;
        use_q = 0;
    } else {
        if (nfail > 2)
            return -1;
        if (other < 0 || other == qd) {
            use_p = 1;
            use_q = 0;
        } else if (other == pd) {
            use_p = 0;
            use_q = 1;
        } else {
            use_p = 1;
            use_q = 1;
        }
    }
    while (done < n) {
        size_t take = n - done > RAID_IO ? RAID_IO : n - done;
        size_t k;

        memset(psyn, 0, take);
        memset(qsyn, 0, take);
        for (i = 0; i < disks; i++) {
            int skip = 0;
            int f;
            for (f = 0; f < nfail; f++) {
                if (fail[f] == i)
                    skip = 1;
            }
            if (skip || (i == pd && !use_p) || (i == qd && !use_q))
                continue;
            if (member_read(raid, i, tmp, take, off + done) != 0) {
                *bad = i;
                return 1;
            }
            if (i == pd) {
                for (k = 0; k < take; k++)
                    psyn[k] ^= tmp[k];
            } else if (i == qd) {
                for (k = 0; k < take; k++)
                    qsyn[k] ^= tmp[k];
            } else {
                if (use_p) {
                    for (k = 0; k < take; k++)
                        psyn[k] ^= tmp[k];
                }
                if (use_q) {
                    uint8_t g = gf_pow2(syndrome_exp(disks, pd, qd, ddf, i));
                    for (k = 0; k < take; k++)
                        qsyn[k] ^= gf_mul(g, tmp[k]);
                }
            }
        }
        if (use_p && !use_q) {
            memcpy(dst + done, psyn, take);
        } else if (!use_p) {
            uint8_t g = gf_pow2(syndrome_exp(disks, pd, qd, ddf, dd));
            for (k = 0; k < take; k++)
                dst[done + k] = gf_div(qsyn[k], g);
        } else {
            uint8_t gx = gf_pow2(syndrome_exp(disks, pd, qd, ddf, dd));
            uint8_t gy = gf_pow2(syndrome_exp(disks, pd, qd, ddf, other));
            uint8_t den = gx ^ gy;
            if (!den)
                return -1;
            for (k = 0; k < take; k++)
                dst[done + k] = gf_div(qsyn[k] ^ gf_mul(gy, psyn[k]), den);
        }
        done += take;
    }
    return 0;
}

static int read_parity(const fm_raid *raid, uint8_t *dst, size_t n, uint64_t off)
{
    int disks = raid->geo.raid_disks;
    int data_disks = disks - (raid->geo.level == 6 ? 2 : 1);
    uint32_t chunk = raid->geo.chunk;
    size_t done = 0;

    while (done < n) {
        uint64_t here = off + done;
        uint64_t chunk_no = here / chunk;
        uint32_t in_chunk = (uint32_t)(here % chunk);
        uint64_t stripe = chunk_no / (uint64_t)data_disks;
        int data_idx = (int)(chunk_no % (uint64_t)data_disks);
        uint64_t member_off = stripe * chunk + in_chunk;
        size_t take = chunk - in_chunk;
        int fail[FM_RAID_MAX + 1];
        int nfail = 0;
        int dd, pd, qd, ddf;
        int i;
        int rc;

        if (take > n - done)
            take = n - done;
        if (stripe_map(raid, stripe, data_idx, &dd, &pd, &qd, &ddf) != 0)
            return -1;
        if (member_read(raid, dd, dst + done, take, member_off) == 0) {
            done += take;
            continue;
        }
        fail[nfail++] = dd;
        for (i = 0; i < disks; i++) {
            if (i != dd && !present(raid, i))
                fail[nfail++] = i;
        }
        for (;;) {
            int bad = -1;
            rc = stripe_recover(raid, dd, pd, qd, ddf, fail, nfail, dst + done, take, member_off, &bad);
            if (rc != 1)
                break;
            if (nfail > FM_RAID_MAX - 1) {
                rc = -1;
                break;
            }
            fail[nfail++] = bad;
        }
        if (rc != 0)
            return -1;
        done += take;
    }
    return 0;
}

/* raid0.c map_sector() */
static int read_raid0(const fm_raid *raid, uint8_t *dst, size_t n, uint64_t off)
{
    uint32_t chunk = raid->geo.chunk;
    size_t done = 0;

    while (done < n) {
        uint64_t here = off + done;
        const struct raid0_zone *z = NULL;
        uint64_t in_zone;
        uint64_t pick;
        uint32_t in_chunk = (uint32_t)(here % chunk);
        size_t take = chunk - in_chunk;
        int i;

        for (i = 0; i < raid->nzones; i++) {
            if (here < raid->zone[i].end) {
                z = &raid->zone[i];
                break;
            }
        }
        if (!z)
            return -1;
        if (take > n - done)
            take = n - done;
        in_zone = here - z->start;
        pick = (raid->geo.layout == RAID0_ALT_MULTIZONE_LAYOUT ? in_zone : here) / chunk;
        if (member_read(raid, z->dev[pick % (uint64_t)z->nb], dst + done, take,
                        z->dev_start + in_zone / ((uint64_t)chunk * (uint64_t)z->nb) * chunk + in_chunk) != 0)
            return -1;
        done += take;
    }
    return 0;
}

static int read_linear(const fm_raid *raid, uint8_t *dst, size_t n, uint64_t off)
{
    size_t done = 0;

    while (done < n) {
        uint64_t here = off + done;
        size_t take = n - done;
        int i;

        for (i = 0; i < raid->geo.raid_disks; i++) {
            if (here < raid->lin_start[i + 1])
                break;
        }
        if (i >= raid->geo.raid_disks)
            return -1;
        if (take > raid->lin_start[i + 1] - here)
            take = (size_t)(raid->lin_start[i + 1] - here);
        if (member_read(raid, i, dst + done, take, here - raid->lin_start[i]) != 0)
            return -1;
        done += take;
    }
    return 0;
}

/* raid10.c __raid10_find_phys(): every copy of a chunk is tried in the kernel's order. */
static int read_raid10(const fm_raid *raid, uint8_t *dst, size_t n, uint64_t off)
{
    int disks = raid->geo.raid_disks;
    uint32_t chunk = raid->geo.chunk;
    int last_start = (disks / raid->far_set_size - 1) * raid->far_set_size;
    int last_size = raid->far_set_size + disks % raid->far_set_size;
    size_t done = 0;

    while (done < n) {
        uint64_t here = off + done;
        uint64_t c = here / chunk * (uint64_t)raid->near;
        uint32_t in_chunk = (uint32_t)(here % chunk);
        uint64_t stripe = c / (uint64_t)disks;
        int dev = (int)(c % (uint64_t)disks);
        uint64_t sector;
        size_t take = chunk - in_chunk;
        int ok = 0;
        int nc;

        if (take > n - done)
            take = n - done;
        if (raid->far_offset)
            stripe *= (uint64_t)raid->far;
        sector = stripe * chunk + in_chunk;
        for (nc = 0; nc < raid->near && !ok; nc++) {
            int d = dev;
            uint64_t s = sector;
            int fc;

            if (member_read(raid, d, dst + done, take, s) == 0) {
                ok = 1;
                break;
            }
            for (fc = 1; fc < raid->far; fc++) {
                int set = d / raid->far_set_size;
                d += raid->near;
                if ((disks % raid->far_set_size) && d > last_start) {
                    d -= last_start;
                    d %= last_size;
                    d += last_start;
                } else {
                    d %= raid->far_set_size;
                    d += raid->far_set_size * set;
                }
                s += raid->stride;
                if (member_read(raid, d, dst + done, take, s) == 0) {
                    ok = 1;
                    break;
                }
            }
            dev++;
            if (dev >= disks) {
                dev = 0;
                sector += chunk;
            }
        }
        if (!ok)
            return -1;
        done += take;
    }
    return 0;
}

/* Reads exactly n bytes. A range that is not completely inside the array, or that cannot be
   read or rebuilt from the members at hand, fails as a whole. */
int fm_raid_pread(fm_raid *raid, void *buf, size_t n, uint64_t off)
{
    int i;

    if (!raid || off > raid->size || n > raid->size - off)
        return -1;
    if (n == 0)
        return 0;
    switch (raid->geo.level) {
    case 1:
        for (i = 0; i < raid->geo.raid_disks; i++) {
            if (member_read(raid, i, buf, n, off) == 0)
                return 0;
        }
        return -1;
    case 0:
        return read_raid0(raid, buf, n, off);
    case -1:
        return read_linear(raid, buf, n, off);
    case 10:
        return read_raid10(raid, buf, n, off);
    case 4:
    case 5:
    case 6:
        return read_parity(raid, buf, n, off);
    default:
        return -1;
    }
}
