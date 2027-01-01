#include "internal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define LDM_MAX_VOL 16

typedef struct ldm_vol {
    char name[64];
    uint64_t start;
    uint64_t size;
} ldm_vol;

struct fm_ldm {
    int fd;
    ldm_vol vols[LDM_MAX_VOL];
    int nvols;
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

fm_ldm *fm_ldm_open(const char *path, char *err, size_t errlen)
{
    fm_ldm *ld = calloc(1, sizeof *ld);
    uint8_t priv[512];
    uint8_t vmdb[512];
    uint64_t db_off;
    uint32_t vblk_size, vblk_count, i;

    if (!ld) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    ld->fd = open(path, O_RDONLY | O_CLOEXEC);
    if (ld->fd < 0) {
        snprintf(err, errlen, "open %s: %s", path, strerror(errno));
        free(ld);
        return NULL;
    }
    if (pread_all(ld->fd, priv, 512, 6 * 512) != 0 || memcmp(priv, "PRIVHEAD", 8) != 0) {
        snprintf(err, errlen, "no LDM private header");
        fm_ldm_close(ld);
        return NULL;
    }
    db_off = fm_be64(priv + 0x12b) * 512ull; /* logical disk start of database; layout varies */
    if (pread_all(ld->fd, vmdb, 512, db_off) != 0 || memcmp(vmdb, "VMDB", 4) != 0) {
        /* scan a few known offsets */
        uint64_t cand[] = {fm_be64(priv + 0x11b) * 512ull, 18 * 512ull, 17 * 512ull, 0};
        int c;
        int ok = 0;
        for (c = 0; cand[c] || c == 0; c++) {
            if (pread_all(ld->fd, vmdb, 512, cand[c]) == 0 && memcmp(vmdb, "VMDB", 4) == 0) {
                db_off = cand[c];
                ok = 1;
                break;
            }
            if (c > 8)
                break;
        }
        if (!ok) {
            snprintf(err, errlen, "no LDM VMDB");
            fm_ldm_close(ld);
            return NULL;
        }
    }
    vblk_size = fm_be32(vmdb + 0x08);
    vblk_count = fm_be32(vmdb + 0x0c); /* not always count; scan VBLKs */
    if (vblk_size < 128 || vblk_size > 512)
        vblk_size = 128;
    if (vblk_count == 0 || vblk_count > 4096)
        vblk_count = 512;
    for (i = 0; i < vblk_count && ld->nvols < LDM_MAX_VOL; i++) {
        uint8_t blk[512];
        uint64_t off = db_off + 512 + (uint64_t)i * vblk_size;
        uint8_t type;
        if (pread_all(ld->fd, blk, vblk_size, off) != 0)
            break;
        if (memcmp(blk, "VBLK", 4) != 0)
            continue;
        type = blk[0x13];
        if (type == 0x51 || type == 0x33) { /* volume */
            ldm_vol *v = &ld->vols[ld->nvols];
            size_t n = 0;
            memset(v, 0, sizeof *v);
            while (n + 1 < sizeof v->name && blk[0x18 + n] && blk[0x18 + n] >= 32) {
                v->name[n] = (char)blk[0x18 + n];
                n++;
            }
            v->size = fm_be64(blk + 0x30) * 512ull;
            v->start = 0;
            if (v->name[0] && v->size)
                ld->nvols++;
        }
        if (type == 0x32 || type == 0x51) {
            /* component/partition start may appear in later VBLKs */
        }
    }
    /* Second pass: partition VBLKs give start offsets. */
    for (i = 0; i < vblk_count; i++) {
        uint8_t blk[512];
        uint64_t off = db_off + 512 + (uint64_t)i * vblk_size;
        if (pread_all(ld->fd, blk, vblk_size, off) != 0)
            break;
        if (memcmp(blk, "VBLK", 4) != 0)
            continue;
        if (blk[0x13] == 0x33 && ld->nvols > 0) {
            uint64_t start = fm_be64(blk + 0x28) * 512ull;
            uint64_t size = fm_be64(blk + 0x30) * 512ull;
            int v;
            for (v = 0; v < ld->nvols; v++) {
                if (ld->vols[v].start == 0) {
                    ld->vols[v].start = start;
                    if (size)
                        ld->vols[v].size = size;
                    break;
                }
            }
        }
    }
    if (ld->nvols == 0) {
        snprintf(err, errlen, "LDM database has no volume");
        fm_ldm_close(ld);
        return NULL;
    }
    return ld;
}

int fm_ldm_count(const fm_ldm *ld)
{
    return ld ? ld->nvols : 0;
}

const char *fm_ldm_name(const fm_ldm *ld, int index)
{
    if (!ld || index < 0 || index >= ld->nvols)
        return "";
    return ld->vols[index].name;
}

uint64_t fm_ldm_size(const fm_ldm *ld, int index)
{
    if (!ld || index < 0 || index >= ld->nvols)
        return 0;
    return ld->vols[index].size;
}

int fm_ldm_pread(fm_ldm *ld, int index, void *buf, size_t n, uint64_t off)
{
    if (!ld || index < 0 || index >= ld->nvols)
        return -1;
    if (off >= ld->vols[index].size)
        return 0;
    if (off + n > ld->vols[index].size)
        n = (size_t)(ld->vols[index].size - off);
    return pread_all(ld->fd, buf, n, ld->vols[index].start + off) == 0 ? (int)n : -1;
}

void fm_ldm_close(fm_ldm *ld)
{
    if (!ld)
        return;
    if (ld->fd >= 0)
        close(ld->fd);
    free(ld);
}
