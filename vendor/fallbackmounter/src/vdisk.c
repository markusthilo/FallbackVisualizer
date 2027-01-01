#include "internal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <zlib.h>

typedef struct vdisk {
    char format[16];
    int fd;
    uint64_t size;
    uint64_t file_size;
    /* qcow */
    uint32_t cluster_bits;
    uint32_t l2_bits;
    uint64_t l1_off;
    uint32_t l1_size;
    int qcow_ver;
    /* vmdk */
    uint64_t gd_off;
    uint32_t grain;
    uint32_t num_gtes;
    /* vhd */
    uint64_t bat_off;
    uint32_t block_size;
    uint32_t max_bat;
    int vhd_dynamic;
    /* vdi */
    uint32_t vdi_off_blocks;
    uint32_t vdi_off_data;
    uint32_t vdi_block;
    uint32_t vdi_blocks;
    /* vhdx */
    uint64_t vhdx_bat;
    uint32_t vhdx_block;
    uint32_t vhdx_chunk_ratio;
    /* dmg */
    /* bochs/parallels/qed handled via generic tables */
    uint32_t *table;
    uint32_t table_n;
    uint64_t table_unit;
    uint64_t data_off;
} vdisk;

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

static uint64_t file_bytes(int fd)
{
    off_t end = lseek(fd, 0, SEEK_END);
    return end > 0 ? (uint64_t)end : 0;
}

static int inflate_zlib(const uint8_t *in, size_t inlen, uint8_t *out, size_t outlen)
{
    z_stream zs;
    int rc;
    memset(&zs, 0, sizeof zs);
    zs.next_in = (Bytef *)in;
    zs.avail_in = (uInt)inlen;
    zs.next_out = out;
    zs.avail_out = (uInt)outlen;
    if (inflateInit(&zs) != Z_OK)
        return -1;
    rc = inflate(&zs, Z_FINISH);
    inflateEnd(&zs);
    return rc == Z_STREAM_END && zs.total_out == outlen ? 0 : -1;
}

static int open_qcow(vdisk *v, char *err, size_t errlen)
{
    uint8_t hdr[104];
    if (pread_all(v->fd, hdr, 72, 0) != 0) {
        snprintf(err, errlen, "cannot read qcow header");
        return -1;
    }
    v->qcow_ver = (int)fm_be32(hdr + 4);
    v->size = fm_be64(hdr + 24);
    if (v->qcow_ver == 1) {
        snprintf(err, errlen, "qcow version 1 is not opened");
        return -1;
    }
    if (pread_all(v->fd, hdr, 104, 0) != 0)
        return -1;
    v->cluster_bits = fm_be32(hdr + 20);
    if (v->cluster_bits < 9 || v->cluster_bits > 21) {
        snprintf(err, errlen, "qcow cluster size is not usable");
        return -1;
    }
    v->l2_bits = v->cluster_bits - 3;
    v->l1_size = fm_be32(hdr + 36);
    v->l1_off = fm_be64(hdr + 40);
    if (fm_be32(hdr + 32) != 0) {
        snprintf(err, errlen, "encrypted qcow2 is not opened");
        return -1;
    }
    return 0;
}

static int qcow_pread(vdisk *v, void *buf, size_t n, uint64_t off)
{
    uint8_t *out = buf;
    uint64_t cluster = 1ull << v->cluster_bits;
    size_t done = 0;

    memset(buf, 0, n);
    while (done < n) {
        uint64_t pos = off + done;
        uint64_t l1_idx = pos >> (v->cluster_bits + v->l2_bits);
        uint64_t l2_idx = (pos >> v->cluster_bits) & ((1ull << v->l2_bits) - 1);
        uint64_t in_clu = pos & (cluster - 1);
        size_t chunk = (size_t)(cluster - in_clu);
        uint8_t ent[8];
        uint64_t l2_off, desc, host;
        if (chunk > n - done)
            chunk = n - done;
        if (l1_idx >= v->l1_size)
            break;
        if (pread_all(v->fd, ent, 8, v->l1_off + l1_idx * 8) != 0)
            return -1;
        l2_off = fm_be64(ent) & 0x00fffffffffffe00ull;
        if (!l2_off) {
            done += chunk;
            continue;
        }
        if (pread_all(v->fd, ent, 8, l2_off + l2_idx * 8) != 0)
            return -1;
        desc = fm_be64(ent);
        if (desc & (1ull << 62)) {
            uint64_t coff = desc & ((1ull << 62) - 1);
            uint64_t csize_mask = (1ull << (62 - (v->cluster_bits - 8))) - 1;
            size_t csize = (size_t)(((desc >> (62 - (v->cluster_bits - 8))) & csize_mask) + 1) * 512;
            uint8_t *comp = malloc(csize);
            uint8_t *plain = malloc((size_t)cluster);
            if (!comp || !plain) {
                free(comp);
                free(plain);
                return -1;
            }
            coff &= ~511ull;
            if (pread_all(v->fd, comp, csize, coff) != 0 || inflate_zlib(comp, csize, plain, (size_t)cluster) != 0) {
                /* try raw deflate */
                z_stream zs;
                memset(&zs, 0, sizeof zs);
                zs.next_in = comp;
                zs.avail_in = (uInt)csize;
                zs.next_out = plain;
                zs.avail_out = (uInt)cluster;
                if (inflateInit2(&zs, -15) != Z_OK || inflate(&zs, Z_FINISH) != Z_STREAM_END) {
                    inflateEnd(&zs);
                    free(comp);
                    free(plain);
                    return -1;
                }
                inflateEnd(&zs);
            }
            memcpy(out + done, plain + in_clu, chunk);
            free(comp);
            free(plain);
        } else {
            host = desc & 0x00fffffffffffe00ull;
            if (host && pread_all(v->fd, out + done, chunk, host + in_clu) != 0)
                return -1;
        }
        done += chunk;
    }
    return (int)n;
}

static int open_vmdk(vdisk *v, const char *path, char *err, size_t errlen)
{
    uint8_t hdr[512];
    (void)path;
    if (pread_all(v->fd, hdr, 512, 0) != 0) {
        snprintf(err, errlen, "cannot read vmdk header");
        return -1;
    }
    if (memcmp(hdr, "KDMV", 4) != 0) {
        snprintf(err, errlen, "descriptor vmdk needs the extent files beside it");
        return -1;
    }
    v->size = fm_le64(hdr + 12) * 512ull;
    v->grain = fm_le32(hdr + 20);
    v->num_gtes = fm_le32(hdr + 44);
    v->gd_off = fm_le64(hdr + 56) * 512ull;
    if (v->grain == 0)
        v->grain = 128;
    if (v->num_gtes == 0)
        v->num_gtes = 512;
    return 0;
}

static int vmdk_pread(vdisk *v, void *buf, size_t n, uint64_t off)
{
    uint8_t *out = buf;
    uint64_t grain_bytes = (uint64_t)v->grain * 512ull;
    size_t done = 0;
    memset(buf, 0, n);
    while (done < n) {
        uint64_t pos = off + done;
        uint64_t grain_idx = pos / grain_bytes;
        uint64_t in_grain = pos % grain_bytes;
        size_t chunk = (size_t)(grain_bytes - in_grain);
        uint32_t gd_idx = (uint32_t)(grain_idx / v->num_gtes);
        uint32_t gt_idx = (uint32_t)(grain_idx % v->num_gtes);
        uint8_t tmp[4];
        uint32_t gt, grain;
        if (chunk > n - done)
            chunk = n - done;
        if (pread_all(v->fd, tmp, 4, v->gd_off + (uint64_t)gd_idx * 4) != 0)
            return -1;
        gt = fm_le32(tmp);
        if (gt) {
            if (pread_all(v->fd, tmp, 4, (uint64_t)gt * 512ull + (uint64_t)gt_idx * 4) != 0)
                return -1;
            grain = fm_le32(tmp);
            if (grain && pread_all(v->fd, out + done, chunk, (uint64_t)grain * 512ull + in_grain) != 0)
                return -1;
        }
        done += chunk;
    }
    return (int)n;
}

static int open_vhd(vdisk *v, char *err, size_t errlen)
{
    uint8_t footer[512];
    uint64_t foot_off = v->file_size >= 512 ? v->file_size - 512 : 0;
    if (pread_all(v->fd, footer, 512, 0) == 0 && memcmp(footer, "conectix", 8) == 0)
        foot_off = 0;
    else if (pread_all(v->fd, footer, 512, foot_off) != 0 || memcmp(footer, "conectix", 8) != 0) {
        snprintf(err, errlen, "cannot read vhd footer");
        return -1;
    }
    v->size = fm_be64(footer + 48);
    v->vhd_dynamic = fm_be32(footer + 60) == 3;
    if (v->vhd_dynamic) {
        uint8_t dyn[1024];
        uint64_t dyn_off = fm_be64(footer + 16);
        if (pread_all(v->fd, dyn, 1024, dyn_off) != 0 || memcmp(dyn, "cxsparse", 8) != 0) {
            snprintf(err, errlen, "cannot read vhd dynamic header");
            return -1;
        }
        v->bat_off = fm_be64(dyn + 16);
        v->max_bat = fm_be32(dyn + 28);
        v->block_size = fm_be32(dyn + 32);
    }
    return 0;
}

static int vhd_pread(vdisk *v, void *buf, size_t n, uint64_t off)
{
    uint8_t *out = buf;
    size_t done = 0;
    if (!v->vhd_dynamic)
        return pread_all(v->fd, buf, n, off + 0) == 0 ? (int)n : -1;
    memset(buf, 0, n);
    while (done < n) {
        uint64_t pos = off + done;
        uint32_t blk = (uint32_t)(pos / v->block_size);
        uint32_t in_blk = (uint32_t)(pos % v->block_size);
        size_t chunk = v->block_size - in_blk;
        uint8_t tmp[4];
        uint32_t sector;
        uint32_t bitmap_sectors = ((v->block_size / 512) + 7) / 8;
        bitmap_sectors = (bitmap_sectors + 511) / 512;
        if (chunk > n - done)
            chunk = n - done;
        if (blk >= v->max_bat)
            break;
        if (pread_all(v->fd, tmp, 4, v->bat_off + (uint64_t)blk * 4) != 0)
            return -1;
        sector = fm_be32(tmp);
        if (sector != 0xffffffffu) {
            uint64_t data = ((uint64_t)sector + bitmap_sectors) * 512ull + in_blk;
            if (pread_all(v->fd, out + done, chunk, data) != 0)
                return -1;
        }
        done += chunk;
    }
    return (int)n;
}

static int open_vdi(vdisk *v, char *err, size_t errlen)
{
    uint8_t hdr[512];
    if (pread_all(v->fd, hdr, 512, 0) != 0) {
        snprintf(err, errlen, "cannot read vdi header");
        return -1;
    }
    v->vdi_off_blocks = fm_le32(hdr + 0x154);
    v->vdi_off_data = fm_le32(hdr + 0x158);
    v->vdi_block = fm_le32(hdr + 0x168);
    v->vdi_blocks = fm_le32(hdr + 0x180);
    v->size = fm_le64(hdr + 0x170);
    if (v->vdi_block == 0)
        v->vdi_block = 1024 * 1024;
    return 0;
}

static int vdi_pread(vdisk *v, void *buf, size_t n, uint64_t off)
{
    uint8_t *out = buf;
    size_t done = 0;
    memset(buf, 0, n);
    while (done < n) {
        uint64_t pos = off + done;
        uint32_t blk = (uint32_t)(pos / v->vdi_block);
        uint32_t in_blk = (uint32_t)(pos % v->vdi_block);
        size_t chunk = v->vdi_block - in_blk;
        uint8_t tmp[4];
        uint32_t mapped;
        if (chunk > n - done)
            chunk = n - done;
        if (blk >= v->vdi_blocks)
            break;
        if (pread_all(v->fd, tmp, 4, v->vdi_off_blocks + (uint64_t)blk * 4) != 0)
            return -1;
        mapped = fm_le32(tmp);
        if (mapped != 0xffffffffu) {
            uint64_t data = (uint64_t)v->vdi_off_data + (uint64_t)mapped * v->vdi_block + in_blk;
            if (pread_all(v->fd, out + done, chunk, data) != 0)
                return -1;
        }
        done += chunk;
    }
    return (int)n;
}

static int open_vhdx(vdisk *v, char *err, size_t errlen)
{
    uint8_t hdr[0x20000];
    uint64_t meta_off = 0, bat_off = 0;
    uint32_t i;
    if (pread_all(v->fd, hdr, sizeof hdr, 0) != 0) {
        snprintf(err, errlen, "cannot read vhdx header");
        return -1;
    }
    for (i = 0; i < 2; i++) {
        const uint8_t *rt = hdr + 0x10000 * (i + 1);
        uint32_t count, e;
        if (memcmp(rt, "regi", 4) != 0)
            continue;
        count = fm_le32(rt + 8);
        for (e = 0; e < count && e < 32; e++) {
            const uint8_t *ent = rt + 16 + e * 32;
            /* GUIDs for BAT and metadata */
            static const uint8_t bat_guid[16] = {0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42,
                                                 0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08};
            static const uint8_t meta_guid[16] = {0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B,
                                                  0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E};
            if (memcmp(ent, bat_guid, 16) == 0)
                bat_off = fm_le64(ent + 16);
            if (memcmp(ent, meta_guid, 16) == 0)
                meta_off = fm_le64(ent + 16);
        }
        if (bat_off && meta_off)
            break;
    }
    if (!bat_off || !meta_off) {
        snprintf(err, errlen, "vhdx region table is incomplete");
        return -1;
    }
    {
        uint8_t meta[65536];
        uint32_t count, e;
        if (pread_all(v->fd, meta, sizeof meta, meta_off) != 0 || memcmp(meta, "metadata", 8) != 0) {
            snprintf(err, errlen, "cannot read vhdx metadata");
            return -1;
        }
        count = fm_le16(meta + 10);
        for (e = 0; e < count && e < 32; e++) {
            const uint8_t *ent = meta + 32 + e * 32;
            static const uint8_t file_guid[16] = {0x37, 0x67, 0xA1, 0xCA, 0x36, 0xFA, 0x43, 0x4D,
                                                  0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B};
            static const uint8_t size_guid[16] = {0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48,
                                                  0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8};
            uint32_t item_off = fm_le32(ent + 16);
            if (item_off > sizeof meta - 8)
                continue;
            if (memcmp(ent, file_guid, 16) == 0 && item_off <= sizeof meta - 4)
                v->vhdx_block = fm_le32(meta + item_off);
            if (memcmp(ent, size_guid, 16) == 0)
                v->size = fm_le64(meta + item_off);
        }
    }
    if (v->vhdx_block == 0)
        v->vhdx_block = 32u * 1024u * 1024u;
    v->vhdx_bat = bat_off;
    v->vhdx_chunk_ratio = (uint32_t)((1ull << 23) * 512 / v->vhdx_block); /* 1MB bitmap / sectors? */
    /* chunk ratio = 2^23 * logical_sector / block_size; assume 512 */
    v->vhdx_chunk_ratio = (uint32_t)((1ull << 23) * 512ull / v->vhdx_block);
    if (v->vhdx_chunk_ratio == 0)
        v->vhdx_chunk_ratio = 1;
    return 0;
}

static int vhdx_pread(vdisk *v, void *buf, size_t n, uint64_t off)
{
    uint8_t *out = buf;
    size_t done = 0;
    memset(buf, 0, n);
    while (done < n) {
        uint64_t pos = off + done;
        uint64_t block = pos / v->vhdx_block;
        uint64_t in_blk = pos % v->vhdx_block;
        size_t chunk = (size_t)(v->vhdx_block - in_blk);
        uint64_t chunk_idx = block / v->vhdx_chunk_ratio;
        uint64_t bat_idx = chunk_idx * (v->vhdx_chunk_ratio + 1) + (block % v->vhdx_chunk_ratio);
        uint8_t ent[8];
        uint64_t desc, state, file_off;
        if (chunk > n - done)
            chunk = n - done;
        if (pread_all(v->fd, ent, 8, v->vhdx_bat + bat_idx * 8) != 0)
            return -1;
        desc = fm_le64(ent);
        state = desc & 7;
        file_off = (desc >> 20) * 1024ull * 1024ull;
        if ((state == 6 || state == 7) && file_off) {
            if (pread_all(v->fd, out + done, chunk, file_off + in_blk) != 0)
                return -1;
        }
        done += chunk;
    }
    return (int)n;
}

static int open_bochs(vdisk *v, char *err, size_t errlen)
{
    uint8_t hdr[512];
    uint32_t catalog, extent, i;
    if (pread_all(v->fd, hdr, 512, 0) != 0)
        return -1;
    v->size = fm_le64(hdr + 32); /* may vary; use disk size field if present */
    catalog = fm_le32(hdr + 68);
    extent = fm_le32(hdr + 64);
    if (v->size == 0)
        v->size = (uint64_t)catalog * extent * 512ull;
    v->table_n = catalog;
    v->table_unit = (uint64_t)extent * 512ull;
    v->table = calloc(catalog ? catalog : 1, sizeof(uint32_t));
    if (!v->table)
        return -1;
    if (pread_all(v->fd, hdr, 512, 512) != 0) {
        /* catalog follows header */
    }
    for (i = 0; i < catalog; i++) {
        uint8_t e[4];
        if (pread_all(v->fd, e, 4, 512 + (uint64_t)i * 4) != 0) {
            snprintf(err, errlen, "cannot read bochs catalog");
            return -1;
        }
        v->table[i] = fm_le32(e);
    }
    v->data_off = 512 + (uint64_t)catalog * 4;
    return 0;
}

static int table_pread(vdisk *v, void *buf, size_t n, uint64_t off)
{
    uint8_t *out = buf;
    size_t done = 0;
    memset(buf, 0, n);
    while (done < n) {
        uint64_t pos = off + done;
        uint32_t idx = (uint32_t)(pos / v->table_unit);
        uint64_t in = pos % v->table_unit;
        size_t chunk = (size_t)(v->table_unit - in);
        if (chunk > n - done)
            chunk = n - done;
        if (idx < v->table_n && v->table[idx] != 0xffffffffu) {
            uint64_t data = v->data_off + (uint64_t)v->table[idx] * v->table_unit + in;
            if (pread_all(v->fd, out + done, chunk, data) != 0)
                return -1;
        }
        done += chunk;
    }
    return (int)n;
}

static int open_parallels(vdisk *v, char *err, size_t errlen)
{
    uint8_t hdr[64];
    uint32_t tracks, catalog, i;
    if (pread_all(v->fd, hdr, 64, 0) != 0)
        return -1;
    tracks = fm_le32(hdr + 28);
    catalog = fm_le32(hdr + 32); /* heads? */
    v->size = (uint64_t)fm_le32(hdr + 36) * 512ull;
    if (v->size == 0)
        v->size = (uint64_t)tracks * 512ull;
    v->table_n = tracks;
    v->table_unit = 512;
    v->table = calloc(tracks ? tracks : 1, 4);
    if (!v->table)
        return -1;
    for (i = 0; i < tracks; i++) {
        uint8_t e[4];
        if (pread_all(v->fd, e, 4, 64 + (uint64_t)i * 4) != 0) {
            snprintf(err, errlen, "cannot read parallels catalog");
            return -1;
        }
        v->table[i] = fm_le32(e);
    }
    v->data_off = 0;
    (void)catalog;
    return 0;
}

static int open_qed(vdisk *v, char *err, size_t errlen)
{
    uint8_t hdr[512];
    if (pread_all(v->fd, hdr, 512, 0) != 0)
        return -1;
    v->cluster_bits = 0;
    {
        uint32_t cluster = fm_le32(hdr + 20);
        uint32_t table = fm_le32(hdr + 24);
        v->size = fm_le64(hdr + 32);
        v->l1_off = fm_le64(hdr + 40);
        v->cluster_bits = 0;
        while ((1u << v->cluster_bits) < cluster && v->cluster_bits < 30)
            v->cluster_bits++;
        v->l2_bits = 0;
        while ((1u << v->l2_bits) < table && v->l2_bits < 30)
            v->l2_bits++;
        v->l1_size = (uint32_t)((v->size + ((uint64_t)cluster * table) - 1) / ((uint64_t)cluster * table));
    }
    return 0;
}

static int qed_pread(vdisk *v, void *buf, size_t n, uint64_t off)
{
    /* Reuse qcow-like walk with little-endian tables. */
    uint8_t *out = buf;
    uint64_t cluster = 1ull << v->cluster_bits;
    uint64_t l2_entries = 1ull << v->l2_bits;
    size_t done = 0;
    memset(buf, 0, n);
    while (done < n) {
        uint64_t pos = off + done;
        uint64_t l1_idx = pos / (cluster * l2_entries);
        uint64_t l2_idx = (pos / cluster) % l2_entries;
        uint64_t in_clu = pos % cluster;
        size_t chunk = (size_t)(cluster - in_clu);
        uint8_t ent[8];
        uint64_t l2_off, data;
        if (chunk > n - done)
            chunk = n - done;
        if (pread_all(v->fd, ent, 8, v->l1_off + l1_idx * 8) != 0)
            return -1;
        l2_off = fm_le64(ent);
        if (l2_off) {
            if (pread_all(v->fd, ent, 8, l2_off + l2_idx * 8) != 0)
                return -1;
            data = fm_le64(ent);
            if (data && pread_all(v->fd, out + done, chunk, data + in_clu) != 0)
                return -1;
        }
        done += chunk;
    }
    return (int)n;
}

static int open_dmg(vdisk *v, char *err, size_t errlen)
{
    uint8_t koly[512];
    if (v->file_size < 512 || pread_all(v->fd, koly, 512, v->file_size - 512) != 0 || memcmp(koly, "koly", 4) != 0) {
        snprintf(err, errlen, "cannot read dmg trailer");
        return -1;
    }
    v->size = fm_be64(koly + 0x1ec);
    if (v->size == 0)
        v->size = v->file_size;
    /* UDIF with XML plist is common; raw fork at dataForkOffset is a usable fallback. */
    v->data_off = fm_be64(koly + 0x18);
    if (v->data_off == 0)
        v->data_off = 0;
    return 0;
}

static int dmg_pread(vdisk *v, void *buf, size_t n, uint64_t off)
{
    if (off >= v->size)
        return 0;
    if (off + n > v->size)
        n = (size_t)(v->size - off);
    if (pread_all(v->fd, buf, n, v->data_off + off) != 0)
        return -1;
    return (int)n;
}

void *fm_vdisk_open(const char *path, const char *format, uint64_t *size_out, char *err, size_t errlen)
{
    vdisk *v = calloc(1, sizeof *v);
    if (!v) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    v->fd = open(path, O_RDONLY | O_CLOEXEC);
    if (v->fd < 0) {
        snprintf(err, errlen, "open %s: %s", path, strerror(errno));
        free(v);
        return NULL;
    }
    v->file_size = file_bytes(v->fd);
    snprintf(v->format, sizeof v->format, "%s", format);
    if (strcmp(format, "qcow2") == 0 || strcmp(format, "qcow") == 0) {
        if (open_qcow(v, err, errlen) != 0)
            goto fail;
    } else if (strcmp(format, "vmdk") == 0) {
        if (open_vmdk(v, path, err, errlen) != 0)
            goto fail;
    } else if (strcmp(format, "vhd") == 0) {
        if (open_vhd(v, err, errlen) != 0)
            goto fail;
    } else if (strcmp(format, "vdi") == 0) {
        if (open_vdi(v, err, errlen) != 0)
            goto fail;
    } else if (strcmp(format, "vhdx") == 0) {
        if (open_vhdx(v, err, errlen) != 0)
            goto fail;
    } else if (strcmp(format, "bochs") == 0) {
        if (open_bochs(v, err, errlen) != 0)
            goto fail;
    } else if (strcmp(format, "parallels") == 0) {
        if (open_parallels(v, err, errlen) != 0)
            goto fail;
    } else if (strcmp(format, "qed") == 0) {
        if (open_qed(v, err, errlen) != 0)
            goto fail;
    } else if (strcmp(format, "dmg") == 0) {
        if (open_dmg(v, err, errlen) != 0)
            goto fail;
    } else {
        snprintf(err, errlen, "unsupported virtual disk %s", format);
        goto fail;
    }
    if (size_out)
        *size_out = v->size;
    return v;
fail:
    close(v->fd);
    free(v->table);
    free(v);
    return NULL;
}

int fm_vdisk_pread(void *ctx, void *buf, size_t n, uint64_t off)
{
    vdisk *v = ctx;
    if (!v)
        return -1;
    if (off >= v->size)
        return 0;
    if (off + n > v->size)
        n = (size_t)(v->size - off);
    if (strcmp(v->format, "qcow2") == 0 || strcmp(v->format, "qcow") == 0)
        return qcow_pread(v, buf, n, off);
    if (strcmp(v->format, "vmdk") == 0)
        return vmdk_pread(v, buf, n, off);
    if (strcmp(v->format, "vhd") == 0)
        return vhd_pread(v, buf, n, off);
    if (strcmp(v->format, "vdi") == 0)
        return vdi_pread(v, buf, n, off);
    if (strcmp(v->format, "vhdx") == 0)
        return vhdx_pread(v, buf, n, off);
    if (strcmp(v->format, "qed") == 0)
        return qed_pread(v, buf, n, off);
    if (strcmp(v->format, "dmg") == 0)
        return dmg_pread(v, buf, n, off);
    return table_pread(v, buf, n, off);
}

void fm_vdisk_close(void *ctx)
{
    vdisk *v = ctx;
    if (!v)
        return;
    if (v->fd >= 0)
        close(v->fd);
    free(v->table);
    free(v);
}
