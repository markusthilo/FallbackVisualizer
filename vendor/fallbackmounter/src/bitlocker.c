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

#define BDE_META_MAX (1024u * 1024u)
#define BDE_MAX_RANGE 64
#define BDE_MAX_EOW 4096

typedef struct bde_range {
    uint64_t off;
    uint64_t len;
} bde_range;

typedef struct bde_ccm {
    uint8_t nonce[12];
    uint8_t tag[16];
    uint8_t *data;
    size_t len;
} bde_ccm;

typedef struct bde_vmk {
    unsigned prot;
    uint8_t id[16];
    uint8_t clear[32];
    int have_clear;
    uint8_t salt[16];
    int have_salt;
    bde_ccm ccm;
    int have_ccm;
    bde_ccm ccm_alt;
    int have_ccm_alt;
} bde_vmk;

struct fm_bde {
    int fd;
    uint64_t size;
    unsigned sector;
    unsigned method;
    uint8_t fvek[64];
    unsigned fvek_len;
    uint8_t tweak[32];
    unsigned tweak_len;
    uint64_t header_off;
    uint64_t header_len;
    int vista;
    bde_range meta[3];
    int nmeta;
    bde_range plain[BDE_MAX_RANGE];
    int nplain;
    uint8_t *eow_bits;
    uint64_t eow_block;
    uint64_t eow_nbits;
    bde_vmk vmk[16];
    int nvmk;
    bde_ccm fvek_ccm;
    int have_fvek;
};

static void put_le16(uint8_t *p, unsigned v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void put_le32(uint8_t *p, unsigned v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void put_le64(uint8_t *p, uint64_t v)
{
    put_le32(p, (unsigned)v);
    put_le32(p + 4, (unsigned)(v >> 32));
}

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

static int pwrite_all(int fd, const void *buf, size_t n, uint64_t off)
{
    const uint8_t *p = buf;
    size_t put = 0;

    while (put < n) {
        ssize_t w = pwrite(fd, p + put, n - put, (off_t)(off + put));
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (w == 0)
            return -1;
        put += (size_t)w;
    }
    return 0;
}

static uint64_t source_size(int fd)
{
    struct stat st;
    uint64_t bytes = 0;

    if (fstat(fd, &st) != 0)
        return 0;
    if (S_ISREG(st.st_mode))
        return (uint64_t)st.st_size;
    if (ioctl(fd, BLKGETSIZE64, &bytes) == 0)
        return bytes;
    return 0;
}

static int aes_ecb(const uint8_t *key, unsigned key_len, const uint8_t in[16], uint8_t out[16])
{
    return fm_aes_ecb(key, key_len, in, out, 1);
}

static int aes_cbc(const uint8_t *key, unsigned key_len, const uint8_t iv[16], const uint8_t *in,
                   uint8_t *out, size_t n, int enc)
{
    return fm_aes_cbc(key, key_len, iv, in, out, n, enc);
}

static int aes_xts(const uint8_t *key, unsigned key_len, const uint8_t iv[16], const uint8_t *in,
                   uint8_t *out, size_t n, int enc)
{
    return fm_aes_xts(key, key_len, iv, in, out, n, enc);
}

static void ccm_ctr_block(uint8_t iv[16], const uint8_t nonce[12], unsigned counter)
{
    /* NIST SP 800-38C: 12-byte nonce, L = 3, counter in the last 3 bytes. */
    memset(iv, 0, 16);
    iv[0] = 2;
    memcpy(iv + 1, nonce, 12);
    iv[13] = (uint8_t)(counter >> 16);
    iv[14] = (uint8_t)(counter >> 8);
    iv[15] = (uint8_t)counter;
}

static int ccm_mac(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *plain, size_t n,
                   uint8_t tag[16])
{
    uint8_t iv[16];
    uint8_t block[16];
    size_t i;

    memset(iv, 0, 16);
    iv[0] = (uint8_t)(((16 - 2) / 2) << 3 | (3 - 1));
    memcpy(iv + 1, nonce, 12);
    iv[13] = (uint8_t)(n >> 16);
    iv[14] = (uint8_t)(n >> 8);
    iv[15] = (uint8_t)n;
    if (aes_ecb(key, 32, iv, iv) != 0)
        return -1;
    for (i = 0; i < n; i += 16) {
        size_t chunk = n - i > 16 ? 16 : n - i;
        memset(block, 0, 16);
        memcpy(block, plain + i, chunk);
        for (int b = 0; b < 16; b++)
            iv[b] ^= block[b];
        if (aes_ecb(key, 32, iv, iv) != 0)
            return -1;
    }
    memcpy(tag, iv, 16);
    return 0;
}

static int ccm_ctr(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *in, uint8_t *out,
                   size_t n)
{
    uint8_t iv[16];
    uint8_t stream[16];
    size_t i;
    unsigned counter = 1;

    for (i = 0; i < n; i += 16) {
        size_t chunk = n - i > 16 ? 16 : n - i;
        size_t b;
        ccm_ctr_block(iv, nonce, counter++);
        if (aes_ecb(key, 32, iv, stream) != 0)
            return -1;
        for (b = 0; b < chunk; b++)
            out[i + b] = in[i + b] ^ stream[b];
    }
    return 0;
}

static int ccm_decrypt(const uint8_t key[32], const bde_ccm *ccm, uint8_t *plain)
{
    uint8_t expect[16];
    uint8_t s0[16];
    uint8_t iv[16];
    int i;

    if (ccm_ctr(key, ccm->nonce, ccm->data, plain, ccm->len) != 0)
        return -1;
    if (ccm_mac(key, ccm->nonce, plain, ccm->len, expect) != 0)
        return -1;
    ccm_ctr_block(iv, ccm->nonce, 0);
    if (aes_ecb(key, 32, iv, s0) != 0)
        return -1;
    for (i = 0; i < 16; i++)
        expect[i] ^= s0[i];
    if (memcmp(expect, ccm->tag, 16) == 0)
        return 0;
    /* Forensic fallback: keep CTR plaintext when the MAC is damaged. */
    if (ccm->len >= 12 && fm_le16(plain + 4) == 1)
        return 0;
    return -1;
}

static int ccm_encrypt(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *plain, size_t n,
                       uint8_t tag[16], uint8_t *cipher)
{
    uint8_t mac[16];
    uint8_t s0[16];
    uint8_t iv[16];
    int i;

    if (ccm_mac(key, nonce, plain, n, mac) != 0 || ccm_ctr(key, nonce, plain, cipher, n) != 0)
        return -1;
    ccm_ctr_block(iv, nonce, 0);
    if (aes_ecb(key, 32, iv, s0) != 0)
        return -1;
    for (i = 0; i < 16; i++)
        tag[i] = mac[i] ^ s0[i];
    return 0;
}

static uint32_t rotl32(uint32_t v, unsigned n)
{
    return (v << n) | (v >> (32 - n));
}

static void diffuser_a(uint8_t *sector, unsigned size, int enc)
{
    uint32_t *d = (uint32_t *)sector;
    unsigned n = size / 4;
    unsigned cycle;
    static const unsigned ra[4] = {9, 0, 13, 0};

    for (cycle = 0; cycle < 5; cycle++) {
        if (enc) {
            int i;
            for (i = (int)n - 1; i >= 0; i--) {
                unsigned u = (unsigned)i;
                d[u] -= d[(u + n - 2) % n] ^ rotl32(d[(u + n - 5) % n], ra[u % 4]);
            }
        } else {
            unsigned i;
            for (i = 0; i < n; i++)
                d[i] += d[(i + n - 2) % n] ^ rotl32(d[(i + n - 5) % n], ra[i % 4]);
        }
    }
}

static void diffuser_b(uint8_t *sector, unsigned size, int enc)
{
    uint32_t *d = (uint32_t *)sector;
    unsigned n = size / 4;
    unsigned cycle;
    static const unsigned rb[4] = {0, 10, 0, 25};

    for (cycle = 0; cycle < 3; cycle++) {
        if (enc) {
            int i;
            for (i = (int)n - 1; i >= 0; i--) {
                unsigned u = (unsigned)i;
                d[u] -= d[(u + 2) % n] ^ rotl32(d[(u + 5) % n], rb[u % 4]);
            }
        } else {
            unsigned i;
            for (i = 0; i < n; i++)
                d[i] += d[(i + 2) % n] ^ rotl32(d[(i + 5) % n], rb[i % 4]);
        }
    }
}

static int sector_crypt(fm_bde *bde, uint8_t *sector, uint64_t off, int enc)
{
    uint8_t iv[16];
    uint8_t tmp[4096];
    unsigned key_len;
    unsigned i;

    if (bde->sector > sizeof tmp)
        return -1;
    memset(iv, 0, 16);
    if (bde->method == 0x8004 || bde->method == 0x8005) {
        uint64_t sno = off / bde->sector;
        memcpy(iv, &sno, 8);
        return aes_xts(bde->fvek, bde->fvek_len, iv, sector, tmp, bde->sector, enc) == 0
                   ? (memcpy(sector, tmp, bde->sector), 0)
                   : -1;
    }
    key_len = (bde->method == 0x8001 || bde->method == 0x8003) ? 32 : 16;
    memcpy(iv, &off, 8);
    if (aes_ecb(bde->fvek, key_len, iv, iv) != 0)
        return -1;
    if (enc) {
        if (bde->method == 0x8000 || bde->method == 0x8001) {
            uint8_t skey[32];
            uint8_t tin[16];
            memset(tin, 0, 16);
            memcpy(tin, &off, 8);
            if (aes_ecb(bde->tweak, bde->tweak_len ? bde->tweak_len : 16, tin, skey) != 0)
                return -1;
            tin[15] = 0x80;
            if (aes_ecb(bde->tweak, bde->tweak_len ? bde->tweak_len : 16, tin, skey + 16) != 0)
                return -1;
            for (i = 0; i < bde->sector; i++)
                sector[i] ^= skey[i % 32];
            diffuser_a(sector, bde->sector, 1);
            diffuser_b(sector, bde->sector, 1);
        }
        if (aes_cbc(bde->fvek, key_len, iv, sector, tmp, bde->sector, 1) != 0)
            return -1;
        memcpy(sector, tmp, bde->sector);
        return 0;
    }
    if (aes_cbc(bde->fvek, key_len, iv, sector, tmp, bde->sector, 0) != 0)
        return -1;
    memcpy(sector, tmp, bde->sector);
    if (bde->method == 0x8000 || bde->method == 0x8001) {
        uint8_t skey[32];
        uint8_t tin[16];
        memset(tin, 0, 16);
        memcpy(tin, &off, 8);
        if (aes_ecb(bde->tweak, bde->tweak_len ? bde->tweak_len : 16, tin, skey) != 0)
            return -1;
        tin[15] = 0x80;
        if (aes_ecb(bde->tweak, bde->tweak_len ? bde->tweak_len : 16, tin, skey + 16) != 0)
            return -1;
        diffuser_b(sector, bde->sector, 0);
        diffuser_a(sector, bde->sector, 0);
        for (i = 0; i < bde->sector; i++)
            sector[i] ^= skey[i % 32];
    }
    return 0;
}

static int in_range(const bde_range *r, int n, uint64_t off, uint64_t *hit_off, uint64_t *hit_len)
{
    int i;
    for (i = 0; i < n; i++) {
        if (off >= r[i].off && off < r[i].off + r[i].len) {
            if (hit_off)
                *hit_off = r[i].off;
            if (hit_len)
                *hit_len = r[i].off + r[i].len - off;
            return 1;
        }
    }
    return 0;
}

static int eow_encrypted(fm_bde *bde, uint64_t off)
{
    uint64_t bit;

    if (!bde->eow_bits || bde->eow_block == 0)
        return 1;
    bit = off / bde->eow_block;
    if (bit >= bde->eow_nbits)
        return 1;
    return (bde->eow_bits[bit / 8] >> (bit % 8)) & 1;
}

static int parse_ccm(const uint8_t *data, size_t len, bde_ccm *ccm)
{
    if (len < 28)
        return -1;
    memcpy(ccm->nonce, data, 12);
    memcpy(ccm->tag, data + 12, 16);
    ccm->len = len - 28;
    ccm->data = malloc(ccm->len);
    if (!ccm->data)
        return -1;
    memcpy(ccm->data, data + 28, ccm->len);
    return 0;
}

static void ccm_free(bde_ccm *ccm)
{
    free(ccm->data);
    ccm->data = NULL;
    ccm->len = 0;
}

static int store_vmk_ccm(bde_vmk *vmk, const uint8_t *data, size_t len)
{
    if (!vmk->have_ccm) {
        if (parse_ccm(data, len, &vmk->ccm) != 0)
            return -1;
        vmk->have_ccm = 1;
        return 0;
    }
    if (!vmk->have_ccm_alt) {
        if (parse_ccm(data, len, &vmk->ccm_alt) != 0)
            return -1;
        vmk->have_ccm_alt = 1;
    }
    return 0;
}

static void drop_vmks(fm_bde *bde)
{
    int i;

    for (i = 0; i < bde->nvmk; i++) {
        ccm_free(&bde->vmk[i].ccm);
        ccm_free(&bde->vmk[i].ccm_alt);
    }
    bde->nvmk = 0;
    ccm_free(&bde->fvek_ccm);
    bde->have_fvek = 0;
}

static int parse_vmk(const uint8_t *data, size_t len, bde_vmk *vmk)
{
    size_t pos = 28;

    memset(vmk, 0, sizeof *vmk);
    if (len < 28)
        return -1;
    memcpy(vmk->id, data, 16);
    vmk->prot = fm_le16(data + 26);
    while (pos + 8 <= len) {
        unsigned esize = fm_le16(data + pos);
        unsigned vtype;
        const uint8_t *val;
        unsigned dlen;
        if (esize < 8 || pos + esize > len)
            break;
        vtype = fm_le16(data + pos + 4);
        val = data + pos + 8;
        dlen = esize - 8;
        if (vtype == 1 && dlen >= 36) {
            memcpy(vmk->clear, val + 4, 32);
            vmk->have_clear = 1;
        } else if (vtype == 3 && dlen >= 28) {
            unsigned nesize;
            memcpy(vmk->salt, val + 4, 16);
            vmk->have_salt = 1;
            nesize = fm_le16(val + 20);
            if (nesize >= 8 && 20 + nesize <= dlen && fm_le16(val + 24) == 5)
                store_vmk_ccm(vmk, val + 28, nesize - 8);
        } else if (vtype == 5) {
            store_vmk_ccm(vmk, val, dlen);
        }
        pos += esize;
    }
    return vmk->have_ccm ? 0 : -1;
}

static int load_eow(fm_bde *bde, const uint8_t *boot)
{
    uint64_t desc_off;
    uint8_t desc[4096];
    unsigned nmap;
    unsigned i;
    uint32_t block;

    if (memcmp(boot + 160, "\x92\xa8\x4d\x3b\xdd\x80\x4d\x0e\x9e\x4e\xb1\xe3\x28\x4e\xae\xd8", 16) != 0 &&
        fm_le64(boot + 200) == 0)
        return 0;
    desc_off = fm_le64(boot + 200);
    if (desc_off == 0 || desc_off + 56 > bde->size)
        desc_off = fm_le64(boot + 208);
    if (desc_off == 0 || desc_off + 56 > bde->size)
        return 0;
    if (pread_all(bde->fd, desc, sizeof desc, desc_off) != 0)
        return 0;
    if (memcmp(desc, "FVE-EOW", 7) != 0)
        return 0;
    block = fm_le32(desc + 20);
    nmap = fm_le32(desc + 32);
    if (block < 512 || nmap == 0 || nmap > 64)
        return 0;
    bde->eow_block = block;
    bde->eow_nbits = (bde->size + block - 1) / block;
    if (bde->eow_nbits > BDE_MAX_EOW * 8ull * 512ull)
        return 0;
    bde->eow_bits = calloc(1, (size_t)((bde->eow_nbits + 7) / 8));
    if (!bde->eow_bits)
        return -1;
    memset(bde->eow_bits, 0xff, (size_t)((bde->eow_nbits + 7) / 8));
    for (i = 0; i < nmap; i++) {
        uint64_t map_off = fm_le64(desc + 56 + i * 8);
        uint8_t map[65536];
        uint32_t rec1, rec2, recsz, best_seq = 0;
        uint8_t *best = NULL;
        unsigned r;
        if (map_off == 0 || map_off + 60 > bde->size)
            continue;
        if (pread_all(bde->fd, map, sizeof map, map_off) != 0)
            continue;
        if (memcmp(map, "FVE-EOWBM", 9) != 0)
            continue;
        rec1 = fm_le32(map + 44);
        rec2 = fm_le32(map + 48);
        recsz = fm_le32(map + 52);
        if (recsz < 36 || recsz > sizeof map)
            continue;
        for (r = 0; r < 2; r++) {
            uint32_t ro = r == 0 ? rec1 : rec2;
            uint8_t *rec;
            uint32_t seq, nbits;
            if (ro + recsz > sizeof map)
                continue;
            rec = map + ro;
            if (memcmp(rec, "FVE-EOWBR", 9) != 0)
                continue;
            seq = fm_le32(rec + 20);
            nbits = fm_le32(rec + 16);
            if (!best || seq >= best_seq) {
                best = rec;
                best_seq = seq;
                (void)nbits;
            }
        }
        if (best) {
            uint64_t region = fm_le64(map + 20);
            uint32_t nbits = fm_le32(best + 16);
            uint32_t b;
            for (b = 0; b < nbits; b++) {
                uint64_t absbit = region / block + b;
                int set = (best[36 + b / 8] >> (b % 8)) & 1;
                if (absbit >= bde->eow_nbits)
                    break;
                if (set)
                    bde->eow_bits[absbit / 8] |= (uint8_t)(1u << (absbit % 8));
                else
                    bde->eow_bits[absbit / 8] &= (uint8_t)~(1u << (absbit % 8));
            }
        }
    }
    return 0;
}

static int load_metadata(fm_bde *bde, const uint8_t *boot)
{
    uint64_t offs[3];
    int i;
    uint8_t *block = NULL;
    uint32_t msize;
    unsigned version;
    size_t pos;

    if (memcmp(boot + 3, "-FVE-FS-", 8) == 0) {
        offs[0] = fm_le64(boot + 0xb0);
        offs[1] = fm_le64(boot + 0xb8);
        offs[2] = fm_le64(boot + 0xc0);
        if (offs[0] < 512) {
            unsigned spc = boot[13] ? boot[13] : 8;
            offs[0] = fm_le64(boot + 56) * bde->sector * spc;
            offs[1] = offs[2] = 0;
            bde->vista = 1;
        }
    } else if (memcmp(boot + 3, "MSWIN4.1", 8) == 0) {
        offs[0] = fm_le64(boot + 440);
        offs[1] = fm_le64(boot + 448);
        offs[2] = fm_le64(boot + 456);
    } else {
        return -1;
    }
    {
        int loaded = 0;

        for (i = 0; i < 3; i++) {
            uint8_t head[128];
            int d, dup = 0;
            if (offs[i] < 512 || offs[i] + 128 > bde->size)
                continue;
            if (pread_all(bde->fd, head, sizeof head, offs[i]) != 0)
                continue;
            if (memcmp(head, "-FVE-FS-", 8) != 0)
                continue;
            version = fm_le16(head + 10);
            msize = fm_le32(head + 64);
            if (msize < 112 || msize > BDE_META_MAX || offs[i] + 64 + msize > bde->size)
                continue;
            for (d = 0; d < bde->nmeta; d++) {
                if (bde->meta[d].off == offs[i])
                    dup = 1;
            }
            if (dup)
                continue;
            block = malloc(64 + msize);
            if (!block)
                return -1;
            if (pread_all(bde->fd, block, 64 + msize, offs[i]) != 0) {
                free(block);
                block = NULL;
                continue;
            }
            if (bde->nmeta < 3) {
                bde->meta[bde->nmeta].off = offs[i];
                bde->meta[bde->nmeta].len = 65536;
                if (bde->meta[bde->nmeta].off + bde->meta[bde->nmeta].len > bde->size)
                    bde->meta[bde->nmeta].len = bde->size - bde->meta[bde->nmeta].off;
                bde->nmeta++;
            }
            if (!loaded) {
                bde->method = fm_le16(block + 64 + 36);
                if (version >= 2) {
                    unsigned hsectors = fm_le32(block + 28);
                    bde->header_off = fm_le64(block + 56);
                    bde->header_len = (uint64_t)(hsectors ? hsectors : 16) * bde->sector;
                }
                pos = 112;
                while (pos + 8 <= 64 + msize) {
                    unsigned esize = fm_le16(block + pos);
                    unsigned etype, vtype;
                    if (esize < 8 || pos + esize > 64 + msize)
                        break;
                    etype = fm_le16(block + pos + 2);
                    vtype = fm_le16(block + pos + 4);
                    if (etype == 2 && bde->nvmk < 16 &&
                        parse_vmk(block + pos + 8, esize - 8, &bde->vmk[bde->nvmk]) == 0)
                        bde->nvmk++;
                    else if (etype == 3 && vtype == 5 && !bde->have_fvek) {
                        if (parse_ccm(block + pos + 8, esize - 8, &bde->fvek_ccm) == 0)
                            bde->have_fvek = 1;
                    } else if (etype == 0x0f && esize >= 24) {
                        bde->header_off = fm_le64(block + pos + 8);
                        bde->header_len = fm_le64(block + pos + 16);
                    }
                    pos += esize;
                }
                if (bde->have_fvek && bde->nvmk > 0)
                    loaded = 1;
                else
                    drop_vmks(bde);
            }
            free(block);
            block = NULL;
        }
        return loaded ? 0 : -1;
    }
}

static int stretch_key(const uint8_t initial[32], const uint8_t salt[16], uint8_t out[32])
{
    uint8_t last[32];
    uint8_t block[88];
    uint64_t count;

    memset(last, 0, 32);
    for (count = 0; count < 0x100000ull; count++) {
        memcpy(block, last, 32);
        memcpy(block + 32, initial, 32);
        memcpy(block + 64, salt, 16);
        put_le64(block + 80, count);
        fm_sha256(block, sizeof block, last);
    }
    memcpy(out, last, 32);
    return 0;
}

static int password_stretch(const char *secret, const uint8_t salt[16], uint8_t out[32])
{
    uint8_t utf16[256];
    uint8_t hash[32];
    uint8_t initial[32];
    size_t n = 0;
    const unsigned char *s = (const unsigned char *)secret;

    while (*s && n + 2 <= sizeof utf16) {
        unsigned cp = *s++;
        if (cp >= 0xc2 && cp <= 0xdf && (s[0] & 0xc0) == 0x80) {
            cp = ((cp & 0x1f) << 6) | (s[0] & 0x3f);
            s++;
        } else if (cp >= 0xe0 && cp <= 0xef && (s[0] & 0xc0) == 0x80 && (s[1] & 0xc0) == 0x80) {
            cp = ((cp & 0x0f) << 12) | ((s[0] & 0x3f) << 6) | (s[1] & 0x3f);
            s += 2;
        }
        utf16[n++] = (uint8_t)cp;
        utf16[n++] = (uint8_t)(cp >> 8);
    }
    fm_sha256(utf16, n, hash);
    fm_sha256(hash, 32, initial);
    return stretch_key(initial, salt, out);
}

static int recovery_stretch(const char *secret, const uint8_t salt[16], uint8_t out[32])
{
    uint8_t raw[16];
    uint8_t initial[32];
    unsigned group = 0;
    unsigned digits = 0;
    unsigned value = 0;
    const char *p;

    memset(raw, 0, sizeof raw);
    for (p = secret; *p; p++) {
        if (*p >= '0' && *p <= '9') {
            value = value * 10 + (unsigned)(*p - '0');
            digits++;
            if (digits == 6) {
                if (value % 11 != 0 || (value / 11) > 0xffff || group >= 8)
                    return -1;
                raw[group * 2] = (uint8_t)((value / 11) & 0xff);
                raw[group * 2 + 1] = (uint8_t)((value / 11) >> 8);
                group++;
                digits = 0;
                value = 0;
            }
        } else if (*p != '-' && *p != ' ') {
            return -1;
        }
    }
    if (group != 8 || digits != 0)
        return -1;
    fm_sha256(raw, 16, initial);
    return stretch_key(initial, salt, out);
}

static int unwrap_ccm(const bde_ccm *ccm, const uint8_t kek[32], uint8_t vmk_out[32])
{
    uint8_t *plain;
    int rc = -1;

    if (!ccm || ccm->len < 44)
        return -1;
    plain = malloc(ccm->len);
    if (!plain)
        return -1;
    if (ccm_decrypt(kek, ccm, plain) == 0 && fm_le16(plain + 4) == 1 && ccm->len >= 44) {
        memcpy(vmk_out, plain + 12, 32);
        rc = 0;
    }
    explicit_bzero(plain, ccm->len);
    free(plain);
    return rc;
}

static int unwrap_vmk(const bde_vmk *vmk, const uint8_t kek[32], uint8_t vmk_out[32])
{
    if (vmk->have_ccm && unwrap_ccm(&vmk->ccm, kek, vmk_out) == 0)
        return 0;
    if (vmk->have_ccm_alt && unwrap_ccm(&vmk->ccm_alt, kek, vmk_out) == 0)
        return 0;
    return -1;
}

static int unwrap_fvek(fm_bde *bde, const uint8_t vmk[32])
{
    uint8_t *plain;
    unsigned need;
    int rc = -1;

    if (!bde->have_fvek)
        return -1;
    plain = malloc(bde->fvek_ccm.len);
    if (!plain)
        return -1;
    if (ccm_decrypt(vmk, &bde->fvek_ccm, plain) != 0 || fm_le16(plain + 4) != 1)
        goto out;
    if (bde->method == 0x8002) {
        need = 16;
        bde->fvek_len = 16;
    } else if (bde->method == 0x8003 || bde->method == 0x8004) {
        need = 32;
        bde->fvek_len = 32;
    } else if (bde->method == 0x8005) {
        need = 64;
        bde->fvek_len = 64;
    } else if (bde->method == 0x8000 || bde->method == 0x8001) {
        need = 64;
        bde->fvek_len = 32;
        bde->tweak_len = 32;
    } else {
        goto out;
    }
    if (bde->fvek_ccm.len < 12 + need)
        goto out;
    memcpy(bde->fvek, plain + 12, bde->method == 0x8000 || bde->method == 0x8001 ? 32 : need);
    if (bde->tweak_len)
        memcpy(bde->tweak, plain + 44, 32);
    rc = 0;
out:
    explicit_bzero(plain, bde->fvek_ccm.len);
    free(plain);
    return rc;
}

static int bek_key(const char *path, uint8_t key[32], uint8_t id[16], int *have_id)
{
    int fd;
    uint8_t buf[4096];
    ssize_t n;
    size_t pos;
    uint32_t msize;

    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    n = read(fd, buf, sizeof buf);
    close(fd);
    if (n < 48)
        return -1;
    msize = fm_le32(buf);
    if (msize < 48 || msize > (uint32_t)n)
        msize = (uint32_t)n;
    if (have_id && msize >= 32) {
        memcpy(id, buf + 16, 16);
        *have_id = 1;
    }
    pos = 48;
    while (pos + 8 <= msize) {
        unsigned esize = fm_le16(buf + pos);
        unsigned vtype;
        if (esize < 8 || pos + esize > msize)
            break;
        vtype = fm_le16(buf + pos + 4);
        if (vtype == 9 && esize >= 8 + 24) {
            const uint8_t *data = buf + pos + 8;
            size_t dlen = esize - 8;
            size_t p = 24;
            if (have_id) {
                memcpy(id, data, 16);
                *have_id = 1;
            }
            while (p + 8 <= dlen) {
                unsigned psz = fm_le16(data + p);
                if (psz < 8 || p + psz > dlen)
                    break;
                if (fm_le16(data + p + 4) == 1 && psz >= 8 + 36) {
                    memcpy(key, data + p + 12, 32);
                    return 0;
                }
                p += psz;
            }
        } else if (vtype == 1 && esize >= 8 + 36) {
            memcpy(key, buf + pos + 12, 32);
            return 0;
        }
        pos += esize;
    }
    return -1;
}

static int unlock_with(fm_bde *bde, const char *secret, const char *key_file)
{
    uint8_t vmk[32];
    uint8_t kek[32];
    uint8_t bek[32];
    uint8_t bek_id[16];
    int have_id = 0;
    int i;

    for (i = 0; i < bde->nvmk; i++) {
        if (bde->vmk[i].prot == 0 && bde->vmk[i].have_clear &&
            unwrap_vmk(&bde->vmk[i], bde->vmk[i].clear, vmk) == 0 && unwrap_fvek(bde, vmk) == 0) {
            explicit_bzero(vmk, sizeof vmk);
            return 0;
        }
    }
    if (key_file && key_file[0] && bek_key(key_file, bek, bek_id, &have_id) == 0) {
        for (i = 0; i < bde->nvmk; i++) {
            if (bde->vmk[i].prot != 0x200 || !bde->vmk[i].have_salt)
                continue;
            if (have_id && memcmp(bde->vmk[i].id, bek_id, 16) != 0)
                continue;
            if (stretch_key(bek, bde->vmk[i].salt, kek) == 0 &&
                unwrap_vmk(&bde->vmk[i], kek, vmk) == 0 && unwrap_fvek(bde, vmk) == 0) {
                explicit_bzero(vmk, sizeof vmk);
                explicit_bzero(kek, sizeof kek);
                explicit_bzero(bek, sizeof bek);
                return 0;
            }
        }
        explicit_bzero(bek, sizeof bek);
    }
    if (!secret || !secret[0])
        return -1;
    if (fm_recovery_password(secret)) {
        for (i = 0; i < bde->nvmk; i++) {
            if (bde->vmk[i].prot != 0x800 || !bde->vmk[i].have_salt)
                continue;
            if (recovery_stretch(secret, bde->vmk[i].salt, kek) == 0 &&
                unwrap_vmk(&bde->vmk[i], kek, vmk) == 0 && unwrap_fvek(bde, vmk) == 0) {
                explicit_bzero(vmk, sizeof vmk);
                explicit_bzero(kek, sizeof kek);
                return 0;
            }
        }
    }
    for (i = 0; i < bde->nvmk; i++) {
        if (bde->vmk[i].prot != 0x2000 || !bde->vmk[i].have_salt)
            continue;
        if (password_stretch(secret, bde->vmk[i].salt, kek) == 0 &&
            unwrap_vmk(&bde->vmk[i], kek, vmk) == 0 && unwrap_fvek(bde, vmk) == 0) {
            explicit_bzero(vmk, sizeof vmk);
            explicit_bzero(kek, sizeof kek);
            return 0;
        }
    }
    if (!fm_recovery_password(secret)) {
        for (i = 0; i < bde->nvmk; i++) {
            if (bde->vmk[i].prot != 0x800 || !bde->vmk[i].have_salt)
                continue;
            if (recovery_stretch(secret, bde->vmk[i].salt, kek) == 0 &&
                unwrap_vmk(&bde->vmk[i], kek, vmk) == 0 && unwrap_fvek(bde, vmk) == 0) {
                explicit_bzero(vmk, sizeof vmk);
                explicit_bzero(kek, sizeof kek);
                return 0;
            }
        }
    }
    return -1;
}

int fm_bde_open(const char *path, const char *secret, const char *key_file, fm_bde **out, char *err,
                size_t errlen)
{
    fm_bde *bde;
    uint8_t boot[512];

    if (out)
        *out = NULL;
    bde = calloc(1, sizeof *bde);
    if (!bde) {
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    bde->fd = open(path, O_RDONLY | O_CLOEXEC);
    if (bde->fd < 0) {
        snprintf(err, errlen, "cannot open BitLocker volume");
        free(bde);
        return -1;
    }
    bde->size = source_size(bde->fd);
    bde->sector = 512;
    if (bde->size < 4096 || pread_all(bde->fd, boot, sizeof boot, 0) != 0) {
        snprintf(err, errlen, "BitLocker volume is too small");
        fm_bde_close(bde);
        return -1;
    }
    if (fm_le16(boot + 11) == 512 || fm_le16(boot + 11) == 1024 || fm_le16(boot + 11) == 2048 ||
        fm_le16(boot + 11) == 4096)
        bde->sector = fm_le16(boot + 11);
    if (load_metadata(bde, boot) != 0) {
        snprintf(err, errlen, "BitLocker metadata cannot be read");
        fm_bde_close(bde);
        return -1;
    }
    load_eow(bde, boot);
    if (unlock_with(bde, secret, key_file) != 0) {
        snprintf(err, errlen, "BitLocker volume is locked");
        fm_bde_close(bde);
        return -1;
    }
    *out = bde;
    return 0;
}

void fm_bde_close(fm_bde *bde)
{
    int i;

    if (!bde)
        return;
    if (bde->fd >= 0)
        close(bde->fd);
    for (i = 0; i < bde->nvmk; i++) {
        ccm_free(&bde->vmk[i].ccm);
        ccm_free(&bde->vmk[i].ccm_alt);
    }
    ccm_free(&bde->fvek_ccm);
    free(bde->eow_bits);
    explicit_bzero(bde->fvek, sizeof bde->fvek);
    explicit_bzero(bde->tweak, sizeof bde->tweak);
    free(bde);
}

uint64_t fm_bde_size(const fm_bde *bde)
{
    return bde ? bde->size : 0;
}

static int read_sector(fm_bde *bde, uint8_t *sector, uint64_t off)
{
    uint64_t src = off;

    memset(sector, 0, bde->sector);
    if (off >= bde->size)
        return 0;
    if (in_range(bde->meta, bde->nmeta, off, NULL, NULL))
        return 0;
    if (bde->header_off && off >= bde->header_off && off < bde->header_off + bde->header_len)
        return 0;
    if (bde->header_off && off < bde->header_len)
        src = bde->header_off + off;
    if (pread_all(bde->fd, sector, bde->sector, src) != 0)
        return -1;
    if (bde->vista && off < 16ull * bde->sector) {
        if (off == 0 && memcmp(sector + 3, "-FVE-FS-", 8) == 0)
            memcpy(sector + 3, "NTFS    ", 8);
        return 0;
    }
    if (!eow_encrypted(bde, src) || in_range(bde->plain, bde->nplain, src, NULL, NULL))
        return 0;
    return sector_crypt(bde, sector, src, 0);
}

int fm_bde_pread(fm_bde *bde, void *buf, size_t n, uint64_t off)
{
    uint8_t *out = buf;
    size_t done = 0;

    if (!bde)
        return -1;
    while (done < n) {
        uint8_t sector[4096];
        uint64_t base = (off + done) / bde->sector * bde->sector;
        unsigned skip = (unsigned)((off + done) - base);
        unsigned take;
        if (read_sector(bde, sector, base) != 0)
            return -1;
        take = bde->sector - skip;
        if (take > n - done)
            take = (unsigned)(n - done);
        memcpy(out + done, sector + skip, take);
        done += take;
    }
    return (int)n;
}

static unsigned append_entry(uint8_t *dst, unsigned type, unsigned vtype, const uint8_t *data, unsigned dlen)
{
    put_le16(dst, 8 + dlen);
    put_le16(dst + 2, type);
    put_le16(dst + 4, vtype);
    put_le16(dst + 6, 1);
    memcpy(dst + 8, data, dlen);
    return 8 + dlen;
}

int fm_bde_make_clear_test(const char *path, const char *password, char *err, size_t errlen)
{
    enum { VOL = 2 * 1024 * 1024, META = 0x10000, HDR = 0x20000, MARK = 0x30000 };
    uint8_t *disk = calloc(1, VOL);
    uint8_t boot[8192];
    uint8_t vmk[32];
    uint8_t fvek[32];
    uint8_t clear[32];
    uint8_t nonce[12];
    uint8_t tag[16];
    uint8_t plain[128];
    uint8_t cipher[128];
    uint8_t meta[1024];
    uint8_t sector[512];
    fm_bde crypt;
    unsigned pos;
    unsigned vmk_len;
    unsigned nest;
    int fd;
    int i;
    uint64_t off;

    if (!disk) {
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    for (i = 0; i < 32; i++) {
        vmk[i] = (uint8_t)(0xa0 + i);
        fvek[i] = (uint8_t)(0x10 + i);
        clear[i] = (uint8_t)(0x40 + i);
        if (i < 12)
            nonce[i] = (uint8_t)(0x21 + i);
    }
    memset(boot, 0, sizeof boot);
    boot[0] = 0xeb;
    boot[1] = 0x52;
    boot[2] = 0x90;
    memcpy(boot + 3, "NTFS    ", 8);
    put_le16(boot + 11, 512);
    boot[13] = 8;
    memcpy(boot + 510, "\x55\xaa", 2);
    memcpy(disk + MARK, "FM-BDE-CLEARKEY", 15);

    memset(&crypt, 0, sizeof crypt);
    crypt.sector = 512;
    crypt.method = 0x8004;
    crypt.fvek_len = 32;
    memcpy(crypt.fvek, fvek, 32);
    memcpy(disk, boot, 512);
    memcpy(disk + MARK, "FM-BDE-CLEARKEY", 15);
    for (off = 0; off < sizeof boot; off += 512) {
        memcpy(sector, boot + off, 512);
        if (sector_crypt(&crypt, sector, HDR + off, 1) != 0)
            goto fail;
        memcpy(disk + HDR + off, sector, 512);
    }
    for (off = MARK; off < MARK + 512; off += 512) {
        memcpy(sector, disk + off, 512);
        if (sector_crypt(&crypt, sector, off, 1) != 0)
            goto fail;
        memcpy(disk + off, sector, 512);
    }

    memset(meta, 0, sizeof meta);
    memcpy(meta, "-FVE-FS-", 8);
    put_le16(meta + 10, 2);
    put_le32(meta + 28, 16);
    put_le64(meta + 32, META);
    put_le64(meta + 56, HDR);
    put_le32(meta + 64, 512);
    put_le32(meta + 68, 1);
    put_le32(meta + 72, 48);
    put_le32(meta + 76, 512);
    put_le32(meta + 100, 0x8004);
    pos = 112;

    memset(plain, 0, sizeof plain);
    put_le32(plain, 0x2c);
    put_le16(plain + 4, 1);
    put_le32(plain + 8, 0x2005);
    memcpy(plain + 12, vmk, 32);
    if (ccm_encrypt(clear, nonce, plain, 44, tag, cipher) != 0)
        goto fail;
    {
        uint8_t props[256];
        uint8_t keydat[36];
        uint8_t vmkdat[28 + 200];
        nest = 0;
        put_le32(keydat, 0);
        memcpy(keydat + 4, clear, 32);
        nest += append_entry(props + nest, 0, 1, keydat, 36);
        memcpy(props + nest + 0, nonce, 12);
        /* filled below */
        {
            uint8_t ccm[12 + 16 + 44];
            memcpy(ccm, nonce, 12);
            memcpy(ccm + 12, tag, 16);
            memcpy(ccm + 28, cipher, 44);
            nest += append_entry(props + nest, 0, 5, ccm, sizeof ccm);
        }
        memset(vmkdat, 0, 28);
        put_le16(vmkdat + 26, password ? 0x2000 : 0);
        memcpy(vmkdat + 28, props, nest);
        vmk_len = 28 + nest;
        if (password) {
            uint8_t salt[16];
            uint8_t kek[32];
            uint8_t stretch[20 + 8 + 12 + 16 + 44];
            uint8_t pwplain[44];
            for (i = 0; i < 16; i++)
                salt[i] = (uint8_t)(i + 3);
            password_stretch(password, salt, kek);
            memset(pwplain, 0, sizeof pwplain);
            put_le32(pwplain, 0x2c);
            put_le16(pwplain + 4, 1);
            memcpy(pwplain + 12, vmk, 32);
            nonce[0] ^= 0x5a;
            if (ccm_encrypt(kek, nonce, pwplain, 44, tag, cipher) != 0)
                goto fail;
            memset(stretch, 0, sizeof stretch);
            put_le32(stretch, 0x1000);
            memcpy(stretch + 4, salt, 16);
            {
                uint8_t ccm[72];
                memcpy(ccm, nonce, 12);
                memcpy(ccm + 12, tag, 16);
                memcpy(ccm + 28, cipher, 44);
                append_entry(stretch + 20, 0, 5, ccm, sizeof ccm);
            }
            memset(vmkdat, 0, 28);
            put_le16(vmkdat + 26, 0x2000);
            vmk_len = 28 + append_entry(vmkdat + 28, 0, 3, stretch, sizeof stretch);
            explicit_bzero(kek, sizeof kek);
        }
        pos += append_entry(meta + pos, 2, 8, vmkdat, vmk_len);
    }
    memset(plain, 0, sizeof plain);
    put_le32(plain, 0x2c);
    put_le16(plain + 4, 1);
    put_le32(plain + 8, 0x8004);
    memcpy(plain + 12, fvek, 32);
    nonce[0] ^= 0x11;
    if (ccm_encrypt(vmk, nonce, plain, 44, tag, cipher) != 0)
        goto fail;
    {
        uint8_t ccm[72];
        memcpy(ccm, nonce, 12);
        memcpy(ccm + 12, tag, 16);
        memcpy(ccm + 28, cipher, 44);
        pos += append_entry(meta + pos, 3, 5, ccm, sizeof ccm);
    }
    put_le32(meta + 64, pos - 64);
    put_le32(meta + 76, pos - 64);

    memcpy(disk + 3, "-FVE-FS-", 8);
    put_le64(disk + 0xb0, META);
    memcpy(disk + META, meta, pos);

    fd = open(path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0)
        goto fail;
    if (pwrite_all(fd, disk, VOL, 0) != 0) {
        close(fd);
        goto fail;
    }
    close(fd);
    free(disk);
    return 0;
fail:
    snprintf(err, errlen, "cannot write BitLocker test volume");
    free(disk);
    return -1;
}
