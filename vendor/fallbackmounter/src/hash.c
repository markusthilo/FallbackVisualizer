#include "internal.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

void fm_hash_init(fm_hash *h)
{
    memset(h, 0, sizeof *h);
    h->md5[0] = 0x67452301u;
    h->md5[1] = 0xefcdab89u;
    h->md5[2] = 0x98badcfeu;
    h->md5[3] = 0x10325476u;
    h->sha1[0] = 0x67452301u;
    h->sha1[1] = 0xefcdab89u;
    h->sha1[2] = 0x98badcfeu;
    h->sha1[3] = 0x10325476u;
    h->sha1[4] = 0xc3d2e1f0u;
}

static uint32_t rotl(uint32_t x, int n)
{
    return (x << n) | (x >> (32 - n));
}

static uint32_t load_le32(const uint8_t *p)
{
    uint32_t v;
    memcpy(&v, p, 4);
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    v = __builtin_bswap32(v);
#endif
    return v;
}

static uint32_t load_be32(const uint8_t *p)
{
    uint32_t v;
    memcpy(&v, p, 4);
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    v = __builtin_bswap32(v);
#endif
    return v;
}

#define MD5_F(x, y, z) (((x) & (y)) | (~(x) & (z)))
#define MD5_G(x, y, z) (((x) & (z)) | ((y) & ~(z)))
#define MD5_H(x, y, z) ((x) ^ (y) ^ (z))
#define MD5_I(x, y, z) ((y) ^ ((x) | ~(z)))
#define MD5_STEP(f, a, b, c, d, x, s, ac) (a) = (b) + rotl((a) + f((b), (c), (d)) + (x) + (uint32_t)(ac), (s))

static void md5_block(fm_hash *h, const uint8_t block[64])
{
    uint32_t m[16];
    uint32_t a = h->md5[0];
    uint32_t b = h->md5[1];
    uint32_t c = h->md5[2];
    uint32_t d = h->md5[3];
    int i;
    for (i = 0; i < 16; i++)
        m[i] = load_le32(block + i * 4);
    MD5_STEP(MD5_F, a, b, c, d, m[0], 7, 0xd76aa478);
    MD5_STEP(MD5_F, d, a, b, c, m[1], 12, 0xe8c7b756);
    MD5_STEP(MD5_F, c, d, a, b, m[2], 17, 0x242070db);
    MD5_STEP(MD5_F, b, c, d, a, m[3], 22, 0xc1bdceee);
    MD5_STEP(MD5_F, a, b, c, d, m[4], 7, 0xf57c0faf);
    MD5_STEP(MD5_F, d, a, b, c, m[5], 12, 0x4787c62a);
    MD5_STEP(MD5_F, c, d, a, b, m[6], 17, 0xa8304613);
    MD5_STEP(MD5_F, b, c, d, a, m[7], 22, 0xfd469501);
    MD5_STEP(MD5_F, a, b, c, d, m[8], 7, 0x698098d8);
    MD5_STEP(MD5_F, d, a, b, c, m[9], 12, 0x8b44f7af);
    MD5_STEP(MD5_F, c, d, a, b, m[10], 17, 0xffff5bb1);
    MD5_STEP(MD5_F, b, c, d, a, m[11], 22, 0x895cd7be);
    MD5_STEP(MD5_F, a, b, c, d, m[12], 7, 0x6b901122);
    MD5_STEP(MD5_F, d, a, b, c, m[13], 12, 0xfd987193);
    MD5_STEP(MD5_F, c, d, a, b, m[14], 17, 0xa679438e);
    MD5_STEP(MD5_F, b, c, d, a, m[15], 22, 0x49b40821);
    MD5_STEP(MD5_G, a, b, c, d, m[1], 5, 0xf61e2562);
    MD5_STEP(MD5_G, d, a, b, c, m[6], 9, 0xc040b340);
    MD5_STEP(MD5_G, c, d, a, b, m[11], 14, 0x265e5a51);
    MD5_STEP(MD5_G, b, c, d, a, m[0], 20, 0xe9b6c7aa);
    MD5_STEP(MD5_G, a, b, c, d, m[5], 5, 0xd62f105d);
    MD5_STEP(MD5_G, d, a, b, c, m[10], 9, 0x02441453);
    MD5_STEP(MD5_G, c, d, a, b, m[15], 14, 0xd8a1e681);
    MD5_STEP(MD5_G, b, c, d, a, m[4], 20, 0xe7d3fbc8);
    MD5_STEP(MD5_G, a, b, c, d, m[9], 5, 0x21e1cde6);
    MD5_STEP(MD5_G, d, a, b, c, m[14], 9, 0xc33707d6);
    MD5_STEP(MD5_G, c, d, a, b, m[3], 14, 0xf4d50d87);
    MD5_STEP(MD5_G, b, c, d, a, m[8], 20, 0x455a14ed);
    MD5_STEP(MD5_G, a, b, c, d, m[13], 5, 0xa9e3e905);
    MD5_STEP(MD5_G, d, a, b, c, m[2], 9, 0xfcefa3f8);
    MD5_STEP(MD5_G, c, d, a, b, m[7], 14, 0x676f02d9);
    MD5_STEP(MD5_G, b, c, d, a, m[12], 20, 0x8d2a4c8a);
    MD5_STEP(MD5_H, a, b, c, d, m[5], 4, 0xfffa3942);
    MD5_STEP(MD5_H, d, a, b, c, m[8], 11, 0x8771f681);
    MD5_STEP(MD5_H, c, d, a, b, m[11], 16, 0x6d9d6122);
    MD5_STEP(MD5_H, b, c, d, a, m[14], 23, 0xfde5380c);
    MD5_STEP(MD5_H, a, b, c, d, m[1], 4, 0xa4beea44);
    MD5_STEP(MD5_H, d, a, b, c, m[4], 11, 0x4bdecfa9);
    MD5_STEP(MD5_H, c, d, a, b, m[7], 16, 0xf6bb4b60);
    MD5_STEP(MD5_H, b, c, d, a, m[10], 23, 0xbebfbc70);
    MD5_STEP(MD5_H, a, b, c, d, m[13], 4, 0x289b7ec6);
    MD5_STEP(MD5_H, d, a, b, c, m[0], 11, 0xeaa127fa);
    MD5_STEP(MD5_H, c, d, a, b, m[3], 16, 0xd4ef3085);
    MD5_STEP(MD5_H, b, c, d, a, m[6], 23, 0x04881d05);
    MD5_STEP(MD5_H, a, b, c, d, m[9], 4, 0xd9d4d039);
    MD5_STEP(MD5_H, d, a, b, c, m[12], 11, 0xe6db99e5);
    MD5_STEP(MD5_H, c, d, a, b, m[15], 16, 0x1fa27cf8);
    MD5_STEP(MD5_H, b, c, d, a, m[2], 23, 0xc4ac5665);
    MD5_STEP(MD5_I, a, b, c, d, m[0], 6, 0xf4292244);
    MD5_STEP(MD5_I, d, a, b, c, m[7], 10, 0x432aff97);
    MD5_STEP(MD5_I, c, d, a, b, m[14], 15, 0xab9423a7);
    MD5_STEP(MD5_I, b, c, d, a, m[5], 21, 0xfc93a039);
    MD5_STEP(MD5_I, a, b, c, d, m[12], 6, 0x655b59c3);
    MD5_STEP(MD5_I, d, a, b, c, m[3], 10, 0x8f0ccc92);
    MD5_STEP(MD5_I, c, d, a, b, m[10], 15, 0xffeff47d);
    MD5_STEP(MD5_I, b, c, d, a, m[1], 21, 0x85845dd1);
    MD5_STEP(MD5_I, a, b, c, d, m[8], 6, 0x6fa87e4f);
    MD5_STEP(MD5_I, d, a, b, c, m[15], 10, 0xfe2ce6e0);
    MD5_STEP(MD5_I, c, d, a, b, m[6], 15, 0xa3014314);
    MD5_STEP(MD5_I, b, c, d, a, m[13], 21, 0x4e0811a1);
    MD5_STEP(MD5_I, a, b, c, d, m[4], 6, 0xf7537e82);
    MD5_STEP(MD5_I, d, a, b, c, m[11], 10, 0xbd3af235);
    MD5_STEP(MD5_I, c, d, a, b, m[2], 15, 0x2ad7d2bb);
    MD5_STEP(MD5_I, b, c, d, a, m[9], 21, 0xeb86d391);
    h->md5[0] += a;
    h->md5[1] += b;
    h->md5[2] += c;
    h->md5[3] += d;
}

static void sha1_rounds(uint32_t w[80], uint32_t *a0, uint32_t *b0, uint32_t *c0, uint32_t *d0, uint32_t *e0, int from,
                        int to, uint32_t k, int maj)
{
    uint32_t a = *a0;
    uint32_t b = *b0;
    uint32_t c = *c0;
    uint32_t d = *d0;
    uint32_t e = *e0;
    int i;
    for (i = from; i < to; i++) {
        uint32_t f = maj ? ((b & c) | (b & d) | (c & d)) : (from < 20 ? ((b & c) | (~b & d)) : (b ^ c ^ d));
        uint32_t t;
        if (i >= 16)
            w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        t = rotl(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = rotl(b, 30);
        b = a;
        a = t;
    }
    *a0 = a;
    *b0 = b;
    *c0 = c;
    *d0 = d;
    *e0 = e;
}

static void sha1_block(fm_hash *h, const uint8_t block[64])
{
    uint32_t w[80];
    uint32_t a = h->sha1[0];
    uint32_t b = h->sha1[1];
    uint32_t c = h->sha1[2];
    uint32_t d = h->sha1[3];
    uint32_t e = h->sha1[4];
    int i;
    for (i = 0; i < 16; i++)
        w[i] = load_be32(block + i * 4);
    sha1_rounds(w, &a, &b, &c, &d, &e, 0, 20, 0x5a827999u, 0);
    sha1_rounds(w, &a, &b, &c, &d, &e, 20, 40, 0x6ed9eba1u, 0);
    sha1_rounds(w, &a, &b, &c, &d, &e, 40, 60, 0x8f1bbcdcu, 1);
    sha1_rounds(w, &a, &b, &c, &d, &e, 60, 80, 0xca62c1d6u, 0);
    h->sha1[0] += a;
    h->sha1[1] += b;
    h->sha1[2] += c;
    h->sha1[3] += d;
    h->sha1[4] += e;
}

static void hash_block(fm_hash *h, const uint8_t block[64])
{
    md5_block(h, block);
    sha1_block(h, block);
}

void fm_hash_update(fm_hash *h, const void *data, size_t n)
{
    const uint8_t *p = data;
    h->nbytes += n;
    if (h->nblock) {
        unsigned space = 64u - h->nblock;
        unsigned take = n < space ? (unsigned)n : space;
        memcpy(h->block + h->nblock, p, take);
        h->nblock += take;
        p += take;
        n -= take;
        if (h->nblock == 64) {
            hash_block(h, h->block);
            h->nblock = 0;
        }
    }
    while (n >= 64) {
        hash_block(h, p);
        p += 64;
        n -= 64;
    }
    if (n) {
        memcpy(h->block, p, n);
        h->nblock = (unsigned)n;
    }
}

static void put_hex(char *out, const uint8_t *raw, int n)
{
    static const char *hexd = "0123456789abcdef";
    int i;
    for (i = 0; i < n; i++) {
        out[i * 2] = hexd[raw[i] >> 4];
        out[i * 2 + 1] = hexd[raw[i] & 0x0f];
    }
    out[n * 2] = '\0';
}

void fm_hash_hex(const fm_hash *in, char md5[33], char sha1[41])
{
    fm_hash h = *in;
    uint8_t tail[128];
    uint64_t bits = h.nbytes * 8u;
    unsigned n = h.nblock;
    int i;
    uint8_t raw[20];

    memset(tail, 0, sizeof tail);
    memcpy(tail, h.block, n);
    tail[n] = 0x80;
    if (n >= 56) {
        md5_block(&h, tail);
        memset(tail, 0, 64);
    }
    for (i = 0; i < 8; i++)
        tail[56 + i] = (uint8_t)(bits >> (8 * i));
    md5_block(&h, tail);
    for (i = 0; i < 4; i++) {
        raw[i * 4] = (uint8_t)h.md5[i];
        raw[i * 4 + 1] = (uint8_t)(h.md5[i] >> 8);
        raw[i * 4 + 2] = (uint8_t)(h.md5[i] >> 16);
        raw[i * 4 + 3] = (uint8_t)(h.md5[i] >> 24);
    }
    put_hex(md5, raw, 16);

    h = *in;
    memset(tail, 0, sizeof tail);
    memcpy(tail, h.block, n);
    tail[n] = 0x80;
    if (n >= 56) {
        sha1_block(&h, tail);
        memset(tail, 0, 64);
    }
    for (i = 0; i < 8; i++)
        tail[63 - i] = (uint8_t)(bits >> (8 * i));
    sha1_block(&h, tail);
    for (i = 0; i < 5; i++) {
        raw[i * 4] = (uint8_t)(h.sha1[i] >> 24);
        raw[i * 4 + 1] = (uint8_t)(h.sha1[i] >> 16);
        raw[i * 4 + 2] = (uint8_t)(h.sha1[i] >> 8);
        raw[i * 4 + 3] = (uint8_t)h.sha1[i];
    }
    put_hex(sha1, raw, 20);
}

void fm_sha1(const void *data, size_t n, uint8_t out[20])
{
    fm_hash h;
    char hex[41];
    char md5[33];
    int i;
    fm_hash_init(&h);
    fm_hash_update(&h, data, n);
    fm_hash_hex(&h, md5, hex);
    for (i = 0; i < 20; i++) {
        unsigned v = 0;
        sscanf(hex + i * 2, "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

int fm_parse_hash_size(const char *text, uint64_t *out)
{
    const char *s = text;
    uint64_t v = 0;
    uint64_t mul = 1;
    int digits = 0;
    if (!text || !out)
        return -1;
    if (*s < '0' || *s > '9')
        return -1;
    while (*s >= '0' && *s <= '9') {
        unsigned d = (unsigned)(*s - '0');
        if (v > (UINT64_MAX - d) / 10u)
            return -1;
        v = v * 10u + d;
        digits++;
        s++;
    }
    if (!digits)
        return -1;
    if (*s == 'k' || *s == 'K') {
        mul = 1024ull;
        s++;
        if (*s == 'i' || *s == 'I')
            s++;
        if (*s == 'b' || *s == 'B')
            s++;
    } else if (*s == 'm' || *s == 'M') {
        mul = 1024ull * 1024ull;
        s++;
        if (*s == 'i' || *s == 'I')
            s++;
        if (*s == 'b' || *s == 'B')
            s++;
    } else if (*s == 'g' || *s == 'G') {
        mul = 1024ull * 1024ull * 1024ull;
        s++;
        if (*s == 'i' || *s == 'I')
            s++;
        if (*s == 'b' || *s == 'B')
            s++;
    } else if (*s != '\0') {
        return -1;
    }
    if (*s != '\0')
        return -1;
    if (mul != 1 && v > UINT64_MAX / mul)
        return -1;
    *out = v * mul;
    return 0;
}
