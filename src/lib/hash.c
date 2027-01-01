#include "hash.h"

#include "util.h"

#include <stdlib.h>
#include <string.h>

static uint32_t rol32(uint32_t v, int n)
{
    return (v << n) | (v >> (32 - n));
}

static uint32_t ror32(uint32_t v, int n)
{
    return (v >> n) | (v << (32 - n));
}

static uint32_t load_be32(const unsigned char *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void store_be32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)(v >> 24);
    p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);
    p[3] = (unsigned char)v;
}

/* ---- SHA-1, FIPS 180-4 ---- */

static void sha1_block(fv_sha1 *c, const unsigned char *p)
{
    uint32_t w[80];
    uint32_t a = c->h[0], b = c->h[1], d = c->h[3], e = c->h[4];
    uint32_t cc = c->h[2];
    int i;

    for (i = 0; i < 16; i++)
        w[i] = load_be32(p + i * 4);
    for (i = 16; i < 80; i++)
        w[i] = rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    for (i = 0; i < 80; i++) {
        uint32_t f, k, t;
        if (i < 20) {
            f = (b & cc) | (~b & d);
            k = 0x5A827999u;
        } else if (i < 40) {
            f = b ^ cc ^ d;
            k = 0x6ED9EBA1u;
        } else if (i < 60) {
            f = (b & cc) | (b & d) | (cc & d);
            k = 0x8F1BBCDCu;
        } else {
            f = b ^ cc ^ d;
            k = 0xCA62C1D6u;
        }
        t = rol32(a, 5) + f + e + k + w[i];
        e = d;
        d = cc;
        cc = rol32(b, 30);
        b = a;
        a = t;
    }
    c->h[0] += a;
    c->h[1] += b;
    c->h[2] += cc;
    c->h[3] += d;
    c->h[4] += e;
}

void fv_sha1_init(fv_sha1 *c)
{
    c->h[0] = 0x67452301u;
    c->h[1] = 0xEFCDAB89u;
    c->h[2] = 0x98BADCFEu;
    c->h[3] = 0x10325476u;
    c->h[4] = 0xC3D2E1F0u;
    c->len = 0;
    c->used = 0;
}

void fv_sha1_update(fv_sha1 *c, const unsigned char *data, size_t n)
{
    c->len += n;
    while (n) {
        size_t take = 64 - c->used;
        if (take > n)
            take = n;
        memcpy(c->block + c->used, data, take);
        c->used += take;
        data += take;
        n -= take;
        if (c->used == 64) {
            sha1_block(c, c->block);
            c->used = 0;
        }
    }
}

void fv_sha1_final(fv_sha1 *c, unsigned char out[20])
{
    uint64_t bits = c->len * 8;
    unsigned char pad[72];
    size_t padlen = c->used < 56 ? 56 - c->used : 120 - c->used;
    int i;

    memset(pad, 0, sizeof pad);
    pad[0] = 0x80;
    for (i = 0; i < 8; i++)
        pad[padlen + (size_t)i] = (unsigned char)(bits >> (56 - 8 * i));
    fv_sha1_update(c, pad, padlen + 8);
    for (i = 0; i < 5; i++)
        store_be32(out + i * 4, c->h[i]);
}

/* ---- SHA-256, FIPS 180-4 ---- */

static const uint32_t K256[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

static void sha256_block(fv_sha256 *c, const unsigned char *p)
{
    uint32_t w[64];
    uint32_t s[8];
    int i;

    for (i = 0; i < 16; i++)
        w[i] = load_be32(p + i * 4);
    for (i = 16; i < 64; i++) {
        uint32_t s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    memcpy(s, c->h, sizeof s);
    for (i = 0; i < 64; i++) {
        uint32_t e1 = ror32(s[4], 6) ^ ror32(s[4], 11) ^ ror32(s[4], 25);
        uint32_t ch = (s[4] & s[5]) ^ (~s[4] & s[6]);
        uint32_t t1 = s[7] + e1 + ch + K256[i] + w[i];
        uint32_t e0 = ror32(s[0], 2) ^ ror32(s[0], 13) ^ ror32(s[0], 22);
        uint32_t maj = (s[0] & s[1]) ^ (s[0] & s[2]) ^ (s[1] & s[2]);
        uint32_t t2 = e0 + maj;
        s[7] = s[6];
        s[6] = s[5];
        s[5] = s[4];
        s[4] = s[3] + t1;
        s[3] = s[2];
        s[2] = s[1];
        s[1] = s[0];
        s[0] = t1 + t2;
    }
    for (i = 0; i < 8; i++)
        c->h[i] += s[i];
}

void fv_sha256_init(fv_sha256 *c)
{
    static const uint32_t init[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                                     0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
    memcpy(c->h, init, sizeof init);
    c->len = 0;
    c->used = 0;
}

void fv_sha256_update(fv_sha256 *c, const unsigned char *data, size_t n)
{
    c->len += n;
    while (n) {
        size_t take = 64 - c->used;
        if (take > n)
            take = n;
        memcpy(c->block + c->used, data, take);
        c->used += take;
        data += take;
        n -= take;
        if (c->used == 64) {
            sha256_block(c, c->block);
            c->used = 0;
        }
    }
}

void fv_sha256_final(fv_sha256 *c, unsigned char out[32])
{
    uint64_t bits = c->len * 8;
    unsigned char pad[72];
    size_t padlen = c->used < 56 ? 56 - c->used : 120 - c->used;
    int i;

    memset(pad, 0, sizeof pad);
    pad[0] = 0x80;
    for (i = 0; i < 8; i++)
        pad[padlen + (size_t)i] = (unsigned char)(bits >> (56 - 8 * i));
    fv_sha256_update(c, pad, padlen + 8);
    for (i = 0; i < 8; i++)
        store_be32(out + i * 4, c->h[i]);
}

void fv_sha256_once(const unsigned char *data, size_t n, unsigned char out[32])
{
    fv_sha256 c;

    fv_sha256_init(&c);
    fv_sha256_update(&c, data, n);
    fv_sha256_final(&c, out);
}

/* ---- Keccak-256: Keccak-f[1600], rate 136, padding byte 0x01 ---- */

static uint64_t rol64(uint64_t v, int n)
{
    return n ? (v << n) | (v >> (64 - n)) : v;
}

static void keccak_f(uint64_t a[25])
{
    static const uint64_t rc[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
        0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
        0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
        0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
        0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
    };
    static const int rot[25] = {0,  1,  62, 28, 27, 36, 44, 6,  55, 20, 3,  10, 43,
                                25, 39, 41, 45, 15, 21, 8,  18, 2,  61, 56, 14};
    int round;

    for (round = 0; round < 24; round++) {
        uint64_t c[5];
        uint64_t b[25];
        int x, y;

        for (x = 0; x < 5; x++)
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        for (x = 0; x < 5; x++) {
            uint64_t d = c[(x + 4) % 5] ^ rol64(c[(x + 1) % 5], 1);
            for (y = 0; y < 25; y += 5)
                a[y + x] ^= d;
        }
        for (x = 0; x < 5; x++) {
            for (y = 0; y < 5; y++)
                b[y + 5 * ((2 * x + 3 * y) % 5)] = rol64(a[x + 5 * y], rot[x + 5 * y]);
        }
        for (x = 0; x < 5; x++) {
            for (y = 0; y < 5; y++)
                a[x + 5 * y] = b[x + 5 * y] ^ (~b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
        }
        a[0] ^= rc[round];
    }
}

void fv_keccak256(const unsigned char *data, size_t n, unsigned char out[32])
{
    uint64_t a[25];
    unsigned char block[136];
    size_t i;

    memset(a, 0, sizeof a);
    while (n >= 136) {
        for (i = 0; i < 17; i++) {
            uint64_t v = 0;
            int k;
            for (k = 7; k >= 0; k--)
                v = (v << 8) | data[i * 8 + (size_t)k];
            a[i] ^= v;
        }
        keccak_f(a);
        data += 136;
        n -= 136;
    }
    memset(block, 0, sizeof block);
    if (n)
        memcpy(block, data, n);
    block[n] ^= 0x01;
    block[135] ^= 0x80;
    for (i = 0; i < 17; i++) {
        uint64_t v = 0;
        int k;
        for (k = 7; k >= 0; k--)
            v = (v << 8) | block[i * 8 + (size_t)k];
        a[i] ^= v;
    }
    keccak_f(a);
    for (i = 0; i < 32; i++)
        out[i] = (unsigned char)(a[i / 8] >> (8 * (i % 8)));
}

/* ---- MD5, RFC 1321 ---- */

static uint32_t load_le32(const unsigned char *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void store_le32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)v;
    p[1] = (unsigned char)(v >> 8);
    p[2] = (unsigned char)(v >> 16);
    p[3] = (unsigned char)(v >> 24);
}

static void md5_block(uint32_t h[4], const unsigned char *p)
{
    static const uint32_t k[64] = {
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391};
    static const unsigned s[64] = {7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
                                   5, 9,  14, 20, 5, 9,  14, 20, 5, 9,  14, 20, 5, 9,  14, 20,
                                   4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
                                   6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21};
    uint32_t w[16];
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
    int i;

    for (i = 0; i < 16; i++)
        w[i] = load_le32(p + i * 4);
    for (i = 0; i < 64; i++) {
        uint32_t f, g, tmp;
        if (i < 16) {
            f = (b & c) | (~b & d);
            g = (uint32_t)i;
        } else if (i < 32) {
            f = (d & b) | (~d & c);
            g = (5u * (uint32_t)i + 1u) % 16u;
        } else if (i < 48) {
            f = b ^ c ^ d;
            g = (3u * (uint32_t)i + 5u) % 16u;
        } else {
            f = c ^ (b | ~d);
            g = (7u * (uint32_t)i) % 16u;
        }
        tmp = d;
        d = c;
        c = b;
        b = b + rol32(a + f + k[i] + w[g], (int)s[i]);
        a = tmp;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
}

/* ---- MD4, RFC 1320. eDonkey hashes use it. ---- */

static void md4_block(uint32_t h[4], const unsigned char *p)
{
    static const unsigned r1[16] = {3, 7, 11, 19, 3, 7, 11, 19, 3, 7, 11, 19, 3, 7, 11, 19};
    static const unsigned r2[16] = {3, 5, 9, 13, 3, 5, 9, 13, 3, 5, 9, 13, 3, 5, 9, 13};
    static const unsigned r3[16] = {3, 9, 11, 15, 3, 9, 11, 15, 3, 9, 11, 15, 3, 9, 11, 15};
    static const unsigned i2[16] = {0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15};
    static const unsigned i3[16] = {0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15};
    uint32_t w[16];
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
    int i;

    for (i = 0; i < 16; i++)
        w[i] = load_le32(p + i * 4);
    for (i = 0; i < 16; i++) {
        uint32_t f = (b & c) | (~b & d);
        uint32_t t = a + f + w[i];
        a = d;
        d = c;
        c = b;
        b = rol32(t, (int)r1[i]);
    }
    for (i = 0; i < 16; i++) {
        uint32_t f = (b & c) | (b & d) | (c & d);
        uint32_t t = a + f + w[i2[i]] + 0x5a827999u;
        a = d;
        d = c;
        c = b;
        b = rol32(t, (int)r2[i]);
    }
    for (i = 0; i < 16; i++) {
        uint32_t f = b ^ c ^ d;
        uint32_t t = a + f + w[i3[i]] + 0x6ed9eba1u;
        a = d;
        d = c;
        c = b;
        b = rol32(t, (int)r3[i]);
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
}

void fv_md4_once(const unsigned char *data, size_t n, unsigned char out[16])
{
    uint32_t h[4] = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476};
    unsigned char block[64];
    size_t i;
    uint64_t bits = (uint64_t)n * 8u;

    while (n >= 64) {
        md4_block(h, data);
        data += 64;
        n -= 64;
    }
    memset(block, 0, sizeof block);
    if (n)
        memcpy(block, data, n);
    block[n] = 0x80;
    if (n >= 56) {
        md4_block(h, block);
        memset(block, 0, sizeof block);
    }
    for (i = 0; i < 8; i++)
        block[56 + i] = (unsigned char)(bits >> (8 * i));
    md4_block(h, block);
    for (i = 0; i < 4; i++)
        store_le32(out + i * 4, h[i]);
}

int fv_edonkey_file(const char *path, unsigned char out[16])
{
    size_t len = 0;
    const unsigned char *data = NULL;
    const size_t chunk = 9728000u;
    unsigned char *hashes = NULL;
    size_t nchunk;
    size_t i;

    if (!path)
        return -1;
    data = fv_map(path, &len);
    if (!data && len)
        return -1;
    if (len <= chunk) {
        fv_md4_once(data ? data : (const unsigned char *)"", len, out);
        if (data)
            fv_unmap(data, len);
        return 0;
    }
    nchunk = (len + chunk - 1) / chunk;
    if (len % chunk == 0)
        nchunk++;
    hashes = malloc(nchunk * 16);
    if (!hashes) {
        fv_unmap(data, len);
        return -1;
    }
    for (i = 0; i < nchunk; i++) {
        size_t off = i * chunk;
        size_t n = 0;
        if (off < len) {
            n = len - off;
            if (n > chunk)
                n = chunk;
        }
        fv_md4_once(off < len ? data + off : (const unsigned char *)"", n, hashes + i * 16);
    }
    fv_md4_once(hashes, nchunk * 16, out);
    free(hashes);
    fv_unmap(data, len);
    return 0;
}

void fv_md5_once(const unsigned char *data, size_t n, unsigned char out[16])
{
    uint32_t h[4] = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476};
    unsigned char block[64];
    size_t i;
    uint64_t bits = (uint64_t)n * 8u;

    while (n >= 64) {
        md5_block(h, data);
        data += 64;
        n -= 64;
    }
    memset(block, 0, sizeof block);
    if (n)
        memcpy(block, data, n);
    block[n] = 0x80;
    if (n >= 56) {
        md5_block(h, block);
        memset(block, 0, sizeof block);
    }
    for (i = 0; i < 8; i++)
        block[56 + i] = (unsigned char)(bits >> (8 * i));
    md5_block(h, block);
    for (i = 0; i < 4; i++)
        store_le32(out + i * 4, h[i]);
}

/* ---- SHA-512, FIPS 180-4 ---- */

static uint64_t ror64(uint64_t v, int n)
{
    return (v >> n) | (v << (64 - n));
}

static uint64_t load_be64(const unsigned char *p)
{
    return ((uint64_t)load_be32(p) << 32) | load_be32(p + 4);
}

static void store_be64(unsigned char *p, uint64_t v)
{
    store_be32(p, (uint32_t)(v >> 32));
    store_be32(p + 4, (uint32_t)v);
}

static const uint64_t K512[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL, 0x3956c25bf348b538ULL,
    0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL, 0xd807aa98a3030242ULL, 0x12835b0145706fbeULL,
    0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL, 0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL,
    0xc19bf174cf692694ULL, 0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL, 0x983e5152ee66dfabULL,
    0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL, 0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL,
    0x06ca6351e003826fULL, 0x142929670a0e6e70ULL, 0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL,
    0x53380d139d95b3dfULL, 0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL, 0xd192e819d6ef5218ULL,
    0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL, 0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL,
    0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL, 0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL,
    0x682e6ff3d6b2b8a3ULL, 0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL, 0xca273eceea26619cULL,
    0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL, 0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL,
    0x113f9804bef90daeULL, 0x1b710b35131c471bULL, 0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL,
    0x431d67c49c100d4cULL, 0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL};

static void sha512_block(fv_sha512 *c, const unsigned char *p)
{
    uint64_t w[80];
    uint64_t a, b, d, e, f, g, h, cc;
    int i;

    for (i = 0; i < 16; i++)
        w[i] = load_be64(p + i * 8);
    for (i = 16; i < 80; i++) {
        uint64_t s0 = ror64(w[i - 15], 1) ^ ror64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        uint64_t s1 = ror64(w[i - 2], 19) ^ ror64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = c->h[0];
    b = c->h[1];
    cc = c->h[2];
    d = c->h[3];
    e = c->h[4];
    f = c->h[5];
    g = c->h[6];
    h = c->h[7];
    for (i = 0; i < 80; i++) {
        uint64_t S1 = ror64(e, 14) ^ ror64(e, 18) ^ ror64(e, 41);
        uint64_t ch = (e & f) ^ (~e & g);
        uint64_t t1 = h + S1 + ch + K512[i] + w[i];
        uint64_t S0 = ror64(a, 28) ^ ror64(a, 34) ^ ror64(a, 39);
        uint64_t maj = (a & b) ^ (a & cc) ^ (b & cc);
        uint64_t t2 = S0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = cc;
        cc = b;
        b = a;
        a = t1 + t2;
    }
    c->h[0] += a;
    c->h[1] += b;
    c->h[2] += cc;
    c->h[3] += d;
    c->h[4] += e;
    c->h[5] += f;
    c->h[6] += g;
    c->h[7] += h;
}

void fv_sha512_init(fv_sha512 *c)
{
    c->h[0] = 0x6a09e667f3bcc908ULL;
    c->h[1] = 0xbb67ae8584caa73bULL;
    c->h[2] = 0x3c6ef372fe94f82bULL;
    c->h[3] = 0xa54ff53a5f1d36f1ULL;
    c->h[4] = 0x510e527fade682d1ULL;
    c->h[5] = 0x9b05688c2b3e6c1fULL;
    c->h[6] = 0x1f83d9abfb41bd6bULL;
    c->h[7] = 0x5be0cd19137e2179ULL;
    c->len = 0;
    c->used = 0;
}

void fv_sha512_update(fv_sha512 *c, const unsigned char *data, size_t n)
{
    c->len += n;
    while (n) {
        size_t take = 128 - c->used;
        if (take > n)
            take = n;
        memcpy(c->block + c->used, data, take);
        c->used += take;
        data += take;
        n -= take;
        if (c->used == 128) {
            sha512_block(c, c->block);
            c->used = 0;
        }
    }
}

void fv_sha512_final(fv_sha512 *c, unsigned char out[64])
{
    uint64_t bits = c->len * 8;
    unsigned char pad[144];
    size_t padlen = c->used < 112 ? 112 - c->used : 240 - c->used;
    int i;

    memset(pad, 0, sizeof pad);
    pad[0] = 0x80;
    for (i = 0; i < 8; i++)
        pad[padlen + 8 + (size_t)i] = (unsigned char)(bits >> (56 - 8 * i));
    fv_sha512_update(c, pad, padlen + 16);
    for (i = 0; i < 8; i++)
        store_be64(out + i * 8, c->h[i]);
}

void fv_sha512_once(const unsigned char *data, size_t n, unsigned char out[64])
{
    fv_sha512 c;

    fv_sha512_init(&c);
    fv_sha512_update(&c, data, n);
    fv_sha512_final(&c, out);
}

void fv_hex(const unsigned char *data, size_t n, char *out)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < n; i++) {
        out[i * 2] = digits[data[i] >> 4];
        out[i * 2 + 1] = digits[data[i] & 15];
    }
    out[n * 2] = '\0';
}
