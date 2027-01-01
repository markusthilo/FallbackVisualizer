#ifndef FV_HASH_H
#define FV_HASH_H

#include <stddef.h>
#include <stdint.h>

typedef struct fv_sha1 {
    uint32_t h[5];
    uint64_t len;
    unsigned char block[64];
    size_t used;
} fv_sha1;

typedef struct fv_sha256 {
    uint32_t h[8];
    uint64_t len;
    unsigned char block[64];
    size_t used;
} fv_sha256;

void fv_md5_once(const unsigned char *data, size_t n, unsigned char out[16]);
void fv_md4_once(const unsigned char *data, size_t n, unsigned char out[16]);
/* eDonkey/eMule hash: MD4 of 9728000-byte chunks, then MD4 of those hashes. */
int fv_edonkey_file(const char *path, unsigned char out[16]);

void fv_sha1_init(fv_sha1 *c);
void fv_sha1_update(fv_sha1 *c, const unsigned char *data, size_t n);
void fv_sha1_final(fv_sha1 *c, unsigned char out[20]);

void fv_sha256_init(fv_sha256 *c);
void fv_sha256_update(fv_sha256 *c, const unsigned char *data, size_t n);
void fv_sha256_final(fv_sha256 *c, unsigned char out[32]);
void fv_sha256_once(const unsigned char *data, size_t n, unsigned char out[32]);

typedef struct fv_sha512 {
    uint64_t h[8];
    uint64_t len;
    unsigned char block[128];
    size_t used;
} fv_sha512;

void fv_sha512_init(fv_sha512 *c);
void fv_sha512_update(fv_sha512 *c, const unsigned char *data, size_t n);
void fv_sha512_final(fv_sha512 *c, unsigned char out[64]);
void fv_sha512_once(const unsigned char *data, size_t n, unsigned char out[64]);

/* Keccak-256 as Ethereum and Monero use it, which is not NIST SHA3-256. */
void fv_keccak256(const unsigned char *data, size_t n, unsigned char out[32]);

void fv_hex(const unsigned char *data, size_t n, char *out);

#endif
