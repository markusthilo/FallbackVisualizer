#ifndef FV_ZIP_H
#define FV_ZIP_H

#include <stddef.h>
#include <stdint.h>

/* The central directory of a ZIP archive, and the content of single members. */
typedef struct fv_zip_entry {
    char *name;
    uint64_t size;       /* uncompressed */
    uint64_t packed;     /* compressed */
    uint64_t offset;     /* of the local header */
    unsigned method;     /* 0 stored, 8 deflate, 99 AES */
    unsigned flags;
    long long mtime;     /* the DOS time read as UTC */
    int has_mtime;
    int encrypted;
    int directory;
} fv_zip_entry;

typedef struct fv_zip {
    const unsigned char *data;
    size_t len;
    fv_zip_entry *entries;
    size_t count;
    char *comment;
} fv_zip;

int fv_zip_is(const unsigned char *data, size_t len);
fv_zip *fv_zip_open(const unsigned char *data, size_t len);
void fv_zip_close(fv_zip *zip);
/* Index of the member with this exact name, or -1. */
int fv_zip_find(const fv_zip *zip, const char *name);
/* The content of one member in a fresh allocation ending in a NUL, or NULL. Members above limit are refused. */
unsigned char *fv_zip_read(const fv_zip *zip, size_t index, size_t limit, size_t *len);

/* Inflate a deflate stream, raw or with the zlib header. At most limit bytes are produced. */
unsigned char *fv_inflate(const unsigned char *data, size_t len, int raw, size_t limit, size_t *out_len);

#endif
