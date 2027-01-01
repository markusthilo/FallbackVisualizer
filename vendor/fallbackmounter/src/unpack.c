#include "internal.h"

#include <bzlib.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <lz4frame.h>
#include <lzma.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>
#include <zstd.h>
#include "unarr.h"

static int copy_stream_write(int fd, const void *buf, size_t n, char *err, size_t errlen)
{
    const uint8_t *p = buf;
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, p + off, n - off);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            snprintf(err, errlen, "cannot write decompressed image");
            return -1;
        }
        off += (size_t)w;
    }
    return 0;
}

int fm_decompress_file(const char *format, const char *src, const char *dest, char *err, size_t errlen)
{
    int in = open(src, O_RDONLY | O_CLOEXEC);
    int out;
    uint8_t *ibuf, *obuf;
    if (in < 0) {
        snprintf(err, errlen, "cannot read %s", src);
        return -1;
    }
    out = open(dest, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (out < 0) {
        close(in);
        snprintf(err, errlen, "cannot write %s: %s", dest, strerror(errno));
        return -1;
    }
    ibuf = malloc(1024 * 1024);
    obuf = malloc(1024 * 1024);
    if (!ibuf || !obuf) {
        free(ibuf);
        free(obuf);
        close(in);
        close(out);
        unlink(dest);
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    if (strcmp(format, "gz") == 0) {
        gzFile gz;
        int n;
        close(in);
        gz = gzopen(src, "rb");
        if (!gz) {
            free(ibuf);
            free(obuf);
            close(out);
            unlink(dest);
            snprintf(err, errlen, "cannot read gzip %s", src);
            return -1;
        }
        while ((n = gzread(gz, obuf, 1024 * 1024)) > 0) {
            if (copy_stream_write(out, obuf, (size_t)n, err, errlen) != 0) {
                gzclose(gz);
                free(ibuf);
                free(obuf);
                close(out);
                unlink(dest);
                return -1;
            }
        }
        gzclose(gz);
    } else if (strcmp(format, "bz2") == 0) {
        FILE *fp = fdopen(in, "rb");
        BZFILE *bz;
        int bzerror = BZ_OK;
        if (!fp) {
            close(in);
            goto fail_mem;
        }
        bz = BZ2_bzReadOpen(&bzerror, fp, 0, 0, NULL, 0);
        while (bzerror == BZ_OK) {
            int n = BZ2_bzRead(&bzerror, bz, obuf, 1024 * 1024);
            if (n > 0 && copy_stream_write(out, obuf, (size_t)n, err, errlen) != 0) {
                BZ2_bzReadClose(&bzerror, bz);
                fclose(fp);
                goto fail_out;
            }
        }
        BZ2_bzReadClose(&bzerror, bz);
        fclose(fp);
        in = -1;
        if (bzerror != BZ_STREAM_END) {
            snprintf(err, errlen, "bzip2 data is not valid");
            goto fail_out;
        }
    } else if (strcmp(format, "xz") == 0) {
        lzma_stream strm = LZMA_STREAM_INIT;
        lzma_ret ret = lzma_stream_decoder(&strm, UINT64_MAX, 0);
        if (ret != LZMA_OK) {
            snprintf(err, errlen, "cannot start xz decoder");
            goto fail_mem;
        }
        for (;;) {
            ssize_t n = read(in, ibuf, 1024 * 1024);
            if (n < 0) {
                if (errno == EINTR)
                    continue;
                lzma_end(&strm);
                goto fail_mem;
            }
            strm.next_in = ibuf;
            strm.avail_in = (size_t)n;
            do {
                strm.next_out = obuf;
                strm.avail_out = 1024 * 1024;
                ret = lzma_code(&strm, n == 0 ? LZMA_FINISH : LZMA_RUN);
                if (copy_stream_write(out, obuf, 1024 * 1024 - strm.avail_out, err, errlen) != 0) {
                    lzma_end(&strm);
                    goto fail_out;
                }
            } while (strm.avail_out == 0);
            if (ret == LZMA_STREAM_END)
                break;
            if (ret != LZMA_OK) {
                lzma_end(&strm);
                snprintf(err, errlen, "xz data is not valid");
                goto fail_out;
            }
            if (n == 0)
                break;
        }
        lzma_end(&strm);
    } else if (strcmp(format, "zst") == 0) {
        ZSTD_DCtx *dctx = ZSTD_createDCtx();
        ZSTD_inBuffer zin;
        if (!dctx)
            goto fail_mem;
        for (;;) {
            ssize_t n = read(in, ibuf, 1024 * 1024);
            size_t rc;
            if (n < 0) {
                if (errno == EINTR)
                    continue;
                ZSTD_freeDCtx(dctx);
                goto fail_mem;
            }
            zin.src = ibuf;
            zin.size = (size_t)n;
            zin.pos = 0;
            do {
                ZSTD_outBuffer zout = {obuf, 1024 * 1024, 0};
                rc = ZSTD_decompressStream(dctx, &zout, &zin);
                if (ZSTD_isError(rc)) {
                    ZSTD_freeDCtx(dctx);
                    snprintf(err, errlen, "zstd data is not valid");
                    goto fail_out;
                }
                if (copy_stream_write(out, obuf, zout.pos, err, errlen) != 0) {
                    ZSTD_freeDCtx(dctx);
                    goto fail_out;
                }
            } while (zin.pos < zin.size);
            if (n == 0)
                break;
        }
        ZSTD_freeDCtx(dctx);
    } else if (strcmp(format, "lz4") == 0) {
        LZ4F_dctx *dctx = NULL;
        if (LZ4F_isError(LZ4F_createDecompressionContext(&dctx, LZ4F_VERSION)))
            goto fail_mem;
        for (;;) {
            ssize_t n = read(in, ibuf, 1024 * 1024);
            size_t ipos = 0;
            if (n < 0) {
                if (errno == EINTR)
                    continue;
                LZ4F_freeDecompressionContext(dctx);
                goto fail_mem;
            }
            if (n == 0)
                break;
            while (ipos < (size_t)n) {
                size_t srcn = (size_t)n - ipos;
                size_t dstn = 1024 * 1024;
                size_t rc = LZ4F_decompress(dctx, obuf, &dstn, ibuf + ipos, &srcn, NULL);
                if (LZ4F_isError(rc)) {
                    LZ4F_freeDecompressionContext(dctx);
                    snprintf(err, errlen, "lz4 data is not valid");
                    goto fail_out;
                }
                ipos += srcn;
                if (copy_stream_write(out, obuf, dstn, err, errlen) != 0) {
                    LZ4F_freeDecompressionContext(dctx);
                    goto fail_out;
                }
            }
        }
        LZ4F_freeDecompressionContext(dctx);
    } else {
        snprintf(err, errlen, "cannot decompress %s", format);
        goto fail_out;
    }
    free(ibuf);
    free(obuf);
    if (in >= 0)
        close(in);
    close(out);
    return 0;
fail_mem:
    snprintf(err, errlen, "cannot decompress %s", format);
fail_out:
    free(ibuf);
    free(obuf);
    if (in >= 0)
        close(in);
    close(out);
    unlink(dest);
    return -1;
}

static int safe_join(const char *dest, const char *name, char *out, size_t outlen)
{
    if (!name || !name[0] || name[0] == '/' || strstr(name, ".."))
        return -1;
    if (snprintf(out, outlen, "%s/%s", dest, name) >= (int)outlen)
        return -1;
    return 0;
}

static int write_file(const char *path, const uint8_t *data, size_t n)
{
    int fd;
    char parent[FM_PATH_MAX];
    char *slash;
    snprintf(parent, sizeof parent, "%s", path);
    slash = strrchr(parent, '/');
    if (slash && slash != parent) {
        *slash = '\0';
        fm_mkdir_p(parent, 0700);
    }
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0)
        return -1;
    if (n && write(fd, data, n) != (ssize_t)n) {
        close(fd);
        return -1;
    }
    close(fd);
    return 0;
}

static int extract_tar(const char *src, const char *dest, char *err, size_t errlen)
{
    int fd = open(src, O_RDONLY | O_CLOEXEC);
    uint8_t hdr[512];
    if (fd < 0) {
        snprintf(err, errlen, "cannot read tar");
        return -1;
    }
    for (;;) {
        char name[256];
        uint64_t size = 0;
        int i;
        ssize_t r = read(fd, hdr, 512);
        if (r == 0)
            break;
        if (r != 512) {
            close(fd);
            snprintf(err, errlen, "tar header is truncated");
            return -1;
        }
        if (hdr[0] == 0)
            break;
        memcpy(name, hdr, 100);
        name[100] = '\0';
        if (hdr[345]) {
            char prefix[156];
            memcpy(prefix, hdr + 345, 155);
            prefix[155] = '\0';
            if (prefix[0]) {
                char joined[256];
                snprintf(joined, sizeof joined, "%s/%s", prefix, name);
                snprintf(name, sizeof name, "%s", joined);
            }
        }
        for (i = 0; i < 11; i++) {
            if (hdr[124 + i] >= '0' && hdr[124 + i] <= '7')
                size = (size << 3) + (uint64_t)(hdr[124 + i] - '0');
        }
        if (hdr[156] == '5') {
            char path[FM_PATH_MAX];
            if (safe_join(dest, name, path, sizeof path) == 0)
                fm_mkdir_p(path, 0700);
        } else if (hdr[156] == '0' || hdr[156] == '\0') {
            char path[FM_PATH_MAX];
            uint8_t *data = malloc(size ? (size_t)size : 1);
            uint64_t got = 0;
            if (!data) {
                close(fd);
                snprintf(err, errlen, "out of memory");
                return -1;
            }
            while (got < size) {
                ssize_t n = read(fd, data + got, (size_t)(size - got));
                if (n <= 0)
                    break;
                got += (uint64_t)n;
            }
            if (safe_join(dest, name, path, sizeof path) == 0)
                write_file(path, data, (size_t)got);
            free(data);
            {
                uint64_t pad = (512 - (size % 512)) % 512;
                if (pad)
                    lseek(fd, (off_t)pad, SEEK_CUR);
            }
            continue;
        }
        {
            uint64_t skip = size + ((512 - (size % 512)) % 512);
            if (skip)
                lseek(fd, (off_t)skip, SEEK_CUR);
        }
    }
    close(fd);
    return 0;
}

static int inflate_raw(const uint8_t *in, size_t inlen, uint8_t **out, size_t *outlen)
{
    z_stream zs;
    size_t cap = inlen * 4 + 64;
    uint8_t *buf = malloc(cap);
    int rc;
    if (!buf)
        return -1;
    memset(&zs, 0, sizeof zs);
    zs.next_in = (Bytef *)in;
    zs.avail_in = (uInt)inlen;
    zs.next_out = buf;
    zs.avail_out = (uInt)cap;
    if (inflateInit2(&zs, -15) != Z_OK) {
        free(buf);
        return -1;
    }
    rc = inflate(&zs, Z_FINISH);
    if (rc != Z_STREAM_END) {
        inflateEnd(&zs);
        free(buf);
        return -1;
    }
    *out = buf;
    *outlen = zs.total_out;
    inflateEnd(&zs);
    return 0;
}

static int extract_zip(const char *src, const char *dest, char *err, size_t errlen)
{
    int fd = open(src, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        snprintf(err, errlen, "cannot read zip");
        return -1;
    }
    for (;;) {
        uint8_t loc[30];
        uint16_t method, namelen, extralen;
        uint32_t comp, uncomp;
        char name[512];
        uint8_t *cdata, *plain = NULL;
        size_t plainlen = 0;
        char path[FM_PATH_MAX];
        if (read(fd, loc, 30) != 30)
            break;
        if (fm_le32(loc) != 0x04034b50u)
            break;
        method = fm_le16(loc + 8);
        comp = fm_le32(loc + 18);
        uncomp = fm_le32(loc + 22);
        namelen = fm_le16(loc + 26);
        extralen = fm_le16(loc + 28);
        if (namelen >= sizeof name)
            namelen = sizeof name - 1;
        if (read(fd, name, namelen) != namelen)
            break;
        name[namelen] = '\0';
        lseek(fd, extralen, SEEK_CUR);
        cdata = malloc(comp ? comp : 1);
        if (!cdata) {
            close(fd);
            snprintf(err, errlen, "out of memory");
            return -1;
        }
        if (comp && read(fd, cdata, comp) != (ssize_t)comp) {
            free(cdata);
            break;
        }
        if (name[namelen - 1] == '/') {
            if (safe_join(dest, name, path, sizeof path) == 0)
                fm_mkdir_p(path, 0700);
            free(cdata);
            continue;
        }
        if (method == 0) {
            plain = cdata;
            plainlen = comp;
            cdata = NULL;
        } else if (method == 8) {
            if (inflate_raw(cdata, comp, &plain, &plainlen) != 0) {
                free(cdata);
                snprintf(err, errlen, "zip deflate stream is not valid");
                close(fd);
                return -1;
            }
        } else {
            free(cdata);
            snprintf(err, errlen, "zip compression method %u is not opened", method);
            close(fd);
            return -1;
        }
        (void)uncomp;
        if (safe_join(dest, name, path, sizeof path) == 0)
            write_file(path, plain, plainlen);
        free(cdata);
        free(plain);
    }
    close(fd);
    return 0;
}

static int extract_unarr(const char *src, const char *dest, int kind, char *err, size_t errlen)
{
    ar_stream *stream;
    ar_archive *ar = NULL;
    int nfiles = 0;

    stream = ar_open_file(src);
    if (!stream) {
        snprintf(err, errlen, "cannot read archive %s", src);
        return -1;
    }
    if (kind == 7)
        ar = ar_open_7z_archive(stream);
    else
        ar = ar_open_rar_archive(stream);
    if (!ar) {
        ar_close(stream);
        snprintf(err, errlen, kind == 7 ? "7z archive cannot be opened" : "rar archive cannot be opened");
        return -1;
    }
    while (ar_parse_entry(ar)) {
        const char *name = ar_entry_get_name(ar);
        size_t size = ar_entry_get_size(ar);
        char path[FM_PATH_MAX];
        uint8_t *buf;
        if (!name || !name[0])
            continue;
        if (name[strlen(name) - 1] == '/') {
            if (safe_join(dest, name, path, sizeof path) == 0)
                fm_mkdir_p(path, 0700);
            continue;
        }
        if (safe_join(dest, name, path, sizeof path) != 0)
            continue;
        buf = malloc(size ? size : 1);
        if (!buf) {
            ar_close_archive(ar);
            ar_close(stream);
            snprintf(err, errlen, "out of memory");
            return -1;
        }
        if (size && !ar_entry_uncompress(ar, buf, size)) {
            free(buf);
            ar_close_archive(ar);
            ar_close(stream);
            snprintf(err, errlen, "cannot extract %s", name);
            return -1;
        }
        write_file(path, buf, size);
        free(buf);
        nfiles++;
    }
    ar_close_archive(ar);
    ar_close(stream);
    if (nfiles == 0) {
        snprintf(err, errlen, "archive has no files");
        return -1;
    }
    return 0;
}

int fm_extract_archive(const char *format, const char *src, const char *dest, const char *pass, char *err,
                       size_t errlen)
{
    (void)pass;
    fm_mkdir_p(dest, 0700);
    if (format && strcmp(format, "tar") == 0)
        return extract_tar(src, dest, err, errlen);
    if (format && strcmp(format, "zip") == 0)
        return extract_zip(src, dest, err, errlen);
    if (format && strcmp(format, "7z") == 0)
        return extract_unarr(src, dest, 7, err, errlen);
    if (format && strcmp(format, "rar") == 0)
        return extract_unarr(src, dest, 1, err, errlen);
    /* try tar then zip */
    if (extract_tar(src, dest, err, errlen) == 0)
        return 0;
    return extract_zip(src, dest, err, errlen);
}
