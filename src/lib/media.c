#include "fv.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned char *header(const fv_record *rec, size_t *n)
{
    return fv_read_content(rec, 512 * 1024, n);
}

static int be16(const unsigned char *p)
{
    return ((int)p[0] << 8) | p[1];
}

static unsigned be32(const unsigned char *p)
{
    return ((unsigned)p[0] << 24) | ((unsigned)p[1] << 16) | ((unsigned)p[2] << 8) | p[3];
}

int fv_is_jpeg(const fv_record *rec)
{
    return rec && rec->magic_len >= 3 && rec->magic[0] == 0xFF && rec->magic[1] == 0xD8 && rec->magic[2] == 0xFF;
}

int fv_is_png(const fv_record *rec)
{
    static const unsigned char sig[8] = {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A};
    return rec && rec->magic_len >= 8 && memcmp(rec->magic, sig, 8) == 0;
}

static int mpeg_frame_ok(const unsigned char *b, size_t n)
{
    int ver, layer, br, sr;

    if (n < 4 || b[0] != 0xFF || (b[1] & 0xE0) != 0xE0)
        return 0;
    ver = (b[1] >> 3) & 0x3;
    layer = (b[1] >> 1) & 0x3;
    if (ver == 1 || layer == 0)
        return 0;
    br = (b[2] >> 4) & 0xF;
    sr = (b[2] >> 2) & 0x3;
    if (br == 0 || br == 0xF || sr == 3)
        return 0;
    return 1;
}

static int id3_ok(const unsigned char *b, size_t n)
{
    if (n < 10 || memcmp(b, "ID3", 3) != 0)
        return 0;
    if (b[3] != 2 && b[3] != 3 && b[3] != 4)
        return 0;
    if (b[4] == 0xFF)
        return 0;
    if ((b[6] | b[7] | b[8] | b[9]) & 0x80)
        return 0;
    return 1;
}

int fv_is_mpeg_audio(const fv_record *rec)
{
    if (!rec || rec->magic_len < 4)
        return 0;
    if (id3_ok(rec->magic, rec->magic_len))
        return 1;
    return mpeg_frame_ok(rec->magic, rec->magic_len);
}

typedef int (*seg_cb)(int marker, const unsigned char *data, size_t len, void *user);

static void jpeg_segments(const unsigned char *buf, size_t n, seg_cb cb, void *user)
{
    size_t i = 2;

    if (n < 4 || buf[0] != 0xFF || buf[1] != 0xD8)
        return;
    while (i + 1 < n) {
        int marker;
        unsigned len;
        size_t have;
        int truncated = 0;

        if (buf[i] != 0xFF) {
            i++;
            continue;
        }
        while (i < n && buf[i] == 0xFF)
            i++;
        if (i >= n)
            return;
        marker = buf[i++];
        if (marker == 0xD9 || marker == 0xDA)
            return;
        if (marker == 0x01 || (marker >= 0xD0 && marker <= 0xD7))
            continue;
        if (i + 2 > n)
            return;
        if (n < i + 2)
            return;
        len = ((unsigned)buf[i] << 8) | buf[i + 1];
        if (len < 2)
            return;
        have = n - i;
        if ((size_t)len > have) {
            if (have < 2)
                return;
            len = (unsigned)have;
            truncated = 1;
        }
        if (cb(marker, buf + i + 2, (size_t)len - 2, user) != 0)
            return;
        if (truncated)
            return;
        i += len;
    }
}

static int is_sof(int marker)
{
    return marker >= 0xC0 && marker <= 0xCF && marker != 0xC4 && marker != 0xC8 && marker != 0xCC;
}

struct jpeg_dim {
    int width;
    int height;
    int components;
    int found;
};

static int on_sof(int marker, const unsigned char *data, size_t len, void *user)
{
    struct jpeg_dim *d = user;
    if (!is_sof(marker) || len < 6 || d->found)
        return 0;
    d->height = be16(data + 1);
    d->width = be16(data + 3);
    d->components = data[5];
    d->found = 1;
    return 1;
}

int fv_jpeg_info(const fv_record *rec, int *width, int *height, int *components)
{
    size_t n = 0;
    unsigned char *buf;
    struct jpeg_dim dim;

    if (width)
        *width = 0;
    if (height)
        *height = 0;
    if (components)
        *components = 0;
    if (!fv_is_jpeg(rec))
        return 0;
    buf = header(rec, &n);
    if (!buf)
        return 0;
    memset(&dim, 0, sizeof dim);
    jpeg_segments(buf, n, on_sof, &dim);
    free(buf);
    if (!dim.found)
        return 0;
    if (width)
        *width = dim.width;
    if (height)
        *height = dim.height;
    if (components)
        *components = dim.components;
    return 1;
}

struct exif_probe {
    int found;
};

static int on_exif_probe(int marker, const unsigned char *data, size_t len, void *user)
{
    struct exif_probe *p = user;
    if (marker == 0xE1 && len >= 6 && memcmp(data, "Exif\0\0", 6) == 0) {
        p->found = 1;
        return 1;
    }
    return 0;
}

int fv_has_exif(const fv_record *rec)
{
    size_t n = 0;
    unsigned char *buf;
    struct exif_probe probe;

    if (!fv_is_jpeg(rec))
        return 0;
    buf = header(rec, &n);
    if (!buf)
        return 0;
    memset(&probe, 0, sizeof probe);
    jpeg_segments(buf, n, on_exif_probe, &probe);
    free(buf);
    return probe.found;
}

static unsigned rd16(const unsigned char *p, int le)
{
    return le ? (unsigned)p[0] | ((unsigned)p[1] << 8) : ((unsigned)p[0] << 8) | p[1];
}

static unsigned rd32(const unsigned char *p, int le)
{
    if (le)
        return (unsigned)p[0] | ((unsigned)p[1] << 8) | ((unsigned)p[2] << 16) | ((unsigned)p[3] << 24);
    return be32(p);
}

static void trim_copy(char *dst, size_t dstlen, const unsigned char *s, size_t n)
{
    size_t end = n;
    size_t i = 0;
    size_t o = 0;

    while (end > 0 && (s[end - 1] == 0 || s[end - 1] == ' '))
        end--;
    while (i < end && s[i] == ' ')
        i++;
    while (i < end && o + 1 < dstlen) {
        unsigned char c = s[i++];
        if (c == 0)
            break;
        if (c < 0x20)
            continue;
        if (c < 0x80) {
            dst[o++] = (char)c;
        } else if (o + 2 < dstlen) {
            dst[o++] = (char)(0xC0 | (c >> 6));
            dst[o++] = (char)(0x80 | (c & 0x3F));
        }
    }
    dst[o] = '\0';
}

static void exif_ascii(const unsigned char *tiff, size_t tlen, int le, unsigned type, unsigned count,
                       const unsigned char *val, char *dst, size_t dstlen)
{
    const unsigned char *src;
    size_t n;

    dst[0] = '\0';
    if (type != 2 || count == 0)
        return;
    if (count <= 4) {
        src = val;
        n = count;
    } else {
        unsigned off = rd32(val, le);
        if ((size_t)off >= tlen || (size_t)count > tlen - off)
            return;
        src = tiff + off;
        n = count;
    }
    trim_copy(dst, dstlen, src, n);
}

static void parse_ifd(const unsigned char *tiff, size_t tlen, int le, unsigned off, int depth, fv_attrs *attrs)
{
    unsigned count;
    unsigned i;
    unsigned next_ifd = 0;

    if (depth > 1 || (size_t)off + 2 > tlen)
        return;
    count = rd16(tiff + off, le);
    if ((size_t)off + 2 + (size_t)count * 12 > tlen)
        return;
    for (i = 0; i < count; i++) {
        const unsigned char *e = tiff + off + 2 + i * 12;
        unsigned tag = rd16(e, le);
        unsigned type = rd16(e + 2, le);
        unsigned n = rd32(e + 4, le);
        char text[256];

        if (tag == 0x8769 && type == 4 && n == 1 && depth == 0) {
            next_ifd = rd32(e + 8, le);
            continue;
        }
        if (tag == 0x010F || tag == 0x0110 || tag == 0x0132 || tag == 0x9003 || tag == 0x9004) {
            const char *key = NULL;
            exif_ascii(tiff, tlen, le, type, n, e + 8, text, sizeof text);
            if (tag == 0x010F)
                key = "make";
            else if (tag == 0x0110)
                key = "model";
            else if (tag == 0x0132)
                key = "datetime";
            else if (tag == 0x9003)
                key = "datetime_original";
            else
                key = "datetime_digitized";
            if (text[0])
                fv_attrs_str(attrs, key, text);
        } else if ((tag == 0xA002 || tag == 0xA003) && n == 1 && (type == 3 || type == 4)) {
            unsigned v = type == 3 ? rd16(e + 8, le) : rd32(e + 8, le);
            fv_attrs_i64(attrs, tag == 0xA002 ? "exif_width" : "exif_height", (long long)v);
        }
    }
    if (next_ifd)
        parse_ifd(tiff, tlen, le, next_ifd, depth + 1, attrs);
}

static int on_exif_fill(int marker, const unsigned char *data, size_t len, void *user)
{
    fv_attrs *attrs = user;
    const unsigned char *tiff;
    size_t tlen;
    int le;
    unsigned off;

    if (marker != 0xE1 || len < 14 || memcmp(data, "Exif\0\0", 6) != 0)
        return 0;
    tiff = data + 6;
    tlen = len - 6;
    if (tiff[0] == 'I' && tiff[1] == 'I')
        le = 1;
    else if (tiff[0] == 'M' && tiff[1] == 'M')
        le = 0;
    else
        return 1;
    if (rd16(tiff + 2, le) != 42 || tlen < 8)
        return 1;
    off = rd32(tiff + 4, le);
    fv_attrs_bool(attrs, "exif", 1);
    parse_ifd(tiff, tlen, le, off, 0, attrs);
    return 1;
}

int fv_exif_fill(const fv_record *rec, fv_attrs *attrs)
{
    size_t n = 0;
    unsigned char *buf;
    struct exif_probe probe;

    if (!fv_is_jpeg(rec) || !attrs)
        return 0;
    buf = header(rec, &n);
    if (!buf)
        return 0;
    memset(&probe, 0, sizeof probe);
    jpeg_segments(buf, n, on_exif_probe, &probe);
    if (probe.found)
        jpeg_segments(buf, n, on_exif_fill, attrs);
    free(buf);
    return probe.found;
}

int fv_png_info(const fv_record *rec, int *width, int *height, int *bit_depth, int *color_type)
{
    size_t n = 0;
    unsigned char *buf;

    if (width)
        *width = 0;
    if (height)
        *height = 0;
    if (bit_depth)
        *bit_depth = 0;
    if (color_type)
        *color_type = 0;
    if (!fv_is_png(rec))
        return 0;
    buf = header(rec, &n);
    if (!buf || n < 24) {
        free(buf);
        return 0;
    }
    if (memcmp(buf + 12, "IHDR", 4) != 0) {
        free(buf);
        return 0;
    }
    if (width)
        *width = (int)be32(buf + 16);
    if (height)
        *height = (int)be32(buf + 20);
    if (n >= 26 && bit_depth)
        *bit_depth = buf[24];
    if (n >= 27 && color_type)
        *color_type = buf[25];
    free(buf);
    return 1;
}

static unsigned syncsafe(const unsigned char *p)
{
    return ((unsigned)(p[0] & 0x7F) << 21) | ((unsigned)(p[1] & 0x7F) << 14) | ((unsigned)(p[2] & 0x7F) << 7) |
           (unsigned)(p[3] & 0x7F);
}

static int bitrate_kbps(int ver, int layer, int index)
{
    static const int mpeg1[3][14] = {
        {32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320},
        {32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384},
        {32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448},
    };
    static const int mpeg2[3][14] = {
        {8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160},
        {8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160},
        {32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256},
    };
    int row;

    if (index < 1 || index > 14)
        return 0;
    if (layer == 1)
        row = 0;
    else if (layer == 2)
        row = 1;
    else if (layer == 3)
        row = 2;
    else
        return 0;
    if (ver == 3)
        return mpeg1[row][index - 1];
    if (ver == 2 || ver == 0)
        return mpeg2[row][index - 1];
    return 0;
}

static int sample_hz(int ver, int index)
{
    static const int rates[3][3] = {
        {11025, 12000, 8000},
        {0, 0, 0},
        {22050, 24000, 16000},
    };
    if (index < 0 || index > 2)
        return 0;
    if (ver == 3)
        return (const int[]){44100, 48000, 32000}[index];
    if (ver == 2)
        return rates[2][index];
    if (ver == 0)
        return rates[0][index];
    return 0;
}

static void id3_text(const unsigned char *data, size_t n, char *dst, size_t dstlen)
{
    unsigned enc;
    size_t i = 1;
    size_t o = 0;

    dst[0] = '\0';
    if (n == 0)
        return;
    enc = data[0];
    if (enc == 0 || enc == 3) {
        for (; i < n && data[i] && o + 1 < dstlen; i++) {
            unsigned char c = data[i];
            if (c < 0x20)
                continue;
            if (enc == 0 && c >= 0x80) {
                if (o + 2 >= dstlen)
                    break;
                dst[o++] = (char)(0xC0 | (c >> 6));
                dst[o++] = (char)(0x80 | (c & 0x3F));
            } else {
                dst[o++] = (char)c;
            }
        }
        dst[o] = '\0';
        return;
    }
    if (enc == 1 && n >= 3) {
        int le = 0;
        if (data[1] == 0xFF && data[2] == 0xFE)
            le = 1;
        else if (!(data[1] == 0xFE && data[2] == 0xFF))
            return;
        i = 3;
        while (i + 1 < n && o + 1 < dstlen) {
            unsigned u = le ? (unsigned)data[i] | ((unsigned)data[i + 1] << 8)
                            : ((unsigned)data[i] << 8) | data[i + 1];
            i += 2;
            if (u == 0)
                break;
            if (u < 0x20)
                continue;
            if (u < 0x80) {
                dst[o++] = (char)u;
            } else if (u < 0x800 && o + 2 < dstlen) {
                dst[o++] = (char)(0xC0 | (u >> 6));
                dst[o++] = (char)(0x80 | (u & 0x3F));
            } else if (o + 3 < dstlen) {
                dst[o++] = (char)(0xE0 | (u >> 12));
                dst[o++] = (char)(0x80 | ((u >> 6) & 0x3F));
                dst[o++] = (char)(0x80 | (u & 0x3F));
            }
        }
        dst[o] = '\0';
    }
}

int fv_mp3_fill(const fv_record *rec, fv_attrs *attrs)
{
    size_t n = 0;
    unsigned char *buf;
    unsigned ver;
    unsigned flags;
    unsigned tag_size;
    size_t pos;
    size_t end;
    size_t frame_at;

    if (!rec || !attrs || !fv_is_mpeg_audio(rec))
        return 0;
    buf = header(rec, &n);
    if (!buf)
        return 0;
    if (n >= 10 && id3_ok(buf, n)) {
        ver = buf[3];
        flags = buf[5];
        tag_size = syncsafe(buf + 6);
        pos = 10;
        end = 10 + (size_t)tag_size;
        if (end > n)
            end = n;
        if ((flags & 0x40) && pos + 4 <= end) {
            if (ver == 4) {
                unsigned ext = syncsafe(buf + pos);
                if (ext >= 4 && pos + ext <= end)
                    pos += ext;
                else
                    pos = end;
            } else {
                unsigned ext = be32(buf + pos);
                if (pos + 4 + ext <= end)
                    pos += 4 + (size_t)ext;
                else
                    pos = end;
            }
        }
        while (pos + 10 <= end) {
            char id[5];
            unsigned fsize;
            unsigned char f2;
            const unsigned char *data;
            char text[512];
            const char *key = NULL;

            if (buf[pos] == 0)
                break;
            memcpy(id, buf + pos, 4);
            id[4] = '\0';
            if (ver == 4)
                fsize = syncsafe(buf + pos + 4);
            else
                fsize = be32(buf + pos + 4);
            f2 = buf[pos + 9];
            if (pos + 10 + (size_t)fsize > end)
                break;
            data = buf + pos + 10;
            pos += 10 + (size_t)fsize;
            if (ver == 4 && (f2 & 0x0C))
                continue;
            if (ver == 3 && (f2 & 0xC0))
                continue;
            if (id[0] != 'T' || strcmp(id, "TXXX") == 0)
                continue;
            id3_text(data, fsize, text, sizeof text);
            if (!text[0])
                continue;
            if (strcmp(id, "TIT2") == 0)
                key = "title";
            else if (strcmp(id, "TPE1") == 0)
                key = "artist";
            else if (strcmp(id, "TALB") == 0)
                key = "album";
            else if (strcmp(id, "TCON") == 0)
                key = "genre";
            else if (strcmp(id, "TYER") == 0 || strcmp(id, "TDRC") == 0)
                key = "year";
            else if (strcmp(id, "TRCK") == 0)
                key = "track";
            if (key)
                fv_attrs_str(attrs, key, text);
        }
        frame_at = 10 + (size_t)tag_size;
    } else {
        frame_at = 0;
    }
    if (frame_at < n) {
        size_t i = frame_at;
        size_t lim = frame_at + 32;
        if (lim > n)
            lim = n;
        while (i < lim && buf[i] == 0)
            i++;
        if (i + 4 <= n && mpeg_frame_ok(buf + i, n - i)) {
            int mv = (buf[i + 1] >> 3) & 3;
            int layer = (buf[i + 1] >> 1) & 3;
            int br = (buf[i + 2] >> 4) & 0xF;
            int sr = (buf[i + 2] >> 2) & 3;
            int kbps = bitrate_kbps(mv, layer, br);
            int hz = sample_hz(mv, sr);
            const char *mpeg = mv == 3 ? "MPEG-1" : mv == 2 ? "MPEG-2" : "MPEG-2.5";
            const char *lname = layer == 3 ? "Layer I" : layer == 2 ? "Layer II" : "Layer III";
            char label[64];

            snprintf(label, sizeof label, "%s %s", mpeg, lname);
            fv_attrs_str(attrs, "audio", label);
            if (kbps)
                fv_attrs_i64(attrs, "bitrate_kbps", kbps);
            if (hz)
                fv_attrs_i64(attrs, "sample_hz", hz);
        }
    }
    free(buf);
    return 1;
}
