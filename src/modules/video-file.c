#include "fv.h"

#include "util.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct scan {
    const fv_module *mod;
    int hits;
};

struct video {
    fv_attrs *attrs;
    fv_buf *text;
    fv_hit *hit;
    int tracks;
    int has_video;
};

static const char *container(const unsigned char *m, size_t n)
{
    if (n >= 12 && memcmp(m + 4, "ftyp", 4) == 0) {
        if (memcmp(m + 8, "qt  ", 4) == 0)
            return "QuickTime";
        if (memcmp(m + 8, "3gp", 3) == 0 || memcmp(m + 8, "3g2", 3) == 0)
            return "3GPP";
        /* Pictures and audio use the same box layout. They belong to other modules. */
        if (memcmp(m + 8, "heic", 4) == 0 || memcmp(m + 8, "heix", 4) == 0 || memcmp(m + 8, "mif1", 4) == 0 ||
            memcmp(m + 8, "avif", 4) == 0 || memcmp(m + 8, "M4A ", 4) == 0 || memcmp(m + 8, "M4B ", 4) == 0 ||
            memcmp(m + 8, "crx ", 4) == 0)
            return NULL;
        return "MP4";
    }
    if (n >= 12 && (memcmp(m + 4, "moov", 4) == 0 || memcmp(m + 4, "mdat", 4) == 0 || memcmp(m + 4, "wide", 4) == 0) &&
        m[0] == 0)
        return "QuickTime";
    if (n >= 4 && m[0] == 0x1A && m[1] == 0x45 && m[2] == 0xDF && m[3] == 0xA3)
        return "Matroska";
    if (n >= 12 && memcmp(m, "RIFF", 4) == 0 && memcmp(m + 8, "AVI ", 4) == 0)
        return "AVI";
    if (n >= 4 && memcmp(m, "FLV\x01", 4) == 0)
        return "Flash Video";
    if (n >= 16 && memcmp(m, "\x30\x26\xB2\x75\x8E\x66\xCF\x11\xA6\xD9\x00\xAA\x00\x62\xCE\x6C", 16) == 0)
        return "ASF";
    if (n >= 4 && m[0] == 0 && m[1] == 0 && m[2] == 1 && (m[3] == 0xBA || m[3] == 0xB3))
        return "MPEG";
    return NULL;
}

/* Seconds since 1904, the clock of QuickTime and MP4 headers. */
static int mp4_time(uint64_t value, long long *out)
{
    if (value < 2082844800ull)
        return 0;
    *out = (long long)(value - 2082844800ull);
    return *out > 0 && *out < 4102444800ll;
}

/* "+37.3861-122.0839+012.3/" as written by phones into the user data box. */
static void iso6709(struct video *v, const char *s, size_t n)
{
    char tmp[64];
    char *end;
    double lat, lon;
    char num[32];

    if (n >= sizeof tmp)
        n = sizeof tmp - 1;
    memcpy(tmp, s, n);
    tmp[n] = '\0';
    if (tmp[0] != '+' && tmp[0] != '-')
        return;
    lat = strtod(tmp, &end);
    if (end == tmp || (*end != '+' && *end != '-'))
        return;
    lon = strtod(end, &end);
    if (lat < -90 || lat > 90 || lon < -180 || lon > 180 || (lat == 0 && lon == 0))
        return;
    snprintf(num, sizeof num, "%.6f", lat);
    fv_attrs_raw(v->attrs, "latitude", num);
    fv_buf_printf(v->text, "latitude: %s\n", num);
    snprintf(num, sizeof num, "%.6f", lon);
    fv_attrs_raw(v->attrs, "longitude", num);
    fv_buf_printf(v->text, "longitude: %s\n", num);
    fv_attrs_str(v->attrs, "place_source", "video user data");
}

static void boxes(struct video *v, const unsigned char *d, size_t n, int depth)
{
    size_t off = 0;

    while (off + 8 <= n && depth < 8) {
        uint64_t size = fv_be32(d + off);
        const unsigned char *type = d + off + 4;
        size_t head = 8;
        const unsigned char *body;
        size_t len;

        if (size == 1) {
            if (off + 16 > n)
                return;
            size = fv_be64(d + off + 8);
            head = 16;
        } else if (size == 0) {
            size = n - off;
        }
        if (size < head || size > n - off)
            return;
        body = d + off + head;
        len = (size_t)size - head;

        if (memcmp(type, "moov", 4) == 0 || memcmp(type, "trak", 4) == 0 || memcmp(type, "mdia", 4) == 0 ||
            memcmp(type, "minf", 4) == 0 || memcmp(type, "stbl", 4) == 0 || memcmp(type, "udta", 4) == 0) {
            if (memcmp(type, "trak", 4) == 0)
                v->tracks++;
            boxes(v, body, len, depth + 1);
        } else if (memcmp(type, "mvhd", 4) == 0 && len >= 20) {
            int wide = body[0] == 1;
            uint64_t created = wide ? fv_be64(body + 4) : fv_be32(body + 4);
            uint64_t modified = wide ? fv_be64(body + 12) : fv_be32(body + 8);
            uint32_t scale = (wide && len >= 32) ? fv_be32(body + 20) : fv_be32(body + 12);
            uint64_t duration = (wide && len >= 32) ? fv_be64(body + 24) : fv_be32(body + 16);
            long long when;
            if (mp4_time(created, &when)) {
                v->hit->time = when;
                v->hit->has_time = 1;
                fv_attrs_str(v->attrs, "event", "recording made");
                fv_note_time(v->attrs, v->text, "recorded", when);
            }
            if (mp4_time(modified, &when))
                fv_note_time(v->attrs, v->text, "header_modified", when);
            if (scale && duration != 0xFFFFFFFFull) {
                char num[32];
                snprintf(num, sizeof num, "%.2f", (double)duration / (double)scale);
                fv_attrs_raw(v->attrs, "seconds", num);
                fv_buf_printf(v->text, "seconds: %s\n", num);
            }
        } else if (memcmp(type, "tkhd", 4) == 0) {
            size_t at = body[0] == 1 ? 88 : 76;
            if (len >= at + 8) {
                unsigned width = fv_be32(body + at) >> 16;
                unsigned height = fv_be32(body + at + 4) >> 16;
                if (width && height && !v->has_video) {
                    v->has_video = 1;
                    fv_note_i64(v->attrs, v->text, "width", width);
                    fv_note_i64(v->attrs, v->text, "height", height);
                }
            }
        } else if (memcmp(type, "stsd", 4) == 0 && len >= 16) {
            char codec[5];
            size_t i;
            for (i = 0; i < 4; i++)
                codec[i] = isprint(body[12 + i]) ? (char)body[12 + i] : '?';
            codec[4] = '\0';
            fv_buf_printf(v->text, "codec: %s\n", codec);
            if (memcmp(codec, "avc1", 4) == 0 || memcmp(codec, "hvc1", 4) == 0 || memcmp(codec, "hev1", 4) == 0 ||
                memcmp(codec, "mp4v", 4) == 0 || memcmp(codec, "av01", 4) == 0 || memcmp(codec, "vp09", 4) == 0 ||
                memcmp(codec, "jpeg", 4) == 0 || memcmp(codec, "s263", 4) == 0)
                fv_attrs_str(v->attrs, "video_codec", codec);
            else if (memcmp(codec, "mp4a", 4) == 0 || memcmp(codec, "samr", 4) == 0 || memcmp(codec, "sowt", 4) == 0 ||
                     memcmp(codec, "ac-3", 4) == 0 || memcmp(codec, "Opus", 4) == 0)
                fv_attrs_str(v->attrs, "audio_codec", codec);
        } else if (type[0] == 0xA9 && memcmp(type + 1, "xyz", 3) == 0 && len > 4) {
            iso6709(v, (const char *)body + 4, len - 4);
        } else if (type[0] == 0xA9 && (memcmp(type + 1, "mak", 3) == 0 || memcmp(type + 1, "mod", 3) == 0) && len > 4) {
            char *value = fv_utf8_clean((const char *)body + 4, len - 4 > 120 ? 120 : len - 4, 1);
            fv_note(v->attrs, v->text, type[2] == 'a' ? "make" : "model", value);
            free(value);
        }
        off += (size_t)size;
    }
}

static void avi(struct video *v, const unsigned char *d, size_t n)
{
    const unsigned char *h = fv_memfind(d, n < 4096 ? n : 4096, "avih", 4);

    if (h && (size_t)(h - d) + 48 <= n) {
        uint32_t micros = fv_le32(h + 8);
        uint32_t frames = fv_le32(h + 24);
        fv_note_i64(v->attrs, v->text, "width", fv_le32(h + 40));
        fv_note_i64(v->attrs, v->text, "height", fv_le32(h + 44));
        fv_note_i64(v->attrs, v->text, "frames", frames);
        if (micros && frames) {
            char num[32];
            snprintf(num, sizeof num, "%.2f", (double)micros * (double)frames / 1000000.0);
            fv_attrs_raw(v->attrs, "seconds", num);
            fv_buf_printf(v->text, "seconds: %s\n", num);
        }
    }
    h = fv_memfind(d, n < 4096 ? n : 4096, "vids", 4);
    if (h && (size_t)(h - d) + 8 <= n) {
        char codec[5];
        int i;
        for (i = 0; i < 4; i++)
            codec[i] = isprint(h[4 + i]) ? (char)h[4 + i] : '?';
        codec[4] = '\0';
        fv_note(v->attrs, v->text, "video_codec", codec);
    }
}

static int on_record(const fv_record *rec, void *user)
{
    struct scan *scan = user;
    const char *kind;
    const unsigned char *d;
    size_t n = 0;
    fv_attrs *attrs;
    fv_buf text;
    fv_hit hit;
    struct video v;

    if (!fv_is_file(rec) || !rec->abs_content)
        return 0;
    kind = container(rec->magic, rec->magic_len);
    if (!kind)
        return 0;
    d = fv_map(rec->abs_content, &n);
    attrs = fv_attrs_new();
    if (!d || !attrs) {
        if (d)
            fv_unmap(d, n);
        fv_attrs_free(attrs);
        return 0;
    }
    fv_buf_init(&text);
    memset(&hit, 0, sizeof hit);
    memset(&v, 0, sizeof v);
    v.attrs = attrs;
    v.text = &text;
    v.hit = &hit;
    fv_enrich_metadata(rec, attrs);
    fv_note(attrs, &text, "container", kind);
    if (strcmp(kind, "MP4") == 0 || strcmp(kind, "QuickTime") == 0 || strcmp(kind, "3GPP") == 0) {
        char brand[5];
        if (memcmp(d + 4, "ftyp", 4) == 0 && n >= 12) {
            memcpy(brand, d + 8, 4);
            brand[4] = '\0';
            fv_note(attrs, &text, "brand", brand);
        }
        boxes(&v, d, n, 0);
        fv_attrs_i64(attrs, "tracks", v.tracks);
    } else if (strcmp(kind, "AVI") == 0) {
        avi(&v, d, n);
    } else if (strcmp(kind, "Matroska") == 0) {
        /* The document type tells WebM from Matroska. It follows the element id 0x4282 in the header. */
        const unsigned char *doc = fv_memfind(d, n < 64 ? n : 64, "\x42\x82", 2);
        if (doc && (size_t)(doc - d) + 3 < n) {
            size_t len = doc[2] & 0x7F;
            if (len && len < 16 && (size_t)(doc - d) + 3 + len <= n) {
                char type[16];
                memcpy(type, doc + 3, len);
                type[len] = '\0';
                fv_note(attrs, &text, "brand", type);
            }
        }
    }
    hit.text = text.d ? text.d : "";
    fv_emit_hit(scan->mod, rec, attrs, &hit);
    scan->hits++;
    fv_buf_free(&text);
    fv_attrs_free(attrs);
    fv_unmap(d, n);
    return 0;
}

static int run(const char *export_root, const fv_module *mod)
{
    struct scan scan = {mod, 0};

    if (fv_walk(export_root, on_record, &scan) != 0) {
        fprintf(stderr, "%s: %s\n", mod->artefact_type, fv_walk_error());
        return -1;
    }
    return scan.hits;
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "video-file",
        .main_category = "Multimedia",
        .sub_category = "Videos",
        .artefact_type = "video-file",
        .description = "Video in an MP4, QuickTime, 3GPP, Matroska, WebM, AVI, Flash, ASF or MPEG container: "
                       "duration, picture size, codecs, recording time and, where the camera stored it, the place.",
        .version = "1",
        .run = run,
        .view = "video",
    };
    return fv_module_main(argc, argv, &mod);
}
