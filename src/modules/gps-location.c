#include "fv.h"

#include "util.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_HEAD (4u * 1024u * 1024u)

struct scan {
    const fv_module *mod;
    int hits;
};

struct tiff {
    const unsigned char *d;
    size_t n;
    int le;
};

static unsigned t16(const struct tiff *t, size_t off)
{
    return t->le ? fv_le16(t->d + off) : fv_be16(t->d + off);
}

static uint32_t t32(const struct tiff *t, size_t off)
{
    return t->le ? fv_le32(t->d + off) : fv_be32(t->d + off);
}

/* The entry with this tag in the directory at ifd, as an offset to its 12 bytes, or 0. */
static size_t find_tag(const struct tiff *t, size_t ifd, unsigned tag)
{
    unsigned count, i;

    if (!ifd || ifd + 2 > t->n)
        return 0;
    count = t16(t, ifd);
    if (ifd + 2 + (size_t)count * 12 > t->n)
        return 0;
    for (i = 0; i < count; i++) {
        size_t e = ifd + 2 + (size_t)i * 12;
        if (t16(t, e) == tag)
            return e;
    }
    return 0;
}

/* count rational numbers of an entry. */
static int rationals(const struct tiff *t, size_t entry, double *out, unsigned want)
{
    unsigned type, count, i;
    size_t off;

    if (!entry)
        return 0;
    type = t16(t, entry + 2);
    count = t32(t, entry + 4);
    off = t32(t, entry + 8);
    if ((type != 5 && type != 10) || count < want || off + (size_t)want * 8 > t->n)
        return 0;
    for (i = 0; i < want; i++) {
        double num = (double)t32(t, off + i * 8);
        double den = (double)t32(t, off + i * 8 + 4);
        if (den == 0)
            return 0;
        out[i] = num / den;
    }
    return 1;
}

static int ascii(const struct tiff *t, size_t entry, char *out, size_t outlen)
{
    unsigned count;
    size_t off;
    size_t i;

    out[0] = '\0';
    if (!entry || t16(t, entry + 2) != 2)
        return 0;
    count = t32(t, entry + 4);
    off = count <= 4 ? entry + 8 : t32(t, entry + 8);
    if (off + count > t->n)
        return 0;
    for (i = 0; i < count && i + 1 < outlen && t->d[off + i]; i++)
        out[i] = (char)(t->d[off + i] >= 0x20 && t->d[off + i] < 0x7f ? t->d[off + i] : ' ');
    out[i] = '\0';
    return i > 0;
}

/* The TIFF block of a JPEG: the APP1 segment that opens with "Exif". */
static int jpeg_tiff(const unsigned char *d, size_t n, struct tiff *t)
{
    size_t i = 2;

    while (i + 4 <= n && d[i] == 0xFF) {
        unsigned marker = d[i + 1];
        unsigned len = fv_be16(d + i + 2);
        if (marker == 0xDA || marker == 0xD9 || len < 2)
            return 0;
        if (marker == 0xE1 && len >= 16 && i + 2 + len <= n && memcmp(d + i + 4, "Exif\0\0", 6) == 0) {
            t->d = d + i + 10;
            t->n = len - 8;
            return 1;
        }
        i += 2 + (size_t)len;
    }
    return 0;
}

static int on_record(const fv_record *rec, void *user)
{
    struct scan *scan = user;
    unsigned char *data;
    size_t n = 0;
    struct tiff t;
    size_t gps_entry, gps, e;
    double lat[3], lon[3], v[3];
    char ref[8];
    char text[64];
    double latitude, longitude;
    fv_attrs *attrs;
    fv_buf note;
    fv_hit hit;
    int is_tiff;

    if (!fv_is_file(rec) || !rec->abs_content || rec->magic_len < 8)
        return 0;
    is_tiff = memcmp(rec->magic, "II*\0", 4) == 0 || memcmp(rec->magic, "MM\0*", 4) == 0;
    if (!fv_is_jpeg(rec) && !is_tiff)
        return 0;
    data = fv_read_content(rec, MAX_HEAD, &n);
    if (!data)
        return 0;
    if (is_tiff) {
        t.d = data;
        t.n = n;
    } else if (!jpeg_tiff(data, n, &t)) {
        free(data);
        return 0;
    }
    if (t.n < 8 || (t.d[0] != 'I' && t.d[0] != 'M')) {
        free(data);
        return 0;
    }
    t.le = t.d[0] == 'I';
    gps_entry = find_tag(&t, t32(&t, 4), 0x8825);
    gps = gps_entry ? t32(&t, gps_entry + 8) : 0;
    if (!gps || !rationals(&t, find_tag(&t, gps, 2), lat, 3) || !rationals(&t, find_tag(&t, gps, 4), lon, 3)) {
        free(data);
        return 0;
    }
    latitude = lat[0] + lat[1] / 60.0 + lat[2] / 3600.0;
    longitude = lon[0] + lon[1] / 60.0 + lon[2] / 3600.0;
    if (ascii(&t, find_tag(&t, gps, 1), ref, sizeof ref) && (ref[0] == 'S' || ref[0] == 's'))
        latitude = -latitude;
    if (ascii(&t, find_tag(&t, gps, 3), ref, sizeof ref) && (ref[0] == 'W' || ref[0] == 'w'))
        longitude = -longitude;
    /* A camera without a fix writes zeros. That is not a place. */
    if (!isfinite(latitude) || !isfinite(longitude) || fabs(latitude) > 90.0 || fabs(longitude) > 180.0 ||
        (latitude == 0.0 && longitude == 0.0)) {
        free(data);
        return 0;
    }
    attrs = fv_attrs_new();
    if (!attrs) {
        free(data);
        return 0;
    }
    fv_buf_init(&note);
    memset(&hit, 0, sizeof hit);
    fv_enrich_metadata(rec, attrs);
    snprintf(text, sizeof text, "%.6f", latitude);
    fv_attrs_raw(attrs, "latitude", text);
    fv_buf_printf(&note, "latitude: %s\n", text);
    snprintf(text, sizeof text, "%.6f", longitude);
    fv_attrs_raw(attrs, "longitude", text);
    fv_buf_printf(&note, "longitude: %s\n", text);
    if (rationals(&t, find_tag(&t, gps, 6), v, 1)) {
        e = find_tag(&t, gps, 5);
        if (e && t.d[e + 8] == 1)
            v[0] = -v[0];
        snprintf(text, sizeof text, "%.1f", v[0]);
        fv_attrs_raw(attrs, "altitude_m", text);
        fv_buf_printf(&note, "altitude_m: %s\n", text);
    }
    if (rationals(&t, find_tag(&t, gps, 17), v, 1)) {
        snprintf(text, sizeof text, "%.1f", v[0]);
        fv_attrs_raw(attrs, "direction_deg", text);
    }
    /* The satellite clock is UTC, unlike the camera clock, which has no zone. */
    {
        char date[16];
        int year, mon, day;
        if (ascii(&t, find_tag(&t, gps, 29), date, sizeof date) && sscanf(date, "%d:%d:%d", &year, &mon, &day) == 3 &&
            rationals(&t, find_tag(&t, gps, 7), v, 3)) {
            long long when = fv_timegm(year, mon, day, (int)v[0], (int)v[1], (int)v[2]);
            if (when > 0) {
                hit.time = when;
                hit.has_time = 1;
                fv_attrs_str(attrs, "event", "position fixed");
                fv_note_time(attrs, &note, "gps_time", when);
            }
        }
    }
    fv_exif_fill(rec, attrs);
    fv_attrs_str(attrs, "place_source", "EXIF GPS");
    hit.text = note.d ? note.d : "";
    fv_emit_hit(scan->mod, rec, attrs, &hit);
    scan->hits++;
    fv_buf_free(&note);
    fv_attrs_free(attrs);
    free(data);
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
        .name = "gps-location",
        .main_category = "Multimedia",
        .sub_category = "Locations",
        .artefact_type = "gps-location",
        .description = "Picture that records where it was taken: latitude, longitude, altitude and satellite "
                       "time from its EXIF GPS block. These hits are placed on the map.",
        .version = "1",
        .run = run,
        .view = "image",
    };
    return fv_module_main(argc, argv, &mod);
}
