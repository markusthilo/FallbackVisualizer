#include "fv.h"
#include "util.h"

#include <stdio.h>
#include <jpeglib.h>
#include <png.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct scan {
    const fv_module *mod;
    int hits;
};

struct gray {
    unsigned char *p;
    int w;
    int h;
};

static void gray_free(struct gray *g)
{
    free(g->p);
    g->p = NULL;
}

static int decode_jpeg(const unsigned char *data, size_t n, struct gray *out)
{
    struct jpeg_decompress_struct cinfo;
    struct jpeg_error_mgr err;
    unsigned char *row = NULL;
    int y = 0;

    memset(out, 0, sizeof *out);
    cinfo.err = jpeg_std_error(&err);
    jpeg_create_decompress(&cinfo);
    jpeg_mem_src(&cinfo, data, n);
    if (jpeg_read_header(&cinfo, TRUE) != JPEG_HEADER_OK) {
        jpeg_destroy_decompress(&cinfo);
        return -1;
    }
    cinfo.out_color_space = JCS_GRAYSCALE;
    jpeg_start_decompress(&cinfo);
    if (cinfo.output_width < 9 || cinfo.output_height < 8 || cinfo.output_width > 8000 || cinfo.output_height > 8000) {
        jpeg_destroy_decompress(&cinfo);
        return -1;
    }
    out->w = (int)cinfo.output_width;
    out->h = (int)cinfo.output_height;
    out->p = malloc((size_t)out->w * (size_t)out->h);
    row = malloc(cinfo.output_width);
    if (!out->p || !row) {
        free(row);
        gray_free(out);
        jpeg_destroy_decompress(&cinfo);
        return -1;
    }
    while (cinfo.output_scanline < cinfo.output_height) {
        unsigned char *rows[1] = {row};
        jpeg_read_scanlines(&cinfo, rows, 1);
        memcpy(out->p + (size_t)y * (size_t)out->w, row, (size_t)out->w);
        y++;
    }
    jpeg_finish_decompress(&cinfo);
    jpeg_destroy_decompress(&cinfo);
    free(row);
    return 0;
}

static int decode_png(const unsigned char *data, size_t n, struct gray *out)
{
    png_image image;
    unsigned char *rgba;
    int x, y;

    memset(out, 0, sizeof *out);
    memset(&image, 0, sizeof image);
    image.version = PNG_IMAGE_VERSION;
    if (!png_image_begin_read_from_memory(&image, data, n))
        return -1;
    if (image.width < 9 || image.height < 8 || image.width > 8000 || image.height > 8000) {
        png_image_free(&image);
        return -1;
    }
    image.format = PNG_FORMAT_RGBA;
    rgba = malloc(PNG_IMAGE_SIZE(image));
    if (!rgba || !png_image_finish_read(&image, NULL, rgba, 0, NULL)) {
        free(rgba);
        png_image_free(&image);
        return -1;
    }
    out->w = (int)image.width;
    out->h = (int)image.height;
    out->p = malloc((size_t)out->w * (size_t)out->h);
    if (!out->p) {
        free(rgba);
        return -1;
    }
    for (y = 0; y < out->h; y++) {
        for (x = 0; x < out->w; x++) {
            const unsigned char *px = rgba + ((size_t)y * (size_t)out->w + (size_t)x) * 4;
            out->p[y * out->w + x] = (unsigned char)((px[0] * 30 + px[1] * 59 + px[2] * 11) / 100);
        }
    }
    free(rgba);
    return 0;
}

static int decode_bmp(const unsigned char *data, size_t n, struct gray *out)
{
    unsigned off, w, h, bpp, stride;
    int x, y, top_down = 0;

    memset(out, 0, sizeof *out);
    if (n < 54 || data[0] != 'B' || data[1] != 'M')
        return -1;
    off = (unsigned)data[10] | ((unsigned)data[11] << 8) | ((unsigned)data[12] << 16) | ((unsigned)data[13] << 24);
    w = (unsigned)data[18] | ((unsigned)data[19] << 8) | ((unsigned)data[20] << 16) | ((unsigned)data[21] << 24);
    h = (unsigned)data[22] | ((unsigned)data[23] << 8) | ((unsigned)data[24] << 16) | ((unsigned)data[25] << 24);
    if ((int)h < 0) {
        top_down = 1;
        h = (unsigned)(-(int)h);
    }
    bpp = (unsigned)data[28] | ((unsigned)data[29] << 8);
    if (w < 9 || h < 8 || w > 8000 || h > 8000 || (bpp != 24 && bpp != 32) || off >= n)
        return -1;
    stride = ((w * bpp + 31) / 32) * 4;
    if (off + stride * h > n)
        return -1;
    out->w = (int)w;
    out->h = (int)h;
    out->p = malloc((size_t)w * h);
    if (!out->p)
        return -1;
    for (y = 0; y < (int)h; y++) {
        int srcy = top_down ? y : (int)h - 1 - y;
        const unsigned char *row = data + off + (size_t)srcy * stride;
        for (x = 0; x < (int)w; x++) {
            const unsigned char *px = row + x * (bpp / 8);
            out->p[y * (int)w + x] = (unsigned char)((px[2] * 30 + px[1] * 59 + px[0] * 11) / 100);
        }
    }
    return 0;
}

static unsigned char sample(const struct gray *g, int x, int y)
{
    int sx = x * (g->w - 1) / 8;
    int sy = y * (g->h - 1) / 7;
    return g->p[sy * g->w + sx];
}

static void dhash(const struct gray *g, char hex[17])
{
    unsigned long long bits = 0;
    int y, x;
    static const char digits[] = "0123456789abcdef";
    int i;

    for (y = 0; y < 8; y++) {
        for (x = 0; x < 8; x++) {
            bits <<= 1;
            if (sample(g, x, y) > sample(g, x + 1, y))
                bits |= 1;
        }
    }
    for (i = 0; i < 16; i++)
        hex[i] = digits[(bits >> (60 - i * 4)) & 15];
    hex[16] = '\0';
}

static int on_record(const fv_record *rec, void *user)
{
    struct scan *scan = user;
    size_t n = 0;
    const unsigned char *data;
    struct gray g;
    char hex[17];
    fv_attrs *attrs;
    int ok = -1;

    if (!fv_is_file(rec) || !rec->abs_content)
        return 0;
    data = fv_map(rec->abs_content, &n);
    if (!data)
        return 0;
    if (n >= 3 && data[0] == 0xff && data[1] == 0xd8 && data[2] == 0xff)
        ok = decode_jpeg(data, n, &g);
    else if (n >= 8 && memcmp(data, "\x89PNG\r\n\x1a\n", 8) == 0)
        ok = decode_png(data, n, &g);
    else if (n >= 2 && data[0] == 'B' && data[1] == 'M')
        ok = decode_bmp(data, n, &g);
    fv_unmap(data, n);
    if (ok != 0)
        return 0;
    dhash(&g, hex);
    gray_free(&g);
    attrs = fv_attrs_new();
    if (!attrs)
        return -1;
    fv_enrich_metadata(rec, attrs);
    fv_attrs_str(attrs, "dhash", hex);
    fv_emit(scan->mod, rec, fv_attrs_json(attrs));
    fv_attrs_free(attrs);
    scan->hits++;
    return 0;
}

static int run(const char *export_root, const fv_module *mod)
{
    struct scan scan = {mod, 0};
    if (fv_walk(export_root, on_record, &scan) != 0)
        return -1;
    return scan.hits;
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "image-hash",
        .main_category = "Multimedia",
        .sub_category = "Image",
        .artefact_type = "image-hash",
        .description = "Perceptual hash of a JPEG, PNG, or bitmap, used to find similar pictures.",
        .version = "1",
        .run = run,
        .view = "image",
    };
    return fv_module_main(argc, argv, &mod);
}
