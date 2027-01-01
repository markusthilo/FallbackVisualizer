#include "internal.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <linux/fs.h>
#include <linux/nbd.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef BLKGETSIZE64
#define BLKGETSIZE64 _IOR(0x12, 114, size_t)
#endif

struct fm_image {
    char format[16];
    uint64_t size;
    int fd;
    int nsplits;
    int *split_fds;
    uint64_t *split_end;
    fm_ewf *ewf;
    fm_aff *aff;
    void *vdisk;
};

static int pread_full_fd(int fd, void *buf, size_t n, uint64_t off)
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
            break;
        got += (size_t)r;
    }
    return (int)got;
}

uint64_t fm_image_size(const fm_image *img)
{
    return img ? img->size : 0;
}

int fm_image_ewf_md5(const fm_image *img, char out[33])
{
    if (!img || !img->ewf)
        return -1;
    return fm_ewf_md5(img->ewf, out);
}

int fm_image_ewf_meta(const fm_image *img, char *out, size_t outlen)
{
    if (!img || !img->ewf)
        return -1;
    return fm_ewf_meta(img->ewf, out, outlen);
}

const char *fm_image_format(const fm_image *img)
{
    return img ? img->format : "";
}

int fm_image_read_fn(void *ctx, void *buf, size_t n, uint64_t off)
{
    return fm_image_pread(ctx, buf, n, off);
}

static int read_header_tail(const char *path, uint8_t *head, size_t headlen, uint8_t *tail,
                            size_t taillen, uint64_t *size_out, int *is_block)
{
    struct stat st;
    int fd;
    uint64_t size = 0;

    *is_block = 0;
    *size_out = 0;
    memset(head, 0, headlen);
    memset(tail, 0, taillen);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    if (fstat(fd, &st) != 0) {
        close(fd);
        return -1;
    }
    if (S_ISBLK(st.st_mode)) {
        uint64_t bytes = 0;
        *is_block = 1;
        if (ioctl(fd, BLKGETSIZE64, &bytes) == 0)
            size = bytes;
    } else if (S_ISREG(st.st_mode)) {
        size = (uint64_t)st.st_size;
    } else {
        close(fd);
        errno = EINVAL;
        return -1;
    }
    *size_out = size;
    if (headlen) {
        ssize_t r = pread(fd, head, headlen, 0);
        if (r < 0) {
            close(fd);
            return -1;
        }
    }
    if (taillen && size > taillen) {
        if (pread(fd, tail, taillen, (off_t)(size - taillen)) < 0) {
            close(fd);
            return -1;
        }
    }
    close(fd);
    return 0;
}

static int suffix_number(const char *name, const char **stem_end, int *width, int *value, int *alpha)
{
    const char *dot = strrchr(name, '.');
    size_t len;

    if (!dot || !dot[1])
        return 0;
    len = strlen(dot + 1);
    if (len == 3 && isdigit((unsigned char)dot[1]) && isdigit((unsigned char)dot[2]) &&
        isdigit((unsigned char)dot[3])) {
        *stem_end = dot + 1;
        *width = 3;
        *value = atoi(dot + 1);
        *alpha = 0;
        return 1;
    }
    if (len == 2 && isalpha((unsigned char)dot[1]) && isalpha((unsigned char)dot[2])) {
        int a = tolower((unsigned char)dot[1]) - 'a';
        int b = tolower((unsigned char)dot[2]) - 'a';
        if (a < 0 || b < 0 || a > 25 || b > 25)
            return 0;
        *stem_end = dot + 1;
        *width = 2;
        *value = a * 26 + b;
        *alpha = 1;
        return 1;
    }
    return 0;
}

static int split_index_name(const char *stem, int alpha, int index, char *out, size_t outlen)
{
    if (!alpha)
        return snprintf(out, outlen, "%s%03d", stem, index) < (int)outlen ? 0 : -1;
    if (index < 0 || index >= 26 * 26)
        return -1;
    return snprintf(out, outlen, "%s%c%c", stem, 'a' + index / 26, 'a' + index % 26) < (int)outlen ? 0 : -1;
}

static int discover_splits(const char *path, char **list, int maxn)
{
    char stem[FM_PATH_MAX];
    const char *base;
    const char *stem_end = NULL;
    int width = 0;
    int value = 0;
    int alpha = 0;
    int start;
    int i;
    int n = 0;
    size_t stem_len;

    base = strrchr(path, '/');
    base = base ? base + 1 : path;
    if (!suffix_number(base, &stem_end, &width, &value, &alpha))
        return 0;
    stem_len = (size_t)(stem_end - path);
    if (stem_len >= sizeof stem)
        return 0;
    memcpy(stem, path, stem_len);
    stem[stem_len] = '\0';

    start = value;
    for (i = value - 1; i >= 0; i--) {
        char candidate[FM_PATH_MAX];
        struct stat st;
        if (split_index_name(stem, alpha, i, candidate, sizeof candidate) != 0)
            break;
        if (stat(candidate, &st) != 0 || !S_ISREG(st.st_mode))
            break;
        start = i;
    }
    for (i = start; n < maxn; i++) {
        char candidate[FM_PATH_MAX];
        struct stat st;
        if (split_index_name(stem, alpha, i, candidate, sizeof candidate) != 0)
            break;
        if (stat(candidate, &st) != 0 || !S_ISREG(st.st_mode))
            break;
        list[n] = strdup(candidate);
        if (!list[n]) {
            int k;
            for (k = 0; k < n; k++)
                free(list[k]);
            return -1;
        }
        n++;
    }
    return n;
}

static uint64_t header_size_if_known(const uint8_t *head, size_t headlen, const uint8_t *tail,
                                    const char *format)
{
    if (strcmp(format, "qcow2") == 0 || strcmp(format, "qcow") == 0) {
        if (headlen >= 32)
            return fm_be64(head + 24);
    }
    if (strcmp(format, "vmdk") == 0 && headlen >= 20 && memcmp(head, "KDMV", 4) == 0)
        return fm_le64(head + 12) * 512;
    if (strcmp(format, "vdi") == 0 && headlen >= 0x178) {
        uint64_t sz = fm_le64(head + 0x170);
        if (sz > 0 && sz < (1ULL << 62))
            return sz;
    }
    if (strcmp(format, "vhd") == 0 && tail) {
        uint64_t sz = fm_be64(tail + 48);
        if (sz > 0 && (sz % 512) == 0)
            return sz;
    }
    return 0;
}

const char *fm_qemu_name(const char *format)
{
    if (!format)
        return NULL;
    if (strcmp(format, "vhd") == 0)
        return "vpc";
    if (strcmp(format, "qcow2") == 0 || strcmp(format, "qcow") == 0 || strcmp(format, "vmdk") == 0 ||
        strcmp(format, "vdi") == 0 || strcmp(format, "vhdx") == 0 || strcmp(format, "qed") == 0 ||
        strcmp(format, "parallels") == 0 || strcmp(format, "bochs") == 0 || strcmp(format, "dmg") == 0)
        return format;
    return NULL;
}

static int marker_at(const char *path, uint64_t off, const void *magic, size_t n)
{
    char buf[8];
    int fd;
    ssize_t r;
    if (n > sizeof buf)
        return 0;
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    r = pread(fd, buf, n, (off_t)off);
    close(fd);
    return r == (ssize_t)n && memcmp(buf, magic, n) == 0;
}

int fm_detect_format(const char *path, char *format, size_t formatlen, uint64_t *size_out,
                     char *err, size_t errlen)
{
    uint8_t head[4096];
    uint8_t tail[512];
    uint64_t size = 0;
    int is_block = 0;
    char *splits[8];
    int nsplits;
    int i;

    if (err && errlen)
        err[0] = '\0';
    format[0] = '\0';
    if (read_header_tail(path, head, sizeof head, tail, sizeof tail, &size, &is_block) != 0) {
        if (err && errlen)
            snprintf(err, errlen, "cannot read %s: %s", path, strerror(errno));
        return -1;
    }
    if (size_out)
        *size_out = size;
    if (is_block) {
        snprintf(format, formatlen, "block");
        return 0;
    }
    if ((head[0] == 'E' && head[1] == 'V' && head[2] == 'F' && head[3] == 0x09) ||
        memcmp(head, "EVF2\r\n\x81\x00", 8) == 0 || memcmp(head, "LVF\x09\x0d\x0a\xff\x00", 8) == 0 ||
        memcmp(head, "LEF2\r\n\x81\x00", 8) == 0) {
        snprintf(format, formatlen, "ewf");
        return 0;
    }
    if (memcmp(head, "QFI\xfb", 4) == 0) {
        uint32_t ver = fm_be32(head + 4);
        snprintf(format, formatlen, ver >= 2 ? "qcow2" : "qcow");
        if (size_out) {
            uint64_t v = header_size_if_known(head, sizeof head, tail, format);
            if (v)
                *size_out = v;
        }
        return 0;
    }
    if (memcmp(head, "vhdxfile", 8) == 0) {
        snprintf(format, formatlen, "vhdx");
        if (size_out)
            *size_out = 0;
        return 0;
    }
    if (memcmp(head, "KDMV", 4) == 0 || memcmp(head, "# Disk DescriptorFile", 21) == 0) {
        snprintf(format, formatlen, "vmdk");
        if (size_out) {
            uint64_t v = header_size_if_known(head, sizeof head, tail, format);
            if (v)
                *size_out = v;
        }
        return 0;
    }
    if (memcmp(head, "<<< ", 4) == 0 && memmem(head, sizeof head, "VirtualBox", 10)) {
        snprintf(format, formatlen, "vdi");
        if (size_out) {
            uint64_t v = header_size_if_known(head, sizeof head, tail, format);
            if (v)
                *size_out = v;
        }
        return 0;
    }
    if (memcmp(head, "AFF", 3) == 0) {
        snprintf(format, formatlen, "aff");
        return 0;
    }
    if (sizeof head >= 2 && head[0] == 0x1f && head[1] == 0x8b) {
        snprintf(format, formatlen, "gz");
        return 0;
    }
    if (sizeof head >= 3 && memcmp(head, "BZh", 3) == 0) {
        snprintf(format, formatlen, "bz2");
        return 0;
    }
    if (sizeof head >= 6 && memcmp(head, "\xfd" "7zXZ\x00", 6) == 0) {
        snprintf(format, formatlen, "xz");
        return 0;
    }
    if (sizeof head >= 4 && memcmp(head, "\x28\xb5\x2f\xfd", 4) == 0) {
        snprintf(format, formatlen, "zst");
        return 0;
    }
    if (sizeof head >= 4 && memcmp(head, "\x04\x22\x4d\x18", 4) == 0) {
        snprintf(format, formatlen, "lz4");
        return 0;
    }
    if (sizeof head >= 6 && memcmp(head, "\x37\x7a\xbc\xaf\x27\x1c", 6) == 0) {
        snprintf(format, formatlen, "7z");
        return 0;
    }
    if (sizeof head >= 4 && (memcmp(head, "PK\x03\x04", 4) == 0 || memcmp(head, "PK\x05\x06", 4) == 0 ||
                             memcmp(head, "PK\x07\x08", 4) == 0)) {
        snprintf(format, formatlen, "zip");
        return 0;
    }
    if (sizeof head >= 6 && memcmp(head, "Rar!\x1a\x07", 6) == 0) {
        snprintf(format, formatlen, "rar");
        return 0;
    }
    if (sizeof head >= 262 && memcmp(head + 257, "ustar", 5) == 0) {
        snprintf(format, formatlen, "tar");
        return 0;
    }
    if (sizeof head >= 4 && memcmp(head, "QED", 3) == 0 && head[3] == 0) {
        snprintf(format, formatlen, "qed");
        return 0;
    }
    if (sizeof head >= 16 && (memcmp(head, "WithoutFreeSpace", 16) == 0 || memcmp(head, "WithouFreSpacExt", 16) == 0)) {
        snprintf(format, formatlen, "parallels");
        return 0;
    }
    if (sizeof head >= 22 && memcmp(head, "Bochs Virtual HD Image", 22) == 0) {
        snprintf(format, formatlen, "bochs");
        return 0;
    }
    if (sizeof head >= 8 && memcmp(head, "conectix", 8) == 0) {
        snprintf(format, formatlen, "vhd");
        if (size_out) {
            uint64_t v = header_size_if_known(head, sizeof head, head, format);
            if (v)
                *size_out = v;
        }
        return 0;
    }
    if (size >= 512 && memcmp(tail, "conectix", 8) == 0) {
        snprintf(format, formatlen, "vhd");
        if (size_out) {
            uint64_t v = header_size_if_known(head, sizeof head, tail, format);
            if (v)
                *size_out = v;
        }
        return 0;
    }
    if (size > 512 && memcmp(tail, "koly", 4) == 0) {
        snprintf(format, formatlen, "dmg");
        return 0;
    }
    if (size >= 0x8006 && marker_at(path, 0x8001, "CD001", 5)) {
        snprintf(format, formatlen, "iso");
        return 0;
    }
    memset(splits, 0, sizeof splits);
    nsplits = discover_splits(path, splits, 8);
    for (i = 0; i < nsplits; i++)
        free(splits[i]);
    if (nsplits > 1) {
        snprintf(format, formatlen, "split");
        if (size_out)
            *size_out = 0;
        return 0;
    }
    snprintf(format, formatlen, "raw");
    return 0;
}

static void image_free(fm_image *img)
{
    int i;
    if (!img)
        return;
    fm_ewf_close(img->ewf);
    img->ewf = NULL;
    fm_aff_close(img->aff);
    img->aff = NULL;
    fm_vdisk_close(img->vdisk);
    img->vdisk = NULL;
    if (img->split_fds) {
        for (i = 0; i < img->nsplits; i++) {
            if (img->split_fds[i] >= 0)
                close(img->split_fds[i]);
        }
        free(img->split_fds);
        free(img->split_end);
    }
    if (img->fd >= 0)
        close(img->fd);
    free(img);
}

static fm_image *image_new(const char *format)
{
    fm_image *img = calloc(1, sizeof *img);
    if (!img)
        return NULL;
    img->fd = -1;
    snprintf(img->format, sizeof img->format, "%s", format);
    return img;
}

#define FM_RO_MAX 16
static char g_ro_set[FM_RO_MAX][FM_PATH_MAX];
static int g_nro_set;

static void remember_ro(const char *path)
{
    int i;
    if (!path || !path[0] || g_nro_set >= FM_RO_MAX)
        return;
    for (i = 0; i < g_nro_set; i++) {
        if (strcmp(g_ro_set[i], path) == 0)
            return;
    }
    snprintf(g_ro_set[g_nro_set], sizeof g_ro_set[0], "%s", path);
    g_nro_set++;
}

void fm_block_restore_rw(void)
{
    int i;
    int off = 0;
    for (i = 0; i < g_nro_set; i++) {
        int fd = open(g_ro_set[i], O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            ioctl(fd, BLKROSET, &off);
            close(fd);
        }
        g_ro_set[i][0] = '\0';
    }
    g_nro_set = 0;
}

int fm_block_force_ro(const char *path, char *err, size_t errlen)
{
    struct stat st;
    char sys[80];
    int fd;
    int on = 1;
    FILE *f;

    if (stat(path, &st) != 0 || !S_ISBLK(st.st_mode))
        return 0;
    snprintf(sys, sizeof sys, "/sys/dev/block/%u:%u/ro", major(st.st_rdev), minor(st.st_rdev));
    f = fopen(sys, "r");
    if (f) {
        int c = fgetc(f);
        fclose(f);
        if (c == '1')
            return 0;
    }
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (err && errlen)
            snprintf(err, errlen, "cannot open %s read-only: %s", path, strerror(errno));
        return -1;
    }
    if (ioctl(fd, BLKROSET, &on) != 0) {
        int saved = errno;
        close(fd);
        if (geteuid() == 0) {
            if (err && errlen)
                snprintf(err, errlen, "cannot set %s read-only: %s", path, strerror(saved));
            return -1;
        }
        return 0;
    }
    close(fd);
    f = fopen(sys, "r");
    if (f) {
        int c = fgetc(f);
        fclose(f);
        if (c == '1') {
            remember_ro(path);
            return 0;
        }
    }
    if (geteuid() == 0) {
        if (err && errlen)
            snprintf(err, errlen, "%s did not stay read-only", path);
        return -1;
    }
    remember_ro(path);
    return 0;
}

int fm_source_md5(const char *path, char out[33], char *err, size_t errlen)
{
    fm_image *img;
    uint8_t head[65536];
    uint64_t size = 0;
    fm_hash hash;
    char sha1[41];
    int n;

    if (!out)
        return -1;
    out[0] = '\0';
    if (fm_ewf_media_md5(path, out, err, errlen) == 0)
        return 0;
    img = fm_image_open(path, NULL, err, errlen);
    if (!img)
        return -1;
    size = fm_image_size(img);
    n = fm_image_pread(img, head, sizeof head, 0);
    fm_image_close(img);
    if (n < 0)
        n = 0;
    fm_hash_init(&hash);
    fm_hash_update(&hash, path, strlen(path));
    fm_hash_update(&hash, &size, sizeof size);
    if (n > 0)
        fm_hash_update(&hash, head, (size_t)n);
    fm_hash_hex(&hash, out, sha1);
    return out[0] ? 0 : -1;
}

static int open_block_or_raw(fm_image *img, const char *path, int block, char *err, size_t errlen)
{
    struct stat st;
    img->fd = open(path, O_RDONLY | O_CLOEXEC);
    if (img->fd < 0) {
        snprintf(err, errlen, "open %s: %s", path, strerror(errno));
        return -1;
    }
    if (fstat(img->fd, &st) != 0) {
        snprintf(err, errlen, "stat %s: %s", path, strerror(errno));
        return -1;
    }
    if (block || S_ISBLK(st.st_mode)) {
        uint64_t bytes = 0;
        if (fm_block_force_ro(path, err, errlen) != 0)
            return -1;
        if (ioctl(img->fd, BLKGETSIZE64, &bytes) != 0) {
            snprintf(err, errlen, "cannot read size of %s: %s", path, strerror(errno));
            return -1;
        }
        img->size = bytes;
        snprintf(img->format, sizeof img->format, "block");
        return 0;
    }
    if (!S_ISREG(st.st_mode)) {
        snprintf(err, errlen, "%s is not a regular file", path);
        return -1;
    }
    img->size = (uint64_t)st.st_size;
    return 0;
}

static int open_split(fm_image *img, const char *path, char *err, size_t errlen)
{
    char *names[4096];
    int n;
    int i;
    uint64_t total = 0;

    memset(names, 0, sizeof names);
    n = discover_splits(path, names, 4096);
    if (n <= 0) {
        snprintf(err, errlen, "no split segments found for %s", path);
        return -1;
    }
    img->split_fds = calloc((size_t)n, sizeof(int));
    img->split_end = calloc((size_t)n, sizeof(uint64_t));
    if (!img->split_fds || !img->split_end) {
        snprintf(err, errlen, "out of memory");
        for (i = 0; i < n; i++)
            free(names[i]);
        return -1;
    }
    img->nsplits = n;
    for (i = 0; i < n; i++)
        img->split_fds[i] = -1;
    for (i = 0; i < n; i++) {
        struct stat st;
        img->split_fds[i] = open(names[i], O_RDONLY | O_CLOEXEC);
        if (img->split_fds[i] < 0 || fstat(img->split_fds[i], &st) != 0) {
            snprintf(err, errlen, "open %s: %s", names[i], strerror(errno));
            if (img->split_fds[i] >= 0) {
                close(img->split_fds[i]);
                img->split_fds[i] = -1;
            }
            for (; i < n; i++)
                free(names[i]);
            return -1;
        }
        total += (uint64_t)st.st_size;
        img->split_end[i] = total;
        free(names[i]);
    }
    img->size = total;
    return 0;
}

static int open_ewf(fm_image *img, const char *path, char *err, size_t errlen)
{
    img->ewf = fm_ewf_open(path, &img->size, err, errlen);
    return img->ewf ? 0 : -1;
}

fm_image *fm_image_open(const char *path, const char *format_force, char *err, size_t errlen)
{
    char detected[16];
    uint64_t hinted = 0;
    const char *format;
    fm_image *img;

    err[0] = '\0';
    if (format_force && format_force[0] && strcmp(format_force, "auto") != 0) {
        snprintf(detected, sizeof detected, "%s", format_force);
    } else if (fm_detect_format(path, detected, sizeof detected, &hinted, err, errlen) != 0) {
        return NULL;
    }
    format = detected;
    if (strcmp(format, "iso") == 0)
        format = "raw";
    if (fm_format_wrapped(format)) {
        snprintf(err, errlen, "format %s must be opened through its decoder", detected);
        return NULL;
    }
    img = image_new(format);
    if (!img) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    if (strcmp(format, "ewf") == 0) {
        if (open_ewf(img, path, err, errlen) != 0) {
            image_free(img);
            return NULL;
        }
    } else if (strcmp(format, "split") == 0) {
        if (open_split(img, path, err, errlen) != 0) {
            image_free(img);
            return NULL;
        }
    } else if (strcmp(format, "block") == 0 || strcmp(format, "raw") == 0) {
        if (open_block_or_raw(img, path, strcmp(format, "block") == 0, err, errlen) != 0) {
            image_free(img);
            return NULL;
        }
    } else if (strcmp(format, "aff") == 0) {
        img->aff = fm_aff_open(path, &img->size, err, errlen);
        if (!img->aff) {
            image_free(img);
            return NULL;
        }
    } else if (fm_qemu_name(format)) {
        img->vdisk = fm_vdisk_open(path, format, &img->size, err, errlen);
        if (!img->vdisk) {
            image_free(img);
            return NULL;
        }
    } else {
        snprintf(err, errlen, "unsupported format %s", format);
        image_free(img);
        return NULL;
    }
    return img;
}

void fm_image_close(fm_image *img)
{
    image_free(img);
}

int fm_image_pread(fm_image *img, void *buf, size_t n, uint64_t off)
{
    if (!img || (!buf && n))
        return -1;
    if (n == 0)
        return 0;
    if (off >= img->size)
        return 0;
    if (n > img->size - off)
        n = (size_t)(img->size - off);

    if (strcmp(img->format, "split") == 0) {
        uint8_t *p = buf;
        size_t got = 0;
        while (got < n) {
            uint64_t cur = off + got;
            uint64_t prev = 0;
            int i;
            size_t chunk;
            int r;
            for (i = 0; i < img->nsplits; i++) {
                if (cur < img->split_end[i])
                    break;
                prev = img->split_end[i];
            }
            if (i >= img->nsplits)
                break;
            chunk = n - got;
            if (cur + chunk > img->split_end[i])
                chunk = (size_t)(img->split_end[i] - cur);
            r = pread_full_fd(img->split_fds[i], p + got, chunk, cur - prev);
            if (r < 0)
                return -1;
            if (r == 0)
                break;
            got += (size_t)r;
        }
        return (int)got;
    }

    if (img->ewf)
        return fm_ewf_pread(img->ewf, buf, n, off);
    if (img->aff)
        return fm_aff_pread(img->aff, buf, n, off);
    if (img->vdisk)
        return fm_vdisk_pread(img->vdisk, buf, n, off);
    return pread_full_fd(img->fd, buf, n, off);
}

int fm_nbd_connect(const char *image, const char *qemu_format, char *dev, size_t devlen,
                   pid_t *pid_out, char *err, size_t errlen)
{
    pid_t pid;
    char logpath[] = "/tmp/fmnt-nbd-XXXXXX";
    int logfd;
    int st = 0;

    snprintf(err, errlen, "this image format is opened by the in-tree reader");
    (void)image;
    (void)qemu_format;
    (void)dev;
    (void)devlen;
    (void)pid_out;
    return -1;
    if (!fm_have_cmd("qemu-nbd")) {
        snprintf(err, errlen,
                 "qemu-nbd is required for this image (Arch: qemu-img, Debian: qemu-utils)");
        return -1;
    }
    if (fm_nbd_find_free(dev, devlen, err, errlen) != 0)
        return -1;
    logfd = mkstemp(logpath);
    if (logfd < 0) {
        fm_nbd_claim_done();
        snprintf(err, errlen, "cannot create nbd log: %s", strerror(errno));
        return -1;
    }
    pid = fork();
    if (pid < 0) {
        fm_nbd_claim_done();
        snprintf(err, errlen, "fork: %s", strerror(errno));
        close(logfd);
        unlink(logpath);
        return -1;
    }
    if (pid == 0) {
        dup2(logfd, STDOUT_FILENO);
        dup2(logfd, STDERR_FILENO);
        close(logfd);
        setsid();
        execlp("qemu-nbd", "qemu-nbd", "--read-only", "--cache=none", "--format", qemu_format,
               "--connect", dev, image, (char *)NULL);
        perror("qemu-nbd");
        _exit(127);
    }
    close(logfd);
    if (fm_nbd_wait_connected(dev, pid, err, errlen) != 0) {
        FILE *f = fopen(logpath, "r");
        char msg[400];
        msg[0] = '\0';
        if (f) {
            if (!fgets(msg, sizeof msg, f))
                msg[0] = '\0';
            fclose(f);
        }
        fm_trim_trailing(msg);
        if (msg[0])
            snprintf(err, errlen, "qemu-nbd failed: %s", msg);
        fm_nbd_claim_done();
        fm_nbd_disconnect(dev);
        kill(pid, SIGTERM);
        waitpid(pid, &st, 0);
        unlink(logpath);
        return -1;
    }
    fm_nbd_claim_done();
    if (pid_out)
        *pid_out = pid;
    unlink(logpath);
    return 0;
}

int fm_nbd_disconnect(const char *dev)
{
    int fd;
    char *argv[] = {"qemu-nbd", "--disconnect", (char *)dev, NULL};

    if (!dev || !dev[0])
        return 0;
    fm_nbd_stop_kernel_md(dev);
    fd = open(dev, O_RDWR | O_CLOEXEC);
    if (fd >= 0) {
        int rc = ioctl(fd, NBD_DISCONNECT);
        close(fd);
        if (rc == 0)
            return 0;
    }
    (void)argv;
    return -1;
}
