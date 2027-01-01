#include "internal.h"

#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <zlib.h>

struct blob {
    uint8_t *data;
    size_t len;
};

static int blob_read(void *ctx, void *buf, size_t n, uint64_t off)
{
    struct blob *b = ctx;
    if (off >= b->len)
        return 0;
    if (off + n > b->len)
        n = (size_t)(b->len - off);
    memcpy(buf, b->data + off, n);
    return (int)n;
}

static int fail(int *errors, const char *msg)
{
    fprintf(stderr, "self-test: %s\n", msg);
    (*errors)++;
    return 0;
}

static void sb_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

/* The fields of an ext4 superblock that mke2fs always fills in, for a 4 MiB volume with
   1 KiB blocks. The signature alone is not taken for a file system. */
static void put_ext4_sb(uint8_t *sb)
{
    sb_le32(sb + 0, 1024);   /* inodes */
    sb_le32(sb + 4, 4096);   /* blocks */
    sb_le32(sb + 20, 1);     /* first data block */
    sb_le32(sb + 24, 0);     /* block size 1 KiB */
    sb_le32(sb + 32, 8192);  /* blocks per group */
    sb_le32(sb + 40, 1024);  /* inodes per group */
    sb[56] = 0x53;
    sb[57] = 0xef;
    sb[58] = 1;              /* clean */
    sb[60] = 1;              /* continue on errors */
    sb_le32(sb + 76, 1);     /* dynamic revision */
    sb[96] = 0x40;           /* extents */
}

static void put_mbr_sig(uint8_t *disk)
{
    disk[510] = 0x55;
    disk[511] = 0xaa;
}

static void put_part(uint8_t *ent, uint8_t type, uint32_t start, uint32_t count)
{
    memset(ent, 0, 16);
    ent[0] = 0x00;
    ent[4] = type;
    ent[8] = (uint8_t)(start & 0xff);
    ent[9] = (uint8_t)((start >> 8) & 0xff);
    ent[10] = (uint8_t)((start >> 16) & 0xff);
    ent[11] = (uint8_t)((start >> 24) & 0xff);
    ent[12] = (uint8_t)(count & 0xff);
    ent[13] = (uint8_t)((count >> 8) & 0xff);
    ent[14] = (uint8_t)((count >> 16) & 0xff);
    ent[15] = (uint8_t)((count >> 24) & 0xff);
}

static int test_mbr_and_fat(void)
{
    enum { N = 8 * 1024 * 1024 };
    uint8_t *disk = calloc(1, N);
    struct blob b;
    fm_part_table t;
    int errors = 0;

    if (!disk)
        return 1;
    b.data = disk;
    b.len = N;
    put_part(disk + 0x1be, 0x83, 2048, 4096);
    put_mbr_sig(disk);
    put_ext4_sb(disk + 2048 * 512 + 1024);
    fm_part_scan(blob_read, &b, N, &t);
    if (strcmp(t.scheme, "mbr") != 0 || t.nparts != 1 || t.parts[0].number != 1)
        fail(&errors, "MBR partition was not found");
    if (t.parts[0].start != 2048ull * 512 || strcmp(t.parts[0].fs_guess, "ext4") != 0)
        fail(&errors, "MBR Linux partition was not identified as ext4");

    memset(disk, 0, N);
    memcpy(disk + 0x52, "FAT32   ", 8);
    put_mbr_sig(disk);
    fm_part_scan(blob_read, &b, N, &t);
    if (!t.whole_disk || strcmp(t.parts[0].fs_guess, "vfat") != 0)
        fail(&errors, "FAT boot sector was treated as a partition table");

    memset(disk, 0, N);
    memcpy(disk + 3, "NTFS    ", 8);
    put_mbr_sig(disk);
    fm_part_scan(blob_read, &b, N, &t);
    if (!t.whole_disk || strcmp(t.parts[0].fs_guess, "ntfs") != 0)
        fail(&errors, "NTFS image was not treated as a whole disk");

    free(disk);
    return errors;
}

static int test_extended(void)
{
    enum { N = 16 * 1024 * 1024 };
    uint8_t *disk = calloc(1, N);
    struct blob b;
    fm_part_table t;
    int errors = 0;
    uint32_t ext_start = 8192;
    uint8_t *ebr;

    if (!disk)
        return 1;
    b.data = disk;
    b.len = N;
    put_part(disk + 0x1be, 0x83, 2048, 2048);
    put_part(disk + 0x1ce, 0x05, ext_start, 8192);
    put_mbr_sig(disk);
    ebr = disk + ext_start * 512;
    put_part(ebr + 0x1be, 0x83, 2048, 1024);
    put_mbr_sig(ebr);
    fm_part_scan(blob_read, &b, N, &t);
    if (t.nparts < 3)
        fail(&errors, "extended partition did not yield a logical partition");
    else if (t.parts[2].number != 5)
        fail(&errors, "logical partition number is not 5");
    else if (t.parts[2].start != (ext_start + 2048ull) * 512)
        fail(&errors, "logical partition offset is wrong");
    free(disk);
    return errors;
}

static void write_guid(uint8_t *dst, const char *hex)
{
    int order[16] = {3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15};
    int i;
    for (i = 0; i < 16; i++) {
        unsigned int v;
        sscanf(hex + order[i] * 2, "%2x", &v);
        dst[i] = (uint8_t)v;
    }
}

static int test_gpt(void)
{
    enum { N = 4 * 1024 * 1024 };
    uint8_t *disk = calloc(1, N);
    struct blob b;
    fm_part_table t;
    int errors = 0;
    uint8_t *hdr;
    uint8_t *ent;

    if (!disk)
        return 1;
    b.data = disk;
    b.len = N;
    put_part(disk + 0x1be, 0xee, 1, 8191);
    put_mbr_sig(disk);
    hdr = disk + 512;
    memcpy(hdr, "EFI PART", 8);
    hdr[72] = 2;
    hdr[80] = 1;
    hdr[84] = 128;
    ent = disk + 1024;
    write_guid(ent, "0fc63daf848347728e793d69d8477de4");
    ent[32] = 0x00;
    ent[33] = 0x08;
    ent[40] = 0xff;
    ent[41] = 0x0f;
    fm_part_scan(blob_read, &b, N, &t);
    if (strcmp(t.scheme, "gpt") != 0 || t.nparts != 1)
        fail(&errors, "GPT partition was not found");
    else if (strcmp(t.parts[0].type_name, "Linux filesystem") != 0)
        fail(&errors, "GPT Linux type GUID was not recognized");
    else if (t.parts[0].start != 2048ull * 512)
        fail(&errors, "GPT start LBA was not decoded");
    free(disk);
    return errors;
}

static int test_detect_file(void)
{
    char dir[] = "/tmp/fmnt-self-XXXXXX";
    char path[256];
    char format[16];
    uint64_t size = 0;
    char err[128];
    FILE *f;
    uint8_t qcow[64];
    int errors = 0;
    uint8_t *mk;

    if (!mkdtemp(dir))
        return fail(&errors, "mkdtemp failed");
    snprintf(path, sizeof path, "%s/disk.qcow2", dir);
    memset(qcow, 0, sizeof qcow);
    memcpy(qcow, "QFI\xfb", 4);
    qcow[4] = 0;
    qcow[5] = 0;
    qcow[6] = 0;
    qcow[7] = 3;
    qcow[24] = 0;
    qcow[25] = 0;
    qcow[26] = 0;
    qcow[27] = 0;
    qcow[28] = 0;
    qcow[29] = 0;
    qcow[30] = 0x10;
    qcow[31] = 0;
    f = fopen(path, "wb");
    if (!f)
        return fail(&errors, "cannot write qcow header");
    fwrite(qcow, 1, sizeof qcow, f);
    fclose(f);
    if (fm_detect_format(path, format, sizeof format, &size, err, sizeof err) != 0)
        fail(&errors, "qcow2 detection failed");
    else if (strcmp(format, "qcow2") != 0 || size != 0x1000)
        fail(&errors, "qcow2 virtual size was wrong");

    snprintf(path, sizeof path, "%s/disk.E01", dir);
    f = fopen(path, "wb");
    if (f) {
        uint8_t evf[16] = {'E', 'V', 'F', 0x09, 0x0d, 0x0a, 0xff, 0x00};
        fwrite(evf, 1, sizeof evf, f);
        fclose(f);
        if (fm_detect_format(path, format, sizeof format, &size, err, sizeof err) != 0 ||
            strcmp(format, "ewf") != 0)
            fail(&errors, "EWF magic was not detected");
    }

    snprintf(path, sizeof path, "%s/img.001", dir);
    mk = calloc(1, 1024);
    f = fopen(path, "wb");
    if (f && mk) {
        fwrite(mk, 1, 1024, f);
        fclose(f);
        snprintf(path, sizeof path, "%s/img.002", dir);
        f = fopen(path, "wb");
        if (f) {
            fwrite(mk, 1, 512, f);
            fclose(f);
        }
        snprintf(path, sizeof path, "%s/img.001", dir);
        if (fm_detect_format(path, format, sizeof format, &size, err, sizeof err) != 0 ||
            strcmp(format, "split") != 0)
            fail(&errors, "split raw images were not detected");
    }
    free(mk);

    snprintf(path, sizeof path, "%s/plain.gz", dir);
    {
        uint8_t raw[1024];
        gzFile gz;
        char work[256];
        char opened[256];
        char note[128];
        char kind[16];
        int tree = 0;
        struct stat st;
        memset(raw, 0, sizeof raw);
        raw[510] = 0x55;
        raw[511] = 0xAA;
        gz = gzopen(path, "wb");
        if (!gz || gzwrite(gz, raw, sizeof raw) != (int)sizeof raw) {
            if (gz)
                gzclose(gz);
            fail(&errors, "cannot write gzip image");
        } else {
            gzclose(gz);
            if (fm_detect_format(path, format, sizeof format, &size, err, sizeof err) != 0 || strcmp(format, "gz") != 0)
                fail(&errors, "gzip was not detected");
            snprintf(work, sizeof work, "%s/u", dir);
            if (fm_mkdir_p(work, 0700) != 0 ||
                fm_unwrap(path, work, NULL, opened, sizeof opened, &tree, kind, sizeof kind, note, sizeof note, err,
                          sizeof err) != 0 ||
                tree || strcmp(kind, "raw") != 0 || strstr(note, "gzip") == NULL || stat(opened, &st) != 0 ||
                st.st_size != (off_t)sizeof raw)
                fail(&errors, "gzip was not decompressed to the raw image");
        }
    }
    snprintf(path, sizeof path, "%s/disk.zip", dir);
    f = fopen(path, "wb");
    if (f) {
        fwrite("PK\x03\x04", 1, 4, f);
        fclose(f);
        if (fm_detect_format(path, format, sizeof format, &size, err, sizeof err) != 0 || strcmp(format, "zip") != 0 ||
            fm_container_kind(path) != 1)
            fail(&errors, "zip was not detected");
    }
    snprintf(path, sizeof path, "%s/ntfs-boot", dir);
    {
        uint8_t boot[8192];
        memset(boot, 0, sizeof boot);
        memcpy(boot + 3, "NTFS    ", 8);
        boot[0x0B] = 0x00;
        boot[0x0C] = 0x02;
        boot[0x28] = 0x00;
        boot[0x29] = 0x00;
        boot[0x2A] = 0x10;
        boot[510] = 0x55;
        boot[511] = 0xAA;
        if (fm_write_text(path, "", 0644) == 0) {
            int fd = open(path, O_WRONLY | O_TRUNC | O_CLOEXEC);
            if (fd < 0 || write(fd, boot, sizeof boot) != (ssize_t)sizeof boot)
                fail(&errors, "cannot write an NTFS boot sector file");
            else if (fm_container_kind(path) != 0)
                fail(&errors, "an NTFS $Boot file was treated as a disk image");
            else if (fm_unknown_container(path) != 0)
                fail(&errors, "an NTFS $Boot file was treated as an unknown container");
            if (fd >= 0)
                close(fd);
        }
    }
    snprintf(path, sizeof path, "%s/secret.img", dir);
    {
        uint8_t blob[65536];
        memset(blob, 0, sizeof blob);
        memcpy(blob, "NOTADISK", 8);
        f = fopen(path, "wb");
        if (!f || fwrite(blob, 1, sizeof blob, f) != sizeof blob)
            fail(&errors, "cannot write an unknown container file");
        else if (fm_container_kind(path) != 0 || fm_unknown_container(path) != 1)
            fail(&errors, "an unknown .img container was not recognized");
        if (f)
            fclose(f);
    }
    snprintf(path, sizeof path, "%s/disk.iso", dir);
    {
        uint8_t *iso = calloc(1, 0x8006);
        f = iso ? fopen(path, "wb") : NULL;
        if (f) {
            memcpy(iso + 0x8001, "CD001", 5);
            fwrite(iso, 1, 0x8006, f);
            fclose(f);
            if (fm_detect_format(path, format, sizeof format, &size, err, sizeof err) != 0 ||
                strcmp(format, "iso") != 0 || fm_container_kind(path) != 2)
                fail(&errors, "ISO 9660 was not detected");
        } else {
            fail(&errors, "cannot write iso image");
        }
        free(iso);
    }
    snprintf(path, sizeof path, "%s/disk.qed", dir);
    f = fopen(path, "wb");
    if (f) {
        fwrite("QED", 1, 4, f);
        fclose(f);
        if (fm_detect_format(path, format, sizeof format, &size, err, sizeof err) != 0 || strcmp(format, "qed") != 0 ||
            fm_container_kind(path) != 2)
            fail(&errors, "qed was not detected");
    }
    snprintf(path, sizeof path, "%s/disk.hdd", dir);
    f = fopen(path, "wb");
    if (f) {
        fwrite("WithoutFreeSpace", 1, 16, f);
        fclose(f);
        if (fm_detect_format(path, format, sizeof format, &size, err, sizeof err) != 0 ||
            strcmp(format, "parallels") != 0)
            fail(&errors, "parallels was not detected");
    }
    fm_rm_tree(dir);
    return errors;
}

struct bb {
    uint8_t *d;
    size_t n;
    size_t cap;
};

static int bb_add(struct bb *b, const void *p, size_t n)
{
    if (b->n + n > b->cap) {
        size_t cap = b->cap ? b->cap * 2 : 256;
        uint8_t *next;
        while (cap < b->n + n)
            cap *= 2;
        next = realloc(b->d, cap);
        if (!next)
            return -1;
        b->d = next;
        b->cap = cap;
    }
    if (n)
        memcpy(b->d + b->n, p, n);
    b->n += n;
    return 0;
}

static void bb_store32(struct bb *b, size_t at, uint32_t v)
{
    b->d[at] = (uint8_t)v;
    b->d[at + 1] = (uint8_t)(v >> 8);
    b->d[at + 2] = (uint8_t)(v >> 16);
    b->d[at + 3] = (uint8_t)(v >> 24);
}

static void bb_store64(struct bb *b, size_t at, uint64_t v)
{
    int i;
    for (i = 0; i < 8; i++)
        b->d[at + i] = (uint8_t)(v >> (8 * i));
}

static size_t bb_section(struct bb *b, const char *type)
{
    uint8_t desc[76];
    size_t at = b->n;
    memset(desc, 0, sizeof desc);
    memcpy(desc, type, strlen(type));
    bb_add(b, desc, sizeof desc);
    return at;
}

static void bb_finish(struct bb *b, size_t at, int terminal)
{
    uint64_t next = terminal ? at : b->n;
    uint32_t sum;
    bb_store64(b, at + 16, next);
    bb_store64(b, at + 24, b->n - at);
    sum = (uint32_t)adler32(1, b->d + at, 72);
    bb_store32(b, at + 72, sum);
}

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void put64(uint8_t *p, uint64_t v)
{
    int i;
    for (i = 0; i < 8; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}

static int write_file(const char *path, const uint8_t *data, size_t n)
{
    FILE *f = fopen(path, "wb");
    if (!f)
        return -1;
    if (fwrite(data, 1, n, f) != n) {
        fclose(f);
        return -1;
    }
    fclose(f);
    return 0;
}

static int test_ewf_roundtrip(void)
{
    char dir[] = "/tmp/fmnt-ewf-XXXXXX";
    char path[512];
    char err[256];
    char format[16];
    uint64_t size = 0;
    struct bb image = {0};
    uint8_t hdr[13] = {'E', 'V', 'F', 0x09, 0x0d, 0x0a, 0xff, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00};
    uint8_t vol[1052];
    uint8_t chunk0[512];
    uint8_t chunk1[512];
    uint8_t compressed[1024];
    uLongf clen = sizeof compressed;
    uint8_t table[24 + 8 + 4];
    size_t sec;
    size_t sectors_data;
    size_t c0;
    size_t c1;
    uint32_t sum;
    fm_image *img;
    uint8_t got[1024];
    int errors = 0;
    int i;

    if (!mkdtemp(dir))
        return fail(&errors, "mkdtemp failed");
    memset(chunk0, 0x11, sizeof chunk0);
    memset(chunk1, 0x22, sizeof chunk1);
    if (compress(compressed, &clen, chunk1, sizeof chunk1) != Z_OK)
        return fail(&errors, "zlib compress failed");
    bb_add(&image, hdr, sizeof hdr);
    {
        const char *text = "1\nmain\nc\tn\ta\te\nCASE\tEV\tDESC\tEX\n";
        uint8_t packed[256];
        uLongf packed_len = sizeof packed;
        if (compress(packed, &packed_len, (const Bytef *)text, (uLong)strlen(text)) != Z_OK)
            return fail(&errors, "zlib compress failed");
        sec = bb_section(&image, "header");
        bb_add(&image, packed, packed_len);
        bb_finish(&image, sec, 0);
    }
    memset(vol, 0, sizeof vol);
    vol[0] = 0x01;
    put32(vol + 4, 2);
    put32(vol + 8, 1);
    put32(vol + 12, 512);
    put64(vol + 16, 2);
    sum = (uint32_t)adler32(1, vol, 1048);
    put32(vol + 1048, sum);
    sec = bb_section(&image, "volume");
    bb_add(&image, vol, sizeof vol);
    bb_finish(&image, sec, 0);

    sec = bb_section(&image, "sectors");
    sectors_data = image.n;
    c0 = sectors_data;
    bb_add(&image, chunk0, sizeof chunk0);
    sum = (uint32_t)adler32(1, chunk0, sizeof chunk0);
    bb_add(&image, &sum, 4);
    c1 = image.n;
    bb_add(&image, compressed, clen);
    bb_finish(&image, sec, 0);

    memset(table, 0, sizeof table);
    put32(table, 2);
    sum = (uint32_t)adler32(1, table, 20);
    put32(table + 20, sum);
    put32(table + 24, (uint32_t)c0);
    put32(table + 28, (uint32_t)c1 | 0x80000000u);
    sum = (uint32_t)adler32(1, table + 24, 8);
    put32(table + 32, sum);
    sec = bb_section(&image, "table");
    bb_add(&image, table, sizeof table);
    bb_finish(&image, sec, 0);
    {
        uint8_t hash[16];
        int k;
        for (k = 0; k < 16; k++)
            hash[k] = (uint8_t)(k + 1);
        sec = bb_section(&image, "hash");
        bb_add(&image, hash, sizeof hash);
        bb_finish(&image, sec, 0);
    }
    sec = bb_section(&image, "done");
    bb_finish(&image, sec, 1);

    snprintf(path, sizeof path, "%s/disk.E01", dir);
    if (write_file(path, image.d, image.n) != 0)
        fail(&errors, "cannot write synthetic E01");
    if (fm_detect_format(path, format, sizeof format, &size, err, sizeof err) != 0 || strcmp(format, "ewf") != 0)
        fail(&errors, "synthetic E01 was not detected");
    img = fm_image_open(path, NULL, err, sizeof err);
    if (!img)
        fail(&errors, "synthetic E01 did not open");
    else if (fm_image_ewf_md5(img, err) != 0 || strcmp(err, "0102030405060708090a0b0c0d0e0f10") != 0)
        fail(&errors, "EWF metadata MD5 was not read");
    else if (fm_image_ewf_meta(img, err, sizeof err) != 0 || !strstr(err, "case_number\tCASE") ||
             !strstr(err, "examiner_name\tEX"))
        fail(&errors, "EWF header metadata was not read");
    else if (fm_image_size(img) != 1024)
        fail(&errors, "synthetic E01 size was wrong");
    else if (fm_image_pread(img, got, sizeof got, 0) != 1024)
        fail(&errors, "synthetic E01 read failed");
    else {
        for (i = 0; i < 512; i++) {
            if (got[i] != 0x11)
                break;
        }
        if (i != 512)
            fail(&errors, "uncompressed E01 chunk did not match");
        for (i = 512; i < 1024; i++) {
            if (got[i] != 0x22)
                break;
        }
        if (i != 1024)
            fail(&errors, "compressed E01 chunk did not match");
        if (fm_image_pread(img, got, 4, 510) != 4 || got[0] != 0x11 || got[1] != 0x11 || got[2] != 0x22 ||
            got[3] != 0x22)
            fail(&errors, "E01 read across chunks did not match");
    }
    fm_image_close(img);

    free(image.d);
    unlink(path);
    rmdir(dir);
    return errors;
}

static int test_ewf2_roundtrip(void)
{
    char dir[] = "/tmp/fmnt-ex-XXXXXX";
    char path[512];
    char err[256];
    struct bb image = {0};
    uint8_t hdr[32];
    char device[64];
    char kase[64];
    uint8_t *udev = NULL;
    uint8_t *ucase = NULL;
    size_t i;
    size_t dev_len;
    size_t case_len;
    uint8_t chunk[512];
    uint8_t table[80];
    uint32_t sum;
    size_t data_at;
    size_t desc;
    fm_image *img;
    uint8_t got[512];
    int errors = 0;

    if (!mkdtemp(dir))
        return fail(&errors, "mkdtemp failed");
    memset(hdr, 0, sizeof hdr);
    memcpy(hdr, "EVF2\r\n\x81\x00", 8);
    hdr[8] = 2;
    hdr[9] = 1;
    bb_add(&image, hdr, sizeof hdr);

    snprintf(device, sizeof device, "1\nmain\nts\tbp\n1\t512\n\n");
    snprintf(kase, sizeof kase, "1\nmain\nsb\ttb\n1\t1\n\n");
    dev_len = strlen(device) * 2 + 2;
    case_len = strlen(kase) * 2 + 2;
    udev = calloc(1, dev_len);
    ucase = calloc(1, case_len);
    if (!udev || !ucase)
        return fail(&errors, "out of memory");
    udev[0] = 0xff;
    udev[1] = 0xfe;
    for (i = 0; device[i]; i++)
        udev[2 + i * 2] = (uint8_t)device[i];
    ucase[0] = 0xff;
    ucase[1] = 0xfe;
    for (i = 0; kase[i]; i++)
        ucase[2 + i * 2] = (uint8_t)kase[i];

    desc = image.n;
    bb_add(&image, udev, dev_len);
    while ((image.n - desc) % 16)
        bb_add(&image, "", 1);
    data_at = image.n;
    {
        uint8_t d[64];
        memset(d, 0, sizeof d);
        put32(d, 1);
        put64(d + 8, 0);
        put64(d + 16, data_at - desc);
        put32(d + 24, 64);
        sum = (uint32_t)adler32(1, d, 60);
        put32(d + 60, sum);
        bb_add(&image, d, sizeof d);
    }
    {
        size_t case_desc = image.n;
        size_t case_end;
        uint8_t d[64];
        bb_add(&image, ucase, case_len);
        while ((image.n - case_desc) % 16)
            bb_add(&image, "", 1);
        case_end = image.n;
        memset(d, 0, sizeof d);
        put32(d, 2);
        put64(d + 8, data_at);
        put64(d + 16, case_end - case_desc);
        put32(d + 24, 64);
        sum = (uint32_t)adler32(1, d, 60);
        put32(d + 60, sum);
        bb_add(&image, d, sizeof d);
        data_at = case_end;
    }
    memset(chunk, 0x41, sizeof chunk);
    {
        size_t sec_desc = image.n;
        size_t chunk_at;
        size_t sec_end;
        uint8_t d[64];
        chunk_at = image.n;
        bb_add(&image, chunk, sizeof chunk);
        sum = (uint32_t)adler32(1, chunk, sizeof chunk);
        bb_add(&image, &sum, 4);
        while (image.n % 16)
            bb_add(&image, "", 1);
        sec_end = image.n;
        memset(d, 0, sizeof d);
        put32(d, 3);
        put64(d + 8, data_at);
        put64(d + 16, sec_end - sec_desc);
        put32(d + 24, 64);
        sum = (uint32_t)adler32(1, d, 60);
        put32(d + 60, sum);
        bb_add(&image, d, sizeof d);

        memset(table, 0, sizeof table);
        put64(table, 0);
        put32(table + 8, 1);
        sum = (uint32_t)adler32(1, table, 16);
        put32(table + 16, sum);
        put64(table + 32, chunk_at);
        put32(table + 40, 512);
        put32(table + 44, 2);
        sum = (uint32_t)adler32(1, table + 32, 16);
        put32(table + 64, sum);
        {
            size_t tab_desc = image.n;
            uint8_t td[64];
            bb_add(&image, table, sizeof table);
            memset(td, 0, sizeof td);
            put32(td, 4);
            put64(td + 8, sec_end);
            put64(td + 16, 80);
            put32(td + 24, 64);
            sum = (uint32_t)adler32(1, td, 60);
            put32(td + 60, sum);
            bb_add(&image, td, sizeof td);
            (void)tab_desc;
        }
        {
            uint8_t done[64];
            size_t done_prev = image.n - 64;
            memset(done, 0, sizeof done);
            put32(done, 0x0f);
            put64(done + 8, done_prev);
            put32(done + 24, 64);
            sum = (uint32_t)adler32(1, done, 60);
            put32(done + 60, sum);
            bb_add(&image, done, sizeof done);
        }
    }

    snprintf(path, sizeof path, "%s/disk.Ex01", dir);
    if (write_file(path, image.d, image.n) != 0)
        fail(&errors, "cannot write synthetic Ex01");
    img = fm_image_open(path, NULL, err, sizeof err);
    if (!img) {
        fprintf(stderr, "self-test: Ex01 open: %s\n", err);
        fail(&errors, "synthetic Ex01 did not open");
    }
    else if (fm_image_size(img) != 512 || fm_image_pread(img, got, sizeof got, 0) != 512)
        fail(&errors, "synthetic Ex01 read failed");
    else {
        for (i = 0; i < 512; i++) {
            if (got[i] != 0x41)
                break;
        }
        if (i != 512)
            fail(&errors, "Ex01 chunk did not match");
    }
    if (img) {
        char meta[512];
        if (fm_image_ewf_meta(img, meta, sizeof meta) != 0 || !strstr(meta, "sectors_per_chunk\t1") ||
            !strstr(meta, "bytes_per_sector\t512"))
            fail(&errors, "EWF2 metadata was not read");
    }
    fm_image_close(img);
    free(image.d);
    free(udev);
    free(ucase);
    unlink(path);
    rmdir(dir);
    return errors;
}

static const uint8_t vss_guid[16] = {0x6b, 0x87, 0x08, 0x38, 0x76, 0xc1, 0x48, 0x4e,
                                     0xb7, 0xae, 0x04, 0x04, 0x6e, 0x6c, 0xc7, 0x52};

static uint8_t *vss_blank(void)
{
    uint8_t *v = calloc(1, 0x30000);
    if (!v)
        return NULL;
    memset(v, 0x11, 0x30000);
    memcpy(v + 0x1e00, vss_guid, 16);
    put32(v + 0x1e00 + 16, 1);
    put32(v + 0x1e00 + 20, 1);
    put64(v + 0x1e00 + 24, 0x1e00);
    put64(v + 0x1e00 + 48, 0x8000);
    memset(v + 0x8000, 0, 0x4000);
    memcpy(v + 0x8000, vss_guid, 16);
    put32(v + 0x8000 + 16, 1);
    put32(v + 0x8000 + 20, 2);
    put64(v + 0x8000 + 32, 0x8000);
    return v;
}

static void vss_entry2(uint8_t *e, const uint8_t id[16], uint64_t created)
{
    memset(e, 0, 128);
    put64(e, 2);
    put64(e + 8, 0x30000);
    memcpy(e + 16, id, 16);
    put64(e + 48, created);
}

static void vss_entry3(uint8_t *e, const uint8_t id[16], uint64_t list)
{
    memset(e, 0, 128);
    put64(e, 3);
    put64(e + 8, list);
    memcpy(e + 16, id, 16);
}

static void vss_list(uint8_t *b, uint64_t at)
{
    memset(b, 0, 0x4000);
    memcpy(b, vss_guid, 16);
    put32(b + 16, 1);
    put32(b + 20, 3);
    put64(b + 32, at);
}

static void vss_desc(uint8_t *e, uint64_t orig, uint64_t rel, uint64_t at, uint32_t flags, uint32_t bitmap)
{
    memset(e, 0, 32);
    put64(e, orig);
    put64(e + 8, rel);
    put64(e + 16, at);
    put32(e + 24, flags);
    put32(e + 28, bitmap);
}

static int test_vss_roundtrip(void)
{
    char dir[] = "/tmp/fmnt-vss-XXXXXX";
    char path[512];
    char err[256];
    char when[64];
    uint8_t ida[16];
    uint8_t idb[16];
    uint8_t *vol;
    uint8_t got[4096];
    fm_vss *vss = NULL;
    int errors = 0;
    int i;
    const uint64_t epoch = 116444736000000000ull;

    if (!mkdtemp(dir))
        return fail(&errors, "cannot make vss test directory");
    memset(ida, 0x41, sizeof ida);
    memset(idb, 0x42, sizeof idb);
    vol = vss_blank();
    if (!vol)
        return fail(&errors, "out of memory");
    vss_entry2(vol + 0x8000 + 128, idb, epoch + 3600ull * 10000000ull);
    vss_entry3(vol + 0x8000 + 256, idb, 0x20000);
    vss_entry2(vol + 0x8000 + 384, ida, epoch);
    vss_entry3(vol + 0x8000 + 512, ida, 0xc000);
    vss_list(vol + 0xc000, 0xc000);
    vss_desc(vol + 0xc000 + 128, 0x10000, 0, 0x18000, 0, 0);
    vss_list(vol + 0x20000, 0x20000);
    vss_desc(vol + 0x20000 + 128, 0x10000, 0, 0x1c000, 0, 0);
    memset(vol + 0x10000, 0x22, 0x4000);
    memset(vol + 0x14000, 0x55, 0x4000);
    memset(vol + 0x18000, 0x33, 0x4000);
    memset(vol + 0x1c000, 0x44, 0x4000);
    snprintf(path, sizeof path, "%s/two", dir);
    if (write_file(path, vol, 0x30000) != 0)
        fail(&errors, "cannot write two-store volume");
    err[0] = '\0';
    if (fm_vss_open(path, &vss, err, sizeof err) != 0 || !vss || fm_vss_count(vss) != 2)
        fail(&errors, "two shadow copies were not found");
    else if (fm_vss_pread(vss, 0, got, 16, 0x10000) != 0 || memcmp(got, "\x33\x33\x33\x33", 4) != 0)
        fail(&errors, "older shadow copy did not restore its block");
    else if (fm_vss_pread(vss, 1, got, 16, 0x10000) != 0 || got[0] != 0x44)
        fail(&errors, "newer shadow copy did not restore its block");
    else if (fm_vss_pread(vss, 0, got, 16, 0x14000) != 0 || got[0] != 0x55)
        fail(&errors, "unchanged block was not read from the current volume");
    else if (fm_vss_created(vss, 0, when, sizeof when) != 0 || strcmp(when, "1970-01-01 00:00:00 UTC") != 0)
        fail(&errors, "older shadow copy time was wrong");
    else if (fm_vss_created(vss, 1, when, sizeof when) != 0 || strcmp(when, "1970-01-01 01:00:00 UTC") != 0)
        fail(&errors, "newer shadow copy time was wrong");
    fm_vss_close(vss);
    vss = NULL;
    free(vol);

    vol = vss_blank();
    if (!vol)
        return fail(&errors, "out of memory");
    vss_entry2(vol + 0x8000 + 128, ida, epoch);
    vss_entry3(vol + 0x8000 + 256, ida, 0xc000);
    vss_entry2(vol + 0x8000 + 384, idb, epoch + 10000000ull);
    vss_entry3(vol + 0x8000 + 512, idb, 0x20000);
    vss_list(vol + 0xc000, 0xc000);
    vss_desc(vol + 0xc000 + 128, 0x10000, 0x14000, 0, 1, 0);
    vss_list(vol + 0x20000, 0x20000);
    vss_desc(vol + 0x20000 + 128, 0x14000, 0, 0x18000, 0, 0);
    memset(vol + 0x10000, 0x22, 0x4000);
    memset(vol + 0x18000, 0x66, 0x4000);
    snprintf(path, sizeof path, "%s/forward", dir);
    if (write_file(path, vol, 0x30000) != 0)
        fail(&errors, "cannot write forwarder volume");
    if (fm_vss_open(path, &vss, err, sizeof err) != 0 || !vss)
        fail(&errors, "forwarder volume did not open");
    else if (fm_vss_pread(vss, 0, got, 8, 0x10000) != 0 || got[0] != 0x66)
        fail(&errors, "forwarder did not read the next shadow copy");
    fm_vss_close(vss);
    vss = NULL;
    free(vol);

    vol = vss_blank();
    if (!vol)
        return fail(&errors, "out of memory");
    vss_entry2(vol + 0x8000 + 128, ida, epoch);
    vss_entry3(vol + 0x8000 + 256, ida, 0xc000);
    vss_list(vol + 0xc000, 0xc000);
    vss_desc(vol + 0xc000 + 128, 0x10000, 0, 0x18000, 0, 0);
    vss_desc(vol + 0xc000 + 160, 0x10000, 1, 0x1c000, 2, 0x0f);
    memset(vol + 0x10000, 0x22, 0x4000);
    memset(vol + 0x18000, 0x33, 0x4000);
    memset(vol + 0x1c000, 0x77, 0x4000);
    snprintf(path, sizeof path, "%s/overlay", dir);
    if (write_file(path, vol, 0x30000) != 0)
        fail(&errors, "cannot write overlay volume");
    if (fm_vss_open(path, &vss, err, sizeof err) != 0 || !vss)
        fail(&errors, "overlay volume did not open");
    else if (fm_vss_pread(vss, 0, got, sizeof got, 0x10000) != 0)
        fail(&errors, "overlay read failed");
    else {
        for (i = 0; i < 2048; i++) {
            if (got[i] != 0x77)
                break;
        }
        if (i != 2048)
            fail(&errors, "overlay sectors were not restored");
        for (; i < 4096; i++) {
            if (got[i] != 0x33)
                break;
        }
        if (i != 4096)
            fail(&errors, "overlay left the rest of the saved block unread");
    }
    fm_vss_close(vss);
    free(vol);

    snprintf(path, sizeof path, "%s/plain", dir);
    if (write_file(path, (const uint8_t *)"plain", 5) != 0)
        fail(&errors, "cannot write plain file");
    vss = (fm_vss *)1;
    if (fm_vss_open(path, &vss, err, sizeof err) != 0 || vss != NULL)
        fail(&errors, "a volume without shadow copies was not ignored");
    fm_vss_close(vss);
    unlink(path);
    snprintf(path, sizeof path, "%s/two", dir);
    unlink(path);
    snprintf(path, sizeof path, "%s/forward", dir);
    unlink(path);
    snprintf(path, sizeof path, "%s/overlay", dir);
    unlink(path);
    rmdir(dir);
    return errors;
}

static int test_raid_superblock(void)
{
    enum { N = 1024 * 1024 };
    uint8_t *disk = calloc(1, N);
    struct blob b;
    fm_part_table t;
    int errors = 0;

    if (!disk)
        return fail(&errors, "out of memory");
    b.data = disk;
    b.len = N;
    disk[4096] = 0xfc;
    disk[4097] = 0x4e;
    disk[4098] = 0x2b;
    disk[4099] = 0xa9;
    disk[4100] = 1;
    disk[4096 + 144] = 8; /* the superblock records the sector it sits in */
    fm_part_scan(blob_read, &b, N, &t);
    if (!t.whole_disk || t.nparts != 1 || strcmp(t.parts[0].fs_guess, "linux_raid_member") != 0)
        fail(&errors, "metadata 1.2 superblock was not recognized");

    memset(disk, 0, N);
    disk[0] = 0xfc;
    disk[1] = 0x4e;
    disk[2] = 0x2b;
    disk[3] = 0xa9;
    disk[4] = 1;
    fm_part_scan(blob_read, &b, N, &t);
    if (!t.whole_disk || strcmp(t.parts[0].fs_guess, "linux_raid_member") != 0)
        fail(&errors, "metadata 1.1 superblock was not recognized");

    memset(disk, 0, N);
    put_ext4_sb(disk + 1024);
    fm_part_scan(blob_read, &b, N, &t);
    if (strcmp(t.parts[0].fs_guess, "ext4") != 0)
        fail(&errors, "ext4 without RAID metadata was classified as something else");

    memset(disk, 0, N);
    put_ext4_sb(disk + 1024);
    {
        uint64_t sectors = (uint64_t)N / 512ull;
        uint64_t sb = ((sectors - 16ull) & ~7ull) * 512ull;
        disk[sb] = 0xfc;
        disk[sb + 1] = 0x4e;
        disk[sb + 2] = 0x2b;
        disk[sb + 3] = 0xa9;
        disk[sb + 4] = 1;
        sb_le32(disk + sb + 144, (uint32_t)(sb / 512));
    }
    fm_part_scan(blob_read, &b, N, &t);
    if (strcmp(t.parts[0].fs_guess, "linux_raid_member") != 0)
        fail(&errors, "metadata 1.0 member was mounted as the filesystem it contains");

    memset(disk, 0, N);
    put_ext4_sb(disk + 1024);
    {
        uint64_t sb = (N & ~(65536ull - 1)) - 65536;
        disk[sb] = 0xfc;
        disk[sb + 1] = 0x4e;
        disk[sb + 2] = 0x2b;
        disk[sb + 3] = 0xa9;
    }
    fm_part_scan(blob_read, &b, N, &t);
    if (strcmp(t.parts[0].fs_guess, "linux_raid_member") != 0)
        fail(&errors, "metadata 0.90 member was mounted as the filesystem it contains");

    memset(disk, 0, N);
    memcpy(disk + 3, "NTFS    ", 8);
    memcpy(disk + N - 512, "Intel Raid ISM Cfg Sig.", 23);
    fm_part_scan(blob_read, &b, N, &t);
    if (strcmp(t.parts[0].fs_guess, "isw_raid_member") != 0)
        fail(&errors, "IMSM member was classified as the filesystem at its start");
    free(disk);
    return errors;
}

static int test_parse_region(void)
{
    uint64_t off = 1;
    uint64_t len = 1;
    int errors = 0;

    int part = -1;
    if (fm_parse_region("4096", &off, &len, &part) != 0 || off != 4096 || len != 0 || part != 0)
        fail(&errors, "a plain integer was not taken as bytes");
    if (fm_parse_region("1M", &off, &len, &part) != 0 || off != 1024ull * 1024ull || len != 0 || part != 0)
        fail(&errors, "1M was not parsed");
    if (fm_parse_region("0x1000", &off, &len, &part) != 0 || off != 4096 || len != 0 || part != 0)
        fail(&errors, "hex offset was not parsed");
    if (fm_parse_region("2048s", &off, &len, &part) != 0 || off != 2048ull * 512ull)
        fail(&errors, "sector offset was not parsed");
    if (fm_parse_region("b4", &off, &len, &part) != 0 || off != 4ull * 512ull || part != 0)
        fail(&errors, "b4 was not block 4");
    if (fm_parse_region("B0x10", &off, &len, &part) != 0 || off != 16ull * 512ull)
        fail(&errors, "a hex block number was not parsed");
    if (fm_parse_region("p2", &off, &len, &part) != 0 || part != 2 || off != 0 || len != 0)
        fail(&errors, "p2 was not partition 2");
    if (fm_parse_region("P1:b4", &off, &len, &part) != 0 || part != 1 || len != 4ull * 512ull)
        fail(&errors, "a partition offset with a block length was not parsed");
    if (fm_parse_region("1M:32M", &off, &len, &part) != 0 || off != 1024ull * 1024ull || len != 32ull * 1024ull * 1024ull)
        fail(&errors, "offset:length was not parsed");
    if (fm_parse_region("1M+512", &off, &len, &part) != 0 || len != 512)
        fail(&errors, "offset+length was not parsed");
    if (fm_parse_region("1M:", &off, &len, &part) == 0 || fm_parse_region("", &off, &len, &part) == 0 ||
        fm_parse_region("-1", &off, &len, &part) == 0 || fm_parse_region("p0", &off, &len, &part) == 0 ||
        fm_parse_region("b", &off, &len, &part) == 0 || fm_parse_region("4b", &off, &len, &part) == 0 ||
        fm_parse_region("p2:p3", &off, &len, &part) == 0)
        fail(&errors, "a bad offset was accepted");
    {
        char type[32];
        int image = 0;
        if (fm_parse_part("p1,ntfs", &off, &len, &part, &image, type, sizeof type) != 0 || part != 1 || off != 0 ||
            len != 0 || image != 0 || strcmp(type, "ntfs") != 0)
            fail(&errors, "p1,ntfs was not parsed");
        if (fm_parse_part("2048,fat32", &off, &len, &part, &image, type, sizeof type) != 0 || off != 2048 || part != 0 ||
            len != 0 || strcmp(type, "fat32") != 0)
            fail(&errors, "2048,fat32 was not parsed");
        if (fm_parse_part("0x100,vfat", &off, &len, &part, &image, type, sizeof type) != 0 || off != 0x100 || part != 0)
            fail(&errors, "a hex -p offset was not parsed");
        if (fm_parse_part("b20,ext4", &off, &len, &part, &image, type, sizeof type) != 0 || off != 20ull * 512ull ||
            part != 0)
            fail(&errors, "b20 was not block 20");
        if (fm_parse_part("p2, ntfs", &off, &len, &part, &image, type, sizeof type) != 0 || part != 2 ||
            strcmp(type, "ntfs") != 0)
            fail(&errors, "spaces around -p TYPE were not accepted");
        if (fm_parse_part("p1,auto", &off, &len, &part, &image, type, sizeof type) != 0 || part != 1 ||
            strcmp(type, "auto") != 0)
            fail(&errors, "p1,auto was not parsed");
        if (fm_parse_part("i1p1,fat32", &off, &len, &part, &image, type, sizeof type) != 0 || image != 1 || part != 1 ||
            strcmp(type, "fat32") != 0)
            fail(&errors, "i1p1,fat32 was not parsed");
        if (fm_parse_part("i2p1,ntfs", &off, &len, &part, &image, type, sizeof type) != 0 || image != 2 || part != 1 ||
            strcmp(type, "ntfs") != 0)
            fail(&errors, "i2p1,ntfs was not parsed");
        if (fm_parse_part("1M:32M,ext4", &off, &len, &part, &image, type, sizeof type) != 0 ||
            off != 1024ull * 1024ull || len != 32ull * 1024ull * 1024ull || strcmp(type, "ext4") != 0)
            fail(&errors, "1M:32M,ext4 was not parsed");
        if (fm_parse_part("p1", &off, &len, &part, &image, type, sizeof type) == 0 ||
            fm_parse_part("p1,", &off, &len, &part, &image, type, sizeof type) == 0 ||
            fm_parse_part(",ntfs", &off, &len, &part, &image, type, sizeof type) == 0 ||
            fm_parse_part("p0,ntfs", &off, &len, &part, &image, type, sizeof type) == 0 ||
            fm_parse_part("i0p1,ntfs", &off, &len, &part, &image, type, sizeof type) == 0)
            fail(&errors, "a bad -p value was accepted");
    }
    return errors;
}

static int test_structure_detail(void)
{
    enum { N = 1024 * 1024 };
    uint8_t *disk = calloc(1, N);
    struct blob b;
    fm_part_table t;
    int errors = 0;
    const char *text =
        "testvg {\n"
        "id = \"abc\"\n"
        "physical_volumes {\n"
        "pv0 {\n"
        "}\n"
        "}\n"
        "logical_volumes {\n"
        "root {\n"
        "segment1 {\n"
        "}\n"
        "}\n"
        "home {\n"
        "}\n"
        "}\n"
        "}\n";
    size_t textlen;

    if (!disk)
        return fail(&errors, "out of memory");
    b.data = disk;
    b.len = N;
    memcpy(disk, "LUKS\xba\xbe", 6);
    disk[6] = 0;
    disk[7] = 1;
    memcpy(disk + 8, "aes", 3);
    memcpy(disk + 40, "xts-plain64", 11);
    memcpy(disk + 72, "sha256", 6);
    memcpy(disk + 168, "11111111-2222-3333-4444-555555555555", 36);
    fm_part_scan(blob_read, &b, N, &t);
    if (strcmp(t.parts[0].fs_guess, "crypto_LUKS") != 0 || strstr(t.parts[0].detail, "LUKS1") == NULL ||
        strstr(t.parts[0].detail, "aes-xts-plain64") == NULL ||
        strstr(t.parts[0].detail, "11111111-2222-3333-4444-555555555555") == NULL)
        fail(&errors, "LUKS1 header was not described");

    memset(disk, 0, N);
    disk[4096] = 0xfc;
    disk[4097] = 0x4e;
    disk[4098] = 0x2b;
    disk[4099] = 0xa9;
    disk[4100] = 1;
    disk[4096 + 144] = 8; /* the superblock records the sector it sits in */
    memcpy(disk + 4096 + 16, "\xad\xb6\xc6\x8b\xaa\x11\x4c\xb5\x23\xb1\x7a\xc1\x5d\xdc\x2b\x54", 16);
    memcpy(disk + 4096 + 32, "host:pair", 9);
    put32(disk + 4096 + 72, 1);
    put32(disk + 4096 + 92, 2);
    put32(disk + 4096 + 160, 1);
    fm_part_scan(blob_read, &b, N, &t);
    if (strstr(t.parts[0].detail, "raid1") == NULL || strstr(t.parts[0].detail, "2 devices") == NULL ||
        strstr(t.parts[0].detail, "metadata 1.2") == NULL ||
        strstr(t.parts[0].detail, "adb6c68b:aa114cb5:23b17ac1:5ddc2b54") == NULL ||
        strstr(t.parts[0].detail, "host:pair") == NULL || strstr(t.parts[0].detail, "device 1") == NULL)
        fail(&errors, "RAID metadata 1.2 was not described");

    memset(disk, 0, N);
    memcpy(disk + 512, "LABELONE", 8);
    put64(disk + 520, 1);
    put32(disk + 532, 32);
    memcpy(disk + 536, "LVM2 001", 8);
    put64(disk + 584, 1048576);
    put64(disk + 600, 0);
    put64(disk + 616, 4096);
    put64(disk + 624, 8192);
    memcpy(disk + 4100, " LVM2 x[5A%r0N*>", 16);
    put64(disk + 4096 + 40, 512);
    textlen = strlen(text);
    put64(disk + 4096 + 48, textlen);
    memcpy(disk + 4608, text, textlen);
    fm_part_scan(blob_read, &b, N, &t);
    if (strcmp(t.parts[0].fs_guess, "LVM2_member") != 0 || strstr(t.parts[0].detail, "testvg") == NULL ||
        strstr(t.parts[0].detail, "root") == NULL || strstr(t.parts[0].detail, "home") == NULL ||
        strstr(t.parts[0].detail, "pv0") != NULL || strstr(t.parts[0].detail, "segment1") != NULL)
        fail(&errors, "LVM logical volumes were not listed");

    memset(disk, 0, N);
    memcpy(disk + 0x10040, "_BHRfS_M", 8);
    memcpy(disk + 0x10000 + 0x12b, "system", 6);
    put64(disk + 0x10000 + 80, 0x20000);
    put32(disk + 0x10000 + 148, 4096);
    disk[0x10000 + 198] = 0;
    put32(disk + 0x20000 + 96, 1);
    disk[0x20000 + 101 + 8] = 144;
    put32(disk + 0x20000 + 101 + 17, 300);
    put32(disk + 0x20000 + 101 + 21, 23);
    disk[0x20000 + 300 + 16] = 5;
    memcpy(disk + 0x20000 + 300 + 18, "@home", 5);
    fm_part_scan(blob_read, &b, N, &t);
    if (strcmp(t.parts[0].fs_guess, "btrfs") != 0 || strstr(t.parts[0].detail, "system") == NULL ||
        strstr(t.parts[0].detail, "@home") == NULL)
        fail(&errors, "btrfs label and subvolume were not listed");

    memset(disk, 0, N);
    memcpy(disk + 0x10000, "_BHRfS_M", 8);
    fm_part_scan(blob_read, &b, N, &t);
    if (strcmp(t.parts[0].fs_guess, "btrfs") == 0)
        fail(&errors, "btrfs magic at the wrong offset was accepted");

    free(disk);
    return errors;
}

static int test_carve_signatures(void)
{
    char dir[] = "/tmp/fmnt-carve-XXXXXX";
    char sigpath[64];
    char imgpath[64];
    char outdir[64];
    char got[128];
    const char *xml =
        "<FFSignatureFile Version=\"9\">"
        "<InternalSignature ID=\"1\" Specificity=\"Specific\">"
        "<ByteSequence Reference=\"BOFoffset\">"
        "<SubSequence SubSeqMinOffset=\"0\" SubSeqMaxOffset=\"0\">"
        "<Sequence>255044462D</Sequence>"
        "</SubSequence></ByteSequence>"
        "<ByteSequence Reference=\"EOFoffset\">"
        "<SubSequence SubSeqMinOffset=\"0\" SubSeqMaxOffset=\"2\">"
        "<Sequence>2525454F46</Sequence>"
        "</SubSequence></ByteSequence>"
        "</InternalSignature>"
        "<InternalSignature ID=\"2\">"
        "<ByteSequence Reference=\"BOFoffset\">"
        "<SubSequence SubSeqMinOffset=\"0\" SubSeqMaxOffset=\"0\">"
        "<Sequence>FFD8FF</Sequence>"
        "</SubSequence></ByteSequence>"
        "<ByteSequence Reference=\"EOFoffset\">"
        "<SubSequence SubSeqMinOffset=\"0\" SubSeqMaxOffset=\"0\">"
        "<Sequence>FFD9</Sequence>"
        "</SubSequence></ByteSequence>"
        "</InternalSignature>"
        "<FileFormat ID=\"1\" Name=\"PDF test\" PUID=\"fmt/test\">"
        "<InternalSignatureID>1</InternalSignatureID><Extension>pdf</Extension>"
        "</FileFormat>"
        "<FileFormat ID=\"2\" Name=\"JPEG test\" PUID=\"fmt/jpeg\">"
        "<InternalSignatureID>2</InternalSignatureID><Extension>jpg</Extension>"
        "</FileFormat>"
        "<InternalSignature ID=\"3\">"
        "<ByteSequence Reference=\"BOFoffset\">"
        "<SubSequence SubSeqMinOffset=\"0\" SubSeqMaxOffset=\"0\">"
        "<Sequence>504B0304</Sequence>"
        "</SubSequence>"
        "<SubSequence SubSeqMinOffset=\"0\">"
        "<Sequence>7369617264</Sequence>"
        "</SubSequence></ByteSequence>"
        "<ByteSequence Reference=\"EOFoffset\">"
        "<SubSequence SubSeqMinOffset=\"0\" SubSeqMaxOffset=\"0\">"
        "<Sequence>504B0506</Sequence>"
        "</SubSequence></ByteSequence>"
        "</InternalSignature>"
        "<InternalSignature ID=\"4\">"
        "<ByteSequence Reference=\"BOFoffset\">"
        "<SubSequence SubSeqMinOffset=\"0\" SubSeqMaxOffset=\"0\">"
        "<Sequence>504B0304</Sequence>"
        "</SubSequence></ByteSequence>"
        "<ByteSequence Reference=\"EOFoffset\">"
        "<SubSequence SubSeqMinOffset=\"0\" SubSeqMaxOffset=\"0\">"
        "<Sequence>504B0506</Sequence>"
        "</SubSequence></ByteSequence>"
        "</InternalSignature>"
        "<FileFormat ID=\"3\" Name=\"SIARD test\" PUID=\"fmt/siard\">"
        "<InternalSignatureID>3</InternalSignatureID><Extension>siard</Extension>"
        "</FileFormat>"
        "<FileFormat ID=\"4\" Name=\"ZIP test\" PUID=\"fmt/zip\">"
        "<InternalSignatureID>4</InternalSignatureID><Extension>zip</Extension>"
        "</FileFormat>"
        "</FFSignatureFile>";
    static const uint8_t zipblob[] = {
        0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0xd6, 0xb0, 0x82, 0x5d, 0xac, 0x2a, 0x93, 0xd8,
        0x02, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x61, 0x68, 0x69, 0x50, 0x4b, 0x01,
        0x02, 0x14, 0x03, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0xd6, 0xb0, 0x82, 0x5d, 0xac, 0x2a, 0x93, 0xd8, 0x02,
        0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x80, 0x01, 0x00, 0x00, 0x00, 0x00, 0x61, 0x50, 0x4b, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x01, 0x00, 0x2f, 0x00, 0x00, 0x00, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00};
    uint8_t image[256];
    const char *pdf = "%PDF- hello %%EOF\n";
    fm_carve_report rep;
    char err[FM_ERR_MAX];
    int errors = 0;
    int fd;
    FILE *f;
    char *made;

    made = mkdtemp(dir);
    if (!made)
        return fail(&errors, "cannot create carve test directory");
    snprintf(sigpath, sizeof sigpath, "%s/sig.xml", dir);
    snprintf(imgpath, sizeof imgpath, "%s/image", dir);
    snprintf(outdir, sizeof outdir, "%s/out", dir);
    fd = open(sigpath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0 || write(fd, xml, strlen(xml)) != (ssize_t)strlen(xml)) {
        if (fd >= 0)
            close(fd);
        return fail(&errors, "cannot write test signatures");
    }
    close(fd);
    memset(image, 0x11, sizeof image);
    memcpy(image + 16, pdf, strlen(pdf));
    image[80] = 0xff;
    image[81] = 0xd8;
    image[82] = 0xff;
    image[83] = 0xe0;
    image[90] = 0xff;
    image[91] = 0xd9;
    memcpy(image + 120, zipblob, sizeof zipblob);
    fd = open(imgpath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0 || write(fd, image, sizeof image) != (ssize_t)sizeof image) {
        if (fd >= 0)
            close(fd);
        return fail(&errors, "cannot write carve image");
    }
    close(fd);
    err[0] = '\0';
    if (fm_carve(imgpath, outdir, sigpath, NULL, NULL, NULL, &rep, NULL, err, sizeof err) != 0 || rep.files != 3)
        fail(&errors, err[0] ? err : "carve did not recover the pdf, jpeg, and zip");
    snprintf(got, sizeof got, "%s/000001_10.pdf", outdir);
    f = fopen(got, "r");
    if (!f) {
        fail(&errors, "carved pdf is missing");
    } else {
        char body[64];
        size_t n = fread(body, 1, sizeof body, f);
        fclose(f);
        if (n < strlen(pdf) || memcmp(body, pdf, strlen(pdf) - 1) != 0)
            fail(&errors, "carved pdf bytes do not match");
    }
    snprintf(got, sizeof got, "%s/000002_50.jpg", outdir);
    f = fopen(got, "r");
    if (!f) {
        fail(&errors, "carved jpeg is missing");
    } else {
        uint8_t body[16];
        size_t n = fread(body, 1, sizeof body, f);
        fclose(f);
        if (n != 12 || body[0] != 0xff || body[1] != 0xd8 || body[n - 2] != 0xff || body[n - 1] != 0xd9)
            fail(&errors, "carved jpeg was not cut at FFD9");
    }
    snprintf(got, sizeof got, "%s/000003_78.zip", outdir);
    f = fopen(got, "r");
    if (!f) {
        fail(&errors, "carved zip is missing");
    } else {
        uint8_t body[128];
        size_t n = fread(body, 1, sizeof body, f);
        fclose(f);
        if (n != sizeof zipblob || memcmp(body, zipblob, sizeof zipblob) != 0)
            fail(&errors, "carved zip was not the complete archive");
    }
    {
        uint8_t vol[4096];
        const char *early = "%PDF- %%EOF!!!!%%EOF";
        const char *later = "%PDF- next %%EOF\n";
        char volpath[64];
        char volout[64];
        memset(vol, 0, sizeof vol);
        memcpy(vol, "XFSB", 4);
        memcpy(vol + 16, "%PDF- hidden %%EOF", 17);
        memcpy(vol + 512, early, strlen(early));
        memcpy(vol + 1024, later, strlen(later));
        snprintf(volpath, sizeof volpath, "%s/volume", dir);
        snprintf(volout, sizeof volout, "%s/volout", dir);
        fd = open(volpath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd < 0 || write(fd, vol, sizeof vol) != (ssize_t)sizeof vol) {
            if (fd >= 0)
                close(fd);
            fail(&errors, "cannot write volume carve image");
        } else {
            close(fd);
            err[0] = '\0';
            memset(&rep, 0, sizeof rep);
            if (fm_carve(volpath, volout, sigpath, NULL, NULL, NULL, &rep, NULL, err, sizeof err) != 0 ||
                rep.files != 2)
                fail(&errors, err[0] ? err : "volume carve did not keep the block-aligned headers");
            snprintf(got, sizeof got, "%s/000001_200.pdf", volout);
            f = fopen(got, "r");
            if (!f) {
                fail(&errors, "block-aligned pdf is missing");
            } else {
                char body[64];
                size_t n = fread(body, 1, sizeof body - 1, f);
                fclose(f);
                body[n] = '\0';
                if (n < 11 || memcmp(body, "%PDF- %%EOF", 10) != 0 || strstr(body, "!!!!%%EOF") != NULL)
                    fail(&errors, "volume pdf was not cut at the first footer");
            }
            snprintf(got, sizeof got, "%s/000002_400.pdf", volout);
            f = fopen(got, "r");
            if (!f)
                fail(&errors, "second block-aligned pdf is missing");
            else
                fclose(f);
            unlink(got);
            snprintf(got, sizeof got, "%s/000001_200.pdf", volout);
            unlink(got);
            snprintf(got, sizeof got, "%s/manifest.tsv", volout);
            unlink(got);
            rmdir(volout);
            unlink(volpath);
        }
    }
    unlink(got);
    snprintf(got, sizeof got, "%s/000002_50.jpg", outdir);
    unlink(got);
    snprintf(got, sizeof got, "%s/000001_10.pdf", outdir);
    unlink(got);
    snprintf(got, sizeof got, "%s/manifest.tsv", outdir);
    unlink(got);
    rmdir(outdir);
    unlink(sigpath);
    unlink(imgpath);
    rmdir(dir);
    return errors;
}

static void put_le16(uint8_t *p, unsigned v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void put_le32(uint8_t *p, unsigned v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void put_le64(uint8_t *p, uint64_t v)
{
    int i;
    for (i = 0; i < 8; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}

static int test_bitlocker_protectors(void)
{
    enum { IMG = 8192, META = 1024 };
    uint8_t *disk = calloc(1, IMG);
    uint8_t nested[80];
    uint8_t salt[16];
    uint8_t nonce[12];
    uint8_t mac[16];
    uint8_t enc[4] = {1, 2, 3, 4};
    struct blob b;
    fm_part_table t;
    unsigned pos;
    unsigned n;
    int i;
    int errors = 0;
    char *text = NULL;
    size_t tlen = 0;
    FILE *fp;
    fm_probe_info *info;

    if (!disk)
        return fail(&errors, "out of memory");
    for (i = 0; i < 16; i++)
        salt[i] = (uint8_t)(i + 1);
    memset(nonce, 0x21, sizeof nonce);
    memset(mac, 0xaa, sizeof mac);
    memcpy(disk + 3, "-FVE-FS-", 8);
    put_le64(disk + 0xb0, META);
    memcpy(disk + META, "-FVE-FS-", 8);
    put_le32(disk + META + 64, 512);
    put_le32(disk + META + 64 + 36, 0x8004);
    pos = META + 112;
    put_le16(disk + pos, 36);
    put_le16(disk + pos + 4, 8);
    put_le16(disk + pos + 6, 1);
    put_le16(disk + pos + 8 + 26, 0);
    pos += 36;
    put_le16(disk + pos, 36);
    put_le16(disk + pos + 4, 8);
    put_le16(disk + pos + 6, 1);
    put_le16(disk + pos + 8 + 26, 0x100);
    pos += 36;
    n = 0;
    put_le16(nested + n, 28);
    put_le16(nested + n + 4, 3);
    put_le16(nested + n + 6, 1);
    put_le32(nested + n + 8, 0x8000);
    memcpy(nested + n + 12, salt, 16);
    n += 28;
    put_le16(nested + n, 40);
    put_le16(nested + n + 4, 5);
    put_le16(nested + n + 6, 1);
    memcpy(nested + n + 8, nonce, 12);
    memcpy(nested + n + 20, mac, 16);
    memcpy(nested + n + 36, enc, 4);
    n += 40;
    put_le16(disk + pos, (unsigned)(8 + 28 + n));
    put_le16(disk + pos + 4, 8);
    put_le16(disk + pos + 6, 1);
    put_le16(disk + pos + 8 + 26, 0x2000);
    memcpy(disk + pos + 8 + 28, nested, n);
    b.data = disk;
    b.len = IMG;
    memset(&t, 0, sizeof t);
    fm_part_scan(blob_read, &b, IMG, &t);
    if (t.nparts < 1 || strcmp(t.parts[0].fs_guess, "BitLocker") != 0)
        fail(&errors, "bitlocker volume was not recognized");
    else if (!t.parts[0].clear_key || !t.parts[0].tpm)
        fail(&errors, "bitlocker clear key or TPM was not reported");
    else if (!strstr(t.parts[0].detail, "AES-128-XTS") || !strstr(t.parts[0].detail, "clear key") ||
             !strstr(t.parts[0].detail, "TPM") || !strstr(t.parts[0].detail, "password"))
        fail(&errors, "bitlocker detail is missing the cipher or a protector");
    else if (!strstr(t.parts[0].hashes, "$bitlocker$0$16$0102030405060708090a0b0c0d0e0f10$1048576$12$") ||
             !strstr(t.parts[0].hashes, "$bitlocker$1$16$0102030405060708090a0b0c0d0e0f10$1048576$12$") ||
             !strstr(t.parts[0].hashes, "$20$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa01020304"))
        fail(&errors, "bitlocker password hash was not written");
    info = calloc(1, sizeof *info);
    if (info && t.nparts > 0) {
        info->table = t;
        snprintf(info->format, sizeof info->format, "raw");
        fp = open_memstream(&text, &tlen);
        if (fp) {
            fm_print_probe(info, fp);
            fclose(fp);
            if (!text || !strstr(text, "clear key yes") || !strstr(text, "tpm       yes") ||
                !strstr(text, "\npasswords:\n$bitlocker$0$16$") || !strstr(text, "\n$bitlocker$1$16$"))
                fail(&errors, "probe text omitted the bitlocker protectors or hash");
            free(text);
            text = NULL;
        }
        fp = open_memstream(&text, &tlen);
        if (fp) {
            fm_write_info_json(fp, info, NULL, NULL, NULL);
            fclose(fp);
            if (!text || !strstr(text, "\"clear_key\": true") || !strstr(text, "\"tpm\": true") ||
                !strstr(text, "\"hashes\"") || strstr(text, "hashcat") || !strstr(text, "$bitlocker$1$16$"))
                fail(&errors, "probe json omitted the bitlocker protectors or hash");
            free(text);
        }
    }
    free(info);
    free(disk);
    return errors;
}

static int test_bitlocker_clear_key(void)
{
    char image[] = "/tmp/fm-bde-XXXXXX";
    char locked[] = "/tmp/fm-bde-pw-XXXXXX";
    char err[FM_ERR_MAX];
    fm_bde *bde = NULL;
    uint8_t boot[512];
    uint8_t mark[16];
    int errors = 0;
    int fd;

    fd = mkstemp(image);
    if (fd < 0)
        return fail(&errors, "cannot create BitLocker clear-key test image");
    close(fd);
    if (fm_bde_make_clear_test(image, NULL, err, sizeof err) != 0) {
        unlink(image);
        return fail(&errors, "cannot write BitLocker clear-key test image");
    }
    if (fm_bde_open(image, NULL, NULL, &bde, err, sizeof err) != 0) {
        unlink(image);
        return fail(&errors, "BitLocker clear key did not open the volume");
    }
    if (fm_bde_pread(bde, boot, sizeof boot, 0) != (int)sizeof boot || memcmp(boot + 3, "NTFS    ", 8) != 0)
        fail(&errors, "BitLocker clear key did not restore the volume header");
    if (fm_bde_pread(bde, mark, sizeof mark, 0x30000) != (int)sizeof mark ||
        memcmp(mark, "FM-BDE-CLEARKEY", 15) != 0)
        fail(&errors, "BitLocker clear key did not decrypt the volume data");
    fm_bde_close(bde);
    unlink(image);

    fd = mkstemp(locked);
    if (fd < 0)
        return fail(&errors, "cannot create BitLocker password test image");
    close(fd);
    if (fm_bde_make_clear_test(locked, "correct horse", err, sizeof err) != 0) {
        unlink(locked);
        return fail(&errors, "cannot write BitLocker password test image");
    }
    bde = NULL;
    if (fm_bde_open(locked, NULL, NULL, &bde, err, sizeof err) == 0) {
        fm_bde_close(bde);
        fail(&errors, "BitLocker password volume opened without a password");
    }
    bde = NULL;
    if (fm_bde_open(locked, "wrong", NULL, &bde, err, sizeof err) == 0) {
        fm_bde_close(bde);
        fail(&errors, "BitLocker password volume opened with the wrong password");
    }
    bde = NULL;
    if (fm_bde_open(locked, "correct horse", NULL, &bde, err, sizeof err) != 0)
        fail(&errors, "BitLocker password did not open the volume");
    else {
        if (fm_bde_pread(bde, mark, sizeof mark, 0x30000) != (int)sizeof mark ||
            memcmp(mark, "FM-BDE-CLEARKEY", 15) != 0)
            fail(&errors, "BitLocker password did not decrypt the volume data");
        fm_bde_close(bde);
    }
    unlink(locked);
    return errors;
}

static int test_info_files(void)
{
    char dir[] = "/tmp/fmnt-info-XXXXXX";
    char path[96];
    char body[4096];
    fm_probe_info probe;
    fm_mount_opts opt;
    fm_mount_report rep;
    fm_region region;
    int parts[1];
    FILE *fp;
    size_t n;
    int errors = 0;

    if (!mkdtemp(dir))
        return fail(&errors, "cannot create info test directory");
    memset(&probe, 0, sizeof probe);
    memset(&opt, 0, sizeof opt);
    memset(&rep, 0, sizeof rep);
    memset(&region, 0, sizeof region);
    snprintf(probe.source, sizeof probe.source, "%s", "/evidence/disk \"a\".dd");
    snprintf(probe.format, sizeof probe.format, "%s", "raw");
    probe.size = 4096;
    snprintf(probe.note, sizeof probe.note, "%s", "line\nnext");
    snprintf(probe.table.scheme, sizeof probe.table.scheme, "%s", "gpt");
    probe.table.sector_size = 512;
    probe.table.nparts = 1;
    probe.table.parts[0].number = 1;
    probe.table.parts[0].start = 512;
    probe.table.parts[0].size = 1024;
    snprintf(probe.table.parts[0].type_name, sizeof probe.table.parts[0].type_name, "%s", "Linux filesystem");
    snprintf(probe.table.parts[0].fs_guess, sizeof probe.table.parts[0].fs_guess, "%s", "ext4");
    snprintf(probe.table.parts[0].detail, sizeof probe.table.parts[0].detail, "%s", "label \"root\"");
    probe.table.parts[0].mount_default = 1;
    opt.try_raid = 1;
    opt.try_luks = 1;
    opt.try_bitlocker = 1;
    parts[0] = 1;
    opt.only_parts = parts;
    opt.only_count = 1;
    region.offset = 512;
    region.length = 1024;
    snprintf(region.type, sizeof region.type, "%s", "ext4");
    opt.regions = &region;
    opt.nregions = 1;
    rep.nitems = 1;
    rep.items[0].number = 1;
    snprintf(rep.items[0].name, sizeof rep.items[0].name, "%s", "p1");
    snprintf(rep.items[0].fs, sizeof rep.items[0].fs, "%s", "ext4");
    rep.items[0].mounted = 1;
    snprintf(rep.items[0].detail, sizeof rep.items[0].detail, "%s", "read-only");
    snprintf(path, sizeof path, "%s/info.txt", dir);
    fp = fopen(path, "w");
    if (!fp)
        return fail(&errors, "cannot write info text");
    fm_write_info_text(fp, &probe, "/mnt/case", &opt, &rep);
    fclose(fp);
    fp = fopen(path, "r");
    n = fp ? fread(body, 1, sizeof body - 1, fp) : 0;
    if (fp)
        fclose(fp);
    body[n] = '\0';
    if (!strstr(body, "source: /evidence/disk \"a\".dd") || !strstr(body, "content  ext4") ||
        !strstr(body, "directory    /mnt/case") || !strstr(body, "mounted  p1"))
        fail(&errors, "info text is missing image or mount details");
    snprintf(path, sizeof path, "%s/info.json", dir);
    fp = fopen(path, "w");
    if (!fp)
        return fail(&errors, "cannot write info json");
    fm_write_info_json(fp, &probe, "/mnt/case", &opt, &rep);
    fclose(fp);
    fp = fopen(path, "r");
    n = fp ? fread(body, 1, sizeof body - 1, fp) : 0;
    if (fp)
        fclose(fp);
    body[n] = '\0';
    if (!strstr(body, "\"source\": \"/evidence/disk \\\"a\\\".dd\"") || !strstr(body, "\"content\": \"ext4\"") ||
        !strstr(body, "\"detail\": \"label \\\"root\\\"\"") || !strstr(body, "\"note\": \"line\\nnext\"") ||
        !strstr(body, "\"directory\": \"/mnt/case\"") || !strstr(body, "\"mounted\": true") ||
        !strstr(body, "\"offsets\"") || !strstr(body, "\"parts\": [1]"))
        fail(&errors, "info json does not match the text record");
    snprintf(path, sizeof path, "%s/probe.json", dir);
    fp = fopen(path, "w");
    if (!fp)
        return fail(&errors, "cannot write probe json");
    fm_write_info_json(fp, &probe, NULL, NULL, NULL);
    fclose(fp);
    fp = fopen(path, "r");
    n = fp ? fread(body, 1, sizeof body - 1, fp) : 0;
    if (fp)
        fclose(fp);
    body[n] = '\0';
    if (strstr(body, "\"directory\"") || !strstr(body, "\"volumes\""))
        fail(&errors, "probe json included a mount or dropped the volumes");
    snprintf(path, sizeof path, "%s/info.txt", dir);
    unlink(path);
    snprintf(path, sizeof path, "%s/info.json", dir);
    unlink(path);
    snprintf(path, sizeof path, "%s/probe.json", dir);
    unlink(path);
    rmdir(dir);
    return errors;
}

static void put_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void put_be64(uint8_t *p, uint64_t v)
{
    int i;
    for (i = 0; i < 8; i++)
        p[i] = (uint8_t)(v >> (56 - 8 * i));
}

static int test_ldm_spaces_and_scan(void)
{
    enum { N = 8 * 1024 * 1024 };
    uint8_t *disk = calloc(1, N);
    struct blob b;
    fm_part_table t;
    int errors = 0;
    uint8_t *hdr;
    uint8_t *ent;
    uint8_t *ph;
    uint8_t *vm;
    uint8_t *vb;
    uint64_t ext_at;

    if (!disk)
        return fail(&errors, "out of memory");
    b.data = disk;
    b.len = N;

    put_part(disk + 0x1be, 0x42, 63, (N / 512) - 63);
    put_mbr_sig(disk);
    ph = disk + 6 * 512;
    memcpy(ph, "PRIVHEAD", 8);
    put_be16(ph + 0x0c, 2);
    put_be16(ph + 0x0e, 12);
    memcpy(ph + 0x30, "11111111-2222-3333-4444-555555555555", 36);
    memcpy(ph + 0xf0, "Work", 4);
    put_be64(ph + 0x12b, 40);
    put_be64(ph + 0x133, 32);
    vm = disk + (40 + 17) * 512;
    memcpy(vm, "VMDB", 4);
    put_be32(vm + 4, 1);
    put_be32(vm + 8, 128);
    put_be32(vm + 12, 512);
    put_be16(vm + 0x12, 4);
    put_be16(vm + 0x14, 10);
    vb = disk + 58 * 512;
    memcpy(vb, "VBLK", 4);
    put_be16(vb + 0x0e, 1);
    vb[0x13] = 0x51;
    vb[0x18] = 1;
    vb[0x19] = 1;
    vb[0x1a] = 4;
    memcpy(vb + 0x1b, "Data", 4);
    vb[0x1f] = 3;
    memcpy(vb + 0x20, "gen", 3);
    fm_part_scan(blob_read, &b, N, &t);
    if (t.nparts < 1 || strcmp(t.parts[0].fs_guess, "LDM") != 0 || t.parts[0].mount_default != 1)
        fail(&errors, "dynamic disk was not recognized as LDM");
    else if (strstr(t.parts[0].detail, "2.12") == NULL || strstr(t.parts[0].detail, "Work") == NULL ||
             strstr(t.parts[0].detail, "11111111-2222-3333-4444-555555555555") == NULL)
        fail(&errors, "LDM header did not list the disk group");

    memset(disk, 0, N);
    put_part(disk + 0x1be, 0xee, 1, (N / 512) - 1);
    put_mbr_sig(disk);
    hdr = disk + 512;
    memcpy(hdr, "EFI PART", 8);
    hdr[72] = 2;
    hdr[80] = 1;
    hdr[84] = 128;
    ent = disk + 1024;
    write_guid(ent, "e75caf8ff6804ceeafa3b001e56efc2d");
    ent[32] = 0x00;
    ent[33] = 0x08;
    ent[40] = 0xff;
    ent[41] = 0x1f;
    memcpy(disk + 2048 * 512, "SPACEDB ", 8);
    memcpy(disk + 2048 * 512 + 0x1000, "SDBC", 4);
    fm_part_scan(blob_read, &b, N, &t);
    if (t.nparts != 1 || strcmp(t.parts[0].type_name, "Microsoft Storage Spaces") != 0 ||
        strcmp(t.parts[0].fs_guess, "storage_spaces") != 0 || t.parts[0].mount_default != 0)
        fail(&errors, "Storage Spaces pool was not identified");
    else if (strstr(t.parts[0].detail, "not assembled") == NULL)
        fail(&errors, "Storage Spaces detail did not say the pool is unassembled");

    memset(disk, 0, N);
    hdr = disk + 512;
    memcpy(hdr, "EFI PART", 8);
    hdr[72] = 2;
    hdr[80] = 1;
    hdr[84] = 128;
    ent = disk + 1024;
    write_guid(ent, "0fc63daf848347728e793d69d8477de4");
    ent[32] = 0x00;
    ent[33] = 0x08;
    ent[40] = 0xff;
    ent[41] = 0x0f;
    fm_part_scan(blob_read, &b, N, &t);
    if (strcmp(t.scheme, "gpt") != 0 || t.nparts != 1 || strcmp(t.parts[0].type_name, "Linux filesystem") != 0)
        fail(&errors, "GPT without a protective MBR was missed");

    memset(disk, 0, N);
    memcpy(disk + 2048 * 512 + 3, "NTFS    ", 8);
    disk[2048 * 512 + 510] = 0x55;
    disk[2048 * 512 + 511] = 0xaa;
    fm_part_scan(blob_read, &b, N, &t);
    if (!t.whole_disk || strcmp(t.parts[0].fs_guess, "ntfs") != 0 || t.parts[0].data_off != 2048ull * 512)
        fail(&errors, "NTFS starting at 1 MiB was not found");

    memset(disk, 0, N);
    put_part(disk + 0x1be, 0x99, 64, 4096);
    put_mbr_sig(disk);
    ext_at = 64ull * 512 + 1048576;
    put_ext4_sb(disk + ext_at + 1024);
    fm_part_scan(blob_read, &b, N, &t);
    if (strcmp(t.scheme, "mbr") != 0 || t.nparts != 1 || strcmp(t.parts[0].fs_guess, "ext4") != 0 ||
        t.parts[0].data_off != 1048576)
        fail(&errors, "filesystem inside an unknown partition was not located");

    memset(disk, 0, N);
    put32(disk + 512, 0x82564557u);
    put32(disk + 512 + 132, 0x82564557u);
    put32(disk + 512 + 40, 512);
    disk[512 + 138] = 1;
    put32(disk + 512 + 148, 32);
    put32(disk + 512 + 152, 16);
    disk[512 + 148 + 12] = 7;
    fm_part_scan(blob_read, &b, N, &t);
    if (strcmp(t.scheme, "bsd") != 0 || t.nparts != 1 || t.parts[0].start != 16ull * 512 ||
        strstr(t.parts[0].type_name, "BSD UFS") == NULL)
        fail(&errors, "BSD disklabel was not parsed");

    memset(disk, 0, N);
    memcpy(disk + 0x10034, "ReIsEr2Fs", 9);
    fm_part_scan(blob_read, &b, N, &t);
    if (!t.whole_disk || strcmp(t.parts[0].fs_guess, "reiserfs") != 0)
        fail(&errors, "reiserfs was not recognized");

    memset(disk, 0, N);
    memcpy(disk + 3, "ReFS    ", 8);
    fm_part_scan(blob_read, &b, N, &t);
    if (!t.whole_disk || strcmp(t.parts[0].fs_guess, "refs") != 0 || t.parts[0].mount_default != 0)
        fail(&errors, "ReFS was not recognized");

    memset(disk, 0, N);
    put_part(disk + 2048 * 512 + 0x1be, 0x83, 128, 64);
    disk[2048 * 512 + 510] = 0x55;
    disk[2048 * 512 + 511] = 0xaa;
    ext_at = (2048ull + 128) * 512;
    put_ext4_sb(disk + ext_at + 1024);
    fm_part_scan(blob_read, &b, N, &t);
    if (strcmp(t.scheme, "mbr") != 0 || t.nparts != 1 || t.parts[0].start != ext_at ||
        strcmp(t.parts[0].fs_guess, "ext4") != 0)
        fail(&errors, "partition table in the first 4 MiB was missed");

    free(disk);
    return errors;
}

static int test_boot_kind(void)
{
    uint8_t boot[512];
    int errors = 0;

    memset(boot, 0, sizeof boot);
    if (fm_boot_kind(boot, sizeof boot) != 0)
        fail(&errors, "an empty sector was accepted as a boot sector");
    memcpy(boot + 3, "NTFS    ", 8);
    boot[11] = 0x00;
    boot[12] = 0x02;
    boot[13] = 8;
    boot[510] = 0x55;
    boot[511] = 0xaa;
    if (fm_boot_kind(boot, sizeof boot) != 1)
        fail(&errors, "NTFS boot sector was not recognized");
    boot[13] = 3;
    if (fm_boot_kind(boot, sizeof boot) != 0)
        fail(&errors, "NTFS boot sector with a bad cluster size was accepted");
    memset(boot, 0, sizeof boot);
    memcpy(boot + 82, "FAT32   ", 8);
    boot[510] = 0x55;
    boot[511] = 0xaa;
    if (fm_boot_kind(boot, sizeof boot) != 2)
        fail(&errors, "FAT32 boot sector was not recognized");
    memset(boot, 0, sizeof boot);
    memcpy(boot + 3, "EXFAT   ", 8);
    boot[510] = 0x55;
    boot[511] = 0xaa;
    if (fm_boot_kind(boot, sizeof boot) != 3)
        fail(&errors, "exFAT boot sector was not recognized");
    return errors;
}

static void put_le16_at(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void put_le32_at(uint8_t *p, uint32_t v)
{
    int i;
    for (i = 0; i < 4; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}

static void put_le64_at(uint8_t *p, uint64_t v)
{
    int i;
    for (i = 0; i < 8; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}

static int name_cb(void *ctx, const char *name)
{
    char *buf = ctx;
    if (!buf[0])
        snprintf(buf, 64, "%s", name);
    return 0;
}

static int read_named(fm_volfs *fs, const char *path, char *buf, size_t buflen)
{
    uint64_t fh = 0;
    int rc;
    int n;
    rc = fm_volfs_open_file(fs, path, &fh);
    if (rc != 0)
        return rc;
    n = fm_volfs_pread(fs, fh, buf, buflen, 0);
    fm_volfs_release(fs, fh);
    return n;
}

static int expect_hello(fm_volfs *fs, const char *path, int *errors, const char *what)
{
    char got[16];
    int n = read_named(fs, path, got, sizeof got);
    if (n != 5 || memcmp(got, "hello", 5) != 0)
        fail(errors, what);
    return 0;
}

static int write_repeat(const char *path, char ch, size_t n)
{
    FILE *fp = fopen(path, "wb");
    size_t i;
    if (!fp)
        return -1;
    for (i = 0; i < n; i++) {
        if (fputc(ch, fp) == EOF) {
            fclose(fp);
            return -1;
        }
    }
    return fclose(fp) == 0 ? 0 : -1;
}

static int expect_repeat(fm_volfs *fs, const char *path, char ch, off_t off, int *errors, const char *what)
{
    uint64_t fh = 0;
    char got[8];
    int n;
    if (fm_volfs_open_file(fs, path, &fh) != 0) {
        fail(errors, what);
        return 0;
    }
    n = fm_volfs_pread(fs, fh, got, sizeof got, off);
    fm_volfs_release(fs, fh);
    if (n != (int)sizeof got || got[0] != ch || got[7] != ch)
        fail(errors, what);
    return 0;
}

static void put_bp_at(uint8_t *bp, uint64_t offset, uint32_t bytes)
{
    uint64_t sectors = (uint64_t)bytes >> 9;
    uint64_t prop = (sectors - 1) | ((sectors - 1) << 16) | (2ULL << 32);
    memset(bp, 0, 128);
    put_le64_at(bp, sectors & 0xffffff);
    put_le64_at(bp + 8, offset >> 9);
    put_le64_at(bp + 48, prop);
    put_le64_at(bp + 80, 1);
}

static void put_dnode_at(uint8_t *dn, uint8_t type, uint16_t sectors, uint16_t bonuslen, uint64_t data_off,
                         uint32_t data_bytes)
{
    memset(dn, 0, 512);
    dn[0] = type;
    dn[2] = 1;
    dn[3] = 1;
    dn[4] = type == 17 ? 17 : 0;
    put_le16_at(dn + 8, sectors);
    put_le16_at(dn + 10, bonuslen);
    if (data_off)
        put_bp_at(dn + 64, data_off, data_bytes);
}

static void put_microzap(uint8_t *block, const char *key, uint64_t value)
{
    memset(block, 0, 4096);
    put_le64_at(block, (1ULL << 63) + 3);
    put_le64_at(block + 40, value);
    memcpy(block + 54, key, strlen(key));
}

static int test_volfs(void)
{
    int errors = 0;
    char err[256];
    char path[] = "/tmp/fm-volfs-XXXXXX";
    int fd;
    fm_volfs *fs = NULL;
    struct stat st;
    char listed[64];
    uint8_t *img;
    const uint32_t zsize = 8u << 20;

    if (!fm_volfs_supports("ext4") || !fm_volfs_supports("ntfs") || !fm_volfs_supports("vfat") ||
        !fm_volfs_supports("fat32") ||
        !fm_volfs_supports("exfat") || !fm_volfs_supports("iso9660") || !fm_volfs_supports("zfs_member") ||
        !fm_volfs_supports("btrfs") || !fm_volfs_supports("xfs") || !fm_volfs_supports("f2fs") ||
        !fm_volfs_supports("minix") || !fm_volfs_supports("jfs") || !fm_volfs_supports("squashfs") ||
        !fm_volfs_supports("apfs") || !fm_volfs_supports("hfsplus") || !fm_volfs_supports("hfs") ||
        !fm_volfs_supports("udf") || !fm_volfs_supports("ufs") || !fm_volfs_supports("reiserfs") ||
        !fm_volfs_supports("nilfs2"))
        fail(&errors, "a supported filesystem was not recognized");
    if (fm_volfs_supports("refs"))
        fail(&errors, "a filesystem without a reader was reported as supported");

    fd = mkstemp(path);
    if (fd < 0)
        return fail(&errors, "cannot create a temporary image") + errors;
    {
        uint8_t fat[32 * 512];
        memset(fat, 0, sizeof fat);
        put_le16_at(fat + 11, 512);
        fat[13] = 1;
        put_le16_at(fat + 14, 1);
        fat[16] = 1;
        put_le16_at(fat + 17, 16);
        put_le16_at(fat + 19, 32);
        fat[21] = 0xf8;
        put_le16_at(fat + 22, 1);
        fat[510] = 0x55;
        fat[511] = 0xaa;
        fat[512] = 0xf8;
        fat[513] = 0xff;
        fat[514] = 0xff;
        fat[515] = 0xf8;
        fat[516] = 0x0f;
        memcpy(fat + 1024, "HELLO   TXT", 11);
        fat[1024 + 11] = 0x20;
        fat[1024 + 26] = 2;
        put_le32_at(fat + 1024 + 28, 5);
        memcpy(fat + 1536, "hello", 5);
        if (write(fd, fat, sizeof fat) != (ssize_t)sizeof fat) {
            fail(&errors, "cannot write the FAT fixture");
        } else if (fm_volfs_open("vfat", path, &fs, err, sizeof err) != 0) {
            fail(&errors, "FAT12 fixture did not open");
        } else {
            listed[0] = '\0';
            if (fm_volfs_readdir(fs, "", name_cb, listed) != 0 || strcmp(listed, "hello.txt") != 0)
                fail(&errors, "FAT12 directory did not list hello.txt");
            expect_hello(fs, "hello.txt", &errors, "FAT12 file contents were not hello");
            fm_volfs_close(fs);
            fs = NULL;
        }
    }
    if (ftruncate(fd, 0) != 0)
        fail(&errors, "cannot reset the temporary image");
    {
        uint8_t iso[20 * 2048];
        uint8_t *pvd;
        uint8_t *dir;
        memset(iso, 0, sizeof iso);
        pvd = iso + 16 * 2048;
        pvd[0] = 1;
        memcpy(pvd + 1, "CD001", 5);
        pvd[6] = 1;
        pvd[156] = 34;
        put_le32_at(pvd + 158, 17);
        put_le32_at(pvd + 166, 2048);
        pvd[156 + 25] = 0x02;
        pvd[156 + 32] = 1;
        dir = iso + 17 * 2048;
        dir[0] = 46;
        put_le32_at(dir + 2, 18);
        put_le32_at(dir + 10, 5);
        dir[32] = 12;
        memcpy(dir + 33, "HELLO.TXT;1", 12);
        memcpy(iso + 18 * 2048, "hello", 5);
        if (lseek(fd, 0, SEEK_SET) < 0 || write(fd, iso, sizeof iso) != (ssize_t)sizeof iso)
            fail(&errors, "cannot write the ISO fixture");
        else if (fm_volfs_open("iso9660", path, &fs, err, sizeof err) != 0)
            fail(&errors, "ISO 9660 fixture did not open");
        else {
            listed[0] = '\0';
            if (fm_volfs_readdir(fs, "", name_cb, listed) != 0 || strcmp(listed, "hello.txt") != 0)
                fail(&errors, "ISO 9660 directory did not list hello.txt");
            expect_hello(fs, "hello.txt", &errors, "ISO 9660 file contents were not hello");
            fm_volfs_close(fs);
            fs = NULL;
        }
    }
    img = calloc(1, zsize);
    if (!img) {
        fail(&errors, "out of memory for the ZFS fixture");
    } else {
        const uint32_t mos = 0x80000;
        const uint32_t mosdn = 0x81000;
        const uint32_t pool = 0x82000;
        const uint32_t dsos = 0x83000;
        const uint32_t dsdn = 0x84000;
        const uint32_t master = 0x85000;
        const uint32_t root = 0x86000;
        const uint32_t file = 0x87000;
        put_le64_at(img + 128 * 1024, 0x00bab10cULL);
        put_le64_at(img + 128 * 1024 + 8, 5000);
        put_le64_at(img + 128 * 1024 + 16, 1);
        put_bp_at(img + 128 * 1024 + 40, mos, 4096);
        put_dnode_at(img + mos, 10, 8, 0, mosdn, 4096);
        put_dnode_at(img + mosdn + 512, 1, 8, 0, pool, 4096);
        put_dnode_at(img + mosdn + 1024, 12, 8, 256, 0, 0);
        put_le64_at(img + mosdn + 1024 + 192 + 8, 3);
        put_dnode_at(img + mosdn + 1536, 16, 8, 256, 0, 0);
        put_bp_at(img + mosdn + 1536 + 320, dsos, 4096);
        put_microzap(img + pool, "root_dataset", 2);
        put_dnode_at(img + dsos, 10, 8, 0, dsdn, 4096);
        put_dnode_at(img + dsdn + 512, 21, 8, 0, master, 4096);
        put_dnode_at(img + dsdn + 1024, 20, 8, 0, root, 4096);
        put_dnode_at(img + dsdn + 1536, 17, 1, 176, file, 512);
        put_le64_at(img + dsdn + 1536 + 64 + 48, (15ULL << 32));
        put_le64_at(img + dsdn + 1536 + 192 + 72, S_IFREG | 0444);
        put_le64_at(img + dsdn + 1536 + 192 + 80, 5);
        put_microzap(img + master, "ROOT", 2);
        put_microzap(img + root, "hello", 3);
        img[file] = 0x6f;
        memcpy(img + file + 1, "hello", 5);
        img[file + 6] = 0;
        img[file + 7] = 1;
        img[file + 8] = 0;
        img[file + 9] = 255;
        img[file + 10] = 232;
        if (lseek(fd, 0, SEEK_SET) < 0 || write(fd, img, zsize) != (ssize_t)zsize)
            fail(&errors, "cannot write the ZFS fixture");
        else if (fm_volfs_open("zfs_member", path, &fs, err, sizeof err) != 0)
            fail(&errors, err[0] ? err : "ZFS fixture did not open");
        else {
            listed[0] = '\0';
            if (fm_volfs_getattr(fs, "", &st) != 0 || !S_ISDIR(st.st_mode))
                fail(&errors, "ZFS root was not a directory");
            if (fm_volfs_readdir(fs, "", name_cb, listed) != 0 || strcmp(listed, "hello") != 0)
                fail(&errors, "ZFS directory did not list hello");
            expect_hello(fs, "hello", &errors, "ZFS file contents were not hello");
            fm_volfs_close(fs);
            fs = NULL;
        }
        free(img);
    }
    close(fd);
    unlink(path);

    if (system("command -v mkfs.ext4 >/dev/null 2>&1") == 0) {
        char dir[] = "/tmp/fm-extsrc-XXXXXX";
        char image[] = "/tmp/fm-ext4-XXXXXX";
        char cmd[512];
        int ifd;
        if (mkdtemp(dir) && (ifd = mkstemp(image)) >= 0) {
            char hello[256];
            snprintf(hello, sizeof hello, "%s/hello.txt", dir);
            if (ftruncate(ifd, 32 * 1024 * 1024) == 0 && fm_write_text(hello, "hello", 0644) == 0) {
                snprintf(cmd, sizeof cmd, "mkfs.ext4 -F -q -d %s %s >/dev/null 2>&1", dir, image);
                if (system(cmd) == 0 && fm_volfs_open("ext4", image, &fs, err, sizeof err) == 0) {
                    expect_hello(fs, "hello.txt", &errors, "ext4 file written by mkfs.ext4 was not hello");
                    fm_volfs_close(fs);
                    fs = NULL;
                }
            }
            close(ifd);
            unlink(image);
            unlink(hello);
            rmdir(dir);
        }
    }
    if (system("command -v mkfs.ntfs >/dev/null 2>&1") == 0) {
        char dir[] = "/tmp/fm-ntsrc-XXXXXX";
        char image[] = "/tmp/fm-ntfs-XXXXXX";
        char cmd[512];
        int ifd;
        if (mkdtemp(dir) && (ifd = mkstemp(image)) >= 0) {
            char hello[256];
            snprintf(hello, sizeof hello, "%s/hello.txt", dir);
            if (ftruncate(ifd, 32 * 1024 * 1024) == 0 && fm_write_text(hello, "hello", 0644) == 0) {
                snprintf(cmd, sizeof cmd, "mkfs.ntfs -F -Q -q %s >/dev/null 2>&1", image);
                if (system(cmd) == 0) {
                    snprintf(cmd, sizeof cmd, "ntfscp -q %s %s hello.txt >/dev/null 2>&1", image, hello);
                    if (system(cmd) == 0 && fm_volfs_open("ntfs", image, &fs, err, sizeof err) == 0) {
                        expect_hello(fs, "hello.txt", &errors, "NTFS file written by ntfscp was not hello");
                        fm_volfs_close(fs);
                        fs = NULL;
                    }
                }
            }
            close(ifd);
            unlink(image);
            unlink(hello);
            rmdir(dir);
        }
    }
    {
        static const char *types[] = {"ext4", "ntfs", "apfs", "vfat", "exfat", "iso9660", "btrfs",
                                      "xfs", "f2fs", "jfs", "squashfs", "minix", "zfs_member",
                                      "hfsplus", "udf", "ufs", "reiserfs", "nilfs2", NULL};
        char junk[] = "/tmp/fm-junk-XXXXXX";
        int jfd;
        int t;
        uint8_t buf[8192];
        if ((jfd = mkstemp(junk)) >= 0) {
            memset(buf, 0xa5, sizeof buf);
            if (write(jfd, buf, sizeof buf) == (ssize_t)sizeof buf) {
                close(jfd);
                for (t = 0; types[t]; t++) {
                    fs = NULL;
                    if (fm_volfs_open(types[t], junk, &fs, err, sizeof err) == 0) {
                        fail(&errors, "garbage bytes were accepted as a filesystem");
                        fm_volfs_close(fs);
                        fs = NULL;
                    }
                }
            } else {
                close(jfd);
            }
            unlink(junk);
        }
    }
    if (system("command -v mkfs.ext4 >/dev/null 2>&1") == 0) {
        char dir[] = "/tmp/fm-extbad-XXXXXX";
        char image[] = "/tmp/fm-extbadimg-XXXXXX";
        char cmd[512];
        int ifd;
        if (mkdtemp(dir) && (ifd = mkstemp(image)) >= 0) {
            char hello[256];
            snprintf(hello, sizeof hello, "%s/hello.txt", dir);
            if (ftruncate(ifd, 32 * 1024 * 1024) == 0 && fm_write_text(hello, "hello", 0644) == 0) {
                snprintf(cmd, sizeof cmd, "mkfs.ext4 -F -q -d %s %s >/dev/null 2>&1", dir, image);
                if (system(cmd) == 0) {
                    uint8_t smash[4096];
                    memset(smash, 0xff, sizeof smash);
                    if (pwrite(ifd, smash, sizeof smash, 16 * 1024 * 1024) == (ssize_t)sizeof smash &&
                        fm_volfs_open("ext4", image, &fs, err, sizeof err) == 0) {
                        expect_hello(fs, "hello.txt", &errors,
                                     "ext4 file was lost after unrelated bytes were damaged");
                        fm_volfs_close(fs);
                        fs = NULL;
                    } else {
                        fail(&errors, "damaged ext4 volume could not be opened");
                    }
                }
            }
            close(ifd);
            unlink(image);
            unlink(hello);
            rmdir(dir);
        }
    }
    if (system("command -v mkfs.ntfs >/dev/null 2>&1") == 0) {
        char dir[] = "/tmp/fm-ntbad-XXXXXX";
        char image[] = "/tmp/fm-ntbadimg-XXXXXX";
        char cmd[512];
        int ifd;
        if (mkdtemp(dir) && (ifd = mkstemp(image)) >= 0) {
            char hello[256];
            snprintf(hello, sizeof hello, "%s/hello.txt", dir);
            if (ftruncate(ifd, 32 * 1024 * 1024) == 0 && fm_write_text(hello, "hello", 0644) == 0) {
                snprintf(cmd, sizeof cmd, "mkfs.ntfs -F -Q -q %s >/dev/null 2>&1", image);
                if (system(cmd) == 0) {
                    snprintf(cmd, sizeof cmd, "ntfscp -q %s %s hello.txt >/dev/null 2>&1", image, hello);
                    if (system(cmd) == 0) {
                        uint8_t smash[4096];
                        memset(smash, 0xff, sizeof smash);
                        if (pwrite(ifd, smash, sizeof smash, 16 * 1024 * 1024) == (ssize_t)sizeof smash &&
                            fm_volfs_open("ntfs", image, &fs, err, sizeof err) == 0) {
                            expect_hello(fs, "hello.txt", &errors,
                                         "NTFS file was lost after unrelated bytes were damaged");
                            fm_volfs_close(fs);
                            fs = NULL;
                        } else {
                            fail(&errors, "damaged NTFS volume could not be opened");
                        }
                    }
                }
            }
            close(ifd);
            unlink(image);
            unlink(hello);
            rmdir(dir);
        }
    }
    if (system("command -v mkudffs >/dev/null 2>&1") == 0) {
        char image[] = "/tmp/fm-udf-XXXXXX";
        char cmd[512];
        int ifd;
        if ((ifd = mkstemp(image)) >= 0) {
            if (ftruncate(ifd, 8 * 1024 * 1024) == 0) {
                snprintf(cmd, sizeof cmd, "mkudffs --media-type=hd --blocksize=2048 %s >/dev/null 2>&1", image);
                if (system(cmd) == 0 && fm_volfs_open("udf", image, &fs, err, sizeof err) == 0) {
                    if (fm_volfs_getattr(fs, "", &st) != 0 || !S_ISDIR(st.st_mode))
                        fail(&errors, "UDF root directory was not readable");
                    fm_volfs_close(fs);
                    fs = NULL;
                } else {
                    fail(&errors, "UDF volume written by mkudffs could not be opened");
                }
            }
            close(ifd);
            unlink(image);
        }
    }
    if (system("command -v mkfs.nilfs2 >/dev/null 2>&1") == 0) {
        char image[] = "/tmp/fm-nilfs-XXXXXX";
        char cmd[512];
        int ifd;
        if ((ifd = mkstemp(image)) >= 0) {
            if (ftruncate(ifd, 32 * 1024 * 1024) == 0) {
                snprintf(cmd, sizeof cmd, "mkfs.nilfs2 -f -B 256 %s >/dev/null 2>&1", image);
                if (system(cmd) == 0 && fm_volfs_open("nilfs2", image, &fs, err, sizeof err) == 0) {
                    if (fm_volfs_getattr(fs, "", &st) != 0 || !S_ISDIR(st.st_mode))
                        fail(&errors, "NILFS2 root directory was not readable");
                    fm_volfs_close(fs);
                    fs = NULL;
                } else {
                    fail(&errors, "NILFS2 volume written by mkfs.nilfs2 could not be opened");
                }
            }
            close(ifd);
            unlink(image);
        }
    }
    if (system("command -v mksquashfs >/dev/null 2>&1") == 0) {
        char dir[] = "/tmp/fm-sqsrc-XXXXXX";
        char image[] = "/tmp/fm-squash-XXXXXX";
        char cmd[512];
        int ifd;
        if (mkdtemp(dir) && (ifd = mkstemp(image)) >= 0) {
            char hello[256];
            char big[256];
            snprintf(hello, sizeof hello, "%s/hello.txt", dir);
            snprintf(big, sizeof big, "%s/big.bin", dir);
            close(ifd);
            unlink(image);
            if (fm_write_text(hello, "hello", 0644) == 0 && write_repeat(big, 'A', 200000) == 0) {
                snprintf(cmd, sizeof cmd, "mksquashfs %s %s -noappend -quiet >/dev/null 2>&1", dir, image);
                if (system(cmd) == 0 && fm_volfs_open("squashfs", image, &fs, err, sizeof err) == 0) {
                    expect_hello(fs, "hello.txt", &errors, "SquashFS gzip file written by mksquashfs was not hello");
                    expect_repeat(fs, "big.bin", 'A', 0, &errors, "SquashFS gzip large file was not readable");
                    expect_repeat(fs, "big.bin", 'A', 131072, &errors,
                                  "SquashFS gzip large file tail block was not readable");
                    fm_volfs_close(fs);
                    fs = NULL;
                } else {
                    fail(&errors, "SquashFS volume written by mksquashfs could not be opened");
                }
                unlink(image);
                snprintf(cmd, sizeof cmd, "mksquashfs %s %s -noappend -quiet -comp zstd >/dev/null 2>&1", dir, image);
                if (system(cmd) == 0 && fm_volfs_open("squashfs", image, &fs, err, sizeof err) == 0) {
                    expect_hello(fs, "hello.txt", &errors, "SquashFS zstd file written by mksquashfs was not hello");
                    expect_repeat(fs, "big.bin", 'A', 0, &errors, "SquashFS zstd large file was not readable");
                    fm_volfs_close(fs);
                    fs = NULL;
                }
                unlink(image);
                snprintf(cmd, sizeof cmd, "mksquashfs %s %s -noappend -quiet -comp lzo >/dev/null 2>&1", dir, image);
                if (system(cmd) == 0 && fm_volfs_open("squashfs", image, &fs, err, sizeof err) == 0) {
                    expect_hello(fs, "hello.txt", &errors, "SquashFS lzo file written by mksquashfs was not hello");
                    expect_repeat(fs, "big.bin", 'A', 0, &errors, "SquashFS lzo large file was not readable");
                    fm_volfs_close(fs);
                    fs = NULL;
                }
            }
            unlink(image);
            unlink(hello);
            unlink(big);
            rmdir(dir);
        }
    }
    if (system("command -v mkfs.btrfs >/dev/null 2>&1") == 0) {
        char dir[] = "/tmp/fm-btsrc-XXXXXX";
        char image[] = "/tmp/fm-btrfs-XXXXXX";
        char cmd[512];
        int ifd;
        if (mkdtemp(dir) && (ifd = mkstemp(image)) >= 0) {
            char hello[256];
            char big[256];
            snprintf(hello, sizeof hello, "%s/hello.txt", dir);
            snprintf(big, sizeof big, "%s/big.bin", dir);
            if (ftruncate(ifd, 256 * 1024 * 1024) == 0 && fm_write_text(hello, "hello", 0644) == 0 &&
                write_repeat(big, 'A', 200000) == 0) {
                snprintf(cmd, sizeof cmd, "mkfs.btrfs -f -q -r %s --compress zstd %s >/dev/null 2>&1", dir, image);
                if (system(cmd) == 0 && fm_volfs_open("btrfs", image, &fs, err, sizeof err) == 0) {
                    expect_hello(fs, "hello.txt", &errors, "btrfs zstd file written by mkfs.btrfs was not hello");
                    expect_repeat(fs, "big.bin", 'A', 0, &errors, "btrfs zstd large file was not readable");
                    fm_volfs_close(fs);
                    fs = NULL;
                } else {
                    fail(&errors, "btrfs volume written by mkfs.btrfs could not be opened");
                }
            }
            close(ifd);
            unlink(image);
            unlink(hello);
            unlink(big);
            rmdir(dir);
        }
    }
    if (system("command -v mkfs.jfs >/dev/null 2>&1") == 0) {
        char image[] = "/tmp/fm-jfs-XXXXXX";
        char cmd[512];
        int ifd;
        if ((ifd = mkstemp(image)) >= 0) {
            if (ftruncate(ifd, 32 * 1024 * 1024) == 0) {
                snprintf(cmd, sizeof cmd, "mkfs.jfs -q %s >/dev/null 2>&1", image);
                if (system(cmd) == 0 && fm_volfs_open("jfs", image, &fs, err, sizeof err) == 0) {
                    if (fm_volfs_getattr(fs, "", &st) != 0 || !S_ISDIR(st.st_mode))
                        fail(&errors, "JFS root directory was not readable");
                    fm_volfs_close(fs);
                    fs = NULL;
                } else {
                    fail(&errors, "JFS volume written by mkfs.jfs could not be opened");
                }
            }
            close(ifd);
            unlink(image);
        }
    }
    return errors;
}

static int test_file_hash(void)
{
    int errors = 0;
    fm_hash hash;
    char md5[33];
    char sha1[41];
    uint64_t n = 1;
    fm_hash_init(&hash);
    fm_hash_update(&hash, "hel", 3);
    fm_hash_update(&hash, "lo", 2);
    fm_hash_hex(&hash, md5, sha1);
    if (strcmp(md5, "5d41402abc4b2a76b9719d911017c592") != 0)
        fail(&errors, "MD5 of hello");
    if (strcmp(sha1, "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d") != 0)
        fail(&errors, "SHA1 of hello");
    fm_hash_init(&hash);
    fm_hash_update(&hash, "abc", 3);
    fm_hash_hex(&hash, md5, sha1);
    if (strcmp(md5, "900150983cd24fb0d6963f7d28e17f72") != 0)
        fail(&errors, "MD5 of abc");
    if (strcmp(sha1, "a9993e364706816aba3e25717850c26c9cd0d89d") != 0)
        fail(&errors, "SHA1 of abc");
    fm_hash_init(&hash);
    fm_hash_hex(&hash, md5, sha1);
    if (strcmp(md5, "d41d8cd98f00b204e9800998ecf8427e") != 0)
        fail(&errors, "MD5 of an empty file");
    if (strcmp(sha1, "da39a3ee5e6b4b0d3255bfef95601890afd80709") != 0)
        fail(&errors, "SHA1 of an empty file");
    {
        unsigned char body[768];
        char md5b[33];
        char sha1b[41];
        int i;
        for (i = 0; i < 128; i++)
            body[i] = 'a';
        fm_hash_init(&hash);
        fm_hash_update(&hash, body, 128);
        fm_hash_hex(&hash, md5, sha1);
        if (strcmp(md5, "e510683b3f5ffe4093d021808bc6ff70") != 0)
            fail(&errors, "MD5 of 128 a's");
        if (strcmp(sha1, "ad5b3fdbcb526778c2839d2f151ea753995e26a0") != 0)
            fail(&errors, "SHA1 of 128 a's");
        for (i = 0; i < 768; i++)
            body[i] = (unsigned char)(i & 255);
        fm_hash_init(&hash);
        fm_hash_update(&hash, body, sizeof body);
        fm_hash_hex(&hash, md5, sha1);
        if (strcmp(md5, "e6899eaaf06fd702f3ed3f988eb19362") != 0)
            fail(&errors, "MD5 of a multi-block buffer");
        if (strcmp(sha1, "ac2a264c8ec1f4232a40854e8239bc3a697ab1d2") != 0)
            fail(&errors, "SHA1 of a multi-block buffer");
        fm_hash_init(&hash);
        fm_hash_update(&hash, body, 1);
        fm_hash_update(&hash, body + 1, 63);
        fm_hash_update(&hash, body + 64, 64);
        fm_hash_update(&hash, body + 128, 640);
        fm_hash_hex(&hash, md5b, sha1b);
        if (strcmp(md5, md5b) != 0 || strcmp(sha1, sha1b) != 0)
            fail(&errors, "a hash split across blocks did not match one update");
    }
    if (fm_parse_hash_size("1M", &n) != 0 || n != 1024ull * 1024ull)
        fail(&errors, "1M was not one mebibyte");
    if (fm_parse_hash_size("2MiB", &n) != 0 || n != 2ull * 1024ull * 1024ull)
        fail(&errors, "2MiB was not two mebibytes");
    if (fm_parse_hash_size("1MB", &n) != 0 || n != 1024ull * 1024ull)
        fail(&errors, "1MB was not one mebibyte");
    if (fm_parse_hash_size("1G", &n) != 0 || n != 1024ull * 1024ull * 1024ull)
        fail(&errors, "1G was not one gibibyte");
    if (fm_parse_hash_size("1GiB", &n) != 0 || n != 1024ull * 1024ull * 1024ull)
        fail(&errors, "1GiB was not one gibibyte");
    if (fm_parse_hash_size("0", &n) != 0 || n != 0)
        fail(&errors, "0 was not accepted as a hash limit");
    if (fm_parse_hash_size("1K", &n) != 0 || n != 1024ull)
        fail(&errors, "1K was not one kibibyte");
    if (fm_parse_hash_size("1Mx", &n) == 0 || fm_parse_hash_size("", &n) == 0)
        fail(&errors, "a hash size with the wrong suffix was accepted");
    return errors;
}

static int test_recovery_password(void)
{
    int errors = 0;
    if (!fm_recovery_password("111111-222222-333333-444444-555555-666666-777777-888888"))
        fail(&errors, "a dashed BitLocker recovery password was not recognized");
    if (!fm_recovery_password("111111222222333333444444555555666666777777888888"))
        fail(&errors, "a 48-digit BitLocker recovery password was not recognized");
    if (fm_recovery_password("alpha-pass") || fm_recovery_password("111111-222222"))
        fail(&errors, "a short password was treated as a BitLocker recovery password");
    return errors;
}

static int test_lost_and_raid(void)
{
    enum { N = 12 * 1024 * 1024 };
    uint8_t *disk = calloc(1, N);
    struct blob b;
    fm_part_table t;
    int errors = 0;
    uint8_t *hdr;
    uint8_t *ent;
    char dir[] = "/tmp/fmnt-raid-XXXXXX";
    char a[256];
    char bpath[256];
    char cpath[256];
    char spec[256];
    int fd;
    fm_raid *raid = NULL;
    fm_raid_geo geo;
    uint8_t left[32768];
    uint8_t right[32768];
    uint8_t out[4096];
    char err[FM_ERR_MAX];
    int i;

    if (!disk)
        return fail(&errors, "out of memory");
    b.data = disk;
    b.len = N;
    memcpy(disk + 8 * 1024 * 1024 + 3, "NTFS    ", 8);
    disk[8 * 1024 * 1024 + 510] = 0x55;
    disk[8 * 1024 * 1024 + 511] = 0xaa;
    fm_part_scan(blob_read, &b, N, &t);
    {
        int found = 0;
        for (i = 0; i < t.nparts; i++) {
            if (t.parts[i].start == 8ull * 1024 * 1024 && strcmp(t.parts[i].fs_guess, "ntfs") == 0)
                found = 1;
        }
        if (!found)
            fail(&errors, "lost NTFS beyond the first 4 MiB was missed");
    }

    memset(disk, 0, N);
    hdr = disk + N - 512;
    memcpy(hdr, "EFI PART", 8);
    {
        uint64_t last = (uint64_t)(N / 512) - 1;
        int k;
        for (k = 0; k < 8; k++)
            hdr[24 + k] = (uint8_t)((last >> (8 * k)) & 0xff);
        hdr[32] = 1;
    }
    hdr[72] = 2;
    hdr[80] = 1;
    hdr[84] = 128;
    ent = disk + 1024;
    write_guid(ent, "0fc63daf848347728e793d69d8477de4");
    ent[32] = 0x00;
    ent[33] = 0x08;
    ent[40] = 0xff;
    ent[41] = 0x0f;
    fm_part_scan(blob_read, &b, N, &t);
    if (strcmp(t.scheme, "gpt") != 0 || t.nparts < 1)
        fail(&errors, "GPT backup header was not used");
    free(disk);

    if (!mkdtemp(dir))
        return errors + fail(&errors, "cannot create RAID fixture directory");
    snprintf(a, sizeof a, "%s/a", dir);
    snprintf(bpath, sizeof bpath, "%s/b", dir);
    snprintf(cpath, sizeof cpath, "%s/c", dir);
    snprintf(spec, sizeof spec, "%s/spec", dir);
    for (i = 0; i < 16384; i++) {
        left[i] = (uint8_t)(i * 3);
        right[i] = (uint8_t)(i * 3);
    }
    fd = open(a, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0 || write(fd, left, 4096) != 4096) {
        if (fd >= 0)
            close(fd);
        fail(&errors, "cannot write RAID member");
        return errors;
    }
    close(fd);
    fd = open(bpath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0 || write(fd, right, 4096) != 4096) {
        if (fd >= 0)
            close(fd);
        fail(&errors, "cannot write RAID mirror");
        return errors;
    }
    close(fd);
    memset(&geo, 0, sizeof geo);
    geo.level = 1;
    geo.chunk = 65536;
    geo.raid_disks = 2;
    geo.data_size = 4096;
    {
        const char *members[2] = {a, bpath};
        if (fm_raid_write_spec(spec, &geo, members, 2, err, sizeof err) != 0 ||
            fm_raid_open_spec(spec, &raid, err, sizeof err) != 0 || fm_raid_pread(raid, out, sizeof out, 0) != 0 ||
            memcmp(out, left, 4096) != 0)
            fail(&errors, "RAID-1 reconstruction did not return the member bytes");
        fm_raid_close(raid);
        raid = NULL;
    }
    {
        uint8_t third[32768];
        for (i = 0; i < 32768; i++) {
            left[i] = (uint8_t)i;
            right[i] = (uint8_t)(i ^ 0x5a);
            third[i] = (uint8_t)(i * 7);
        }
        fd = open(a, O_WRONLY | O_TRUNC, 0600);
        if (fd >= 0) {
            write(fd, left, 32768);
            close(fd);
        }
        fd = open(bpath, O_WRONLY | O_TRUNC, 0600);
        if (fd >= 0) {
            write(fd, right, 32768);
            close(fd);
        }
        fd = open(cpath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd >= 0) {
            write(fd, third, 32768);
            close(fd);
        }
        geo.level = 5;
        geo.layout = 2;
        geo.chunk = 4096;
        geo.raid_disks = 3;
        geo.data_size = 32768;
        {
            const char *members[3] = {a, bpath, "missing"};
            uint8_t expect[4096];
            /* Linux left-symmetric RAID-5: stripe 2, data index 1 lands on disk 2.
               With that member missing, the chunk is the XOR of disks 0 and 1. */
            for (i = 0; i < 4096; i++)
                expect[i] = (uint8_t)(left[8192 + i] ^ right[8192 + i]);
            if (fm_raid_write_spec(spec, &geo, members, 3, err, sizeof err) != 0 ||
                fm_raid_open_spec(spec, &raid, err, sizeof err) != 0)
                fail(&errors, "RAID-5 reconstruction spec did not open");
            else if (fm_raid_pread(raid, out, 4096, 20480) != 0 || memcmp(out, expect, 4096) != 0)
                fail(&errors, "RAID-5 with a missing member did not reconstruct");
            fm_raid_close(raid);
        }
        unlink(cpath);
    }
    unlink(a);
    unlink(bpath);
    unlink(spec);
    rmdir(dir);
    return errors;
}

int fm_selftest(void)
{
    int errors = 0;
    errors += test_mbr_and_fat();
    errors += test_extended();
    errors += test_gpt();
    errors += test_detect_file();
    errors += test_ewf_roundtrip();
    errors += test_ewf2_roundtrip();
    errors += test_vss_roundtrip();
    errors += test_raid_superblock();
    errors += test_parse_region();
    errors += test_structure_detail();
    errors += test_ldm_spaces_and_scan();
    errors += test_bitlocker_protectors();
    errors += test_bitlocker_clear_key();
    errors += test_boot_kind();
    errors += test_carve_signatures();
    errors += test_info_files();
    errors += test_volfs();
    errors += test_file_hash();
    errors += test_recovery_password();
    errors += test_lost_and_raid();
    if (errors == 0)
        printf("self-test passed\n");
    else
        fprintf(stderr, "self-test failed: %d\n", errors);
    return errors ? 1 : 0;
}
