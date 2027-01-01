#ifndef FM_INTERNAL_H
#define FM_INTERNAL_H

#include "fm.h"

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

int fm_have_cmd(const char *name);
int fm_mkdir_p(const char *path, mode_t mode);
int fm_realpath(const char *path, char *out, size_t outlen);
int fm_resolve_create(const char *path, char *out, size_t outlen);
int fm_dir_empty(const char *path);
int fm_fs_listed(const char *name);
int fm_exec(char *const argv[], const char *stdin_data, int *status,
            char *out, size_t outlen, char *err, size_t errlen);
int fm_exec_ok(char *const argv[], const char *stdin_data, char *err, size_t errlen);
void fm_trim_trailing(char *s);
int fm_rm_tree(const char *path);
int fm_write_text(const char *path, const char *text, mode_t mode);
int fm_append_text(const char *path, const char *text);

uint64_t fm_le64(const uint8_t *p);
uint32_t fm_le32(const uint8_t *p);
uint16_t fm_le16(const uint8_t *p);
uint64_t fm_be64(const uint8_t *p);
uint32_t fm_be32(const uint8_t *p);
uint16_t fm_be16(const uint8_t *p);
void fm_sanitize_name(const char *in, char *out, size_t outlen);
void fm_image_stem(const char *path, char *out, size_t outlen);

typedef int (*fm_read_fn)(void *ctx, void *buf, size_t n, uint64_t off);

int fm_identify_path(const char *path, char *type, size_t typelen, char *label, size_t labellen);
int fm_part_scan(fm_read_fn rd, void *ctx, uint64_t size, fm_part_table *out);
int fm_part_scan_opt(fm_read_fn rd, void *ctx, uint64_t size, fm_part_table *out, uint64_t scan_step);

typedef struct fm_image fm_image;
typedef struct fm_ewf fm_ewf;

fm_ewf *fm_ewf_open(const char *path, uint64_t *size, char *err, size_t errlen);
int fm_ewf_pread(fm_ewf *ewf, void *buf, size_t n, uint64_t off);
int fm_ewf_md5(const fm_ewf *ewf, char out[33]);
int fm_ewf_meta(const fm_ewf *ewf, char *out, size_t outlen);
void fm_ewf_close(fm_ewf *ewf);

fm_image *fm_image_open(const char *path, const char *format_force, char *err, size_t errlen);
void fm_image_close(fm_image *img);
int fm_image_pread(fm_image *img, void *buf, size_t n, uint64_t off);
uint64_t fm_image_size(const fm_image *img);
const char *fm_image_format(const fm_image *img);
int fm_image_ewf_md5(const fm_image *img, char out[33]);
int fm_image_ewf_meta(const fm_image *img, char *out, size_t outlen);
int fm_image_read_fn(void *ctx, void *buf, size_t n, uint64_t off);

int fm_detect_format(const char *path, char *format, size_t formatlen,
                     uint64_t *size_out, char *err, size_t errlen);
const char *fm_qemu_name(const char *format);
int fm_format_wrapped(const char *format);
int fm_container_kind(const char *path);
int fm_unknown_container(const char *path);
int fm_extract_layer(const char *src, const char *destdir, const fm_mount_opts *opt, char *err, size_t errlen);
int fm_unwrap(const char *source, const char *workdir, const fm_mount_opts *opt, char *out, size_t outlen,
              int *is_tree, char *format, size_t formatlen, char *note, size_t notelen, char *err, size_t errlen);

int fm_nbd_connect(const char *image, const char *qemu_format, char *dev, size_t devlen,
                   pid_t *pid_out, char *err, size_t errlen);
void *fm_vdisk_open(const char *path, const char *format, uint64_t *size_out, char *err, size_t errlen);
int fm_vdisk_pread(void *ctx, void *buf, size_t n, uint64_t off);
void fm_vdisk_close(void *ctx);
typedef struct fm_aff fm_aff;
fm_aff *fm_aff_open(const char *path, uint64_t *size_out, char *err, size_t errlen);
int fm_aff_pread(fm_aff *a, void *buf, size_t n, uint64_t off);
void fm_aff_close(fm_aff *a);
typedef struct fm_luks fm_luks;
fm_luks *fm_luks_open(const char *path, const char *secret, const char *key_file, char *err, size_t errlen);
int fm_luks_pread(fm_luks *lk, void *buf, size_t n, uint64_t off);
uint64_t fm_luks_size(const fm_luks *lk);
void fm_luks_close(fm_luks *lk);
int fm_nbd_serve_luks(const char *device, const char *secret, const char *key_file, const char *logfile,
                      char *dev, size_t devlen, pid_t *pid_out, char *err, size_t errlen);
typedef struct fm_lvm fm_lvm;
fm_lvm *fm_lvm_open(const char **devs, int ndevs, char *err, size_t errlen);
int fm_lvm_count(const fm_lvm *lv);
const char *fm_lvm_name(const fm_lvm *lv, int index);
uint64_t fm_lvm_size(const fm_lvm *lv, int index);
int fm_lvm_pread(fm_lvm *lv, int index, void *buf, size_t n, uint64_t off);
const char *fm_lvm_problem(const fm_lvm *lv, int index);
const char *fm_lvm_note(const fm_lvm *lv, int index);
int fm_lvm_group(const fm_lvm *lv, int index);
int fm_lvm_groups(const fm_lvm *lv);
const char *fm_lvm_group_name(const fm_lvm *lv, int group);
int fm_lvm_group_missing(const fm_lvm *lv, int group);
int fm_lvm_group_pvs(const fm_lvm *lv, int group);
int fm_lvm_device_group(const fm_lvm *lv, int dev);
void fm_lvm_close(fm_lvm *lv);
int fm_nbd_serve_lvm(const char **devs, int ndevs, int index, const char *logfile, char *dev, size_t devlen,
                     pid_t *pid_out, char *err, size_t errlen);
typedef struct fm_ldm fm_ldm;
fm_ldm *fm_ldm_open(const char *path, char *err, size_t errlen);
int fm_ldm_count(const fm_ldm *ld);
const char *fm_ldm_name(const fm_ldm *ld, int index);
uint64_t fm_ldm_size(const fm_ldm *ld, int index);
int fm_ldm_pread(fm_ldm *ld, int index, void *buf, size_t n, uint64_t off);
void fm_ldm_close(fm_ldm *ld);
int fm_nbd_serve_ldm(const char *device, int index, const char *logfile, char *dev, size_t devlen, pid_t *pid_out,
                     char *err, size_t errlen);
int fm_decompress_file(const char *format, const char *src, const char *dest, char *err, size_t errlen);
int fm_extract_archive(const char *format, const char *src, const char *dest, const char *pass, char *err,
                       size_t errlen);
int fm_mknod_blk(const char *path, unsigned maj, unsigned min);
int fm_ensure_dir(const char *path);
int fm_load_kernel_module(const char *name);
int fm_ensure_nbd_nodes(void);
int fm_ensure_dm_control(void);
int fm_ensure_fuse(void);
int fm_bind_mount(const char *src, const char *dst, char *err, size_t errlen);
int fm_umount_sys(const char *path, int lazy, char *err, size_t errlen);
int fm_dm_ioctl_create(const char *name, const char *table, char *dev, size_t devlen, char *err, size_t errlen);
int fm_dm_ioctl_remove(const char *name);
int fm_dm_ioctl_exists(const char *name);
typedef struct fm_sha256_ctx {
    uint32_t h[8];
    uint8_t block[64];
    size_t n;
    uint64_t bits;
} fm_sha256_ctx;
void fm_sha256_init(fm_sha256_ctx *s);
void fm_sha256_update(fm_sha256_ctx *s, const void *data, size_t n);
void fm_sha256(const void *data, size_t n, uint8_t out[32]);
void fm_hmac_sha256(const uint8_t *key, size_t keylen, const uint8_t *data, size_t n, uint8_t out[32]);
int fm_pbkdf2_sha256(const uint8_t *pass, size_t passlen, const uint8_t *salt, size_t saltlen, unsigned iter,
                     uint8_t *out, size_t outlen);
int fm_pbkdf2_sha1(const uint8_t *pass, size_t passlen, const uint8_t *salt, size_t saltlen, unsigned iter,
                   uint8_t *out, size_t outlen);
void fm_sha512(const void *data, size_t n, uint8_t out[64]);
size_t fm_digest_size(const char *hash);
int fm_digest(const char *hash, const void *data, size_t n, uint8_t *out);
int fm_pbkdf2(const char *hash, const uint8_t *pass, size_t passlen, const uint8_t *salt, size_t saltlen,
              unsigned iter, uint8_t *out, size_t outlen);
int fm_aes_ecb(const uint8_t *key, unsigned key_len, const uint8_t in[16], uint8_t out[16], int enc);
int fm_aes_cbc(const uint8_t *key, unsigned key_len, const uint8_t iv[16], const uint8_t *in, uint8_t *out, size_t n,
               int enc);
int fm_aes_xts(const uint8_t *key, unsigned key_len, const uint8_t iv[16], const uint8_t *in, uint8_t *out, size_t n,
               int enc);
int fm_nbd_serve(const char *backend, const char *format, const char *logfile, char *dev, size_t devlen,
                 pid_t *pid_out, char *err, size_t errlen);
int fm_nbd_serve_vss(const char *device, int store, const char *logfile, char *dev, size_t devlen,
                     pid_t *pid_out, char *err, size_t errlen);
int fm_nbd_serve_raid(const char *specfile, const char *logfile, char *dev, size_t devlen, pid_t *pid_out,
                      char *err, size_t errlen);

typedef struct fm_bde fm_bde;
int fm_bde_open(const char *path, const char *secret, const char *key_file, fm_bde **out, char *err,
                size_t errlen);
int fm_bde_pread(fm_bde *bde, void *buf, size_t n, uint64_t off);
uint64_t fm_bde_size(const fm_bde *bde);
void fm_bde_close(fm_bde *bde);
int fm_bde_make_clear_test(const char *path, const char *password, char *err, size_t errlen);
int fm_nbd_serve_bde(const char *device, const char *secret, const char *key_file, const char *logfile,
                     char *dev, size_t devlen, pid_t *pid_out, char *err, size_t errlen);

#define FM_RAID_MAX 32
typedef struct fm_raid_geo {
    int level;
    int layout;
    uint32_t chunk;
    int raid_disks;
    uint64_t data_offset;
    uint64_t data_size; /* bytes used on every member; 0 when the array does not record it */
    uint64_t dev_size;  /* data area of the member this was read from */
    uint64_t events;    /* update counter; a member that is behind holds stale data */
    int role;
    char uuid[64];
} fm_raid_geo;

typedef struct fm_raid fm_raid;
int fm_raid_read_member(const char *dev, fm_raid_geo *geo, char *err, size_t errlen);
int fm_raid_arrange(const char **devs, int ndevs, fm_raid_geo *geo, int *role, char *err, size_t errlen);
const char *fm_raid_level_name(int level, char *buf, size_t len);
int fm_raid_write_spec(const char *path, const fm_raid_geo *geo, const char **members, int nmembers, char *err,
                       size_t errlen);
int fm_raid_open_spec(const char *path, fm_raid **out, char *err, size_t errlen);
typedef int (*fm_raid_member_fn)(void *ctx, int slot, void *buf, size_t n, uint64_t off);
int fm_raid_open_members(const fm_raid_geo *geo, const uint8_t *have, fm_raid_member_fn rd, void *ctx,
                         fm_raid **out, char *err, size_t errlen);
int fm_raid_pread(fm_raid *raid, void *buf, size_t n, uint64_t off);
uint64_t fm_raid_size(const fm_raid *raid);
void fm_raid_close(fm_raid *raid);
int fm_block_force_ro(const char *path, char *err, size_t errlen);
void fm_block_restore_rw(void);
int fm_source_md5(const char *path, char out[33], char *err, size_t errlen);

typedef struct fm_vss fm_vss;
int fm_vss_open(const char *path, fm_vss **out, char *err, size_t errlen);
int fm_vss_count(const fm_vss *vss);
uint64_t fm_vss_size(const fm_vss *vss);
int fm_vss_created(const fm_vss *vss, int index, char *buf, size_t len);
int fm_vss_pread(fm_vss *vss, int index, void *buf, size_t n, uint64_t off);
void fm_vss_close(fm_vss *vss);
int fm_nbd_find_free(char *dev, size_t devlen, char *err, size_t errlen);
int fm_nbd_wait_connected(const char *dev, pid_t pid, char *err, size_t errlen);
void fm_nbd_release_kernel(const char *dev);
void fm_nbd_stop_kernel_md(const char *dev);
void fm_nbd_claim_done(void);
int fm_nbd_disconnect(const char *dev);

int fm_dm_linear(const char *name, const char *blockdev, uint64_t offset, uint64_t length, char *dev,
                 size_t devlen, char *err, size_t errlen);
int fm_dm_table(const char *name, const char *table, char *dev, size_t devlen, char *err, size_t errlen);
int fm_dm_remove(const char *name);
int fm_boot_kind(const uint8_t *boot, size_t n);
int fm_recovery_password(const char *text);

typedef struct fm_hash {
    uint32_t md5[4];
    uint32_t sha1[5];
    uint64_t nbytes;
    uint8_t block[64];
    unsigned nblock;
} fm_hash;

void fm_hash_init(fm_hash *h);
void fm_hash_update(fm_hash *h, const void *data, size_t n);
void fm_hash_hex(const fm_hash *h, char md5[33], char sha1[41]);
void fm_sha1(const void *data, size_t n, uint8_t out[20]);

int fm_loop_attach(const char *file, uint64_t offset, uint64_t sizelimit, int sector_size,
                   char *dev, size_t devlen, char *err, size_t errlen);
int fm_loop_detach(const char *dev);

int fm_loop_is_ro(const char *dev);
int fm_blkid_type(const char *dev, char *type, size_t typelen, char *label, size_t labellen);

int fm_is_mounted(const char *path);
int fm_mount_fs(const char *dev, const char *target, const char *fstype,
                uid_t uid, gid_t gid, int allow_exec, char *err, size_t errlen);
int fm_umount_path(const char *path, int lazy, char *err, size_t errlen);

const char *fm_state_root(void);

struct fm_catalog_row {
    const char *path;
    const char *exported;
    const char *volume;
    const char *filesystem;
    const char *name;
    const char *type;
    int have_stat;
    unsigned mode;
    unsigned permissions;
    unsigned long long uid;
    unsigned long long gid;
    unsigned long long size;
    unsigned long long nlink;
    unsigned long long inode;
    unsigned long long rdev;
    unsigned long long blocks;
    unsigned long long blksize;
    long long atime;
    long atime_nsec;
    long long mtime;
    long mtime_nsec;
    long long ctime;
    long ctime_nsec;
    int have_hash_limit;
    unsigned long long hash_limit;
    const char *md5;
    const char *sha1;
    const char *hash_skipped;
    const char *link;
    const char *error;
    const char *fs_meta;
    int have_carve;
    long long offset;
    long long length;
    const char *how;
    const char *puid;
    const char *format;
    const char *pronom;
};

int fm_find_pronom(char *out, size_t outlen);
int fm_catalog_open(const char *csv_path, const char *sqlite_path, char *err, size_t errlen);
void fm_catalog_close(void);
int fm_catalog_wanted(void);
void fm_catalog_put(const struct fm_catalog_row *row);

#include "volfs.h"

#endif
