#ifndef FM_H
#define FM_H

#include <stdio.h>

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _FILE_OFFSET_BITS
#define _FILE_OFFSET_BITS 64
#endif

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define FM_VERSION "0.2.0_alpha_2027-01-01"
#define FM_PART_MAX 128
#define FM_PATH_MAX 4096
#define FM_ERR_MAX 768
#define FM_NAME_MAX 256

typedef struct fm_part {
    int number;
    uint64_t start;
    uint64_t size;
    uint64_t data_off;
    char type_name[64];
    char gpt_name[80];
    char fs_guess[32];
    char detail[256];
    int clear_key;
    int tpm;
    char hashes[1536];
    int container;
    int mount_default;
} fm_part;

typedef struct fm_part_table {
    char scheme[16];
    int sector_size;
    int whole_disk;
    fm_part parts[FM_PART_MAX];
    int nparts;
} fm_part_table;

typedef struct fm_probe_info {
    char source[FM_PATH_MAX];
    char format[16];
    uint64_t size;
    char note[FM_ERR_MAX];
    char ewf_meta[8192];
    fm_part_table table;
} fm_probe_info;

typedef struct fm_region {
    uint64_t offset;
    uint64_t length;
    char type[32];
    int partno;
    int imageno;
} fm_region;

typedef struct fm_mount_opts {
    int try_lvm;
    int try_raid;
    int try_ldm;
    int try_luks;
    int try_bitlocker;
    const char *key_file;
    const char *const *key_files;
    int nkey_files;
    const char *passphrase;
    const char *const *passphrases;
    int npassphrases;
    const char *force_type;
    const fm_region *regions;
    int nregions;
    const int *only_parts;
    int only_count;
    int (*ask_secret)(const char *prompt, char *buf, size_t len, void *ctx);
    void *ask_ctx;
    void (*on_info)(const char *line, void *ctx);
    void *info_ctx;
    int no_fuse;
    uint64_t max_hash;
    int max_hash_set;
    int nest_depth;
    int nest_depth_set;
    int jobs;
    int jobs_set;
    int no_carving;
    int carving_only;
    const char *csv_path;
    const char *sqlite_path;
    int scan_lost;
    uint64_t scan_step;
    int raid_level;
    int raid_level_set;
    const char *raid_order;
    uint32_t raid_chunk;
    int raid_chunk_set;
    int raid_layout;
    int raid_layout_set;
    int raid_missing;
    int raid_missing_set;
    const char *apfs_volume;
    const char *btrfs_subvol;
    const char *zfs_dataset;
} fm_mount_opts;

typedef struct fm_mount_item {
    int number;
    char name[64];
    char fs[32];
    int mounted;
    char detail[192];
} fm_mount_item;

typedef struct fm_mount_report {
    char format[16];
    uint64_t size;
    char loop_summary[128];
    fm_mount_item items[FM_PART_MAX];
    int nitems;
} fm_mount_report;

typedef struct fm_session_info {
    char id[32];
    char source[FM_PATH_MAX];
    char mountpoint[FM_PATH_MAX];
    char format[16];
} fm_session_info;

typedef struct fm_carve_report {
    int files;
    int patterns;
    int truncated;
    char version[16];
} fm_carve_report;

typedef struct fm_carve_progress {
    int phase;
    uint64_t done;
    uint64_t total;
    int files;
} fm_carve_progress;

typedef void (*fm_carve_progress_fn)(const fm_carve_progress *st, void *ctx);

int fm_probe(const char *source, const fm_mount_opts *opt, fm_probe_info *out, char *err, size_t errlen);
int fm_carve(const char *source, const char *dest, const char *sigfile, FILE *list,
             fm_carve_progress_fn on_progress, void *progress_ctx, fm_carve_report *rep,
             const fm_mount_opts *opt, char *err, size_t errlen);
void fm_carve_status(char *buf, size_t len, const fm_carve_progress *st, double elapsed_sec);
void fm_print_probe(const fm_probe_info *probe, FILE *fp);
void fm_write_info_text(FILE *fp, const fm_probe_info *probe, const char *mountpoint, const fm_mount_opts *opt,
                        const fm_mount_report *rep);
void fm_write_info_json(FILE *fp, const fm_probe_info *probe, const char *mountpoint, const fm_mount_opts *opt,
                        const fm_mount_report *rep);
int fm_write_hashcat(FILE *fp, const fm_probe_info *probe);
int fm_parse_region(const char *text, uint64_t *offset, uint64_t *length, int *partno);
int fm_parse_part(const char *text, uint64_t *offset, uint64_t *length, int *partno, int *imageno, char *type,
                  size_t typelen);
int fm_ewf_media_md5(const char *path, char out[33], char *err, size_t errlen);
int fm_detect_format(const char *path, char *format, size_t formatlen, uint64_t *size_out, char *err,
                     size_t errlen);
int fm_block_force_ro(const char *path, char *err, size_t errlen);
int fm_source_md5(const char *path, char out[33], char *err, size_t errlen);
int fm_mount(const char *source, const char *mountpoint, const fm_mount_opts *opt,
             fm_mount_report *rep, char *err, size_t errlen);
int fm_mount_images(const char **sources, int nsources, const char *mountpoint, const fm_mount_opts *opt,
                    fm_mount_report *rep, char *err, size_t errlen);

typedef struct fm_export_report {
    int volumes;
    int files;
    int directories;
    int links;
    int skipped;
    int carved_files;
    int containers;
    char carve_version[16];
} fm_export_report;

int fm_parse_hash_size(const char *text, uint64_t *out);
int fm_export(const char *source, const char *dest, const fm_mount_opts *opt, const char *sigfile,
              fm_carve_progress_fn on_progress, void *progress_ctx, fm_export_report *rep, char *err, size_t errlen);
int fm_export_images(const char **sources, int nsources, const char *dest, const fm_mount_opts *opt,
                     const char *sigfile, fm_carve_progress_fn on_progress, void *progress_ctx, fm_export_report *rep,
                     char *err, size_t errlen);
int fm_umount(const char *mountpoint, int lazy, char *err, size_t errlen);
int fm_sessions(fm_session_info *out, int max);

int fm_selftest(void);
int fm_fuse_worker(const char *session_dir);
int fm_doctor(void);
int fm_tui_main(void);

int fm_is_root(void);
void fm_invoking_user(uid_t *uid, gid_t *gid);
int fm_ensure_root(int argc, char **argv);
int fm_run_root(const char *const *args);
void fm_human_size(uint64_t n, char *buf, size_t len);
const char *fm_version(void);

#endif
