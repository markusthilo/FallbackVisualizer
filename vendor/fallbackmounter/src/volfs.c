#include "internal.h"
#include "volfs.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

struct fm_volfs {
    const char *kind;
    void *priv;
    void (*close)(void *);
    int (*getattr)(void *, const char *, struct stat *);
    int (*readdir)(void *, const char *, int (*)(void *, const char *), void *);
    int (*readlink)(void *, const char *, char *, size_t);
    int (*open_file)(void *, const char *, uint64_t *);
    int (*pread)(void *, uint64_t, void *, size_t, off_t);
    void (*release)(void *, uint64_t);
    void (*meta)(void *, const char *, FILE *);
};

const char **fm_ext_names(void);
void *fm_ext_open(const char *dev, char *err, size_t errlen);
void fm_ext_close(void *priv);
int fm_ext_getattr(void *priv, const char *path, struct stat *st);
int fm_ext_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user);
int fm_ext_readlink(void *priv, const char *path, char *buf, size_t buflen);
int fm_ext_open_file(void *priv, const char *path, uint64_t *fh);
int fm_ext_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off);
void fm_ext_release(void *priv, uint64_t fh);
void fm_ext_meta(void *priv, const char *path, FILE *fp);

const char **fm_nt_names(void);
void *fm_nt_open(const char *dev, char *err, size_t errlen);
void fm_nt_close(void *priv);
int fm_nt_getattr(void *priv, const char *path, struct stat *st);
int fm_nt_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user);
int fm_nt_readlink(void *priv, const char *path, char *buf, size_t buflen);
int fm_nt_open_file(void *priv, const char *path, uint64_t *fh);
int fm_nt_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off);
void fm_nt_release(void *priv, uint64_t fh);
void fm_nt_meta(void *priv, const char *path, FILE *fp);

const char **fm_fat_names(void);
const char **fm_exfat_names(void);
void *fm_fat_open(const char *dev, char *err, size_t errlen);
void *fm_exfat_open(const char *dev, char *err, size_t errlen);
void fm_dos_close(void *priv);
int fm_dos_getattr(void *priv, const char *path, struct stat *st);
int fm_dos_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user);
int fm_dos_readlink(void *priv, const char *path, char *buf, size_t buflen);
int fm_dos_open_file(void *priv, const char *path, uint64_t *fh);
int fm_dos_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off);
void fm_dos_release(void *priv, uint64_t fh);
void fm_dos_meta(void *priv, const char *path, FILE *fp);

const char **fm_iso_names(void);
void *fm_iso_open(const char *dev, char *err, size_t errlen);
void fm_iso_close(void *priv);
int fm_iso_getattr(void *priv, const char *path, struct stat *st);
int fm_iso_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user);
int fm_iso_readlink(void *priv, const char *path, char *buf, size_t buflen);
int fm_iso_open_file(void *priv, const char *path, uint64_t *fh);
int fm_iso_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off);
void fm_iso_release(void *priv, uint64_t fh);
void fm_iso_meta(void *priv, const char *path, FILE *fp);

const char **fm_zfs_names(void);
void *fm_zfs_open(const char *dev, char *err, size_t errlen);
void *fm_zfs_open_named(const char *dev, const char *view, char *err, size_t errlen);
int fm_zfs_list(const char *dev, char names[][80], int max);
void fm_zfs_close(void *priv);
int fm_zfs_getattr(void *priv, const char *path, struct stat *st);
int fm_zfs_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user);
int fm_zfs_readlink(void *priv, const char *path, char *buf, size_t buflen);
int fm_zfs_open_file(void *priv, const char *path, uint64_t *fh);
int fm_zfs_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off);
void fm_zfs_release(void *priv, uint64_t fh);
void fm_zfs_meta(void *priv, const char *path, FILE *fp);
const char **fm_btrfs_names(void);
void *fm_btrfs_open(const char *dev, char *err, size_t errlen);
void *fm_btrfs_open_named(const char *dev, const char *view, char *err, size_t errlen);
int fm_btrfs_list(const char *dev, char names[][80], int max);
void fm_btrfs_close(void *priv);
int fm_btrfs_getattr(void *priv, const char *path, struct stat *st);
int fm_btrfs_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user);
int fm_btrfs_readlink(void *priv, const char *path, char *buf, size_t buflen);
int fm_btrfs_open_file(void *priv, const char *path, uint64_t *fh);
int fm_btrfs_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off);
void fm_btrfs_release(void *priv, uint64_t fh);
void fm_btrfs_meta(void *priv, const char *path, FILE *fp);

const char **fm_apfs_names(void);
void *fm_apfs_open(const char *dev, char *err, size_t errlen);
void *fm_apfs_open_named(const char *dev, const char *view, char *err, size_t errlen);
int fm_apfs_list(const char *dev, char names[][80], int max);
void fm_apfs_close(void *priv);
int fm_apfs_getattr(void *priv, const char *path, struct stat *st);
int fm_apfs_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user);
int fm_apfs_readlink(void *priv, const char *path, char *buf, size_t buflen);
int fm_apfs_open_file(void *priv, const char *path, uint64_t *fh);
int fm_apfs_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off);
void fm_apfs_release(void *priv, uint64_t fh);
void fm_apfs_meta(void *priv, const char *path, FILE *fp);

const char **fm_squash_names(void);
void *fm_squash_open(const char *dev, char *err, size_t errlen);
void fm_squash_close(void *priv);
int fm_squash_getattr(void *priv, const char *path, struct stat *st);
int fm_squash_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user);
int fm_squash_readlink(void *priv, const char *path, char *buf, size_t buflen);
int fm_squash_open_file(void *priv, const char *path, uint64_t *fh);
int fm_squash_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off);
void fm_squash_release(void *priv, uint64_t fh);
void fm_squash_meta(void *priv, const char *path, FILE *fp);

const char **fm_minix_names(void);
void *fm_minix_open(const char *dev, char *err, size_t errlen);
void fm_minix_close(void *priv);
int fm_minix_getattr(void *priv, const char *path, struct stat *st);
int fm_minix_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user);
int fm_minix_readlink(void *priv, const char *path, char *buf, size_t buflen);
int fm_minix_open_file(void *priv, const char *path, uint64_t *fh);
int fm_minix_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off);
void fm_minix_release(void *priv, uint64_t fh);
void fm_minix_meta(void *priv, const char *path, FILE *fp);

const char **fm_jfs_names(void);
void *fm_jfs_open(const char *dev, char *err, size_t errlen);
void fm_jfs_close(void *priv);
int fm_jfs_getattr(void *priv, const char *path, struct stat *st);
int fm_jfs_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user);
int fm_jfs_readlink(void *priv, const char *path, char *buf, size_t buflen);
int fm_jfs_open_file(void *priv, const char *path, uint64_t *fh);
int fm_jfs_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off);
void fm_jfs_release(void *priv, uint64_t fh);
void fm_jfs_meta(void *priv, const char *path, FILE *fp);

const char **fm_f2fs_names(void);
void *fm_f2fs_open(const char *dev, char *err, size_t errlen);
void fm_f2fs_close(void *priv);
int fm_f2fs_getattr(void *priv, const char *path, struct stat *st);
int fm_f2fs_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user);
int fm_f2fs_readlink(void *priv, const char *path, char *buf, size_t buflen);
int fm_f2fs_open_file(void *priv, const char *path, uint64_t *fh);
int fm_f2fs_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off);
void fm_f2fs_release(void *priv, uint64_t fh);
void fm_f2fs_meta(void *priv, const char *path, FILE *fp);

const char **fm_xfs_names(void);
void *fm_xfs_open(const char *dev, char *err, size_t errlen);
void fm_xfs_close(void *priv);
int fm_xfs_getattr(void *priv, const char *path, struct stat *st);
int fm_xfs_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user);
int fm_xfs_readlink(void *priv, const char *path, char *buf, size_t buflen);
int fm_xfs_open_file(void *priv, const char *path, uint64_t *fh);
int fm_xfs_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off);
void fm_xfs_release(void *priv, uint64_t fh);
void fm_xfs_meta(void *priv, const char *path, FILE *fp);

const char **fm_hfs_names(void);
void *fm_hfs_open(const char *dev, char *err, size_t errlen);
void fm_hfs_close(void *priv);
int fm_hfs_getattr(void *priv, const char *path, struct stat *st);
int fm_hfs_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user);
int fm_hfs_readlink(void *priv, const char *path, char *buf, size_t buflen);
int fm_hfs_open_file(void *priv, const char *path, uint64_t *fh);
int fm_hfs_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off);
void fm_hfs_release(void *priv, uint64_t fh);
void fm_hfs_meta(void *priv, const char *path, FILE *fp);

const char **fm_udf_names(void);
void *fm_udf_open(const char *dev, char *err, size_t errlen);
void fm_udf_close(void *priv);
int fm_udf_getattr(void *priv, const char *path, struct stat *st);
int fm_udf_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user);
int fm_udf_readlink(void *priv, const char *path, char *buf, size_t buflen);
int fm_udf_open_file(void *priv, const char *path, uint64_t *fh);
int fm_udf_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off);
void fm_udf_release(void *priv, uint64_t fh);
void fm_udf_meta(void *priv, const char *path, FILE *fp);

const char **fm_ufs_names(void);
void *fm_ufs_open(const char *dev, char *err, size_t errlen);
void fm_ufs_close(void *priv);
int fm_ufs_getattr(void *priv, const char *path, struct stat *st);
int fm_ufs_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user);
int fm_ufs_readlink(void *priv, const char *path, char *buf, size_t buflen);
int fm_ufs_open_file(void *priv, const char *path, uint64_t *fh);
int fm_ufs_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off);
void fm_ufs_release(void *priv, uint64_t fh);
void fm_ufs_meta(void *priv, const char *path, FILE *fp);

const char **fm_reiser_names(void);
void *fm_reiser_open(const char *dev, char *err, size_t errlen);
void fm_reiser_close(void *priv);
int fm_reiser_getattr(void *priv, const char *path, struct stat *st);
int fm_reiser_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user);
int fm_reiser_readlink(void *priv, const char *path, char *buf, size_t buflen);
int fm_reiser_open_file(void *priv, const char *path, uint64_t *fh);
int fm_reiser_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off);
void fm_reiser_release(void *priv, uint64_t fh);
void fm_reiser_meta(void *priv, const char *path, FILE *fp);

const char **fm_nilfs_names(void);
void *fm_nilfs_open(const char *dev, char *err, size_t errlen);
void fm_nilfs_close(void *priv);
int fm_nilfs_getattr(void *priv, const char *path, struct stat *st);
int fm_nilfs_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user);
int fm_nilfs_readlink(void *priv, const char *path, char *buf, size_t buflen);
int fm_nilfs_open_file(void *priv, const char *path, uint64_t *fh);
int fm_nilfs_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off);
void fm_nilfs_release(void *priv, uint64_t fh);
void fm_nilfs_meta(void *priv, const char *path, FILE *fp);

const char **fm_apfs_names(void);
void *fm_apfs_open(const char *dev, char *err, size_t errlen);
void *fm_apfs_open_named(const char *dev, const char *view, char *err, size_t errlen);
int fm_apfs_list(const char *dev, char names[][80], int max);
void fm_apfs_close(void *priv);
int fm_apfs_getattr(void *priv, const char *path, struct stat *st);
int fm_apfs_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user);
int fm_apfs_readlink(void *priv, const char *path, char *buf, size_t buflen);
int fm_apfs_open_file(void *priv, const char *path, uint64_t *fh);
int fm_apfs_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off);
void fm_apfs_release(void *priv, uint64_t fh);
void fm_apfs_meta(void *priv, const char *path, FILE *fp);

static int listed(const char **names, const char *fstype)
{
    int i;
    if (!fstype)
        return 0;
    for (i = 0; names[i]; i++) {
        if (strcmp(names[i], fstype) == 0)
            return 1;
    }
    return 0;
}

int fm_volfs_supports(const char *fstype)
{
    return listed(fm_ext_names(), fstype) || listed(fm_nt_names(), fstype) || listed(fm_fat_names(), fstype) ||
           listed(fm_exfat_names(), fstype) || listed(fm_iso_names(), fstype) || listed(fm_zfs_names(), fstype) ||
           listed(fm_btrfs_names(), fstype) || listed(fm_xfs_names(), fstype) || listed(fm_f2fs_names(), fstype) ||
           listed(fm_minix_names(), fstype) || listed(fm_jfs_names(), fstype) || listed(fm_squash_names(), fstype) ||
           listed(fm_apfs_names(), fstype) || listed(fm_hfs_names(), fstype) || listed(fm_udf_names(), fstype) ||
           listed(fm_ufs_names(), fstype) || listed(fm_reiser_names(), fstype) || listed(fm_nilfs_names(), fstype);
}

static void bind_ext(fm_volfs *fs)
{
    fs->close = fm_ext_close;
    fs->getattr = fm_ext_getattr;
    fs->readdir = fm_ext_readdir;
    fs->readlink = fm_ext_readlink;
    fs->open_file = fm_ext_open_file;
    fs->pread = fm_ext_pread;
    fs->release = fm_ext_release;
    fs->meta = fm_ext_meta;
}

static void bind_nt(fm_volfs *fs)
{
    fs->close = fm_nt_close;
    fs->getattr = fm_nt_getattr;
    fs->readdir = fm_nt_readdir;
    fs->readlink = fm_nt_readlink;
    fs->open_file = fm_nt_open_file;
    fs->pread = fm_nt_pread;
    fs->release = fm_nt_release;
    fs->meta = fm_nt_meta;
}

static void bind_dos(fm_volfs *fs)
{
    fs->close = fm_dos_close;
    fs->getattr = fm_dos_getattr;
    fs->readdir = fm_dos_readdir;
    fs->readlink = fm_dos_readlink;
    fs->open_file = fm_dos_open_file;
    fs->pread = fm_dos_pread;
    fs->release = fm_dos_release;
    fs->meta = fm_dos_meta;
}

static void bind_iso(fm_volfs *fs)
{
    fs->close = fm_iso_close;
    fs->getattr = fm_iso_getattr;
    fs->readdir = fm_iso_readdir;
    fs->readlink = fm_iso_readlink;
    fs->open_file = fm_iso_open_file;
    fs->pread = fm_iso_pread;
    fs->release = fm_iso_release;
    fs->meta = fm_iso_meta;
}

static void bind_zfs(fm_volfs *fs)
{
    fs->close = fm_zfs_close;
    fs->getattr = fm_zfs_getattr;
    fs->readdir = fm_zfs_readdir;
    fs->readlink = fm_zfs_readlink;
    fs->open_file = fm_zfs_open_file;
    fs->pread = fm_zfs_pread;
    fs->release = fm_zfs_release;
    fs->meta = fm_zfs_meta;
}

static void bind_btrfs(fm_volfs *fs)
{
    fs->close = fm_btrfs_close;
    fs->getattr = fm_btrfs_getattr;
    fs->readdir = fm_btrfs_readdir;
    fs->readlink = fm_btrfs_readlink;
    fs->open_file = fm_btrfs_open_file;
    fs->pread = fm_btrfs_pread;
    fs->release = fm_btrfs_release;
    fs->meta = fm_btrfs_meta;
}

static void bind_squash(fm_volfs *fs)
{
    fs->close = fm_squash_close;
    fs->getattr = fm_squash_getattr;
    fs->readdir = fm_squash_readdir;
    fs->readlink = fm_squash_readlink;
    fs->open_file = fm_squash_open_file;
    fs->pread = fm_squash_pread;
    fs->release = fm_squash_release;
    fs->meta = fm_squash_meta;
}

static void bind_minix(fm_volfs *fs)
{
    fs->close = fm_minix_close;
    fs->getattr = fm_minix_getattr;
    fs->readdir = fm_minix_readdir;
    fs->readlink = fm_minix_readlink;
    fs->open_file = fm_minix_open_file;
    fs->pread = fm_minix_pread;
    fs->release = fm_minix_release;
    fs->meta = fm_minix_meta;
}

static void bind_jfs(fm_volfs *fs)
{
    fs->close = fm_jfs_close;
    fs->getattr = fm_jfs_getattr;
    fs->readdir = fm_jfs_readdir;
    fs->readlink = fm_jfs_readlink;
    fs->open_file = fm_jfs_open_file;
    fs->pread = fm_jfs_pread;
    fs->release = fm_jfs_release;
    fs->meta = fm_jfs_meta;
}

static void bind_f2fs(fm_volfs *fs)
{
    fs->close = fm_f2fs_close;
    fs->getattr = fm_f2fs_getattr;
    fs->readdir = fm_f2fs_readdir;
    fs->readlink = fm_f2fs_readlink;
    fs->open_file = fm_f2fs_open_file;
    fs->pread = fm_f2fs_pread;
    fs->release = fm_f2fs_release;
    fs->meta = fm_f2fs_meta;
}

static void bind_apfs(fm_volfs *fs)
{
    fs->close = fm_apfs_close;
    fs->getattr = fm_apfs_getattr;
    fs->readdir = fm_apfs_readdir;
    fs->readlink = fm_apfs_readlink;
    fs->open_file = fm_apfs_open_file;
    fs->pread = fm_apfs_pread;
    fs->release = fm_apfs_release;
    fs->meta = fm_apfs_meta;
}

static void bind_hfs(fm_volfs *fs)
{
    fs->close = fm_hfs_close;
    fs->getattr = fm_hfs_getattr;
    fs->readdir = fm_hfs_readdir;
    fs->readlink = fm_hfs_readlink;
    fs->open_file = fm_hfs_open_file;
    fs->pread = fm_hfs_pread;
    fs->release = fm_hfs_release;
    fs->meta = fm_hfs_meta;
}

static void bind_udf(fm_volfs *fs)
{
    fs->close = fm_udf_close;
    fs->getattr = fm_udf_getattr;
    fs->readdir = fm_udf_readdir;
    fs->readlink = fm_udf_readlink;
    fs->open_file = fm_udf_open_file;
    fs->pread = fm_udf_pread;
    fs->release = fm_udf_release;
    fs->meta = fm_udf_meta;
}

static void bind_ufs(fm_volfs *fs)
{
    fs->close = fm_ufs_close;
    fs->getattr = fm_ufs_getattr;
    fs->readdir = fm_ufs_readdir;
    fs->readlink = fm_ufs_readlink;
    fs->open_file = fm_ufs_open_file;
    fs->pread = fm_ufs_pread;
    fs->release = fm_ufs_release;
    fs->meta = fm_ufs_meta;
}

static void bind_reiser(fm_volfs *fs)
{
    fs->close = fm_reiser_close;
    fs->getattr = fm_reiser_getattr;
    fs->readdir = fm_reiser_readdir;
    fs->readlink = fm_reiser_readlink;
    fs->open_file = fm_reiser_open_file;
    fs->pread = fm_reiser_pread;
    fs->release = fm_reiser_release;
    fs->meta = fm_reiser_meta;
}

static void bind_nilfs(fm_volfs *fs)
{
    fs->close = fm_nilfs_close;
    fs->getattr = fm_nilfs_getattr;
    fs->readdir = fm_nilfs_readdir;
    fs->readlink = fm_nilfs_readlink;
    fs->open_file = fm_nilfs_open_file;
    fs->pread = fm_nilfs_pread;
    fs->release = fm_nilfs_release;
    fs->meta = fm_nilfs_meta;
}

static void bind_xfs(fm_volfs *fs)
{
    fs->close = fm_xfs_close;
    fs->getattr = fm_xfs_getattr;
    fs->readdir = fm_xfs_readdir;
    fs->readlink = fm_xfs_readlink;
    fs->open_file = fm_xfs_open_file;
    fs->pread = fm_xfs_pread;
    fs->release = fm_xfs_release;
    fs->meta = fm_xfs_meta;
}

static void split_view(const char *spec, char *dev, size_t devlen, const char **view)
{
    const char *hash;
    snprintf(dev, devlen, "%s", spec ? spec : "");
    *view = NULL;
    hash = strrchr(dev, '#');
    if (hash && hash != dev) {
        *(char *)hash = '\0';
        *view = hash + 1;
    }
}

int fm_volfs_list_views(const char *fstype, const char *dev, char names[][80], int max)
{
    char path[FM_PATH_MAX];
    const char *view = NULL;
    if (!fstype || !dev || max <= 0)
        return 0;
    split_view(dev, path, sizeof path, &view);
    (void)view;
    if (listed(fm_apfs_names(), fstype))
        return fm_apfs_list(path, names, max);
    if (listed(fm_btrfs_names(), fstype))
        return fm_btrfs_list(path, names, max);
    if (listed(fm_zfs_names(), fstype))
        return fm_zfs_list(path, names, max);
    return 0;
}

int fm_volfs_open(const char *fstype, const char *dev, fm_volfs **out, char *err, size_t errlen)
{
    fm_volfs *fs = calloc(1, sizeof *fs);
    char path[FM_PATH_MAX];
    const char *view = NULL;
    if (!fs) {
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    split_view(dev, path, sizeof path, &view);
    if (listed(fm_ext_names(), fstype)) {
        fs->priv = fm_ext_open(path, err, errlen);
        bind_ext(fs);
    } else if (listed(fm_nt_names(), fstype)) {
        fs->priv = fm_nt_open(path, err, errlen);
        bind_nt(fs);
    } else if (listed(fm_fat_names(), fstype)) {
        fs->priv = fm_fat_open(path, err, errlen);
        bind_dos(fs);
    } else if (listed(fm_exfat_names(), fstype)) {
        fs->priv = fm_exfat_open(path, err, errlen);
        bind_dos(fs);
    } else if (listed(fm_iso_names(), fstype)) {
        fs->priv = fm_iso_open(path, err, errlen);
        bind_iso(fs);
    } else if (listed(fm_zfs_names(), fstype)) {
        fs->priv = view && view[0] ? fm_zfs_open_named(path, view, err, errlen) : fm_zfs_open(path, err, errlen);
        bind_zfs(fs);
    } else if (listed(fm_btrfs_names(), fstype)) {
        fs->priv = view && view[0] ? fm_btrfs_open_named(path, view, err, errlen) : fm_btrfs_open(path, err, errlen);
        bind_btrfs(fs);
    } else if (listed(fm_xfs_names(), fstype)) {
        fs->priv = fm_xfs_open(path, err, errlen);
        bind_xfs(fs);
    } else if (listed(fm_squash_names(), fstype)) {
        fs->priv = fm_squash_open(path, err, errlen);
        bind_squash(fs);
    } else if (listed(fm_minix_names(), fstype)) {
        fs->priv = fm_minix_open(path, err, errlen);
        bind_minix(fs);
    } else if (listed(fm_jfs_names(), fstype)) {
        fs->priv = fm_jfs_open(path, err, errlen);
        bind_jfs(fs);
    } else if (listed(fm_f2fs_names(), fstype)) {
        fs->priv = fm_f2fs_open(path, err, errlen);
        bind_f2fs(fs);
    } else if (listed(fm_apfs_names(), fstype)) {
        fs->priv = view && view[0] ? fm_apfs_open_named(path, view, err, errlen) : fm_apfs_open(path, err, errlen);
        bind_apfs(fs);
    } else if (listed(fm_hfs_names(), fstype)) {
        fs->priv = fm_hfs_open(path, err, errlen);
        bind_hfs(fs);
    } else if (listed(fm_udf_names(), fstype)) {
        fs->priv = fm_udf_open(path, err, errlen);
        bind_udf(fs);
    } else if (listed(fm_ufs_names(), fstype)) {
        fs->priv = fm_ufs_open(path, err, errlen);
        bind_ufs(fs);
    } else if (listed(fm_reiser_names(), fstype)) {
        fs->priv = fm_reiser_open(path, err, errlen);
        bind_reiser(fs);
    } else if (listed(fm_nilfs_names(), fstype)) {
        fs->priv = fm_nilfs_open(path, err, errlen);
        bind_nilfs(fs);
    } else {
        snprintf(err, errlen, "no userspace filesystem reader");
        free(fs);
        return -1;
    }
    if (!fs->priv) {
        free(fs);
        return -1;
    }
    fs->kind = fstype;
    *out = fs;
    return 0;
}

void fm_volfs_close(fm_volfs *fs)
{
    if (!fs)
        return;
    fs->close(fs->priv);
    free(fs);
}

int fm_volfs_getattr(fm_volfs *fs, const char *path, struct stat *st)
{
    return fs->getattr(fs->priv, path ? path : "", st);
}

int fm_volfs_readdir(fm_volfs *fs, const char *path, int (*cb)(void *, const char *), void *ctx)
{
    return fs->readdir(fs->priv, path ? path : "", cb, ctx);
}

int fm_volfs_readlink(fm_volfs *fs, const char *path, char *buf, size_t buflen)
{
    return fs->readlink(fs->priv, path ? path : "", buf, buflen);
}

int fm_volfs_open_file(fm_volfs *fs, const char *path, uint64_t *fh)
{
    return fs->open_file(fs->priv, path ? path : "", fh);
}

int fm_volfs_pread(fm_volfs *fs, uint64_t fh, void *buf, size_t n, off_t off)
{
    /* The readers report a failed read as -1 or as a negative errno. -1 would reach the
       caller as EPERM; what happened is an I/O error. */
    int got = fs->pread(fs->priv, fh, buf, n, off);
    return got == -1 ? -EIO : got;
}

void fm_volfs_release(fm_volfs *fs, uint64_t fh)
{
    fs->release(fs->priv, fh);
}

void fm_volfs_meta(fm_volfs *fs, const char *path, FILE *fp)
{
    fprintf(fp, "{\"fstype\":\"%s\"", fs->kind ? fs->kind : "");
    if (fs->meta)
        fs->meta(fs->priv, path ? path : "", fp);
    fputc('}', fp);
}
