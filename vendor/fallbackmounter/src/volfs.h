#ifndef FM_VOLFS_H
#define FM_VOLFS_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/types.h>

typedef struct fm_volfs fm_volfs;

/* path is relative to the volume root. An empty path is the root. */
int fm_volfs_supports(const char *fstype);
int fm_volfs_open(const char *fstype, const char *dev, fm_volfs **out, char *err, size_t errlen);
int fm_volfs_list_views(const char *fstype, const char *dev, char names[][80], int max);
void fm_volfs_close(fm_volfs *fs);
int fm_volfs_getattr(fm_volfs *fs, const char *path, struct stat *st);
int fm_volfs_readdir(fm_volfs *fs, const char *path, int (*cb)(void *ctx, const char *name), void *ctx);
int fm_volfs_readlink(fm_volfs *fs, const char *path, char *buf, size_t buflen);
int fm_volfs_open_file(fm_volfs *fs, const char *path, uint64_t *fh);
int fm_volfs_pread(fm_volfs *fs, uint64_t fh, void *buf, size_t n, off_t off);
void fm_volfs_release(fm_volfs *fs, uint64_t fh);
void fm_volfs_meta(fm_volfs *fs, const char *path, FILE *fp);

#endif
