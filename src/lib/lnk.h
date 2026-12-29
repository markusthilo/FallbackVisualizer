#ifndef FV_LNK_H
#define FV_LNK_H

#include "fv.h"
#include "util.h"

/* A Windows shell link as laid out in the published MS-SHLLINK specification. */
typedef struct fv_lnk {
    char *target;       /* the best path to the target that the link offers */
    char *local_path;   /* local base path joined with the common suffix */
    char *network_path; /* share name joined with the common suffix */
    char *item_path;    /* path rebuilt from the shell item list */
    char *volume_label;
    char *description;
    char *relative_path;
    char *working_dir;
    char *arguments;
    char *icon;
    char *env_target;
    char machine_id[20];
    char droid_volume[40];
    char droid_file[40];
    char mac[20];
    const char *drive_type;
    unsigned drive_serial;
    int has_volume;
    unsigned flags;
    unsigned attributes;
    unsigned file_size;
    long long ctime, atime, mtime;
    int has_ctime, has_atime, has_mtime;
    size_t used; /* bytes of the buffer the link occupies */
} fv_lnk;

int fv_lnk_is(const unsigned char *data, size_t len);
int fv_lnk_parse(const unsigned char *data, size_t len, fv_lnk *out);
void fv_lnk_free(fv_lnk *lnk);
/* Adds what the link says as attributes and as lines of text. Either may be NULL. */
void fv_lnk_report(const fv_lnk *lnk, fv_attrs *attrs, fv_buf *text);

/* The path a list of shell items spells out, such as the one in a link or an MRU value. */
char *fv_shell_items_path(const unsigned char *list, size_t len);

void fv_guid_text(const unsigned char *p, char out[40]);

#endif
