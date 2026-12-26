#ifndef FV_H
#define FV_H

#include <stddef.h>

/*
 * One artefact module is one command:
 *   fv-mod-<type> --info
 *   fv-mod-<type> --export DIRECTORY [--work WORKDIR]
 * --info prints a single JSON object. --export prints one JSON object per
 * hit, one object per line. DIRECTORY is a FallbackMounter export.
 * --work writes WORKDIR/<artefact-type>/<id>/ with the data needed to
 * visualize that hit later.
 */

typedef struct fv_record {
    const char *volume;
    const char *source_path;
    const char *name;
    const char *type;
    const char *mode;
    const char *permissions;
    long long uid;
    long long gid;
    long long size;
    long long nlink;
    long long inode;
    long long atime;
    long long mtime;
    long long ctime;
    int has_uid;
    int has_gid;
    int has_size;
    int has_nlink;
    int has_inode;
    int has_atime;
    int has_mtime;
    int has_ctime;
    const char *md5;
    const char *sha1;
    const char *fstype;
    const char *link_target;
    const char *error;
    const char *hash_skipped;
    const char *meta_path;
    const char *content_path;
    const char *abs_content;
    const char *export_root;
    int carved;
    const char *puid;
    const char *format_name;
    const char *carve_how;
    const char *pronom_version;
    long long offset;
    long long length;
    int has_offset;
    int has_length;
    const char *filesystem_json;
    unsigned char magic[64];
    size_t magic_len;
} fv_record;

typedef struct fv_attrs fv_attrs;

fv_attrs *fv_attrs_new(void);
void fv_attrs_free(fv_attrs *attrs);
void fv_attrs_str(fv_attrs *attrs, const char *key, const char *value);
void fv_attrs_i64(fv_attrs *attrs, const char *key, long long value);
void fv_attrs_bool(fv_attrs *attrs, const char *key, int value);
void fv_attrs_raw(fv_attrs *attrs, const char *key, const char *raw_json);
const char *fv_attrs_json(fv_attrs *attrs);

typedef struct fv_module {
    const char *name;
    const char *main_category;
    const char *sub_category;
    const char *artefact_type;
    const char *description;
    const char *version;
    int (*accept)(const fv_record *rec);
    void (*enrich)(const fv_record *rec, fv_attrs *attrs);
    int (*run)(const char *export_root, const struct fv_module *mod);
} fv_module;

int fv_module_main(int argc, char **argv, const fv_module *mod);
void fv_emit(const fv_module *mod, const fv_record *rec, const char *attributes_json);
void fv_enrich_metadata(const fv_record *rec, fv_attrs *attrs);

int fv_walk(const char *export_root, int (*cb)(const fv_record *rec, void *user), void *user);
const char *fv_walk_error(void);
int fv_export_pair(const char *export_root, const char *volume, char *meta, size_t mlen, char *content,
                   size_t clen);

void fv_work_set(const char *work_root);
const char *fv_work_root(void);
int fv_work_failed(void);
int fv_work_write(const fv_module *mod, const fv_record *rec, const char *json_line);
int fv_is_text(const fv_record *rec);

unsigned char *fv_read_content(const fv_record *rec, size_t limit, size_t *out_len);

int fv_is_jpeg(const fv_record *rec);
int fv_is_png(const fv_record *rec);
int fv_is_mpeg_audio(const fv_record *rec);
int fv_jpeg_info(const fv_record *rec, int *width, int *height, int *components);
int fv_png_info(const fv_record *rec, int *width, int *height, int *bit_depth, int *color_type);
int fv_has_exif(const fv_record *rec);
int fv_exif_fill(const fv_record *rec, fv_attrs *attrs);
int fv_mp3_fill(const fv_record *rec, fv_attrs *attrs);

#endif
