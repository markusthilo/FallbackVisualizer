#ifndef FV_REGF_H
#define FV_REGF_H

#include "fv.h"
#include "util.h"

/*
 * Reader for Windows registry hive files. Keys are named by the offset of
 * their cell, and 0 means no key. The hive is read as it lies on disk:
 * transaction logs beside it are not replayed.
 */
typedef struct fv_hive fv_hive;

enum {
    FV_REG_NONE = 0,
    FV_REG_SZ = 1,
    FV_REG_EXPAND_SZ = 2,
    FV_REG_BINARY = 3,
    FV_REG_DWORD = 4,
    FV_REG_DWORD_BE = 5,
    FV_REG_LINK = 6,
    FV_REG_MULTI_SZ = 7,
    FV_REG_QWORD = 11
};

typedef struct fv_reg_value {
    char *name; /* "" for the default value */
    uint32_t type;
    unsigned char *data;
    size_t len;
} fv_reg_value;

int fv_hive_is(const unsigned char *data, size_t len);
fv_hive *fv_hive_open(const unsigned char *data, size_t len);
void fv_hive_close(fv_hive *hive);

uint32_t fv_hive_root(const fv_hive *hive);
/* Follow a path such as "Microsoft\\Windows NT\\CurrentVersion" down from key. Case is ignored. */
uint32_t fv_hive_find(const fv_hive *hive, uint32_t key, const char *path);
char *fv_hive_key_name(const fv_hive *hive, uint32_t key);
int fv_hive_key_time(const fv_hive *hive, uint32_t key, long long *unix_seconds);
size_t fv_hive_subkey_count(const fv_hive *hive, uint32_t key);
/* The subkeys of key in a fresh array the caller frees, or NULL. */
uint32_t *fv_hive_subkeys(const fv_hive *hive, uint32_t key, size_t *count);
size_t fv_hive_value_count(const fv_hive *hive, uint32_t key);
int fv_hive_value_at(const fv_hive *hive, uint32_t key, size_t index, fv_reg_value *out);
int fv_hive_value(const fv_hive *hive, uint32_t key, const char *name, fv_reg_value *out);
void fv_reg_value_free(fv_reg_value *value);

/* A value as text: strings as they are, numbers in decimal, lists joined with "; ", binary as hex. */
char *fv_reg_text(const fv_reg_value *value);
/* Shorthands that read one value and free it again. */
char *fv_hive_text(const fv_hive *hive, uint32_t key, const char *name);
int fv_hive_u64(const fv_hive *hive, uint32_t key, const char *name, uint64_t *out);

/* Note one value of key under the attribute name as. Returns 1 when the value exists and is not empty. */
int fv_reg_note(const fv_hive *hive, uint32_t key, const char *value_name, fv_attrs *attrs, fv_buf *text,
                const char *as);
/* A value whose first eight bytes are a FILETIME. */
int fv_reg_filetime(const fv_hive *hive, uint32_t key, const char *value_name, long long *out);

/* The control set the system last booted with, from Select\Current, or ControlSet001. */
uint32_t fv_hive_control_set(const fv_hive *hive);

/* Which hive this is, from the keys under its root: SAM, SYSTEM, SOFTWARE, NTUSER, USRCLASS, SECURITY, or "". */
const char *fv_hive_kind(const fv_hive *hive);

/* main() of a module that decodes hives: decode is called for every hive found in the export. */
typedef int (*fv_hive_decode)(const fv_module *mod, const fv_record *rec, const fv_hive *hive);
int fv_hive_module_main(int argc, char **argv, fv_module *mod, fv_hive_decode decode);

#endif
