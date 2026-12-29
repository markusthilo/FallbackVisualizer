#ifndef FV_CFB_H
#define FV_CFB_H

#include <stddef.h>
#include <stdint.h>

/*
 * Reader for the OLE compound file layout of the published MS-CFB
 * specification: jump lists, legacy Office documents, MSI, Outlook messages.
 * The directory is read flat. Names are compared without regard to case.
 */
typedef struct fv_cfb fv_cfb;

enum { FV_CFB_STORAGE = 1, FV_CFB_STREAM = 2, FV_CFB_ROOT = 5 };

int fv_cfb_is(const unsigned char *data, size_t len);
fv_cfb *fv_cfb_open(const unsigned char *data, size_t len);
void fv_cfb_close(fv_cfb *cfb);
size_t fv_cfb_count(const fv_cfb *cfb);
const char *fv_cfb_name(const fv_cfb *cfb, size_t index);
int fv_cfb_type(const fv_cfb *cfb, size_t index);
uint64_t fv_cfb_size(const fv_cfb *cfb, size_t index);
int fv_cfb_find(const fv_cfb *cfb, const char *name);
/* The bytes of one stream in a fresh allocation, or NULL. Streams above limit are refused. */
unsigned char *fv_cfb_read(const fv_cfb *cfb, size_t index, size_t limit, size_t *len);

#endif
