#ifndef FV_JSON_H
#define FV_JSON_H

#include <stddef.h>

typedef struct fv_json fv_json;

fv_json *fv_json_parse(const char *text, size_t len);
void fv_json_free(fv_json *j);
const char *fv_json_error(void);

const fv_json *fv_json_object_get(const fv_json *j, const char *key);
int fv_json_is_null(const fv_json *j);
int fv_json_is_object(const fv_json *j);
const char *fv_json_string(const fv_json *j);
int fv_json_i64(const fv_json *j, long long *out);
const char *fv_json_raw(const fv_json *j, size_t *len);

#endif
