#include "fv.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static double entropy_of(const unsigned char *buf, size_t n)
{
    size_t counts[256];
    size_t i;
    double e = 0.0;
    if (!n)
        return 0.0;
    memset(counts, 0, sizeof counts);
    for (i = 0; i < n; i++)
        counts[buf[i]]++;
    for (i = 0; i < 256; i++) {
        double p;
        if (!counts[i])
            continue;
        p = (double)counts[i] / (double)n;
        e -= p * log2(p);
    }
    return e;
}

static int accept(const fv_record *rec)
{
    unsigned char *buf;
    size_t n = 0;
    double e;
    if (!rec->type || strcmp(rec->type, "file") != 0)
        return 0;
    if (rec->has_size && rec->size < 1024)
        return 0;
    buf = fv_read_content(rec, 64 * 1024, &n);
    if (!buf)
        return 0;
    e = entropy_of(buf, n);
    free(buf);
    return e >= 7.5;
}

static void enrich(const fv_record *rec, fv_attrs *attrs)
{
    unsigned char *buf;
    size_t n = 0;
    char value[32];
    buf = fv_read_content(rec, 64 * 1024, &n);
    if (!buf)
        return;
    snprintf(value, sizeof value, "%.3f", entropy_of(buf, n));
    fv_attrs_str(attrs, "entropy", value);
    free(buf);
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "entropy-high",
        .main_category = "Analysis",
        .sub_category = "Interesting",
        .artefact_type = "entropy-high",
        .description = "File whose leading bytes have high entropy, a common sign of compressed or encrypted content.",
        .version = "1",
        .accept = accept,
        .enrich = enrich,
    };
    return fv_module_main(argc, argv, &mod);
}
