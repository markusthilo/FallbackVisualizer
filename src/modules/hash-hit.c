#include "fv.h"

#include "hash.h"
#include "util.h"

#include <ctype.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static int file_hashes(const char *path, char sha256[65], char sha512[129])
{
    size_t len = 0;
    const unsigned char *data = fv_map(path, &len);
    unsigned char d256[32];
    unsigned char d512[64];

    sha256[0] = '\0';
    sha512[0] = '\0';
    if (!data)
        return -1;
    fv_sha256_once(data, len, d256);
    fv_sha512_once(data, len, d512);
    fv_unmap(data, len);
    fv_hex(d256, 32, sha256);
    fv_hex(d512, 64, sha512);
    return 0;
}

struct hashset {
    char **v;
    size_t n;
    size_t cap;
};

static int cmp_str(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

static int add_hash(struct hashset *set, const char *hex)
{
    char *copy;
    char **nv;
    size_t i;
    size_t n = strlen(hex);

    if (n != 32 && n != 40 && n != 64 && n != 128)
        return 0;
    for (i = 0; i < n; i++) {
        if (!isxdigit((unsigned char)hex[i]))
            return 0;
    }
    copy = malloc(n + 1);
    if (!copy)
        return -1;
    for (i = 0; i < n; i++)
        copy[i] = (char)tolower((unsigned char)hex[i]);
    copy[n] = '\0';
    if (set->n == set->cap) {
        size_t cap = set->cap ? set->cap * 2 : 32;
        nv = realloc(set->v, cap * sizeof *nv);
        if (!nv) {
            free(copy);
            return -1;
        }
        set->v = nv;
        set->cap = cap;
    }
    set->v[set->n++] = copy;
    return 0;
}

static int load_file(struct hashset *set, const char *path)
{
    FILE *fp = fopen(path, "r");
    char line[2048];

    if (!fp)
        return 0;
    while (fgets(line, sizeof line, fp)) {
        char *p = line;
        while (*p) {
            char *start;
            char *end;
            char saved;
            while (*p && (isspace((unsigned char)*p) || *p == ',' || *p == '"' || *p == ';'))
                p++;
            if (!*p || *p == '#')
                break;
            start = p;
            while (*p && !isspace((unsigned char)*p) && *p != ',' && *p != '"' && *p != ';')
                p++;
            end = p;
            saved = *end;
            *end = '\0';
            if (add_hash(set, start) != 0) {
                fclose(fp);
                return -1;
            }
            *end = saved;
        }
    }
    fclose(fp);
    return 0;
}

static int load_dir(struct hashset *set, const char *dir)
{
    DIR *d = opendir(dir);
    struct dirent *de;

    if (!d)
        return 0;
    while ((de = readdir(d)) != NULL) {
        char path[4096];
        struct stat st;
        if (de->d_name[0] == '.')
            continue;
        if (snprintf(path, sizeof path, "%s/%s", dir, de->d_name) >= (int)sizeof path)
            continue;
        if (stat(path, &st) != 0 || !S_ISREG(st.st_mode))
            continue;
        if (load_file(set, path) != 0) {
            closedir(d);
            return -1;
        }
    }
    closedir(d);
    return 0;
}

static int load_sets(struct hashset *set)
{
    const char *env = getenv("FV_HASHSET");
    const char *work = fv_work_root();
    char path[4096];

    if (env && env[0]) {
        struct stat st;
        if (stat(env, &st) == 0) {
            if (S_ISDIR(st.st_mode)) {
                if (load_dir(set, env) != 0)
                    return -1;
            } else if (load_file(set, env) != 0) {
                return -1;
            }
        }
    }
    if (load_dir(set, "/work/hashsets") != 0)
        return -1;
    if (work && work[0]) {
        if (snprintf(path, sizeof path, "%s/hashsets", work) < (int)sizeof path && load_dir(set, path) != 0)
            return -1;
        if (snprintf(path, sizeof path, "%s/../hashsets", work) < (int)sizeof path && load_dir(set, path) != 0)
            return -1;
        if (snprintf(path, sizeof path, "%s/../../hashsets", work) < (int)sizeof path && load_dir(set, path) != 0)
            return -1;
    }
    if (set->n)
        qsort(set->v, set->n, sizeof *set->v, cmp_str);
    return 0;
}

static int bsearch_cmp(const void *key, const void *elem)
{
    const char *want = *(const char *const *)key;
    const char *got = *(char *const *)elem;
    return strcmp(want, got);
}

/* bsearch needs the key to have the same type as elements: char * */
static int has_hash_fixed(const struct hashset *set, const char *hex)
{
    char key[129];
    char *pkey;
    size_t i;
    size_t n;

    if (!hex || !hex[0] || !set->n)
        return 0;
    n = strlen(hex);
    if (n >= sizeof key)
        return 0;
    for (i = 0; i < n; i++)
        key[i] = (char)tolower((unsigned char)hex[i]);
    key[n] = '\0';
    pkey = key;
    return bsearch(&pkey, set->v, set->n, sizeof *set->v, bsearch_cmp) != NULL;
}

struct ctx {
    const fv_module *mod;
    const struct hashset *set;
    int emitted;
    int err;
};

static int on_record(const fv_record *rec, void *user)
{
    struct ctx *ctx = user;
    const char *which = NULL;
    fv_attrs *attrs;

    if (!rec->type || strcmp(rec->type, "file") != 0)
        return 0;
    if (has_hash_fixed(ctx->set, rec->md5))
        which = "md5";
    else if (has_hash_fixed(ctx->set, rec->sha1))
        which = "sha1";
    else if (rec->abs_content) {
        char sha256[65];
        char sha512[129];
        if (file_hashes(rec->abs_content, sha256, sha512) == 0) {
            if (has_hash_fixed(ctx->set, sha256))
                which = "sha256";
            else if (has_hash_fixed(ctx->set, sha512))
                which = "sha512";
        }
        if (!which && rec->abs_content) {
            unsigned char digest[16];
            char edonkey[33];
            if (fv_edonkey_file(rec->abs_content, digest) == 0) {
                fv_hex(digest, 16, edonkey);
                if (has_hash_fixed(ctx->set, edonkey))
                    which = "edonkey";
            }
        }
    }
    if (!which)
        return 0;
    attrs = fv_attrs_new();
    if (!attrs) {
        ctx->err = 1;
        return -1;
    }
    fv_enrich_metadata(rec, attrs);
    fv_attrs_str(attrs, "hash_set", which);
    fv_emit(ctx->mod, rec, fv_attrs_json(attrs));
    fv_attrs_free(attrs);
    ctx->emitted++;
    return 0;
}

static void free_set(struct hashset *set)
{
    size_t i;
    for (i = 0; i < set->n; i++)
        free(set->v[i]);
    free(set->v);
}

static int run(const char *export_root, const fv_module *mod)
{
    struct hashset set;
    struct ctx ctx;

    memset(&set, 0, sizeof set);
    if (load_sets(&set) != 0) {
        free_set(&set);
        return -1;
    }
    memset(&ctx, 0, sizeof ctx);
    ctx.mod = mod;
    ctx.set = &set;
    if (fv_walk(export_root, on_record, &ctx) != 0 || ctx.err) {
        fprintf(stderr, "%s: %s\n", mod->artefact_type, ctx.err ? "hash lookup failed" : fv_walk_error());
        free_set(&set);
        return -1;
    }
    free_set(&set);
    return ctx.emitted;
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "hash-hit",
        .main_category = "Analysis",
        .sub_category = "Integrity",
        .artefact_type = "hash-hit",
        .description = "File whose MD5, SHA-1, SHA-256, SHA-512 or eDonkey hash is listed in a case hash set under hashsets.",
        .version = "1",
        .run = run,
    };
    return fv_module_main(argc, argv, &mod);
}
