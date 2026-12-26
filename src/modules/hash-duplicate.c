#include "fv.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct hit {
    char *md5;
    char *volume;
    char *source_path;
    char *name;
    char *meta_path;
    char *content_path;
    char *abs_content;
    long long size;
    long long mtime;
    int has_size;
    int has_mtime;
    int count;
};

struct bag {
    struct hit *v;
    size_t n;
    size_t cap;
    int err;
};

static char *copy_str(const char *s)
{
    size_t n;
    char *d;

    if (!s)
        return NULL;
    n = strlen(s);
    d = malloc(n + 1);
    if (!d)
        return NULL;
    memcpy(d, s, n + 1);
    return d;
}

static void hit_clear(struct hit *h)
{
    free(h->md5);
    free(h->volume);
    free(h->source_path);
    free(h->name);
    free(h->meta_path);
    free(h->content_path);
    free(h->abs_content);
    memset(h, 0, sizeof *h);
}

static int on_record(const fv_record *rec, void *user)
{
    struct bag *bag = user;
    struct hit *nv;
    struct hit *h;

    if (!rec->md5 || !rec->md5[0] || !rec->type || strcmp(rec->type, "file") != 0)
        return 0;
    if (bag->n == bag->cap) {
        size_t cap = bag->cap ? bag->cap * 2 : 32;
        nv = realloc(bag->v, cap * sizeof *nv);
        if (!nv) {
            bag->err = 1;
            return -1;
        }
        bag->v = nv;
        bag->cap = cap;
    }
    h = &bag->v[bag->n];
    memset(h, 0, sizeof *h);
    h->md5 = copy_str(rec->md5);
    h->volume = copy_str(rec->volume);
    h->source_path = copy_str(rec->source_path);
    h->name = copy_str(rec->name);
    h->meta_path = copy_str(rec->meta_path);
    h->content_path = copy_str(rec->content_path);
    h->abs_content = copy_str(rec->abs_content);
    h->size = rec->size;
    h->mtime = rec->mtime;
    h->has_size = rec->has_size;
    h->has_mtime = rec->has_mtime;
    if (!h->md5) {
        hit_clear(h);
        bag->err = 1;
        return -1;
    }
    bag->n++;
    return 0;
}

static int cmp_md5(const void *a, const void *b)
{
    return strcmp(((const struct hit *)a)->md5, ((const struct hit *)b)->md5);
}

static int run(const char *export_root, const fv_module *mod)
{
    struct bag bag;
    size_t i;
    int emitted = 0;

    memset(&bag, 0, sizeof bag);
    if (fv_walk(export_root, on_record, &bag) != 0 || bag.err) {
        fprintf(stderr, "%s: %s\n", mod->artefact_type, bag.err ? "out of memory" : fv_walk_error());
        for (i = 0; i < bag.n; i++)
            hit_clear(&bag.v[i]);
        free(bag.v);
        return -1;
    }
    qsort(bag.v, bag.n, sizeof *bag.v, cmp_md5);
    for (i = 0; i < bag.n;) {
        size_t j = i + 1;
        while (j < bag.n && strcmp(bag.v[j].md5, bag.v[i].md5) == 0)
            j++;
        if (j - i > 1) {
            size_t k;
            for (k = i; k < j; k++) {
                fv_record rec;
                fv_attrs *attrs;
                memset(&rec, 0, sizeof rec);
                rec.volume = bag.v[k].volume;
                rec.source_path = bag.v[k].source_path;
                rec.name = bag.v[k].name;
                rec.meta_path = bag.v[k].meta_path;
                rec.content_path = bag.v[k].content_path;
                rec.abs_content = bag.v[k].abs_content;
                rec.md5 = bag.v[k].md5;
                rec.size = bag.v[k].size;
                rec.mtime = bag.v[k].mtime;
                rec.has_size = bag.v[k].has_size;
                rec.has_mtime = bag.v[k].has_mtime;
                rec.export_root = export_root;
                rec.type = "file";
                attrs = fv_attrs_new();
                if (!attrs) {
                    for (i = 0; i < bag.n; i++)
                        hit_clear(&bag.v[i]);
                    free(bag.v);
                    return -1;
                }
                fv_enrich_metadata(&rec, attrs);
                fv_attrs_i64(attrs, "duplicate_count", (long long)(j - i));
                fv_emit(mod, &rec, fv_attrs_json(attrs));
                fv_attrs_free(attrs);
                emitted++;
            }
        }
        i = j;
    }
    for (i = 0; i < bag.n; i++)
        hit_clear(&bag.v[i]);
    free(bag.v);
    return emitted;
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "hash-duplicate",
        .main_category = "Analysis",
        .sub_category = "Integrity",
        .artefact_type = "hash-duplicate",
        .description = "File whose MD5 is shared with at least one other file in the export.",
        .version = "1",
        .run = run,
    };
    return fv_module_main(argc, argv, &mod);
}
