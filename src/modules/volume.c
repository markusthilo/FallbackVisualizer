#include "fv.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct fstype {
    char *name;
};

struct tally {
    char *volume;
    int files;
    int dirs;
    long long bytes;
    int carved;
    struct fstype *types;
    size_t ntypes;
};

struct set {
    struct tally *v;
    size_t n;
    int err;
};

static int cmp_tally(const void *a, const void *b)
{
    return strcmp(((const struct tally *)a)->volume, ((const struct tally *)b)->volume);
}

static int cmp_str(const void *a, const void *b)
{
    return strcmp(((const struct fstype *)a)->name, ((const struct fstype *)b)->name);
}

static struct tally *find_tally(struct set *set, const char *volume)
{
    size_t i;
    struct tally *nv;

    for (i = 0; i < set->n; i++) {
        if (strcmp(set->v[i].volume, volume) == 0)
            return &set->v[i];
    }
    nv = realloc(set->v, (set->n + 1) * sizeof *nv);
    if (!nv)
        return NULL;
    set->v = nv;
    memset(&set->v[set->n], 0, sizeof set->v[set->n]);
    set->v[set->n].volume = malloc(strlen(volume) + 1);
    if (!set->v[set->n].volume)
        return NULL;
    memcpy(set->v[set->n].volume, volume, strlen(volume) + 1);
    set->n++;
    return &set->v[set->n - 1];
}

static int add_fstype(struct tally *t, const char *name)
{
    size_t i;
    struct fstype *nv;

    for (i = 0; i < t->ntypes; i++) {
        if (strcmp(t->types[i].name, name) == 0)
            return 0;
    }
    nv = realloc(t->types, (t->ntypes + 1) * sizeof *nv);
    if (!nv)
        return -1;
    t->types = nv;
    t->types[t->ntypes].name = malloc(strlen(name) + 1);
    if (!t->types[t->ntypes].name)
        return -1;
    memcpy(t->types[t->ntypes].name, name, strlen(name) + 1);
    t->ntypes++;
    return 0;
}

static int on_record(const fv_record *rec, void *user)
{
    struct set *set = user;
    struct tally *t;
    const char *volume = rec->volume && rec->volume[0] ? rec->volume : "unknown";

    t = find_tally(set, volume);
    if (!t) {
        set->err = 1;
        return -1;
    }
    if (rec->type && strcmp(rec->type, "directory") == 0)
        t->dirs++;
    else {
        t->files++;
        if (rec->has_size && rec->size > 0)
            t->bytes += rec->size;
    }
    if (rec->carved)
        t->carved = 1;
    if (rec->fstype && rec->fstype[0] && add_fstype(t, rec->fstype) != 0) {
        set->err = 1;
        return -1;
    }
    return 0;
}

static void free_set(struct set *set)
{
    size_t i, j;
    for (i = 0; i < set->n; i++) {
        for (j = 0; j < set->v[i].ntypes; j++)
            free(set->v[i].types[j].name);
        free(set->v[i].types);
        free(set->v[i].volume);
    }
    free(set->v);
}

static int run(const char *export_root, const fv_module *mod)
{
    struct set set;
    size_t i;
    int emitted = 0;

    memset(&set, 0, sizeof set);
    if (fv_walk(export_root, on_record, &set) != 0) {
        fprintf(stderr, "%s: %s\n", mod->artefact_type, fv_walk_error());
        free_set(&set);
        return -1;
    }
    if (set.err) {
        free_set(&set);
        return -1;
    }
    qsort(set.v, set.n, sizeof *set.v, cmp_tally);
    for (i = 0; i < set.n; i++) {
        struct tally *t = &set.v[i];
        fv_record rec;
        fv_attrs *attrs;
        char meta[256];
        char content[256];
        char joined[512];
        size_t j;
        size_t used = 0;

        qsort(t->types, t->ntypes, sizeof *t->types, cmp_str);
        joined[0] = '\0';
        for (j = 0; j < t->ntypes; j++) {
            size_t len = strlen(t->types[j].name);
            if (used && used + 2 < sizeof joined) {
                joined[used++] = ',';
                joined[used++] = ' ';
                joined[used] = '\0';
            }
            if (used + len >= sizeof joined)
                break;
            memcpy(joined + used, t->types[j].name, len + 1);
            used += len;
        }
        if (fv_export_pair(export_root, t->volume, meta, sizeof meta, content, sizeof content) != 0) {
            snprintf(meta, sizeof meta, "meta-%s", t->volume);
            snprintf(content, sizeof content, "content-%s", t->volume);
        }
        memset(&rec, 0, sizeof rec);
        rec.volume = t->volume;
        rec.name = t->volume;
        rec.type = "volume";
        rec.source_path = "/";
        rec.meta_path = meta;
        rec.content_path = content;
        rec.export_root = export_root;
        rec.has_size = 1;
        rec.size = t->bytes;
        rec.carved = t->carved;
        attrs = fv_attrs_new();
        if (!attrs) {
            free_set(&set);
            return -1;
        }
        fv_attrs_str(attrs, "source", "fallbackmounter");
        fv_attrs_str(attrs, "layout", "fallbackmounter-export");
        fv_attrs_i64(attrs, "file_count", t->files);
        fv_attrs_i64(attrs, "directory_count", t->dirs);
        fv_attrs_i64(attrs, "byte_count", t->bytes);
        fv_attrs_bool(attrs, "carved", t->carved);
        if (joined[0])
            fv_attrs_str(attrs, "fstypes", joined);
        fv_emit(mod, &rec, fv_attrs_json(attrs));
        fv_attrs_free(attrs);
        emitted++;
    }
    free_set(&set);
    return emitted;
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "volume",
        .main_category = "Data Source",
        .sub_category = "Layout",
        .artefact_type = "volume",
        .description = "One exported volume, the content-* and meta-* pair FallbackMounter wrote.",
        .version = "1",
        .run = run,
    };
    return fv_module_main(argc, argv, &mod);
}
