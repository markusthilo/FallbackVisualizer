#include "fv.h"

#include "categories.h"

#include <stdio.h>
#include <string.h>

struct scan {
    const fv_module *mod;
    int count;
};

static void info_str(const char *key, const char *value, int *first)
{
    const unsigned char *p;

    if (!*first)
        fputc(',', stdout);
    *first = 0;
    fprintf(stdout, "\"%s\":", key);
    fputc('"', stdout);
    for (p = (const unsigned char *)(value ? value : ""); *p; p++) {
        if (*p == '"' || *p == '\\')
            fprintf(stdout, "\\%c", *p);
        else if (*p == '\n')
            fputs("\\n", stdout);
        else if (*p < 0x20)
            fprintf(stdout, "\\u%04x", *p);
        else
            fputc(*p, stdout);
    }
    fputc('"', stdout);
}

static int on_record(const fv_record *rec, void *user)
{
    struct scan *scan = user;
    fv_attrs *attrs;

    if (!scan->mod->accept || !scan->mod->accept(rec))
        return 0;
    attrs = fv_attrs_new();
    if (!attrs)
        return -1;
    fv_enrich_metadata(rec, attrs);
    if (scan->mod->enrich)
        scan->mod->enrich(rec, attrs);
    fv_emit(scan->mod, rec, fv_attrs_json(attrs));
    fv_attrs_free(attrs);
    scan->count++;
    return 0;
}

int fv_module_main(int argc, char **argv, const fv_module *mod)
{
    struct scan scan;
    const char *cmd;
    const char *export_root = NULL;
    const char *work_root = NULL;
    int i;

    if (!mod || !mod->artefact_type || !mod->main_category || !mod->sub_category) {
        fprintf(stderr, "module is incomplete\n");
        return 1;
    }
    cmd = argc > 0 && argv[0] ? argv[0] : mod->artefact_type;
    if (argc == 2 && strcmp(argv[1], "--info") == 0) {
        int first = 1;
        const char *main_category = NULL;
        const char *sub_category = NULL;
        fv_iped_categories(mod->artefact_type, mod->main_category, mod->sub_category, &main_category, &sub_category);
        fputc('{', stdout);
        info_str("name", mod->name ? mod->name : mod->artefact_type, &first);
        info_str("main_category", main_category, &first);
        info_str("sub_category", sub_category, &first);
        info_str("artefact_type", mod->artefact_type, &first);
        info_str("description", mod->description ? mod->description : "", &first);
        info_str("version", mod->version ? mod->version : "1", &first);
        info_str("view", mod->view ? mod->view : "", &first);
        fputs("}\n", stdout);
        return 0;
    }
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--export") == 0 && i + 1 < argc) {
            export_root = argv[++i];
        } else if (strcmp(argv[i], "--work") == 0 && i + 1 < argc) {
            work_root = argv[++i];
        } else {
            export_root = NULL;
            break;
        }
    }
    if (export_root) {
        int n;
        fv_work_set(work_root);
        if (mod->run) {
            n = mod->run(export_root, mod);
            if (n < 0)
                return 1;
        } else if (!mod->accept) {
            fprintf(stderr, "%s: module has no accept function\n", cmd);
            return 1;
        } else {
            memset(&scan, 0, sizeof scan);
            scan.mod = mod;
            if (fv_walk(export_root, on_record, &scan) != 0) {
                fprintf(stderr, "%s: %s\n", mod->artefact_type, fv_walk_error());
                return 1;
            }
            n = scan.count;
        }
        if (fv_work_failed()) {
            fprintf(stderr, "%s: cannot write work folder\n", mod->artefact_type);
            return 1;
        }
        fprintf(stderr, "%s: %d\n", mod->artefact_type, n);
        return 0;
    }
    fprintf(stderr, "usage: %s --info | --export DIRECTORY [--work WORKDIR]\n", cmd);
    return 2;
}
