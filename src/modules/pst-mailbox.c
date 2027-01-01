#define _DEFAULT_SOURCE
#include "fv.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#ifdef FV_HAVE_LIBPFF
#include <libpff.h>
#endif

struct scan {
    const fv_module *mod;
    int hits;
};

static int is_pst(const fv_record *rec)
{
    if (!fv_is_file(rec) || !rec->name)
        return 0;
    if (rec->magic_len >= 4 && memcmp(rec->magic, "!BDN", 4) == 0)
        return 1;
    return strlen(rec->name) > 4 &&
           (strcasecmp(rec->name + strlen(rec->name) - 4, ".pst") == 0 ||
            strcasecmp(rec->name + strlen(rec->name) - 4, ".ost") == 0);
}

#ifdef FV_HAVE_LIBPFF
static char *item_text(libpff_item_t *item, int (*getter)(libpff_item_t *, uint8_t *, size_t, libpff_error_t **),
                       int (*sizer)(libpff_item_t *, size_t *, libpff_error_t **))
{
    size_t n = 0;
    char *buf;
    if (sizer(item, &n, NULL) != 1 || n == 0 || n > 1024 * 1024)
        return NULL;
    buf = malloc(n + 1);
    if (!buf)
        return NULL;
    if (getter(item, (uint8_t *)buf, n, NULL) != 1) {
        free(buf);
        return NULL;
    }
    buf[n] = '\0';
    return buf;
}

static int walk_folder(const fv_module *mod, const fv_record *rec, libpff_item_t *folder, int depth, int *hits)
{
    int nmsg = 0;
    int nfold = 0;
    int i;

    if (depth > 32)
        return 0;
    if (libpff_folder_get_number_of_sub_messages(folder, &nmsg, NULL) == 1) {
        for (i = 0; i < nmsg && *hits < 20000; i++) {
            libpff_item_t *msg = NULL;
            char *subject;
            char *sender;
            fv_attrs *attrs;
            fv_buf text;
            if (libpff_folder_get_sub_message(folder, i, &msg, NULL) != 1)
                continue;
            subject = item_text(msg, libpff_message_get_utf8_subject, libpff_message_get_utf8_subject_size);
            sender = item_text(msg, libpff_message_get_utf8_sender_name, libpff_message_get_utf8_sender_name_size);
            attrs = fv_attrs_new();
            if (!attrs) {
                free(subject);
                free(sender);
                libpff_item_free(&msg, NULL);
                return -1;
            }
            fv_buf_init(&text);
            fv_note(attrs, &text, "subject", subject);
            fv_note(attrs, &text, "from", sender);
            fv_emit_entry(mod, rec, attrs, &text, subject && subject[0] ? subject : "(no subject)", NULL);
            (*hits)++;
            fv_buf_free(&text);
            fv_attrs_free(attrs);
            free(subject);
            free(sender);
            libpff_item_free(&msg, NULL);
        }
    }
    if (libpff_folder_get_number_of_sub_folders(folder, &nfold, NULL) == 1) {
        for (i = 0; i < nfold; i++) {
            libpff_item_t *child = NULL;
            if (libpff_folder_get_sub_folder(folder, i, &child, NULL) != 1)
                continue;
            if (walk_folder(mod, rec, child, depth + 1, hits) != 0) {
                libpff_item_free(&child, NULL);
                return -1;
            }
            libpff_item_free(&child, NULL);
        }
    }
    return 0;
}
#endif

static int on_record(const fv_record *rec, void *user)
{
    struct scan *scan = user;

    if (!is_pst(rec) || !rec->abs_content)
        return 0;
#ifdef FV_HAVE_LIBPFF
    {
        libpff_file_t *file = NULL;
        libpff_item_t *root = NULL;
        if (libpff_file_initialize(&file, NULL) != 1)
            return 0;
        if (libpff_file_open(file, rec->abs_content, LIBPFF_OPEN_READ, NULL) != 1) {
            libpff_file_free(&file, NULL);
            return 0;
        }
        if (libpff_file_get_root_folder(file, &root, NULL) == 1) {
            int rc = walk_folder(scan->mod, rec, root, 0, &scan->hits);
            libpff_item_free(&root, NULL);
            libpff_file_close(file, NULL);
            libpff_file_free(&file, NULL);
            return rc;
        }
        libpff_file_close(file, NULL);
        libpff_file_free(&file, NULL);
    }
#else
    {
        fv_attrs *attrs = fv_attrs_new();
        fv_hit hit;
        if (!attrs)
            return -1;
        memset(&hit, 0, sizeof hit);
        fv_enrich_metadata(rec, attrs);
        fv_attrs_str(attrs, "store", rec->name && strstr(rec->name, ".ost") ? "OST" : "PST");
        hit.text = "Outlook mailbox store. Messages are decoded when libpff is installed in the container.";
        fv_emit_hit(scan->mod, rec, attrs, &hit);
        fv_attrs_free(attrs);
        scan->hits++;
    }
#endif
    return 0;
}

static int run(const char *export_root, const fv_module *mod)
{
    struct scan scan = {mod, 0};
    if (fv_walk(export_root, on_record, &scan) != 0)
        return -1;
    return scan.hits;
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "pst-mailbox",
        .main_category = "Communication",
        .sub_category = "E-mail",
        .artefact_type = "pst-mailbox",
        .description = "Message in an Outlook PST or OST mailbox store.",
        .version = "1",
        .run = run,
        .view = "email",
    };
    return fv_module_main(argc, argv, &mod);
}
