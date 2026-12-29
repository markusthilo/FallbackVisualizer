#include "fv.h"

#include "util.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_VCF (256u * 1024u * 1024u)
#define MAX_CARDS 200000

struct scan {
    const fv_module *mod;
    int hits;
};

static int hex_value(int c)
{
    return isdigit(c) ? c - '0' : isxdigit(c) ? tolower(c) - 'a' + 10 : -1;
}

/* The value of a property: quoted-printable undone where the parameters ask for it, escapes resolved. */
static char *card_value(const char *params, const char *value)
{
    size_t n = strlen(value);
    char *out = malloc(n + 1);
    size_t o = 0;
    size_t i = 0;
    int qp = fv_ifind(params, "QUOTED-PRINTABLE") != NULL;
    char *clean;

    if (!out)
        return NULL;
    while (i < n) {
        if (qp && value[i] == '=' && i + 2 < n && hex_value((unsigned char)value[i + 1]) >= 0 &&
            hex_value((unsigned char)value[i + 2]) >= 0) {
            out[o++] = (char)(hex_value((unsigned char)value[i + 1]) * 16 + hex_value((unsigned char)value[i + 2]));
            i += 3;
        } else if (value[i] == '\\' && i + 1 < n) {
            char e = value[i + 1];
            out[o++] = (e == 'n' || e == 'N') ? ' ' : e;
            i += 2;
        } else {
            out[o++] = value[i++];
        }
    }
    clean = fv_utf8_clean(out, o, 1);
    free(out);
    return clean;
}

/* Structured values such as N and ADR separate their parts with semicolons. */
static void spread(char *s)
{
    char *w = s;
    char *r = s;
    int gap = 1;

    for (; *r; r++) {
        if (*r == ';' || *r == ' ') {
            if (!gap)
                *w++ = ' ';
            gap = 1;
        } else {
            *w++ = *r;
            gap = 0;
        }
    }
    while (w > s && w[-1] == ' ')
        w--;
    *w = '\0';
}

static void append(fv_buf *list, const char *value)
{
    if (!value || !value[0])
        return;
    if (list->n)
        fv_buf_cstr(list, ", ");
    fv_buf_cstr(list, value);
}

static void emit_card(struct scan *scan, const fv_record *rec, char *card)
{
    fv_attrs *attrs = fv_attrs_new();
    fv_buf text, phones, mails, addresses, urls;
    char *name = NULL;
    char *line = card;
    int photo = 0;

    if (!attrs)
        return;
    fv_buf_init(&text);
    fv_buf_init(&phones);
    fv_buf_init(&mails);
    fv_buf_init(&addresses);
    fv_buf_init(&urls);
    while (line && *line) {
        char *next = strchr(line, '\n');
        char *colon;
        char *params;
        char *value;
        char *dot;
        if (next)
            *next++ = '\0';
        colon = strchr(line, ':');
        if (colon) {
            *colon = '\0';
            params = strchr(line, ';');
            if (params)
                *params++ = '\0';
            /* "item1.TEL" groups a property with a label. The group is not part of the name. */
            dot = strchr(line, '.');
            if (dot)
                line = dot + 1;
            if (fv_ieq(line, "PHOTO") || fv_ieq(line, "LOGO") || fv_ieq(line, "KEY")) {
                photo = photo || fv_ieq(line, "PHOTO");
            } else if ((value = card_value(params ? params : "", colon + 1)) != NULL) {
                if (fv_ieq(line, "FN")) {
                    fv_note(attrs, &text, "name", value);
                    free(name);
                    name = fv_strdup(value);
                } else if (fv_ieq(line, "N")) {
                    spread(value);
                    fv_note(attrs, &text, "structured_name", value);
                    if (!name)
                        name = fv_strdup(value);
                } else if (fv_ieq(line, "TEL")) {
                    append(&phones, value);
                } else if (fv_ieq(line, "EMAIL")) {
                    append(&mails, value);
                } else if (fv_ieq(line, "ADR")) {
                    spread(value);
                    append(&addresses, value);
                } else if (fv_ieq(line, "URL")) {
                    append(&urls, value);
                } else if (fv_ieq(line, "ORG")) {
                    spread(value);
                    fv_note(attrs, &text, "organisation", value);
                } else if (fv_ieq(line, "TITLE")) {
                    fv_note(attrs, &text, "job_title", value);
                } else if (fv_ieq(line, "NOTE")) {
                    fv_note(attrs, &text, "note", value);
                } else if (fv_ieq(line, "BDAY")) {
                    fv_note(attrs, &text, "birthday", value);
                } else if (fv_ieq(line, "NICKNAME")) {
                    fv_note(attrs, &text, "nickname", value);
                } else if (fv_ieq(line, "REV")) {
                    fv_note(attrs, &text, "revised", value);
                } else if (fv_ieq(line, "VERSION")) {
                    fv_note(attrs, NULL, "vcard_version", value);
                } else if (fv_ieq(line, "X-WA-BIZ-NAME") || fv_istarts(line, "X-SOCIALPROFILE") ||
                           fv_istarts(line, "IMPP") || fv_istarts(line, "X-SKYPE") || fv_istarts(line, "X-JABBER")) {
                    fv_note(attrs, &text, "messaging", value);
                }
                free(value);
            }
        }
        line = next;
    }
    fv_note(attrs, &text, "phones", phones.d);
    fv_note(attrs, &text, "emails", mails.d);
    fv_note(attrs, &text, "addresses", addresses.d);
    fv_note(attrs, &text, "urls", urls.d);
    fv_attrs_bool(attrs, "photo", photo);
    if (name || phones.n || mails.n) {
        fv_emit_entry(scan->mod, rec, attrs, &text, name ? name : (phones.n ? phones.d : mails.d), NULL);
        scan->hits++;
    }
    free(name);
    fv_buf_free(&text);
    fv_buf_free(&phones);
    fv_buf_free(&mails);
    fv_buf_free(&addresses);
    fv_buf_free(&urls);
    fv_attrs_free(attrs);
}

/* Join folded lines: a line that starts with white space continues the one before, as does one after a QP "=". */
static char *unfold(const unsigned char *d, size_t n)
{
    char *out = malloc(n + 1);
    size_t o = 0;
    size_t i = 0;

    if (!out)
        return NULL;
    while (i < n) {
        if (d[i] == '\r') {
            i++;
        } else if (d[i] == '\n' && i + 1 < n && (d[i + 1] == ' ' || d[i + 1] == '\t')) {
            i += 2;
        } else if (d[i] == '=' && i + 1 < n && (d[i + 1] == '\n' || (d[i + 1] == '\r' && i + 2 < n && d[i + 2] == '\n'))) {
            i += d[i + 1] == '\n' ? 2 : 3;
        } else {
            out[o++] = d[i] ? (char)d[i] : ' ';
            i++;
        }
    }
    out[o] = '\0';
    return out;
}

static int on_record(const fv_record *rec, void *user)
{
    struct scan *scan = user;
    unsigned char *data;
    size_t n = 0;
    char *flat;
    char *p;
    int cards = 0;
    char head[65];

    if (!fv_is_file(rec) || !rec->abs_content || rec->magic_len < 11)
        return 0;
    memcpy(head, rec->magic, rec->magic_len);
    head[rec->magic_len] = '\0';
    if (!fv_ifind(head, "BEGIN:VCARD"))
        return 0;
    data = fv_slurp(rec->abs_content, MAX_VCF, &n);
    if (!data)
        return 0;
    flat = unfold(data, n);
    free(data);
    if (!flat)
        return 0;
    p = flat;
    while (cards < MAX_CARDS && (p = (char *)fv_ifind(p, "BEGIN:VCARD")) != NULL) {
        char *body = strchr(p, '\n');
        char *end = (char *)fv_ifind(p, "END:VCARD");
        if (!body || !end || end < body)
            break;
        *end = '\0';
        emit_card(scan, rec, body + 1);
        cards++;
        p = end + 9;
    }
    free(flat);
    return 0;
}

static int run(const char *export_root, const fv_module *mod)
{
    struct scan scan = {mod, 0};

    if (fv_walk(export_root, on_record, &scan) != 0) {
        fprintf(stderr, "%s: %s\n", mod->artefact_type, fv_walk_error());
        return -1;
    }
    return scan.hits;
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "vcard-contact",
        .main_category = "Communication",
        .sub_category = "Contacts",
        .artefact_type = "vcard-contact",
        .description = "Contact from a vCard file, one hit per card: name, phone numbers, e-mail addresses, "
                       "postal addresses, organisation and notes.",
        .version = "1",
        .run = run,
        .view = "record",
    };
    return fv_module_main(argc, argv, &mod);
}
