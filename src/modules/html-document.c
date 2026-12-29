#include "fv.h"

#include "markup.h"
#include "util.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_HTML (64u * 1024u * 1024u)
#define MAX_TEXT (480u * 1024u)

struct scan {
    const fv_module *mod;
    int hits;
};

/* HTML is told by its opening markup, not by the file name. */
static int is_html(const unsigned char *d, size_t n)
{
    size_t i = 0;
    size_t look = n < 1024 ? n : 1024;
    char head[1025];

    if (n >= 3 && d[0] == 0xEF && d[1] == 0xBB && d[2] == 0xBF)
        i = 3;
    while (i < look && isspace(d[i]))
        i++;
    if (i >= look || d[i] != '<')
        return 0;
    memcpy(head, d, look);
    head[look] = '\0';
    {
        size_t k;
        for (k = 0; k < look; k++)
            if (!head[k])
                head[k] = ' ';
    }
    return fv_ifind(head, "<!doctype html") || fv_ifind(head, "<html") || fv_ifind(head, "<head") ||
           fv_ifind(head, "<body");
}

/* The content attribute of <meta name="..."> or <meta property="...">. */
static char *meta_content(const char *s, const char *name)
{
    const char *p = s;

    while ((p = fv_ifind(p, "<meta")) != NULL) {
        const char *end = strchr(p, '>');
        const char *key;
        const char *content;
        if (!end)
            return NULL;
        key = fv_ifind(p, name);
        content = fv_ifind(p, "content=");
        if (key && key < end && content && content < end && (key[-1] == '"' || key[-1] == '\'' || key[-1] == '=')) {
            char quote = content[8];
            const char *start = content + 9;
            const char *stop;
            if (quote != '"' && quote != '\'')
                return NULL;
            stop = memchr(start, quote, (size_t)(end - start) + 1);
            if (stop && stop > start) {
                fv_buf out;
                fv_buf_init(&out);
                fv_markup_text(start, (size_t)(stop - start), 0, &out);
                return fv_buf_steal(&out);
            }
        }
        p = end;
    }
    return NULL;
}

static long count_tag(const char *s, const char *open)
{
    long count = 0;
    const char *p = s;
    size_t n = strlen(open);

    while ((p = fv_ifind(p, open)) != NULL) {
        if (isspace((unsigned char)p[n]) || p[n] == '>')
            count++;
        p += n;
    }
    return count;
}

static int on_record(const fv_record *rec, void *user)
{
    struct scan *scan = user;
    unsigned char *raw;
    size_t n = 0;
    char *page;
    fv_attrs *attrs;
    fv_buf text;
    fv_buf body;
    fv_hit hit;
    char *title, *value;

    if (!fv_is_file(rec) || !rec->abs_content || !is_html(rec->magic, rec->magic_len))
        return 0;
    raw = fv_slurp(rec->abs_content, MAX_HTML, &n);
    if (!raw)
        return 0;
    if (!is_html(raw, n)) {
        free(raw);
        return 0;
    }
    page = fv_utf8_clean((const char *)raw, n, 1);
    free(raw);
    attrs = fv_attrs_new();
    if (!page || !attrs) {
        free(page);
        fv_attrs_free(attrs);
        return 0;
    }
    fv_buf_init(&text);
    fv_buf_init(&body);
    memset(&hit, 0, sizeof hit);
    fv_enrich_metadata(rec, attrs);
    title = fv_markup_element(page, strlen(page), "title");
    fv_note(attrs, &text, "title", title);
    free(title);
    if ((value = meta_content(page, "description")) != NULL)
        fv_note(attrs, &text, "description", value);
    free(value);
    if ((value = meta_content(page, "author")) != NULL)
        fv_note(attrs, &text, "author", value);
    free(value);
    if ((value = meta_content(page, "generator")) != NULL)
        fv_note(attrs, &text, "generator", value);
    free(value);
    if ((value = meta_content(page, "og:url")) != NULL)
        fv_note(attrs, &text, "page_url", value);
    free(value);
    fv_attrs_i64(attrs, "links", count_tag(page, "<a"));
    fv_attrs_i64(attrs, "images", count_tag(page, "<img"));
    fv_attrs_i64(attrs, "scripts", count_tag(page, "<script"));
    fv_attrs_i64(attrs, "forms", count_tag(page, "<form"));
    fv_attrs_i64(attrs, "frames", count_tag(page, "<iframe"));
    /* A page saved by a browser records where it came from in a comment. */
    {
        const char *saved = strstr(page, "<!-- saved from url=(");
        if (saved) {
            const char *start = strchr(saved, ')');
            const char *end = start ? strstr(start, " -->") : NULL;
            if (start && end && end - start < 4000) {
                char *url = malloc((size_t)(end - start));
                if (url) {
                    memcpy(url, start + 1, (size_t)(end - start - 1));
                    url[end - start - 1] = '\0';
                    fv_note(attrs, &text, "saved_from", url);
                    free(url);
                }
            }
        }
    }
    fv_markup_text(page, strlen(page), 1, &body);
    fv_buf_putc(&text, '\n');
    if (body.d)
        fv_buf_add(&text, body.d, body.n > MAX_TEXT ? MAX_TEXT : body.n);
    hit.text = text.d ? text.d : "";
    fv_emit_hit(scan->mod, rec, attrs, &hit);
    scan->hits++;
    fv_buf_free(&text);
    fv_buf_free(&body);
    fv_attrs_free(attrs);
    free(page);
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
        .name = "html-document",
        .main_category = "Documents",
        .sub_category = "Web Pages",
        .artefact_type = "html-document",
        .description = "HTML page: title, description, author, the address it was saved from, counts of links, "
                       "images, scripts and forms, and its readable text.",
        .version = "1",
        .run = run,
        .view = "html",
    };
    return fv_module_main(argc, argv, &mod);
}
