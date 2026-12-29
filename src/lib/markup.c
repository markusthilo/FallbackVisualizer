#include "markup.h"

#include <stdlib.h>
#include <string.h>
#include <strings.h>

static int name_in(const char *name, size_t n, const char *const *list)
{
    size_t i;

    for (i = 0; list[i]; i++) {
        if (strlen(list[i]) == n && strncasecmp(name, list[i], n) == 0)
            return 1;
    }
    return 0;
}

static void put_codepoint(fv_buf *out, unsigned long cp)
{
    char b[4];

    if (cp == 0 || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))
        return;
    if (cp < 0x80) {
        fv_buf_putc(out, (char)cp);
    } else if (cp < 0x800) {
        b[0] = (char)(0xC0 | (cp >> 6));
        b[1] = (char)(0x80 | (cp & 0x3F));
        fv_buf_add(out, b, 2);
    } else if (cp < 0x10000) {
        b[0] = (char)(0xE0 | (cp >> 12));
        b[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        b[2] = (char)(0x80 | (cp & 0x3F));
        fv_buf_add(out, b, 3);
    } else {
        b[0] = (char)(0xF0 | (cp >> 18));
        b[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
        b[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
        b[3] = (char)(0x80 | (cp & 0x3F));
        fv_buf_add(out, b, 4);
    }
}

/* Decode the entity at s, which starts with '&'. Returns the bytes it took, or 0 when it is not one. */
static size_t entity(const char *s, size_t n, fv_buf *out)
{
    static const struct {
        const char *name;
        unsigned long cp;
    } named[] = {{"amp", '&'},    {"lt", '<'},      {"gt", '>'},      {"quot", '"'},    {"apos", '\''},
                 {"nbsp", ' '},   {"auml", 0xE4},   {"ouml", 0xF6},   {"uuml", 0xFC},   {"Auml", 0xC4},
                 {"Ouml", 0xD6},  {"Uuml", 0xDC},   {"szlig", 0xDF},  {"euro", 0x20AC}, {"copy", 0xA9},
                 {"reg", 0xAE},   {"ndash", 0x2013}, {"mdash", 0x2014}, {"hellip", 0x2026}, {"laquo", 0xAB},
                 {"raquo", 0xBB}, {"eacute", 0xE9}, {"egrave", 0xE8}, {"agrave", 0xE0}, {"ccedil", 0xE7}};
    size_t end = 1;
    size_t i;

    while (end < n && end < 12 && s[end] != ';' && s[end] != ' ' && s[end] != '<' && s[end] != '&')
        end++;
    if (end >= n || s[end] != ';')
        return 0;
    if (s[1] == '#') {
        char num[12];
        size_t len = end - 2;
        if (len == 0 || len >= sizeof num)
            return 0;
        memcpy(num, s + 2, len);
        num[len] = '\0';
        put_codepoint(out, (num[0] == 'x' || num[0] == 'X') ? strtoul(num + 1, NULL, 16) : strtoul(num, NULL, 10));
        return end + 1;
    }
    for (i = 0; i < sizeof named / sizeof named[0]; i++) {
        if (strlen(named[i].name) == end - 1 && strncmp(s + 1, named[i].name, end - 1) == 0) {
            put_codepoint(out, named[i].cp);
            return end + 1;
        }
    }
    return 0;
}

void fv_markup_text(const char *s, size_t n, int html, fv_buf *out)
{
    static const char *const blocks[] = {"p",       "div",    "br",     "tr",      "li",     "h1",      "h2",
                                         "h3",      "h4",     "h5",     "h6",      "title",  "table",   "blockquote",
                                         "pre",     "hr",     "section", "article", "header", "footer",  "w:p",
                                         "w:br",    "w:cr",   "a:p",    "a:br",    "text:p", "text:h",  "text:line-break",
                                         "row",     "si",     "table:table-row",   "draw:page", "p:sld", NULL};
    static const char *const cells[] = {"td", "th", "c", "w:tc", "w:tab", "a:tab", "table:table-cell", "text:tab", NULL};
    size_t i = 0;
    int pending_space = 0;
    int line_empty = 1;
    int blank_lines = 0;

    while (i < n) {
        unsigned char c = (unsigned char)s[i];

        if (c == '<') {
            size_t j;
            size_t name_at;
            size_t name_len = 0;
            int closing;
            int self_closing;

            if (i + 3 < n && memcmp(s + i, "<!--", 4) == 0) {
                const unsigned char *end = fv_memfind((const unsigned char *)s + i, n - i, "-->", 3);
                i = end ? (size_t)((const char *)end - s) + 3 : n;
                continue;
            }
            if (i + 8 < n && memcmp(s + i, "<![CDATA[", 9) == 0) {
                const unsigned char *end = fv_memfind((const unsigned char *)s + i, n - i, "]]>", 3);
                size_t stop = end ? (size_t)((const char *)end - s) : n;
                fv_buf_add(out, s + i + 9, stop - i - 9);
                line_empty = 0;
                i = end ? stop + 3 : n;
                continue;
            }
            j = i + 1;
            closing = j < n && s[j] == '/';
            if (closing)
                j++;
            name_at = j;
            while (j < n && s[j] != '>' && s[j] != ' ' && s[j] != '/' && s[j] != '\t' && s[j] != '\n' && s[j] != '\r')
                j++;
            name_len = j - name_at;
            while (j < n && s[j] != '>')
                j++;
            self_closing = j > i && s[j - 1] == '/';
            if (html && !closing &&
                ((name_len == 6 && strncasecmp(s + name_at, "script", 6) == 0) ||
                 (name_len == 5 && strncasecmp(s + name_at, "style", 5) == 0))) {
                /* Skip to the matching end tag. */
                const char *close_name = name_len == 6 ? "</script" : "</style";
                size_t k = j;
                size_t cn = strlen(close_name);
                while (k + cn <= n && strncasecmp(s + k, close_name, cn) != 0)
                    k++;
                j = k;
                while (j < n && s[j] != '>')
                    j++;
            } else if (name_in(s + name_at, name_len, blocks)) {
                if (closing || self_closing || (name_len == 2 && strncasecmp(s + name_at, "br", 2) == 0) ||
                    (name_len == 2 && strncasecmp(s + name_at, "hr", 2) == 0) ||
                    (html && !closing && !line_empty)) {
                    if (!line_empty || blank_lines < 1) {
                        fv_buf_putc(out, '\n');
                        blank_lines = line_empty ? blank_lines + 1 : 0;
                    }
                    line_empty = 1;
                    pending_space = 0;
                }
            } else if (name_in(s + name_at, name_len, cells) && (closing || self_closing)) {
                fv_buf_putc(out, '\t');
                pending_space = 0;
            }
            i = j < n ? j + 1 : n;
            continue;
        }
        if (c == '&') {
            fv_buf piece;
            size_t used;
            fv_buf_init(&piece);
            used = entity(s + i, n - i, &piece);
            if (used) {
                if (pending_space && !line_empty)
                    fv_buf_putc(out, ' ');
                pending_space = 0;
                if (piece.d)
                    fv_buf_add(out, piece.d, piece.n);
                line_empty = 0;
                blank_lines = 0;
                fv_buf_free(&piece);
                i += used;
                continue;
            }
            fv_buf_free(&piece);
        }
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
            pending_space = 1;
            i++;
            continue;
        }
        if (pending_space && !line_empty)
            fv_buf_putc(out, ' ');
        pending_space = 0;
        fv_buf_putc(out, (char)c);
        line_empty = 0;
        blank_lines = 0;
        i++;
    }
}

char *fv_markup_element(const char *s, size_t n, const char *element)
{
    size_t en = strlen(element);
    size_t i;

    for (i = 0; i + en + 1 < n; i++) {
        size_t start;
        size_t end;
        fv_buf out;
        char *text;
        size_t len;

        if (s[i] != '<' || strncasecmp(s + i + 1, element, en) != 0)
            continue;
        if (s[i + 1 + en] != '>' && s[i + 1 + en] != ' ' && s[i + 1 + en] != '/' && s[i + 1 + en] != '\n')
            continue;
        start = i + 1 + en;
        while (start < n && s[start] != '>')
            start++;
        if (start >= n || s[start - 1] == '/')
            return NULL;
        start++;
        /* The end tag of the same name. Nesting of one element in itself does not occur in the files read here. */
        for (end = start; end + en + 2 < n; end++) {
            if (s[end] == '<' && s[end + 1] == '/' && strncasecmp(s + end + 2, element, en) == 0)
                break;
        }
        if (end + en + 2 >= n)
            return NULL;
        fv_buf_init(&out);
        fv_markup_text(s + start, end - start, 0, &out);
        text = fv_buf_steal(&out);
        if (!text)
            return NULL;
        len = strlen(text);
        while (len && (text[len - 1] == '\n' || text[len - 1] == ' ' || text[len - 1] == '\t'))
            text[--len] = '\0';
        if (!len) {
            free(text);
            return NULL;
        }
        return text;
    }
    return NULL;
}
