#include "fv.h"

#include "markup.h"
#include "util.h"
#include "zip.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_PDF (1024ull * 1024ull * 1024ull)
#define MAX_STREAM (16u * 1024u * 1024u)
#define MAX_TEXT (480u * 1024u)
#define MAX_STREAMS 20000

struct scan {
    const fv_module *mod;
    int hits;
};

static const unsigned char *find(const unsigned char *d, size_t n, const char *needle)
{
    return fv_memfind(d, n, needle, strlen(needle));
}

/* The last place needle occurs, because an updated PDF appends newer copies at the end. */
static const unsigned char *find_last(const unsigned char *d, size_t n, const char *needle)
{
    const unsigned char *hit = NULL;
    const unsigned char *p = d;
    size_t left = n;
    size_t len = strlen(needle);

    while ((p = fv_memfind(p, left, needle, len)) != NULL) {
        hit = p;
        p += len;
        left = n - (size_t)(p - d);
    }
    return hit;
}

/* Text of a PDF string object: UTF-16 when it opens with a byte order mark, else one byte per character. */
static char *string_text(const unsigned char *raw, size_t n)
{
    char *out;

    if (n >= 2 && raw[0] == 0xFE && raw[1] == 0xFF) {
        unsigned char *le = malloc(n);
        size_t i;
        if (!le)
            return NULL;
        for (i = 2; i + 1 < n; i += 2) {
            le[i - 2] = raw[i + 1];
            le[i - 1] = raw[i];
        }
        out = fv_utf16le_dup(le, (n - 2) & ~(size_t)1);
        free(le);
        return out;
    }
    if (n >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF)
        return fv_utf8_clean((const char *)raw + 3, n - 3, 1);
    out = malloc(n * 2 + 1);
    if (out)
        fv_latin1_utf8(raw, n, out, n * 2 + 1);
    return out;
}

/*
 * Read the string object at p: "(literal)" with escapes and nested
 * parentheses, or "<hex>". The raw bytes go to out. Returns the bytes used.
 */
static size_t read_string(const unsigned char *p, size_t n, fv_buf *out)
{
    size_t i = 1;

    if (n < 2)
        return 0;
    if (p[0] == '(') {
        int depth = 1;
        while (i < n && depth > 0) {
            unsigned char c = p[i++];
            if (c == '\\' && i < n) {
                unsigned char e = p[i++];
                switch (e) {
                case 'n':
                    fv_buf_putc(out, '\n');
                    break;
                case 'r':
                    fv_buf_putc(out, '\r');
                    break;
                case 't':
                    fv_buf_putc(out, '\t');
                    break;
                case 'b':
                case 'f':
                    break;
                case '\r':
                    if (i < n && p[i] == '\n')
                        i++;
                    break;
                case '\n':
                    break;
                default:
                    if (e >= '0' && e <= '7') {
                        int v = e - '0';
                        int k;
                        for (k = 0; k < 2 && i < n && p[i] >= '0' && p[i] <= '7'; k++)
                            v = v * 8 + (p[i++] - '0');
                        fv_buf_putc(out, (char)v);
                    } else {
                        fv_buf_putc(out, (char)e);
                    }
                }
            } else if (c == '(') {
                depth++;
                fv_buf_putc(out, '(');
            } else if (c == ')') {
                if (--depth > 0)
                    fv_buf_putc(out, ')');
            } else {
                fv_buf_putc(out, (char)c);
            }
        }
        return i;
    }
    if (p[0] == '<' && p[1] != '<') {
        int have = 0;
        int acc = 0;
        while (i < n && p[i] != '>') {
            int v = isdigit(p[i]) ? p[i] - '0' : isxdigit(p[i]) ? (tolower(p[i]) - 'a' + 10) : -1;
            if (v >= 0) {
                acc = acc * 16 + v;
                if (++have == 2) {
                    fv_buf_putc(out, (char)acc);
                    have = 0;
                    acc = 0;
                }
            }
            i++;
        }
        if (have == 1)
            fv_buf_putc(out, (char)(acc * 16));
        return i < n ? i + 1 : i;
    }
    return 0;
}

/* The value of /Key in a dictionary, when it is a string. */
static char *dict_string(const unsigned char *dict, size_t n, const char *key)
{
    const unsigned char *p = find(dict, n, key);
    size_t left;
    fv_buf raw;
    char *text = NULL;

    if (!p)
        return NULL;
    p += strlen(key);
    left = n - (size_t)(p - dict);
    while (left && (*p == ' ' || *p == '\r' || *p == '\n' || *p == '\t')) {
        p++;
        left--;
    }
    if (!left || (*p != '(' && *p != '<'))
        return NULL;
    fv_buf_init(&raw);
    if (read_string(p, left, &raw) && raw.d && raw.n)
        text = string_text((const unsigned char *)raw.d, raw.n);
    fv_buf_free(&raw);
    if (text && !text[0]) {
        free(text);
        text = NULL;
    }
    return text;
}

/* "D:20240131120000+01'00'" to "2024-01-31T12:00:00+01:00". Anything else is kept as it is. */
static void note_pdf_date(fv_attrs *attrs, fv_buf *text, const char *key, const char *value)
{
    char out[48];
    const char *d = value;
    size_t n;

    if (!value)
        return;
    if (d[0] == 'D' && d[1] == ':')
        d += 2;
    n = strspn(d, "0123456789");
    if (n >= 14) {
        int len = snprintf(out, sizeof out, "%.4s-%.2s-%.2sT%.2s:%.2s:%.2s", d, d + 4, d + 6, d + 8, d + 10, d + 12);
        const char *z = d + 14;
        if (*z == 'Z') {
            snprintf(out + len, sizeof out - (size_t)len, "Z");
        } else if ((*z == '+' || *z == '-') && isdigit((unsigned char)z[1]) && isdigit((unsigned char)z[2])) {
            const char *m = z + 3;
            if (*m == '\'')
                m++;
            snprintf(out + len, sizeof out - (size_t)len, "%c%.2s:%.2s", *z, z + 1,
                     isdigit((unsigned char)m[0]) && isdigit((unsigned char)m[1]) ? m : "00");
        }
        fv_note(attrs, text, key, out);
    } else {
        fv_note(attrs, text, key, value);
    }
}

struct info {
    char *title, *author, *subject, *keywords, *creator, *producer, *created, *modified;
};

/* The document information dictionary that the trailer names with /Info N G R. */
static void read_info(const unsigned char *d, size_t n, struct info *info)
{
    const unsigned char *ref = find_last(d, n, "/Info");
    unsigned long num = 0;
    unsigned long gen = 0;
    char head[48];
    const unsigned char *obj;
    const unsigned char *end;
    size_t left;

    if (!ref)
        return;
    left = n - (size_t)(ref - d);
    if (left < 12)
        return;
    {
        char tmp[40];
        size_t k = left - 5 < sizeof tmp - 1 ? left - 5 : sizeof tmp - 1;
        memcpy(tmp, ref + 5, k);
        tmp[k] = '\0';
        if (sscanf(tmp, " %lu %lu R", &num, &gen) != 2)
            return;
    }
    snprintf(head, sizeof head, "\n%lu %lu obj", num, gen);
    obj = find_last(d, n, head);
    if (!obj) {
        snprintf(head, sizeof head, "\r%lu %lu obj", num, gen);
        obj = find_last(d, n, head);
    }
    if (!obj)
        return;
    left = n - (size_t)(obj - d);
    end = find(obj, left, "endobj");
    if (end)
        left = (size_t)(end - obj);
    info->title = dict_string(obj, left, "/Title");
    info->author = dict_string(obj, left, "/Author");
    info->subject = dict_string(obj, left, "/Subject");
    info->keywords = dict_string(obj, left, "/Keywords");
    info->creator = dict_string(obj, left, "/Creator");
    info->producer = dict_string(obj, left, "/Producer");
    info->created = dict_string(obj, left, "/CreationDate");
    info->modified = dict_string(obj, left, "/ModDate");
}

/* XMP metadata is XML that most writers leave uncompressed. It fills what the dictionary did not give. */
static void read_xmp(const unsigned char *d, size_t n, struct info *info)
{
    const unsigned char *start = find_last(d, n, "<x:xmpmeta");
    const unsigned char *end;
    const char *xml;
    size_t len;

    if (!start)
        return;
    end = find(start, n - (size_t)(start - d), "</x:xmpmeta>");
    if (!end)
        return;
    xml = (const char *)start;
    len = (size_t)(end - start);
    if (!info->title)
        info->title = fv_markup_element(xml, len, "dc:title");
    if (!info->author)
        info->author = fv_markup_element(xml, len, "dc:creator");
    if (!info->subject)
        info->subject = fv_markup_element(xml, len, "dc:description");
    if (!info->creator)
        info->creator = fv_markup_element(xml, len, "xmp:CreatorTool");
    if (!info->producer)
        info->producer = fv_markup_element(xml, len, "pdf:Producer");
    if (!info->created)
        info->created = fv_markup_element(xml, len, "xmp:CreateDate");
    if (!info->modified)
        info->modified = fv_markup_element(xml, len, "xmp:ModifyDate");
}

static long count_pages(const unsigned char *d, size_t n)
{
    const unsigned char *p = d;
    size_t left = n;
    long pages = 0;
    long biggest = 0;

    while ((p = fv_memfind(p, left, "/Type", 5)) != NULL) {
        const unsigned char *q = p + 5;
        const unsigned char *stop = d + n;
        while (q < stop && (*q == ' ' || *q == '\r' || *q == '\n'))
            q++;
        if (q + 5 <= stop && memcmp(q, "/Page", 5) == 0 && (q + 5 == stop || !isalpha(q[5])))
            pages++;
        p += 5;
        left = n - (size_t)(p - d);
    }
    if (pages)
        return pages;
    /* Page objects packed into object streams are not visible. The page tree root still states the count. */
    p = d;
    left = n;
    while ((p = fv_memfind(p, left, "/Count", 6)) != NULL) {
        char tmp[16];
        size_t k = n - (size_t)(p - d) - 6;
        long v;
        if (k > sizeof tmp - 1)
            k = sizeof tmp - 1;
        memcpy(tmp, p + 6, k);
        tmp[k] = '\0';
        v = strtol(tmp, NULL, 10);
        if (v > biggest && v < 1000000)
            biggest = v;
        p += 6;
        left = n - (size_t)(p - d);
    }
    return biggest;
}

/* Append a shown string to the text when it reads as text. Two-byte glyph codes of embedded fonts do not. */
static void show(fv_buf *out, const fv_buf *raw)
{
    size_t i;
    size_t odd = 0;
    char *text;

    if (!raw->d || !raw->n)
        return;
    for (i = 0; i < raw->n; i++) {
        unsigned char c = (unsigned char)raw->d[i];
        if (c < 0x20 && c != '\n' && c != '\r' && c != '\t')
            odd++;
    }
    if (odd * 4 > raw->n && !(raw->n >= 2 && (unsigned char)raw->d[0] == 0xFE))
        return;
    text = string_text((const unsigned char *)raw->d, raw->n);
    if (text)
        fv_buf_cstr(out, text);
    free(text);
}

/* Text of a page content stream: the strings its text operators show, in the order they are drawn. */
static void content_text(const unsigned char *s, size_t n, fv_buf *out)
{
    size_t i = 0;
    fv_buf pending;
    int in_text = 0;
    int in_array = 0;

    fv_buf_init(&pending);
    while (i < n && out->n < MAX_TEXT) {
        unsigned char c = s[i];

        if (c == '(' || (c == '<' && i + 1 < n && s[i + 1] != '<')) {
            fv_buf raw;
            size_t used;
            fv_buf_init(&raw);
            used = read_string(s + i, n - i, &raw);
            if (!used) {
                fv_buf_free(&raw);
                i++;
                continue;
            }
            if (in_text)
                show(&pending, &raw);
            fv_buf_free(&raw);
            i += used;
            continue;
        }
        if (c == '[') {
            in_array = 1;
            i++;
            continue;
        }
        if (c == ']') {
            in_array = 0;
            i++;
            continue;
        }
        if (in_array && (c == '-' || isdigit(c))) {
            /* A large negative kerning value between strings is the gap between words. */
            char num[24];
            size_t k = 0;
            while (i < n && k < sizeof num - 1 && (s[i] == '-' || s[i] == '.' || isdigit(s[i])))
                num[k++] = (char)s[i++];
            num[k] = '\0';
            if (in_text && atof(num) < -200 && pending.n && pending.d[pending.n - 1] != ' ')
                fv_buf_putc(&pending, ' ');
            continue;
        }
        if (isalpha(c) || c == '\'' || c == '"' || c == '*') {
            char op[8];
            size_t k = 0;
            while (i < n && k < sizeof op - 1 && (isalpha(s[i]) || s[i] == '\'' || s[i] == '"' || s[i] == '*'))
                op[k++] = (char)s[i++];
            op[k] = '\0';
            if (strcmp(op, "BT") == 0) {
                in_text = 1;
                pending.n = 0;
            } else if (strcmp(op, "ET") == 0) {
                in_text = 0;
                if (out->n && out->d[out->n - 1] != '\n')
                    fv_buf_putc(out, '\n');
            } else if (strcmp(op, "Tj") == 0 || strcmp(op, "TJ") == 0 || strcmp(op, "'") == 0 || strcmp(op, "\"") == 0) {
                if (op[0] != 'T' && out->n && out->d[out->n - 1] != '\n')
                    fv_buf_putc(out, '\n');
                if (pending.d && pending.n)
                    fv_buf_add(out, pending.d, pending.n);
                pending.n = 0;
            } else if (strcmp(op, "Td") == 0 || strcmp(op, "TD") == 0 || strcmp(op, "T*") == 0 || strcmp(op, "Tm") == 0) {
                if (out->n && out->d[out->n - 1] != '\n' && out->d[out->n - 1] != ' ')
                    fv_buf_putc(out, strcmp(op, "Td") == 0 ? ' ' : '\n');
                pending.n = 0;
            } else {
                pending.n = 0;
            }
            continue;
        }
        i++;
    }
    fv_buf_free(&pending);
}

/* Walk every stream object, inflate the compressed ones, and collect the text of those that draw text. */
static void extract_text(const unsigned char *d, size_t n, fv_buf *out)
{
    const unsigned char *p = d;
    size_t left = n;
    int streams = 0;

    while ((p = fv_memfind(p, left, "stream", 6)) != NULL && out->n < MAX_TEXT && streams < MAX_STREAMS) {
        const unsigned char *body = p + 6;
        const unsigned char *end;
        const unsigned char *dict;
        size_t dict_len;
        size_t body_len;

        left = n - (size_t)(body - d);
        if (p > d && p[-1] == 'd') {
            /* This is the tail of "endstream". */
            p = body;
            continue;
        }
        if (left && *body == '\r') {
            body++;
            left--;
        }
        if (left && *body == '\n') {
            body++;
            left--;
        }
        end = fv_memfind(body, left, "endstream", 9);
        if (!end)
            break;
        body_len = (size_t)(end - body);
        streams++;
        /* The dictionary before the keyword says how the stream is coded and what it is. */
        dict_len = (size_t)(p - d) < 2048 ? (size_t)(p - d) : 2048;
        dict = p - dict_len;
        {
            const unsigned char *obj = find_last(dict, dict_len, " obj");
            if (obj) {
                dict_len -= (size_t)(obj - dict);
                dict = obj;
            }
        }
        if (!find(dict, dict_len, "/Image") && !find(dict, dict_len, "/FontFile") && !find(dict, dict_len, "/XRef") &&
            !find(dict, dict_len, "/ObjStm") && !find(dict, dict_len, "/DCTDecode") &&
            !find(dict, dict_len, "/Length1") && body_len <= MAX_STREAM) {
            if (find(dict, dict_len, "/FlateDecode")) {
                size_t plain_len = 0;
                unsigned char *plain = fv_inflate(body, body_len, 0, MAX_STREAM, &plain_len);
                if (plain && find(plain, plain_len, "BT"))
                    content_text(plain, plain_len, out);
                free(plain);
            } else if (!find(dict, dict_len, "/Filter") && find(body, body_len, "BT")) {
                content_text(body, body_len, out);
            }
        }
        p = end + 9;
        left = n - (size_t)(p - d);
    }
}

static int on_record(const fv_record *rec, void *user)
{
    struct scan *scan = user;
    const unsigned char *d;
    size_t n = 0;
    const unsigned char *head;
    fv_attrs *attrs;
    fv_buf text;
    fv_buf body;
    fv_hit hit;
    struct info info;
    char version[8];
    int encrypted;

    if (!fv_is_file(rec) || !rec->abs_content || !fv_memfind(rec->magic, rec->magic_len, "%PDF-", 5))
        return 0;
    if (rec->has_size && (unsigned long long)rec->size > MAX_PDF)
        return 0;
    d = fv_map(rec->abs_content, &n);
    if (!d)
        return 0;
    attrs = fv_attrs_new();
    head = fv_memfind(d, n < 1024 ? n : 1024, "%PDF-", 5);
    if (!attrs || !head || (size_t)(head - d) + 8 > n) {
        fv_attrs_free(attrs);
        fv_unmap(d, n);
        return 0;
    }
    memset(&info, 0, sizeof info);
    memset(&hit, 0, sizeof hit);
    fv_buf_init(&text);
    fv_buf_init(&body);
    snprintf(version, sizeof version, "%.3s", (const char *)head + 5);
    encrypted = find(d, n, "/Encrypt") != NULL;

    fv_enrich_metadata(rec, attrs);
    fv_note(attrs, &text, "pdf_version", version);
    /* Strings of an encrypted file are ciphertext, so neither the dictionary nor the text is read. */
    if (!encrypted)
        read_info(d, n, &info);
    read_xmp(d, n, &info);
    fv_note(attrs, &text, "title", info.title);
    fv_note(attrs, &text, "author", info.author);
    fv_note(attrs, &text, "subject", info.subject);
    fv_note(attrs, &text, "keywords", info.keywords);
    fv_note(attrs, &text, "creator", info.creator);
    fv_note(attrs, &text, "producer", info.producer);
    note_pdf_date(attrs, &text, "created", info.created);
    note_pdf_date(attrs, &text, "modified", info.modified);
    fv_note_i64(attrs, &text, "pages", count_pages(d, n));
    fv_attrs_bool(attrs, "encrypted", encrypted);
    fv_attrs_bool(attrs, "javascript", find(d, n, "/JavaScript") != NULL || find(d, n, "/JS ") != NULL);
    fv_attrs_bool(attrs, "opens_action", find(d, n, "/OpenAction") != NULL || find(d, n, "/Launch") != NULL);
    fv_attrs_bool(attrs, "embedded_files", find(d, n, "/EmbeddedFile") != NULL);
    fv_attrs_bool(attrs, "form", find(d, n, "/AcroForm") != NULL);
    fv_attrs_bool(attrs, "signed", find(d, n, "/ByteRange") != NULL && find(d, n, "/Sig") != NULL);
    if (encrypted)
        fv_buf_cstr(&text, "encrypted: yes\n");
    if (!encrypted)
        extract_text(d, n, &body);
    fv_attrs_i64(attrs, "text_bytes", (long long)body.n);
    fv_buf_putc(&text, '\n');
    if (body.d)
        fv_buf_add(&text, body.d, body.n > MAX_TEXT ? MAX_TEXT : body.n);
    hit.text = text.d ? text.d : "";
    fv_emit_hit(scan->mod, rec, attrs, &hit);
    scan->hits++;

    free(info.title);
    free(info.author);
    free(info.subject);
    free(info.keywords);
    free(info.creator);
    free(info.producer);
    free(info.created);
    free(info.modified);
    fv_buf_free(&text);
    fv_buf_free(&body);
    fv_attrs_free(attrs);
    fv_unmap(d, n);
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
        .name = "pdf-document",
        .main_category = "Documents",
        .sub_category = "PDF",
        .artefact_type = "pdf-document",
        .description = "PDF document: version, title, author, producer, dates, page count, whether it is "
                       "encrypted, signed or carries scripts or attachments, and the text of its pages where the "
                       "fonts use a standard encoding.",
        .version = "1",
        .run = run,
        .view = "pdf",
    };
    return fv_module_main(argc, argv, &mod);
}
