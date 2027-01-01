#include "fv.h"

#include "cfb.h"
#include "markup.h"
#include "util.h"
#include "zip.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_PART (64u * 1024u * 1024u)
#define MAX_TEXT (480u * 1024u)
#define MAX_OLE (512u * 1024u * 1024u)

struct scan {
    const fv_module *mod;
    int hits;
};

static void note_element(fv_attrs *attrs, fv_buf *text, const char *xml, size_t n, const char *element,
                         const char *as)
{
    char *value = fv_markup_element(xml, n, element);

    fv_note(attrs, text, as, value);
    free(value);
}

/* Append the text of one XML part of the package to body. */
static void part_text(const fv_zip *zip, int index, fv_buf *body)
{
    size_t len = 0;
    unsigned char *xml;

    if (index < 0 || body->n >= MAX_TEXT)
        return;
    xml = fv_zip_read(zip, (size_t)index, MAX_PART, &len);
    if (!xml)
        return;
    fv_markup_text((const char *)xml, len, 0, body);
    fv_buf_putc(body, '\n');
    free(xml);
}

static void properties(const fv_zip *zip, const char *part, fv_attrs *attrs, fv_buf *text,
                       const char *const (*map)[2])
{
    int index = fv_zip_find(zip, part);
    size_t len = 0;
    unsigned char *xml = index >= 0 ? fv_zip_read(zip, (size_t)index, MAX_PART, &len) : NULL;
    size_t i;

    if (!xml)
        return;
    for (i = 0; map[i][0]; i++)
        note_element(attrs, text, (const char *)xml, len, map[i][0], map[i][1]);
    free(xml);
}

/* Office Open XML and OpenDocument: a ZIP of XML parts. */
static int package(struct scan *scan, const fv_record *rec, const unsigned char *data, size_t len)
{
    static const char *const core[][2] = {{"dc:title", "title"},
                                          {"dc:subject", "subject"},
                                          {"dc:creator", "author"},
                                          {"cp:lastModifiedBy", "last_saved_by"},
                                          {"dcterms:created", "created"},
                                          {"dcterms:modified", "modified"},
                                          {"cp:lastPrinted", "last_printed"},
                                          {"cp:revision", "revision"},
                                          {"cp:keywords", "keywords"},
                                          {"dc:description", "comments"},
                                          {NULL, NULL}};
    static const char *const app[][2] = {{"Application", "application"}, {"AppVersion", "application_version"},
                                         {"Company", "company"},         {"Manager", "manager"},
                                         {"Template", "template"},       {"TotalTime", "editing_minutes"},
                                         {"Pages", "pages"},             {"Words", "words"},
                                         {"Slides", "slides"},           {NULL, NULL}};
    static const char *const odf[][2] = {{"dc:title", "title"},
                                         {"dc:subject", "subject"},
                                         {"meta:initial-creator", "author"},
                                         {"dc:creator", "last_saved_by"},
                                         {"meta:creation-date", "created"},
                                         {"dc:date", "modified"},
                                         {"meta:print-date", "last_printed"},
                                         {"meta:editing-cycles", "revision"},
                                         {"meta:editing-duration", "editing_duration"},
                                         {"meta:generator", "application"},
                                         {"meta:keyword", "keywords"},
                                         {"dc:description", "comments"},
                                         {NULL, NULL}};
    fv_zip *zip = fv_zip_open(data, len);
    const char *format = NULL;
    fv_attrs *attrs;
    fv_buf meta;
    fv_buf body;
    fv_hit hit;
    size_t i;
    int emitted = 0;

    if (!zip)
        return 0;
    if (fv_zip_find(zip, "word/document.xml") >= 0)
        format = "Word (docx)";
    else if (fv_zip_find(zip, "xl/workbook.xml") >= 0)
        format = "Excel (xlsx)";
    else if (fv_zip_find(zip, "ppt/presentation.xml") >= 0)
        format = "PowerPoint (pptx)";
    else if (fv_zip_find(zip, "content.xml") >= 0 && fv_zip_find(zip, "mimetype") >= 0)
        format = "OpenDocument";
    attrs = format ? fv_attrs_new() : NULL;
    if (attrs) {
        fv_buf_init(&meta);
        fv_buf_init(&body);
        memset(&hit, 0, sizeof hit);
        fv_enrich_metadata(rec, attrs);
        fv_note(attrs, &meta, "format", format);
        if (format[0] == 'O') {
            int mime = fv_zip_find(zip, "mimetype");
            size_t mlen = 0;
            unsigned char *m = fv_zip_read(zip, (size_t)mime, 256, &mlen);
            if (m)
                fv_note(attrs, &meta, "mime_type", (const char *)m);
            free(m);
            properties(zip, "meta.xml", attrs, &meta, odf);
            part_text(zip, fv_zip_find(zip, "content.xml"), &body);
        } else {
            properties(zip, "docProps/core.xml", attrs, &meta, core);
            properties(zip, "docProps/app.xml", attrs, &meta, app);
            part_text(zip, fv_zip_find(zip, "word/document.xml"), &body);
            part_text(zip, fv_zip_find(zip, "xl/sharedStrings.xml"), &body);
            /* Slides, notes, headers, footers, comments and footnotes carry text of their own. */
            for (i = 0; i < zip->count; i++) {
                const char *name = zip->entries[i].name;
                if (!fv_iends(name, ".xml"))
                    continue;
                if (fv_istarts(name, "ppt/slides/slide") || fv_istarts(name, "ppt/notesSlides/") ||
                    fv_istarts(name, "word/header") || fv_istarts(name, "word/footer") ||
                    strcmp(name, "word/comments.xml") == 0 || strcmp(name, "word/footnotes.xml") == 0 ||
                    strcmp(name, "word/endnotes.xml") == 0)
                    part_text(zip, (int)i, &body);
            }
            /* Macros are code that runs when the document opens. */
            for (i = 0; i < zip->count; i++) {
                if (fv_iends(zip->entries[i].name, "vbaProject.bin")) {
                    fv_attrs_bool(attrs, "macros", 1);
                    fv_buf_cstr(&meta, "macros: yes\n");
                    break;
                }
            }
        }
        if (body.n > MAX_TEXT)
            body.n = MAX_TEXT;
        fv_attrs_i64(attrs, "text_bytes", (long long)body.n);
        fv_buf_putc(&meta, '\n');
        if (body.d)
            fv_buf_add(&meta, body.d, body.n);
        hit.text = meta.d ? meta.d : "";
        fv_emit_hit(scan->mod, rec, attrs, &hit);
        emitted = 1;
        fv_buf_free(&meta);
        fv_buf_free(&body);
        fv_attrs_free(attrs);
    }
    fv_zip_close(zip);
    return emitted;
}

/* A string property of an OLE property set: code page strings and UTF-16 strings. */
static char *property_string(const unsigned char *p, size_t n, unsigned type)
{
    uint32_t count;

    if (n < 8)
        return NULL;
    count = fv_le32(p + 4);
    if (type == 0x1E) {
        char *out;
        size_t len = count;
        if (8 + len > n)
            len = n - 8;
        while (len && !p[8 + len - 1])
            len--;
        out = malloc(len * 2 + 1);
        if (out)
            fv_latin1_utf8(p + 8, len, out, len * 2 + 1);
        return out;
    }
    if (type == 0x1F) {
        size_t bytes = (size_t)count * 2;
        if (8 + bytes > n)
            bytes = (n - 8) & ~(size_t)1;
        while (bytes >= 2 && !p[8 + bytes - 2] && !p[8 + bytes - 1])
            bytes -= 2;
        return fv_utf16le_dup(p + 8, bytes);
    }
    return NULL;
}

/* The SummaryInformation stream: a property set with the title, the authors and the save times. */
static void summary(const fv_cfb *cfb, fv_attrs *attrs, fv_buf *text)
{
    static const struct {
        unsigned id;
        const char *name;
    } names[] = {{2, "title"},      {3, "subject"},  {4, "author"},        {5, "keywords"},  {6, "comments"},
                 {7, "template"},   {8, "last_saved_by"}, {9, "revision"}, {11, "last_printed"}, {12, "created"},
                 {13, "modified"},  {14, "pages"},   {15, "words"},        {18, "application"}};
    int index = fv_cfb_find(cfb, "\005SummaryInformation");
    size_t len = 0;
    unsigned char *s = index >= 0 ? fv_cfb_read(cfb, (size_t)index, 4u * 1024u * 1024u, &len) : NULL;
    uint32_t section;
    uint32_t count;
    uint32_t i;

    if (!s)
        return;
    if (len < 48 || fv_le16(s) != 0xFFFE) {
        free(s);
        return;
    }
    section = fv_le32(s + 44);
    if ((size_t)section + 8 > len) {
        free(s);
        return;
    }
    count = fv_le32(s + section + 4);
    for (i = 0; i < count && (size_t)section + 8 + (size_t)(i + 1) * 8 <= len; i++) {
        uint32_t id = fv_le32(s + section + 8 + i * 8);
        uint32_t off = fv_le32(s + section + 8 + i * 8 + 4);
        const unsigned char *p;
        size_t room;
        unsigned type;
        size_t k;
        const char *name = NULL;

        for (k = 0; k < sizeof names / sizeof names[0]; k++) {
            if (names[k].id == id)
                name = names[k].name;
        }
        if (!name || (size_t)section + off + 8 > len)
            continue;
        p = s + section + off;
        room = len - section - off;
        type = fv_le32(p) & 0xFFFFu;
        if (type == 0x1E || type == 0x1F) {
            char *value = property_string(p, room, type);
            fv_note(attrs, text, name, value);
            free(value);
        } else if (type == 0x40 && room >= 12) {
            long long t;
            if (fv_filetime_unix(fv_le64(p + 4), &t))
                fv_note_time(attrs, text, name, t);
        } else if (type == 0x03 && room >= 8) {
            fv_note_i64(attrs, text, name, (long long)(int32_t)fv_le32(p + 4));
        }
    }
    free(s);
}

static void append_clean(fv_buf *text, const char *s, size_t n)
{
    size_t i;
    if (!s || !n || text->n >= MAX_TEXT)
        return;
    for (i = 0; i < n && text->n < MAX_TEXT; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '\r')
            fv_buf_putc(text, '\n');
        else if (c == '\n' || c == '\t' || c >= 32)
            fv_buf_putc(text, (char)c);
    }
}

/* Word 97 piece table: the document text lives in pieces named by the table stream. */
static void word_body(const fv_cfb *cfb, fv_buf *text)
{
    int doc_i = fv_cfb_find(cfb, "WordDocument");
    size_t doc_n = 0;
    unsigned char *doc = doc_i >= 0 ? fv_cfb_read(cfb, (size_t)doc_i, MAX_OLE, &doc_n) : NULL;
    unsigned flags;
    int table_i;
    size_t table_n = 0;
    unsigned char *table;
    uint32_t fc_clx, lcb_clx;
    const unsigned char *clx;
    size_t at = 0;
    uint32_t lcb;
    size_t pieces;
    size_t i;

    if (!doc || doc_n < 0x1AA || fv_le16(doc) != 0xA5EC) {
        free(doc);
        return;
    }
    flags = fv_le16(doc + 0x0A);
    table_i = fv_cfb_find(cfb, (flags & 0x0200) ? "1Table" : "0Table");
    table = table_i >= 0 ? fv_cfb_read(cfb, (size_t)table_i, MAX_OLE, &table_n) : NULL;
    fc_clx = fv_le32(doc + 0x01A2);
    lcb_clx = fv_le32(doc + 0x01A6);
    if (!table || fc_clx + lcb_clx > table_n || lcb_clx < 5) {
        free(table);
        free(doc);
        return;
    }
    clx = table + fc_clx;
    while (at < lcb_clx && clx[at] == 0x01) {
        if (at + 3 > lcb_clx)
            break;
        at += 3u + fv_le16(clx + at + 1);
    }
    if (at >= lcb_clx || clx[at] != 0x02 || at + 5 > lcb_clx) {
        free(table);
        free(doc);
        return;
    }
    lcb = fv_le32(clx + at + 1);
    at += 5;
    if (at + lcb > lcb_clx || lcb < 16) {
        free(table);
        free(doc);
        return;
    }
    pieces = (lcb - 4) / 12;
    for (i = 0; i < pieces; i++) {
        uint32_t cp0 = fv_le32(clx + at + i * 4);
        uint32_t cp1 = fv_le32(clx + at + (i + 1) * 4);
        const unsigned char *pcd = clx + at + (pieces + 1) * 4 + i * 8;
        uint32_t fc = fv_le32(pcd + 2);
        uint32_t chars = cp1 > cp0 ? cp1 - cp0 : 0;
        int ansi = (fc & 0x40000000u) != 0;
        uint32_t off = ansi ? (fc & 0x3FFFFFFFu) / 2 : (fc & 0x3FFFFFFFu);
        if (!chars || off >= doc_n)
            continue;
        if (ansi) {
            size_t n = chars;
            char *utf;
            if (off + n > doc_n)
                n = doc_n - off;
            utf = malloc(n * 2 + 1);
            if (!utf)
                continue;
            fv_latin1_utf8(doc + off, n, utf, n * 2 + 1);
            append_clean(text, utf, strlen(utf));
            free(utf);
        } else {
            size_t n = (size_t)chars * 2;
            char *utf;
            if (off + n > doc_n)
                n = doc_n - off;
            utf = fv_utf16le_dup(doc + off, n);
            if (utf) {
                append_clean(text, utf, strlen(utf));
                free(utf);
            }
        }
        fv_buf_putc(text, '\n');
    }
    free(table);
    free(doc);
}

static void stream_strings(const fv_cfb *cfb, const char *name, fv_buf *text)
{
    int index = fv_cfb_find(cfb, name);
    size_t n = 0;
    unsigned char *data = index >= 0 ? fv_cfb_read(cfb, (size_t)index, 8u * 1024u * 1024u, &n) : NULL;
    size_t i = 0;

    if (!data)
        return;
    while (i < n && text->n < MAX_TEXT) {
        size_t start = i;
        while (i < n && data[i] >= 32 && data[i] < 127)
            i++;
        if (i - start >= 6) {
            append_clean(text, (const char *)data + start, i - start);
            fv_buf_putc(text, '\n');
        }
        if (i == start)
            i++;
    }
    free(data);
}

/* Word, Excel and PowerPoint files of Office 97 to 2003: a compound file. */
static int legacy(struct scan *scan, const fv_record *rec, const unsigned char *data, size_t len)
{
    fv_cfb *cfb = fv_cfb_open(data, len);
    const char *format = NULL;
    fv_attrs *attrs;
    fv_buf text;
    fv_hit hit;
    int emitted = 0;

    if (!cfb)
        return 0;
    if (fv_cfb_find(cfb, "WordDocument") >= 0)
        format = "Word 97-2003 (doc)";
    else if (fv_cfb_find(cfb, "Workbook") >= 0 || fv_cfb_find(cfb, "Book") >= 0)
        format = "Excel 97-2003 (xls)";
    else if (fv_cfb_find(cfb, "PowerPoint Document") >= 0)
        format = "PowerPoint 97-2003 (ppt)";
    else if (fv_cfb_find(cfb, "EncryptedPackage") >= 0)
        format = "encrypted Office document";
    attrs = format ? fv_attrs_new() : NULL;
    if (attrs) {
        fv_buf_init(&text);
        memset(&hit, 0, sizeof hit);
        fv_enrich_metadata(rec, attrs);
        fv_note(attrs, &text, "format", format);
        summary(cfb, attrs, &text);
        if (fv_cfb_find(cfb, "WordDocument") >= 0)
            word_body(cfb, &text);
        else if (fv_cfb_find(cfb, "Workbook") >= 0 || fv_cfb_find(cfb, "Book") >= 0)
            stream_strings(cfb, fv_cfb_find(cfb, "Workbook") >= 0 ? "Workbook" : "Book", &text);
        else if (fv_cfb_find(cfb, "PowerPoint Document") >= 0)
            stream_strings(cfb, "PowerPoint Document", &text);
        if (fv_cfb_find(cfb, "EncryptedPackage") >= 0) {
            fv_attrs_bool(attrs, "encrypted", 1);
            fv_buf_cstr(&text, "encrypted: yes\n");
        }
        if (fv_cfb_find(cfb, "VBA") >= 0 || fv_cfb_find(cfb, "_VBA_PROJECT") >= 0 ||
            fv_cfb_find(cfb, "_VBA_PROJECT_CUR") >= 0) {
            fv_attrs_bool(attrs, "macros", 1);
            fv_buf_cstr(&text, "macros: yes\n");
        }
        hit.text = text.d ? text.d : "";
        fv_emit_hit(scan->mod, rec, attrs, &hit);
        emitted = 1;
        fv_buf_free(&text);
        fv_attrs_free(attrs);
    }
    fv_cfb_close(cfb);
    return emitted;
}

static int on_record(const fv_record *rec, void *user)
{
    struct scan *scan = user;
    const unsigned char *data;
    size_t len = 0;
    int zip = fv_zip_is(rec->magic, rec->magic_len);
    int ole = fv_cfb_is(rec->magic, rec->magic_len);

    if (!fv_is_file(rec) || !rec->abs_content || (!zip && !ole))
        return 0;
    if (rec->has_size && (unsigned long long)rec->size > MAX_OLE)
        return 0;
    data = fv_map(rec->abs_content, &len);
    if (!data)
        return 0;
    scan->hits += zip ? package(scan, rec, data, len) : legacy(scan, rec, data, len);
    fv_unmap(data, len);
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
        .name = "office-document",
        .main_category = "Documents",
        .sub_category = "Office",
        .artefact_type = "office-document",
        .description = "Office document recognised by its content: Word, Excel, PowerPoint and OpenDocument "
                       "files with their author, save times and text; Office 97-2003 files with their summary and body text.",
        .version = "1",
        .run = run,
        .view = "text",
    };
    return fv_module_main(argc, argv, &mod);
}
