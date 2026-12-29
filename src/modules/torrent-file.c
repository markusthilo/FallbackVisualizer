#include "fv.h"

#include "hash.h"
#include "util.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_TORRENT (256u * 1024u * 1024u)
#define MAX_DEPTH 64

struct scan {
    const fv_module *mod;
    int hits;
};

struct ben {
    const unsigned char *d;
    size_t n;
};

/* The end of the bencoded value at off, or 0 when it is malformed. */
static size_t ben_skip(const struct ben *b, size_t off, int depth)
{
    if (off >= b->n || depth > MAX_DEPTH)
        return 0;
    if (b->d[off] == 'i') {
        size_t i = off + 1;
        while (i < b->n && b->d[i] != 'e')
            i++;
        return i < b->n ? i + 1 : 0;
    }
    if (b->d[off] == 'l' || b->d[off] == 'd') {
        size_t i = off + 1;
        while (i < b->n && b->d[i] != 'e') {
            i = ben_skip(b, i, depth + 1);
            if (!i)
                return 0;
        }
        return i < b->n ? i + 1 : 0;
    }
    if (isdigit(b->d[off])) {
        size_t i = off;
        unsigned long long len = 0;
        while (i < b->n && isdigit(b->d[i]) && len < (1ull << 40))
            len = len * 10 + (unsigned)(b->d[i++] - '0');
        if (i >= b->n || b->d[i] != ':' || len > b->n - i - 1)
            return 0;
        return i + 1 + (size_t)len;
    }
    return 0;
}

/* A byte string at off: where it starts and how long it is. */
static int ben_string(const struct ben *b, size_t off, const unsigned char **s, size_t *len)
{
    size_t i = off;
    unsigned long long n = 0;

    if (off >= b->n || !isdigit(b->d[off]))
        return 0;
    while (i < b->n && isdigit(b->d[i]) && n < (1ull << 40))
        n = n * 10 + (unsigned)(b->d[i++] - '0');
    if (i >= b->n || b->d[i] != ':' || n > b->n - i - 1)
        return 0;
    *s = b->d + i + 1;
    *len = (size_t)n;
    return 1;
}

static int ben_int(const struct ben *b, size_t off, long long *out)
{
    char tmp[32];
    size_t i = off + 1;
    size_t k = 0;

    if (off >= b->n || b->d[off] != 'i')
        return 0;
    while (i < b->n && b->d[i] != 'e' && k < sizeof tmp - 1)
        tmp[k++] = (char)b->d[i++];
    tmp[k] = '\0';
    *out = strtoll(tmp, NULL, 10);
    return 1;
}

/* The offset of the value stored under key in the dictionary at dict, or 0. */
static size_t ben_get(const struct ben *b, size_t dict, const char *key)
{
    size_t i = dict + 1;
    size_t key_len = strlen(key);

    if (dict >= b->n || b->d[dict] != 'd')
        return 0;
    while (i < b->n && b->d[i] != 'e') {
        const unsigned char *s;
        size_t len;
        size_t value;
        if (!ben_string(b, i, &s, &len))
            return 0;
        value = (size_t)(s - b->d) + len;
        if (len == key_len && memcmp(s, key, len) == 0)
            return value;
        i = ben_skip(b, value, 0);
        if (!i)
            return 0;
    }
    return 0;
}

static char *ben_text(const struct ben *b, size_t off)
{
    const unsigned char *s;
    size_t len;

    if (!off || !ben_string(b, off, &s, &len))
        return NULL;
    return fv_utf8_clean((const char *)s, len, 1);
}

static void note_ben(const struct ben *b, size_t dict, const char *key, fv_attrs *attrs, fv_buf *text, const char *as)
{
    char *value = ben_text(b, ben_get(b, dict, key));

    fv_note(attrs, text, as, value);
    free(value);
}

/* One path from a list of path parts. */
static char *join_path(const struct ben *b, size_t list)
{
    fv_buf out;
    size_t i = list + 1;

    fv_buf_init(&out);
    if (list >= b->n || b->d[list] != 'l')
        return NULL;
    while (i < b->n && b->d[i] != 'e') {
        char *part = ben_text(b, i);
        if (part) {
            if (out.n)
                fv_buf_putc(&out, '/');
            fv_buf_cstr(&out, part);
            free(part);
        }
        i = ben_skip(b, i, 0);
        if (!i)
            break;
    }
    return fv_buf_steal(&out);
}

static int on_record(const fv_record *rec, void *user)
{
    static const char *const heads[] = {"file", "bytes"};
    struct scan *scan = user;
    struct ben b;
    unsigned char *data;
    size_t n = 0;
    size_t info, files, off;
    fv_attrs *attrs;
    fv_table *table;
    fv_buf text;
    fv_hit hit;
    long long value;
    long long total = 0;
    long count = 0;

    /* A torrent is one bencoded dictionary, and its keys are sorted, so it opens with a short key. */
    if (!fv_is_file(rec) || !rec->abs_content || rec->magic_len < 12 || rec->magic[0] != 'd' ||
        !isdigit(rec->magic[1]))
        return 0;
    if (rec->has_size && rec->size > (long long)MAX_TORRENT)
        return 0;
    data = fv_slurp(rec->abs_content, MAX_TORRENT, &n);
    if (!data)
        return 0;
    b.d = data;
    b.n = n;
    info = ben_get(&b, 0, "info");
    if (!info || b.d[info] != 'd' || !ben_get(&b, info, "piece length")) {
        free(data);
        return 0;
    }
    attrs = fv_attrs_new();
    table = fv_table_new(2, heads);
    if (!attrs || !table) {
        fv_attrs_free(attrs);
        fv_table_free(table);
        free(data);
        return 0;
    }
    fv_buf_init(&text);
    memset(&hit, 0, sizeof hit);
    fv_enrich_metadata(rec, attrs);

    /* The info hash names the torrent on the network: SHA-1 over the info dictionary exactly as stored. */
    {
        size_t end = ben_skip(&b, info, 0);
        if (end) {
            fv_sha1 sha;
            unsigned char digest[20];
            char hex[41];
            char magnet[80];
            fv_sha1_init(&sha);
            fv_sha1_update(&sha, b.d + info, end - info);
            fv_sha1_final(&sha, digest);
            fv_hex(digest, 20, hex);
            fv_note(attrs, &text, "info_hash", hex);
            snprintf(magnet, sizeof magnet, "magnet:?xt=urn:btih:%s", hex);
            fv_note(attrs, &text, "magnet", magnet);
        }
    }
    note_ben(&b, info, "name", attrs, &text, "torrent_name");
    note_ben(&b, 0, "announce", attrs, &text, "tracker");
    note_ben(&b, 0, "comment", attrs, &text, "comment");
    note_ben(&b, 0, "created by", attrs, &text, "created_by");
    if ((off = ben_get(&b, 0, "creation date")) != 0 && ben_int(&b, off, &value) && value > 0) {
        hit.time = value;
        hit.has_time = 1;
        fv_attrs_str(attrs, "event", "torrent created");
        fv_note_time(attrs, &text, "created", value);
    }
    if ((off = ben_get(&b, info, "piece length")) != 0 && ben_int(&b, off, &value))
        fv_attrs_i64(attrs, "piece_bytes", value);
    if ((off = ben_get(&b, info, "private")) != 0 && ben_int(&b, off, &value))
        fv_attrs_bool(attrs, "private", value != 0);
    /* Every tracker of the tiered list. */
    if ((off = ben_get(&b, 0, "announce-list")) != 0 && b.d[off] == 'l') {
        fv_buf all;
        size_t tier = off + 1;
        fv_buf_init(&all);
        while (tier < b.n && b.d[tier] != 'e' && all.n < 8000) {
            if (b.d[tier] == 'l') {
                size_t item = tier + 1;
                while (item < b.n && b.d[item] != 'e') {
                    char *url = ben_text(&b, item);
                    if (url) {
                        if (all.n)
                            fv_buf_cstr(&all, ", ");
                        fv_buf_cstr(&all, url);
                        free(url);
                    }
                    item = ben_skip(&b, item, 0);
                    if (!item)
                        break;
                }
            }
            tier = ben_skip(&b, tier, 0);
            if (!tier)
                break;
        }
        fv_note(attrs, &text, "trackers", all.d);
        fv_buf_free(&all);
    }

    files = ben_get(&b, info, "files");
    if (files && b.d[files] == 'l') {
        size_t item = files + 1;
        while (item < b.n && b.d[item] == 'd') {
            size_t path = ben_get(&b, item, "path.utf-8");
            char *name;
            char size[24];
            const char *cells[2];
            long long len = 0;
            if (!path)
                path = ben_get(&b, item, "path");
            name = path ? join_path(&b, path) : NULL;
            if ((off = ben_get(&b, item, "length")) != 0)
                ben_int(&b, off, &len);
            snprintf(size, sizeof size, "%lld", len);
            cells[0] = name ? name : "";
            cells[1] = size;
            fv_table_row(table, cells);
            if (name && text.n < 400000)
                fv_buf_printf(&text, "%s\n", name);
            free(name);
            total += len;
            count++;
            item = ben_skip(&b, item, 0);
            if (!item)
                break;
        }
    } else if ((off = ben_get(&b, info, "length")) != 0 && ben_int(&b, off, &value)) {
        char *name = ben_text(&b, ben_get(&b, info, "name"));
        char size[24];
        const char *cells[2];
        snprintf(size, sizeof size, "%lld", value);
        cells[0] = name ? name : "";
        cells[1] = size;
        fv_table_row(table, cells);
        free(name);
        total = value;
        count = 1;
    }
    fv_attrs_i64(attrs, "files", count);
    fv_attrs_i64(attrs, "content_bytes", total);
    hit.text = text.d ? text.d : "";
    hit.table = fv_table_json(table);
    fv_emit_hit(scan->mod, rec, attrs, &hit);
    scan->hits++;
    fv_buf_free(&text);
    fv_table_free(table);
    fv_attrs_free(attrs);
    free(data);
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
        .name = "torrent-file",
        .main_category = "Internet",
        .sub_category = "File Sharing",
        .artefact_type = "torrent-file",
        .description = "BitTorrent metainfo file: info hash and magnet link, name, trackers, creation time and "
                       "program, and the files it shares with their sizes.",
        .version = "1",
        .run = run,
        .view = "table",
    };
    return fv_module_main(argc, argv, &mod);
}
