#include "regf.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define HIVE_BASE 4096u
#define HIVE_MAX_SUBKEYS (1u << 20)
#define HIVE_MAX_VALUES (1u << 16)
#define HIVE_MAX_VALUE_BYTES (16u * 1024u * 1024u)
#define HIVE_BIG_SEGMENT 16344u
#define HIVE_MAX_FILE (2048ull * 1024ull * 1024ull)

struct fv_hive {
    const unsigned char *data;
    size_t len;
    uint32_t root;
    uint32_t minor;
};

int fv_hive_is(const unsigned char *data, size_t len)
{
    return len >= 4 && memcmp(data, "regf", 4) == 0;
}

/* The payload of the cell at offset, and how many bytes it holds. NULL when the cell does not fit the file. */
static const unsigned char *cell(const fv_hive *h, uint32_t off, size_t *size)
{
    uint64_t at = (uint64_t)HIVE_BASE + off;
    int32_t raw;
    uint64_t n;

    if (off == 0xFFFFFFFFu || at + 4 > h->len)
        return NULL;
    raw = (int32_t)fv_le32(h->data + at);
    n = raw < 0 ? (uint64_t)(-(int64_t)raw) : (uint64_t)raw;
    if (n < 8 || at + n > h->len)
        return NULL;
    *size = (size_t)(n - 4);
    return h->data + at + 4;
}

static const unsigned char *nk(const fv_hive *h, uint32_t key, size_t *size)
{
    const unsigned char *c = cell(h, key, size);

    if (!c || *size < 76 || c[0] != 'n' || c[1] != 'k')
        return NULL;
    return c;
}

fv_hive *fv_hive_open(const unsigned char *data, size_t len)
{
    fv_hive *h;
    size_t size;

    if (len < HIVE_BASE + 32 || !fv_hive_is(data, len))
        return NULL;
    h = calloc(1, sizeof *h);
    if (!h)
        return NULL;
    h->data = data;
    h->len = len;
    h->minor = fv_le32(data + 24);
    h->root = fv_le32(data + 36);
    if (!nk(h, h->root, &size)) {
        free(h);
        return NULL;
    }
    return h;
}

void fv_hive_close(fv_hive *h)
{
    free(h);
}

uint32_t fv_hive_root(const fv_hive *h)
{
    return h ? h->root : 0;
}

/* Names are stored as one byte per character when the flag says so, else as UTF-16. */
static char *name_dup(const unsigned char *p, size_t n, int compressed)
{
    char *out;

    if (!compressed)
        return fv_utf16le_dup(p, n & ~(size_t)1);
    out = malloc(n * 2 + 1);
    if (out)
        fv_latin1_utf8(p, n, out, n * 2 + 1);
    return out;
}

char *fv_hive_key_name(const fv_hive *h, uint32_t key)
{
    size_t size;
    const unsigned char *c = nk(h, key, &size);
    size_t n;

    if (!c)
        return NULL;
    n = fv_le16(c + 72);
    if (76 + n > size)
        return NULL;
    return name_dup(c + 76, n, (fv_le16(c + 2) & 0x20u) != 0);
}

int fv_hive_key_time(const fv_hive *h, uint32_t key, long long *unix_seconds)
{
    size_t size;
    const unsigned char *c = nk(h, key, &size);

    return c ? fv_filetime_unix(fv_le64(c + 4), unix_seconds) : 0;
}

size_t fv_hive_subkey_count(const fv_hive *h, uint32_t key)
{
    size_t size;
    const unsigned char *c = nk(h, key, &size);
    uint32_t n = c ? fv_le32(c + 20) : 0;

    return n > HIVE_MAX_SUBKEYS ? 0 : n;
}

struct key_list {
    uint32_t *v;
    size_t n;
    size_t cap;
};

static int list_push(struct key_list *l, uint32_t key)
{
    if (l->n >= HIVE_MAX_SUBKEYS)
        return -1;
    if (l->n == l->cap) {
        size_t cap = l->cap ? l->cap * 2 : 32;
        uint32_t *nv = realloc(l->v, cap * sizeof *nv);
        if (!nv)
            return -1;
        l->v = nv;
        l->cap = cap;
    }
    l->v[l->n++] = key;
    return 0;
}

/* lf and lh hold (key, hash) pairs, li holds keys, ri holds further lists. */
static void collect(const fv_hive *h, uint32_t list, struct key_list *out, int depth)
{
    size_t size;
    const unsigned char *c = cell(h, list, &size);
    size_t count;
    size_t step;
    size_t i;

    if (!c || size < 4 || depth > 8)
        return;
    count = fv_le16(c + 2);
    if ((c[0] == 'l' && c[1] == 'f') || (c[0] == 'l' && c[1] == 'h'))
        step = 8;
    else if ((c[0] == 'l' && c[1] == 'i') || (c[0] == 'r' && c[1] == 'i'))
        step = 4;
    else
        return;
    for (i = 0; i < count && 4 + (i + 1) * step <= size; i++) {
        uint32_t off = fv_le32(c + 4 + i * step);
        if (c[0] == 'r')
            collect(h, off, out, depth + 1);
        else if (list_push(out, off) != 0)
            return;
    }
}

uint32_t *fv_hive_subkeys(const fv_hive *h, uint32_t key, size_t *count)
{
    size_t size;
    const unsigned char *c = nk(h, key, &size);
    struct key_list list = {NULL, 0, 0};

    *count = 0;
    if (!c || fv_le32(c + 20) == 0)
        return NULL;
    collect(h, fv_le32(c + 28), &list, 0);
    *count = list.n;
    return list.v;
}

static uint32_t child(const fv_hive *h, uint32_t key, const char *name, size_t name_len)
{
    size_t count = 0;
    uint32_t *keys = fv_hive_subkeys(h, key, &count);
    uint32_t found = 0;
    size_t i;

    for (i = 0; i < count && !found; i++) {
        char *have = fv_hive_key_name(h, keys[i]);
        if (have && strlen(have) == name_len && strncasecmp(have, name, name_len) == 0)
            found = keys[i];
        free(have);
    }
    free(keys);
    return found;
}

uint32_t fv_hive_find(const fv_hive *h, uint32_t key, const char *path)
{
    if (!h || !key)
        return 0;
    while (path && *path && key) {
        size_t n = strcspn(path, "\\");
        if (n)
            key = child(h, key, path, n);
        path += n;
        while (*path == '\\')
            path++;
    }
    return key;
}

size_t fv_hive_value_count(const fv_hive *h, uint32_t key)
{
    size_t size;
    const unsigned char *c = nk(h, key, &size);
    uint32_t n = c ? fv_le32(c + 36) : 0;

    return n > HIVE_MAX_VALUES ? 0 : n;
}

/* Data above 16344 bytes is split over segments that a "db" cell lists. */
static unsigned char *big_data(const fv_hive *h, const unsigned char *db, size_t db_size, size_t want)
{
    size_t segments;
    size_t list_size;
    const unsigned char *list;
    unsigned char *out;
    size_t used = 0;
    size_t i;

    if (db_size < 8)
        return NULL;
    segments = fv_le16(db + 2);
    list = cell(h, fv_le32(db + 4), &list_size);
    if (!list || list_size < segments * 4)
        return NULL;
    out = malloc(want + 1);
    if (!out)
        return NULL;
    for (i = 0; i < segments && used < want; i++) {
        size_t seg_size;
        const unsigned char *seg = cell(h, fv_le32(list + i * 4), &seg_size);
        size_t take = want - used < HIVE_BIG_SEGMENT ? want - used : HIVE_BIG_SEGMENT;
        if (!seg || seg_size < take) {
            free(out);
            return NULL;
        }
        memcpy(out + used, seg, take);
        used += take;
    }
    if (used != want) {
        free(out);
        return NULL;
    }
    return out;
}

static int read_vk(const fv_hive *h, uint32_t off, fv_reg_value *out)
{
    size_t size;
    const unsigned char *c = cell(h, off, &size);
    size_t name_len;
    uint32_t raw_size;
    size_t data_len;

    memset(out, 0, sizeof *out);
    if (!c || size < 20 || c[0] != 'v' || c[1] != 'k')
        return -1;
    name_len = fv_le16(c + 2);
    raw_size = fv_le32(c + 4);
    out->type = fv_le32(c + 12);
    if (20 + name_len > size)
        return -1;
    out->name = name_len ? name_dup(c + 20, name_len, (fv_le16(c + 16) & 1u) != 0) : fv_strdup("");
    if (!out->name)
        return -1;
    data_len = raw_size & 0x7FFFFFFFu;
    if (data_len > HIVE_MAX_VALUE_BYTES)
        data_len = 0;
    if (raw_size & 0x80000000u) {
        /* Up to four bytes are kept in the offset field itself. */
        if (data_len > 4)
            data_len = 4;
        out->data = malloc(data_len + 1);
        if (out->data)
            memcpy(out->data, c + 8, data_len);
    } else if (data_len) {
        size_t dsize;
        const unsigned char *d = cell(h, fv_le32(c + 8), &dsize);
        if (d && data_len > HIVE_BIG_SEGMENT && h->minor > 3 && dsize >= 8 && d[0] == 'd' && d[1] == 'b') {
            out->data = big_data(h, d, dsize, data_len);
        } else if (d && dsize >= data_len) {
            out->data = malloc(data_len + 1);
            if (out->data)
                memcpy(out->data, d, data_len);
        }
    } else {
        out->data = malloc(1);
    }
    if (!out->data) {
        out->data = calloc(1, 1);
        data_len = 0;
    }
    out->len = out->data ? data_len : 0;
    return 0;
}

int fv_hive_value_at(const fv_hive *h, uint32_t key, size_t index, fv_reg_value *out)
{
    size_t size;
    const unsigned char *c = nk(h, key, &size);
    const unsigned char *list;
    size_t list_size;

    memset(out, 0, sizeof *out);
    if (!c || index >= fv_hive_value_count(h, key))
        return -1;
    list = cell(h, fv_le32(c + 40), &list_size);
    if (!list || (index + 1) * 4 > list_size)
        return -1;
    return read_vk(h, fv_le32(list + index * 4), out);
}

int fv_hive_value(const fv_hive *h, uint32_t key, const char *name, fv_reg_value *out)
{
    size_t count = fv_hive_value_count(h, key);
    size_t i;

    for (i = 0; i < count; i++) {
        if (fv_hive_value_at(h, key, i, out) != 0)
            continue;
        if (fv_ieq(out->name, name ? name : ""))
            return 0;
        fv_reg_value_free(out);
    }
    memset(out, 0, sizeof *out);
    return -1;
}

void fv_reg_value_free(fv_reg_value *value)
{
    free(value->name);
    free(value->data);
    memset(value, 0, sizeof *value);
}

char *fv_reg_text(const fv_reg_value *v)
{
    fv_buf b;
    size_t i;

    fv_buf_init(&b);
    switch (v->type) {
    case FV_REG_SZ:
    case FV_REG_EXPAND_SZ:
    case FV_REG_LINK: {
        size_t n = v->len & ~(size_t)1;
        while (n >= 2 && !v->data[n - 2] && !v->data[n - 1])
            n -= 2;
        return fv_utf16le_dup(v->data, n);
    }
    case FV_REG_MULTI_SZ: {
        size_t start = 0;
        size_t n = v->len & ~(size_t)1;
        for (i = 0; i + 1 < n + 2; i += 2) {
            int end = i >= n || (!v->data[i] && !v->data[i + 1]);
            if (!end)
                continue;
            if (i > start) {
                char *part = fv_utf16le_dup(v->data + start, i - start);
                if (part) {
                    if (b.n)
                        fv_buf_cstr(&b, "; ");
                    fv_buf_cstr(&b, part);
                }
                free(part);
            }
            start = i + 2;
        }
        if (!b.d)
            return fv_strdup("");
        return fv_buf_steal(&b);
    }
    case FV_REG_DWORD:
        if (v->len >= 4) {
            fv_buf_printf(&b, "%u", (unsigned)fv_le32(v->data));
            return fv_buf_steal(&b);
        }
        break;
    case FV_REG_DWORD_BE:
        if (v->len >= 4) {
            fv_buf_printf(&b, "%u", (unsigned)fv_be32(v->data));
            return fv_buf_steal(&b);
        }
        break;
    case FV_REG_QWORD:
        if (v->len >= 8) {
            fv_buf_printf(&b, "%llu", (unsigned long long)fv_le64(v->data));
            return fv_buf_steal(&b);
        }
        break;
    default:
        break;
    }
    for (i = 0; i < v->len && i < 64; i++)
        fv_buf_printf(&b, "%02x", v->data[i]);
    if (v->len > 64)
        fv_buf_cstr(&b, "...");
    if (!b.d)
        return fv_strdup("");
    return fv_buf_steal(&b);
}

char *fv_hive_text(const fv_hive *h, uint32_t key, const char *name)
{
    fv_reg_value v;
    char *text;

    if (!key || fv_hive_value(h, key, name, &v) != 0)
        return NULL;
    text = fv_reg_text(&v);
    fv_reg_value_free(&v);
    if (text && !text[0]) {
        free(text);
        return NULL;
    }
    return text;
}

int fv_hive_u64(const fv_hive *h, uint32_t key, const char *name, uint64_t *out)
{
    fv_reg_value v;
    int ok = 0;

    if (!key || fv_hive_value(h, key, name, &v) != 0)
        return 0;
    if (v.len >= 8 && (v.type == FV_REG_QWORD || v.type == FV_REG_BINARY)) {
        *out = fv_le64(v.data);
        ok = 1;
    } else if (v.len >= 4) {
        *out = fv_le32(v.data);
        ok = 1;
    }
    fv_reg_value_free(&v);
    return ok;
}

uint32_t fv_hive_control_set(const fv_hive *h)
{
    uint32_t select = fv_hive_find(h, h->root, "Select");
    uint64_t current = 0;
    char name[32];
    uint32_t key;

    if (select && fv_hive_u64(h, select, "Current", &current) && current > 0 && current < 1000) {
        snprintf(name, sizeof name, "ControlSet%03u", (unsigned)current);
        key = fv_hive_find(h, h->root, name);
        if (key)
            return key;
    }
    return fv_hive_find(h, h->root, "ControlSet001");
}

const char *fv_hive_kind(const fv_hive *h)
{
    uint32_t root = h->root;

    if (fv_hive_find(h, root, "SAM\\Domains\\Account"))
        return "SAM";
    if (fv_hive_find(h, root, "Select") && fv_hive_find(h, root, "MountedDevices"))
        return "SYSTEM";
    if (fv_hive_find(h, root, "ControlSet001"))
        return "SYSTEM";
    if (fv_hive_find(h, root, "Microsoft\\Windows NT\\CurrentVersion"))
        return "SOFTWARE";
    if (fv_hive_find(h, root, "Software\\Microsoft\\Windows\\CurrentVersion"))
        return "NTUSER";
    if (fv_hive_find(h, root, "Local Settings") || fv_hive_find(h, root, "CLSID"))
        return "USRCLASS";
    if (fv_hive_find(h, root, "Policy\\PolAdtEv") || fv_hive_find(h, root, "Policy"))
        return "SECURITY";
    if (fv_hive_find(h, root, "Root\\InventoryApplicationFile") || fv_hive_find(h, root, "Root\\File"))
        return "AMCACHE";
    return "";
}

struct hive_scan {
    const fv_module *mod;
    fv_hive_decode decode;
    int hits;
};

static int on_record(const fv_record *rec, void *user)
{
    struct hive_scan *scan = user;
    const unsigned char *data;
    size_t len = 0;
    fv_hive *hive;
    int n;

    if (!fv_is_file(rec) || !rec->abs_content || !fv_hive_is(rec->magic, rec->magic_len))
        return 0;
    if (rec->has_size && (unsigned long long)rec->size > HIVE_MAX_FILE)
        return 0;
    data = fv_map(rec->abs_content, &len);
    if (!data)
        return 0;
    hive = fv_hive_open(data, len);
    if (hive) {
        n = scan->decode(scan->mod, rec, hive);
        if (n > 0)
            scan->hits += n;
        fv_hive_close(hive);
    }
    fv_unmap(data, len);
    return 0;
}

static fv_hive_decode g_decode;

static int run_hives(const char *export_root, const fv_module *mod)
{
    struct hive_scan scan = {mod, g_decode, 0};

    if (fv_walk(export_root, on_record, &scan) != 0) {
        fprintf(stderr, "%s: %s\n", mod->artefact_type, fv_walk_error());
        return -1;
    }
    return scan.hits;
}

int fv_hive_module_main(int argc, char **argv, fv_module *mod, fv_hive_decode decode)
{
    g_decode = decode;
    mod->run = run_hives;
    if (!mod->view)
        mod->view = "record";
    return fv_module_main(argc, argv, mod);
}

int fv_reg_note(const fv_hive *h, uint32_t key, const char *value_name, fv_attrs *attrs, fv_buf *text, const char *as)
{
    char *value = fv_hive_text(h, key, value_name);
    int found = value != NULL;

    if (found)
        fv_note(attrs, text, as, value);
    free(value);
    return found;
}

int fv_reg_filetime(const fv_hive *h, uint32_t key, const char *value_name, long long *out)
{
    fv_reg_value v;
    int ok = 0;

    if (!key || fv_hive_value(h, key, value_name, &v) != 0)
        return 0;
    if (v.len >= 8)
        ok = fv_filetime_unix(fv_le64(v.data), out);
    fv_reg_value_free(&v);
    return ok;
}
