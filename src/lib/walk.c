#include "fv.h"

#include "json.h"
#include "util.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char g_walk_err[256];

const char *fv_walk_error(void)
{
    return g_walk_err[0] ? g_walk_err : "walk failed";
}

static void set_err(const char *msg)
{
    snprintf(g_walk_err, sizeof g_walk_err, "%s", msg ? msg : "walk failed");
}

struct name_list {
    char **v;
    size_t n;
    size_t cap;
};

static int cmp_name(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

static int list_dir(const char *path, struct name_list *out)
{
    DIR *dir;
    struct dirent *de;

    memset(out, 0, sizeof *out);
    dir = opendir(path);
    if (!dir)
        return -1;
    while ((de = readdir(dir)) != NULL) {
        char *copy;
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        if (out->n == out->cap) {
            size_t cap = out->cap ? out->cap * 2 : 32;
            char **nv = realloc(out->v, cap * sizeof *nv);
            if (!nv) {
                closedir(dir);
                return -1;
            }
            out->v = nv;
            out->cap = cap;
        }
        copy = fv_strdup(de->d_name);
        if (!copy) {
            closedir(dir);
            return -1;
        }
        out->v[out->n++] = copy;
    }
    closedir(dir);
    qsort(out->v, out->n, sizeof *out->v, cmp_name);
    return 0;
}

static void name_free(struct name_list *ns)
{
    size_t i;
    for (i = 0; i < ns->n; i++)
        free(ns->v[i]);
    free(ns->v);
}

static int join2(char *out, size_t outlen, const char *a, const char *b)
{
    int n;
    if (!b || !b[0])
        n = snprintf(out, outlen, "%s", a);
    else if (!a || !a[0])
        n = snprintf(out, outlen, "%s", b);
    else
        n = snprintf(out, outlen, "%s/%s", a, b);
    return n > 0 && (size_t)n < outlen ? 0 : -1;
}

static void rec_clear(fv_record *rec)
{
    free((void *)rec->volume);
    free((void *)rec->source_path);
    free((void *)rec->name);
    free((void *)rec->type);
    free((void *)rec->mode);
    free((void *)rec->permissions);
    free((void *)rec->md5);
    free((void *)rec->sha1);
    free((void *)rec->fstype);
    free((void *)rec->link_target);
    free((void *)rec->error);
    free((void *)rec->hash_skipped);
    free((void *)rec->meta_path);
    free((void *)rec->content_path);
    free((void *)rec->abs_content);
    free((void *)rec->puid);
    free((void *)rec->format_name);
    free((void *)rec->carve_how);
    free((void *)rec->pronom_version);
    free((void *)rec->filesystem_json);
    memset(rec, 0, sizeof *rec);
}

static int take_str(const fv_json *obj, const char *key, const char **dest)
{
    const fv_json *v = fv_json_object_get(obj, key);
    const char *s;
    if (!v || fv_json_is_null(v))
        return 0;
    s = fv_json_string(v);
    if (!s)
        return -1;
    *dest = fv_strdup(s);
    return *dest ? 0 : -1;
}

static int take_i64(const fv_json *obj, const char *key, long long *dest, int *has)
{
    const fv_json *v = fv_json_object_get(obj, key);
    if (!v || fv_json_is_null(v))
        return 0;
    if (!fv_json_i64(v, dest))
        return -1;
    *has = 1;
    return 0;
}

static char *read_meta(const char *path, size_t *out_len)
{
    struct stat st;
    int fd;
    char *buf;
    size_t got = 0;

    *out_len = 0;
    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode))
        return NULL;
    if (st.st_size < 0 || (unsigned long long)st.st_size > 1024ull * 1024ull)
        return NULL;
    fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    buf = malloc((size_t)st.st_size + 1);
    if (!buf) {
        close(fd);
        return NULL;
    }
    while (got < (size_t)st.st_size) {
        ssize_t n = read(fd, buf + got, (size_t)st.st_size - got);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            free(buf);
            close(fd);
            return NULL;
        }
        if (n == 0)
            break;
        got += (size_t)n;
    }
    close(fd);
    buf[got] = '\0';
    *out_len = got;
    return buf;
}

static void read_magic(fv_record *rec)
{
    int fd;
    size_t got = 0;

    if (!rec->abs_content)
        return;
    fd = open(rec->abs_content, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return;
    while (got < sizeof rec->magic) {
        ssize_t n = read(fd, rec->magic + got, sizeof rec->magic - got);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (n == 0)
            break;
        got += (size_t)n;
    }
    close(fd);
    rec->magic_len = got;
}

struct walk {
    const char *export_root;
    int (*cb)(const fv_record *rec, void *user);
    void *user;
    int depth;
    const char *volume;
    const char *meta_name;
    const char *content_name;
    int carved;
};

static int is_hex32(const char *s)
{
    int i;

    if (!s)
        return 0;
    for (i = 0; i < 32; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
            return 0;
    }
    return 1;
}

static int leaf_carved(const char *leaf)
{
    size_t n;

    if (!leaf)
        return 0;
    if (strcmp(leaf, "carved") == 0)
        return 1;
    n = strlen(leaf);
    return n > 7 && strcmp(leaf + n - 7, "_carved") == 0;
}

/* Accept meta-p2, <md5>_meta_p2, and span_meta_p2. */
static int detect_pair(const char *name, char *volume, size_t vlen, char *meta, size_t mlen, char *content,
                       size_t clen, int *carved)
{
    const char *leaf = NULL;

    if (!name || !name[0])
        return 0;
    if (strncmp(name, "meta-", 5) == 0 && name[5]) {
        leaf = name + 5;
        if (snprintf(content, clen, "content-%s", leaf) >= (int)clen)
            return 0;
    } else if (is_hex32(name) && strncmp(name + 32, "_meta_", 6) == 0 && name[38]) {
        leaf = name + 38;
        if (snprintf(content, clen, "%.32s_content_%s", name, leaf) >= (int)clen)
            return 0;
    } else if (strncmp(name, "span_meta_", 10) == 0 && name[10]) {
        leaf = name + 10;
        if (snprintf(content, clen, "span_content_%s", leaf) >= (int)clen)
            return 0;
    } else {
        return 0;
    }
    if (snprintf(volume, vlen, "%s", leaf) >= (int)vlen)
        return 0;
    if (snprintf(meta, mlen, "%s", name) >= (int)mlen)
        return 0;
    *carved = leaf_carved(leaf);
    return 1;
}

int fv_export_pair(const char *export_root, const char *volume, char *meta, size_t mlen, char *content, size_t clen)
{
    struct name_list names;
    size_t i;
    int found = 0;

    if (!export_root || !volume || !meta || !content)
        return -1;
    if (list_dir(export_root, &names) != 0)
        return -1;
    for (i = 0; i < names.n; i++) {
        char v[256];
        char m[256];
        char c[256];
        int carved = 0;
        if (!detect_pair(names.v[i], v, sizeof v, m, sizeof m, c, sizeof c, &carved))
            continue;
        if (strcmp(v, volume) != 0)
            continue;
        if (snprintf(meta, mlen, "%s", m) >= (int)mlen || snprintf(content, clen, "%s", c) >= (int)clen) {
            name_free(&names);
            return -1;
        }
        found = 1;
        break;
    }
    name_free(&names);
    return found ? 0 : -1;
}

static int fill_common_paths(fv_record *rec, const struct walk *w, const char *rel)
{
    char meta[4096];
    char content[4096];
    char abs_content[4096];
    char source[4096];
    struct stat st;
    int n;

    if (rel[0])
        n = snprintf(meta, sizeof meta, "%s/%s", w->meta_name, rel);
    else
        n = snprintf(meta, sizeof meta, "%s", w->meta_name);
    if (n < 0 || (size_t)n >= sizeof meta)
        return -1;
    if (rel[0])
        n = snprintf(content, sizeof content, "%s/%s", w->content_name, rel);
    else
        n = snprintf(content, sizeof content, "%s", w->content_name);
    if (n < 0 || (size_t)n >= sizeof content)
        return -1;
    if (rel[0]) {
        if (snprintf(source, sizeof source, "/%s", rel) >= (int)sizeof source)
            return -1;
    } else {
        snprintf(source, sizeof source, "/");
    }
    rec->meta_path = fv_strdup(meta);
    rec->content_path = fv_strdup(content);
    rec->export_root = w->export_root;
    if (!rec->source_path)
        rec->source_path = fv_strdup(source);
    if (!rec->meta_path || !rec->content_path || !rec->source_path)
        return -1;
    if (join2(abs_content, sizeof abs_content, w->export_root, content) != 0)
        return -1;
    if (lstat(abs_content, &st) == 0 && S_ISREG(st.st_mode))
        rec->abs_content = fv_strdup(abs_content);
    return 0;
}

static int emit_record(struct walk *w, fv_record *rec)
{
    int rc;
    if (rec->abs_content)
        read_magic(rec);
    rc = w->cb(rec, w->user);
    rec_clear(rec);
    if (rc != 0) {
        set_err("module stopped the walk");
        return -1;
    }
    return 0;
}

static int walk_dir(struct walk *w, const char *rel);

static int handle_file(struct walk *w, const char *rel, const char *name)
{
    char full[4096];
    char *text = NULL;
    size_t len = 0;
    fv_json *json = NULL;
    fv_record rec;
    const fv_json *fs;
    const char *path_s = NULL;
    const char *name_s = NULL;
    const char *type_s = NULL;
    int rc = 0;

    memset(&rec, 0, sizeof rec);
    if (snprintf(full, sizeof full, "%s/%s%s%s", w->export_root, w->meta_name, rel[0] ? "/" : "", rel) >=
        (int)sizeof full) {
        set_err("path too long");
        return -1;
    }
    text = read_meta(full, &len);
    if (!text) {
        fprintf(stderr, "skip %s: unreadable metadata\n", full);
        return 0;
    }
    json = fv_json_parse(text, len);
    free(text);
    if (!json) {
        fprintf(stderr, "skip %s/%s: %s\n", w->meta_name, rel, fv_json_error());
        return 0;
    }
    rec.volume = NULL;
    if (take_str(json, "volume", &rec.volume) < 0 || take_str(json, "path", &path_s) < 0 ||
        take_str(json, "name", &name_s) < 0 || take_str(json, "type", &type_s) < 0 ||
        take_str(json, "mode", &rec.mode) < 0 || take_str(json, "permissions", &rec.permissions) < 0 ||
        take_str(json, "md5", &rec.md5) < 0 || take_str(json, "sha1", &rec.sha1) < 0 ||
        take_str(json, "link", &rec.link_target) < 0 || take_str(json, "error", &rec.error) < 0 ||
        take_str(json, "hash_skipped", &rec.hash_skipped) < 0 || take_str(json, "puid", &rec.puid) < 0 ||
        take_str(json, "format", &rec.format_name) < 0 || take_str(json, "how", &rec.carve_how) < 0 ||
        take_str(json, "pronom", &rec.pronom_version) < 0) {
        set_err("out of memory");
        rc = -1;
        goto done;
    }
    if (take_i64(json, "uid", &rec.uid, &rec.has_uid) < 0 || take_i64(json, "gid", &rec.gid, &rec.has_gid) < 0 ||
        take_i64(json, "size", &rec.size, &rec.has_size) < 0 ||
        take_i64(json, "nlink", &rec.nlink, &rec.has_nlink) < 0 ||
        take_i64(json, "inode", &rec.inode, &rec.has_inode) < 0 ||
        take_i64(json, "atime", &rec.atime, &rec.has_atime) < 0 ||
        take_i64(json, "mtime", &rec.mtime, &rec.has_mtime) < 0 ||
        take_i64(json, "ctime", &rec.ctime, &rec.has_ctime) < 0 ||
        take_i64(json, "offset", &rec.offset, &rec.has_offset) < 0 ||
        take_i64(json, "length", &rec.length, &rec.has_length) < 0) {
        fprintf(stderr, "skip %s/%s: unexpected number\n", w->meta_name, rel);
        goto done;
    }
    if (!rec.volume || !rec.volume[0]) {
        free((void *)rec.volume);
        rec.volume = fv_strdup(w->volume);
    }
    rec.source_path = path_s;
    path_s = NULL;
    rec.name = name_s ? name_s : fv_strdup(name);
    name_s = NULL;
    rec.carved = w->carved || rec.puid != NULL;
    if (type_s)
        rec.type = type_s;
    else if (rec.carved)
        rec.type = fv_strdup("file");
    type_s = NULL;
    if (!rec.volume || !rec.name || !rec.type) {
        fprintf(stderr, "skip %s/%s: metadata has no type\n", w->meta_name, rel);
        goto done;
    }
    fs = fv_json_object_get(json, "filesystem");
    if (fs && fv_json_is_object(fs)) {
        size_t raw_n = 0;
        const char *raw = fv_json_raw(fs, &raw_n);
        const fv_json *fst = fv_json_object_get(fs, "fstype");
        const char *fstype = fv_json_string(fst);
        if (raw && raw_n) {
            rec.filesystem_json = malloc(raw_n + 1);
            if (!rec.filesystem_json) {
                set_err("out of memory");
                rc = -1;
                goto done;
            }
            memcpy((char *)rec.filesystem_json, raw, raw_n);
            ((char *)rec.filesystem_json)[raw_n] = '\0';
        }
        if (fstype)
            rec.fstype = fv_strdup(fstype);
    }
    if (fill_common_paths(&rec, w, rel) != 0) {
        set_err("path too long");
        rc = -1;
        goto done;
    }
    rc = emit_record(w, &rec);
done:
    free((void *)path_s);
    free((void *)name_s);
    free((void *)type_s);
    fv_json_free(json);
    if (rc != 0)
        rec_clear(&rec);
    else if (rec.volume)
        rec_clear(&rec);
    return rc;
}

static int walk_dir(struct walk *w, const char *rel)
{
    char dirpath[4096];
    struct name_list names;
    size_t i;
    int rc = 0;

    if (w->depth > 40) {
        set_err("export tree is too deep");
        return -1;
    }
    if (snprintf(dirpath, sizeof dirpath, "%s/%s%s%s", w->export_root, w->meta_name, rel[0] ? "/" : "", rel) >=
        (int)sizeof dirpath) {
        set_err("path too long");
        return -1;
    }
    if (list_dir(dirpath, &names) != 0) {
        set_err("cannot read export directory");
        return -1;
    }
    for (i = 0; i < names.n; i++) {
        char child[4096];
        char full[4096];
        struct stat st;
        const char *name = names.v[i];

        if (rel[0]) {
            if (snprintf(child, sizeof child, "%s/%s", rel, name) >= (int)sizeof child) {
                set_err("path too long");
                rc = -1;
                break;
            }
        } else if (snprintf(child, sizeof child, "%s", name) >= (int)sizeof child) {
            set_err("path too long");
            rc = -1;
            break;
        }
        if (snprintf(full, sizeof full, "%s/%s", dirpath, name) >= (int)sizeof full) {
            set_err("path too long");
            rc = -1;
            break;
        }
        if (lstat(full, &st) != 0)
            continue;
        if (S_ISDIR(st.st_mode)) {
            fv_record rec;
            memset(&rec, 0, sizeof rec);
            rec.volume = fv_strdup(w->volume);
            rec.name = fv_strdup(name);
            rec.type = fv_strdup("directory");
            rec.carved = w->carved;
            if (!rec.volume || !rec.name || !rec.type || fill_common_paths(&rec, w, child) != 0) {
                rec_clear(&rec);
                set_err("out of memory");
                rc = -1;
                break;
            }
            if (emit_record(w, &rec) != 0) {
                rc = -1;
                break;
            }
            w->depth++;
            rc = walk_dir(w, child);
            w->depth--;
            if (rc != 0)
                break;
        } else if (S_ISREG(st.st_mode)) {
            rc = handle_file(w, child, name);
            if (rc != 0)
                break;
        }
    }
    name_free(&names);
    return rc;
}

int fv_walk(const char *export_root, int (*cb)(const fv_record *rec, void *user), void *user)
{
    struct name_list names;
    size_t i;
    int saw = 0;
    struct walk w;

    g_walk_err[0] = '\0';
    if (!export_root || !export_root[0] || !cb) {
        set_err("missing export directory");
        return -1;
    }
    if (list_dir(export_root, &names) != 0) {
        set_err("cannot open export directory");
        return -1;
    }
    memset(&w, 0, sizeof w);
    w.export_root = export_root;
    w.cb = cb;
    w.user = user;
    for (i = 0; i < names.n; i++) {
        char full[4096];
        struct stat st;
        const char *name = names.v[i];
        char volume[256];
        char meta_name[256];
        char content_name[256];
        int carved = 0;

        if (!detect_pair(name, volume, sizeof volume, meta_name, sizeof meta_name, content_name,
                         sizeof content_name, &carved))
            continue;
        if (snprintf(full, sizeof full, "%s/%s", export_root, name) >= (int)sizeof full) {
            name_free(&names);
            set_err("path too long");
            return -1;
        }
        if (lstat(full, &st) != 0 || !S_ISDIR(st.st_mode))
            continue;
        w.volume = volume;
        w.meta_name = meta_name;
        w.content_name = content_name;
        w.carved = carved;
        saw = 1;
        if (walk_dir(&w, "") != 0) {
            name_free(&names);
            return -1;
        }
    }
    name_free(&names);
    if (!saw) {
        set_err("not a FallbackMounter export (no meta directory)");
        return -1;
    }
    return 0;
}
