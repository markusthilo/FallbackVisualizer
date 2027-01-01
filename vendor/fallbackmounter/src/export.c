#include "internal.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <time.h>
#include <unistd.h>

static void consider_file(const char *path, int depth);
static void dig_tree(const char *dir, int depth);
static int worker_count(void);
static void say(const char *line);
static void note(const fm_mount_opts *opt, const char *line);
static int ewf_leaf(const char *name, const char **leaf);
static int export_pair(const char *stage, const char *dest, const char *name, char *content, size_t clen,
                       char *catalog, size_t catlen);
static int volumes_file(const char *stage, char *out, size_t outlen);
static int opened_content_dir(const char *parent, const char *name);
static int make_export_dir(const char *path);

struct name_list {
    char **v;
    int n;
    int cap;
};

struct link_slot {
    ino_t ino;
    char *path;
    int hashed;
    char md5[33];
    char sha1[41];
};

struct hash_note {
    int hashed;
    const char *md5;
    const char *sha1;
    const char *skip;
};

struct src_ops {
    void *ctx;
    int (*getattr)(void *ctx, const char *rel, struct stat *st);
    int (*readdir)(void *ctx, const char *rel, int (*cb)(void *, const char *), void *user);
    int (*readlink)(void *ctx, const char *rel, char *buf, size_t buflen);
    int (*open_file)(void *ctx, const char *rel, uint64_t *fh);
    int (*pread)(void *ctx, uint64_t fh, void *buf, size_t n, off_t off);
    void (*release)(void *ctx, uint64_t fh);
    void (*meta)(void *ctx, const char *rel, FILE *fp);
};

struct path_map {
    char *orig;
    char *stored;
};

struct id_map {
    char *dest;
    char *catalog;
};

struct ex {
    const char *volume;
    const char *fstype;
    char content[FM_PATH_MAX];
    char catalog[FM_PATH_MAX];
    char dest_root[FM_PATH_MAX];
    struct path_map *maps;
    int nmaps;
    int cmaps;
    struct link_slot *links;
    int nlinks;
    int clinks;
    unsigned char *buf;
    size_t buflen;
    uint64_t max_hash;
    int files;
    int directories;
    int links_n;
    int skipped;
    int nest_depth;
};

static int name_add(void *ctx, const char *name)
{
    struct name_list *ns = ctx;
    char *copy;
    char **nv;
    int cap;

    if (!name || !name[0] || strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
        return 0;
    if (strchr(name, '/') || strchr(name, '\\'))
        return 0;
    if (strlen(name) > 255)
        return 0;
    if (ns->n == ns->cap) {
        cap = ns->cap ? ns->cap * 2 : 32;
        nv = realloc(ns->v, (size_t)cap * sizeof *nv);
        if (!nv)
            return 1;
        ns->v = nv;
        ns->cap = cap;
    }
    copy = strdup(name);
    if (!copy)
        return 1;
    ns->v[ns->n++] = copy;
    return 0;
}

static void name_free(struct name_list *ns)
{
    int i;
    for (i = 0; i < ns->n; i++)
        free(ns->v[i]);
    free(ns->v);
}

static int join_under(const char *root, const char *rel, char *out, size_t outlen)
{
    int n;
    if (!rel || !rel[0])
        n = snprintf(out, outlen, "%s", root);
    else
        n = snprintf(out, outlen, "%s/%s", root, rel);
    return n > 0 && (size_t)n < outlen ? 0 : -1;
}

static int tgt_restricted;
static int tgt_nocase;
static long tgt_namemax = 255;
static __thread char nest_prefix[FM_PATH_MAX];
static char export_root[FM_PATH_MAX];
static struct id_map *ids;
static int nids;
static int cids;
static pthread_mutex_t id_mu = PTHREAD_MUTEX_INITIALIZER;

static int name_eq(const char *a, const char *b)
{
    return tgt_nocase ? strcasecmp(a, b) == 0 : strcmp(a, b) == 0;
}

static void probe_target(const char *dest)
{
    char probe[FM_PATH_MAX];
    struct stat st;
    long namemax;

    tgt_restricted = 0;
    tgt_nocase = 0;
    tgt_namemax = 255;
    namemax = pathconf(dest, _PC_NAME_MAX);
    if (namemax > 0 && namemax < tgt_namemax)
        tgt_namemax = namemax;
    if (snprintf(probe, sizeof probe, "%s/.fm-name-probe*", dest) < (int)sizeof probe) {
        int fd = open(probe, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (fd < 0)
            tgt_restricted = 1;
        else {
            close(fd);
            unlink(probe);
        }
    }
    if (snprintf(probe, sizeof probe, "%s/.fm-Case", dest) < (int)sizeof probe) {
        int fd = open(probe, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (fd >= 0) {
            char other[FM_PATH_MAX];
            close(fd);
            if (snprintf(other, sizeof other, "%s/.fm-case", dest) < (int)sizeof other &&
                lstat(other, &st) == 0)
                tgt_nocase = 1;
            unlink(probe);
        }
    }
}

static int reserved_dos(const char *name)
{
    char stem[16];
    size_t n = 0;
    size_t i;

    for (i = 0; name[i] && name[i] != '.' && n + 1 < sizeof stem; i++)
        stem[n++] = (char)toupper((unsigned char)name[i]);
    stem[n] = '\0';
    if (strcmp(stem, "CON") == 0 || strcmp(stem, "PRN") == 0 || strcmp(stem, "AUX") == 0 ||
        strcmp(stem, "NUL") == 0)
        return 1;
    if (n == 4 && (strncmp(stem, "COM", 3) == 0 || strncmp(stem, "LPT", 3) == 0) && stem[3] >= '1' &&
        stem[3] <= '9')
        return 1;
    return 0;
}

static void fit_name(const char *in, char *out, size_t outlen)
{
    size_t j = 0;
    size_t i;
    size_t limit = outlen > 1 ? outlen - 1 : 0;

    if ((long)limit > tgt_namemax)
        limit = (size_t)tgt_namemax;
    if (!in)
        in = "";
    for (i = 0; in[i] && j < limit; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c < 0x20 || c == '/' || c == '\\' ||
            (tgt_restricted && (c == '<' || c == '>' || c == ':' || c == '"' || c == '|' || c == '?' ||
                                c == '*')))
            out[j++] = '_';
        else
            out[j++] = (char)c;
    }
    if (tgt_restricted) {
        while (j > 0 && (out[j - 1] == ' ' || out[j - 1] == '.'))
            j--;
    }
    out[j] = '\0';
    if (!out[0] || strcmp(out, ".") == 0 || strcmp(out, "..") == 0)
        snprintf(out, outlen, "_");
    if (tgt_restricted && reserved_dos(out)) {
        size_t n = strlen(out);
        if (n + 1 < outlen && n < limit)
            out[n] = '_', out[n + 1] = '\0';
        else if (n > 0)
            out[n - 1] = '_';
    }
}

static int map_put(struct path_map **maps, int *n, int *cap, const char *orig, const char *stored)
{
    struct path_map *nv;
    char *o;
    char *s;

    if (*n == *cap) {
        int next = *cap ? *cap * 2 : 32;
        nv = realloc(*maps, (size_t)next * sizeof *nv);
        if (!nv)
            return -1;
        *maps = nv;
        *cap = next;
    }
    o = strdup(orig ? orig : "");
    s = strdup(stored ? stored : "");
    if (!o || !s) {
        free(o);
        free(s);
        return -1;
    }
    (*maps)[*n].orig = o;
    (*maps)[*n].stored = s;
    (*n)++;
    return 0;
}

static const char *map_get(const struct path_map *maps, int n, const char *orig)
{
    int i;
    if (!orig)
        orig = "";
    for (i = 0; i < n; i++) {
        if (strcmp(maps[i].orig, orig) == 0)
            return maps[i].stored;
    }
    return NULL;
}

static void free_maps(struct ex *ex)
{
    int i;
    for (i = 0; i < ex->nmaps; i++) {
        free(ex->maps[i].orig);
        free(ex->maps[i].stored);
    }
    free(ex->maps);
    ex->maps = NULL;
    ex->nmaps = 0;
    ex->cmaps = 0;
}

static void remember_id(const char *dest, const char *catalog)
{
    struct id_map *nv;
    char *d;
    char *c;

    if (!dest || !catalog)
        return;
    pthread_mutex_lock(&id_mu);
    if (nids == cids) {
        int next = cids ? cids * 2 : 64;
        nv = realloc(ids, (size_t)next * sizeof *nv);
        if (!nv) {
            pthread_mutex_unlock(&id_mu);
            return;
        }
        ids = nv;
        cids = next;
    }
    d = strdup(dest);
    c = strdup(catalog);
    if (d && c) {
        ids[nids].dest = d;
        ids[nids].catalog = c;
        nids++;
    } else {
        free(d);
        free(c);
    }
    pthread_mutex_unlock(&id_mu);
}

static int catalog_of_dest(const char *dest, char *out, size_t outlen)
{
    int i;
    int found = -1;

    pthread_mutex_lock(&id_mu);
    for (i = 0; i < nids; i++) {
        if (strcmp(ids[i].dest, dest) == 0) {
            found = i;
            break;
        }
    }
    if (found < 0) {
        pthread_mutex_unlock(&id_mu);
        return -1;
    }
    if (snprintf(out, outlen, "%s", ids[found].catalog) >= (int)outlen) {
        pthread_mutex_unlock(&id_mu);
        return -1;
    }
    pthread_mutex_unlock(&id_mu);
    return 0;
}

static void free_ids(void)
{
    int i;
    pthread_mutex_lock(&id_mu);
    for (i = 0; i < nids; i++) {
        free(ids[i].dest);
        free(ids[i].catalog);
    }
    free(ids);
    ids = NULL;
    nids = 0;
    cids = 0;
    pthread_mutex_unlock(&id_mu);
}

static int parent_rel(const char *rel, char *out, size_t outlen)
{
    const char *slash;
    size_t n;

    if (!rel || !rel[0]) {
        out[0] = '\0';
        return 0;
    }
    slash = strrchr(rel, '/');
    if (!slash) {
        out[0] = '\0';
        return 0;
    }
    n = (size_t)(slash - rel);
    if (n + 1 > outlen)
        return -1;
    memcpy(out, rel, n);
    out[n] = '\0';
    return 0;
}

static int stored_parent(struct ex *ex, const char *rel, char *out, size_t outlen)
{
    char parent[FM_PATH_MAX];
    const char *stored;

    if (parent_rel(rel, parent, sizeof parent) != 0)
        return -1;
    if (!parent[0])
        return snprintf(out, outlen, "%s", ex->content) < (int)outlen ? 0 : -1;
    stored = map_get(ex->maps, ex->nmaps, parent);
    if (!stored)
        return -1;
    return join_under(ex->content, stored, out, outlen);
}

static int name_taken(const char *dir, const char *name)
{
    DIR *d;
    struct dirent *de;

    d = opendir(dir);
    if (!d)
        return 0;
    while ((de = readdir(d)) != NULL) {
        if (name_eq(de->d_name, name)) {
            closedir(d);
            return 1;
        }
    }
    closedir(d);
    return 0;
}

static int claim_stored(struct ex *ex, const char *rel, const char *name, char *dest, size_t destlen)
{
    char parent[FM_PATH_MAX];
    char fitted[FM_NAME_MAX];
    char candidate[FM_NAME_MAX];
    char stored_rel[FM_PATH_MAX];
    const char *pstored;
    char prel[FM_PATH_MAX];
    int n;

    if (stored_parent(ex, rel, parent, sizeof parent) != 0)
        return -1;
    fit_name(name, fitted, sizeof fitted);
    snprintf(candidate, sizeof candidate, "%s", fitted);
    for (n = 2; name_taken(parent, candidate); n++) {
        if (snprintf(candidate, sizeof candidate, "%s~%d", fitted, n) >= (int)sizeof candidate)
            return -1;
        if ((long)strlen(candidate) > tgt_namemax) {
            size_t cut = strlen(fitted);
            while (cut > 1 && (long)(cut + 8) > tgt_namemax)
                cut--;
            fitted[cut] = '\0';
            snprintf(candidate, sizeof candidate, "%s~%d", fitted, n);
        }
        if (n > 100000)
            return -1;
    }
    if (snprintf(dest, destlen, "%s/%s", parent, candidate) >= (int)destlen)
        return -1;
    if (parent_rel(rel, prel, sizeof prel) != 0)
        return -1;
    pstored = prel[0] ? map_get(ex->maps, ex->nmaps, prel) : "";
    if (prel[0] && !pstored)
        return -1;
    if (!pstored[0])
        snprintf(stored_rel, sizeof stored_rel, "%s", candidate);
    else if (snprintf(stored_rel, sizeof stored_rel, "%s/%s", pstored, candidate) >= (int)sizeof stored_rel)
        return -1;
    if (map_put(&ex->maps, &ex->nmaps, &ex->cmaps, rel, stored_rel) != 0)
        return -1;
    return 0;
}

static int dest_of(struct ex *ex, const char *rel, char *out, size_t outlen)
{
    const char *stored;

    if (!rel || !rel[0])
        return snprintf(out, outlen, "%s", ex->content) < (int)outlen ? 0 : -1;
    stored = map_get(ex->maps, ex->nmaps, rel);
    if (!stored)
        return -1;
    return join_under(ex->content, stored, out, outlen);
}

static int catalog_join(const char *base, const char *rel, char *out, size_t outlen)
{
    int n;

    if (!rel || !rel[0])
        n = snprintf(out, outlen, "%s", base ? base : "");
    else
        n = snprintf(out, outlen, "%s/%s", base ? base : "", rel);
    return n > 0 && (size_t)n < outlen ? 0 : -1;
}

static int exported_of(struct ex *ex, const char *rel, char *out, size_t outlen)
{
    char full[FM_PATH_MAX];
    size_t n;

    if (dest_of(ex, rel, full, sizeof full) != 0)
        return -1;
    n = strlen(export_root[0] ? export_root : ex->dest_root);
    if (n && strncmp(full, export_root[0] ? export_root : ex->dest_root, n) == 0 &&
        (full[n] == '/' || full[n] == '\0')) {
        const char *rest = full[n] == '/' ? full + n + 1 : full + n;
        return snprintf(out, outlen, "%s", rest) < (int)outlen ? 0 : -1;
    }
    return snprintf(out, outlen, "%s", full) < (int)outlen ? 0 : -1;
}

static int child_rel(const char *rel, const char *name, char *out, size_t outlen)
{
    int n;
    if (rel && rel[0])
        n = snprintf(out, outlen, "%s/%s", rel, name);
    else
        n = snprintf(out, outlen, "%s", name);
    return n > 0 && (size_t)n < outlen ? 0 : -1;
}

static const char *kind_name(mode_t mode)
{
    if (S_ISREG(mode))
        return "file";
    if (S_ISDIR(mode))
        return "directory";
    if (S_ISLNK(mode))
        return "link";
    if (S_ISFIFO(mode))
        return "fifo";
    if (S_ISSOCK(mode))
        return "socket";
    if (S_ISCHR(mode))
        return "char";
    if (S_ISBLK(mode))
        return "block";
    return "other";
}

static void stamp_of(const struct stat *st, struct timespec ts[2])
{
    ts[0] = st->st_atim;
    ts[1] = st->st_mtim;
}

static void own_path(const char *path, int directory, int symlink_node)
{
    uid_t uid;
    gid_t gid;
    fm_invoking_user(&uid, &gid);
    lchown(path, uid, gid);
    if (!symlink_node)
        chmod(path, directory ? 0755 : 0644);
}

static int make_export_dir(const char *path)
{
    mode_t old;
    int rc;
    int err;

    old = umask(0);
    rc = mkdir(path, 0755);
    err = errno;
    umask(old);
    if (rc != 0) {
        struct stat st;
        if (err != EEXIST || lstat(path, &st) != 0 || !S_ISDIR(st.st_mode)) {
            errno = err;
            return -1;
        }
    }
    own_path(path, 1, 0);
    return 0;
}

static void settle_node(const char *path, const struct stat *st, int symlink_node)
{
    struct timespec ts[2];
    stamp_of(st, ts);
    if (!symlink_node) {
        if (chmod(path, st->st_mode & 07777) != 0)
            chmod(path, S_ISDIR(st->st_mode) ? 0755 : 0644);
        else if (S_ISDIR(st->st_mode))
            chmod(path, (st->st_mode & 07777) | 0700);
    }
    lchown(path, st->st_uid, st->st_gid);
    utimensat(AT_FDCWD, path, ts, AT_SYMLINK_NOFOLLOW);
}

static void settle_fd(int fd, const struct stat *st)
{
    struct timespec ts[2];
    stamp_of(st, ts);
    if (fchmod(fd, st->st_mode & 07777) != 0)
        fchmod(fd, 0644);
    fchown(fd, st->st_uid, st->st_gid);
    futimens(fd, ts);
}

static int write_meta(struct ex *ex, struct src_ops *src, const char *rel, const char *name, const struct stat *st,
                      const char *link, const char *error, const struct hash_note *hash)
{
    struct fm_catalog_row row;
    char path[FM_PATH_MAX];
    char exported[FM_PATH_MAX];
    char dest[FM_PATH_MAX];
    char *meta = NULL;
    size_t metalen = 0;
    FILE *fp;
    const char *leaf = name;

    if (!st)
        return -1;
    if (catalog_join(ex->catalog, rel, path, sizeof path) != 0)
        return -1;
    if (exported_of(ex, rel, exported, sizeof exported) != 0)
        snprintf(exported, sizeof exported, "%s", path);
    if (dest_of(ex, rel, dest, sizeof dest) == 0)
        remember_id(dest, path);
    if (!leaf || !leaf[0]) {
        const char *slash = strrchr(path, '/');
        leaf = slash ? slash + 1 : path;
    }
    fp = open_memstream(&meta, &metalen);
    if (fp) {
        if (src && src->meta)
            src->meta(src->ctx, rel ? rel : "", fp);
        else
            fprintf(fp, "{\"fstype\":\"%s\"}", ex->fstype ? ex->fstype : "");
        fclose(fp);
    }
    memset(&row, 0, sizeof row);
    row.path = path;
    row.exported = exported;
    row.volume = ex->volume;
    row.filesystem = ex->fstype;
    row.name = leaf;
    row.type = kind_name(st->st_mode);
    row.have_stat = 1;
    row.mode = (unsigned)st->st_mode & 0777777u;
    row.permissions = (unsigned)st->st_mode & 07777u;
    row.uid = (unsigned long long)st->st_uid;
    row.gid = (unsigned long long)st->st_gid;
    row.size = (unsigned long long)st->st_size;
    row.nlink = (unsigned long long)st->st_nlink;
    row.inode = (unsigned long long)st->st_ino;
    row.rdev = (unsigned long long)st->st_rdev;
    row.blocks = (unsigned long long)st->st_blocks;
    row.blksize = (unsigned long long)st->st_blksize;
    row.atime = (long long)st->st_atim.tv_sec;
    row.atime_nsec = st->st_atim.tv_nsec;
    row.mtime = (long long)st->st_mtim.tv_sec;
    row.mtime_nsec = st->st_mtim.tv_nsec;
    row.ctime = (long long)st->st_ctim.tv_sec;
    row.ctime_nsec = st->st_ctim.tv_nsec;
    row.have_hash_limit = 1;
    row.hash_limit = ex->max_hash;
    if (hash && hash->hashed && hash->md5 && hash->sha1) {
        row.md5 = hash->md5;
        row.sha1 = hash->sha1;
    } else if (hash && hash->skip && hash->skip[0]) {
        row.hash_skipped = hash->skip;
    }
    row.link = link;
    row.error = error;
    row.fs_meta = meta;
    fm_catalog_put(&row);
    free(meta);
    return 0;
}

static struct link_slot *seen_link(struct ex *ex, ino_t ino)
{
    int i;
    if (!ino)
        return NULL;
    for (i = 0; i < ex->nlinks; i++) {
        if (ex->links[i].ino == ino)
            return &ex->links[i];
    }
    return NULL;
}

static int remember_file(struct ex *ex, ino_t ino, const char *path, int hashed, const char *md5, const char *sha1)
{
    struct link_slot *nv;
    struct link_slot *slot;
    char *copy;
    if (!ino)
        return 0;
    if (ex->nlinks == ex->clinks) {
        int cap = ex->clinks ? ex->clinks * 2 : 16;
        nv = realloc(ex->links, (size_t)cap * sizeof *nv);
        if (!nv)
            return -1;
        ex->links = nv;
        ex->clinks = cap;
    }
    copy = strdup(path);
    if (!copy)
        return -1;
    slot = &ex->links[ex->nlinks];
    memset(slot, 0, sizeof *slot);
    slot->ino = ino;
    slot->path = copy;
    slot->hashed = hashed;
    if (hashed && md5 && sha1) {
        snprintf(slot->md5, sizeof slot->md5, "%s", md5);
        snprintf(slot->sha1, sizeof slot->sha1, "%s", sha1);
    }
    ex->nlinks++;
    return 0;
}

static void free_links(struct ex *ex)
{
    int i;
    for (i = 0; i < ex->nlinks; i++)
        free(ex->links[i].path);
    free(ex->links);
    ex->links = NULL;
    ex->nlinks = 0;
    ex->clinks = 0;
}

static int copy_bytes(struct ex *ex, struct src_ops *src, const char *rel, const struct stat *st, const char *dest,
                       int *hashed, char md5[33], char sha1[41])
{
    uint64_t fh = 0;
    int fd;
    off_t off = 0;
    int rc = 0;
    fm_hash hash;
    int do_hash = (uint64_t)st->st_size <= ex->max_hash;
    *hashed = 0;
    md5[0] = '\0';
    sha1[0] = '\0';
    if (do_hash)
        fm_hash_init(&hash);
    rc = src->open_file(src->ctx, rel, &fh);
    if (rc != 0)
        return rc;
    fd = open(dest, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) {
        src->release(src->ctx, fh);
        return -errno;
    }
    while ((uint64_t)off < (uint64_t)st->st_size) {
        size_t want = ex->buflen;
        int n;
        int put = 0;
        if ((uint64_t)st->st_size - (uint64_t)off < want)
            want = (size_t)(st->st_size - off);
        n = src->pread(src->ctx, fh, ex->buf, want, off);
        if (n < 0) {
            rc = n;
            break;
        }
        if (n == 0) {
            rc = -EIO;
            break;
        }
        if (do_hash)
            fm_hash_update(&hash, ex->buf, (size_t)n);
        while (put < n) {
            ssize_t w = write(fd, ex->buf + put, (size_t)(n - put));
            if (w < 0) {
                if (errno == EINTR)
                    continue;
                rc = -errno;
                break;
            }
            if (w == 0) {
                rc = -EIO;
                break;
            }
            put += (int)w;
        }
        if (rc != 0)
            break;
        off += n;
    }
    src->release(src->ctx, fh);
    if (rc == 0) {
        settle_fd(fd, st);
        if (do_hash) {
            fm_hash_hex(&hash, md5, sha1);
            *hashed = 1;
        }
    }
    close(fd);
    if (rc != 0)
        unlink(dest);
    return rc;
}

static int export_node(struct ex *ex, struct src_ops *src, const char *rel, const char *name, int depth);

static int export_dir(struct ex *ex, struct src_ops *src, const char *rel, const struct stat *st, int depth)
{
    struct name_list ns;
    char content[FM_PATH_MAX];
    int i;
    int rc = 0;

    memset(&ns, 0, sizeof ns);
    if (rel[0]) {
        const char *leaf = strrchr(rel, '/');
        leaf = leaf ? leaf + 1 : rel;
        if (claim_stored(ex, rel, leaf, content, sizeof content) != 0)
            return -1;
        if (make_export_dir(content) != 0)
            return -1;
    } else if (snprintf(content, sizeof content, "%s", ex->content) >= (int)sizeof content) {
        return -1;
    }
    if (src->readdir(src->ctx, rel, name_add, &ns) != 0)
        rc = -1;
    for (i = 0; rc == 0 && i < ns.n; i++) {
        char child[FM_PATH_MAX];
        if (child_rel(rel, ns.v[i], child, sizeof child) != 0) {
            ex->skipped++;
            continue;
        }
        if (export_node(ex, src, child, ns.v[i], depth + 1) != 0)
            ex->skipped++;
    }
    name_free(&ns);
    settle_node(content, st, 0);
    write_meta(ex, src, rel, rel[0] ? strrchr(rel, '/') ? strrchr(rel, '/') + 1 : rel : ex->volume, st, NULL, NULL,
               NULL);
    ex->directories++;
    return rc;
}

static void hash_bytes(const void *data, size_t n, uint64_t limit, struct hash_note *hn, char md5[33], char sha1[41])
{
    fm_hash hash;
    memset(hn, 0, sizeof *hn);
    if ((uint64_t)n > limit) {
        hn->skip = "larger than the hash limit";
        return;
    }
    fm_hash_init(&hash);
    if (n)
        fm_hash_update(&hash, data, n);
    fm_hash_hex(&hash, md5, sha1);
    hn->hashed = 1;
    hn->md5 = md5;
    hn->sha1 = sha1;
}

static int export_node(struct ex *ex, struct src_ops *src, const char *rel, const char *name, int depth)
{
    struct stat st;
    struct hash_note hn;
    struct link_slot *prev;
    char dest[FM_PATH_MAX];
    char target[FM_PATH_MAX];
    char md5[33];
    char sha1[41];
    int hashed = 0;
    int rc;

    if (depth > 128) {
        ex->skipped++;
        return 0;
    }
    memset(&st, 0, sizeof st);
    memset(&hn, 0, sizeof hn);
    rc = src->getattr(src->ctx, rel, &st);
    if (rc != 0) {
        ex->skipped++;
        return 0;
    }
    if (S_ISDIR(st.st_mode))
        return export_dir(ex, src, rel, &st, depth);
    if (claim_stored(ex, rel, name, dest, sizeof dest) != 0) {
        ex->skipped++;
        return 0;
    }
    target[0] = '\0';
    md5[0] = '\0';
    sha1[0] = '\0';
    if (S_ISLNK(st.st_mode)) {
        if (src->readlink(src->ctx, rel, target, sizeof target) != 0) {
            hn.skip = "no file contents";
            write_meta(ex, src, rel, name, &st, NULL, "cannot read link", &hn);
            ex->skipped++;
            return 0;
        }
        hash_bytes(target, strlen(target), ex->max_hash, &hn, md5, sha1);
        if (symlink(target, dest) != 0) {
            int fd = open(dest, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
            if (fd < 0) {
                write_meta(ex, src, rel, name, &st, target, "cannot create symlink", &hn);
                ex->skipped++;
                return 0;
            }
            if (write(fd, target, strlen(target)) < 0) {
                close(fd);
                unlink(dest);
                write_meta(ex, src, rel, name, &st, target, "cannot create symlink", &hn);
                ex->skipped++;
                return 0;
            }
            settle_fd(fd, &st);
            close(fd);
            write_meta(ex, src, rel, name, &st, target, "symlink stored as a file", &hn);
            ex->links_n++;
            return 0;
        }
        settle_node(dest, &st, 1);
        write_meta(ex, src, rel, name, &st, target, NULL, &hn);
        ex->links_n++;
        return 0;
    }
    if (S_ISREG(st.st_mode)) {
        prev = st.st_nlink > 1 ? seen_link(ex, st.st_ino) : NULL;
        if (prev) {
            if (link(prev->path, dest) != 0) {
                rc = copy_bytes(ex, src, rel, &st, dest, &hashed, md5, sha1);
                if (rc != 0) {
                    hn.skip = (uint64_t)st.st_size > ex->max_hash ? "larger than the hash limit" : "no file contents";
                    write_meta(ex, src, rel, name, &st, NULL, "cannot create hard link", &hn);
                    ex->skipped++;
                    return 0;
                }
                if (hashed) {
                    hn.hashed = 1;
                    hn.md5 = md5;
                    hn.sha1 = sha1;
                } else {
                    hn.skip = "larger than the hash limit";
                }
                write_meta(ex, src, rel, name, &st, NULL, "hard link stored as a copy", &hn);
                ex->files++;
                return 0;
            }
            if (prev->hashed) {
                hn.hashed = 1;
                hn.md5 = prev->md5;
                hn.sha1 = prev->sha1;
            } else {
                hn.skip = (uint64_t)st.st_size > ex->max_hash ? "larger than the hash limit" : "no file contents";
            }
            write_meta(ex, src, rel, name, &st, NULL, NULL, &hn);
            ex->links_n++;
            return 0;
        }
        rc = copy_bytes(ex, src, rel, &st, dest, &hashed, md5, sha1);
        if (rc != 0) {
            hn.skip = (uint64_t)st.st_size > ex->max_hash ? "larger than the hash limit" : "no file contents";
            write_meta(ex, src, rel, name, &st, NULL, "cannot copy file", &hn);
            ex->skipped++;
            return 0;
        }
        if (hashed) {
            hn.hashed = 1;
            hn.md5 = md5;
            hn.sha1 = sha1;
        } else {
            hn.skip = "larger than the hash limit";
        }
        if (st.st_nlink > 1)
            remember_file(ex, st.st_ino, dest, hashed, md5, sha1);
        write_meta(ex, src, rel, name, &st, NULL, NULL, &hn);
        ex->files++;
        return 0;
    }
    if (S_ISFIFO(st.st_mode) || S_ISCHR(st.st_mode) || S_ISBLK(st.st_mode)) {
        hn.skip = "no file contents";
        if (mknod(dest, st.st_mode, st.st_rdev) != 0) {
            write_meta(ex, src, rel, name, &st, NULL, "cannot create special file", &hn);
            ex->skipped++;
            return 0;
        }
        settle_node(dest, &st, 0);
        write_meta(ex, src, rel, name, &st, NULL, NULL, &hn);
        ex->files++;
        return 0;
    }
    hn.skip = "no file contents";
    write_meta(ex, src, rel, name, &st, NULL, "not copied", &hn);
    ex->skipped++;
    return 0;
}

static int vol_getattr(void *ctx, const char *rel, struct stat *st)
{
    return fm_volfs_getattr(ctx, rel, st);
}

static int vol_readdir(void *ctx, const char *rel, int (*cb)(void *, const char *), void *user)
{
    return fm_volfs_readdir(ctx, rel, cb, user);
}

static int vol_readlink(void *ctx, const char *rel, char *buf, size_t buflen)
{
    return fm_volfs_readlink(ctx, rel, buf, buflen);
}

static int vol_open(void *ctx, const char *rel, uint64_t *fh)
{
    return fm_volfs_open_file(ctx, rel, fh);
}

static int vol_pread(void *ctx, uint64_t fh, void *buf, size_t n, off_t off)
{
    return fm_volfs_pread(ctx, fh, buf, n, off);
}

static void vol_release(void *ctx, uint64_t fh)
{
    fm_volfs_release(ctx, fh);
}

static void vol_meta(void *ctx, const char *rel, FILE *fp)
{
    fm_volfs_meta(ctx, rel, fp);
}

struct dir_src {
    char root[FM_PATH_MAX];
};

static int dir_full(struct dir_src *d, const char *rel, char *out, size_t outlen)
{
    return join_under(d->root, rel, out, outlen);
}

static int dir_getattr(void *ctx, const char *rel, struct stat *st)
{
    char full[FM_PATH_MAX];
    if (dir_full(ctx, rel, full, sizeof full) != 0)
        return -ENAMETOOLONG;
    if (lstat(full, st) != 0)
        return -errno;
    return 0;
}

static int dir_readdir(void *ctx, const char *rel, int (*cb)(void *, const char *), void *user)
{
    char full[FM_PATH_MAX];
    DIR *d;
    struct dirent *de;
    if (dir_full(ctx, rel, full, sizeof full) != 0)
        return -ENAMETOOLONG;
    d = opendir(full);
    if (!d)
        return -errno;
    while ((de = readdir(d)) != NULL) {
        if (cb(user, de->d_name) != 0)
            break;
    }
    closedir(d);
    return 0;
}

static int dir_readlink(void *ctx, const char *rel, char *buf, size_t buflen)
{
    char full[FM_PATH_MAX];
    ssize_t n;
    if (buflen == 0)
        return -EINVAL;
    if (dir_full(ctx, rel, full, sizeof full) != 0)
        return -ENAMETOOLONG;
    n = readlink(full, buf, buflen - 1);
    if (n < 0)
        return -errno;
    buf[n] = '\0';
    return 0;
}

static int dir_open(void *ctx, const char *rel, uint64_t *fh)
{
    char full[FM_PATH_MAX];
    int fd;
    if (dir_full(ctx, rel, full, sizeof full) != 0)
        return -ENAMETOOLONG;
    fd = open(full, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    *fh = (uint64_t)fd + 1;
    return 0;
}

static int dir_pread(void *ctx, uint64_t fh, void *buf, size_t n, off_t off)
{
    ssize_t got;
    (void)ctx;
    if (fh == 0)
        return -EBADF;
    got = pread((int)fh - 1, buf, n, off);
    if (got < 0)
        return -errno;
    return (int)got;
}

static void dir_release(void *ctx, uint64_t fh)
{
    (void)ctx;
    if (fh > 0)
        close((int)fh - 1);
}

static int export_tree(struct ex *ex, struct src_ops *src)
{
    char parent[FM_PATH_MAX];
    char *slash;

    snprintf(parent, sizeof parent, "%s", ex->content);
    slash = strrchr(parent, '/');
    if (slash && slash != parent) {
        *slash = '\0';
        if (fm_mkdir_p(parent, 0755) != 0)
            return -1;
    }
    if (make_export_dir(ex->content) != 0)
        return -1;
    map_put(&ex->maps, &ex->nmaps, &ex->cmaps, "", "");
    return export_node(ex, src, "", ex->volume, 0);
}

static int export_fs(struct ex *ex, const char *fstype, const char *spec, char *err, size_t errlen)
{
    fm_volfs *fs = NULL;
    struct src_ops ops;
    int rc;
    if (fm_volfs_open(fstype, spec, &fs, err, errlen) != 0)
        return -1;
    memset(&ops, 0, sizeof ops);
    ops.ctx = fs;
    ops.getattr = vol_getattr;
    ops.readdir = vol_readdir;
    ops.readlink = vol_readlink;
    ops.open_file = vol_open;
    ops.pread = vol_pread;
    ops.release = vol_release;
    ops.meta = vol_meta;
    rc = export_tree(ex, &ops);
    fm_volfs_close(fs);
    return rc;
}

static int export_dirsrc(struct ex *ex, const char *root)
{
    struct dir_src src;
    struct src_ops ops;
    snprintf(src.root, sizeof src.root, "%s", root);
    memset(&ops, 0, sizeof ops);
    ops.ctx = &src;
    ops.getattr = dir_getattr;
    ops.readdir = dir_readdir;
    ops.readlink = dir_readlink;
    ops.open_file = dir_open;
    ops.pread = dir_pread;
    ops.release = dir_release;
    return export_tree(ex, &ops);
}

static int session_dir(const char *stage, char *out, size_t outlen)
{
    fm_session_info info[64];
    char resolved[FM_PATH_MAX];
    const char *needle = stage;
    int n;
    int i;
    if (fm_realpath(stage, resolved, sizeof resolved) == 0)
        needle = resolved;
    n = fm_sessions(info, 64);
    for (i = 0; i < n; i++) {
        int wr;
        if (strcmp(info[i].mountpoint, needle) != 0)
            continue;
        wr = snprintf(out, outlen, "%s/%s", fm_state_root(), info[i].id);
        return wr > 0 && (size_t)wr < outlen ? 0 : -1;
    }
    return -1;
}

static int volumes_file(const char *stage, char *out, size_t outlen)
{
    char dir[FM_PATH_MAX];
    int wr;
    if (session_dir(stage, dir, sizeof dir) != 0)
        return -1;
    wr = snprintf(out, outlen, "%s/volumes", dir);
    return wr > 0 && (size_t)wr < outlen ? 0 : -1;
}

static int stem_of_md5(const char *stage, const char *md5, char *out, size_t outlen)
{
    char dir[FM_PATH_MAX];
    char path[FM_PATH_MAX];
    FILE *f;
    char line[FM_PATH_MAX + 80];

    if (session_dir(stage, dir, sizeof dir) != 0)
        return -1;
    if (snprintf(path, sizeof path, "%s/stems", dir) >= (int)sizeof path)
        return -1;
    f = fopen(path, "r");
    if (!f)
        return -1;
    while (fgets(line, sizeof line, f)) {
        char *tab = strchr(line, '\t');
        if (!tab)
            continue;
        *tab = '\0';
        if (md5 && md5[0] && strcmp(line, md5) != 0 && strcmp(line, "-") != 0)
            continue;
        tab++;
        tab[strcspn(tab, "\n")] = '\0';
        snprintf(out, outlen, "%s", tab[0] ? tab : "image");
        fclose(f);
        return 0;
    }
    fclose(f);
    return -1;
}

/* Hand the finished tree to the user who launched the program. Directories stay
 * writable by that user so the tree can be entered and removed. Files stay
 * non-executable. Symlinks are not followed. Source timestamps are kept. */
static void grant_tree(const char *path)
{
    struct stat st;
    struct timespec ts[2];
    DIR *d;
    struct dirent *de;

    if (!path || !path[0] || lstat(path, &st) != 0)
        return;
    ts[0] = st.st_atim;
    ts[1] = st.st_mtim;
    {
        uid_t uid;
        gid_t gid;
        fm_invoking_user(&uid, &gid);
        if (st.st_uid != uid) {
            mode_t mode = st.st_mode & 07777;
            if (S_ISDIR(st.st_mode))
                mode |= 0005;
            else if (!S_ISLNK(st.st_mode))
                mode |= 0004;
            if (!S_ISLNK(st.st_mode) && mode != (st.st_mode & 07777))
                chmod(path, mode);
        }
    }
    utimensat(AT_FDCWD, path, ts, S_ISLNK(st.st_mode) ? AT_SYMLINK_NOFOLLOW : 0);
    if (!S_ISDIR(st.st_mode) || S_ISLNK(st.st_mode))
        return;
    d = opendir(path);
    if (!d)
        return;
    while ((de = readdir(d)) != NULL) {
        char child[FM_PATH_MAX];
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        if (snprintf(child, sizeof child, "%s/%s", path, de->d_name) >= (int)sizeof child)
            continue;
        grant_tree(child);
    }
    closedir(d);
}

static int hash_file(const char *path, uint64_t limit, int *hashed, char md5[33], char sha1[41], const char **skip)
{
    struct stat st;
    unsigned char *buf;
    fm_hash hash;
    int fd;
    uint64_t got = 0;
    const size_t buflen = 1024 * 1024;

    *hashed = 0;
    md5[0] = '\0';
    sha1[0] = '\0';
    *skip = NULL;
    if (lstat(path, &st) != 0)
        return -1;
    if (S_ISLNK(st.st_mode))
        return -1;
    if ((uint64_t)st.st_size > limit) {
        *skip = "larger than the hash limit";
        return 0;
    }
    fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return -1;
    posix_fadvise(fd, 0, 0, POSIX_FADV_SEQUENTIAL);
    buf = malloc(buflen);
    if (!buf) {
        close(fd);
        return -1;
    }
    fm_hash_init(&hash);
    for (;;) {
        ssize_t n = read(fd, buf, buflen);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            free(buf);
            close(fd);
            return -1;
        }
        if (n == 0)
            break;
        fm_hash_update(&hash, buf, (size_t)n);
        got += (uint64_t)n;
    }
    free(buf);
    close(fd);
    if (got != (uint64_t)st.st_size) {
        errno = EIO;
        return -1;
    }
    fm_hash_hex(&hash, md5, sha1);
    *hashed = 1;
    return 0;
}

struct carved_row {
    char *name;
    char *how;
    char *puid;
    char *format;
    uint64_t offset;
    uint64_t length;
    int hashed;
    int rc;
    int errn;
    char md5[33];
    char sha1[41];
    const char *skip;
};

struct carve_pool {
    struct carved_row *rows;
    int n;
    int next;
    int failed;
    const char *content;
    uint64_t max_hash;
    pthread_mutex_t mu;
};

static void hash_carved_rows(struct carve_pool *pool)
{
    for (;;) {
        char src[FM_PATH_MAX];
        int i;
        pthread_mutex_lock(&pool->mu);
        if (pool->failed || pool->next >= pool->n) {
            pthread_mutex_unlock(&pool->mu);
            return;
        }
        i = pool->next++;
        pthread_mutex_unlock(&pool->mu);
        if (snprintf(src, sizeof src, "%s/%s", pool->content, pool->rows[i].name) >= (int)sizeof src) {
            pool->rows[i].rc = -1;
            pool->rows[i].errn = ENAMETOOLONG;
            pthread_mutex_lock(&pool->mu);
            pool->failed = 1;
            pthread_mutex_unlock(&pool->mu);
            return;
        }
        pool->rows[i].rc = hash_file(src, pool->max_hash, &pool->rows[i].hashed, pool->rows[i].md5, pool->rows[i].sha1,
                                     &pool->rows[i].skip);
        if (pool->rows[i].rc != 0) {
            pool->rows[i].errn = errno;
            pthread_mutex_lock(&pool->mu);
            pool->failed = 1;
            pthread_mutex_unlock(&pool->mu);
            return;
        }
    }
}

static void *hash_carved_thread(void *arg)
{
    hash_carved_rows(arg);
    return NULL;
}

static int split_tabs(char *line, char **fields, int nfields)
{
    int n = 0;
    char *p = line;
    if (!line[0])
        return 0;
    fields[n++] = p;
    while (*p && n < nfields) {
        if (*p == '\t') {
            *p = '\0';
            fields[n++] = p + 1;
        }
        p++;
    }
    return n;
}

static int write_carved_meta(const char *catalog_base, const char *content, const char *dest_root, const char *file,
                             uint64_t offset, uint64_t length, const char *how, const char *puid, const char *format,
                             const char *version, uint64_t max_hash, int hashed, const char *md5, const char *sha1,
                             const char *skip, const char *error)
{
    struct fm_catalog_row row;
    struct stat st;
    char path[FM_PATH_MAX];
    char exported[FM_PATH_MAX];
    char full[FM_PATH_MAX];
    size_t n;

    if (catalog_join(catalog_base, file, path, sizeof path) != 0)
        return -1;
    if (snprintf(full, sizeof full, "%s/%s", content, file) >= (int)sizeof full)
        return -1;
    if (export_root[0])
        dest_root = export_root;
    n = dest_root ? strlen(dest_root) : 0;
    if (n && strncmp(full, dest_root, n) == 0 && full[n] == '/')
        snprintf(exported, sizeof exported, "%s", full + n + 1);
    else
        snprintf(exported, sizeof exported, "%s", full);
    remember_id(full, path);
    memset(&row, 0, sizeof row);
    row.path = path;
    row.exported = exported;
    row.volume = "carved";
    row.name = file;
    row.type = "carved";
    row.have_carve = 1;
    row.size = length;
    row.offset = (long long)offset;
    row.length = (long long)length;
    row.how = how;
    row.puid = puid;
    row.format = format;
    row.pronom = version;
    row.have_hash_limit = 1;
    row.hash_limit = max_hash;
    if (lstat(full, &st) == 0) {
        row.have_stat = 1;
        row.mode = (unsigned)st.st_mode & 0777777u;
        row.permissions = (unsigned)st.st_mode & 07777u;
        row.uid = (unsigned long long)st.st_uid;
        row.gid = (unsigned long long)st.st_gid;
        row.size = (unsigned long long)st.st_size;
        row.nlink = (unsigned long long)st.st_nlink;
        row.inode = (unsigned long long)st.st_ino;
        row.rdev = (unsigned long long)st.st_rdev;
        row.blocks = (unsigned long long)st.st_blocks;
        row.blksize = (unsigned long long)st.st_blksize;
        row.atime = (long long)st.st_atim.tv_sec;
        row.atime_nsec = st.st_atim.tv_nsec;
        row.mtime = (long long)st.st_mtim.tv_sec;
        row.mtime_nsec = st.st_mtim.tv_nsec;
        row.ctime = (long long)st.st_ctim.tv_sec;
        row.ctime_nsec = st.st_ctim.tv_nsec;
    }
    if (hashed && md5 && md5[0] && sha1 && sha1[0]) {
        row.md5 = md5;
        row.sha1 = sha1;
    } else if (skip && skip[0]) {
        row.hash_skipped = skip;
    }
    row.error = error;
    fm_catalog_put(&row);
    return 0;
}

/* Carve writes a flat directory plus manifest.tsv. Export keeps the bytes in
 * content-carved and the same names as JSON in meta-carved. */
static int publish_carved(const char *content, const char *catalog_base, const char *dest_root, uint64_t max_hash,
                          const char *version, char *err, size_t errlen)
{
    char manpath[FM_PATH_MAX];
    FILE *fp;
    char *line = NULL;
    size_t cap = 0;
    int rc = 0;

    if (snprintf(manpath, sizeof manpath, "%s/manifest.tsv", content) >= (int)sizeof manpath) {
        say("cannot read the carve manifest: destination path is too long");
        return 0;
    }
    fp = fopen(manpath, "r");
    if (!fp) {
        snprintf(err, errlen, "cannot read %s: %s", manpath, strerror(errno));
        say(err);
        return 0;
    }
    struct carved_row *rows = NULL;
    int nrows = 0;
    int caprows = 0;
    struct carve_pool pool;
    int threads;
    int t;
    pthread_t *th = NULL;

    while (rc == 0 && getline(&line, &cap, fp) >= 0) {
        char *fields[7];
        struct carved_row *row;
        int n;
        char *nl;
        nl = strchr(line, '\n');
        if (nl)
            *nl = '\0';
        nl = strchr(line, '\r');
        if (nl)
            *nl = '\0';
        if (!line[0] || strncmp(line, "index\t", 6) == 0)
            continue;
        n = split_tabs(line, fields, 7);
        if (n != 7 || !fields[6][0] || strchr(fields[6], '/') || strchr(fields[6], '\\')) {
            say("cannot use one line of the carve manifest");
            continue;
        }
        if (nrows == caprows) {
            int next = caprows ? caprows * 2 : 64;
            struct carved_row *grown = realloc(rows, (size_t)next * sizeof *rows);
            if (!grown) {
                say("cannot store another carved file");
                break;
            }
            rows = grown;
            caprows = next;
        }
        row = &rows[nrows];
        memset(row, 0, sizeof *row);
        row->name = strdup(fields[6]);
        row->how = strdup(fields[3]);
        row->puid = strdup(fields[4]);
        row->format = strdup(fields[5]);
        row->offset = strtoull(fields[1], NULL, 10);
        row->length = strtoull(fields[2], NULL, 10);
        if (!row->name || !row->how || !row->puid || !row->format) {
            free(row->name);
            free(row->how);
            free(row->puid);
            free(row->format);
            say("cannot store another carved file");
            break;
        }
        nrows++;
    }
    free(line);
    fclose(fp);
    fp = NULL;
    if (rc == 0 && nrows > 0) {
        memset(&pool, 0, sizeof pool);
        pool.rows = rows;
        pool.n = nrows;
        pool.content = content;
        pool.max_hash = max_hash;
        pthread_mutex_init(&pool.mu, NULL);
        threads = worker_count();
        if (threads > nrows)
            threads = nrows;
        if (threads < 1)
            threads = 1;
        if (threads > 1)
            th = calloc((size_t)(threads - 1), sizeof *th);
        t = 0;
        if (th) {
            for (; t < threads - 1; t++) {
                if (pthread_create(&th[t], NULL, hash_carved_thread, &pool) != 0)
                    break;
            }
        }
        hash_carved_rows(&pool);
        while (t > 0) {
            t--;
            pthread_join(th[t], NULL);
        }
        free(th);
        pthread_mutex_destroy(&pool.mu);
        if (pool.failed) {
            for (t = 0; t < nrows; t++) {
                if (rows[t].rc != 0) {
                    snprintf(err, errlen, "cannot hash %s: %s", rows[t].name, strerror(rows[t].errn));
                    say(err);
                }
            }
        }
    }
    for (t = 0; t < nrows; t++) {
        char src[FM_PATH_MAX];
        char msg[FM_PATH_MAX + 64];
        const char *error = NULL;
        if (!rows[t].hashed && !(rows[t].skip && rows[t].skip[0])) {
            if (snprintf(src, sizeof src, "%s/%s", content, rows[t].name) >= (int)sizeof src ||
                hash_file(src, max_hash, &rows[t].hashed, rows[t].md5, rows[t].sha1, &rows[t].skip) != 0) {
                rows[t].rc = -1;
                error = "cannot hash carved file";
            }
        } else if (rows[t].rc != 0) {
            error = "cannot hash carved file";
        }
        if (write_carved_meta(catalog_base, content, dest_root, rows[t].name, rows[t].offset, rows[t].length,
                              rows[t].how, rows[t].puid, rows[t].format, version, max_hash, rows[t].hashed,
                              rows[t].md5, rows[t].sha1, rows[t].skip, error) != 0) {
            snprintf(msg, sizeof msg, "cannot write metadata for %s", rows[t].name);
            say(msg);
        }
    }
    for (t = 0; t < nrows; t++) {
        free(rows[t].name);
        free(rows[t].how);
        free(rows[t].puid);
        free(rows[t].format);
    }
    free(rows);
    if (fp)
        fclose(fp);
    if (rc == 0)
        unlink(manpath);
    return 0;
}

static int carving_wanted(const fm_mount_opts *opt)
{
    return !opt || !opt->no_carving;
}

static int copying_wanted(const fm_mount_opts *opt)
{
    return !opt || !opt->carving_only;
}

static uint64_t export_hash_limit(const fm_mount_opts *opt)
{
    return opt && opt->max_hash_set ? opt->max_hash : (1024ull * 1024ull * 1024ull);
}

static int carve_into(const char *source, const char *content, const char *catalog_base, const char *dest_root,
                      const fm_mount_opts *opt, const char *sigfile, fm_carve_progress_fn on_progress,
                      void *progress_ctx, fm_export_report *rep, char *err, size_t errlen)
{
    fm_carve_report crep;
    char msg[FM_PATH_MAX + 64];
    char parent[FM_PATH_MAX];
    char *slash;

    memset(&crep, 0, sizeof crep);
    snprintf(parent, sizeof parent, "%s", content);
    slash = strrchr(parent, '/');
    if (slash && slash != parent) {
        *slash = '\0';
        fm_mkdir_p(parent, 0755);
    }
    snprintf(msg, sizeof msg, "carving %s into %s", source, content);
    note(opt, msg);
    err[0] = '\0';
    if (fm_carve(source, content, sigfile, NULL, on_progress, progress_ctx, &crep, opt, err, errlen) != 0)
        return -1;
    if (publish_carved(content, catalog_base, dest_root, export_hash_limit(opt), crep.version, err, errlen) != 0)
        return -1;
    if (rep) {
        rep->carved_files += crep.files;
        if (!rep->carve_version[0])
            snprintf(rep->carve_version, sizeof rep->carve_version, "%s", crep.version);
    }
    return 0;
}

static int carved_pair(const char *stage, const char *dest, const char *name, char *content, size_t clen,
                       char *catalog, size_t catlen)
{
    char volume[FM_PATH_MAX];
    char base[FM_PATH_MAX];

    if (export_pair(stage, dest, name, volume, sizeof volume, base, sizeof base) != 0)
        return -1;
    if (snprintf(content, clen, "%s.carved", volume) >= (int)clen)
        return -1;
    if (snprintf(catalog, catlen, "%s/carved", base) >= (int)catlen)
        return -1;
    return 0;
}

static int carve_published_volumes(const char *stage, const char *dest, const fm_mount_opts *opt, const char *sigfile,
                                   fm_carve_progress_fn on_progress, void *progress_ctx, fm_export_report *rep, char *err,
                                   size_t errlen)
{
    char path[FM_PATH_MAX];
    FILE *fp;
    char *line = NULL;
    size_t cap = 0;
    int rc = 0;

    if (volumes_file(stage, path, sizeof path) != 0) {
        snprintf(err, errlen, "cannot find the prepared volumes");
        return -1;
    }
    fp = fopen(path, "r");
    if (!fp)
        return 0;
    while (getline(&line, &cap, fp) >= 0) {
        char *name;
        char *kind;
        char *fstype;
        char *spec;
        char *tab;
        char content[FM_PATH_MAX];
        char catalog[FM_PATH_MAX];
        name = line;
        tab = strchr(name, '\t');
        if (!tab)
            continue;
        *tab = '\0';
        kind = tab + 1;
        tab = strchr(kind, '\t');
        if (!tab)
            continue;
        *tab = '\0';
        fstype = tab + 1;
        tab = strchr(fstype, '\t');
        if (!tab)
            continue;
        *tab = '\0';
        spec = tab + 1;
        tab = strchr(spec, '\n');
        if (tab)
            *tab = '\0';
        tab = strchr(spec, '\r');
        if (tab)
            *tab = '\0';
        if (!name[0] || !spec[0] || strcmp(kind, "fs") != 0)
            continue;
        if (carved_pair(stage, dest, name, content, sizeof content, catalog, sizeof catalog) != 0) {
            snprintf(err, errlen, "destination path is too long");
            rc = -1;
            break;
        }
        if (carve_into(spec, content, catalog, dest, opt, sigfile, on_progress, progress_ctx, rep, err, errlen) != 0) {
            rc = -1;
            break;
        }
    }
    free(line);
    fclose(fp);
    return rc;
}

static int claim_carved_dir(const char *file, char *out, size_t outlen)
{
    int n;
    for (n = 0; n < 1000; n++) {
        struct stat st;
        if (n == 0) {
            if (snprintf(out, outlen, "%s.carved", file) >= (int)outlen)
                return -1;
        } else if (snprintf(out, outlen, "%s.carved%d", file, n) >= (int)outlen) {
            return -1;
        }
        if (lstat(out, &st) != 0)
            return make_export_dir(out);
    }
    return -1;
}

static int carve_unknown_file(const char *path, const fm_mount_opts *opt, const char *sigfile,
                              fm_carve_progress_fn on_progress, void *progress_ctx, fm_export_report *rep, char *err,
                              size_t errlen)
{
    char content[FM_PATH_MAX];
    char catalog[FM_PATH_MAX];
    char base[FM_PATH_MAX];

    if (!fm_unknown_container(path))
        return 0;
    if (claim_carved_dir(path, content, sizeof content) != 0) {
        snprintf(err, errlen, "cannot create a carved directory beside %s", path);
        return -1;
    }
    if (catalog_of_dest(path, base, sizeof base) != 0)
        snprintf(base, sizeof base, "%s", path);
    if (snprintf(catalog, sizeof catalog, "%s/carved", base) >= (int)sizeof catalog) {
        snprintf(err, errlen, "destination path is too long");
        return -1;
    }
    return carve_into(path, content, catalog, NULL, opt, sigfile, on_progress, progress_ctx, rep, err, errlen);
}

static int skip_export_dir(const char *name)
{
    if (!name)
        return 1;
    if (strstr(name, ".carved"))
        return 1;
    return 0;
}

static int carve_unknown_tree(const char *dir, const fm_mount_opts *opt, const char *sigfile,
                              fm_carve_progress_fn on_progress, void *progress_ctx, fm_export_report *rep, char *err,
                              size_t errlen)
{
    DIR *d;
    struct dirent *de;
    char **names = NULL;
    int nnames = 0;
    int cap = 0;
    int i;
    int rc = 0;

    if (!dir)
        return 0;
    d = opendir(dir);
    if (!d)
        return 0;
    while ((de = readdir(d)) != NULL) {
        char *copy;
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        if (nnames == cap) {
            int next = cap ? cap * 2 : 16;
            char **nv = realloc(names, (size_t)next * sizeof *nv);
            if (!nv)
                break;
            names = nv;
            cap = next;
        }
        copy = strdup(de->d_name);
        if (!copy)
            break;
        names[nnames++] = copy;
    }
    closedir(d);
    for (i = 0; rc == 0 && i < nnames; i++) {
        char path[FM_PATH_MAX];
        struct stat st;
        if (snprintf(path, sizeof path, "%s/%s", dir, names[i]) >= (int)sizeof path) {
            free(names[i]);
            continue;
        }
        if (lstat(path, &st) != 0 || S_ISLNK(st.st_mode)) {
            free(names[i]);
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            if (!skip_export_dir(names[i]) && !opened_content_dir(dir, names[i]))
                rc = carve_unknown_tree(path, opt, sigfile, on_progress, progress_ctx, rep, err, errlen);
        } else if (S_ISREG(st.st_mode)) {
            rc = carve_unknown_file(path, opt, sigfile, on_progress, progress_ctx, rep, err, errlen);
        }
        free(names[i]);
    }
    for (; i < nnames; i++)
        free(names[i]);
    free(names);
    return rc;
}

static int copy_vol_file(fm_volfs *fs, const char *rel, const char *dest)
{
    uint64_t fh = 0;
    int fd;
    unsigned char buf[65536];
    off_t off = 0;

    if (fm_volfs_open_file(fs, rel, &fh) != 0)
        return -1;
    fd = open(dest, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        fm_volfs_release(fs, fh);
        return -1;
    }
    for (;;) {
        int n = fm_volfs_pread(fs, fh, buf, sizeof buf, off);
        ssize_t wrote = 0;
        if (n < 0) {
            close(fd);
            fm_volfs_release(fs, fh);
            unlink(dest);
            return -1;
        }
        if (n == 0)
            break;
        while (wrote < n) {
            ssize_t w = write(fd, buf + wrote, (size_t)(n - wrote));
            if (w <= 0) {
                close(fd);
                fm_volfs_release(fs, fh);
                unlink(dest);
                return -1;
            }
            wrote += w;
        }
        off += n;
    }
    close(fd);
    fm_volfs_release(fs, fh);
    return 0;
}

static int carve_unknown_volume(const char *fstype, const char *spec, const char *rel, const char *out_root,
                                const fm_mount_opts *opt, const char *sigfile, fm_carve_progress_fn on_progress,
                                void *progress_ctx, fm_export_report *rep, char *err, size_t errlen)
{
    fm_volfs *fs = NULL;
    struct name_list ns;
    int i;
    int rc = 0;
    char local_err[FM_ERR_MAX];

    local_err[0] = '\0';
    if (fm_volfs_open(fstype, spec, &fs, local_err, sizeof local_err) != 0)
        return 0;
    memset(&ns, 0, sizeof ns);
    if (fm_volfs_readdir(fs, rel && rel[0] ? rel : "", name_add, &ns) != 0) {
        fm_volfs_close(fs);
        return 0;
    }
    for (i = 0; rc == 0 && i < ns.n; i++) {
        char child[FM_PATH_MAX];
        char path[FM_PATH_MAX];
        struct stat st;
        if (child_rel(rel, ns.v[i], child, sizeof child) != 0)
            continue;
        path[0] = '/';
        if (snprintf(path, sizeof path, "/%s", child) >= (int)sizeof path)
            continue;
        if (fm_volfs_getattr(fs, path, &st) != 0)
            continue;
        if (S_ISDIR(st.st_mode)) {
            rc = carve_unknown_volume(fstype, spec, child, out_root, opt, sigfile, on_progress, progress_ctx, rep, err,
                                      errlen);
            continue;
        }
        if (!S_ISREG(st.st_mode) || st.st_size < 512)
            continue;
        {
            char tmp[64];
            const char *dot = strrchr(ns.v[i], '.');
            int fd;
            char carved_root[FM_PATH_MAX];
            if (dot && strlen(dot) < 12)
                snprintf(tmp, sizeof tmp, "/tmp/fm-unknown-XXXXXX%s", dot);
            else
                snprintf(tmp, sizeof tmp, "/tmp/fm-unknown-XXXXXX");
            fd = mkstemps(tmp, dot && strlen(dot) < 12 ? (int)strlen(dot) : 0);
            if (fd < 0)
                continue;
            close(fd);
            if (copy_vol_file(fs, path, tmp) != 0) {
                unlink(tmp);
                continue;
            }
            if (!fm_unknown_container(tmp)) {
                unlink(tmp);
                continue;
            }
            if (snprintf(carved_root, sizeof carved_root, "%s/%s", out_root, child) >= (int)sizeof carved_root) {
                unlink(tmp);
                snprintf(err, errlen, "destination path is too long");
                rc = -1;
                break;
            }
            {
                char *slash = strrchr(carved_root, '/');
                if (slash && slash != carved_root) {
                    *slash = '\0';
                    fm_mkdir_p(carved_root, 0755);
                    *slash = '/';
                }
            }
            rc = carve_unknown_file(tmp, opt, sigfile, on_progress, progress_ctx, rep, err, errlen);
            if (rc == 0) {
                char from[FM_PATH_MAX];
                char from_meta[FM_PATH_MAX];
                char to[FM_PATH_MAX];
                char to_meta[FM_PATH_MAX];
                snprintf(from, sizeof from, "%s.carved", tmp);
                snprintf(from_meta, sizeof from_meta, "%s.carved-meta", tmp);
                snprintf(to, sizeof to, "%s.carved", carved_root);
                snprintf(to_meta, sizeof to_meta, "%s.carved-meta", carved_root);
                rename(from, to);
                rename(from_meta, to_meta);
            }
            unlink(tmp);
        }
    }
    name_free(&ns);
    fm_volfs_close(fs);
    return rc;
}

static int carve_unknown_volumes(const char *stage, const char *dest, const fm_mount_opts *opt, const char *sigfile,
                                 fm_carve_progress_fn on_progress, void *progress_ctx, fm_export_report *rep, char *err,
                                 size_t errlen)
{
    char path[FM_PATH_MAX];
    FILE *fp;
    char *line = NULL;
    size_t cap = 0;
    int rc = 0;

    if (volumes_file(stage, path, sizeof path) != 0)
        return 0;
    fp = fopen(path, "r");
    if (!fp)
        return 0;
    while (rc == 0 && getline(&line, &cap, fp) >= 0) {
        char *name;
        char *kind;
        char *fstype;
        char *spec;
        char *tab;
        char out_root[FM_PATH_MAX];
        char content[FM_PATH_MAX];
        char catalog[FM_PATH_MAX];
        name = line;
        tab = strchr(name, '\t');
        if (!tab)
            continue;
        *tab = '\0';
        kind = tab + 1;
        tab = strchr(kind, '\t');
        if (!tab)
            continue;
        *tab = '\0';
        fstype = tab + 1;
        tab = strchr(fstype, '\t');
        if (!tab)
            continue;
        *tab = '\0';
        spec = tab + 1;
        tab = strchr(spec, '\n');
        if (tab)
            *tab = '\0';
        if (!name[0] || !spec[0] || strcmp(kind, "fs") != 0)
            continue;
        if (copying_wanted(opt)) {
            if (export_pair(stage, dest, name, content, sizeof content, catalog, sizeof catalog) != 0)
                continue;
            rc = carve_unknown_tree(content, opt, sigfile, on_progress, progress_ctx, rep, err, errlen);
        } else {
            if (export_pair(stage, dest, name, content, sizeof content, catalog, sizeof catalog) != 0)
                continue;
            snprintf(out_root, sizeof out_root, "%s", content);
            rc = carve_unknown_volume(fstype, spec, "", out_root, opt, sigfile, on_progress, progress_ctx, rep, err,
                                      errlen);
        }
    }
    free(line);
    fclose(fp);
    return rc;
}

static int carve_export_sources(const char **sources, int nsources, const char *stage, const char *dest,
                                const fm_mount_opts *opt, const char *sigfile, fm_carve_progress_fn on_progress,
                                void *progress_ctx, fm_export_report *rep, char *err, size_t errlen)
{
    int i;
    if (!carving_wanted(opt))
        return 0;
    for (i = 0; i < nsources; i++) {
        char content[FM_PATH_MAX];
        char catalog[FM_PATH_MAX];
        char stem[FM_NAME_MAX];
        fm_image_stem(sources[i], stem, sizeof stem);
        if (nest_prefix[0]) {
            if (snprintf(content, sizeof content, "%s/%s/carved", dest, stem) >= (int)sizeof content ||
                snprintf(catalog, sizeof catalog, "%s/%s/carved", nest_prefix, stem) >= (int)sizeof catalog) {
                snprintf(err, errlen, "destination path is too long");
                return -1;
            }
        } else if (snprintf(content, sizeof content, "%s/%s/carved", dest, stem) >= (int)sizeof content ||
                   snprintf(catalog, sizeof catalog, "%s/carved", stem) >= (int)sizeof catalog) {
            snprintf(err, errlen, "destination path is too long");
            return -1;
        }
        if (carve_into(sources[i], content, catalog, dest, opt, sigfile, on_progress, progress_ctx, rep, err, errlen) !=
            0)
            return -1;
    }
    if (carve_published_volumes(stage, dest, opt, sigfile, on_progress, progress_ctx, rep, err, errlen) != 0)
        return -1;
    return carve_unknown_volumes(stage, dest, opt, sigfile, on_progress, progress_ctx, rep, err, errlen);
}

static pthread_mutex_t print_mu;
static pthread_mutex_t disk_mu;
static pthread_once_t print_once = PTHREAD_ONCE_INIT;

static void init_print_mu(void)
{
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&print_mu, &attr);
    pthread_mutex_init(&disk_mu, &attr);
    pthread_mutexattr_destroy(&attr);
}

static void note(const fm_mount_opts *opt, const char *line)
{
    pthread_once(&print_once, init_print_mu);
    pthread_mutex_lock(&print_mu);
    if (opt && opt->on_info && line)
        opt->on_info(line, opt->info_ctx);
    pthread_mutex_unlock(&print_mu);
}

static int ewf_leaf(const char *name, const char **leaf)
{
    int i;
    if (!name)
        return 0;
    for (i = 0; i < 32; i++) {
        char c = name[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return 0;
    }
    if (name[32] != '_' || !name[33])
        return 0;
    if (leaf)
        *leaf = name + 33;
    return 1;
}

static int export_pair(const char *stage, const char *dest, const char *name, char *content, size_t clen,
                       char *catalog, size_t catlen)
{
    char stem[FM_NAME_MAX];
    const char *leaf = name;
    char md5[33];

    stem[0] = '\0';
    if (ewf_leaf(name, &leaf)) {
        memcpy(md5, name, 32);
        md5[32] = '\0';
        if (stem_of_md5(stage, md5, stem, sizeof stem) != 0)
            snprintf(stem, sizeof stem, "%s", md5);
    } else if (name && strncmp(name, "span_", 5) == 0 && name[5]) {
        leaf = name + 5;
        if (stem_of_md5(stage, NULL, stem, sizeof stem) != 0)
            snprintf(stem, sizeof stem, "span");
    } else if (stem_of_md5(stage, NULL, stem, sizeof stem) != 0) {
        snprintf(stem, sizeof stem, "image");
    }
    if (nest_prefix[0]) {
        if (snprintf(catalog, catlen, "%s/%s/%s", nest_prefix, stem, leaf) >= (int)catlen)
            return -1;
    } else if (snprintf(catalog, catlen, "%s/%s", stem, leaf) >= (int)catlen) {
        return -1;
    }
    if (snprintf(content, clen, "%s/%s/%s", dest, stem, leaf) >= (int)clen)
        return -1;
    return 0;
}

static int copy_volumes(const char *stage, const char *dest, const fm_mount_opts *opt, fm_export_report *rep,
                        char *err, size_t errlen)
{
    char path[FM_PATH_MAX];
    FILE *fp;
    char *line = NULL;
    size_t cap = 0;
    struct ex ex;
    unsigned char *buf;

    if (volumes_file(stage, path, sizeof path) != 0) {
        snprintf(err, errlen, "cannot find the prepared volumes");
        return -1;
    }
    fp = fopen(path, "r");
    if (!fp)
        return 0;
    buf = malloc(1024 * 1024);
    if (!buf) {
        fclose(fp);
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    while (getline(&line, &cap, fp) >= 0) {
        char *name;
        char *kind;
        char *fstype;
        char *spec;
        char *tab;
        char msg[160];
        name = line;
        tab = strchr(name, '\t');
        if (!tab)
            continue;
        *tab = '\0';
        kind = tab + 1;
        tab = strchr(kind, '\t');
        if (!tab)
            continue;
        *tab = '\0';
        fstype = tab + 1;
        tab = strchr(fstype, '\t');
        if (!tab)
            continue;
        *tab = '\0';
        spec = tab + 1;
        tab = strchr(spec, '\n');
        if (tab)
            *tab = '\0';
        tab = strchr(spec, '\r');
        if (tab)
            *tab = '\0';
        if (!name[0] || !spec[0])
            continue;
        memset(&ex, 0, sizeof ex);
        ex.volume = name;
        ex.fstype = fstype;
        ex.buf = buf;
        ex.buflen = 1024 * 1024;
        ex.max_hash = opt && opt->max_hash_set ? opt->max_hash : (1024ull * 1024ull * 1024ull);
        ex.nest_depth = opt && opt->nest_depth_set ? opt->nest_depth : 0;
        if (ex.nest_depth < 0)
            ex.nest_depth = 0;
        if (export_pair(stage, dest, name, ex.content, sizeof ex.content, ex.catalog, sizeof ex.catalog) != 0) {
            rep->skipped++;
            continue;
        }
        snprintf(ex.dest_root, sizeof ex.dest_root, "%s", dest);
        snprintf(msg, sizeof msg, "copying %s", name);
        note(opt, msg);
        err[0] = '\0';
        if (strcmp(kind, "fs") == 0) {
            if (export_fs(&ex, fstype, spec, err, errlen) != 0)
                note(opt, err[0] ? err : "cannot copy volume");
        } else if (export_dirsrc(&ex, spec) != 0) {
            note(opt, "cannot copy volume");
        }
        dig_tree(ex.content, ex.nest_depth);
        rep->volumes++;
        rep->files += ex.files;
        rep->directories += ex.directories;
        rep->links += ex.links_n;
        rep->skipped += ex.skipped;
        free_links(&ex);
        free_maps(&ex);
    }
    free(line);
    free(buf);
    fclose(fp);
    return 0;
}

struct nest_job {
    char path[FM_PATH_MAX];
    int depth;
    int kind;
    struct nest_job *next;
};

static const fm_mount_opts *g_opt;
static const char *g_sig;
static pthread_mutex_t qmu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t work_cv = PTHREAD_COND_INITIALIZER;
static pthread_cond_t drain_cv = PTHREAD_COND_INITIALIZER;
static pthread_mutex_t ask_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t name_mu = PTHREAD_MUTEX_INITIALIZER;
static struct nest_job *qhead;
static struct nest_job *qtail;
static int inflight;
static int pool_stop;
static int pool_inline;
static int export_level;
static int opened_n;
static pthread_t *workers;
static int nworkers;

static int worker_count(void)
{
    long n;

    if (g_opt && g_opt->jobs_set && g_opt->jobs > 0)
        return g_opt->jobs;
    n = sysconf(_SC_NPROCESSORS_ONLN);
    if (n < 1)
        n = 1;
    return (int)n;
}

static void say(const char *line)
{
    pthread_once(&print_once, init_print_mu);
    pthread_mutex_lock(&print_mu);
    if (g_opt && g_opt->on_info && line)
        g_opt->on_info(line, g_opt->info_ctx);
    pthread_mutex_unlock(&print_mu);
}

static void locked_info(const char *line, void *ctx)
{
    (void)ctx;
    say(line);
}

static int locked_secret(const char *prompt, char *buf, size_t len, void *ctx)
{
    int rc;
    (void)ctx;
    if (!g_opt || !g_opt->ask_secret)
        return 1;
    pthread_mutex_lock(&ask_mu);
    rc = g_opt->ask_secret(prompt, buf, len, g_opt->ask_ctx);
    pthread_mutex_unlock(&ask_mu);
    return rc;
}

static int claim_content_dir(const char *file, char *out, size_t outlen)
{
    int n;

    pthread_mutex_lock(&name_mu);
    if (snprintf(out, outlen, "%s._content_", file) >= (int)outlen) {
        pthread_mutex_unlock(&name_mu);
        return -1;
    }
    if (mkdir(out, 0755) == 0) {
        own_path(out, 1, 0);
        pthread_mutex_unlock(&name_mu);
        return 0;
    }
    if (errno != EEXIST) {
        pthread_mutex_unlock(&name_mu);
        return -1;
    }
    for (n = 1; n < 100000; n++) {
        if (snprintf(out, outlen, "%s._content_%d", file, n) >= (int)outlen) {
            pthread_mutex_unlock(&name_mu);
            return -1;
        }
        if (mkdir(out, 0755) == 0) {
            own_path(out, 1, 0);
            pthread_mutex_unlock(&name_mu);
            return 0;
        }
        if (errno != EEXIST) {
            pthread_mutex_unlock(&name_mu);
            return -1;
        }
    }
    pthread_mutex_unlock(&name_mu);
    return -1;
}

static void dig_tree(const char *dir, int depth);

static void run_job(struct nest_job *job)
{
    char dir[FM_PATH_MAX];
    char err[FM_ERR_MAX];
    char msg[FM_PATH_MAX + 64];
    const char *base;

    if (!job || job->depth <= 0)
        return;
    base = strrchr(job->path, '/');
    base = base ? base + 1 : job->path;
    if (claim_content_dir(job->path, dir, sizeof dir) != 0) {
        snprintf(msg, sizeof msg, "cannot create a directory beside %s", base);
        say(msg);
        return;
    }
    if (job->kind == 2) {
        fm_mount_opts child;
        fm_export_report ignored;
        memset(&child, 0, sizeof child);
        if (g_opt)
            child = *g_opt;
        child.force_type = NULL;
        child.regions = NULL;
        child.nregions = 0;
        child.only_parts = NULL;
        child.only_count = 0;
        child.nest_depth = job->depth - 1;
        child.nest_depth_set = 1;
        child.no_fuse = 1;
        child.on_info = locked_info;
        child.ask_secret = g_opt && g_opt->ask_secret ? locked_secret : NULL;
        snprintf(msg, sizeof msg, "analyzing disk %s", base);
        say(msg);
        err[0] = '\0';
        pthread_once(&print_once, init_print_mu);
        pthread_mutex_lock(&disk_mu);
        if (catalog_of_dest(job->path, nest_prefix, sizeof nest_prefix) != 0)
            nest_prefix[0] = '\0';
        if (fm_export(job->path, dir, &child, g_sig, NULL, NULL, &ignored, err, sizeof err) != 0) {
            nest_prefix[0] = '\0';
            pthread_mutex_unlock(&disk_mu);
            if (fm_dir_empty(dir) == 1)
                fm_rm_tree(dir);
            snprintf(msg, sizeof msg, "cannot analyze %s%s%s", base, err[0] ? ": " : "", err);
            say(msg);
            return;
        }
        nest_prefix[0] = '\0';
        pthread_mutex_unlock(&disk_mu);
        __atomic_add_fetch(&opened_n, 1, __ATOMIC_RELAXED);
        return;
    }
    snprintf(msg, sizeof msg, "opening archive %s", base);
    say(msg);
    err[0] = '\0';
    {
        fm_mount_opts use;
        memset(&use, 0, sizeof use);
        if (g_opt)
            use = *g_opt;
        use.on_info = locked_info;
        use.ask_secret = g_opt && g_opt->ask_secret ? locked_secret : NULL;
        if (fm_extract_layer(job->path, dir, &use, err, sizeof err) != 0) {
            fm_rm_tree(dir);
            snprintf(msg, sizeof msg, "cannot open %s%s%s", base, err[0] ? ": " : "", err);
            say(msg);
            return;
        }
    }
    __atomic_add_fetch(&opened_n, 1, __ATOMIC_RELAXED);
    dig_tree(dir, job->depth - 1);
}

static void *worker_main(void *arg)
{
    (void)arg;
    for (;;) {
        struct nest_job *job;
        pthread_mutex_lock(&qmu);
        while (!qhead && !pool_stop)
            pthread_cond_wait(&work_cv, &qmu);
        if (!qhead) {
            pthread_mutex_unlock(&qmu);
            break;
        }
        job = qhead;
        qhead = job->next;
        if (!qhead)
            qtail = NULL;
        inflight++;
        pthread_mutex_unlock(&qmu);
        run_job(job);
        free(job);
        pthread_mutex_lock(&qmu);
        inflight--;
        if (!qhead && inflight == 0)
            pthread_cond_broadcast(&drain_cv);
        pthread_mutex_unlock(&qmu);
    }
    return NULL;
}

static void ensure_pool_locked(void)
{
    int i;
    int n;
    char msg[64];

    if (workers || pool_inline || export_level == 0)
        return;
    n = worker_count();
    workers = calloc((size_t)n, sizeof *workers);
    if (!workers) {
        pool_inline = 1;
        return;
    }
    nworkers = 0;
    for (i = 0; i < n; i++) {
        if (pthread_create(&workers[i], NULL, worker_main, NULL) != 0)
            break;
        nworkers++;
    }
    if (nworkers == 0) {
        free(workers);
        workers = NULL;
        pool_inline = 1;
        return;
    }
    snprintf(msg, sizeof msg, "using %d threads", nworkers);
    say(msg);
}

static void enqueue(const char *path, int depth, int kind)
{
    struct nest_job *job;

    if (!path || !path[0] || depth <= 0 || (kind != 1 && kind != 2))
        return;
    job = calloc(1, sizeof *job);
    if (!job)
        return;
    snprintf(job->path, sizeof job->path, "%s", path);
    job->depth = depth;
    job->kind = kind;
    pthread_mutex_lock(&qmu);
    ensure_pool_locked();
    if (pool_inline || !workers) {
        pthread_mutex_unlock(&qmu);
        run_job(job);
        free(job);
        return;
    }
    if (qtail)
        qtail->next = job;
    else
        qhead = job;
    qtail = job;
    pthread_cond_signal(&work_cv);
    pthread_mutex_unlock(&qmu);
}

static void consider_file(const char *path, int depth)
{
    int kind;
    if (!path || depth <= 0)
        return;
    kind = fm_container_kind(path);
    if (kind == 1 || kind == 2)
        enqueue(path, depth, kind);
}

static int opened_content_dir(const char *parent, const char *name)
{
    const char *mark = NULL;
    const char *scan;
    char file[FM_PATH_MAX];
    struct stat st;
    size_t stem;

    if (!name)
        return 0;
    for (scan = name; (scan = strstr(scan, "._content_")) != NULL; scan++) {
        const char *rest = scan + 10;
        int suffix = 1;
        if (*rest != '\0') {
            while (*rest >= '0' && *rest <= '9')
                rest++;
            if (*rest != '\0')
                suffix = 0;
        }
        if (suffix && scan != name)
            mark = scan;
    }
    if (!mark)
        return 0;
    stem = (size_t)(mark - name);
    if (stem + strlen(parent) + 2 >= sizeof file)
        return 0;
    memcpy(file, parent, strlen(parent));
    file[strlen(parent)] = '/';
    memcpy(file + strlen(parent) + 1, name, stem);
    file[strlen(parent) + 1 + stem] = '\0';
    return lstat(file, &st) == 0 && S_ISREG(st.st_mode);
}

static void dig_tree(const char *dir, int depth)
{
    DIR *d;
    struct dirent *de;
    char **names = NULL;
    int nnames = 0;
    int cap = 0;
    int i;

    if (!dir || depth <= 0)
        return;
    d = opendir(dir);
    if (!d)
        return;
    while ((de = readdir(d)) != NULL) {
        char *copy;
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        if (nnames == cap) {
            int next = cap ? cap * 2 : 16;
            char **nv = realloc(names, (size_t)next * sizeof *nv);
            if (!nv)
                break;
            names = nv;
            cap = next;
        }
        copy = strdup(de->d_name);
        if (!copy)
            break;
        names[nnames++] = copy;
    }
    closedir(d);
    for (i = 0; i < nnames; i++) {
        char path[FM_PATH_MAX];
        struct stat st;
        if (snprintf(path, sizeof path, "%s/%s", dir, names[i]) >= (int)sizeof path) {
            free(names[i]);
            continue;
        }
        if (lstat(path, &st) != 0 || S_ISLNK(st.st_mode)) {
            free(names[i]);
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            if (!opened_content_dir(dir, names[i]) && !strstr(names[i], ".carved"))
                dig_tree(path, depth);
        } else if (S_ISREG(st.st_mode)) {
            consider_file(path, depth);
        }
        free(names[i]);
    }
    free(names);
}

static void wait_drain(void)
{
    pthread_mutex_lock(&qmu);
    while (qhead || inflight > 0)
        pthread_cond_wait(&drain_cv, &qmu);
    pthread_mutex_unlock(&qmu);
}

static void stop_pool(void)
{
    int i;

    if (!workers)
        return;
    pthread_mutex_lock(&qmu);
    pool_stop = 1;
    pthread_cond_broadcast(&work_cv);
    pthread_mutex_unlock(&qmu);
    for (i = 0; i < nworkers; i++)
        pthread_join(workers[i], NULL);
    free(workers);
    workers = NULL;
    nworkers = 0;
    pool_stop = 0;
    pool_inline = 0;
}

static int begin_export(const fm_mount_opts *opt, const char *sigfile)
{
    int top;

    pthread_once(&print_once, init_print_mu);
    pthread_mutex_lock(&qmu);
    top = export_level == 0;
    export_level++;
    pthread_mutex_unlock(&qmu);
    if (top) {
        g_opt = opt;
        g_sig = sigfile;
        opened_n = 0;
    }
    return top;
}

static void end_export(int top, const char *dest, int grant, fm_export_report *rep)
{
    if (top) {
        wait_drain();
        stop_pool();
        if (grant && dest && dest[0])
            grant_tree(dest);
        fm_catalog_close();
        free_ids();
        export_root[0] = '\0';
        if (rep)
            rep->containers = opened_n;
        g_opt = NULL;
        g_sig = NULL;
    }
    pthread_mutex_lock(&qmu);
    if (export_level > 0)
        export_level--;
    pthread_mutex_unlock(&qmu);
}

int fm_export(const char *source, const char *dest, const fm_mount_opts *opt, const char *sigfile,
              fm_carve_progress_fn on_progress, void *progress_ctx, fm_export_report *rep, char *err, size_t errlen)
{
    fm_mount_opts local;
    fm_mount_opts fallback;
    fm_mount_report mrep;
    char stage[] = "/tmp/fm-export-XXXXXX";
    struct stat st;
    int created = 0;
    int top = 0;
    int grant = 0;
    int i;
    int rc = -1;

    if (rep)
        memset(rep, 0, sizeof *rep);
    if (!source || !source[0] || !dest || !dest[0]) {
        snprintf(err, errlen, "missing image or destination");
        return -1;
    }
    if (!opt) {
        memset(&fallback, 0, sizeof fallback);
        fallback.try_lvm = 1;
        fallback.try_luks = 1;
        fallback.try_bitlocker = 1;
        fallback.try_raid = 1;
        fallback.try_ldm = 1;
        opt = &fallback;
    }
    top = begin_export(opt, sigfile);
    if (stat(dest, &st) != 0) {
        if (make_export_dir(dest) != 0) {
            snprintf(err, errlen, "cannot create %s: %s", dest, strerror(errno));
            goto out;
        }
        created = 1;
    } else if (!S_ISDIR(st.st_mode)) {
        snprintf(err, errlen, "%s is not a directory", dest);
        goto out;
    } else if (fm_dir_empty(dest) != 1) {
        snprintf(err, errlen, "%s is not empty", dest);
        goto out;
    } else {
        own_path(dest, 1, 0);
    }
    if (top) {
        snprintf(export_root, sizeof export_root, "%s", dest);
        probe_target(dest);
        if (fm_catalog_open(opt->csv_path, opt->sqlite_path, err, errlen) != 0) {
            if (created)
                rmdir(dest);
            goto out;
        }
    }
    if (!mkdtemp(stage)) {
        snprintf(err, errlen, "cannot create a work directory: %s", strerror(errno));
        if (created)
            rmdir(dest);
        goto out;
    }
    local = *opt;
    local.no_fuse = 1;
    local.on_info = locked_info;
    if (opt->ask_secret)
        local.ask_secret = locked_secret;
    err[0] = '\0';
    if (fm_mount(source, stage, &local, &mrep, err, errlen) != 0) {
        rmdir(stage);
        if (created)
            rmdir(dest);
        goto out;
    }
    grant = 1;
    for (i = 0; i < mrep.nitems; i++) {
        char msg[FM_ERR_MAX];
        if (mrep.items[i].mounted)
            continue;
        snprintf(msg, sizeof msg, "skipped %s %s %s", mrep.items[i].name[0] ? mrep.items[i].name : "-",
                 mrep.items[i].fs, mrep.items[i].detail);
        note(opt, msg);
    }
    if (copying_wanted(opt))
        rc = copy_volumes(stage, dest, opt, rep ? rep : &(fm_export_report){0}, err, errlen);
    else
        rc = 0;
    if (rc == 0)
        rc = carve_export_sources(&source, 1, stage, dest, opt, sigfile, on_progress, progress_ctx, rep, err, errlen);
    if (fm_umount(stage, 0, err, errlen) != 0 && rc == 0) {
        rmdir(stage);
        rc = -1;
        goto out;
    }
    rmdir(stage);
    if (rc != 0)
        goto out;
    rc = 0;
out:
    end_export(top, dest, grant, rep);
    return rc;
}

static void write_export_info(const char *dest, const char *source, const fm_mount_opts *opt, const fm_mount_report *rep)
{
    fm_probe_info *probe;
    fm_mount_report one;
    char md5[33];
    char err[FM_ERR_MAX];
    char path[FM_PATH_MAX];
    FILE *fp;
    int i;

    probe = calloc(1, sizeof *probe);
    if (!probe)
        return;
    err[0] = '\0';
    if (fm_source_md5(source, md5, err, sizeof err) != 0) {
        free(probe);
        return;
    }
    if (fm_probe(source, opt, probe, err, sizeof err) != 0) {
        note(opt, err[0] ? err : "cannot describe image");
        free(probe);
        return;
    }
    memset(&one, 0, sizeof one);
    if (rep) {
        snprintf(one.format, sizeof one.format, "%s", rep->format);
        one.size = rep->size;
        snprintf(one.loop_summary, sizeof one.loop_summary, "%s", rep->loop_summary);
        for (i = 0; i < rep->nitems; i++) {
            const char *name = rep->items[i].name;
            size_t n = strlen(md5);
            int keep = name && name[0] &&
                       (strncmp(name, "span_", 5) == 0 || (strncmp(name, md5, n) == 0 && name[n] == '_'));
            if (!keep || one.nitems >= FM_PART_MAX)
                continue;
            one.items[one.nitems++] = rep->items[i];
        }
    }
    if (snprintf(path, sizeof path, "%s/%s_info.txt", dest, md5) >= (int)sizeof path) {
        note(opt, "destination path is too long");
        free(probe);
        return;
    }
    fp = fopen(path, "w");
    if (!fp) {
        note(opt, "cannot write info text");
        free(probe);
        return;
    }
    fm_write_info_text(fp, probe, dest, opt, &one);
    if (fclose(fp) != 0)
        note(opt, "cannot write info text");
    else
        own_path(path, 0, 0);
    memcpy(strrchr(path, '.'), ".json", 6);
    fp = fopen(path, "w");
    if (!fp) {
        note(opt, "cannot write info JSON");
        free(probe);
        return;
    }
    fm_write_info_json(fp, probe, dest, opt, &one);
    if (fclose(fp) != 0)
        note(opt, "cannot write info JSON");
    else
        own_path(path, 0, 0);
    free(probe);
}

int fm_export_images(const char **sources, int nsources, const char *dest, const fm_mount_opts *opt,
                     const char *sigfile, fm_carve_progress_fn on_progress, void *progress_ctx, fm_export_report *rep,
                     char *err, size_t errlen)
{
    fm_mount_opts local;
    fm_mount_opts fallback;
    fm_mount_report mrep;
    char stage[] = "/tmp/fm-export-XXXXXX";
    struct stat st;
    int created = 0;
    int top = 0;
    int grant = 0;
    int i;
    int rc = -1;

    if (rep)
        memset(rep, 0, sizeof *rep);
    if (!sources || nsources < 1 || !dest || !dest[0]) {
        snprintf(err, errlen, "missing image or destination");
        return -1;
    }
    if (!opt) {
        memset(&fallback, 0, sizeof fallback);
        fallback.try_lvm = 1;
        fallback.try_luks = 1;
        fallback.try_bitlocker = 1;
        fallback.try_raid = 1;
        fallback.try_ldm = 1;
        opt = &fallback;
    }
    top = begin_export(opt, sigfile);
    if (stat(dest, &st) != 0) {
        if (make_export_dir(dest) != 0) {
            snprintf(err, errlen, "cannot create %s: %s", dest, strerror(errno));
            goto out;
        }
        created = 1;
    } else if (!S_ISDIR(st.st_mode)) {
        snprintf(err, errlen, "%s is not a directory", dest);
        goto out;
    } else if (fm_dir_empty(dest) != 1) {
        snprintf(err, errlen, "%s is not empty", dest);
        goto out;
    } else {
        own_path(dest, 1, 0);
    }
    if (top) {
        snprintf(export_root, sizeof export_root, "%s", dest);
        probe_target(dest);
        if (fm_catalog_open(opt->csv_path, opt->sqlite_path, err, errlen) != 0) {
            if (created)
                rmdir(dest);
            goto out;
        }
    }
    if (!mkdtemp(stage)) {
        snprintf(err, errlen, "cannot create a work directory: %s", strerror(errno));
        if (created)
            rmdir(dest);
        goto out;
    }
    local = *opt;
    local.no_fuse = 1;
    local.on_info = locked_info;
    if (opt->ask_secret)
        local.ask_secret = locked_secret;
    err[0] = '\0';
    if (fm_mount_images(sources, nsources, stage, &local, &mrep, err, errlen) != 0) {
        rmdir(stage);
        if (created)
            rmdir(dest);
        goto out;
    }
    grant = 1;
    for (i = 0; i < mrep.nitems; i++) {
        char msg[FM_ERR_MAX];
        if (mrep.items[i].mounted)
            continue;
        snprintf(msg, sizeof msg, "skipped %s %s %s", mrep.items[i].name[0] ? mrep.items[i].name : "-",
                 mrep.items[i].fs, mrep.items[i].detail);
        note(opt, msg);
    }
    if (copying_wanted(opt))
        rc = copy_volumes(stage, dest, opt, rep ? rep : &(fm_export_report){0}, err, errlen);
    else
        rc = 0;
    for (i = 0; i < nsources; i++)
        write_export_info(dest, sources[i], opt, &mrep);
    if (rc == 0)
        rc = carve_export_sources(sources, nsources, stage, dest, opt, sigfile, on_progress, progress_ctx, rep, err,
                                  errlen);
    if (fm_umount(stage, 0, err, errlen) != 0 && rc == 0) {
        rmdir(stage);
        rc = -1;
        goto out;
    }
    rmdir(stage);
    if (rc != 0)
        goto out;
    rc = 0;
out:
    end_export(top, dest, grant, rep);
    return rc;
}
