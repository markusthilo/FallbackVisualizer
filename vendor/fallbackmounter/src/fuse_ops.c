#include "internal.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/fuse.h>
#include <linux/ioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#ifndef FOPEN_DIRECT_IO
#define FOPEN_DIRECT_IO (1 << 0)
#endif
#ifndef FOPEN_KEEP_CACHE
#define FOPEN_KEEP_CACHE (1 << 1)
#endif

struct fuse_file_info {
    int flags;
    uint64_t fh;
    unsigned direct_io;
};

typedef int (*fuse_fill_dir_t)(void *buf, const char *name, const struct stat *st, off_t off, int flags);

#ifndef FS_IMMUTABLE_FL
#define FS_IMMUTABLE_FL 0x00000010L
#endif
#ifndef FS_IOC_GETFLAGS
#define FS_IOC_GETFLAGS _IOR('f', 1, long)
#endif
#ifndef FS_IOC_SETFLAGS
#define FS_IOC_SETFLAGS _IOW('f', 2, long)
#endif

static fm_image *g_img;
#define FM_RAW_MAX 8
static struct {
    char name[40];
    fm_image *img;
} g_raw[FM_RAW_MAX];
static int g_nraw;

static fm_image *raw_image(const char *path)
{
    const char *name;
    int i;
    if (!path || path[0] != '/' || strchr(path + 1, '/'))
        return NULL;
    name = path + 1;
    if (g_nraw == 0 && strcmp(name, "raw") == 0)
        return g_img;
    for (i = 0; i < g_nraw; i++) {
        if (strcmp(g_raw[i].name, name) == 0)
            return g_raw[i].img;
    }
    return NULL;
}
static char g_session[FM_PATH_MAX];
static mode_t g_mode = 0444;
static uid_t g_uid;
static gid_t g_gid;
static time_t g_mtime;

static int component_ok(const char *s, size_t n);
static int fm_fuse_serve(const char *mountpoint);

static int is_root_path(const char *path)
{
    return path && (strcmp(path, "/") == 0 || path[0] == '\0');
}

static int is_raw_path(const char *path)
{
    return raw_image(path) != NULL;
}

static int info_leaf(const char *name)
{
    size_t n;
    if (!name || !name[0] || strchr(name, '/'))
        return 0;
    if (strcmp(name, "info.txt") == 0 || strcmp(name, "info.json") == 0)
        return 1;
    n = strlen(name);
    return (n > 9 && strcmp(name + n - 9, "_info.txt") == 0) ||
           (n > 10 && strcmp(name + n - 10, "_info.json") == 0);
}

static int info_kind(const char *path)
{
    if (!path || path[0] != '/' || strchr(path + 1, '/'))
        return 0;
    return info_leaf(path + 1);
}

static int info_backing(const char *path, char *out, size_t outlen)
{
    if (!info_kind(path) || !g_session[0])
        return -1;
    snprintf(out, outlen, "%s/%s", g_session, path + 1);
    return 0;
}

static uint64_t info_ino(const char *name)
{
    uint64_t h = 1469598103934665603ull;
    if (!name)
        return 3;
    while (*name) {
        h ^= (unsigned char)*name++;
        h *= 1099511628211ull;
    }
    return 3 + (h & 0xffff);
}

#define VOL_FH_BIT 0x8000000000000000ULL

typedef struct {
    char name[96];
    fm_volfs *fs;
} vol_slot;

static vol_slot g_vols[64];
static int g_nvols;

typedef struct {
    int kind_fs;
    char name[96];
    char fstype[32];
    char spec[FM_PATH_MAX];
    const char *rest;
} vol_ref;

static void volume_name_of(const char *line, char *name, size_t namelen)
{
    size_t i = 0;
    while (line[i] && line[i] != '\t' && line[i] != '\n' && i + 1 < namelen) {
        name[i] = line[i];
        i++;
    }
    name[i] = '\0';
}

static int volume_ref(const char *path, vol_ref *ref)
{
    char list[FM_PATH_MAX];
    FILE *f;
    char line[FM_PATH_MAX + 160];
    const char *rel;
    const char *slash;
    const char *p;
    size_t nlen;
    memset(ref, 0, sizeof *ref);
    if (!path || path[0] != '/' || path[1] == '\0' || !g_session[0])
        return -1;
    rel = path + 1;
    slash = strchr(rel, '/');
    nlen = slash ? (size_t)(slash - rel) : strlen(rel);
    if (nlen == 0 || nlen >= sizeof ref->name || !component_ok(rel, nlen))
        return -1;
    memcpy(ref->name, rel, nlen);
    ref->name[nlen] = '\0';
    if (strcmp(ref->name, "raw") == 0 ||
        (strlen(ref->name) > 4 && strcmp(ref->name + strlen(ref->name) - 4, ".raw") == 0) || info_leaf(ref->name))
        return -1;
    ref->rest = slash ? slash + 1 : "";
    for (p = ref->rest; p && *p;) {
        const char *end = strchr(p, '/');
        size_t len = end ? (size_t)(end - p) : strlen(p);
        if (!component_ok(p, len))
            return -1;
        if (!end)
            break;
        p = end + 1;
    }
    snprintf(list, sizeof list, "%s/volumes", g_session);
    f = fopen(list, "r");
    if (!f)
        return -1;
    while (fgets(line, sizeof line, f)) {
        char field[96];
        char *tab;
        char *tab2;
        char *tab3;
        volume_name_of(line, field, sizeof field);
        if (strcmp(field, ref->name) != 0)
            continue;
        fclose(f);
        tab = strchr(line, '\t');
        if (!tab) {
            snprintf(ref->spec, sizeof ref->spec, "%s/vols/%s", g_session, ref->name);
            return 0;
        }
        tab2 = strchr(tab + 1, '\t');
        tab3 = tab2 ? strchr(tab2 + 1, '\t') : NULL;
        if (!tab2 || !tab3)
            return -1;
        snprintf(ref->fstype, sizeof ref->fstype, "%.*s", (int)(tab3 - (tab2 + 1)), tab2 + 1);
        snprintf(ref->spec, sizeof ref->spec, "%s", tab3 + 1);
        ref->spec[strcspn(ref->spec, "\n")] = '\0';
        ref->kind_fs = strncmp(tab + 1, "fs\t", 3) == 0;
        return 0;
    }
    fclose(f);
    return -1;
}

static fm_volfs *volume_fs(const vol_ref *ref, int *slot)
{
    int i;
    char err[256];
    for (i = 0; i < g_nvols; i++) {
        if (g_vols[i].fs && strcmp(g_vols[i].name, ref->name) == 0) {
            *slot = i;
            return g_vols[i].fs;
        }
    }
    for (i = 0; i < g_nvols; i++) {
        if (!g_vols[i].fs)
            break;
    }
    if (i == g_nvols) {
        if (g_nvols >= (int)(sizeof g_vols / sizeof g_vols[0]))
            return NULL;
        g_nvols++;
    }
    err[0] = '\0';
    if (fm_volfs_open(ref->fstype, ref->spec, &g_vols[i].fs, err, sizeof err) != 0)
        return NULL;
    snprintf(g_vols[i].name, sizeof g_vols[i].name, "%s", ref->name);
    *slot = i;
    return g_vols[i].fs;
}

static int volume_dir(const vol_ref *ref, char *out, size_t outlen)
{
    if (ref->rest[0]) {
        if (snprintf(out, outlen, "%s/%s", ref->spec, ref->rest) >= (int)outlen)
            return -1;
    } else if (snprintf(out, outlen, "%s", ref->spec) >= (int)outlen) {
        return -1;
    }
    return 0;
}

static unsigned long volume_ino(const char *name)
{
    unsigned long h = 2166136261ul;
    while (*name) {
        h ^= (unsigned char)*name++;
        h *= 16777619ul;
    }
    if (h < 5)
        h += 5;
    return h;
}

static int component_ok(const char *s, size_t n)
{
    if (n == 0 || n > 255)
        return 0;
    if (n == 1 && s[0] == '.')
        return 0;
    if (n == 2 && s[0] == '.' && s[1] == '.')
        return 0;
    return 1;
}

static ino_t tagged_ino(const char *path, ino_t ino)
{
    const char *rel = path + 1;
    const char *slash = strchr(rel, '/');
    char name[96];
    size_t nlen = slash ? (size_t)(slash - rel) : strlen(rel);
    if (nlen >= sizeof name)
        nlen = sizeof name - 1;
    memcpy(name, rel, nlen);
    name[nlen] = '\0';
    return ino ^ ((ino_t)volume_ino(name) << 32);
}

static int fm_getattr(const char *path, struct stat *st)
{
    memset(st, 0, sizeof *st);
    if (is_root_path(path)) {
        st->st_mode = S_IFDIR | 0555;
        st->st_nlink = 2;
        st->st_ino = 1;
        st->st_uid = g_uid;
        st->st_gid = g_gid;
    } else if (is_raw_path(path)) {
        fm_image *img = raw_image(path);
        st->st_mode = S_IFREG | g_mode;
        st->st_nlink = 1;
        st->st_ino = strcmp(path + 1, "raw") == 0 ? 2 : info_ino(path + 1) + 0x10000;
        st->st_size = (off_t)fm_image_size(img);
        st->st_blocks = (blkcnt_t)((fm_image_size(img) + 511) / 512);
        st->st_uid = g_uid;
        st->st_gid = g_gid;
    } else if (info_kind(path)) {
        char backing[FM_PATH_MAX];
        struct stat on_disk;
        if (info_backing(path, backing, sizeof backing) != 0 || stat(backing, &on_disk) != 0)
            return -ENOENT;
        st->st_mode = S_IFREG | g_mode;
        st->st_nlink = 1;
        st->st_ino = info_ino(path + 1);
        st->st_size = on_disk.st_size;
        st->st_blocks = (blkcnt_t)(((uint64_t)on_disk.st_size + 511) / 512);
        st->st_uid = g_uid;
        st->st_gid = g_gid;
    } else {
        vol_ref ref;
        char backing[FM_PATH_MAX];
        int slot = 0;
        fm_volfs *fs;
        int rc;
        if (volume_ref(path, &ref) != 0)
            return -ENOENT;
        if (ref.kind_fs) {
            fs = volume_fs(&ref, &slot);
            if (!fs)
                return -EIO;
            rc = fm_volfs_getattr(fs, ref.rest, st);
            if (rc != 0)
                return rc;
            st->st_ino = tagged_ino(path, st->st_ino ? st->st_ino : 1);
            return 0;
        }
        if (volume_dir(&ref, backing, sizeof backing) != 0 || lstat(backing, st) != 0)
            return -ENOENT;
        st->st_ino = tagged_ino(path, st->st_ino);
        return 0;
    }
    st->st_atime = st->st_mtime = st->st_ctime = g_mtime;
    return 0;
}

struct vol_fill {
    void *buf;
    fuse_fill_dir_t filler;
};

static int vol_fill_cb(void *ctx, const char *name)
{
    struct vol_fill *fill = ctx;
    if (fill->filler(fill->buf, name, NULL, 0, 0) != 0)
        return 1;
    return 0;
}

static int fm_readdir(const char *path, void *buf, fuse_fill_dir_t filler)
{
    struct stat st;
    int i;
    if (!is_root_path(path)) {
        vol_ref ref;
        char backing[FM_PATH_MAX];
        DIR *d;
        struct dirent *de;
        int slot = 0;
        fm_volfs *fs;
        if (volume_ref(path, &ref) != 0)
            return -ENOENT;
        if (ref.kind_fs) {
            struct vol_fill fill = {buf, filler};
            fs = volume_fs(&ref, &slot);
            if (!fs)
                return -EIO;
            return fm_volfs_readdir(fs, ref.rest, vol_fill_cb, &fill);
        }
        if (volume_dir(&ref, backing, sizeof backing) != 0)
            return -ENOENT;
        d = opendir(backing);
        if (!d)
            return -errno;
        while ((de = readdir(d)) != NULL) {
            if (filler(buf, de->d_name, NULL, 0, 0) != 0)
                break;
        }
        closedir(d);
        return 0;
    }
    memset(&st, 0, sizeof st);
    st.st_ino = 1;
    st.st_mode = S_IFDIR | 0555;
    if (filler(buf, ".", &st, 0, 0) != 0)
        return 0;
    if (filler(buf, "..", &st, 0, 0) != 0)
        return 0;
    if (g_nraw == 0) {
        memset(&st, 0, sizeof st);
        st.st_ino = 2;
        st.st_mode = S_IFREG | g_mode;
        filler(buf, "raw", &st, 0, 0);
    }
    for (i = 0; i < g_nraw; i++) {
        memset(&st, 0, sizeof st);
        st.st_ino = info_ino(g_raw[i].name) + 0x10000;
        st.st_mode = S_IFREG | g_mode;
        st.st_size = (off_t)fm_image_size(g_raw[i].img);
        filler(buf, g_raw[i].name, &st, 0, 0);
    }
    if (g_session[0]) {
        DIR *info = opendir(g_session);
        struct dirent *de;
        if (info) {
            while ((de = readdir(info)) != NULL) {
                char backing[FM_PATH_MAX];
                struct stat on_disk;
                if (!info_leaf(de->d_name))
                    continue;
                snprintf(backing, sizeof backing, "%s/%s", g_session, de->d_name);
                if (stat(backing, &on_disk) != 0)
                    continue;
                memset(&st, 0, sizeof st);
                st.st_ino = info_ino(de->d_name);
                st.st_mode = S_IFREG | g_mode;
                st.st_size = on_disk.st_size;
                if (filler(buf, de->d_name, &st, 0, 0) != 0)
                    break;
            }
            closedir(info);
        }
    }
    {
        char list[FM_PATH_MAX];
        FILE *f;
        char line[FM_PATH_MAX + 160];
        char field[96];
        snprintf(list, sizeof list, "%s/volumes", g_session);
        f = fopen(list, "r");
        if (f) {
            while (fgets(line, sizeof line, f)) {
                volume_name_of(line, field, sizeof field);
                if (!field[0])
                    continue;
                if (filler(buf, field, NULL, 0, 0) != 0)
                    break;
            }
            fclose(f);
        }
    }
    return 0;
}

static int fm_open(const char *path, struct fuse_file_info *fi)
{
    vol_ref ref;
    char backing[FM_PATH_MAX];
    struct stat st;
    int fd;
    int slot = 0;
    uint64_t filefh = 0;
    fm_volfs *fs;
    int rc;
    if (volume_ref(path, &ref) == 0) {
        if ((fi->flags & O_ACCMODE) != O_RDONLY)
            return -EROFS;
        if (ref.kind_fs) {
            fs = volume_fs(&ref, &slot);
            if (!fs)
                return -EIO;
            rc = fm_volfs_open_file(fs, ref.rest, &filefh);
            if (rc != 0)
                return rc;
            fi->fh = VOL_FH_BIT | ((uint64_t)slot << 32) | (filefh & 0xffffffffu);
            return 0;
        }
        if (volume_dir(&ref, backing, sizeof backing) != 0)
            return -ENOENT;
        if (lstat(backing, &st) != 0)
            return -ENOENT;
        if (S_ISDIR(st.st_mode))
            return -EISDIR;
        if (!S_ISREG(st.st_mode))
            return -EPERM;
        fd = open(backing, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0)
            return -errno;
        fi->fh = (uint64_t)fd + 1;
        return 0;
    }
    if (!is_raw_path(path) && !info_kind(path))
        return -ENOENT;
    if ((fi->flags & O_ACCMODE) != O_RDONLY)
        return -EROFS;
    if (fi->flags & O_DIRECT)
        fi->direct_io = 1;
    return 0;
}

static int fm_release(const char *path, struct fuse_file_info *fi)
{
    (void)path;
    if (fi && (fi->fh & VOL_FH_BIT)) {
        unsigned slot = (unsigned)((fi->fh >> 32) & 0xffff);
        uint64_t filefh = fi->fh & 0xffffffffu;
        if (slot < (unsigned)g_nvols && g_vols[slot].fs)
            fm_volfs_release(g_vols[slot].fs, filefh);
        return 0;
    }
    if (fi && fi->fh > 0)
        close((int)fi->fh - 1);
    return 0;
}

static int fm_readlink(const char *path, char *buf, size_t size)
{
    vol_ref ref;
    char backing[FM_PATH_MAX];
    ssize_t n;
    int slot = 0;
    fm_volfs *fs;
    if (size == 0 || volume_ref(path, &ref) != 0)
        return -ENOENT;
    if (ref.kind_fs) {
        fs = volume_fs(&ref, &slot);
        if (!fs)
            return -EIO;
        return fm_volfs_readlink(fs, ref.rest, buf, size);
    }
    if (volume_dir(&ref, backing, sizeof backing) != 0)
        return -ENOENT;
    n = readlink(backing, buf, size - 1);
    if (n < 0)
        return -errno;
    buf[n] = '\0';
    return 0;
}

static int fm_read(const char *path, char *buf, size_t size, off_t off, struct fuse_file_info *fi)
{
    fm_image *img;
    int n;
    if (fi && (fi->fh & VOL_FH_BIT)) {
        unsigned slot = (unsigned)((fi->fh >> 32) & 0xffff);
        uint64_t filefh = fi->fh & 0xffffffffu;
        if (slot >= (unsigned)g_nvols || !g_vols[slot].fs)
            return -EBADF;
        return fm_volfs_pread(g_vols[slot].fs, filefh, buf, size, off);
    }
    if (fi && fi->fh > 0) {
        ssize_t got = pread((int)fi->fh - 1, buf, size, off);
        if (got < 0)
            return -errno;
        return (int)got;
    }
    (void)fi;
    if (info_kind(path)) {
        char backing[FM_PATH_MAX];
        int fd;
        ssize_t n;
        if (off < 0)
            return -EINVAL;
        if (info_backing(path, backing, sizeof backing) != 0)
            return -ENOENT;
        fd = open(backing, O_RDONLY | O_CLOEXEC);
        if (fd < 0)
            return -EIO;
        n = pread(fd, buf, size, off);
        close(fd);
        if (n < 0)
            return -EIO;
        return (int)n;
    }
    img = raw_image(path);
    if (!img)
        return -ENOENT;
    if (off < 0)
        return -EINVAL;
    if (size > (1u << 20))
        size = 1u << 20;
    n = fm_image_pread(img, buf, size, (uint64_t)off);
    if (n < 0)
        return -EIO;
    return n;
}

static int fm_write(const char *path, const char *buf, size_t size, off_t off,
                    struct fuse_file_info *fi)
{
    (void)path;
    (void)buf;
    (void)size;
    (void)off;
    (void)fi;
    return -EROFS;
}

static int fm_erofs(const char *path)
{
    (void)path;
    return -EROFS;
}

static int fm_ioctl(const char *path, int cmd, void *arg, struct fuse_file_info *fi,
                    unsigned int flags, void *data)
{
    unsigned int ucmd = (unsigned int)cmd;
    (void)arg;
    (void)fi;
    (void)flags;
    if (!is_raw_path(path))
        return -ENOTTY;
    if (ucmd == (unsigned int)FS_IOC_GETFLAGS) {
        long fl = FS_IMMUTABLE_FL;
        if (!data || _IOC_SIZE(ucmd) < sizeof(long))
            return -EINVAL;
        memcpy(data, &fl, sizeof fl);
        return 0;
    }
    if (ucmd == (unsigned int)FS_IOC_SETFLAGS)
        return -EPERM;
    return -ENOTTY;
}

static void fm_destroy(void)
{
    int i;
    for (i = 0; i < g_nvols; i++) {
        if (g_vols[i].fs) {
            fm_volfs_close(g_vols[i].fs);
            g_vols[i].fs = NULL;
        }
    }
    g_nvols = 0;
    for (i = 0; i < g_nraw; i++) {
        if (g_raw[i].img && g_raw[i].img != g_img)
            fm_image_close(g_raw[i].img);
        g_raw[i].img = NULL;
    }
    g_nraw = 0;
    fm_image_close(g_img);
    g_img = NULL;
}

static int conf_get(const char *dir, const char *key, char *out, size_t outlen)
{
    char path[FM_PATH_MAX];
    FILE *f;
    char line[FM_PATH_MAX + 64];
    size_t klen = strlen(key);

    snprintf(path, sizeof path, "%s/state", dir);
    f = fopen(path, "r");
    if (!f)
        return -1;
    while (fgets(line, sizeof line, f)) {
        if (strncmp(line, key, klen) == 0 && line[klen] == '=') {
            char *val = line + klen + 1;
            val[strcspn(val, "\n")] = '\0';
            snprintf(out, outlen, "%s", val);
            fclose(f);
            return 0;
        }
    }
    fclose(f);
    return -1;
}

int fm_fuse_worker(const char *session_dir)
{
    char backend[FM_PATH_MAX];
    char format[16];
    char mountpoint[FM_PATH_MAX];
    char mode[16];
    char uidbuf[32];
    char gidbuf[32];
    char err[FM_ERR_MAX];

    err[0] = '\0';
    if (conf_get(session_dir, "backend", backend, sizeof backend) != 0 ||
        conf_get(session_dir, "open_format", format, sizeof format) != 0 ||
        conf_get(session_dir, "fuse_mount", mountpoint, sizeof mountpoint) != 0) {
        fprintf(stderr, "fuse worker: incomplete session state\n");
        return 1;
    }
    if (conf_get(session_dir, "file_mode", mode, sizeof mode) == 0)
        g_mode = (mode_t)strtoul(mode, NULL, 8);
    if (conf_get(session_dir, "file_uid", uidbuf, sizeof uidbuf) == 0)
        g_uid = (uid_t)strtoul(uidbuf, NULL, 10);
    if (conf_get(session_dir, "file_gid", gidbuf, sizeof gidbuf) == 0)
        g_gid = (gid_t)strtoul(gidbuf, NULL, 10);
    snprintf(g_session, sizeof g_session, "%s", session_dir);
    g_mtime = time(NULL);
    g_img = fm_image_open(backend, format, err, sizeof err);
    if (!g_img) {
        fprintf(stderr, "fuse worker: %s\n", err);
        return 1;
    }
    {
        char list[FM_PATH_MAX];
        FILE *rf;
        snprintf(list, sizeof list, "%s/raws", session_dir);
        rf = fopen(list, "r");
        if (rf) {
            char line[FM_PATH_MAX + 64];
            while (fgets(line, sizeof line, rf) && g_nraw < FM_RAW_MAX) {
                char *tab = strchr(line, '\t');
                char *tab2;
                char *nl;
                if (!tab)
                    continue;
                *tab = '\0';
                tab2 = strchr(tab + 1, '\t');
                if (!tab2)
                    continue;
                *tab2 = '\0';
                nl = strchr(tab2 + 1, '\n');
                if (nl)
                    *nl = '\0';
                if (!line[0] || strlen(line) >= sizeof g_raw[0].name)
                    continue;
                if (g_img && strcmp(tab + 1, backend) == 0 && strcmp(tab2 + 1, format) == 0)
                    g_raw[g_nraw].img = g_img;
                else
                    g_raw[g_nraw].img = fm_image_open(tab + 1, tab2 + 1, err, sizeof err);
                if (!g_raw[g_nraw].img)
                    continue;
                snprintf(g_raw[g_nraw].name, sizeof g_raw[0].name, "%s", line);
                g_nraw++;
            }
            fclose(rf);
        }
    }
    return fm_fuse_serve(mountpoint);
}

#define FM_NODE_MAX 8192

struct fm_node {
    char path[FM_PATH_MAX];
    uint64_t nlookup;
    int used;
};

static struct fm_node g_nodes[FM_NODE_MAX];
static uint64_t g_next_node = 2;

static const char *node_path(uint64_t id)
{
    if (id == FUSE_ROOT_ID)
        return "/";
    if (id < FM_NODE_MAX && g_nodes[id].used)
        return g_nodes[id].path;
    return NULL;
}

static uint64_t node_get(const char *path)
{
    uint64_t i;
    if (!path || strcmp(path, "/") == 0)
        return FUSE_ROOT_ID;
    for (i = 2; i < FM_NODE_MAX; i++) {
        if (g_nodes[i].used && strcmp(g_nodes[i].path, path) == 0) {
            g_nodes[i].nlookup++;
            return i;
        }
    }
    for (i = 0; i < FM_NODE_MAX; i++) {
        uint64_t id = g_next_node;
        g_next_node++;
        if (g_next_node >= FM_NODE_MAX)
            g_next_node = 2;
        if (id < 2)
            continue;
        if (!g_nodes[id].used) {
            snprintf(g_nodes[id].path, sizeof g_nodes[id].path, "%s", path);
            g_nodes[id].nlookup = 1;
            g_nodes[id].used = 1;
            return id;
        }
    }
    return 0;
}

static void node_forget(uint64_t id, uint64_t nlookup)
{
    if (id < 2 || id >= FM_NODE_MAX || !g_nodes[id].used)
        return;
    if (nlookup >= g_nodes[id].nlookup) {
        g_nodes[id].used = 0;
        g_nodes[id].nlookup = 0;
        g_nodes[id].path[0] = '\0';
    } else {
        g_nodes[id].nlookup -= nlookup;
    }
}

static void attr_from_stat(struct fuse_attr *a, const struct stat *st)
{
    memset(a, 0, sizeof *a);
    a->ino = st->st_ino;
    a->size = (uint64_t)st->st_size;
    a->blocks = (uint64_t)st->st_blocks;
    a->atime = (uint64_t)st->st_atime;
    a->mtime = (uint64_t)st->st_mtime;
    a->ctime = (uint64_t)st->st_ctime;
    a->mode = st->st_mode;
    a->nlink = (uint32_t)st->st_nlink;
    a->uid = st->st_uid;
    a->gid = st->st_gid;
    a->rdev = (uint32_t)st->st_rdev;
    a->blksize = st->st_blksize ? (uint32_t)st->st_blksize : 4096;
}

static int fuse_reply(int fd, uint64_t unique, int err, const void *payload, size_t n)
{
    struct fuse_out_header out;
    struct iovec iov[2];
    out.len = (uint32_t)(sizeof out + (err ? 0 : n));
    out.error = err ? -err : 0;
    if (out.error > 0)
        out.error = -out.error;
    out.unique = unique;
    iov[0].iov_base = &out;
    iov[0].iov_len = sizeof out;
    iov[1].iov_base = (void *)payload;
    iov[1].iov_len = err ? 0 : n;
    if (writev(fd, iov, err || n == 0 ? 1 : 2) < 0)
        return -1;
    return 0;
}

struct dir_pack {
    uint8_t *buf;
    size_t cap;
    size_t used;
    size_t skip;
    size_t seen;
    int plus;
    const char *parent;
};

static int pack_dirent(void *ctx, const char *name, const struct stat *st, off_t off, int flags)
{
    struct dir_pack *p = ctx;
    size_t namelen = strlen(name);
    size_t rec;
    (void)off;
    (void)flags;
    if (p->seen++ < p->skip)
        return 0;
    if (p->plus) {
        struct fuse_direntplus *d;
        struct stat local;
        char child[FM_PATH_MAX];
        rec = FUSE_DIRENT_ALIGN(FUSE_NAME_OFFSET_DIRENTPLUS + namelen);
        if (p->used + rec > p->cap)
            return 1;
        d = (struct fuse_direntplus *)(p->buf + p->used);
        memset(d, 0, rec);
        if (st)
            local = *st;
        else {
            memset(&local, 0, sizeof local);
            if (strcmp(p->parent, "/") == 0)
                snprintf(child, sizeof child, "/%s", name);
            else
                snprintf(child, sizeof child, "%s/%s", p->parent, name);
            if (strcmp(name, ".") == 0)
                fm_getattr(p->parent, &local);
            else if (strcmp(name, "..") == 0)
                fm_getattr("/", &local);
            else
                fm_getattr(child, &local);
        }
        d->entry_out.nodeid = node_get(strcmp(name, ".") == 0 ? p->parent :
                                       strcmp(name, "..") == 0 ? "/" : child);
        d->entry_out.generation = 1;
        d->entry_out.entry_valid = 1;
        d->entry_out.attr_valid = 1;
        attr_from_stat(&d->entry_out.attr, &local);
        d->dirent.ino = local.st_ino ? local.st_ino : 1;
        d->dirent.off = p->seen;
        d->dirent.namelen = (uint32_t)namelen;
        d->dirent.type = (local.st_mode >> 12) & 15;
        memcpy(d->dirent.name, name, namelen);
    } else {
        struct fuse_dirent *d;
        rec = FUSE_DIRENT_ALIGN(FUSE_NAME_OFFSET + namelen);
        if (p->used + rec > p->cap)
            return 1;
        d = (struct fuse_dirent *)(p->buf + p->used);
        memset(d, 0, rec);
        d->ino = st && st->st_ino ? st->st_ino : 1;
        d->off = p->seen;
        d->namelen = (uint32_t)namelen;
        d->type = st ? ((st->st_mode >> 12) & 15) : 0;
        memcpy(d->name, name, namelen);
    }
    p->used += rec;
    return 0;
}

static int join_child(const char *parent, const char *name, char *out, size_t outlen)
{
    if (!parent || !name || !name[0] || strchr(name, '/'))
        return -1;
    if (strcmp(parent, "/") == 0)
        return snprintf(out, outlen, "/%s", name) < (int)outlen ? 0 : -1;
    return snprintf(out, outlen, "%s/%s", parent, name) < (int)outlen ? 0 : -1;
}

static int handle_fuse(int fd, uint8_t *req, size_t n)
{
    struct fuse_in_header *in = (struct fuse_in_header *)req;
    const uint8_t *arg = req + sizeof(*in);
    size_t argn = n > sizeof(*in) ? n - sizeof(*in) : 0;
    const char *path = node_path(in->nodeid);
    struct stat st;
    int rc;

    if (in->opcode == FUSE_FORGET) {
        struct fuse_forget_in *f = (struct fuse_forget_in *)arg;
        if (argn >= sizeof *f)
            node_forget(in->nodeid, f->nlookup);
        return 0;
    }
    if (in->opcode == FUSE_BATCH_FORGET) {
        struct fuse_batch_forget_in *b = (struct fuse_batch_forget_in *)arg;
        struct fuse_forget_one *one = (struct fuse_forget_one *)(b + 1);
        uint32_t i;
        if (argn >= sizeof *b) {
            for (i = 0; i < b->count && (uint8_t *)(one + i + 1) <= req + n; i++)
                node_forget(one[i].nodeid, one[i].nlookup);
        }
        return 0;
    }
    if (in->opcode == FUSE_INIT) {
        struct fuse_init_in *ii = (struct fuse_init_in *)arg;
        struct fuse_init_out io;
        memset(&io, 0, sizeof io);
        io.major = FUSE_KERNEL_VERSION;
        io.minor = argn >= sizeof *ii ? ii->minor : 7;
        if (io.minor > FUSE_KERNEL_MINOR_VERSION)
            io.minor = FUSE_KERNEL_MINOR_VERSION;
        io.max_readahead = argn >= sizeof *ii ? ii->max_readahead : 131072;
        io.flags = FUSE_ASYNC_READ | FUSE_BIG_WRITES | FUSE_MAX_PAGES;
        io.max_write = 1024 * 1024;
        io.max_pages = 256;
        io.time_gran = 1;
        return fuse_reply(fd, in->unique, 0, &io, sizeof io);
    }
    if (in->opcode == FUSE_DESTROY) {
        fm_destroy();
        fuse_reply(fd, in->unique, 0, NULL, 0);
        return 1;
    }
    if (!path && in->opcode != FUSE_INTERRUPT)
        return fuse_reply(fd, in->unique, ENOENT, NULL, 0);

    switch (in->opcode) {
    case FUSE_LOOKUP: {
        char child[FM_PATH_MAX];
        struct fuse_entry_out eo;
        const char *name = (const char *)arg;
        if (join_child(path, name, child, sizeof child) != 0)
            return fuse_reply(fd, in->unique, ENOENT, NULL, 0);
        rc = fm_getattr(child, &st);
        if (rc != 0)
            return fuse_reply(fd, in->unique, -rc, NULL, 0);
        memset(&eo, 0, sizeof eo);
        eo.nodeid = node_get(child);
        eo.generation = 1;
        eo.entry_valid = 1;
        eo.attr_valid = 1;
        attr_from_stat(&eo.attr, &st);
        return fuse_reply(fd, in->unique, 0, &eo, sizeof eo);
    }
    case FUSE_GETATTR: {
        struct fuse_attr_out ao;
        rc = fm_getattr(path, &st);
        if (rc != 0)
            return fuse_reply(fd, in->unique, -rc, NULL, 0);
        memset(&ao, 0, sizeof ao);
        ao.attr_valid = 1;
        attr_from_stat(&ao.attr, &st);
        return fuse_reply(fd, in->unique, 0, &ao, sizeof ao);
    }
    case FUSE_READLINK: {
        char buf[FM_PATH_MAX];
        rc = fm_readlink(path, buf, sizeof buf);
        if (rc != 0)
            return fuse_reply(fd, in->unique, -rc, NULL, 0);
        return fuse_reply(fd, in->unique, 0, buf, strlen(buf));
    }
    case FUSE_OPEN:
    case FUSE_OPENDIR: {
        struct fuse_open_in *oi = (struct fuse_open_in *)arg;
        struct fuse_open_out oo;
        struct fuse_file_info fi;
        memset(&fi, 0, sizeof fi);
        fi.flags = argn >= sizeof *oi ? (int)oi->flags : O_RDONLY;
        if (in->opcode == FUSE_OPEN) {
            rc = fm_open(path, &fi);
            if (rc != 0)
                return fuse_reply(fd, in->unique, -rc, NULL, 0);
        }
        memset(&oo, 0, sizeof oo);
        oo.fh = fi.fh;
        oo.open_flags = FOPEN_KEEP_CACHE;
        return fuse_reply(fd, in->unique, 0, &oo, sizeof oo);
    }
    case FUSE_READ: {
        struct fuse_read_in *ri = (struct fuse_read_in *)arg;
        struct fuse_file_info fi;
        uint8_t *buf;
        uint32_t size;
        if (argn < sizeof *ri)
            return fuse_reply(fd, in->unique, EINVAL, NULL, 0);
        size = ri->size;
        if (size > 1024 * 1024)
            size = 1024 * 1024;
        buf = malloc(size ? size : 1);
        if (!buf)
            return fuse_reply(fd, in->unique, ENOMEM, NULL, 0);
        memset(&fi, 0, sizeof fi);
        fi.fh = ri->fh;
        fi.flags = (int)ri->flags;
        rc = fm_read(path, (char *)buf, size, (off_t)ri->offset, &fi);
        if (rc < 0) {
            free(buf);
            return fuse_reply(fd, in->unique, -rc, NULL, 0);
        }
        rc = fuse_reply(fd, in->unique, 0, buf, (size_t)rc);
        free(buf);
        return rc;
    }
    case FUSE_RELEASE:
    case FUSE_RELEASEDIR: {
        struct fuse_release_in *ri = (struct fuse_release_in *)arg;
        struct fuse_file_info fi;
        memset(&fi, 0, sizeof fi);
        if (argn >= sizeof *ri)
            fi.fh = ri->fh;
        if (in->opcode == FUSE_RELEASE)
            fm_release(path, &fi);
        return fuse_reply(fd, in->unique, 0, NULL, 0);
    }
    case FUSE_READDIR:
    case FUSE_READDIRPLUS: {
        struct fuse_read_in *ri = (struct fuse_read_in *)arg;
        struct dir_pack pack;
        uint32_t size;
        if (argn < sizeof *ri)
            return fuse_reply(fd, in->unique, EINVAL, NULL, 0);
        size = ri->size;
        if (size > 1024 * 1024)
            size = 1024 * 1024;
        pack.buf = malloc(size ? size : 1);
        if (!pack.buf)
            return fuse_reply(fd, in->unique, ENOMEM, NULL, 0);
        pack.cap = size;
        pack.used = 0;
        pack.skip = (size_t)ri->offset;
        pack.seen = 0;
        pack.plus = in->opcode == FUSE_READDIRPLUS;
        pack.parent = path;
        rc = fm_readdir(path, &pack, pack_dirent);
        if (rc != 0) {
            free(pack.buf);
            return fuse_reply(fd, in->unique, -rc, NULL, 0);
        }
        rc = fuse_reply(fd, in->unique, 0, pack.buf, pack.used);
        free(pack.buf);
        return rc;
    }
    case FUSE_STATFS: {
        struct fuse_statfs_out so;
        memset(&so, 0, sizeof so);
        so.st.bsize = 4096;
        so.st.frsize = 4096;
        so.st.namelen = 255;
        so.st.blocks = 1;
        return fuse_reply(fd, in->unique, 0, &so, sizeof so);
    }
    case FUSE_ACCESS:
        rc = fm_getattr(path, &st);
        return fuse_reply(fd, in->unique, rc == 0 ? 0 : -rc, NULL, 0);
    case FUSE_FLUSH:
    case FUSE_FSYNC:
    case FUSE_FSYNCDIR:
        return fuse_reply(fd, in->unique, 0, NULL, 0);
    case FUSE_IOCTL: {
        struct fuse_ioctl_in *ii = (struct fuse_ioctl_in *)arg;
        struct fuse_ioctl_out io;
        long flags = 0;
        struct fuse_file_info fi;
        if (argn < sizeof *ii)
            return fuse_reply(fd, in->unique, EINVAL, NULL, 0);
        memset(&fi, 0, sizeof fi);
        fi.fh = ii->fh;
        rc = fm_ioctl(path, (int)ii->cmd, NULL, &fi, ii->flags, &flags);
        if (rc != 0)
            return fuse_reply(fd, in->unique, -rc, NULL, 0);
        memset(&io, 0, sizeof io);
        if (ii->out_size >= sizeof flags) {
            uint8_t reply[sizeof io + sizeof flags];
            memcpy(reply, &io, sizeof io);
            memcpy(reply + sizeof io, &flags, sizeof flags);
            return fuse_reply(fd, in->unique, 0, reply, sizeof reply);
        }
        return fuse_reply(fd, in->unique, 0, &io, sizeof io);
    }
    case FUSE_INTERRUPT:
        return 0;
    case FUSE_WRITE:
    case FUSE_SETATTR:
    case FUSE_CREATE:
    case FUSE_UNLINK:
    case FUSE_RMDIR:
    case FUSE_MKDIR:
    case FUSE_RENAME:
    case FUSE_RENAME2:
    case FUSE_SYMLINK:
    case FUSE_LINK:
    case FUSE_MKNOD:
        return fuse_reply(fd, in->unique, EROFS, NULL, 0);
    default:
        return fuse_reply(fd, in->unique, ENOSYS, NULL, 0);
    }
}

static int fm_fuse_serve(const char *mountpoint)
{
    int fd;
    char opts[192];
    uint8_t *buf;
    size_t bufsz = 1024 * 1024 + 4096;

    if (fm_ensure_fuse() != 0) {
        fprintf(stderr, "fuse worker: cannot open /dev/fuse\n");
        fm_destroy();
        return 1;
    }
    fd = open("/dev/fuse", O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "fuse worker: /dev/fuse: %s\n", strerror(errno));
        fm_destroy();
        return 1;
    }
    snprintf(opts, sizeof opts, "fd=%d,rootmode=40000,user_id=%u,group_id=%u,allow_other,default_permissions",
             fd, (unsigned)getuid(), (unsigned)getgid());
    if (mount("fallbackmounter", mountpoint, "fuse", MS_NOSUID | MS_NODEV | MS_NOEXEC | MS_RDONLY, opts) != 0) {
        fprintf(stderr, "fuse worker: mount %s: %s\n", mountpoint, strerror(errno));
        close(fd);
        fm_destroy();
        return 1;
    }
    buf = malloc(bufsz);
    if (!buf) {
        umount2(mountpoint, MNT_DETACH);
        close(fd);
        fm_destroy();
        return 1;
    }
    g_nodes[FUSE_ROOT_ID].used = 1;
    snprintf(g_nodes[FUSE_ROOT_ID].path, sizeof g_nodes[FUSE_ROOT_ID].path, "/");
    for (;;) {
        ssize_t n = read(fd, buf, bufsz);
        int stop;
        if (n < 0) {
            if (errno == EINTR)
                continue;
            if (errno == ENODEV)
                break;
            break;
        }
        if (n < (ssize_t)sizeof(struct fuse_in_header))
            break;
        stop = handle_fuse(fd, buf, (size_t)n);
        if (stop)
            break;
    }
    free(buf);
    close(fd);
    fm_destroy();
    return 0;
}
