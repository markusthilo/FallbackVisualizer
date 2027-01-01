#include "internal.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/dm-ioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <unistd.h>

#ifndef MODULE_INIT_COMPRESSED_FILE
#define MODULE_INIT_COMPRESSED_FILE 4
#endif

static int read_sysfs_line(const char *path, char *buf, size_t len)
{
    FILE *f = fopen(path, "r");
    if (!f)
        return -1;
    if (!fgets(buf, (int)len, f)) {
        fclose(f);
        return -1;
    }
    fclose(f);
    fm_trim_trailing(buf);
    return buf[0] ? 0 : -1;
}

static int parse_devt(const char *text, unsigned *maj, unsigned *min)
{
    unsigned a = 0, b = 0;
    if (!text || sscanf(text, "%u:%u", &a, &b) != 2)
        return -1;
    *maj = a;
    *min = b;
    return 0;
}

int fm_mknod_blk(const char *path, unsigned maj, unsigned min)
{
    struct stat st;
    if (stat(path, &st) == 0) {
        if (S_ISBLK(st.st_mode) && major(st.st_rdev) == maj && minor(st.st_rdev) == min)
            return 0;
        unlink(path);
    }
    if (mknod(path, S_IFBLK | 0600, makedev(maj, min)) != 0 && errno != EEXIST)
        return -1;
    return 0;
}

int fm_ensure_dir(const char *path)
{
    if (mkdir(path, 0755) != 0 && errno != EEXIST)
        return -1;
    return 0;
}

static int load_module_file(const char *path)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    int rc;
    if (fd < 0)
        return -1;
    rc = (int)syscall(SYS_finit_module, fd, "", MODULE_INIT_COMPRESSED_FILE);
    if (rc != 0 && errno == ENOSYS)
        rc = (int)syscall(SYS_finit_module, fd, "", 0);
    close(fd);
    return rc == 0 || errno == EEXIST ? 0 : -1;
}

static int try_module_names(const char *dir, const char *base)
{
    static const char *suf[] = {".ko", ".ko.zst", ".ko.xz", ".ko.gz", NULL};
    int i;
    for (i = 0; suf[i]; i++) {
        char path[FM_PATH_MAX];
        if (snprintf(path, sizeof path, "%s/%s%s", dir, base, suf[i]) >= (int)sizeof path)
            continue;
        if (access(path, R_OK) == 0 && load_module_file(path) == 0)
            return 0;
    }
    return -1;
}

int fm_load_kernel_module(const char *name)
{
    struct utsname uts;
    char dir[FM_PATH_MAX];
    const char *rel[] = {
        "kernel/drivers/block",
        "kernel/drivers/md",
        "kernel/fs/fuse",
        "kernel/drivers/md",
        NULL
    };
    int i;

    if (!name || !name[0])
        return -1;
    if (uname(&uts) != 0)
        return -1;
    for (i = 0; rel[i]; i++) {
        snprintf(dir, sizeof dir, "/lib/modules/%s/%s", uts.release, rel[i]);
        if (try_module_names(dir, name) == 0)
            return 0;
        snprintf(dir, sizeof dir, "/usr/lib/modules/%s/%s", uts.release, rel[i]);
        if (try_module_names(dir, name) == 0)
            return 0;
    }
    snprintf(dir, sizeof dir, "/lib/modules/%s", uts.release);
    if (try_module_names(dir, name) == 0)
        return 0;
    return -1;
}

int fm_ensure_nbd_nodes(void)
{
    char line[64];
    unsigned maj = 43, min = 0;
    int i;

    if (read_sysfs_line("/sys/block/nbd0/dev", line, sizeof line) == 0)
        parse_devt(line, &maj, &min);
    if (fm_ensure_dir("/dev") != 0)
        return -1;
    for (i = 0; i < 16; i++) {
        char node[32];
        char sys[64];
        snprintf(sys, sizeof sys, "/sys/block/nbd%d/dev", i);
        if (read_sysfs_line(sys, line, sizeof line) == 0)
            parse_devt(line, &maj, &min);
        else
            min = (unsigned)i;
        snprintf(node, sizeof node, "/dev/nbd%d", i);
        if (access(("/sys/block/nbd0"), F_OK) == 0)
            fm_mknod_blk(node, maj, min);
    }
    return access("/dev/nbd0", F_OK) == 0 ? 0 : -1;
}

int fm_ensure_fuse(void)
{
    char line[64];
    unsigned maj = 10, min = 229;

    if (access("/dev/fuse", R_OK | W_OK) == 0)
        return 0;
    fm_load_kernel_module("fuse");
    if (access("/dev/fuse", F_OK) != 0) {
        if (read_sysfs_line("/sys/class/misc/fuse/dev", line, sizeof line) == 0)
            parse_devt(line, &maj, &min);
        if (mknod("/dev/fuse", S_IFCHR | 0666, makedev(maj, min)) != 0 && errno != EEXIST)
            return -1;
    }
    return access("/dev/fuse", R_OK | W_OK) == 0 ? 0 : -1;
}

int fm_ensure_dm_control(void)
{
    char line[64];
    unsigned maj = 10, min = 236;

    fm_ensure_dir("/dev/mapper");
    if (access("/dev/mapper/control", F_OK) == 0)
        return 0;
    if (read_sysfs_line("/sys/class/misc/device-mapper/dev", line, sizeof line) == 0)
        parse_devt(line, &maj, &min);
    if (mknod("/dev/mapper/control", S_IFCHR | 0600, makedev(maj, min)) != 0 && errno != EEXIST)
        return -1;
    return access("/dev/mapper/control", F_OK) == 0 ? 0 : -1;
}

int fm_bind_mount(const char *src, const char *dst, char *err, size_t errlen)
{
    if (mount(src, dst, NULL, MS_BIND, NULL) != 0) {
        if (err && errlen)
            snprintf(err, errlen, "cannot bind %s: %s", dst, strerror(errno));
        return -1;
    }
    return 0;
}

int fm_umount_sys(const char *path, int lazy, char *err, size_t errlen)
{
    int flags = lazy ? MNT_DETACH : 0;
    if (!path || !path[0])
        return 0;
    if (umount2(path, flags) != 0) {
        if (errno == EINVAL || errno == ENOENT)
            return 0;
        if (err && errlen)
            snprintf(err, errlen, "%s", strerror(errno));
        return -1;
    }
    return 0;
}

static int dm_open(void)
{
    if (fm_ensure_dm_control() != 0)
        return -1;
    return open("/dev/mapper/control", O_RDWR | O_CLOEXEC);
}

static void dm_init_ioc(struct dm_ioctl *ioc, size_t size, const char *name)
{
    memset(ioc, 0, size);
    ioc->version[0] = DM_VERSION_MAJOR;
    ioc->version[1] = DM_VERSION_MINOR;
    ioc->version[2] = DM_VERSION_PATCHLEVEL;
    ioc->data_size = (uint32_t)size;
    ioc->data_start = sizeof(struct dm_ioctl);
    if (name)
        snprintf(ioc->name, sizeof ioc->name, "%s", name);
}

int fm_dm_ioctl_create(const char *name, const char *table, char *dev, size_t devlen, char *err, size_t errlen)
{
    int fd;
    char buf[sizeof(struct dm_ioctl) + sizeof(struct dm_target_spec) + 512];
    struct dm_ioctl *ioc = (struct dm_ioctl *)buf;
    struct dm_target_spec *spec;
    size_t tlen;
    unsigned maj, min;
    char node[96];

    if (!name || !name[0] || !table || !table[0]) {
        snprintf(err, errlen, "internal error: missing device-mapper target");
        return -1;
    }
    fd = dm_open();
    if (fd < 0) {
        snprintf(err, errlen, "cannot open device-mapper: %s", strerror(errno));
        return -1;
    }
    dm_init_ioc(ioc, sizeof buf, name);
    ioc->flags = DM_READONLY_FLAG;
    if (ioctl(fd, DM_DEV_CREATE, ioc) != 0) {
        snprintf(err, errlen, "device-mapper create %s failed: %s", name, strerror(errno));
        close(fd);
        return -1;
    }
    tlen = strlen(table);
    if (tlen + 1 > 512) {
        ioctl(fd, DM_DEV_REMOVE, ioc);
        close(fd);
        snprintf(err, errlen, "device-mapper table is too long");
        return -1;
    }
    memset(buf, 0, sizeof buf);
    dm_init_ioc(ioc, sizeof buf, name);
    ioc->flags = DM_READONLY_FLAG;
    ioc->target_count = 1;
    spec = (struct dm_target_spec *)(buf + sizeof(struct dm_ioctl));
    spec->sector_start = 0;
    spec->length = 0;
    {
        unsigned long long start = 0, length = 0;
        char type[32];
        if (sscanf(table, "%llu %llu %31s", &start, &length, type) != 3) {
            ioctl(fd, DM_DEV_REMOVE, ioc);
            close(fd);
            snprintf(err, errlen, "device-mapper table is not valid");
            return -1;
        }
        spec->sector_start = start;
        spec->length = length;
        snprintf(spec->target_type, sizeof spec->target_type, "%s", type);
    }
    spec->next = (uint32_t)(sizeof(struct dm_target_spec) + ((tlen + 8) & ~7u));
    {
        const char *params = table;
        int spaces = 0;
        while (*params && spaces < 3) {
            if (*params == ' ')
                spaces++;
            params++;
        }
        memcpy(spec + 1, params, strlen(params) + 1);
    }
    if (ioctl(fd, DM_TABLE_LOAD, ioc) != 0) {
        snprintf(err, errlen, "device-mapper table %s failed: %s", name, strerror(errno));
        ioctl(fd, DM_DEV_REMOVE, ioc);
        close(fd);
        return -1;
    }
    dm_init_ioc(ioc, sizeof buf, name);
    ioc->flags = DM_READONLY_FLAG;
    if (ioctl(fd, DM_DEV_SUSPEND, ioc) != 0) {
        snprintf(err, errlen, "device-mapper resume %s failed: %s", name, strerror(errno));
        ioctl(fd, DM_DEV_REMOVE, ioc);
        close(fd);
        return -1;
    }
    dm_init_ioc(ioc, sizeof buf, name);
    if (ioctl(fd, DM_DEV_STATUS, ioc) != 0) {
        snprintf(err, errlen, "device-mapper status %s failed: %s", name, strerror(errno));
        ioctl(fd, DM_DEV_REMOVE, ioc);
        close(fd);
        return -1;
    }
    maj = major(ioc->dev);
    min = minor(ioc->dev);
    close(fd);
    fm_ensure_dir("/dev/mapper");
    snprintf(node, sizeof node, "/dev/mapper/%s", name);
    if (fm_mknod_blk(node, maj, min) != 0) {
        snprintf(err, errlen, "cannot create %s", node);
        fm_dm_ioctl_remove(name);
        return -1;
    }
    snprintf(dev, devlen, "%s", node);
    return 0;
}

int fm_dm_ioctl_remove(const char *name)
{
    int fd;
    struct dm_ioctl ioc;
    if (!name || !name[0])
        return 0;
    fd = dm_open();
    if (fd < 0)
        return -1;
    dm_init_ioc(&ioc, sizeof ioc, name);
    ioc.flags = DM_DEFERRED_REMOVE;
    if (ioctl(fd, DM_DEV_REMOVE, &ioc) != 0) {
        dm_init_ioc(&ioc, sizeof ioc, name);
        ioctl(fd, DM_DEV_REMOVE, &ioc);
    }
    close(fd);
    {
        char node[96];
        snprintf(node, sizeof node, "/dev/mapper/%s", name);
        unlink(node);
    }
    return 0;
}

int fm_dm_ioctl_exists(const char *name)
{
    int fd;
    struct dm_ioctl ioc;
    if (!name || !name[0])
        return 0;
    fd = dm_open();
    if (fd < 0)
        return 0;
    dm_init_ioc(&ioc, sizeof ioc, name);
    if (ioctl(fd, DM_DEV_STATUS, &ioc) != 0) {
        close(fd);
        return 0;
    }
    close(fd);
    return 1;
}
