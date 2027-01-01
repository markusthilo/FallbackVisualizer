#include "internal.h"

#include <fcntl.h>
#include <linux/loop.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>

static void trim_copy(char *s)
{
    fm_trim_trailing(s);
}

int fm_is_mounted(const char *path)
{
    FILE *f;
    char line[FM_PATH_MAX * 2];
    char resolved[FM_PATH_MAX];
    const char *needle = path;

    if (!path)
        return 0;
    if (fm_realpath(path, resolved, sizeof resolved) == 0)
        needle = resolved;
    f = fopen("/proc/self/mountinfo", "r");
    if (!f)
        return 0;
    while (fgets(line, sizeof line, f)) {
        char *sep = strstr(line, " - ");
        char *p = line;
        int field = 0;
        char *mnt = NULL;
        if (!sep)
            continue;
        *sep = '\0';
        while ((p = strchr(p, ' ')) != NULL) {
            p++;
            field++;
            if (field == 4) {
                mnt = p;
                break;
            }
        }
        if (!mnt)
            continue;
        {
            char *sp = strchr(mnt, ' ');
            char decoded[FM_PATH_MAX];
            size_t di = 0;
            if (sp)
                *sp = '\0';
            for (const char *r = mnt; *r && di + 1 < sizeof decoded; ) {
                if (r[0] == '\\' && r[1] >= '0' && r[1] <= '7' && r[2] >= '0' && r[2] <= '7' &&
                    r[3] >= '0' && r[3] <= '7') {
                    decoded[di++] = (char)(((r[1] - '0') << 6) | ((r[2] - '0') << 3) | (r[3] - '0'));
                    r += 4;
                } else {
                    decoded[di++] = *r++;
                }
            }
            decoded[di] = '\0';
            if (strcmp(decoded, needle) == 0) {
                fclose(f);
                return 1;
            }
        }
    }
    fclose(f);
    return 0;
}

int fm_umount_path(const char *path, int lazy, char *err, size_t errlen)
{
    char *argv[6];
    int n = 0;
    char local[256];

    if (err && errlen)
        err[0] = '\0';
    if (!path || !path[0] || !fm_is_mounted(path))
        return 0;
    (void)argv;
    (void)n;
    if (fm_umount_sys(path, lazy, local, sizeof local) == 0)
        return 0;
    trim_copy(local);
    if (err && errlen)
        snprintf(err, errlen, "%s", local[0] ? local : "umount failed");
    return -1;
}

static int loop_try(const char *file, const char *offset, const char *sizelimit,
                    const char *sector, int with_direct, char *dev, size_t devlen,
                    char *err, size_t errlen)
{
    char *argv[16];
    int n = 0;
    int st = 0;
    char out[128];
    char errout[512];

    argv[n++] = "losetup";
    argv[n++] = "-r";
    argv[n++] = "--find";
    argv[n++] = "--show";
    if (with_direct)
        argv[n++] = "--direct-io=on";
    if (offset) {
        argv[n++] = "--offset";
        argv[n++] = (char *)offset;
    }
    if (sizelimit) {
        argv[n++] = "--sizelimit";
        argv[n++] = (char *)sizelimit;
    }
    if (sector) {
        argv[n++] = "--sector-size";
        argv[n++] = (char *)sector;
    }
    argv[n++] = (char *)file;
    argv[n++] = NULL;
    out[0] = '\0';
    errout[0] = '\0';
    if (fm_exec(argv, NULL, &st, out, sizeof out, errout, sizeof errout) != 0) {
        snprintf(err, errlen, "cannot run losetup");
        return -1;
    }
    trim_copy(out);
    trim_copy(errout);
    {
        char *line = out;
        char *found = NULL;
        while (line && *line) {
            char *nl = strchr(line, '\n');
            if (nl)
                *nl = '\0';
            if (strncmp(line, "/dev/loop", 9) == 0)
                found = line;
            if (!nl)
                break;
            line = nl + 1;
        }
        if (!WIFEXITED(st) || WEXITSTATUS(st) != 0 || !found) {
            snprintf(err, errlen, "%s", errout[0] ? errout : "losetup failed");
            return -1;
        }
        snprintf(dev, devlen, "%s", found);
    }
    return 0;
}

int fm_loop_attach(const char *file, uint64_t offset, uint64_t sizelimit, int sector_size,
                   char *dev, size_t devlen, char *err, size_t errlen)
{
    char off[32];
    char lim[32];
    char sec[16];
    const char *sec_arg = NULL;
    int pass;

    snprintf(off, sizeof off, "%llu", (unsigned long long)offset);
    snprintf(lim, sizeof lim, "%llu", (unsigned long long)sizelimit);
    if (sector_size == 512 || sector_size == 4096) {
        snprintf(sec, sizeof sec, "%d", sector_size);
        sec_arg = sec;
    }
    for (pass = 0; pass < 2; pass++) {
        if (loop_try(file, off, sizelimit ? lim : NULL, pass == 0 ? sec_arg : NULL, 1, dev, devlen,
                     err, errlen) == 0)
            return 0;
        if (loop_try(file, off, sizelimit ? lim : NULL, pass == 0 ? sec_arg : NULL, 0, dev, devlen,
                     err, errlen) == 0)
            return 0;
    }
    return -1;
}

int fm_loop_detach(const char *dev)
{
    int fd;

    if (!dev || strncmp(dev, "/dev/loop", 9) != 0)
        return 0;
    fd = open(dev, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    if (ioctl(fd, LOOP_CLR_FD, 0) != 0) {
        close(fd);
        return -1;
    }
    close(fd);
    return 0;
}

int fm_loop_is_ro(const char *dev)
{
    char path[128];
    FILE *f;
    int c;
    const char *name;

    if (!dev || strncmp(dev, "/dev/", 5) != 0)
        return 0;
    name = strrchr(dev, '/');
    if (!name)
        return 0;
    snprintf(path, sizeof path, "/sys/block/%s/ro", name + 1);
    f = fopen(path, "r");
    if (!f)
        return 0;
    c = fgetc(f);
    fclose(f);
    return c == '1';
}

int fm_mount_fs(const char *dev, const char *target, const char *fstype, uid_t uid, gid_t gid,
                int allow_exec, char *err, size_t errlen)
{
    (void)dev;
    (void)target;
    (void)fstype;
    (void)uid;
    (void)gid;
    (void)allow_exec;
    snprintf(err, errlen, "kernel filesystem drivers are not used");
    return -1;
}

int fm_blkid_type(const char *dev, char *type, size_t typelen, char *label, size_t labellen)
{
    return fm_identify_path(dev, type, typelen, label, labellen);
}

static int dev_is_ro(const char *dev)
{
    struct stat st;
    char path[64];
    FILE *f;
    int c;

    if (stat(dev, &st) != 0 || !S_ISBLK(st.st_mode))
        return 0;
    snprintf(path, sizeof path, "/sys/dev/block/%u:%u/ro", major(st.st_rdev), minor(st.st_rdev));
    f = fopen(path, "r");
    if (!f)
        return 0;
    c = fgetc(f);
    fclose(f);
    return c == '1';
}

int fm_dm_remove(const char *name)
{
    if (!name || !name[0])
        return 0;
    if (!fm_dm_ioctl_exists(name))
        return 0;
    return fm_dm_ioctl_remove(name);
}

int fm_boot_kind(const uint8_t *boot, size_t n)
{
    unsigned bps;
    unsigned spc;

    if (!boot || n < 512 || boot[510] != 0x55 || boot[511] != 0xaa)
        return 0;
    if (memcmp(boot + 3, "NTFS    ", 8) == 0) {
        bps = (unsigned)boot[11] | ((unsigned)boot[12] << 8);
        spc = boot[13];
        if ((bps == 512 || bps == 1024 || bps == 2048 || bps == 4096) && spc != 0 && (spc & (spc - 1)) == 0)
            return 1;
        return 0;
    }
    if (memcmp(boot + 3, "EXFAT   ", 8) == 0)
        return 3;
    if (memcmp(boot + 82, "FAT32   ", 8) == 0)
        return 2;
    return 0;
}

int fm_dm_table(const char *name, const char *table, char *dev, size_t devlen, char *err, size_t errlen)
{
    char node[96];
    int i;

    if (!name || !name[0] || !table || !table[0]) {
        snprintf(err, errlen, "internal error: missing device-mapper target");
        return -1;
    }
    if (fm_dm_ioctl_exists(name))
        fm_dm_remove(name);
    if (fm_dm_ioctl_create(name, table, dev, devlen, err, errlen) != 0)
        return -1;
    snprintf(node, sizeof node, "/dev/mapper/%s", name);
    for (i = 0; i < 20 && access(node, F_OK) != 0; i++)
        usleep(50000);
    if (access(node, F_OK) != 0 || !dev_is_ro(node)) {
        fm_dm_remove(name);
        snprintf(err, errlen, access(node, F_OK) != 0 ? "device-mapper did not create %s" : "%s is not read-only",
                 node);
        return -1;
    }
    snprintf(dev, devlen, "%s", node);
    return 0;
}

int fm_dm_linear(const char *name, const char *blockdev, uint64_t offset, uint64_t length, char *dev,
                 size_t devlen, char *err, size_t errlen)
{
    char table[320];

    if (!blockdev || !blockdev[0]) {
        snprintf(err, errlen, "internal error: missing device-mapper target");
        return -1;
    }
    if (length == 0 || ((offset | length) & 511ull) != 0) {
        snprintf(err, errlen, "partition offset or size is not a multiple of 512 bytes");
        return -1;
    }
    snprintf(table, sizeof table, "0 %llu linear %s %llu\n", (unsigned long long)(length / 512), blockdev,
             (unsigned long long)(offset / 512));
    return fm_dm_table(name, table, dev, devlen, err, errlen);
}
