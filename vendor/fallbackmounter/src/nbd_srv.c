#include "internal.h"

#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/nbd.h>

#ifndef NBD_CMD_WRITE_ZEROES
#define NBD_CMD_WRITE_ZEROES 6
#endif
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>
#include <dirent.h>

/*
 * In-process NBD server. The kernel block device is read-only and never
 * backed by the FUSE file, so partition mounts cannot stall the machine
 * the way a loop device on a FUSE file does.
 */

_Static_assert(sizeof(struct nbd_request) == 28, "nbd request layout");
_Static_assert(sizeof(struct nbd_reply) == 16, "nbd reply layout");

#define FM_NBD_READ_MAX (8u * 1024u * 1024u)

struct nbd_conn {
    int fd;
    int (*pread)(void *ctx, uint8_t *buf, uint32_t len, uint64_t off);
    void *ctx;
};

static int read_full(int fd, void *buf, size_t n)
{
    uint8_t *p = buf;
    size_t got = 0;

    while (got < n) {
        ssize_t r = read(fd, p + got, n - got);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (r == 0)
            return -1;
        got += (size_t)r;
    }
    return 0;
}

static int write_full(int fd, const void *buf, size_t n)
{
    const uint8_t *p = buf;
    size_t put = 0;

    while (put < n) {
        ssize_t w = write(fd, p + put, n - put);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (w == 0)
            return -1;
        put += (size_t)w;
    }
    return 0;
}

static int reply_status(int fd, const struct nbd_request *req, uint32_t err)
{
    struct nbd_reply reply;

    memset(&reply, 0, sizeof reply);
    reply.magic = htobe32(NBD_REPLY_MAGIC);
    reply.error = htobe32(err);
    memcpy(reply.handle, req->handle, sizeof reply.handle);
    return write_full(fd, &reply, sizeof reply);
}

static int drain_bytes(int fd, uint32_t len)
{
    uint8_t buf[65536];

    while (len > 0) {
        uint32_t chunk = len > sizeof buf ? (uint32_t)sizeof buf : len;
        if (read_full(fd, buf, chunk) != 0)
            return -1;
        len -= chunk;
    }
    return 0;
}

static int read_image(fm_image *img, uint8_t *buf, uint32_t len, uint64_t off)
{
    uint32_t got = 0;

    while (got < len) {
        int r = fm_image_pread(img, buf + got, len - got, off + got);
        if (r < 0)
            return -1;
        if (r == 0) {
            /* Nothing more to read. That is expected only past the end of the image, where
               the device is padded to a full sector; inside the image it means the container
               is cut short, and the read has to fail instead of returning zeros. */
            if (off + got < fm_image_size(img))
                return -1;
            break;
        }
        got += (uint32_t)r;
    }
    if (got < len)
        memset(buf + got, 0, len - got);
    return 0;
}

static int serve_one(struct nbd_conn *conn)
{
    struct nbd_request req;
    uint32_t magic;
    uint32_t cmd;
    uint32_t len;
    uint64_t from;
    uint8_t *buf;

    if (read_full(conn->fd, &req, sizeof req) != 0)
        return -1;
    magic = be32toh(req.magic);
    if (magic != NBD_REQUEST_MAGIC)
        return -1;
    cmd = be32toh(req.type) & 0xffffu;
    len = be32toh(req.len);
    from = be64toh(req.from);

    if (cmd == NBD_CMD_DISC)
        return -1;
    if (cmd == NBD_CMD_WRITE) {
        if (drain_bytes(conn->fd, len) != 0)
            return -1;
        return reply_status(conn->fd, &req, EPERM);
    }
    if (cmd != NBD_CMD_READ && cmd != NBD_CMD_FLUSH && cmd != NBD_CMD_TRIM &&
        cmd != NBD_CMD_WRITE_ZEROES)
        return reply_status(conn->fd, &req, EPERM);
    if (cmd != NBD_CMD_READ || len == 0)
        return reply_status(conn->fd, &req, 0);
    if (len > FM_NBD_READ_MAX || (len > 0 && from > UINT64_MAX - len))
        return reply_status(conn->fd, &req, EINVAL);

    /* zeroed: a reader that stops at the end of its volume must not leave heap contents in
       the padding of the last sector */
    buf = calloc(1, len);
    if (!buf)
        return reply_status(conn->fd, &req, ENOMEM);
    if (conn->pread(conn->ctx, buf, len, from) != 0) {
        free(buf);
        return reply_status(conn->fd, &req, EIO);
    }
    if (reply_status(conn->fd, &req, 0) != 0 || write_full(conn->fd, buf, len) != 0) {
        free(buf);
        return -1;
    }
    free(buf);
    return 0;
}

static void *serve_thread(void *arg)
{
    struct nbd_conn *conn = arg;

    while (serve_one(conn) == 0)
        ;
    return NULL;
}

static void close_high_fds(void)
{
    int fd;

    for (fd = 3; fd < 256; fd++)
        close(fd);
}

static int pread_image(void *ctx, uint8_t *buf, uint32_t len, uint64_t off)
{
    return read_image(ctx, buf, len, off);
}

struct vss_read {
    fm_vss *vss;
    int store;
};

static int pread_vss(void *ctx, uint8_t *buf, uint32_t len, uint64_t off)
{
    struct vss_read *vr = ctx;
    return fm_vss_pread(vr->vss, vr->store, buf, len, off);
}

static void child_log(const char *logfile)
{
    int logfd;

    close_high_fds();
    if (!logfile || !logfile[0])
        return;
    logfd = open(logfile, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (logfd < 0)
        return;
    dup2(logfd, STDOUT_FILENO);
    dup2(logfd, STDERR_FILENO);
    if (logfd > 2)
        close(logfd);
}

static int nbd_index_of(const char *dev);
static int nbd_already_bound(const char *devpath);

static int nbd_run(const char *devpath, uint64_t size, int (*pread)(void *, uint8_t *, uint32_t, uint64_t), void *ctx)
{
    struct nbd_conn conn;
    pthread_t thread;
    int sv[2] = {-1, -1};
    int nbd = -1;
    uint64_t advertised;
    int bufsz = 4 * 1024 * 1024;
    int failed = 0;

    advertised = (size + 511ull) & ~511ull;
    if (advertised == 0) {
        fprintf(stderr, "image has no size\n");
        return 1;
    }
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        fprintf(stderr, "socketpair: %s\n", strerror(errno));
        return 1;
    }
    setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof bufsz);
    setsockopt(sv[0], SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof bufsz);
    setsockopt(sv[1], SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof bufsz);
    setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof bufsz);

    conn.fd = sv[1];
    conn.pread = pread;
    conn.ctx = ctx;
    if (pthread_create(&thread, NULL, serve_thread, &conn) != 0) {
        fprintf(stderr, "pthread_create: %s\n", strerror(errno));
        close(sv[0]);
        close(sv[1]);
        return 1;
    }

    nbd = open(devpath, O_RDWR | O_CLOEXEC);
    if (nbd < 0) {
        fprintf(stderr, "open %s: %s\n", devpath, strerror(errno));
        failed = 1;
        goto stop;
    }
    if (nbd_already_bound(devpath)) {
        fprintf(stderr, "%s is already serving a disk\n", devpath);
        failed = 1;
        goto stop;
    }
    ioctl(nbd, NBD_CLEAR_SOCK);
    if (ioctl(nbd, NBD_SET_SOCK, sv[0]) < 0 || ioctl(nbd, NBD_SET_BLKSIZE, 512) < 0 ||
        (ioctl(nbd, NBD_SET_SIZE, (unsigned long)advertised) < 0 &&
         ioctl(nbd, NBD_SET_SIZE_BLOCKS, (unsigned long)(advertised / 512)) < 0) ||
        ioctl(nbd, NBD_SET_FLAGS, NBD_FLAG_HAS_FLAGS | NBD_FLAG_READ_ONLY) < 0 ||
        ioctl(nbd, NBD_SET_TIMEOUT, 60) < 0) {
        fprintf(stderr, "nbd setup: %s\n", strerror(errno));
        ioctl(nbd, NBD_CLEAR_SOCK);
        failed = 1;
        goto stop;
    }

    ioctl(nbd, NBD_DO_IT);
    ioctl(nbd, NBD_CLEAR_SOCK);

stop:
    shutdown(sv[1], SHUT_RDWR);
    pthread_join(thread, NULL);
    if (sv[0] >= 0)
        close(sv[0]);
    if (sv[1] >= 0)
        close(sv[1]);
    if (nbd >= 0)
        close(nbd);
    return failed ? 1 : 0;
}

static int nbd_child(const char *backend, const char *format, const char *devpath, const char *logfile)
{
    char err[FM_ERR_MAX];
    fm_image *img;
    int rc;

    child_log(logfile);
    img = fm_image_open(backend, format, err, sizeof err);
    if (!img) {
        fprintf(stderr, "%s\n", err);
        return 1;
    }
    rc = nbd_run(devpath, fm_image_size(img), pread_image, img);
    fm_image_close(img);
    return rc;
}

struct raid_read {
    fm_raid *raid;
};

static int pread_raid(void *ctx, uint8_t *buf, uint32_t len, uint64_t off)
{
    struct raid_read *rr = ctx;
    return fm_raid_pread(rr->raid, buf, len, off);
}

static int nbd_child_raid(const char *specfile, const char *devpath, const char *logfile)
{
    char err[FM_ERR_MAX];
    fm_raid *raid = NULL;
    struct raid_read rr;
    int rc;

    child_log(logfile);
    if (fm_raid_open_spec(specfile, &raid, err, sizeof err) != 0 || !raid) {
        fprintf(stderr, "%s\n", err[0] ? err : "RAID reconstruction failed");
        fm_raid_close(raid);
        return 1;
    }
    rr.raid = raid;
    rc = nbd_run(devpath, fm_raid_size(raid), pread_raid, &rr);
    fm_raid_close(raid);
    return rc;
}

static int nbd_child_vss(const char *device, int store, const char *devpath, const char *logfile)
{
    char err[FM_ERR_MAX];
    fm_vss *vss = NULL;
    struct vss_read vr;
    int rc;

    child_log(logfile);
    if (fm_vss_open(device, &vss, err, sizeof err) != 0 || !vss) {
        fprintf(stderr, "%s\n", err[0] ? err : "volume has no shadow copy");
        fm_vss_close(vss);
        return 1;
    }
    if (store < 0 || store >= fm_vss_count(vss)) {
        fprintf(stderr, "shadow copy %d is not on this volume\n", store + 1);
        fm_vss_close(vss);
        return 1;
    }
    vr.vss = vss;
    vr.store = store;
    rc = nbd_run(devpath, fm_vss_size(vss), pread_vss, &vr);
    fm_vss_close(vss);
    return rc;
}

struct bde_read {
    fm_bde *bde;
};

static int pread_bde(void *ctx, uint8_t *buf, uint32_t len, uint64_t off)
{
    struct bde_read *br = ctx;
    return fm_bde_pread(br->bde, buf, len, off) < 0 ? -1 : 0;
}

static int nbd_child_bde(const char *device, const char *secret, const char *key_file, const char *devpath,
                         const char *logfile)
{
    char err[FM_ERR_MAX];
    fm_bde *bde = NULL;
    struct bde_read br;
    int rc;

    child_log(logfile);
    if (fm_bde_open(device, secret, key_file, &bde, err, sizeof err) != 0 || !bde) {
        fprintf(stderr, "%s\n", err[0] ? err : "BitLocker volume is locked");
        fm_bde_close(bde);
        return 1;
    }
    br.bde = bde;
    rc = nbd_run(devpath, fm_bde_size(bde), pread_bde, &br);
    fm_bde_close(bde);
    return rc;
}

static int nbd_lock_fd = -1;
static pthread_mutex_t nbd_mu = PTHREAD_MUTEX_INITIALIZER;

static int nbd_sysfs_ull(int index, const char *attr, unsigned long long *out)
{
    char path[64];
    FILE *f;

    snprintf(path, sizeof path, "/sys/block/nbd%d/%s", index, attr);
    f = fopen(path, "r");
    if (!f)
        return -1;
    if (fscanf(f, "%llu", out) != 1) {
        fclose(f);
        return -1;
    }
    fclose(f);
    return 0;
}

static int nbd_is_ro(int index)
{
    unsigned long long ro = 0;

    if (nbd_sysfs_ull(index, "ro", &ro) != 0)
        return 0;
    return ro == 1;
}

static int nbd_node_ready(int index, const char *node)
{
    char path[64];
    char line[64];
    struct stat st;
    unsigned maj = 0, min = 0;
    int fd;
    FILE *f;

    snprintf(path, sizeof path, "/sys/block/nbd%d/dev", index);
    f = fopen(path, "r");
    if (!f)
        return 0;
    if (!fgets(line, (int)sizeof line, f)) {
        fclose(f);
        return 0;
    }
    fclose(f);
    if (sscanf(line, "%u:%u", &maj, &min) != 2)
        return 0;
    if (stat(node, &st) != 0 || !S_ISBLK(st.st_mode))
        return 0;
    if (major(st.st_rdev) != maj || minor(st.st_rdev) != min)
        return 0;
    fd = open(node, O_RDWR | O_CLOEXEC);
    if (fd < 0)
        return 0;
    close(fd);
    return 1;
}

static int nbd_already_bound(const char *devpath)
{
    int index = nbd_index_of(devpath);
    unsigned long long pid = 0;
    unsigned long long sectors = 0;

    if (index < 0)
        return 0;
    if (nbd_sysfs_ull(index, "pid", &pid) == 0 && pid > 0)
        return 1;
    if (nbd_sysfs_ull(index, "size", &sectors) == 0 && sectors > 0)
        return 1;
    return 0;
}

static int load_nbd_module(char *err, size_t errlen)
{
    int i;

    if (access("/sys/block/nbd0/size", F_OK) == 0) {
        fm_ensure_nbd_nodes();
        return 0;
    }
    fm_load_kernel_module("nbd");
    for (i = 0; i < 30 && access("/sys/block/nbd0/size", F_OK) != 0; i++)
        usleep(50000);
    if (access("/sys/block/nbd0/size", F_OK) != 0) {
        snprintf(err, errlen, "the kernel nbd driver is required");
        return -1;
    }
    fm_ensure_nbd_nodes();
    return 0;
}

static void nbd_lock(void)
{
    char path[FM_PATH_MAX];
    int fd;

    pthread_mutex_lock(&nbd_mu);
    snprintf(path, sizeof path, "%s/nbd.lock", fm_state_root());
    fd = open(path, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0)
        return;
    if (flock(fd, LOCK_EX) != 0) {
        close(fd);
        return;
    }
    nbd_lock_fd = fd;
}

void fm_nbd_claim_done(void)
{
    if (nbd_lock_fd >= 0) {
        flock(nbd_lock_fd, LOCK_UN);
        close(nbd_lock_fd);
        nbd_lock_fd = -1;
    }
    pthread_mutex_unlock(&nbd_mu);
}

int fm_nbd_find_free(char *dev, size_t devlen, char *err, size_t errlen)
{
    int i;
    int nodes = 0;

    if (load_nbd_module(err, errlen) != 0)
        return -1;
    nbd_lock();
    if (nbd_lock_fd < 0) {
        fm_nbd_claim_done();
        snprintf(err, errlen, "cannot lock the nbd device list");
        return -1;
    }
    for (i = 0; i < 16; i++) {
        char node[32];
        unsigned long long sectors = 1;

        snprintf(node, sizeof node, "/dev/nbd%d", i);
        if (access(node, F_OK) != 0)
            continue;
        nodes++;
        if (nbd_sysfs_ull(i, "size", &sectors) != 0)
            continue;
        if (sectors != 0)
            continue;
        if (!nbd_node_ready(i, node))
            continue;
        snprintf(dev, devlen, "%s", node);
        return 0;
    }
    fm_nbd_claim_done();
    if (nodes == 0)
        snprintf(err, errlen, "nbd module did not create /dev/nbd devices");
    else
        snprintf(err, errlen, "no free /dev/nbd device (modprobe nbd nbds_max=16)");
    return -1;
}

static int nbd_index_of(const char *dev)
{
    int index = -1;

    if (!dev || sscanf(dev, "/dev/nbd%d", &index) != 1 || index < 0 || index > 255)
        return -1;
    return index;
}

/* The kernel scans a new block device for partitions, and udev then assembles any md array
   whose members are those partitions. Such an array holds the partitions open, and a
   device-mapper map of the same range fails with "Device or resource busy". The array is
   stopped again: this program reads the members itself. Only arrays whose members all lie on
   this nbd device are stopped, so an array of the host is left alone. */
static int slave_on_nbd(const char *slave, const char *base)
{
    size_t n = strlen(base);
    if (strncmp(slave, base, n) != 0)
        return 0;
    return slave[n] == '\0' || slave[n] == 'p';
}

static int md_uses_only(const char *md, const char *base, int *foreign)
{
    char path[160];
    DIR *d;
    struct dirent *de;
    int ours = 0;

    *foreign = 0;
    snprintf(path, sizeof path, "/sys/block/%s/slaves", md);
    d = opendir(path);
    if (!d)
        return 0;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.')
            continue;
        if (slave_on_nbd(de->d_name, base))
            ours++;
        else
            *foreign = 1;
    }
    closedir(d);
    return ours > 0;
}

static void stop_kernel_md_on(const char *base)
{
    DIR *d = opendir("/sys/block");
    struct dirent *de;

    if (!d)
        return;
    while ((de = readdir(d)) != NULL) {
        char node[80];
        int foreign = 0;
        int fd;

        if (strncmp(de->d_name, "md", 2) != 0 || de->d_name[2] < '0' || de->d_name[2] > '9')
            continue;
        if (!md_uses_only(de->d_name, base, &foreign) || foreign)
            continue;
        snprintf(node, sizeof node, "/dev/%s", de->d_name);
        fd = open(node, O_RDONLY | O_CLOEXEC);
        if (fd < 0)
            continue;
        /* STOP_ARRAY */
        ioctl(fd, _IO(0x09, 0x32), 0);
        close(fd);
    }
    closedir(d);
}

static int nbd_has_partitions(const char *base)
{
    char path[80];
    DIR *d;
    struct dirent *de;
    int found = 0;

    snprintf(path, sizeof path, "/sys/block/%s", base);
    d = opendir(path);
    if (!d)
        return 0;
    while ((de = readdir(d)) != NULL) {
        if (slave_on_nbd(de->d_name, base) && de->d_name[strlen(base)] == 'p')
            found = 1;
    }
    closedir(d);
    return found;
}

void fm_nbd_stop_kernel_md(const char *dev)
{
    if (dev && strncmp(dev, "/dev/nbd", 8) == 0)
        stop_kernel_md_on(dev + 5);
}

void fm_nbd_release_kernel(const char *dev)
{
    const char *base;
    int i;
    int saw_part = 0;
    int quiet = 0;

    if (!dev || strncmp(dev, "/dev/nbd", 8) != 0)
        return;
    base = dev + 5;
    /* Partition scan and the udev rule that starts md are not finished when the device
       appears. Wait until the partitions are there and no array of this device remains. */
    for (i = 0; i < 40; i++) {
        if (nbd_has_partitions(base))
            saw_part = 1;
        stop_kernel_md_on(base);
        if (saw_part || i >= 8) {
            int foreign = 0;
            int busy = 0;
            DIR *d = opendir("/sys/block");
            struct dirent *de;
            if (d) {
                while ((de = readdir(d)) != NULL) {
                    if (strncmp(de->d_name, "md", 2) != 0 || de->d_name[2] < '0' || de->d_name[2] > '9')
                        continue;
                    if (md_uses_only(de->d_name, base, &foreign))
                        busy = 1;
                }
                closedir(d);
            }
            if (!busy && (saw_part || i >= 8)) {
                quiet++;
                if (quiet >= 3)
                    return;
            } else {
                quiet = 0;
            }
        }
        usleep(100000);
    }
}

int fm_nbd_wait_connected(const char *dev, pid_t pid, char *err, size_t errlen)
{
    int index = nbd_index_of(dev);
    int i;
    int st = 0;

    if (index < 0) {
        snprintf(err, errlen, "internal error: bad nbd device");
        return -1;
    }
    /* A LUKS key slot is derived before the device is connected. Five million PBKDF2
       iterations take well over the ten seconds this wait used to allow. */
    for (i = 0; i < 1800; i++) {
        unsigned long long sectors = 0;

        if (pid > 0 && waitpid(pid, &st, WNOHANG) == pid) {
            snprintf(err, errlen, "read-only block device failed");
            return -1;
        }
        if (nbd_sysfs_ull(index, "size", &sectors) == 0 && sectors > 0 && nbd_is_ro(index)) {
            fm_nbd_release_kernel(dev);
            return 0;
        }
        usleep(100000);
    }
    snprintf(err, errlen, "timed out waiting for %s", dev);
    return -1;
}

static void log_line(const char *logfile, char *dst, size_t dstlen)
{
    FILE *f;

    dst[0] = '\0';
    if (!logfile)
        return;
    f = fopen(logfile, "r");
    if (!f)
        return;
    if (!fgets(dst, (int)dstlen, f))
        dst[0] = '\0';
    fclose(f);
    fm_trim_trailing(dst);
}

int fm_nbd_serve(const char *backend, const char *format, const char *logfile, char *dev, size_t devlen,
                 pid_t *pid_out, char *err, size_t errlen)
{
    pid_t pid;
    int st = 0;
    char node[32];

    if (!backend || !backend[0] || !dev || devlen < 16) {
        snprintf(err, errlen, "internal error: missing nbd backend");
        return -1;
    }
    if (strncmp(backend, "/dev/nbd", 8) == 0) {
        snprintf(err, errlen, "refusing to serve %s through another nbd device", backend);
        return -1;
    }
    if (fm_nbd_find_free(node, sizeof node, err, errlen) != 0)
        return -1;

    pid = fork();
    if (pid < 0) {
        fm_nbd_claim_done();
        snprintf(err, errlen, "fork: %s", strerror(errno));
        return -1;
    }
    if (pid == 0) {
        signal(SIGHUP, SIG_IGN);
        signal(SIGINT, SIG_IGN);
        signal(SIGPIPE, SIG_IGN);
        setsid();
        _exit(nbd_child(backend, format && format[0] ? format : "auto", node, logfile));
    }

    if (fm_nbd_wait_connected(node, pid, err, errlen) != 0) {
        char msg[400];
        log_line(logfile, msg, sizeof msg);
        if (msg[0])
            snprintf(err, errlen, "read-only block device failed: %s", msg);
        fm_nbd_claim_done();
        fm_nbd_disconnect(node);
        kill(pid, SIGTERM);
        usleep(200000);
        if (waitpid(pid, &st, WNOHANG) == 0) {
            kill(pid, SIGKILL);
            waitpid(pid, &st, 0);
        }
        return -1;
    }
    fm_nbd_claim_done();
    snprintf(dev, devlen, "%s", node);
    if (pid_out)
        *pid_out = pid;
    return 0;
}

int fm_nbd_serve_vss(const char *device, int store, const char *logfile, char *dev, size_t devlen, pid_t *pid_out,
                     char *err, size_t errlen)
{
    pid_t pid;
    int st = 0;
    char node[32];

    if (!device || !device[0] || !dev || devlen < 16) {
        snprintf(err, errlen, "internal error: missing shadow copy device");
        return -1;
    }
    if (fm_nbd_find_free(node, sizeof node, err, errlen) != 0)
        return -1;

    pid = fork();
    if (pid < 0) {
        fm_nbd_claim_done();
        snprintf(err, errlen, "fork: %s", strerror(errno));
        return -1;
    }
    if (pid == 0) {
        signal(SIGHUP, SIG_IGN);
        signal(SIGINT, SIG_IGN);
        signal(SIGPIPE, SIG_IGN);
        setsid();
        _exit(nbd_child_vss(device, store, node, logfile));
    }

    if (fm_nbd_wait_connected(node, pid, err, errlen) != 0) {
        char msg[400];
        log_line(logfile, msg, sizeof msg);
        if (msg[0])
            snprintf(err, errlen, "shadow copy device failed: %s", msg);
        fm_nbd_claim_done();
        fm_nbd_disconnect(node);
        kill(pid, SIGTERM);
        usleep(200000);
        if (waitpid(pid, &st, WNOHANG) == 0) {
            kill(pid, SIGKILL);
            waitpid(pid, &st, 0);
        }
        return -1;
    }
    fm_nbd_claim_done();
    snprintf(dev, devlen, "%s", node);
    if (pid_out)
        *pid_out = pid;
    return 0;
}

int fm_nbd_serve_bde(const char *device, const char *secret, const char *key_file, const char *logfile,
                     char *dev, size_t devlen, pid_t *pid_out, char *err, size_t errlen)
{
    pid_t pid;
    int st = 0;
    char node[32];

    if (!device || !device[0] || !dev || devlen < 16) {
        snprintf(err, errlen, "internal error: missing BitLocker device");
        return -1;
    }
    if (fm_nbd_find_free(node, sizeof node, err, errlen) != 0)
        return -1;

    pid = fork();
    if (pid < 0) {
        fm_nbd_claim_done();
        snprintf(err, errlen, "fork: %s", strerror(errno));
        return -1;
    }
    if (pid == 0) {
        signal(SIGHUP, SIG_IGN);
        signal(SIGINT, SIG_IGN);
        signal(SIGPIPE, SIG_IGN);
        setsid();
        _exit(nbd_child_bde(device, secret, key_file, node, logfile));
    }

    if (fm_nbd_wait_connected(node, pid, err, errlen) != 0) {
        char msg[400];
        log_line(logfile, msg, sizeof msg);
        if (msg[0])
            snprintf(err, errlen, "BitLocker device failed: %s", msg);
        fm_nbd_claim_done();
        fm_nbd_disconnect(node);
        kill(pid, SIGTERM);
        usleep(200000);
        if (waitpid(pid, &st, WNOHANG) == 0) {
            kill(pid, SIGKILL);
            waitpid(pid, &st, 0);
        }
        return -1;
    }
    fm_nbd_claim_done();
    snprintf(dev, devlen, "%s", node);
    if (pid_out)
        *pid_out = pid;
    return 0;
}

int fm_nbd_serve_raid(const char *specfile, const char *logfile, char *dev, size_t devlen, pid_t *pid_out, char *err,
                      size_t errlen)
{
    pid_t pid;
    int st = 0;
    char node[32];

    if (!specfile || !specfile[0] || !dev || devlen < 16) {
        snprintf(err, errlen, "internal error: missing RAID reconstruction spec");
        return -1;
    }
    if (fm_nbd_find_free(node, sizeof node, err, errlen) != 0)
        return -1;

    pid = fork();
    if (pid < 0) {
        fm_nbd_claim_done();
        snprintf(err, errlen, "fork: %s", strerror(errno));
        return -1;
    }
    if (pid == 0) {
        signal(SIGHUP, SIG_IGN);
        signal(SIGINT, SIG_IGN);
        signal(SIGPIPE, SIG_IGN);
        setsid();
        _exit(nbd_child_raid(specfile, node, logfile));
    }

    if (fm_nbd_wait_connected(node, pid, err, errlen) != 0) {
        char msg[400];
        log_line(logfile, msg, sizeof msg);
        if (msg[0])
            snprintf(err, errlen, "RAID reconstruction device failed: %s", msg);
        fm_nbd_claim_done();
        fm_nbd_disconnect(node);
        kill(pid, SIGTERM);
        usleep(200000);
        if (waitpid(pid, &st, WNOHANG) == 0) {
            kill(pid, SIGKILL);
            waitpid(pid, &st, 0);
        }
        return -1;
    }
    fm_nbd_claim_done();
    snprintf(dev, devlen, "%s", node);
    if (pid_out)
        *pid_out = pid;
    return 0;
}

struct luks_read {
    fm_luks *lk;
};

static int pread_luks(void *ctx, uint8_t *buf, uint32_t len, uint64_t off)
{
    struct luks_read *lr = ctx;
    return fm_luks_pread(lr->lk, buf, len, off) < 0 ? -1 : 0;
}

static int nbd_child_luks(const char *device, const char *secret, const char *key_file, const char *devpath,
                          const char *logfile)
{
    char err[FM_ERR_MAX];
    fm_luks *lk;
    struct luks_read lr;
    int rc;

    child_log(logfile);
    lk = fm_luks_open(device, secret, key_file, err, sizeof err);
    if (!lk) {
        fprintf(stderr, "%s\n", err[0] ? err : "LUKS volume is locked");
        return 1;
    }
    lr.lk = lk;
    rc = nbd_run(devpath, fm_luks_size(lk), pread_luks, &lr);
    fm_luks_close(lk);
    return rc;
}

int fm_nbd_serve_luks(const char *device, const char *secret, const char *key_file, const char *logfile, char *dev,
                      size_t devlen, pid_t *pid_out, char *err, size_t errlen)
{
    pid_t pid;
    int st = 0;
    char node[32];

    if (fm_nbd_find_free(node, sizeof node, err, errlen) != 0)
        return -1;
    pid = fork();
    if (pid < 0) {
        fm_nbd_claim_done();
        snprintf(err, errlen, "fork: %s", strerror(errno));
        return -1;
    }
    if (pid == 0) {
        signal(SIGHUP, SIG_IGN);
        signal(SIGINT, SIG_IGN);
        signal(SIGPIPE, SIG_IGN);
        setsid();
        _exit(nbd_child_luks(device, secret, key_file, node, logfile));
    }
    if (fm_nbd_wait_connected(node, pid, err, errlen) != 0) {
        fm_nbd_claim_done();
        fm_nbd_disconnect(node);
        kill(pid, SIGTERM);
        waitpid(pid, &st, 0);
        return -1;
    }
    fm_nbd_claim_done();
    snprintf(dev, devlen, "%s", node);
    if (pid_out)
        *pid_out = pid;
    return 0;
}

struct lvm_read {
    fm_lvm *lv;
    int index;
};

static int pread_lvm(void *ctx, uint8_t *buf, uint32_t len, uint64_t off)
{
    struct lvm_read *lr = ctx;
    return fm_lvm_pread(lr->lv, lr->index, buf, len, off) < 0 ? -1 : 0;
}

static int nbd_child_lvm(const char *devlist, int index, const char *devpath, const char *logfile)
{
    char err[FM_ERR_MAX];
    const char *devs[32];
    char copy[FM_PATH_MAX * 4];
    char *save = NULL;
    char *tok;
    int n = 0;
    fm_lvm *lv;
    struct lvm_read lr;
    int rc;

    child_log(logfile);
    snprintf(copy, sizeof copy, "%s", devlist);
    for (tok = strtok_r(copy, "\n", &save); tok && n < 32; tok = strtok_r(NULL, "\n", &save))
        devs[n++] = tok;
    lv = fm_lvm_open(devs, n, err, sizeof err);
    if (!lv) {
        fprintf(stderr, "%s\n", err[0] ? err : "LVM volume is closed");
        return 1;
    }
    lr.lv = lv;
    lr.index = index;
    rc = nbd_run(devpath, fm_lvm_size(lv, index), pread_lvm, &lr);
    fm_lvm_close(lv);
    return rc;
}

int fm_nbd_serve_lvm(const char **devs, int ndevs, int index, const char *logfile, char *dev, size_t devlen,
                     pid_t *pid_out, char *err, size_t errlen)
{
    pid_t pid;
    int st = 0;
    char node[32];
    char list[FM_PATH_MAX * 4];
    int i;

    list[0] = '\0';
    for (i = 0; i < ndevs; i++) {
        if (i)
            strncat(list, "\n", sizeof list - strlen(list) - 1);
        strncat(list, devs[i], sizeof list - strlen(list) - 1);
    }
    if (fm_nbd_find_free(node, sizeof node, err, errlen) != 0)
        return -1;
    pid = fork();
    if (pid < 0) {
        fm_nbd_claim_done();
        snprintf(err, errlen, "fork: %s", strerror(errno));
        return -1;
    }
    if (pid == 0) {
        signal(SIGHUP, SIG_IGN);
        signal(SIGINT, SIG_IGN);
        signal(SIGPIPE, SIG_IGN);
        setsid();
        _exit(nbd_child_lvm(list, index, node, logfile));
    }
    if (fm_nbd_wait_connected(node, pid, err, errlen) != 0) {
        fm_nbd_claim_done();
        fm_nbd_disconnect(node);
        kill(pid, SIGTERM);
        waitpid(pid, &st, 0);
        return -1;
    }
    fm_nbd_claim_done();
    snprintf(dev, devlen, "%s", node);
    if (pid_out)
        *pid_out = pid;
    return 0;
}

struct ldm_read {
    fm_ldm *ld;
    int index;
};

static int pread_ldm(void *ctx, uint8_t *buf, uint32_t len, uint64_t off)
{
    struct ldm_read *lr = ctx;
    return fm_ldm_pread(lr->ld, lr->index, buf, len, off) < 0 ? -1 : 0;
}

static int nbd_child_ldm(const char *device, int index, const char *devpath, const char *logfile)
{
    char err[FM_ERR_MAX];
    fm_ldm *ld;
    struct ldm_read lr;
    int rc;

    child_log(logfile);
    ld = fm_ldm_open(device, err, sizeof err);
    if (!ld) {
        fprintf(stderr, "%s\n", err[0] ? err : "LDM volume is closed");
        return 1;
    }
    lr.ld = ld;
    lr.index = index;
    rc = nbd_run(devpath, fm_ldm_size(ld, index), pread_ldm, &lr);
    fm_ldm_close(ld);
    return rc;
}

int fm_nbd_serve_ldm(const char *device, int index, const char *logfile, char *dev, size_t devlen, pid_t *pid_out,
                     char *err, size_t errlen)
{
    pid_t pid;
    int st = 0;
    char node[32];

    if (fm_nbd_find_free(node, sizeof node, err, errlen) != 0)
        return -1;
    pid = fork();
    if (pid < 0) {
        fm_nbd_claim_done();
        snprintf(err, errlen, "fork: %s", strerror(errno));
        return -1;
    }
    if (pid == 0) {
        signal(SIGHUP, SIG_IGN);
        signal(SIGINT, SIG_IGN);
        signal(SIGPIPE, SIG_IGN);
        setsid();
        _exit(nbd_child_ldm(device, index, node, logfile));
    }
    if (fm_nbd_wait_connected(node, pid, err, errlen) != 0) {
        fm_nbd_claim_done();
        fm_nbd_disconnect(node);
        kill(pid, SIGTERM);
        waitpid(pid, &st, 0);
        return -1;
    }
    fm_nbd_claim_done();
    snprintf(dev, devlen, "%s", node);
    if (pid_out)
        *pid_out = pid;
    return 0;
}
