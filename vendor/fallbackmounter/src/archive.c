#include "internal.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <zlib.h>

int fm_format_wrapped(const char *format)
{
    static const char *names[] = {"gz", "bz2", "xz", "zst", "lz4", "zip", "rar", "7z", "tar", NULL};
    int i;
    if (!format)
        return 0;
    for (i = 0; names[i]; i++) {
        if (strcmp(format, names[i]) == 0)
            return 1;
    }
    return 0;
}

static int stream_format(const char *format)
{
    return format && (strcmp(format, "gz") == 0 || strcmp(format, "bz2") == 0 || strcmp(format, "xz") == 0 ||
                      strcmp(format, "zst") == 0 || strcmp(format, "lz4") == 0);
}

static int archive_format(const char *format)
{
    return format && (strcmp(format, "zip") == 0 || strcmp(format, "rar") == 0 || strcmp(format, "7z") == 0 ||
                      strcmp(format, "tar") == 0);
}

static const char *stream_label(const char *format)
{
    if (strcmp(format, "gz") == 0)
        return "gzip decompressed";
    if (strcmp(format, "bz2") == 0)
        return "bzip2 decompressed";
    if (strcmp(format, "xz") == 0)
        return "xz decompressed";
    if (strcmp(format, "zst") == 0)
        return "zstd decompressed";
    if (strcmp(format, "lz4") == 0)
        return "lz4 decompressed";
    return format;
}

static void note_add(char *note, size_t nlen, const char *text)
{
    size_t n;
    if (!note || !nlen || !text || !text[0])
        return;
    if (!note[0]) {
        snprintf(note, nlen, "%s", text);
        return;
    }
    n = strlen(note);
    if (n + 2 >= nlen)
        return;
    snprintf(note + n, nlen - n, ", then %s", text);
}

static int run_to_in(char *const argv[], int outfd, char *err, size_t errlen, int hide, const char *stdin_text)
{
    int ep[2];
    int inpipe[2] = {-1, -1};
    pid_t pid;
    int st = 0;
    char msg[400];
    size_t n = 0;

    if (pipe2(ep, O_CLOEXEC) != 0) {
        snprintf(err, errlen, "pipe: %s", strerror(errno));
        return -1;
    }
    if (stdin_text && pipe2(inpipe, O_CLOEXEC) != 0) {
        close(ep[0]);
        close(ep[1]);
        snprintf(err, errlen, "pipe: %s", strerror(errno));
        return -1;
    }
    pid = fork();
    if (pid < 0) {
        close(ep[0]);
        close(ep[1]);
        if (inpipe[0] >= 0) {
            close(inpipe[0]);
            close(inpipe[1]);
        }
        snprintf(err, errlen, "fork: %s", strerror(errno));
        return -1;
    }
    if (pid == 0) {
        int devnull;
        if (outfd >= 0)
            dup2(outfd, STDOUT_FILENO);
        else {
            devnull = open("/dev/null", O_WRONLY | O_CLOEXEC);
            if (devnull >= 0)
                dup2(devnull, STDOUT_FILENO);
        }
        dup2(ep[1], STDERR_FILENO);
        if (inpipe[0] >= 0) {
            dup2(inpipe[0], STDIN_FILENO);
        } else {
            devnull = open("/dev/null", O_RDONLY | O_CLOEXEC);
            if (devnull >= 0)
                dup2(devnull, STDIN_FILENO);
        }
        execvp(argv[0], argv);
        _exit(127);
    }
    close(ep[1]);
    if (inpipe[0] >= 0) {
        size_t left;
        const char *p;
        close(inpipe[0]);
        p = stdin_text;
        left = strlen(stdin_text);
        while (left) {
            ssize_t w = write(inpipe[1], p, left);
            if (w < 0) {
                if (errno == EINTR)
                    continue;
                break;
            }
            p += (size_t)w;
            left -= (size_t)w;
        }
        if (write(inpipe[1], "\n", 1) < 0) {
            /* The helper may already have closed stdin. */
        }
        close(inpipe[1]);
    }
    while (n + 1 < sizeof msg) {
        ssize_t r = read(ep[0], msg + n, sizeof msg - 1 - n);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (r == 0)
            goto stderr_done;
        n += (size_t)r;
    }
    /* Keep the first part of the message, but read the rest. Closing the
       pipe here would deliver SIGPIPE to a tool that is still extracting. */
    for (;;) {
        char junk[512];
        ssize_t r = read(ep[0], junk, sizeof junk);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (r == 0)
            break;
    }
stderr_done:
    msg[n] = '\0';
    close(ep[0]);
    for (;;) {
        pid_t w = waitpid(pid, &st, 0);
        if (w == pid)
            break;
        if (w < 0 && errno == EINTR)
            continue;
        snprintf(err, errlen, "%s did not finish", argv[0]);
        return -1;
    }
    fm_trim_trailing(msg);
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0)
        return 0;
    if (hide)
        snprintf(err, errlen, "archive was not opened with this password");
    else if (msg[0])
        snprintf(err, errlen, "%s", msg);
    else if (WIFEXITED(st) && WEXITSTATUS(st) == 127)
        snprintf(err, errlen, "cannot run %s", argv[0]);
    else
        snprintf(err, errlen, "%s failed", argv[0]);
    return -1;
}

static int run_to(char *const argv[], int outfd, char *err, size_t errlen, int hide)
{
    return run_to_in(argv, outfd, err, errlen, hide, NULL);
}

static int inflate_threads(const fm_mount_opts *opt)
{
    long n;
    if (opt && opt->jobs_set && opt->jobs > 0)
        return opt->jobs;
    /* -j 0 and the default both mean one thread per processor. */
    n = sysconf(_SC_NPROCESSORS_ONLN);
    if (n < 1)
        n = 1;
    if (n > 32)
        n = 32;
    return (int)n;
}

static int gunzip_file(const char *src, const char *dest, char *err, size_t errlen)
{
    gzFile in;
    int fd;
    unsigned char *buf;
    int n;

    in = gzopen(src, "rb");
    if (!in) {
        snprintf(err, errlen, "cannot read gzip %s", src);
        return -1;
    }
    /* The default zlib buffer is 8 KiB. A larger one spends more time in inflate. */
    gzbuffer(in, 1024 * 1024);
    buf = malloc(1024 * 1024);
    if (!buf) {
        gzclose(in);
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    fd = open(dest, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        free(buf);
        gzclose(in);
        snprintf(err, errlen, "cannot write %s: %s", dest, strerror(errno));
        return -1;
    }
    while ((n = gzread(in, buf, 1024 * 1024)) > 0) {
        int off = 0;
        while (off < n) {
            ssize_t w = write(fd, buf + off, (size_t)(n - off));
            if (w < 0) {
                if (errno == EINTR)
                    continue;
                close(fd);
                free(buf);
                gzclose(in);
                unlink(dest);
                snprintf(err, errlen, "cannot write decompressed image");
                return -1;
            }
            if (w == 0) {
                close(fd);
                free(buf);
                gzclose(in);
                unlink(dest);
                snprintf(err, errlen, "cannot write decompressed image");
                return -1;
            }
            off += (int)w;
        }
    }
    close(fd);
    free(buf);
    gzclose(in);
    if (n < 0) {
        unlink(dest);
        snprintf(err, errlen, "gzip data is not valid");
        return -1;
    }
    return 0;
}

static int inflate_argv(char **argv, const char *dest, char *err, size_t errlen)
{
    int fd;
    int rc;

    fd = open(dest, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        snprintf(err, errlen, "cannot write %s: %s", dest, strerror(errno));
        return -1;
    }
    rc = run_to(argv, fd, err, errlen, 0);
    close(fd);
    if (rc != 0)
        unlink(dest);
    return rc;
}

static int decompress(const char *format, const char *src, const char *dest, const fm_mount_opts *opt, char *err,
                      size_t errlen)
{
    (void)opt;
    return fm_decompress_file(format, src, dest, err, errlen);
}

static int decompress_unused(const char *format, const char *src, const char *dest, const fm_mount_opts *opt, char *err,
                      size_t errlen)
{
    char threads[16];
    char *argv[8];
    int nthreads = inflate_threads(opt);

    snprintf(threads, sizeof threads, "%d", nthreads);
    if (strcmp(format, "gz") == 0) {
        if (nthreads > 1 && fm_have_cmd("pigz")) {
            argv[0] = "pigz";
            argv[1] = "-dc";
            argv[2] = "-p";
            argv[3] = threads;
            argv[4] = (char *)src;
            argv[5] = NULL;
            if (inflate_argv(argv, dest, err, errlen) == 0)
                return 0;
        }
        return gunzip_file(src, dest, err, errlen);
    }
    if (strcmp(format, "bz2") == 0) {
        if (nthreads > 1 && fm_have_cmd("lbzip2")) {
            argv[0] = "lbzip2";
            argv[1] = "-dc";
            argv[2] = "-n";
            argv[3] = threads;
            argv[4] = (char *)src;
            argv[5] = NULL;
            if (inflate_argv(argv, dest, err, errlen) == 0)
                return 0;
        } else if (nthreads > 1 && fm_have_cmd("pbzip2")) {
            argv[0] = "pbzip2";
            argv[1] = "-dc";
            argv[2] = "-p";
            argv[3] = threads;
            argv[4] = (char *)src;
            argv[5] = NULL;
            if (inflate_argv(argv, dest, err, errlen) == 0)
                return 0;
        }
        if (!fm_have_cmd("bzip2")) {
            snprintf(err, errlen, "bzip2 is required to read this image");
            return -1;
        }
        argv[0] = "bzip2";
        argv[1] = "-dc";
        argv[2] = (char *)src;
        argv[3] = NULL;
        return inflate_argv(argv, dest, err, errlen);
    }
    if (strcmp(format, "xz") == 0) {
        if (!fm_have_cmd("xz")) {
            snprintf(err, errlen, "xz is required to read this image");
            return -1;
        }
        argv[0] = "xz";
        argv[1] = "-T";
        argv[2] = threads;
        argv[3] = "-dc";
        argv[4] = (char *)src;
        argv[5] = NULL;
        return inflate_argv(argv, dest, err, errlen);
    }
    if (strcmp(format, "zst") == 0) {
        if (!fm_have_cmd("zstd")) {
            snprintf(err, errlen, "zstd is required to read this image");
            return -1;
        }
        /* zstd decompresses one frame on one core and warns if threads are requested. */
        argv[0] = "zstd";
        argv[1] = "-dc";
        argv[2] = (char *)src;
        argv[3] = NULL;
        return inflate_argv(argv, dest, err, errlen);
    }
    if (strcmp(format, "lz4") == 0) {
        if (!fm_have_cmd("lz4")) {
            snprintf(err, errlen, "lz4 is required to read this image");
            return -1;
        }
        argv[0] = "lz4";
        argv[1] = "-dc";
        argv[2] = (char *)src;
        argv[3] = NULL;
        return inflate_argv(argv, dest, err, errlen);
    }
    snprintf(err, errlen, "cannot decompress %s", format);
    return -1;
}

static int dir_nonempty(const char *dir)
{
    DIR *d = opendir(dir);
    struct dirent *de;
    if (!d)
        return 0;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") != 0 && strcmp(de->d_name, "..") != 0) {
            closedir(d);
            return 1;
        }
    }
    closedir(d);
    return 0;
}

static int reset_dir(const char *dest)
{
    fm_rm_tree(dest);
    return fm_mkdir_p(dest, 0700);
}

static int try_7z(const char *src, const char *dest, const char *pass, int threads, char *err, size_t errlen)
{
    char outarg[FM_PATH_MAX];
    char mt[32];
    char *argv[10];
    int n = 0;
    int rc;

    if (!fm_have_cmd("7z"))
        return 1;
    if (threads < 1)
        threads = 1;
    snprintf(mt, sizeof mt, "-mmt=%d", threads);
    argv[n++] = "7z";
    argv[n++] = "x";
    argv[n++] = "-y";
    argv[n++] = "-bd";
    argv[n++] = mt;
    if (pass && pass[0])
        argv[n++] = "-p";
    if (snprintf(outarg, sizeof outarg, "-o%s", dest) >= (int)sizeof outarg)
        return -1;
    argv[n++] = outarg;
    argv[n++] = (char *)src;
    argv[n] = NULL;
    rc = run_to_in(argv, -1, err, errlen, pass && pass[0], pass && pass[0] ? pass : NULL);
    return rc;
}

static int try_bsdtar(const char *src, const char *dest, const char *pass, int threads, char *err, size_t errlen)
{
    char *argv[10];
    int n = 0;
    const char *phrase = pass && pass[0] ? pass : "fm-no-passphrase";

    (void)threads;
    if (!fm_have_cmd("bsdtar"))
        return 1;
    /* A passphrase is always passed. Without one, bsdtar prompts and an
       encrypted zip never returns. An ordinary archive still extracts. */
    argv[n++] = "bsdtar";
    argv[n++] = "-x";
    argv[n++] = "-f";
    argv[n++] = (char *)src;
    argv[n++] = "-C";
    argv[n++] = (char *)dest;
    argv[n++] = "--passphrase";
    argv[n++] = (char *)phrase;
    argv[n] = NULL;
    return run_to(argv, -1, err, errlen, pass && pass[0]);
}

static int try_unrar(const char *src, const char *dest, const char *pass, int threads, char *err, size_t errlen)
{
    char passarg[600];
    char mt[32];
    char *argv[10];
    int n = 0;
    int rc;

    if (!fm_have_cmd("unrar"))
        return 1;
    if (threads < 1)
        threads = 1;
    snprintf(mt, sizeof mt, "-mt%d", threads);
    argv[n++] = "unrar";
    argv[n++] = "x";
    argv[n++] = "-y";
    argv[n++] = mt;
    if (pass && pass[0])
        snprintf(passarg, sizeof passarg, "-p");
    else
        snprintf(passarg, sizeof passarg, "-p-");
    argv[n++] = passarg;
    argv[n++] = (char *)src;
    argv[n++] = (char *)dest;
    argv[n] = NULL;
    rc = run_to_in(argv, -1, err, errlen, pass && pass[0], pass && pass[0] ? pass : NULL);
    memset(passarg, 0, sizeof passarg);
    return rc;
}

static int try_unzip(const char *src, const char *dest, const char *pass, int threads, char *err, size_t errlen)
{
    char *argv[10];
    int n = 0;

    (void)threads;
    if (!fm_have_cmd("unzip"))
        return 1;
    argv[n++] = "unzip";
    argv[n++] = "-o";
    argv[n++] = "-d";
    argv[n++] = (char *)dest;
    argv[n++] = (char *)src;
    argv[n] = NULL;
    return run_to_in(argv, -1, err, errlen, pass && pass[0], pass && pass[0] ? pass : NULL);
}

static int try_tar(const char *src, const char *dest, const char *pass, int threads, char *err, size_t errlen)
{
    char *argv[6];

    (void)threads;
    if (pass && pass[0])
        return 1;
    if (!fm_have_cmd("tar"))
        return 1;
    argv[0] = "tar";
    argv[1] = "-xf";
    argv[2] = (char *)src;
    argv[3] = "-C";
    argv[4] = (char *)dest;
    argv[5] = NULL;
    return run_to(argv, -1, err, errlen, 0);
}

static int extract_once(const char *fmt, const char *src, const char *dest, const char *pass, int threads, char *err,
                        size_t errlen)
{
    (void)threads;
    if (reset_dir(dest) != 0) {
        snprintf(err, errlen, "cannot create %s", dest);
        return -1;
    }
    if (fm_extract_archive(fmt, src, dest, pass, err, errlen) == 0 && dir_nonempty(dest))
        return 0;
    if (!err[0])
        snprintf(err, errlen, "cannot extract %s", fmt ? fmt : "archive");
    return -1;
}

static int under_root(const char *root, const char *path)
{
    size_t n = strlen(root);
    if (strncmp(path, root, n) != 0)
        return 0;
    return path[n] == '\0' || path[n] == '/';
}

static int link_escapes(const char *root_real, const char *linkpath)
{
    char target[FM_PATH_MAX];
    char resolved[FM_PATH_MAX];
    ssize_t n = readlink(linkpath, target, sizeof target - 1);

    if (n < 0)
        return 1;
    target[n] = '\0';
    if (target[0] == '/')
        return !under_root(root_real, target);
    if (fm_realpath(linkpath, resolved, sizeof resolved) != 0)
        return 0;
    return !under_root(root_real, resolved);
}

static void confine_dir(const char *root_real, const char *dir, int depth)
{
    DIR *d;
    struct dirent *de;

    if (depth > 64)
        return;
    d = opendir(dir);
    if (!d)
        return;
    while ((de = readdir(d)) != NULL) {
        char path[FM_PATH_MAX];
        struct stat st;
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        if (snprintf(path, sizeof path, "%s/%s", dir, de->d_name) >= (int)sizeof path)
            continue;
        if (lstat(path, &st) != 0)
            continue;
        if (S_ISLNK(st.st_mode)) {
            if (link_escapes(root_real, path))
                unlink(path);
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            char resolved[FM_PATH_MAX];
            if (fm_realpath(path, resolved, sizeof resolved) != 0 || !under_root(root_real, resolved)) {
                fm_rm_tree(path);
                continue;
            }
            confine_dir(root_real, path, depth + 1);
        }
    }
    closedir(d);
}

static void confine(const char *root)
{
    char real[FM_PATH_MAX];
    if (fm_realpath(root, real, sizeof real) != 0)
        return;
    confine_dir(real, root, 0);
}

static void hand_extracted(const char *path, uid_t uid, gid_t gid)
{
    struct stat st;
    DIR *d;
    struct dirent *de;

    if (lstat(path, &st) != 0)
        return;
    if (S_ISLNK(st.st_mode)) {
        lchown(path, uid, gid);
        return;
    }
    if (S_ISDIR(st.st_mode)) {
        chmod(path, 0555);
        chown(path, uid, gid);
        d = opendir(path);
        if (!d)
            return;
        while ((de = readdir(d)) != NULL) {
            char child[FM_PATH_MAX];
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
                continue;
            if (snprintf(child, sizeof child, "%s/%s", path, de->d_name) >= (int)sizeof child)
                continue;
            hand_extracted(child, uid, gid);
        }
        closedir(d);
        return;
    }
    chmod(path, 0444);
    chown(path, uid, gid);
}

static void give_extracted(const char *root)
{
    uid_t uid;
    gid_t gid;
    fm_invoking_user(&uid, &gid);
    hand_extracted(root, uid, gid);
}

static int disk_ext(const char *name)
{
    static const char *exts[] = {".dd",  ".raw", ".img",   ".bin", ".iso", ".e01", ".ex01", ".s01",
                                 ".aff", ".vmdk", ".vdi",  ".vhd", ".vhdx", ".qcow", ".qcow2", ".qed",
                                 ".hdd", ".dmg", ".xva", NULL};
    const char *dot = strrchr(name, '.');
    int i;
    if (!dot)
        return 0;
    for (i = 0; exts[i]; i++) {
        const char *a = dot;
        const char *b = exts[i];
        while (*a && *b && tolower((unsigned char)*a) == *b) {
            a++;
            b++;
        }
        if (*a == '\0' && *b == '\0')
            return 1;
    }
    return 0;
}

static uint64_t rd_le(const uint8_t *p, int n)
{
    uint64_t v = 0;
    int i;
    for (i = 0; i < n; i++)
        v |= (uint64_t)p[i] << (8 * i);
    return v;
}

/* 1: this boot sector describes a volume the file actually contains.
   0: it describes a larger volume, as an NTFS $Boot file does.
  -1: not a sized filesystem boot sector. */
static int boot_volume_fits(const uint8_t *b, ssize_t n, uint64_t filesz)
{
    uint64_t bps;
    uint64_t sectors = 0;
    int known = 0;
    if (n < 512)
        return -1;
    bps = rd_le(b + 0x0B, 2);
    if (bps < 512 || bps > 4096 || (bps & (bps - 1)) != 0)
        return -1;
    if (memcmp(b + 3, "NTFS    ", 8) == 0 && n >= 0x30) {
        sectors = rd_le(b + 0x28, 8);
        known = 1;
    } else if (memcmp(b + 3, "EXFAT   ", 8) == 0 && n >= 0x50) {
        sectors = rd_le(b + 0x48, 8);
        known = 1;
    } else if (memcmp(b + 3, "-FVE-FS-", 8) == 0) {
        return filesz >= 1024ull * 1024ull ? 1 : 0;
    } else if (b[0] == 0xEB || b[0] == 0xE9) {
        uint64_t tot16 = rd_le(b + 0x13, 2);
        uint64_t tot32 = rd_le(b + 0x20, 4);
        sectors = tot16 ? tot16 : tot32;
        known = sectors > 0;
    }
    if (!known)
        return -1;
    if (sectors < 8 || sectors > UINT64_MAX / bps)
        return 0;
    return filesz >= sectors * bps ? 1 : 0;
}

static int disk_signature(const char *path)
{
    uint8_t b[4096];
    uint8_t iso[5];
    struct stat st;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    ssize_t n;
    uint64_t filesz = 0;
    int boot;
    if (fd < 0)
        return 0;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0)
        filesz = (uint64_t)st.st_size;
    n = pread(fd, b, sizeof b, 0);
    if (pread(fd, iso, sizeof iso, 0x8001) == (ssize_t)sizeof iso && memcmp(iso, "CD001", 5) == 0) {
        close(fd);
        return 1;
    }
    close(fd);
    boot = n >= 512 ? boot_volume_fits(b, n, filesz) : -1;
    if (boot == 0)
        return 0;
    if (boot == 1)
        return 1;
    /* A bare 0x55AA in a few kilobytes is a boot sector copied out of a
       volume, not a disk image. $Boot on NTFS is 8192 bytes. */
    if (n >= 512 && b[510] == 0x55 && b[511] == 0xAA)
        return filesz >= 64ull * 1024ull;
    if (n >= 520 && memcmp(b + 512, "EFI PART", 8) == 0)
        return filesz >= 64ull * 1024ull;
    if (n >= 6 && memcmp(b, "LUKS\xba\xbe", 6) == 0)
        return filesz >= 1024ull * 1024ull;
    if (n >= 4 && (memcmp(b, "XFSB", 4) == 0 || memcmp(b, "hsqs", 4) == 0))
        return filesz >= 64ull * 1024ull;
    if (n >= 1080 && (uint16_t)(b[1080] | (b[1081] << 8)) == 0xEF53)
        return filesz >= 64ull * 1024ull;
    return 0;
}

static int disk_rank(const char *path, const char *name, char *fmt, size_t fmtlen)
{
    char err[64];
    if (fm_detect_format(path, fmt, fmtlen, NULL, err, sizeof err) != 0)
        return 0;
    if (fm_format_wrapped(fmt))
        return 2;
    if (fm_qemu_name(fmt) || strcmp(fmt, "ewf") == 0 || strcmp(fmt, "aff") == 0 || strcmp(fmt, "iso") == 0 ||
        strcmp(fmt, "split") == 0)
        return 3;
    if (strcmp(fmt, "raw") == 0 && (disk_ext(name) || disk_signature(path)))
        return 1;
    return 0;
}

struct pick {
    char path[FM_PATH_MAX];
    char format[16];
    uint64_t size;
    int rank;
    int files;
};

static void consider(struct pick *best, const char *path, const char *name, uint64_t size)
{
    char fmt[16];
    int rank = disk_rank(path, name, fmt, sizeof fmt);
    best->files++;
    if (rank > best->rank || (rank > 0 && rank == best->rank && size > best->size)) {
        best->rank = rank;
        best->size = size;
        snprintf(best->path, sizeof best->path, "%s", path);
        snprintf(best->format, sizeof best->format, "%s", fmt);
    }
}

static void walk_files(const char *dir, struct pick *best, int depth)
{
    DIR *d;
    struct dirent *de;
    if (depth > 64)
        return;
    d = opendir(dir);
    if (!d)
        return;
    while ((de = readdir(d)) != NULL) {
        char path[FM_PATH_MAX];
        struct stat st;
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        if (snprintf(path, sizeof path, "%s/%s", dir, de->d_name) >= (int)sizeof path)
            continue;
        if (lstat(path, &st) != 0)
            continue;
        if (S_ISLNK(st.st_mode))
            continue;
        if (S_ISDIR(st.st_mode)) {
            walk_files(path, best, depth + 1);
            continue;
        }
        if (S_ISREG(st.st_mode))
            consider(best, path, de->d_name, (uint64_t)st.st_size);
    }
    closedir(d);
}

static int hex_name(const char *s)
{
    if (!s || !s[0])
        return 0;
    while (*s) {
        if (!isxdigit((unsigned char)*s))
            return 0;
        s++;
    }
    return 1;
}

static int count_hex_dir(const char *dir)
{
    DIR *d = opendir(dir);
    struct dirent *de;
    int n = 0;
    if (!d)
        return 0;
    while ((de = readdir(d)) != NULL) {
        char path[FM_PATH_MAX];
        struct stat st;
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        if (!hex_name(de->d_name) || strlen(de->d_name) >= 64) {
            closedir(d);
            return 0;
        }
        if (snprintf(path, sizeof path, "%s/%s", dir, de->d_name) >= (int)sizeof path) {
            closedir(d);
            return 0;
        }
        if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode)) {
            closedir(d);
            return 0;
        }
        n++;
    }
    closedir(d);
    return n;
}

struct xva_find {
    int have_xml;
    char dir[FM_PATH_MAX];
    int chunks;
};

static void find_xva(const char *dir, struct xva_find *found, int depth)
{
    DIR *d;
    struct dirent *de;
    if (depth > 64)
        return;
    d = opendir(dir);
    if (!d)
        return;
    while ((de = readdir(d)) != NULL) {
        char path[FM_PATH_MAX];
        struct stat st;
        int n;
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        if (snprintf(path, sizeof path, "%s/%s", dir, de->d_name) >= (int)sizeof path)
            continue;
        if (lstat(path, &st) != 0)
            continue;
        if (S_ISREG(st.st_mode) && strcmp(de->d_name, "ova.xml") == 0)
            found->have_xml = 1;
        if (!S_ISDIR(st.st_mode))
            continue;
        n = count_hex_dir(path);
        if (n > found->chunks) {
            found->chunks = n;
            snprintf(found->dir, sizeof found->dir, "%s", path);
        }
        find_xva(path, found, depth + 1);
    }
    closedir(d);
}

static int cmp_chunk(const void *a, const void *b)
{
    return strcmp(a, b);
}

static int assemble_xva(const char *dir, int nchunks, const char *dest, char *err, size_t errlen)
{
    char (*names)[64];
    DIR *d;
    struct dirent *de;
    int n = 0;
    int out;
    int i;
    char *buf;

    names = calloc((size_t)nchunks, 64);
    if (!names) {
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    d = opendir(dir);
    if (!d) {
        free(names);
        snprintf(err, errlen, "cannot read %s", dir);
        return -1;
    }
    while ((de = readdir(d)) != NULL && n < nchunks) {
        if (!hex_name(de->d_name) || strlen(de->d_name) >= 64)
            continue;
        snprintf(names[n], 64, "%s", de->d_name);
        n++;
    }
    closedir(d);
    qsort(names, (size_t)n, 64, cmp_chunk);
    out = open(dest, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    buf = malloc(1024 * 1024);
    if (out < 0 || !buf) {
        if (out >= 0)
            close(out);
        free(buf);
        free(names);
        snprintf(err, errlen, "cannot write %s", dest);
        return -1;
    }
    for (i = 0; i < n; i++) {
        char path[FM_PATH_MAX];
        int in;
        ssize_t r;
        if (snprintf(path, sizeof path, "%s/%s", dir, names[i]) >= (int)sizeof path)
            continue;
        in = open(path, O_RDONLY | O_CLOEXEC);
        if (in < 0) {
            close(out);
            free(buf);
            free(names);
            unlink(dest);
            snprintf(err, errlen, "cannot read %s", path);
            return -1;
        }
        while ((r = read(in, buf, 1024 * 1024)) > 0) {
            ssize_t off = 0;
            while (off < r) {
                ssize_t w = write(out, buf + off, (size_t)(r - off));
                if (w < 0) {
                    if (errno == EINTR)
                        continue;
                    close(in);
                    close(out);
                    free(buf);
                    free(names);
                    unlink(dest);
                    snprintf(err, errlen, "cannot write Xen XVA image");
                    return -1;
                }
                if (w == 0) {
                    close(in);
                    close(out);
                    free(buf);
                    free(names);
                    unlink(dest);
                    snprintf(err, errlen, "cannot write Xen XVA image");
                    return -1;
                }
                off += w;
            }
        }
        close(in);
        if (r < 0) {
            close(out);
            free(buf);
            free(names);
            unlink(dest);
            snprintf(err, errlen, "cannot read %s", path);
            return -1;
        }
    }
    close(out);
    free(buf);
    free(names);
    return n > 0 ? 0 : -1;
}

static int copy_out(char *out, size_t outlen, const char *path, char *err, size_t errlen)
{
    if (snprintf(out, outlen, "%s", path) >= (int)outlen) {
        snprintf(err, errlen, "path is too long");
        return -1;
    }
    return 0;
}

static int extract_with_passwords(const char *fmt, const char *src, const char *dest, const fm_mount_opts *opt,
                                  char *err, size_t errlen)
{
    int i;
    char typed[512];
    int t;
    int threads = inflate_threads(opt);

    if (extract_once(fmt, src, dest, NULL, threads, err, errlen) == 0)
        return 0;
    if (err[0] && strstr(err, "need bsdtar"))
        return -1;
    if (opt && opt->passphrase && opt->passphrase[0] &&
        extract_once(fmt, src, dest, opt->passphrase, threads, err, errlen) == 0)
        return 0;
    for (i = 0; opt && opt->passphrases && i < opt->npassphrases; i++) {
        if (!opt->passphrases[i] || !opt->passphrases[i][0])
            continue;
        if (extract_once(fmt, src, dest, opt->passphrases[i], threads, err, errlen) == 0)
            return 0;
    }
    for (t = 0; t < 3; t++) {
        typed[0] = '\0';
        if (!opt || !opt->ask_secret ||
            opt->ask_secret("password for archive", typed, sizeof typed, opt->ask_ctx) != 0 || !typed[0]) {
            memset(typed, 0, sizeof typed);
            break;
        }
        if (extract_once(fmt, src, dest, typed, threads, err, errlen) == 0) {
            memset(typed, 0, sizeof typed);
            return 0;
        }
        memset(typed, 0, sizeof typed);
    }
    if (err[0] && strstr(err, "pass"))
        snprintf(err, errlen, "encrypted archive was not opened; use --passphrase or --pass-list");
    else if (!err[0])
        snprintf(err, errlen, "cannot extract %s; use --passphrase or --pass-list", fmt);
    return -1;
}

int fm_unwrap(const char *source, const char *workdir, const fm_mount_opts *opt, char *out, size_t outlen,
              int *is_tree, char *format, size_t formatlen, char *note, size_t notelen, char *err, size_t errlen)
{
    char current[FM_PATH_MAX];
    int layer;

    if (!source || !workdir || !out || !is_tree || !format || !err) {
        if (err && errlen)
            snprintf(err, errlen, "missing archive arguments");
        return -1;
    }
    err[0] = '\0';
    format[0] = '\0';
    if (note && notelen)
        note[0] = '\0';
    *is_tree = 0;
    if (snprintf(current, sizeof current, "%s", source) >= (int)sizeof current) {
        snprintf(err, errlen, "path is too long");
        return -1;
    }
    for (layer = 0; layer < 6; layer++) {
        char detected[16];
        char errlocal[FM_ERR_MAX];
        uint64_t size = 0;
        errlocal[0] = '\0';
        if (fm_detect_format(current, detected, sizeof detected, &size, errlocal, sizeof errlocal) != 0) {
            snprintf(err, errlen, "%s", errlocal[0] ? errlocal : "cannot read image");
            return -1;
        }
        if (stream_format(detected)) {
            char dest[FM_PATH_MAX];
            if (snprintf(dest, sizeof dest, "%s/layer%d", workdir, layer) >= (int)sizeof dest) {
                snprintf(err, errlen, "path is too long");
                return -1;
            }
            if (decompress(detected, current, dest, opt, err, errlen) != 0)
                return -1;
            note_add(note, notelen, stream_label(detected));
            snprintf(current, sizeof current, "%s", dest);
            continue;
        }
        if (archive_format(detected)) {
            char dest[FM_PATH_MAX];
            struct xva_find xva;
            struct pick best;
            if (snprintf(dest, sizeof dest, "%s/unpacked%d", workdir, layer) >= (int)sizeof dest) {
                snprintf(err, errlen, "path is too long");
                return -1;
            }
            if (extract_with_passwords(detected, current, dest, opt, err, errlen) != 0)
                return -1;
            confine(dest);
            give_extracted(dest);
            memset(&xva, 0, sizeof xva);
            find_xva(dest, &xva, 0);
            if (xva.have_xml && xva.chunks > 0) {
                char raw[FM_PATH_MAX];
                if (snprintf(raw, sizeof raw, "%s/xva%d.raw", workdir, layer) >= (int)sizeof raw) {
                    snprintf(err, errlen, "path is too long");
                    return -1;
                }
                if (assemble_xva(xva.dir, xva.chunks, raw, err, errlen) != 0)
                    return -1;
                note_add(note, notelen, "Xen XVA");
                snprintf(current, sizeof current, "%s", raw);
                continue;
            }
            memset(&best, 0, sizeof best);
            walk_files(dest, &best, 0);
            if (best.rank > 0) {
                char msg[256];
                const char *rel = best.path + strlen(dest);
                if (*rel == '/')
                    rel++;
                snprintf(msg, sizeof msg, "%s member %s", detected, rel[0] ? rel : best.path);
                note_add(note, notelen, msg);
                snprintf(current, sizeof current, "%s", best.path);
                continue;
            }
            if (best.files <= 0) {
                snprintf(err, errlen, "archive is empty");
                return -1;
            }
            {
                char msg[64];
                snprintf(msg, sizeof msg, "%d file%s", best.files, best.files == 1 ? "" : "s");
                note_add(note, notelen, msg);
            }
            *is_tree = 1;
            snprintf(format, formatlen, "%s", detected);
            return copy_out(out, outlen, dest, err, errlen);
        }
        if (strcmp(detected, "iso") == 0)
            note_add(note, notelen, "ISO 9660 image");
        snprintf(format, formatlen, "%s", detected);
        return copy_out(out, outlen, current, err, errlen);
    }
    snprintf(err, errlen, "archive nesting is too deep");
    return -1;
}

int fm_container_kind(const char *path)
{
    char fmt[16];
    char err[64];

    if (!path || !path[0] || fm_detect_format(path, fmt, sizeof fmt, NULL, err, sizeof err) != 0)
        return 0;
    if (fm_format_wrapped(fmt))
        return 1;
    if (fm_qemu_name(fmt) || strcmp(fmt, "iso") == 0 || strcmp(fmt, "ewf") == 0 || strcmp(fmt, "aff") == 0)
        return 2;
    if (strcmp(fmt, "raw") == 0 && disk_signature(path))
        return 2;
    return 0;
}

static int ends_ci(const char *name, const char *suf)
{
    size_t n;
    size_t s;
    size_t i;
    if (!name || !suf)
        return 0;
    n = strlen(name);
    s = strlen(suf);
    if (n < s)
        return 0;
    for (i = 0; i < s; i++) {
        if (tolower((unsigned char)name[n - s + i]) != tolower((unsigned char)suf[i]))
            return 0;
    }
    return 1;
}

int fm_unknown_container(const char *path)
{
    static const char *exts[] = {".zip", ".7z",  ".rar", ".tar", ".gz",  ".tgz", ".bz2", ".xz",
                                 ".lz4", ".zst", ".cab", ".iso", NULL};
    struct stat st;
    const char *base;
    int i;

    if (!path || !path[0] || fm_container_kind(path) != 0)
        return 0;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 512)
        return 0;
    if (disk_signature(path))
        return 1;
    base = strrchr(path, '/');
    base = base ? base + 1 : path;
    if (disk_ext(base))
        return 1;
    for (i = 0; exts[i]; i++) {
        if (ends_ci(base, exts[i]))
            return 1;
    }
    return 0;
}

static void payload_name(const char *src, const char *fmt, char *out, size_t outlen)
{
    const char *base = strrchr(src, '/');
    size_t n;

    base = base ? base + 1 : src;
    if (!base[0])
        base = "payload";
    snprintf(out, outlen, "%s", base);
    n = strlen(out);
    if (strcmp(fmt, "gz") == 0 && ends_ci(out, ".tgz") && n > 4) {
        out[n - 4] = '\0';
        if (strlen(out) + 4 < outlen)
            memcpy(out + strlen(out), ".tar", 5);
        return;
    }
    if (ends_ci(out, ".gz") || ends_ci(out, ".xz") || ends_ci(out, ".bz2")) {
        char *dot = strrchr(out, '.');
        if (dot && dot != out)
            *dot = '\0';
    } else if (ends_ci(out, ".zst") || ends_ci(out, ".lz4")) {
        char *dot = strrchr(out, '.');
        if (dot && dot != out)
            *dot = '\0';
    }
    if (!out[0])
        snprintf(out, outlen, "payload");
}

int fm_extract_layer(const char *src, const char *destdir, const fm_mount_opts *opt, char *err, size_t errlen)
{
    char fmt[16];
    char errlocal[FM_ERR_MAX];

    if (!src || !destdir || !err || errlen == 0)
        return -1;
    err[0] = '\0';
    errlocal[0] = '\0';
    if (fm_detect_format(src, fmt, sizeof fmt, NULL, errlocal, sizeof errlocal) != 0) {
        snprintf(err, errlen, "%s", errlocal[0] ? errlocal : "cannot read archive");
        return -1;
    }
    if (stream_format(fmt)) {
        char name[256];
        char dest[FM_PATH_MAX];
        payload_name(src, fmt, name, sizeof name);
        if (snprintf(dest, sizeof dest, "%s/%s", destdir, name) >= (int)sizeof dest) {
            snprintf(err, errlen, "path is too long");
            return -1;
        }
        if (decompress(fmt, src, dest, opt, err, errlen) != 0)
            return -1;
        give_extracted(destdir);
        return 0;
    }
    if (!archive_format(fmt)) {
        snprintf(err, errlen, "not an archive");
        return -1;
    }
    if (extract_with_passwords(fmt, src, destdir, opt, err, errlen) != 0)
        return -1;
    confine(destdir);
    give_extracted(destdir);
    return 0;
}
