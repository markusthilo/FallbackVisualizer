#include "fm.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

int fm_is_root(void)
{
    return geteuid() == 0;
}

static int login_ids(uid_t *uid, gid_t *gid)
{
    FILE *fp;
    unsigned long v;
    char line[256];

    fp = fopen("/proc/self/loginuid", "r");
    if (!fp)
        return -1;
    if (fscanf(fp, "%lu", &v) != 1) {
        fclose(fp);
        return -1;
    }
    fclose(fp);
    if (v == (unsigned long)-1 || v > 0xfffffffful)
        return -1;
    fp = fopen("/etc/passwd", "r");
    if (!fp)
        return -1;
    while (fgets(line, sizeof line, fp)) {
        char *p = line;
        char *uidtxt;
        char *gidtxt;
        int col = 0;
        while (*p && col < 2) {
            if (*p == ':')
                col++;
            p++;
        }
        uidtxt = p;
        while (*p && *p != ':')
            p++;
        if (*p != ':')
            continue;
        *p++ = '\0';
        gidtxt = p;
        while (*p && *p != ':')
            p++;
        *p = '\0';
        if (strtoul(uidtxt, NULL, 10) == v) {
            *uid = (uid_t)v;
            *gid = (gid_t)strtoul(gidtxt, NULL, 10);
            fclose(fp);
            return 0;
        }
    }
    fclose(fp);
    return -1;
}

void fm_invoking_user(uid_t *uid, gid_t *gid)
{
    const char *su = getenv("SUDO_UID");
    const char *sg = getenv("SUDO_GID");
    char *eu = NULL;
    char *eg = NULL;
    unsigned long u;
    unsigned long g;

    if (su && su[0] && sg && sg[0]) {
        u = strtoul(su, &eu, 10);
        g = strtoul(sg, &eg, 10);
        if (eu && *eu == '\0' && eg && *eg == '\0' && u != (unsigned long)-1 && g != (unsigned long)-1) {
            *uid = (uid_t)u;
            *gid = (gid_t)g;
            return;
        }
    }
    if (geteuid() == 0 && login_ids(uid, gid) == 0)
        return;
    *uid = getuid();
    *gid = getgid();
}

static int self_exe(char *buf, size_t len)
{
    ssize_t n = readlink("/proc/self/exe", buf, len - 1);
    if (n < 0 || (size_t)n >= len)
        return -1;
    buf[n] = '\0';
    return 0;
}

int fm_ensure_root(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    if (geteuid() == 0)
        return 0;
    fprintf(stderr, "mount, export, and unmount need root\n");
    return -1;
}

int fm_run_root(const char *const *args)
{
    char exe[PATH_MAX];
    const char *nav[FM_PART_MAX * 2 + 24];
    int n = 0;
    int i;
    int cap = (int)(sizeof nav / sizeof nav[0]) - 1;
    pid_t pid;
    int status = 1;
    if (self_exe(exe, sizeof exe) != 0)
        return 127;
    if (geteuid() != 0) {
        fprintf(stderr, "mount, export, and unmount need root\n");
        return 1;
    }
    nav[n++] = exe;
    for (i = 0; args && args[i] && n < cap; i++)
        nav[n++] = args[i];
    if (args && args[i])
        return 127;
    nav[n] = NULL;
    pid = fork();
    if (pid < 0)
        return 127;
    if (pid == 0) {
        execv(exe, (char *const *)nav);
        _exit(127);
    }
    if (waitpid(pid, &status, 0) < 0)
        return 127;
    if (WIFEXITED(status))
        return WEXITSTATUS(status);
    return 1;
}

const char *fm_version(void)
{
    return FM_VERSION;
}

void fm_human_size(uint64_t n, char *buf, size_t len)
{
    static const char *units[] = {"B", "KiB", "MiB", "GiB", "TiB", "PiB"};
    double v = (double)n;
    int u = 0;

    while (v >= 1024.0 && u < 5) {
        v /= 1024.0;
        u++;
    }
    if (u == 0)
        snprintf(buf, len, "%llu %s", (unsigned long long)n, units[u]);
    else
        snprintf(buf, len, "%.1f %s", v, units[u]);
}

int fm_have_cmd(const char *name)
{
    const char *path;
    const char *cursor;

    if (!name || !name[0])
        return 0;
    if (strchr(name, '/'))
        return access(name, X_OK) == 0;
    path = getenv("PATH");
    if (!path || !path[0])
        path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    cursor = path;
    while (*cursor) {
        char buf[FM_PATH_MAX];
        const char *end = strchr(cursor, ':');
        size_t plen = end ? (size_t)(end - cursor) : strlen(cursor);
        int n;

        if (plen == 0)
            n = snprintf(buf, sizeof buf, "%s", name);
        else
            n = snprintf(buf, sizeof buf, "%.*s/%s", (int)plen, cursor, name);
        if (n > 0 && (size_t)n < sizeof buf && access(buf, X_OK) == 0)
            return 1;
        if (!end)
            break;
        cursor = end + 1;
    }
    return 0;
}

int fm_mkdir_p(const char *path, mode_t mode)
{
    char tmp[FM_PATH_MAX];
    size_t len;
    size_t i;

    if (!path || !path[0])
        return -1;
    len = strlen(path);
    if (len >= sizeof tmp)
        return -1;
    memcpy(tmp, path, len + 1);
    for (i = 1; i < len; i++) {
        if (tmp[i] != '/')
            continue;
        tmp[i] = '\0';
        if (mkdir(tmp, mode) != 0) {
            struct stat st;
            if (errno != EEXIST || lstat(tmp, &st) != 0 || !S_ISDIR(st.st_mode)) {
                tmp[i] = '/';
                return -1;
            }
        }
        tmp[i] = '/';
    }
    if (mkdir(tmp, mode) != 0) {
        struct stat st;
        if (errno != EEXIST || lstat(tmp, &st) != 0 || !S_ISDIR(st.st_mode))
            return -1;
    }
    return 0;
}

int fm_realpath(const char *path, char *out, size_t outlen)
{
    char *rp = realpath(path, NULL);

    if (!rp)
        return -1;
    if (strlen(rp) >= outlen) {
        free(rp);
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(out, rp, strlen(rp) + 1);
    free(rp);
    return 0;
}

int fm_resolve_create(const char *path, char *out, size_t outlen)
{
    char copy[FM_PATH_MAX];
    char parent[FM_PATH_MAX];
    char *slash;
    size_t n;

    if (!path || !path[0] || strlen(path) >= sizeof copy)
        return -1;
    if (fm_realpath(path, out, outlen) == 0)
        return 0;
    memcpy(copy, path, strlen(path) + 1);
    slash = strrchr(copy, '/');
    if (!slash) {
        if (fm_realpath(".", parent, sizeof parent) != 0)
            return -1;
        n = (size_t)snprintf(out, outlen, "%s/%s", parent, copy);
        return n < outlen ? 0 : -1;
    }
    if (slash == copy) {
        n = (size_t)snprintf(out, outlen, "%s", path);
        return n < outlen ? 0 : -1;
    }
    *slash = '\0';
    if (fm_realpath(copy, parent, sizeof parent) != 0)
        return -1;
    n = (size_t)snprintf(out, outlen, "%s/%s", parent, slash + 1);
    return n < outlen ? 0 : -1;
}

int fm_dir_empty(const char *path)
{
    DIR *d = opendir(path);
    struct dirent *de;

    if (!d)
        return -1;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        closedir(d);
        return 0;
    }
    closedir(d);
    return 1;
}

int fm_fs_listed(const char *name)
{
    FILE *f = fopen("/proc/filesystems", "r");
    char line[128];

    if (!f)
        return 0;
    while (fgets(line, sizeof line, f)) {
        char *p = line;
        if (strncmp(p, "nodev", 5) == 0) {
            p += 5;
            while (*p == ' ' || *p == '\t')
                p++;
        } else {
            while (*p == ' ' || *p == '\t')
                p++;
        }
        p[strcspn(p, "\n")] = '\0';
        if (strcmp(p, name) == 0) {
            fclose(f);
            return 1;
        }
    }
    fclose(f);
    return 0;
}

static void capture_fd(int fd, char *dst, size_t dstlen, size_t *used)
{
    char buf[512];
    ssize_t n;

    if (!dst || dstlen == 0)
        return;
    while ((n = read(fd, buf, sizeof buf)) > 0) {
        size_t room = (*used + 1 < dstlen) ? dstlen - 1 - *used : 0;
        size_t take = (size_t)n < room ? (size_t)n : room;
        if (take) {
            memcpy(dst + *used, buf, take);
            *used += take;
            dst[*used] = '\0';
        }
    }
}

int fm_exec(char *const argv[], const char *stdin_data, int *status,
            char *out, size_t outlen, char *err, size_t errlen)
{
    int outp[2] = {-1, -1};
    int errp[2] = {-1, -1};
    int inp[2] = {-1, -1};
    pid_t pid;
    size_t out_used = 0;
    size_t err_used = 0;
    int rc = -1;

    if (out && outlen)
        out[0] = '\0';
    if (err && errlen)
        err[0] = '\0';
    if (pipe(outp) != 0 || pipe(errp) != 0)
        goto done;
    if (stdin_data && pipe(inp) != 0)
        goto done;

    pid = fork();
    if (pid < 0)
        goto done;
    if (pid == 0) {
        if (inp[0] >= 0) {
            dup2(inp[0], STDIN_FILENO);
            close(inp[0]);
            close(inp[1]);
        } else {
            int devnull = open("/dev/null", O_RDONLY);
            if (devnull >= 0) {
                dup2(devnull, STDIN_FILENO);
                close(devnull);
            }
        }
        dup2(outp[1], STDOUT_FILENO);
        dup2(errp[1], STDERR_FILENO);
        close(outp[0]);
        close(outp[1]);
        close(errp[0]);
        close(errp[1]);
        if (inp[0] >= 0)
            close(inp[1]);
        {
            int extra;
            for (extra = 3; extra < 256; extra++)
                close(extra);
        }
        execvp(argv[0], argv);
        _exit(127);
    }

    close(outp[1]);
    outp[1] = -1;
    close(errp[1]);
    errp[1] = -1;
    if (inp[0] >= 0) {
        struct sigaction ignore_pipe;
        struct sigaction previous_pipe;
        close(inp[0]);
        inp[0] = -1;
        memset(&ignore_pipe, 0, sizeof ignore_pipe);
        ignore_pipe.sa_handler = SIG_IGN;
        sigaction(SIGPIPE, &ignore_pipe, &previous_pipe);
        if (stdin_data) {
            size_t left = strlen(stdin_data);
            const char *p = stdin_data;
            while (left) {
                ssize_t w = write(inp[1], p, left);
                if (w < 0) {
                    if (errno == EINTR)
                        continue;
                    break;
                }
                if (w == 0)
                    break;
                p += w;
                left -= (size_t)w;
            }
        }
        close(inp[1]);
        inp[1] = -1;
        sigaction(SIGPIPE, &previous_pipe, NULL);
    }

    {
        struct pollfd pf[2];
        int open_n = 2;
        pf[0].fd = outp[0];
        pf[0].events = POLLIN;
        pf[1].fd = errp[0];
        pf[1].events = POLLIN;
        while (open_n > 0) {
            int pr = poll(pf, 2, -1);
            if (pr < 0) {
                if (errno == EINTR)
                    continue;
                break;
            }
            if (pf[0].revents & (POLLIN | POLLHUP | POLLERR)) {
                char tmp[512];
                ssize_t n = read(outp[0], tmp, sizeof tmp);
                if (n > 0) {
                    size_t room = (out && out_used + 1 < outlen) ? outlen - 1 - out_used : 0;
                    size_t take = (size_t)n < room ? (size_t)n : room;
                    if (out && take) {
                        memcpy(out + out_used, tmp, take);
                        out_used += take;
                        out[out_used] = '\0';
                    }
                } else {
                    close(outp[0]);
                    outp[0] = -1;
                    pf[0].fd = -1;
                    open_n--;
                }
            }
            if (pf[1].revents & (POLLIN | POLLHUP | POLLERR)) {
                char tmp[512];
                ssize_t n = read(errp[0], tmp, sizeof tmp);
                if (n > 0) {
                    size_t room = (err && err_used + 1 < errlen) ? errlen - 1 - err_used : 0;
                    size_t take = (size_t)n < room ? (size_t)n : room;
                    if (err && take) {
                        memcpy(err + err_used, tmp, take);
                        err_used += take;
                        err[err_used] = '\0';
                    }
                } else {
                    close(errp[0]);
                    errp[0] = -1;
                    pf[1].fd = -1;
                    open_n--;
                }
            }
        }
    }

    {
        int st = 0;
        if (waitpid(pid, &st, 0) < 0)
            goto done;
        if (status)
            *status = st;
        rc = 0;
    }

done:
    if (outp[0] >= 0)
        close(outp[0]);
    if (outp[1] >= 0)
        close(outp[1]);
    if (errp[0] >= 0)
        close(errp[0]);
    if (errp[1] >= 0)
        close(errp[1]);
    if (inp[0] >= 0)
        close(inp[0]);
    if (inp[1] >= 0)
        close(inp[1]);
    (void)capture_fd;
    return rc;
}

int fm_exec_ok(char *const argv[], const char *stdin_data, char *err, size_t errlen)
{
    int st = 0;
    char out[1024];

    out[0] = '\0';
    if (fm_exec(argv, stdin_data, &st, out, sizeof out, err, errlen) != 0)
        return -1;
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        if (err && errlen && err[0] == '\0' && out[0])
            snprintf(err, errlen, "%s", out);
        return -1;
    }
    return 0;
}

int fm_rm_tree(const char *path)
{
    struct stat st;

    if (!path || !path[0] || strcmp(path, "/") == 0 || strcmp(path, ".") == 0 || strcmp(path, "..") == 0)
        return -1;
    if (lstat(path, &st) != 0)
        return 0;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                char child[FM_PATH_MAX];
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
                    continue;
                if (snprintf(child, sizeof child, "%s/%s", path, de->d_name) >= (int)sizeof child)
                    continue;
                fm_rm_tree(child);
            }
            closedir(d);
        }
        return rmdir(path) == 0 ? 0 : -1;
    }
    return unlink(path) == 0 ? 0 : -1;
}

void fm_trim_trailing(char *s)
{
    size_t n;
    if (!s)
        return;
    n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' || isspace((unsigned char)s[n - 1]))) {
        s[n - 1] = '\0';
        n--;
    }
}

int fm_write_text(const char *path, const char *text, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    size_t len;
    size_t off = 0;

    if (fd < 0)
        return -1;
    len = strlen(text);
    while (off < len) {
        ssize_t w = write(fd, text + off, len - off);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return -1;
        }
        if (w == 0) {
            close(fd);
            return -1;
        }
        off += (size_t)w;
    }
    if (fsync(fd) != 0) {
        close(fd);
        return -1;
    }
    close(fd);
    return 0;
}

int fm_append_text(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    size_t len;
    size_t off = 0;

    if (fd < 0)
        return -1;
    len = strlen(text);
    while (off < len) {
        ssize_t w = write(fd, text + off, len - off);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return -1;
        }
        if (w == 0) {
            close(fd);
            return -1;
        }
        off += (size_t)w;
    }
    close(fd);
    return 0;
}

uint64_t fm_le64(const uint8_t *p)
{
    uint64_t v = 0;
    int i;
    for (i = 7; i >= 0; i--)
        v = (v << 8) | p[i];
    return v;
}

uint32_t fm_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

uint16_t fm_le16(const uint8_t *p)
{
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

uint64_t fm_be64(const uint8_t *p)
{
    uint64_t v = 0;
    int i;
    for (i = 0; i < 8; i++)
        v = (v << 8) | p[i];
    return v;
}

uint32_t fm_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

uint16_t fm_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static int parse_size(const char *text, const char **end, uint64_t *out, int *partno)
{
    const char *s = text;
    uint64_t v = 0;
    uint64_t mul = 1;
    int hex = 0;
    int digits = 0;
    int blocks = 0;

    if (partno)
        *partno = 0;
    while (*s == ' ' || *s == '\t')
        s++;
    if (*s == 'p' || *s == 'P') {
        uint64_t n = 0;
        if (!partno)
            return -1;
        s++;
        if (*s < '1' || *s > '9')
            return -1;
        while (*s >= '0' && *s <= '9') {
            unsigned d = (unsigned)(*s - '0');
            if (n > (UINT64_MAX - d) / 10u)
                return -1;
            n = n * 10u + d;
            s++;
        }
        if (n == 0 || n > (uint64_t)INT_MAX)
            return -1;
        *partno = (int)n;
        *out = 0;
        *end = s;
        return 0;
    }
    if ((*s == 'b' || *s == 'B') && (s[1] == '0' || (s[1] >= '1' && s[1] <= '9'))) {
        blocks = 1;
        s++;
    }
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        hex = 1;
        s += 2;
    }
    if (!hex && (*s < '0' || *s > '9'))
        return -1;
    if (hex && !isxdigit((unsigned char)*s))
        return -1;
    while ((hex && isxdigit((unsigned char)*s)) || (!hex && *s >= '0' && *s <= '9')) {
        unsigned d = (unsigned)(*s <= '9' ? *s - '0' : (*s >= 'a' ? *s - 'a' + 10 : *s - 'A' + 10));
        if (v > (UINT64_MAX - d) / (hex ? 16u : 10u))
            return -1;
        v = v * (hex ? 16u : 10u) + d;
        digits++;
        s++;
    }
    if (!digits)
        return -1;
    if (*s == 'k' || *s == 'K') {
        mul = 1024ull;
        s++;
        if (*s == 'i' || *s == 'I')
            s++;
        if (*s == 'b' || *s == 'B')
            s++;
    } else if (*s == 'm' || *s == 'M') {
        mul = 1024ull * 1024ull;
        s++;
        if (*s == 'i' || *s == 'I')
            s++;
        if (*s == 'b' || *s == 'B')
            s++;
    } else if (*s == 'g' || *s == 'G') {
        mul = 1024ull * 1024ull * 1024ull;
        s++;
        if (*s == 'i' || *s == 'I')
            s++;
        if (*s == 'b' || *s == 'B')
            s++;
    } else if (*s == 't' || *s == 'T') {
        mul = 1024ull * 1024ull * 1024ull * 1024ull;
        s++;
        if (*s == 'i' || *s == 'I')
            s++;
        if (*s == 'b' || *s == 'B')
            s++;
    } else if (*s == 's' || *s == 'S') {
        mul = 512ull;
        s++;
    }
    if (blocks) {
        if (mul != 1)
            return -1;
        mul = 512ull;
    }
    if (mul != 1 && v > UINT64_MAX / mul)
        return -1;
    *out = v * mul;
    *end = s;
    return 0;
}

int fm_parse_region(const char *text, uint64_t *offset, uint64_t *length, int *partno)
{
    const char *s;
    uint64_t off = 0;
    uint64_t len = 0;
    int part = 0;

    if (!text || !offset || !length)
        return -1;
    if (parse_size(text, &s, &off, &part) != 0)
        return -1;
    while (*s == ' ' || *s == '\t')
        s++;
    if (*s == ':' || *s == '+') {
        s++;
        if (parse_size(s, &s, &len, NULL) != 0 || len == 0)
            return -1;
        while (*s == ' ' || *s == '\t')
            s++;
    }
    if (*s)
        return -1;
    *offset = off;
    *length = len;
    if (partno)
        *partno = part;
    return 0;
}

int fm_parse_part(const char *text, uint64_t *offset, uint64_t *length, int *partno, int *imageno, char *type,
                  size_t typelen)
{
    char left[80];
    const char *start;
    const char *comma;
    const char *fstype;
    const char *spec;
    size_t n;
    uint64_t off = 0;
    uint64_t len = 0;
    int part = 0;
    int image = 0;

    if (!text || !offset || !partno || !type || typelen == 0)
        return -1;
    start = text;
    while (*start == ' ' || *start == '\t')
        start++;
    comma = strchr(start, ',');
    if (!comma || comma == start)
        return -1;
    n = (size_t)(comma - start);
    while (n > 0 && (start[n - 1] == ' ' || start[n - 1] == '\t'))
        n--;
    if (n == 0 || n >= sizeof left)
        return -1;
    memcpy(left, start, n);
    left[n] = '\0';
    spec = left;
    if ((spec[0] == 'i' || spec[0] == 'I') && isdigit((unsigned char)spec[1])) {
        char *end = NULL;
        long v = strtol(spec + 1, &end, 10);
        if (!end || v < 1 || v > 99 || (*end != 'p' && *end != 'P'))
            return -1;
        image = (int)v;
        spec = end;
    }
    fstype = comma + 1;
    while (*fstype == ' ' || *fstype == '\t')
        fstype++;
    n = strlen(fstype);
    while (n > 0 && (fstype[n - 1] == ' ' || fstype[n - 1] == '\t'))
        n--;
    if (n == 0 || n >= typelen || memchr(fstype, ',', n))
        return -1;
    if (fm_parse_region(spec, &off, &len, &part) != 0)
        return -1;
    *offset = off;
    if (length)
        *length = len;
    *partno = part;
    if (imageno)
        *imageno = image;
    memcpy(type, fstype, n);
    type[n] = '\0';
    return 0;
}

void fm_image_stem(const char *path, char *out, size_t outlen)
{
    const char *base;
    char raw[FM_NAME_MAX];
    size_t n;
    size_t i;

    if (!out || outlen == 0)
        return;
    out[0] = '\0';
    if (!path || !path[0]) {
        snprintf(out, outlen, "image");
        return;
    }
    base = strrchr(path, '/');
    base = base ? base + 1 : path;
    snprintf(raw, sizeof raw, "%s", base);
    n = strlen(raw);
    if (n >= 5 && raw[n - 5] == '.' && tolower((unsigned char)raw[n - 4]) == 'e' &&
        tolower((unsigned char)raw[n - 3]) == 'x' && isdigit((unsigned char)raw[n - 2]) &&
        isdigit((unsigned char)raw[n - 1])) {
        raw[n - 5] = '\0';
    } else if (n >= 4 && raw[n - 4] == '.') {
        char kind = (char)tolower((unsigned char)raw[n - 3]);
        if ((kind == 'e' || kind == 's') && isdigit((unsigned char)raw[n - 2]) &&
            isdigit((unsigned char)raw[n - 1]))
            raw[n - 4] = '\0';
    }
    for (i = 0; raw[i] && i + 1 < outlen; i++) {
        unsigned char c = (unsigned char)raw[i];
        if (isalnum(c) || c == '.' || c == '_' || c == '-')
            out[i] = (char)c;
        else
            out[i] = '_';
    }
    out[i] = '\0';
    if (!out[0])
        snprintf(out, outlen, "image");
}

void fm_sanitize_name(const char *in, char *out, size_t outlen)
{
    size_t j = 0;
    size_t i;
    if (outlen == 0)
        return;
    for (i = 0; in[i] && j + 1 < outlen && j < 40; i++) {
        unsigned char c = (unsigned char)in[i];
        if (isalnum(c) || c == '.' || c == '_' || c == '-')
            out[j++] = (char)c;
        else if (c == ' ')
            out[j++] = '_';
    }
    if (j == 0 && outlen > 1) {
        out[0] = 'x';
        j = 1;
    }
    out[j] = '\0';
}
