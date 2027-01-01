#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include "fv.h"
#include "json.h"
#include "util.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

struct image {
    char *path;
    char *name;
    char *stem;
    char *folder;
    long long size;
};

struct module {
    char *path;
    char *binary;
    char *artefact_type;
    char *main_category;
    char *sub_category;
};

static char g_err[512];
static char g_profile[32] = "forensic";

static int profile_skip(const char *type)
{
    if (!type)
        return 0;
    if (strcmp(g_profile, "fast") == 0)
        return strcmp(type, "ocr-text") == 0 || strcmp(type, "strings-file") == 0 || strcmp(type, "sha512-file") == 0 ||
               strcmp(type, "image-hash") == 0 || strcmp(type, "video-thumb") == 0 || strcmp(type, "language-file") == 0 ||
               strcmp(type, "edonkey-file") == 0;
    if (strcmp(g_profile, "triage") == 0)
        return strcmp(type, "ocr-text") == 0 || strcmp(type, "video-thumb") == 0;
    return 0;
}

static void set_err(const char *msg)
{
    snprintf(g_err, sizeof g_err, "%s", msg ? msg : "processing failed");
}

static const char *env_or(const char *name, const char *fallback)
{
    const char *value = getenv(name);
    return value && value[0] ? value : fallback;
}

static const char *mounter_bin(void)
{
    const char *env = getenv("FV_MOUNTER");

    if (env && env[0])
        return env;
    if (access("/usr/bin/fv-export", X_OK) == 0)
        return "/usr/bin/fv-export";
    if (access("build/fv-export", X_OK) == 0)
        return "build/fv-export";
    return "fv-export";
}

static int is_dir(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

static int is_file(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

static int mkdir_p(const char *path)
{
    char tmp[4096];
    size_t n;
    size_t i;

    if (!path || !path[0] || strlen(path) >= sizeof tmp)
        return -1;
    snprintf(tmp, sizeof tmp, "%s", path);
    n = strlen(tmp);
    for (i = 1; i < n; i++) {
        if (tmp[i] != '/')
            continue;
        tmp[i] = '\0';
        if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
            return -1;
        tmp[i] = '/';
    }
    return mkdir(tmp, 0755) == 0 || errno == EEXIST ? 0 : -1;
}

static int rmtree(const char *path)
{
    DIR *d;
    struct dirent *de;

    if (!path || !path[0])
        return -1;
    d = opendir(path);
    if (!d)
        return errno == ENOENT ? 0 : -1;
    while ((de = readdir(d)) != NULL) {
        char child[4096];
        struct stat st;
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        if (snprintf(child, sizeof child, "%s/%s", path, de->d_name) >= (int)sizeof child) {
            closedir(d);
            return -1;
        }
        if (lstat(child, &st) != 0)
            continue;
        if (S_ISDIR(st.st_mode)) {
            if (rmtree(child) != 0) {
                closedir(d);
                return -1;
            }
        } else if (unlink(child) != 0) {
            closedir(d);
            return -1;
        }
    }
    closedir(d);
    return rmdir(path);
}

static char *read_file(const char *path, size_t *out_n)
{
    FILE *fp;
    char *buf;
    long size;

    fp = fopen(path, "r");
    if (!fp)
        return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    size = ftell(fp);
    if (size < 0 || size > 16 * 1024 * 1024) {
        fclose(fp);
        return NULL;
    }
    rewind(fp);
    buf = malloc((size_t)size + 1);
    if (!buf) {
        fclose(fp);
        return NULL;
    }
    if (fread(buf, 1, (size_t)size, fp) != (size_t)size) {
        free(buf);
        fclose(fp);
        return NULL;
    }
    fclose(fp);
    buf[size] = '\0';
    if (out_n)
        *out_n = (size_t)size;
    return buf;
}

static int write_text(const char *path, const char *text)
{
    FILE *fp = fopen(path, "w");
    if (!fp)
        return -1;
    if (fputs(text, fp) < 0) {
        fclose(fp);
        return -1;
    }
    return fclose(fp) == 0 ? 0 : -1;
}

static int write_json_file(const char *path, const char *text)
{
    char tmp[4096];
    if (snprintf(tmp, sizeof tmp, "%s.tmp", path) >= (int)sizeof tmp)
        return -1;
    if (write_text(tmp, text) != 0)
        return -1;
    return rename(tmp, path);
}

static void now_iso(char *out, size_t n)
{
    time_t t = time(NULL);
    struct tm tm;
    gmtime_r(&t, &tm);
    strftime(out, n, "%Y-%m-%dT%H:%M:%SZ", &tm);
}

static int run_capture(char *const argv[], fv_buf *out, fv_buf *err, int *status)
{
    int outp[2];
    int errp[2];
    pid_t pid;
    struct pollfd pf[2];
    int alive = 2;
    int rc = 0;

    fv_buf_init(out);
    fv_buf_init(err);
    if (pipe(outp) != 0 || pipe(errp) != 0)
        return -1;
    pid = fork();
    if (pid < 0) {
        close(outp[0]);
        close(outp[1]);
        close(errp[0]);
        close(errp[1]);
        return -1;
    }
    if (pid == 0) {
        dup2(outp[1], STDOUT_FILENO);
        dup2(errp[1], STDERR_FILENO);
        close(outp[0]);
        close(outp[1]);
        close(errp[0]);
        close(errp[1]);
        execvp(argv[0], argv);
        _exit(127);
    }
    close(outp[1]);
    close(errp[1]);
    fcntl(outp[0], F_SETFL, O_NONBLOCK);
    fcntl(errp[0], F_SETFL, O_NONBLOCK);
    pf[0].fd = outp[0];
    pf[0].events = POLLIN;
    pf[1].fd = errp[0];
    pf[1].events = POLLIN;
    while (alive > 0) {
        int i;
        int pr = poll(pf, 2, -1);
        if (pr < 0) {
            if (errno == EINTR)
                continue;
            rc = -1;
            break;
        }
        for (i = 0; i < 2; i++) {
            fv_buf *dest = i == 0 ? out : err;
            if (pf[i].fd < 0)
                continue;
            if (!(pf[i].revents & (POLLIN | POLLHUP | POLLERR)))
                continue;
            for (;;) {
                char buf[4096];
                ssize_t n = read(pf[i].fd, buf, sizeof buf);
                if (n > 0) {
                    if (fv_buf_add(dest, buf, (size_t)n) != 0) {
                        rc = -1;
                        alive = 0;
                        break;
                    }
                    continue;
                }
                if (n < 0 && errno == EINTR)
                    continue;
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
                    break;
                close(pf[i].fd);
                pf[i].fd = -1;
                pf[i].events = 0;
                alive--;
                break;
            }
        }
    }
    if (pf[0].fd >= 0)
        close(pf[0].fd);
    if (pf[1].fd >= 0)
        close(pf[1].fd);
    if (waitpid(pid, status, 0) < 0)
        return -1;
    return rc;
}

static int ends_ewf(const char *name)
{
    const char *dot = strrchr(name, '.');
    char ext[8];
    size_t i;
    if (!dot)
        return 0;
    for (i = 0; dot[i] && i < sizeof ext - 1; i++)
        ext[i] = (char)tolower((unsigned char)dot[i]);
    ext[i] = '\0';
    return strcmp(ext, ".e01") == 0 || strcmp(ext, ".ex01") == 0 || strcmp(ext, ".s01") == 0;
}

static int ends_ufdr(const char *name)
{
    const char *dot = strrchr(name, '.');
    char ext[8];
    size_t i;
    if (!dot)
        return 0;
    for (i = 0; dot[i] && i < sizeof ext - 1; i++)
        ext[i] = (char)tolower((unsigned char)dot[i]);
    ext[i] = '\0';
    return strcmp(ext, ".ufdr") == 0;
}

static int is_ufdr_source(const char *path, const char *name)
{
    char report[4096];
    if (is_file(path) && ends_ufdr(name))
        return 1;
    if (!is_dir(path))
        return 0;
    if (snprintf(report, sizeof report, "%s/report.xml", path) >= (int)sizeof report)
        return 0;
    return is_file(report);
}

static const char *ufdr_bin(void)
{
    if (access("/usr/bin/fv-ufdr", X_OK) == 0)
        return "/usr/bin/fv-ufdr";
    if (access("build/fv-ufdr", X_OK) == 0)
        return "build/fv-ufdr";
    return "fv-ufdr";
}

static void image_stem(const char *name, char *out, size_t n)
{
    const char *dot = strrchr(name, '.');
    size_t len = dot ? (size_t)(dot - name) : strlen(name);
    if (len >= n)
        len = n - 1;
    memcpy(out, name, len);
    out[len] = '\0';
}

static int is_export(const char *path)
{
    DIR *d = opendir(path);
    struct dirent *de;
    if (!d)
        return 0;
    while ((de = readdir(d)) != NULL) {
        char child[4096];
        if (de->d_name[0] == '.')
            continue;
        if (snprintf(child, sizeof child, "%s/%s", path, de->d_name) >= (int)sizeof child)
            continue;
        if (strstr(de->d_name, "_info.json") || strcmp(de->d_name, "files.csv") == 0 ||
            strcmp(de->d_name, "files.sqlite") == 0) {
            closedir(d);
            return 1;
        }
        if (!is_dir(child))
            continue;
        if (strncmp(de->d_name, "meta-", 5) == 0 || strstr(de->d_name, "_meta_") ||
            strncmp(de->d_name, "span_meta_", 10) == 0) {
            closedir(d);
            return 1;
        }
    }
    closedir(d);
    return 0;
}

static int is_partition(const char *path)
{
    char export_dir[4096];

    if (!path || !is_dir(path))
        return 0;
    if (is_export(path))
        return 1;
    if (snprintf(export_dir, sizeof export_dir, "%s/export", path) >= (int)sizeof export_dir)
        return 0;
    return is_export(export_dir);
}

static int rename_carved_dirs(const char *path)
{
    DIR *d;
    struct dirent *de;
    struct {
        char **v;
        size_t n;
        size_t cap;
    } names;
    size_t i;

    memset(&names, 0, sizeof names);
    d = opendir(path);
    if (!d)
        return -1;
    while ((de = readdir(d)) != NULL) {
        char **nv;
        char *copy;
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        if (names.n == names.cap) {
            size_t cap = names.cap ? names.cap * 2 : 16;
            nv = realloc(names.v, cap * sizeof *nv);
            if (!nv) {
                closedir(d);
                for (i = 0; i < names.n; i++)
                    free(names.v[i]);
                free(names.v);
                return -1;
            }
            names.v = nv;
            names.cap = cap;
        }
        copy = strdup(de->d_name);
        if (!copy) {
            closedir(d);
            for (i = 0; i < names.n; i++)
                free(names.v[i]);
            free(names.v);
            return -1;
        }
        names.v[names.n++] = copy;
    }
    closedir(d);
    for (i = 0; i < names.n; i++) {
        char child[4096];
        char dest[4096];
        struct stat st;
        if (snprintf(child, sizeof child, "%s/%s", path, names.v[i]) >= (int)sizeof child)
            continue;
        if (lstat(child, &st) != 0)
            continue;
        if (!S_ISDIR(st.st_mode))
            continue;
        if (strcmp(names.v[i], ".carved") == 0) {
            if (snprintf(dest, sizeof dest, "%s/carved", path) >= (int)sizeof dest)
                continue;
            if (!is_dir(dest) && rename(child, dest) != 0)
                continue;
            snprintf(child, sizeof child, "%s", dest);
        }
        rename_carved_dirs(child);
    }
    for (i = 0; i < names.n; i++)
        free(names.v[i]);
    free(names.v);
    return 0;
}

static int add_image(struct image **list, size_t *n, size_t *cap, const char *path, const char *folder)
{
    struct image *nv;
    struct stat st;
    char stem[256];
    size_t i;

    if (stat(path, &st) != 0)
        return 0;
    for (i = 0; i < *n; i++) {
        if (strcmp((*list)[i].path, path) == 0)
            return 0;
    }
    if (*n == *cap) {
        size_t next = *cap ? *cap * 2 : 8;
        nv = realloc(*list, next * sizeof **list);
        if (!nv)
            return -1;
        *list = nv;
        *cap = next;
    }
    image_stem(strrchr(path, '/') ? strrchr(path, '/') + 1 : path, stem, sizeof stem);
    for (i = 0; i < *n; i++) {
        if (strcmp((*list)[i].stem, stem) == 0) {
            const char *slash = strrchr(path, '/');
            const char *parent = path;
            if (slash && slash > path) {
                const char *p = slash - 1;
                while (p > path && *p != '/')
                    p--;
                parent = *p == '/' ? p + 1 : path;
                snprintf(stem, sizeof stem, "%.*s_%s", (int)(slash - parent), parent, (*list)[i].stem);
            }
            break;
        }
    }
    (*list)[*n].path = fv_strdup(path);
    (*list)[*n].name = fv_strdup(strrchr(path, '/') ? strrchr(path, '/') + 1 : path);
    (*list)[*n].stem = fv_strdup(stem);
    (*list)[*n].folder = fv_strdup(folder);
    (*list)[*n].size = (long long)st.st_size;
    if (!(*list)[*n].path || !(*list)[*n].name || !(*list)[*n].stem || !(*list)[*n].folder)
        return -1;
    (*n)++;
    return 0;
}

static int scan_ewf(const char *folder, int level, struct image **list, size_t *n, size_t *cap)
{
    DIR *d = opendir(folder);
    struct dirent *de;
    if (!d)
        return 0;
    while ((de = readdir(d)) != NULL) {
        char path[4096];
        if (de->d_name[0] == '.')
            continue;
        if (snprintf(path, sizeof path, "%s/%s", folder, de->d_name) >= (int)sizeof path)
            continue;
        if ((is_file(path) && (ends_ewf(de->d_name) || ends_ufdr(de->d_name))) || is_ufdr_source(path, de->d_name)) {
            char real[4096];
            if (!realpath(path, real))
                snprintf(real, sizeof real, "%s", path);
            if (add_image(list, n, cap, real, folder) != 0) {
                closedir(d);
                return -1;
            }
        } else if (level < 2 && is_dir(path)) {
            if (scan_ewf(path, level + 1, list, n, cap) != 0) {
                closedir(d);
                return -1;
            }
        }
    }
    closedir(d);
    return 0;
}

static int collect_roots(char ***roots, size_t *n)
{
    const char *raw = getenv("FV_IMAGE_ROOT");
    char *copy;
    char *tok;
    char *save = NULL;
    size_t cap = 0;

    *roots = NULL;
    *n = 0;
    if (!raw || !raw[0])
        raw = is_dir("/images") ? "/images" : "";
    if (!raw[0])
        return 0;
    copy = fv_strdup(raw);
    if (!copy)
        return -1;
    for (tok = strtok_r(copy, ":", &save); tok; tok = strtok_r(NULL, ":", &save)) {
        DIR *d;
        struct dirent *de;
        int children = 0;
        if (!is_dir(tok))
            continue;
        d = opendir(tok);
        if (!d)
            continue;
        while ((de = readdir(d)) != NULL) {
            char path[4096];
            if (de->d_name[0] == '.')
                continue;
            if (snprintf(path, sizeof path, "%s/%s", tok, de->d_name) >= (int)sizeof path)
                continue;
            if (is_dir(path))
                children++;
        }
        closedir(d);
        if (children && strcmp(strrchr(tok, '/') ? strrchr(tok, '/') + 1 : tok, "images") == 0) {
            d = opendir(tok);
            if (!d)
                continue;
            while ((de = readdir(d)) != NULL) {
                char path[4096];
                char real[4096];
                char **nv;
                if (de->d_name[0] == '.')
                    continue;
                if (snprintf(path, sizeof path, "%s/%s", tok, de->d_name) >= (int)sizeof path)
                    continue;
                if (!is_dir(path))
                    continue;
                if (!realpath(path, real))
                    snprintf(real, sizeof real, "%s", path);
                if (*n == cap) {
                    cap = cap ? cap * 2 : 4;
                    nv = realloc(*roots, cap * sizeof **roots);
                    if (!nv) {
                        closedir(d);
                        free(copy);
                        return -1;
                    }
                    *roots = nv;
                }
                (*roots)[(*n)++] = fv_strdup(real);
            }
            closedir(d);
        } else {
            char real[4096];
            char **nv;
            if (!realpath(tok, real))
                snprintf(real, sizeof real, "%s", tok);
            if (*n == cap) {
                cap = cap ? cap * 2 : 4;
                nv = realloc(*roots, cap * sizeof **roots);
                if (!nv) {
                    free(copy);
                    return -1;
                }
                *roots = nv;
            }
            (*roots)[(*n)++] = fv_strdup(real);
        }
    }
    free(copy);
    return 0;
}

static int discover(struct image **list, size_t *n)
{
    char **roots = NULL;
    size_t nr = 0;
    size_t cap = 0;
    size_t i;

    *list = NULL;
    *n = 0;
    if (collect_roots(&roots, &nr) != 0)
        return -1;
    for (i = 0; i < nr; i++) {
        if (scan_ewf(roots[i], 1, list, n, &cap) != 0) {
            free(roots[i]);
            return -1;
        }
        free(roots[i]);
    }
    free(roots);
    return 0;
}

static int print_discover(void)
{
    struct image *list = NULL;
    size_t n = 0;
    size_t i;
    if (discover(&list, &n) != 0)
        return 1;
    fputc('[', stdout);
    for (i = 0; i < n; i++) {
        if (i)
            fputc(',', stdout);
        printf("{\"path\":");
        {
            fv_buf b;
            fv_buf_init(&b);
            fv_buf_json_string(&b, list[i].path);
            fputs(b.d, stdout);
            fv_buf_free(&b);
        }
        printf(",\"name\":");
        {
            fv_buf b;
            fv_buf_init(&b);
            fv_buf_json_string(&b, list[i].name);
            fputs(b.d, stdout);
            fv_buf_free(&b);
        }
        printf(",\"stem\":");
        {
            fv_buf b;
            fv_buf_init(&b);
            fv_buf_json_string(&b, list[i].stem);
            fputs(b.d, stdout);
            fv_buf_free(&b);
        }
        printf(",\"folder\":");
        {
            fv_buf b;
            fv_buf_init(&b);
            fv_buf_json_string(&b, list[i].folder);
            fputs(b.d, stdout);
            fv_buf_free(&b);
        }
        printf(",\"size\":%lld}", list[i].size);
        free(list[i].path);
        free(list[i].name);
        free(list[i].stem);
        free(list[i].folder);
    }
    fputs("]\n", stdout);
    free(list);
    return 0;
}

static int hash_capture(char *const argv[], char *out, size_t n)
{
    fv_buf stdout_buf;
    fv_buf stderr_buf;
    int status = 0;
    size_t i;

    if (run_capture(argv, &stdout_buf, &stderr_buf, &status) != 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fv_buf_free(&stdout_buf);
        fv_buf_free(&stderr_buf);
        return -1;
    }
    for (i = 0; i < stdout_buf.n && i < n - 1 && isxdigit((unsigned char)stdout_buf.d[i]); i++)
        out[i] = (char)tolower((unsigned char)stdout_buf.d[i]);
    out[i] = '\0';
    fv_buf_free(&stdout_buf);
    fv_buf_free(&stderr_buf);
    return out[0] ? 0 : -1;
}

static int hash_file(const char *tool, const char *path, char *out, size_t n)
{
    const char *gpu = getenv("FV_GPU");
    char *gpu_argv[4];
    char *cpu_argv[] = {(char *)tool, (char *)path, NULL};

    if (gpu && gpu[0] == '1' && access("/usr/bin/fv-hash-gpu", X_OK) == 0) {
        gpu_argv[0] = (char *)"fv-hash-gpu";
        if (strcmp(tool, "md5sum") == 0)
            gpu_argv[1] = (char *)"md5";
        else if (strcmp(tool, "sha1sum") == 0)
            gpu_argv[1] = (char *)"sha1";
        else
            gpu_argv[1] = (char *)"sha256";
        gpu_argv[2] = (char *)path;
        gpu_argv[3] = NULL;
        if (hash_capture(gpu_argv, out, n) == 0)
            return 0;
    }
    return hash_capture(cpu_argv, out, n);
}

static int probe_image(const char *path)
{
    const char *name = strrchr(path, '/') ? strrchr(path, '/') + 1 : path;
    char *argv[] = {(char *)mounter_bin(), "probe", "-j", (char *)path, NULL};
    if (is_ufdr_source(path, name)) {
        argv[0] = (char *)ufdr_bin();
    }
    fv_buf out;
    fv_buf err;
    int status = 0;
    if (run_capture(argv, &out, &err, &status) != 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "%s", err.d ? err.d : "probe failed\n");
        fv_buf_free(&out);
        fv_buf_free(&err);
        return 1;
    }
    fputs(out.d ? out.d : "{}\n", stdout);
    fv_buf_free(&out);
    fv_buf_free(&err);
    return 0;
}

static char *module_dir(void)
{
    const char *env = getenv("FV_MODULES");
    if (env && env[0])
        return fv_strdup(env);
    if (is_dir("build/modules"))
        return fv_strdup("build/modules");
    return fv_strdup("/usr/lib/fallbackvisualizer/modules");
}

static int load_modules(struct module **out, size_t *n)
{
    char *dir = module_dir();
    DIR *d;
    struct dirent *de;
    size_t cap = 0;

    *out = NULL;
    *n = 0;
    if (!dir)
        return -1;
    d = opendir(dir);
    if (!d) {
        fprintf(stderr, "cannot open module directory %s\n", dir);
        free(dir);
        return -1;
    }
    while ((de = readdir(d)) != NULL) {
        char path[4096];
        char *argv[3];
        fv_buf stdout_buf;
        fv_buf stderr_buf;
        int status = 0;
        fv_json *json;
        struct module *nv;
        if (strncmp(de->d_name, "fv-mod-", 7) != 0)
            continue;
        if (snprintf(path, sizeof path, "%s/%s", dir, de->d_name) >= (int)sizeof path)
            continue;
        if (!is_file(path) || access(path, X_OK) != 0)
            continue;
        argv[0] = path;
        argv[1] = "--info";
        argv[2] = NULL;
        if (run_capture(argv, &stdout_buf, &stderr_buf, &status) != 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            fprintf(stderr, "%s --info failed\n", de->d_name);
            fv_buf_free(&stdout_buf);
            fv_buf_free(&stderr_buf);
            closedir(d);
            free(dir);
            return -1;
        }
        json = fv_json_parse(stdout_buf.d ? stdout_buf.d : "", stdout_buf.n);
        fv_buf_free(&stdout_buf);
        fv_buf_free(&stderr_buf);
        if (!json) {
            fprintf(stderr, "%s --info is not json\n", de->d_name);
            closedir(d);
            free(dir);
            return -1;
        }
        if (*n == cap) {
            cap = cap ? cap * 2 : 8;
            nv = realloc(*out, cap * sizeof **out);
            if (!nv) {
                fv_json_free(json);
                closedir(d);
                free(dir);
                return -1;
            }
            *out = nv;
        }
        (*out)[*n].path = fv_strdup(path);
        (*out)[*n].binary = fv_strdup(de->d_name);
        (*out)[*n].artefact_type = fv_strdup(fv_json_string(fv_json_object_get(json, "artefact_type")));
        (*out)[*n].main_category = fv_strdup(fv_json_string(fv_json_object_get(json, "main_category")));
        (*out)[*n].sub_category = fv_strdup(fv_json_string(fv_json_object_get(json, "sub_category")));
        fv_json_free(json);
        if (!(*out)[*n].path || !(*out)[*n].artefact_type) {
            closedir(d);
            free(dir);
            return -1;
        }
        (*n)++;
    }
    closedir(d);
    free(dir);
    return *n ? 0 : -1;
}

static int print_modules(void)
{
    struct module *mods = NULL;
    size_t n = 0;
    size_t i;
    if (load_modules(&mods, &n) != 0)
        return 1;
    fputc('[', stdout);
    for (i = 0; i < n; i++) {
        char *argv[] = {mods[i].path, "--info", NULL};
        fv_buf out;
        fv_buf err;
        int status = 0;
        if (i)
            fputc(',', stdout);
        if (run_capture(argv, &out, &err, &status) == 0 && out.d) {
            size_t len = out.n;
            while (len && (out.d[len - 1] == '\n' || out.d[len - 1] == '\r'))
                len--;
            fwrite(out.d, 1, len, stdout);
        }
        fv_buf_free(&out);
        fv_buf_free(&err);
        free(mods[i].path);
        free(mods[i].binary);
        free(mods[i].artefact_type);
        free(mods[i].main_category);
        free(mods[i].sub_category);
    }
    fputs("]\n", stdout);
    free(mods);
    return 0;
}

static int count_module_hits(const char *dir)
{
    DIR *d = opendir(dir);
    struct dirent *de;
    int n = 0;
    if (!d)
        return 0;
    while ((de = readdir(d)) != NULL) {
        char path[4096];
        if (de->d_name[0] == '.')
            continue;
        if (snprintf(path, sizeof path, "%s/%s", dir, de->d_name) >= (int)sizeof path)
            continue;
        if (is_dir(path))
            n++;
    }
    closedir(d);
    return n;
}

static int run_modules(const char *export_dir, const char *work, fv_buf *modules_json, int *artefacts)
{
    struct module *mods = NULL;
    size_t n = 0;
    size_t i;

    int first = 1;

    *artefacts = 0;
    fv_buf_init(modules_json);
    fv_buf_putc(modules_json, '[');
    if (load_modules(&mods, &n) != 0) {
        set_err("no artefact modules found");
        return -1;
    }
    for (i = 0; i < n; i++) {
        char module_work[4096];
        char *argv[] = {mods[i].path, "--export", (char *)export_dir, "--work", (char *)work, NULL};
        fv_buf out;
        fv_buf err;
        int status = 0;
        int count;
        if (snprintf(module_work, sizeof module_work, "%s/%s", work, mods[i].artefact_type) >= (int)sizeof module_work)
            return -1;
        if (profile_skip(mods[i].artefact_type)) {
            free(mods[i].path);
            free(mods[i].binary);
            free(mods[i].artefact_type);
            free(mods[i].main_category);
            free(mods[i].sub_category);
            continue;
        }
        if (is_dir(module_work))
            rmtree(module_work);
        if (run_capture(argv, &out, &err, &status) != 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            snprintf(g_err, sizeof g_err, "%s failed: %s", mods[i].binary, err.d ? err.d : "module failed");
            fv_buf_free(&out);
            fv_buf_free(&err);
            return -1;
        }
        fv_buf_free(&out);
        fv_buf_free(&err);
        count = count_module_hits(module_work);
        *artefacts += count;
        if (!first)
            fv_buf_putc(modules_json, ',');
        first = 0;
        fv_buf_cstr(modules_json, "{\"artefact_type\":");
        fv_buf_json_string(modules_json, mods[i].artefact_type);
        fv_buf_cstr(modules_json, ",\"binary\":");
        fv_buf_json_string(modules_json, mods[i].binary);
        fv_buf_cstr(modules_json, ",\"count\":");
        {
            char num[32];
            snprintf(num, sizeof num, "%d", count);
            fv_buf_cstr(modules_json, num);
        }
        fv_buf_putc(modules_json, '}');
        free(mods[i].path);
        free(mods[i].binary);
        free(mods[i].artefact_type);
        free(mods[i].main_category);
        free(mods[i].sub_category);
    }
    free(mods);
    fv_buf_putc(modules_json, ']');
    return 0;
}

static int run_export(const char *image, const char *export_dir, int carving, int jobs, const char *part)
{
    char jobs_buf[16];
    char part_buf[32];
    char csv_path[4096];
    char sqlite_path[4096];
    char *argv[24];
    int argc = 0;
    fv_buf out;
    fv_buf err;
    int status = 0;

    if (is_dir(export_dir))
        rmtree(export_dir);
    if (mkdir_p(export_dir) != 0)
        return -1;
    {
        const char *name = strrchr(image, '/') ? strrchr(image, '/') + 1 : image;
        if (is_ufdr_source(image, name)) {
            char *ufdr_argv[] = {(char *)ufdr_bin(), "export", (char *)image, (char *)export_dir, NULL};
            if (run_capture(ufdr_argv, &out, &err, &status) != 0) {
                set_err("cannot start the UFDR reader");
                fv_buf_free(&out);
                fv_buf_free(&err);
                return -1;
            }
            if (!is_export(export_dir)) {
                snprintf(g_err, sizeof g_err, "%s", err.d && err.d[0] ? err.d : "the UFDR reader did not write an export");
                fv_buf_free(&out);
                fv_buf_free(&err);
                return -1;
            }
            fv_buf_free(&out);
            fv_buf_free(&err);
            return 0;
        }
    }
    argv[argc++] = (char *)mounter_bin();
    argv[argc++] = "export";
    if (!carving)
        argv[argc++] = "--no-carving";
    if (jobs > 0) {
        snprintf(jobs_buf, sizeof jobs_buf, "%d", jobs);
        argv[argc++] = "--jobs";
        argv[argc++] = jobs_buf;
    }
    if (part && part[0]) {
        snprintf(part_buf, sizeof part_buf, "%s,auto", part);
        argv[argc++] = "-p";
        argv[argc++] = part_buf;
    }
    if (snprintf(csv_path, sizeof csv_path, "%s/files.csv", export_dir) >= (int)sizeof csv_path ||
        snprintf(sqlite_path, sizeof sqlite_path, "%s/files.sqlite", export_dir) >= (int)sizeof sqlite_path)
        return -1;
    argv[argc++] = "--csv";
    argv[argc++] = csv_path;
    argv[argc++] = "--sqlite";
    argv[argc++] = sqlite_path;
    argv[argc++] = (char *)image;
    argv[argc++] = (char *)export_dir;
    argv[argc] = NULL;
    if (run_capture(argv, &out, &err, &status) != 0) {
        set_err("cannot start the image exporter");
        fv_buf_free(&out);
        fv_buf_free(&err);
        return -1;
    }
    if (!is_export(export_dir)) {
        snprintf(g_err, sizeof g_err, "%s", err.d && err.d[0] ? err.d : "the image exporter did not write an export");
        fv_buf_free(&out);
        fv_buf_free(&err);
        return -1;
    }
    rename_carved_dirs(export_dir);
    fv_buf_free(&out);
    fv_buf_free(&err);
    return 0;
}

static const char *expand_bin(void)
{
    if (access("/usr/bin/fv-expand", X_OK) == 0)
        return "/usr/bin/fv-expand";
    if (access("build/fv-expand", X_OK) == 0)
        return "build/fv-expand";
    return "fv-expand";
}

static int run_expand(const char *export_dir)
{
    char *argv[] = {(char *)expand_bin(), (char *)export_dir, NULL};
    if (strcmp(g_profile, "fast") == 0)
        return 0;
    fv_buf out;
    fv_buf err;
    int status = 0;

    if (run_capture(argv, &out, &err, &status) != 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        snprintf(g_err, sizeof g_err, "container expansion failed: %s", err.d ? err.d : "");
        fv_buf_free(&out);
        fv_buf_free(&err);
        return -1;
    }
    fv_buf_free(&out);
    fv_buf_free(&err);
    return 0;
}

static int partition_ready(const char *dest)
{
    char path[4200];
    char *text;
    fv_json *json;
    const char *status;

    if (snprintf(path, sizeof path, "%s/process.json", dest) >= (int)sizeof path)
        return 0;
    text = read_file(path, NULL);
    if (!text)
        return 0;
    json = fv_json_parse(text, strlen(text));
    free(text);
    if (!json)
        return 0;
    status = fv_json_string(fv_json_object_get(json, "status"));
    if (!status || strcmp(status, "ready") != 0) {
        fv_json_free(json);
        return 0;
    }
    fv_json_free(json);
    if (snprintf(path, sizeof path, "%s/export", dest) >= (int)sizeof path)
        return 0;
    return is_dir(path);
}

struct tree_node {
    char *name;
    char *path;
    int is_dir;
    long long size;
    int has_size;
    char *md5;
    char *sha1;
    char *volume;
    char *work;
    long long mtime;
    int has_mtime;
    struct tree_node **kids;
    size_t nk;
    size_t cap;
};

static struct tree_node *node_new(const char *name, const char *path, int is_dir)
{
    struct tree_node *n = calloc(1, sizeof *n);
    if (!n)
        return NULL;
    n->name = fv_strdup(name);
    n->path = fv_strdup(path);
    n->is_dir = is_dir;
    return n;
}

static struct tree_node *ensure_dir(struct tree_node *parent, const char *name, const char *path)
{
    size_t i;
    struct tree_node **nv;
    for (i = 0; i < parent->nk; i++) {
        if (parent->kids[i]->is_dir && strcmp(parent->kids[i]->name, name) == 0)
            return parent->kids[i];
    }
    if (parent->nk == parent->cap) {
        parent->cap = parent->cap ? parent->cap * 2 : 8;
        nv = realloc(parent->kids, parent->cap * sizeof *nv);
        if (!nv)
            return NULL;
        parent->kids = nv;
    }
    parent->kids[parent->nk] = node_new(name, path, 1);
    return parent->kids[parent->nk++];
}

static int insert_file(struct tree_node *root, const fv_json *art, const char *work_id)
{
    const char *source = fv_json_string(fv_json_object_get(art, "source_path"));
    const char *name = fv_json_string(fv_json_object_get(art, "name"));
    char path[1024];
    char built[1024];
    char *parts[64];
    int np = 0;
    char *copy;
    char *tok;
    char *save = NULL;
    struct tree_node *node = root;
    int i;

    if (!source || !source[0])
        source = name;
    if (!source)
        return 0;
    snprintf(path, sizeof path, "%s%s", source[0] == '/' ? "" : "/", source);
    copy = fv_strdup(path);
    if (!copy)
        return -1;
    for (tok = strtok_r(copy, "/", &save); tok && np < 64; tok = strtok_r(NULL, "/", &save))
        parts[np++] = tok;
    built[0] = '\0';
    for (i = 0; i < np - 1; i++) {
        strncat(built, "/", sizeof built - strlen(built) - 1);
        strncat(built, parts[i], sizeof built - strlen(built) - 1);
        node = ensure_dir(node, parts[i], built);
        if (!node) {
            free(copy);
            return -1;
        }
    }
    if (np) {
        struct tree_node *file;
        struct tree_node **nv;
        long long size = 0;
        strncat(built, "/", sizeof built - strlen(built) - 1);
        strncat(built, parts[np - 1], sizeof built - strlen(built) - 1);
        if (node->nk == node->cap) {
            node->cap = node->cap ? node->cap * 2 : 8;
            nv = realloc(node->kids, node->cap * sizeof *nv);
            if (!nv) {
                free(copy);
                return -1;
            }
            node->kids = nv;
        }
        file = node_new(parts[np - 1], built, 0);
        if (!file) {
            free(copy);
            return -1;
        }
        if (fv_json_i64(fv_json_object_get(art, "size"), &size)) {
            file->size = size;
            file->has_size = 1;
        }
        file->md5 = fv_strdup(fv_json_string(fv_json_object_get(art, "md5")));
        file->sha1 = fv_strdup(fv_json_string(fv_json_object_get(art, "sha1")));
        file->volume = fv_strdup(fv_json_string(fv_json_object_get(art, "volume")));
        if (fv_json_i64(fv_json_object_get(art, "mtime"), &file->mtime))
            file->has_mtime = 1;
        file->work = fv_strdup(work_id);
        node->kids[node->nk++] = file;
    }
    free(copy);
    return 0;
}

static int insert_dir_path(struct tree_node *root, const char *source)
{
    char path[1024];
    char built[1024];
    char *copy;
    char *tok;
    char *save = NULL;
    struct tree_node *node = root;

    if (!source)
        return 0;
    snprintf(path, sizeof path, "%s%s", source[0] == '/' ? "" : "/", source);
    copy = fv_strdup(path);
    if (!copy)
        return -1;
    built[0] = '\0';
    for (tok = strtok_r(copy, "/", &save); tok; tok = strtok_r(NULL, "/", &save)) {
        strncat(built, "/", sizeof built - strlen(built) - 1);
        strncat(built, tok, sizeof built - strlen(built) - 1);
        node = ensure_dir(node, tok, built);
        if (!node) {
            free(copy);
            return -1;
        }
    }
    free(copy);
    return 0;
}

static int load_module_artefacts(const char *dir, struct tree_node *root, int files, int *count)
{
    DIR *d = opendir(dir);
    struct dirent *de;
    if (!d)
        return 0;
    while ((de = readdir(d)) != NULL) {
        char path[4096];
        char *text;
        fv_json *json;
        char work_id[280];
        if (de->d_name[0] == '.')
            continue;
        if (snprintf(path, sizeof path, "%s/%s/artefact.json", dir, de->d_name) >= (int)sizeof path)
            continue;
        text = read_file(path, NULL);
        if (!text)
            continue;
        json = fv_json_parse(text, strlen(text));
        free(text);
        if (!json)
            continue;
        if (files) {
            snprintf(work_id, sizeof work_id, "file-record/%s", de->d_name);
            insert_file(root, json, work_id);
            (*count)++;
        } else {
            insert_dir_path(root, fv_json_string(fv_json_object_get(json, "source_path")));
        }
        fv_json_free(json);
    }
    closedir(d);
    return 0;
}

static int cmp_node(const void *a, const void *b)
{
    const struct tree_node *na = *(struct tree_node *const *)a;
    const struct tree_node *nb = *(struct tree_node *const *)b;
    if (na->is_dir != nb->is_dir)
        return nb->is_dir - na->is_dir;
    return strcasecmp(na->name, nb->name);
}

static void sort_tree(struct tree_node *node)
{
    size_t i;
    if (node->nk)
        qsort(node->kids, node->nk, sizeof *node->kids, cmp_node);
    for (i = 0; i < node->nk; i++) {
        if (node->kids[i]->is_dir)
            sort_tree(node->kids[i]);
    }
}

static void emit_node(fv_buf *b, const struct tree_node *node, const char *partition)
{
    size_t i;
    fv_buf_cstr(b, "{\"name\":");
    fv_buf_json_string(b, node->name);
    fv_buf_cstr(b, ",\"kind\":");
    fv_buf_json_string(b, node->is_dir ? "dir" : "file");
    fv_buf_cstr(b, ",\"path\":");
    fv_buf_json_string(b, node->path);
    if (!node->is_dir) {
        fv_buf_cstr(b, ",\"size\":");
        if (node->has_size) {
            char num[32];
            snprintf(num, sizeof num, "%lld", node->size);
            fv_buf_cstr(b, num);
        } else {
            fv_buf_cstr(b, "null");
        }
        fv_buf_cstr(b, ",\"md5\":");
        if (node->md5)
            fv_buf_json_string(b, node->md5);
        else
            fv_buf_cstr(b, "null");
        fv_buf_cstr(b, ",\"sha1\":");
        if (node->sha1)
            fv_buf_json_string(b, node->sha1);
        else
            fv_buf_cstr(b, "null");
        fv_buf_cstr(b, ",\"mtime\":");
        if (node->has_mtime) {
            char num[32];
            snprintf(num, sizeof num, "%lld", node->mtime);
            fv_buf_cstr(b, num);
        } else {
            fv_buf_cstr(b, "null");
        }
        fv_buf_cstr(b, ",\"volume\":");
        if (node->volume)
            fv_buf_json_string(b, node->volume);
        else
            fv_buf_cstr(b, "null");
        fv_buf_cstr(b, ",\"work\":");
        fv_buf_json_string(b, node->work ? node->work : "");
        fv_buf_cstr(b, ",\"partition\":");
        fv_buf_json_string(b, partition);
    } else {
        fv_buf_cstr(b, ",\"children\":[");
        for (i = 0; i < node->nk; i++) {
            if (i)
                fv_buf_putc(b, ',');
            emit_node(b, node->kids[i], partition);
        }
        fv_buf_putc(b, ']');
    }
    fv_buf_putc(b, '}');
}

static int write_partition_tree(const char *part_dir, const char *partition)
{
    struct tree_node *root = node_new("/", "/", 1);
    char dirpath[4096];
    char outpath[4096];
    fv_buf b;
    int files = 0;

    if (!root)
        return -1;
    snprintf(dirpath, sizeof dirpath, "%s/directory", part_dir);
    load_module_artefacts(dirpath, root, 0, &files);
    snprintf(dirpath, sizeof dirpath, "%s/file-record", part_dir);
    load_module_artefacts(dirpath, root, 1, &files);
    sort_tree(root);
    fv_buf_init(&b);
    fv_buf_cstr(&b, "{\n  \"partition\": ");
    fv_buf_json_string(&b, partition);
    fv_buf_cstr(&b, ",\n  \"files\": ");
    {
        char num[32];
        snprintf(num, sizeof num, "%d", files);
        fv_buf_cstr(&b, num);
    }
    fv_buf_cstr(&b, ",\n  \"root\": ");
    emit_node(&b, root, partition);
    fv_buf_cstr(&b, "\n}\n");
    snprintf(outpath, sizeof outpath, "%s/files.json", part_dir);
    if (write_json_file(outpath, b.d) != 0) {
        fv_buf_free(&b);
        return -1;
    }
    fv_buf_free(&b);
    return 0;
}

static int write_case_tree(const char *work)
{
    DIR *images;
    struct dirent *image;
    fv_buf b;
    int first = 1;
    char outpath[4096];

    mkdir_p(work);
    fv_buf_init(&b);
    fv_buf_cstr(&b, "{\n  \"partitions\": [\n");
    images = opendir(work);
    if (images) {
        while ((image = readdir(images)) != NULL) {
            char image_dir[4096];
            DIR *parts;
            struct dirent *part;
            if (image->d_name[0] == '.')
                continue;
            if (snprintf(image_dir, sizeof image_dir, "%s/%s", work, image->d_name) >= (int)sizeof image_dir)
                continue;
            if (!is_dir(image_dir))
                continue;
            parts = opendir(image_dir);
            if (!parts)
                continue;
            while ((part = readdir(parts)) != NULL) {
                char part_dir[4096];
                char label[512];
                char files_json[4128];
                char *text;
                if (part->d_name[0] == '.')
                    continue;
                if (snprintf(part_dir, sizeof part_dir, "%s/%s", image_dir, part->d_name) >= (int)sizeof part_dir)
                    continue;
                if (!is_dir(part_dir) || !is_partition(part_dir))
                    continue;
                snprintf(label, sizeof label, "%s/%s", image->d_name, part->d_name);
                write_partition_tree(part_dir, label);
                snprintf(files_json, sizeof files_json, "%s/files.json", part_dir);
                text = read_file(files_json, NULL);
                if (!text)
                    continue;
                if (!first)
                    fv_buf_cstr(&b, ",\n");
                first = 0;
                fv_buf_cstr(&b, text);
                free(text);
            }
            closedir(parts);
        }
        closedir(images);
    }
    fv_buf_cstr(&b, "\n  ]\n}\n");
    snprintf(outpath, sizeof outpath, "%s/tree.json", work);
    write_json_file(outpath, b.d);
    fv_buf_free(&b);
    return 0;
}

static int write_status(const char *work, const char *json)
{
    char case_path[4096];
    char process_path[4096];
    snprintf(case_path, sizeof case_path, "%s/case.json", work);
    snprintf(process_path, sizeof process_path, "%s/process.json", work);
    if (write_json_file(case_path, json) != 0)
        return -1;
    return write_json_file(process_path, json);
}

static int write_if_missing(const char *path, const char *text)
{
    if (is_file(path))
        return 0;
    return write_json_file(path, text);
}

static int write_review_files(const char *work)
{
    char path[4128];

    if (mkdir_p(work) != 0)
        return -1;
    if (snprintf(path, sizeof path, "%s/tags.json", work) >= (int)sizeof path ||
        write_if_missing(path, "{\n  \"tags\": []\n}\n") != 0)
        return -1;
    if (snprintf(path, sizeof path, "%s/bookmarks.json", work) >= (int)sizeof path ||
        write_if_missing(path, "{\n  \"bookmarks\": []\n}\n") != 0)
        return -1;
    if (snprintf(path, sizeof path, "%s/hashsets", work) >= (int)sizeof path)
        return -1;
    return mkdir_p(path);
}

static int wanted_part(const fv_json *request, const char *image, const char *stem, const char *part, int number)
{
    const fv_json *map;
    const fv_json *arr;
    size_t i;
    char num[16];

    if (!request)
        return 1;
    map = fv_json_object_get(request, "partitions");
    if (!map || !fv_json_is_object(map))
        return 1;
    arr = fv_json_object_get(map, image);
    if (!arr)
        arr = fv_json_object_get(map, stem);
    if (!arr || !fv_json_is_array(arr) || fv_json_array_len(arr) == 0)
        return 1;
    snprintf(num, sizeof num, "%d", number);
    for (i = 0; i < fv_json_array_len(arr); i++) {
        const char *id = fv_json_string(fv_json_array_get(arr, i));
        if (id && (strcmp(id, part) == 0 || strcmp(id, num) == 0))
            return 1;
    }
    return 0;
}

static int image_selected(const fv_json *request, const char *path)
{
    const fv_json *arr;
    size_t i;
    if (!request)
        return 1;
    arr = fv_json_object_get(request, "images");
    if (!arr || !fv_json_is_array(arr) || fv_json_array_len(arr) == 0)
        return 1;
    for (i = 0; i < fv_json_array_len(arr); i++) {
        const char *item = fv_json_string(fv_json_array_get(arr, i));
        char real[4096];
        if (!item)
            continue;
        if (!realpath(item, real))
            snprintf(real, sizeof real, "%s", item);
        if (strcmp(real, path) == 0)
            return 1;
    }
    return 0;
}

static int process_case(const char *work, const char *request_path)
{
    struct image *images = NULL;
    size_t nimg = 0;
    size_t i;
    fv_json *request = NULL;
    char *request_text = NULL;
    int carving = 1;
    int jobs = 0;
    int restart = 0;
    char started[40];
    fv_buf status;
    fv_buf parts_json;
    int artefacts = 0;
    int first_part = 1;
    char case_name[128] = "Case";

    mkdir_p(work);
    {
        char case_path[4096];
        char *old = NULL;
        fv_json *oldj = NULL;
        const char *name = NULL;
        snprintf(case_path, sizeof case_path, "%s/case.json", work);
        old = read_file(case_path, NULL);
        if (old)
            oldj = fv_json_parse(old, strlen(old));
        if (oldj)
            name = fv_json_string(fv_json_object_get(oldj, "name"));
        snprintf(case_name, sizeof case_name, "%s", name && name[0] ? name : env_or("FV_CASE_NAME", "Case"));
        now_iso(started, sizeof started);
        fv_buf_init(&status);
        fv_buf_cstr(&status, "{\n  \"status\": \"running\",\n  \"name\": ");
        fv_buf_json_string(&status, case_name);
        fv_buf_cstr(&status, ",\n  \"started_at\": ");
        fv_buf_json_string(&status, started);
        fv_buf_cstr(&status, ",\n  \"work\": ");
        fv_buf_json_string(&status, work);
        fv_buf_cstr(&status, ",\n  \"message\": \"processing with fv-process\"\n}\n");
        write_status(work, status.d);
        fv_buf_free(&status);
        fv_json_free(oldj);
        free(old);
    }
    if (request_path) {
        request_text = read_file(request_path, NULL);
        if (!request_text) {
            set_err("cannot read process request");
            return -1;
        }
        request = fv_json_parse(request_text, strlen(request_text));
        if (!request) {
            set_err("process request is not json");
            free(request_text);
            return -1;
        }
        {
            int flag = 1;
            long long jobs64 = 0;
            if (fv_json_bool(fv_json_object_get(request, "carving"), &flag))
                carving = flag;
            if (fv_json_bool(fv_json_object_get(request, "restart"), &flag))
                restart = flag;
            if (fv_json_i64(fv_json_object_get(request, "jobs"), &jobs64))
                jobs = (int)jobs64;
            {
                const char *profile = fv_json_string(fv_json_object_get(request, "profile"));
                if (profile && (strcmp(profile, "forensic") == 0 || strcmp(profile, "triage") == 0 ||
                                strcmp(profile, "fast") == 0))
                    snprintf(g_profile, sizeof g_profile, "%s", profile);
            }
        }
    }
    if (strcmp(g_profile, "fast") == 0)
        carving = 0;
    if (discover(&images, &nimg) != 0) {
        set_err("cannot discover images");
        return -1;
    }
    fv_buf_init(&parts_json);
    fv_buf_putc(&parts_json, '[');
    for (i = 0; i < nimg; i++) {
        char probe_path[4128];
        char stem_dir[4096];
        char *argv[] = {(char *)mounter_bin(), "probe", "-j", images[i].path, NULL};
        if (is_ufdr_source(images[i].path, images[i].name))
            argv[0] = (char *)ufdr_bin();
        fv_buf out;
        fv_buf err;
        int status_code = 0;
        fv_json *probe;
        const fv_json *volumes;
        size_t v;
        char md5[80] = "";
        char sha1[80] = "";
        char sha256[80] = "";
        const char *stored_md5 = NULL;
        const char *stored_sha1 = NULL;

        if (!image_selected(request, images[i].path))
            continue;
        hash_file("md5sum", images[i].path, md5, sizeof md5);
        hash_file("sha1sum", images[i].path, sha1, sizeof sha1);
        hash_file("sha256sum", images[i].path, sha256, sizeof sha256);
        if (run_capture(argv, &out, &err, &status_code) != 0 || !WIFEXITED(status_code) || WEXITSTATUS(status_code) != 0) {
            snprintf(g_err, sizeof g_err, "probe failed for %s: %s", images[i].name, err.d ? err.d : "");
            fv_buf_free(&out);
            fv_buf_free(&err);
            return -1;
        }
        snprintf(stem_dir, sizeof stem_dir, "%s/%s", work, images[i].stem);
        mkdir_p(stem_dir);
        snprintf(probe_path, sizeof probe_path, "%s/probe.json", stem_dir);
        write_json_file(probe_path, out.d ? out.d : "{}\n");
        probe = fv_json_parse(out.d ? out.d : "{}", out.n);
        fv_buf_free(&out);
        fv_buf_free(&err);
        if (!probe) {
            set_err("the image exporter probe did not return JSON");
            return -1;
        }
        {
            const fv_json *ewf = fv_json_object_get(probe, "ewf");
            stored_md5 = fv_json_string(fv_json_object_get(ewf, "md5"));
            stored_sha1 = fv_json_string(fv_json_object_get(ewf, "sha1"));
        }
        {
            char integrity[4128];
            fv_buf integ;
            fv_buf_init(&integ);
            fv_buf_cstr(&integ, "{\n  \"image\": ");
            fv_buf_json_string(&integ, images[i].path);
            fv_buf_cstr(&integ, ",\n  \"md5\": ");
            fv_buf_json_string(&integ, md5);
            fv_buf_cstr(&integ, ",\n  \"sha1\": ");
            fv_buf_json_string(&integ, sha1);
            fv_buf_cstr(&integ, ",\n  \"sha256\": ");
            fv_buf_json_string(&integ, sha256);
            fv_buf_cstr(&integ, ",\n  \"stored_md5\": ");
            if (stored_md5)
                fv_buf_json_string(&integ, stored_md5);
            else
                fv_buf_cstr(&integ, "null");
            fv_buf_cstr(&integ, ",\n  \"stored_sha1\": ");
            if (stored_sha1)
                fv_buf_json_string(&integ, stored_sha1);
            else
                fv_buf_cstr(&integ, "null");
            fv_buf_cstr(&integ, "\n}\n");
            snprintf(integrity, sizeof integrity, "%s/integrity.json", stem_dir);
            write_json_file(integrity, integ.d);
            fv_buf_free(&integ);
        }
        volumes = fv_json_object_get(probe, "volumes");
        if (!volumes || !fv_json_is_array(volumes)) {
            fv_json_free(probe);
            set_err("probe JSON has no volumes");
            return -1;
        }
        for (v = 0; v < fv_json_array_len(volumes); v++) {
            const fv_json *vol = fv_json_array_get(volumes, v);
            long long number = 0;
            int mount = 0;
            char part[16];
            char dest[4096];
            char label[512];
            fv_buf modules_json;
            int part_artefacts = 0;
            char finished[40];
            fv_buf part_status;

            if (!fv_json_i64(fv_json_object_get(vol, "number"), &number))
                continue;
            fv_json_bool(fv_json_object_get(vol, "mount"), &mount);
            if (!mount)
                continue;
            snprintf(part, sizeof part, "p%lld", number);
            if (!wanted_part(request, images[i].path, images[i].stem, part, (int)number))
                continue;
            snprintf(dest, sizeof dest, "%s/%s/%s", work, images[i].stem, part);
            snprintf(label, sizeof label, "%s/%s", images[i].stem, part);
            if (!restart && partition_ready(dest)) {
                char path[4096];
                char *old = NULL;
                fv_json *oldj = NULL;
                long long ready_n = 0;
                snprintf(path, sizeof path, "%s/process.json", dest);
                old = read_file(path, NULL);
                if (old)
                    oldj = fv_json_parse(old, strlen(old));
                if (oldj)
                    fv_json_i64(fv_json_object_get(oldj, "artefacts"), &ready_n);
                part_artefacts = (int)ready_n;
                fv_json_free(oldj);
                free(old);
                fv_buf_init(&modules_json);
                fv_buf_cstr(&modules_json, "[]");
            } else {
                char export_dir[4128];
                if (mkdir_p(dest) != 0) {
                    fv_json_free(probe);
                    return -1;
                }
                if (snprintf(export_dir, sizeof export_dir, "%s/export", dest) >= (int)sizeof export_dir) {
                    fv_json_free(probe);
                    return -1;
                }
                fv_buf_init(&status);
                fv_buf_cstr(&status, "{\n  \"status\": \"running\",\n  \"name\": ");
                fv_buf_json_string(&status, case_name);
                fv_buf_cstr(&status, ",\n  \"message\": ");
                fv_buf_json_string(&status, label);
                fv_buf_cstr(&status, ",\n  \"work\": ");
                fv_buf_json_string(&status, work);
                fv_buf_cstr(&status, "\n}\n");
                write_status(work, status.d);
                fv_buf_free(&status);
                if (run_export(images[i].path, export_dir, carving, jobs, part) != 0) {
                    fv_json_free(probe);
                    return -1;
                }
                if (run_expand(export_dir) != 0) {
                    fv_json_free(probe);
                    return -1;
                }
                if (run_modules(export_dir, dest, &modules_json, &part_artefacts) != 0) {
                    fv_buf_free(&modules_json);
                    fv_json_free(probe);
                    return -1;
                }
            }
            write_partition_tree(dest, label);
            write_review_files(work);
            now_iso(finished, sizeof finished);
            fv_buf_init(&part_status);
            fv_buf_cstr(&part_status, "{\n  \"status\": \"ready\",\n  \"image\": ");
            fv_buf_json_string(&part_status, images[i].path);
            fv_buf_cstr(&part_status, ",\n  \"stem\": ");
            fv_buf_json_string(&part_status, images[i].stem);
            fv_buf_cstr(&part_status, ",\n  \"part\": ");
            fv_buf_json_string(&part_status, part);
            fv_buf_cstr(&part_status, ",\n  \"artefacts\": ");
            {
                char num[32];
                snprintf(num, sizeof num, "%d", part_artefacts);
                fv_buf_cstr(&part_status, num);
            }
            fv_buf_cstr(&part_status, ",\n  \"modules\": ");
            fv_buf_cstr(&part_status, modules_json.d ? modules_json.d : "[]");
            fv_buf_cstr(&part_status, ",\n  \"finished_at\": ");
            fv_buf_json_string(&part_status, finished);
            fv_buf_cstr(&part_status, "\n}\n");
            {
                char part_process[4128];
                snprintf(part_process, sizeof part_process, "%s/process.json", dest);
                write_json_file(part_process, part_status.d);
            }
            fv_buf_free(&part_status);
            fv_buf_free(&modules_json);
            artefacts += part_artefacts;
            if (!first_part)
                fv_buf_putc(&parts_json, ',');
            first_part = 0;
            fv_buf_cstr(&parts_json, "{\"id\":");
            fv_buf_json_string(&parts_json, label);
            fv_buf_cstr(&parts_json, ",\"image\":");
            fv_buf_json_string(&parts_json, images[i].stem);
            fv_buf_cstr(&parts_json, ",\"part\":");
            fv_buf_json_string(&parts_json, part);
            fv_buf_cstr(&parts_json, ",\"artefacts\":");
            {
                char num[32];
                snprintf(num, sizeof num, "%d", part_artefacts);
                fv_buf_cstr(&parts_json, num);
            }
            fv_buf_putc(&parts_json, '}');
        }
        fv_json_free(probe);
    }
    fv_buf_putc(&parts_json, ']');
    if (first_part) {
        set_err("no mountable partitions selected");
        fv_buf_free(&parts_json);
        fv_json_free(request);
        free(request_text);
        return -1;
    }
    write_case_tree(work);
    write_review_files(work);
    {
        char finished[40];
        now_iso(finished, sizeof finished);
        fv_buf_init(&status);
        fv_buf_cstr(&status, "{\n  \"status\": \"ready\",\n  \"name\": ");
        fv_buf_json_string(&status, case_name);
        fv_buf_cstr(&status, ",\n  \"started_at\": ");
        fv_buf_json_string(&status, started);
        fv_buf_cstr(&status, ",\n  \"finished_at\": ");
        fv_buf_json_string(&status, finished);
        fv_buf_cstr(&status, ",\n  \"work\": ");
        fv_buf_json_string(&status, work);
        fv_buf_cstr(&status, ",\n  \"artefacts\": ");
        {
            char num[32];
            snprintf(num, sizeof num, "%d", artefacts);
            fv_buf_cstr(&status, num);
        }
        fv_buf_cstr(&status, ",\n  \"partitions\": ");
        fv_buf_cstr(&status, parts_json.d ? parts_json.d : "[]");
        fv_buf_cstr(&status, ",\n  \"message\": \"\"\n}\n");
        write_status(work, status.d);
        fputs(status.d, stdout);
        fv_buf_free(&status);
    }
    fv_buf_free(&parts_json);
    fv_json_free(request);
    free(request_text);
    for (i = 0; i < nimg; i++) {
        free(images[i].path);
        free(images[i].name);
        free(images[i].stem);
        free(images[i].folder);
    }
    free(images);
    return 0;
}

static int process_one(const char *work, const char *image, const char *export_dir)
{
    char dest[4096];
    fv_buf modules_json;
    int artefacts = 0;
    const char *export_root = export_dir;

    mkdir_p(work);
    if (image) {
        snprintf(dest, sizeof dest, "%s/export", work);
        if (run_export(image, dest, 1, 0, NULL) != 0)
            return -1;
        export_root = dest;
    }
    if (!export_root || !is_export(export_root)) {
        set_err("need an image file or an image export");
        return -1;
    }
    rename_carved_dirs(export_root);
    if (run_expand(export_root) != 0)
        return -1;
    if (run_modules(export_root, work, &modules_json, &artefacts) != 0) {
        fv_buf_free(&modules_json);
        return -1;
    }
    fv_buf_free(&modules_json);
    write_case_tree(work);
    write_review_files(work);
    printf("{\"status\":\"ready\",\"artefacts\":%d}\n", artefacts);
    return 0;
}

int main(int argc, char **argv)
{
    const char *work = NULL;
    const char *image = NULL;
    const char *export_dir = NULL;
    const char *request = NULL;
    const char *case_dir = NULL;
    int i;

    if (argc == 2 && strcmp(argv[1], "--discover") == 0)
        return print_discover();
    if (argc == 2 && strcmp(argv[1], "--list-modules") == 0)
        return print_modules();
    if (argc == 3 && strcmp(argv[1], "--probe") == 0)
        return probe_image(argv[2]);
    if (argc == 3 && strcmp(argv[1], "--tree") == 0) {
        if (write_case_tree(argv[2]) != 0)
            return 1;
        return write_review_files(argv[2]) == 0 ? 0 : 1;
    }
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--work") == 0 && i + 1 < argc)
            work = argv[++i];
        else if (strcmp(argv[i], "--image") == 0 && i + 1 < argc)
            image = argv[++i];
        else if (strcmp(argv[i], "--export") == 0 && i + 1 < argc)
            export_dir = argv[++i];
        else if (strcmp(argv[i], "--case") == 0 && i + 1 < argc)
            case_dir = argv[++i];
        else if (strcmp(argv[i], "--request") == 0 && i + 1 < argc)
            request = argv[++i];
        else {
            fprintf(stderr, "usage: fv-process --discover | --list-modules | --probe IMAGE | --tree WORK |\n"
                            "       fv-process --case WORK --request FILE |\n"
                            "       fv-process --work DIR (--image FILE | --export DIR)\n");
            return 2;
        }
    }
    if (case_dir) {
        if (process_case(case_dir, request) != 0) {
            fprintf(stderr, "%s\n", g_err);
            return 1;
        }
        return 0;
    }
    if (work && (image || export_dir)) {
        if (process_one(work, image, export_dir) != 0) {
            fprintf(stderr, "%s\n", g_err);
            return 1;
        }
        return 0;
    }
    fprintf(stderr, "usage: fv-process --discover | --list-modules | --probe IMAGE | --tree WORK |\n"
                    "       fv-process --case WORK --request FILE |\n"
                    "       fv-process --work DIR (--image FILE | --export DIR)\n");
    return 2;
}
