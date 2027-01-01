#include "fv.h"

#include "json.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <libpq-fe.h>

struct cap {
    char *d;
    size_t n;
    size_t cap;
};

struct modinfo {
    char *path;
    char *base;
    char *name;
    char *main_category;
    char *sub_category;
    char *artefact_type;
    char *description;
    char *version;
    char *view;
};

static int cap_add(struct cap *c, const char *s, size_t n, size_t limit)
{
    if (n > limit || c->n > limit - n)
        return -1;
    if (c->n + n + 1 > c->cap) {
        size_t cap = c->cap ? c->cap : 4096;
        char *d;
        while (cap < c->n + n + 1) {
            if (cap > ((size_t)-1) / 2)
                return -1;
            cap *= 2;
        }
        d = realloc(c->d, cap);
        if (!d)
            return -1;
        c->d = d;
        c->cap = cap;
    }
    if (n)
        memcpy(c->d + c->n, s, n);
    c->n += n;
    c->d[c->n] = '\0';
    return 0;
}

static void cap_free(struct cap *c)
{
    free(c->d);
    c->d = NULL;
    c->n = 0;
    c->cap = 0;
}

static int run_capture(char *const argv[], struct cap *out, struct cap *err, int *status)
{
    int outp[2];
    int errp[2];
    pid_t pid;
    struct pollfd pf[2];
    int alive = 2;
    int rc = 0;

    out->d = NULL;
    out->n = out->cap = 0;
    err->d = NULL;
    err->n = err->cap = 0;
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
        execv(argv[0], argv);
        fprintf(stderr, "exec %s: %s\n", argv[0], strerror(errno));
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
            struct cap *dest = i == 0 ? out : err;
            size_t limit = i == 0 ? 32u * 1024u * 1024u : 1024u * 1024u;
            if (pf[i].fd < 0)
                continue;
            if (!(pf[i].revents & (POLLIN | POLLHUP | POLLERR)))
                continue;
            for (;;) {
                char buf[4096];
                ssize_t n = read(pf[i].fd, buf, sizeof buf);
                if (n > 0) {
                    if (cap_add(dest, buf, (size_t)n, limit) != 0) {
                        kill(pid, SIGKILL);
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
    close(outp[0]);
    close(errp[0]);
    if (waitpid(pid, status, 0) < 0)
        return -1;
    return rc;
}

static int is_dir(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

static char *module_dir(void)
{
    const char *env = getenv("FV_MODULES");
    char exe[4096];
    ssize_t n;
    char *slash;
    char alt[4096];
    char installed[4096];

    if (env && env[0])
        return strdup(env);
    n = readlink("/proc/self/exe", exe, sizeof exe - 1);
    if (n < 0)
        return strdup("/usr/lib/fallbackvisualizer/modules");
    exe[n] = '\0';
    slash = strrchr(exe, '/');
    if (!slash)
        return strdup("/usr/lib/fallbackvisualizer/modules");
    *slash = '\0';
    snprintf(alt, sizeof alt, "%s/modules", exe);
    if (is_dir(alt))
        return strdup(alt);
    snprintf(installed, sizeof installed, "%s/../lib/fallbackvisualizer/modules", exe);
    return strdup(installed);
}

static int cmp_mod(const void *a, const void *b)
{
    const struct modinfo *ma = a;
    const struct modinfo *mb = b;
    int c = strcmp(ma->main_category, mb->main_category);
    if (c)
        return c;
    c = strcmp(ma->sub_category, mb->sub_category);
    if (c)
        return c;
    return strcmp(ma->artefact_type, mb->artefact_type);
}

static void free_mod(struct modinfo *m)
{
    free(m->path);
    free(m->base);
    free(m->name);
    free(m->main_category);
    free(m->sub_category);
    free(m->artefact_type);
    free(m->description);
    free(m->version);
    free(m->view);
}

static char *dup_field(const fv_json *obj, const char *key)
{
    const char *s = fv_json_string(fv_json_object_get(obj, key));
    if (!s || !s[0])
        return NULL;
    return strdup(s);
}

static int load_modules(struct modinfo **out, size_t *out_n)
{
    char *dir = module_dir();
    DIR *d;
    struct dirent *de;
    struct modinfo *mods = NULL;
    size_t n = 0;
    char info_flag[] = "--info";

    *out = NULL;
    *out_n = 0;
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
        struct stat st;
        char *argv[3];
        struct cap outcap;
        struct cap errcap;
        int status = 0;
        fv_json *json;
        struct modinfo info;
        const char *line;
        const char *nl;

        if (strncmp(de->d_name, "fv-mod-", 7) != 0)
            continue;
        if (snprintf(path, sizeof path, "%s/%s", dir, de->d_name) >= (int)sizeof path)
            continue;
        if (stat(path, &st) != 0 || !S_ISREG(st.st_mode) || access(path, X_OK) != 0)
            continue;
        argv[0] = path;
        argv[1] = info_flag;
        argv[2] = NULL;
        if (run_capture(argv, &outcap, &errcap, &status) != 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            fprintf(stderr, "%s --info failed\n%s", de->d_name, errcap.d ? errcap.d : "");
            cap_free(&outcap);
            cap_free(&errcap);
            closedir(d);
            free(dir);
            free(mods);
            return -1;
        }
        line = outcap.d ? outcap.d : "";
        nl = strchr(line, '\n');
        json = fv_json_parse(line, nl ? (size_t)(nl - line) : strlen(line));
        if (!json) {
            fprintf(stderr, "%s --info is not json\n", de->d_name);
            cap_free(&outcap);
            cap_free(&errcap);
            closedir(d);
            free(dir);
            free(mods);
            return -1;
        }
        memset(&info, 0, sizeof info);
        info.path = strdup(path);
        info.base = strdup(de->d_name);
        info.name = dup_field(json, "name");
        info.main_category = dup_field(json, "main_category");
        info.sub_category = dup_field(json, "sub_category");
        info.artefact_type = dup_field(json, "artefact_type");
        info.description = dup_field(json, "description");
        info.version = dup_field(json, "version");
        info.view = dup_field(json, "view");
        fv_json_free(json);
        cap_free(&outcap);
        cap_free(&errcap);
        if (!info.path || !info.base || !info.main_category || !info.sub_category || !info.artefact_type ||
            !info.description || !info.version) {
            fprintf(stderr, "%s --info is missing a field\n", de->d_name);
            free_mod(&info);
            closedir(d);
            free(dir);
            free(mods);
            return -1;
        }
        {
            struct modinfo *nm = realloc(mods, (n + 1) * sizeof *nm);
            if (!nm) {
                free_mod(&info);
                closedir(d);
                free(dir);
                free(mods);
                return -1;
            }
            mods = nm;
            mods[n++] = info;
        }
    }
    closedir(d);
    free(dir);
    if (n == 0) {
        fprintf(stderr, "no artefact modules found\n");
        free(mods);
        return -1;
    }
    qsort(mods, n, sizeof *mods, cmp_mod);
    *out = mods;
    *out_n = n;
    return 0;
}

static void json_str(const char *s)
{
    const unsigned char *p;

    fputc('"', stdout);
    for (p = (const unsigned char *)(s ? s : ""); *p; p++) {
        if (*p == '"' || *p == '\\')
            fprintf(stdout, "\\%c", *p);
        else if (*p == '\n')
            fputs("\\n", stdout);
        else if (*p < 0x20)
            fprintf(stdout, "\\u%04x", *p);
        else
            fputc(*p, stdout);
    }
    fputc('"', stdout);
}

static void print_modules(const struct modinfo *mods, size_t n)
{
    size_t i;

    fputc('[', stdout);
    for (i = 0; i < n; i++) {
        const struct modinfo *m = &mods[i];
        if (i)
            fputc(',', stdout);
        fputc('{', stdout);
        fputs("\"name\":", stdout);
        json_str(m->name);
        fputs(",\"main_category\":", stdout);
        json_str(m->main_category);
        fputs(",\"sub_category\":", stdout);
        json_str(m->sub_category);
        fputs(",\"artefact_type\":", stdout);
        json_str(m->artefact_type);
        fputs(",\"description\":", stdout);
        json_str(m->description);
        fputs(",\"version\":", stdout);
        json_str(m->version);
        fputs(",\"binary\":", stdout);
        json_str(m->base);
        fputs(",\"view\":", stdout);
        json_str(m->view ? m->view : "");
        fputc('}', stdout);
    }
    fputs("]\n", stdout);
}

static int cmp_mod_name(const void *a, const void *b);

static int exec_sql(PGconn *conn, const char *sql)
{
    PGresult *r = PQexec(conn, sql);
    int ok = r && PQresultStatus(r) == PGRES_COMMAND_OK;
    if (!ok)
        fprintf(stderr, "%s", PQerrorMessage(conn));
    PQclear(r);
    return ok ? 0 : -1;
}

static const char *jstr(const fv_json *obj, const char *key, int *bad)
{
    const fv_json *v = fv_json_object_get(obj, key);
    const char *s;
    if (!v || fv_json_is_null(v))
        return NULL;
    s = fv_json_string(v);
    if (!s)
        *bad = 1;
    return s;
}

static const char *ji64(const fv_json *obj, const char *key, char *buf, size_t buflen, int *bad)
{
    const fv_json *v = fv_json_object_get(obj, key);
    long long n;
    if (!v || fv_json_is_null(v))
        return NULL;
    if (!fv_json_i64(v, &n)) {
        *bad = 1;
        return NULL;
    }
    snprintf(buf, buflen, "%lld", n);
    return buf;
}

static char *read_preview_text(const char *work_path)
{
    char path[4096];
    FILE *fp;
    char *text;
    long size;

    if (!work_path || !work_path[0])
        return NULL;
    if (snprintf(path, sizeof path, "%s/preview.txt", work_path) >= (int)sizeof path)
        return NULL;
    fp = fopen(path, "r");
    if (!fp)
        return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    size = ftell(fp);
    if (size < 0 || size > 1024 * 1024) {
        fclose(fp);
        return NULL;
    }
    rewind(fp);
    text = malloc((size_t)size + 1);
    if (!text) {
        fclose(fp);
        return NULL;
    }
    if (fread(text, 1, (size_t)size, fp) != (size_t)size) {
        free(text);
        fclose(fp);
        return NULL;
    }
    fclose(fp);
    text[size] = '\0';
    {
        long i = 0;
        while (i < size) {
            unsigned char c = (unsigned char)text[i];
            int need = 0;
            if (c == 0 || (c < 32 && c != '\n' && c != '\r' && c != '\t') || c == 0x7f) {
                free(text);
                return NULL;
            }
            if (c < 0x80)
                need = 1;
            else if ((c & 0xe0) == 0xc0)
                need = 2;
            else if ((c & 0xf0) == 0xe0)
                need = 3;
            else if ((c & 0xf8) == 0xf0)
                need = 4;
            else {
                free(text);
                return NULL;
            }
            if (i + need > size) {
                free(text);
                return NULL;
            }
            for (int j = 1; j < need; j++) {
                if ((((unsigned char)text[i + j]) & 0xc0) != 0x80) {
                    free(text);
                    return NULL;
                }
            }
            i += need;
        }
    }
    return text;
}

static int insert_line(PGconn *conn, const char *case_id, const char *ingest_id, const struct modinfo *mod,
                       const char *line, size_t len, const char *work_path, const char *partition)
{
    fv_json *json;
    const fv_json *attrs;
    int bad = 0;
    const char *vals[20];
    char sizebuf[32];
    char mtimebuf[32];
    char *attr = NULL;
    char *preview = NULL;
    size_t attr_n = 0;
    const char *raw;
    PGresult *r;
    int ok;
    const char *type;

    json = fv_json_parse(line, len);
    if (!json) {
        fprintf(stderr, "%s: artefact line is not json (%s)\n", mod->base, fv_json_error());
        return -1;
    }
    type = jstr(json, "artefact_type", &bad);
    if (bad || !type || strcmp(type, mod->artefact_type) != 0) {
        fprintf(stderr, "%s: artefact line has the wrong type\n", mod->base);
        fv_json_free(json);
        return -1;
    }
    vals[0] = case_id;
    vals[1] = ingest_id;
    vals[2] = jstr(json, "main_category", &bad);
    vals[3] = jstr(json, "sub_category", &bad);
    vals[4] = type;
    vals[5] = jstr(json, "volume", &bad);
    vals[6] = jstr(json, "source_path", &bad);
    vals[7] = jstr(json, "name", &bad);
    vals[8] = jstr(json, "meta_path", &bad);
    vals[9] = jstr(json, "content_path", &bad);
    vals[10] = ji64(json, "size", sizebuf, sizeof sizebuf, &bad);
    vals[11] = jstr(json, "md5", &bad);
    vals[12] = jstr(json, "sha1", &bad);
    vals[13] = ji64(json, "mtime", mtimebuf, sizeof mtimebuf, &bad);
    attrs = fv_json_object_get(json, "attributes");
    if (!attrs || !fv_json_is_object(attrs)) {
        fprintf(stderr, "%s: artefact has no attributes object\n", mod->base);
        fv_json_free(json);
        return -1;
    }
    raw = fv_json_raw(attrs, &attr_n);
    if (!raw) {
        fv_json_free(json);
        return -1;
    }
    attr = malloc(attr_n + 1);
    if (!attr) {
        fv_json_free(json);
        return -1;
    }
    memcpy(attr, raw, attr_n);
    attr[attr_n] = '\0';
    preview = read_preview_text(work_path);
    vals[14] = attr;
    vals[15] = work_path;
    vals[16] = partition;
    vals[17] = preview;
    vals[18] = fv_json_string(fv_json_object_get(attrs, "sha256"));
    vals[19] = fv_json_string(fv_json_object_get(attrs, "sha512"));
    if (bad || !vals[2] || !vals[3]) {
        fprintf(stderr, "%s: artefact line is missing a category\n", mod->base);
        free(attr);
        free(preview);
        fv_json_free(json);
        return -1;
    }
    r = PQexecParams(conn,
                     "INSERT INTO artefacts (case_id, ingest_id, main_category, sub_category, artefact_type,"
                     " volume, source_path, name, meta_path, content_path, size, md5, sha1, mtime, attributes,"
                     " work_path, partition, preview_text, sha256, sha512, search_tsv)"
                     " VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15::jsonb,$16,$17,$18,$19,$20,"
                     " to_tsvector('simple', coalesce($8,'') || ' ' || coalesce($7,'') || ' ' ||"
                     " coalesce($12,'') || ' ' || coalesce($13,'') || ' ' || coalesce($19,'') || ' ' ||"
                     " coalesce($20,'') || ' ' || coalesce($18,'') || ' ' || coalesce($15::text,'')))",
                     20, NULL, vals, NULL, NULL, 0);
    ok = r && PQresultStatus(r) == PGRES_COMMAND_OK;
    if (!ok)
        fprintf(stderr, "%s: insert failed: %s", mod->base, PQerrorMessage(conn));
    PQclear(r);
    free(attr);
    free(preview);
    fv_json_free(json);
    return ok ? 0 : -1;
}

static int index_module_dir(PGconn *conn, const char *case_id, const char *ingest_id, const struct modinfo *mod,
                           const char *dir, const char *partition, int *count)
{
    DIR *d;
    struct dirent *de;
    struct name_list {
        char **v;
        size_t n;
        size_t cap;
    } names;
    size_t i;

    memset(&names, 0, sizeof names);
    d = opendir(dir);
    if (!d)
        return 0;
    while ((de = readdir(d)) != NULL) {
        char **nv;
        char *copy;
        if (de->d_name[0] == '.')
            continue;
        if (names.n == names.cap) {
            size_t cap = names.cap ? names.cap * 2 : 32;
            nv = realloc(names.v, cap * sizeof *nv);
            if (!nv) {
                closedir(d);
                return -1;
            }
            names.v = nv;
            names.cap = cap;
        }
        copy = strdup(de->d_name);
        if (!copy) {
            closedir(d);
            return -1;
        }
        names.v[names.n++] = copy;
    }
    closedir(d);
    qsort(names.v, names.n, sizeof *names.v, cmp_mod_name);
    for (i = 0; i < names.n; i++) {
        char path[4096];
        char artefact_dir[4096];
        FILE *fp;
        char *text = NULL;
        long size;
        struct stat st;

        if (snprintf(artefact_dir, sizeof artefact_dir, "%s/%s", dir, names.v[i]) >= (int)sizeof artefact_dir)
            goto fail;
        if (stat(artefact_dir, &st) != 0 || !S_ISDIR(st.st_mode))
            continue;
        if (snprintf(path, sizeof path, "%s/artefact.json", artefact_dir) >= (int)sizeof path)
            goto fail;
        fp = fopen(path, "r");
        if (!fp)
            goto fail;
        if (fseek(fp, 0, SEEK_END) != 0) {
            fclose(fp);
            goto fail;
        }
        size = ftell(fp);
        if (size < 0 || size > 1024 * 1024) {
            fclose(fp);
            goto fail;
        }
        rewind(fp);
        text = malloc((size_t)size + 1);
        if (!text) {
            fclose(fp);
            goto fail;
        }
        if (fread(text, 1, (size_t)size, fp) != (size_t)size) {
            free(text);
            fclose(fp);
            goto fail;
        }
        fclose(fp);
        text[size] = '\0';
        if (insert_line(conn, case_id, ingest_id, mod, text, (size_t)size, artefact_dir, partition) != 0) {
            free(text);
            goto fail;
        }
        free(text);
        (*count)++;
    }
    for (i = 0; i < names.n; i++)
        free(names.v[i]);
    free(names.v);
    return 0;
fail:
    for (i = 0; i < names.n; i++)
        free(names.v[i]);
    free(names.v);
    return -1;
}

static int consume_work(PGconn *conn, const char *case_id, const char *ingest_id, const struct modinfo *mod,
                        const char *work_root, int *count)
{
    char dir[4096];
    DIR *images;
    struct dirent *image;

    if (snprintf(dir, sizeof dir, "%s/%s", work_root, mod->artefact_type) >= (int)sizeof dir)
        return -1;
    if (is_dir(dir) && index_module_dir(conn, case_id, ingest_id, mod, dir, NULL, count) != 0)
        return -1;
    images = opendir(work_root);
    if (!images)
        return 0;
    while ((image = readdir(images)) != NULL) {
        char image_dir[4096];
        DIR *parts;
        struct dirent *part;
        if (image->d_name[0] == '.')
            continue;
        if (snprintf(image_dir, sizeof image_dir, "%s/%s", work_root, image->d_name) >= (int)sizeof image_dir) {
            closedir(images);
            return -1;
        }
        if (!is_dir(image_dir))
            continue;
        parts = opendir(image_dir);
        if (!parts)
            continue;
        while ((part = readdir(parts)) != NULL) {
            char part_dir[4096];
            char module_dir[4096];
            char label[512];
            if (part->d_name[0] == '.')
                continue;
            if (snprintf(part_dir, sizeof part_dir, "%s/%s", image_dir, part->d_name) >= (int)sizeof part_dir ||
                snprintf(module_dir, sizeof module_dir, "%s/%s", part_dir, mod->artefact_type) >= (int)sizeof module_dir ||
                snprintf(label, sizeof label, "%s/%s", image->d_name, part->d_name) >= (int)sizeof label) {
                closedir(parts);
                closedir(images);
                return -1;
            }
            if (!is_dir(module_dir))
                continue;
            if (index_module_dir(conn, case_id, ingest_id, mod, module_dir, label, count) != 0) {
                closedir(parts);
                closedir(images);
                return -1;
            }
        }
        closedir(parts);
    }
    closedir(images);
    return 0;
}

static int cmp_mod_name(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

static int consume_module(PGconn *conn, const char *case_id, const char *ingest_id, const struct modinfo *mod,
                          const char *export_path, const char *work_path, int *count)
{
    char export_flag[] = "--export";
    char work_flag[] = "--work";
    char *argv[6];
    struct cap out;
    struct cap err;
    int status = 0;
    const char *p;
    const char *end;

    if (work_path && work_path[0]) {
        char status_path[4096];
        struct stat st;
        const char *mode = getenv("FV_MODE");
        if (snprintf(status_path, sizeof status_path, "%s/process.json", work_path) < (int)sizeof status_path &&
            stat(status_path, &st) == 0 && S_ISREG(st.st_mode))
            return consume_work(conn, case_id, ingest_id, mod, work_path, count);
        if (mode && strcmp(mode, "view") == 0) {
            fprintf(stderr, "case folder is missing process.json; fallbackvis reads prepared case files only\n");
            return -1;
        }
    }
    argv[0] = mod->path;
    argv[1] = export_flag;
    argv[2] = (char *)export_path;
    if (work_path && work_path[0]) {
        argv[3] = work_flag;
        argv[4] = (char *)work_path;
        argv[5] = NULL;
    } else {
        argv[3] = NULL;
    }
    if (run_capture(argv, &out, &err, &status) != 0) {
        fprintf(stderr, "%s: failed to run\n", mod->base);
        cap_free(&out);
        cap_free(&err);
        return -1;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "%s: exited %d\n%s", mod->base, WIFEXITED(status) ? WEXITSTATUS(status) : -1,
                err.d ? err.d : "");
        cap_free(&out);
        cap_free(&err);
        return -1;
    }
    p = out.d ? out.d : "";
    end = p + out.n;
    while (p < end) {
        const char *nl = memchr(p, '\n', (size_t)(end - p));
        size_t len = nl ? (size_t)(nl - p) : (size_t)(end - p);
        if (len && p[len - 1] == '\r')
            len--;
        if (len) {
            if (!work_path || !work_path[0]) {
                if (insert_line(conn, case_id, ingest_id, mod, p, len, NULL, NULL) != 0) {
                    cap_free(&out);
                    cap_free(&err);
                    return -1;
                }
                (*count)++;
            }
        }
        if (!nl)
            break;
        p = nl + 1;
    }
    cap_free(&out);
    cap_free(&err);
    if (work_path && work_path[0])
        return consume_work(conn, case_id, ingest_id, mod, work_path, count);
    return 0;
}

static int mark(PGconn *conn, const char *case_id, const char *ingest_id, const char *status, int count,
                const char *message)
{
    const char *vals[4];
    char countbuf[32];
    PGresult *r;
    int ok;

    snprintf(countbuf, sizeof countbuf, "%d", count);
    vals[0] = status;
    vals[1] = countbuf;
    vals[2] = message ? message : "";
    vals[3] = ingest_id;
    r = PQexecParams(conn,
                     "UPDATE ingests SET status=$1, finished_at=now(), artefact_count=$2, message=$3 WHERE id=$4",
                     4, NULL, vals, NULL, NULL, 0);
    ok = r && PQresultStatus(r) == PGRES_COMMAND_OK;
    PQclear(r);
    if (!ok)
        return -1;
    vals[0] = status;
    vals[1] = case_id;
    r = PQexecParams(conn, "UPDATE cases SET status=$1 WHERE id=$2", 2, NULL, vals, NULL, NULL, 0);
    ok = r && PQresultStatus(r) == PGRES_COMMAND_OK;
    PQclear(r);
    return ok ? 0 : -1;
}

static int upsert_module(PGconn *conn, const struct modinfo *m)
{
    const char *vals[6];
    PGresult *r;
    int ok;

    vals[0] = m->base;
    vals[1] = m->main_category;
    vals[2] = m->sub_category;
    vals[3] = m->artefact_type;
    vals[4] = m->description;
    vals[5] = m->version;
    r = PQexecParams(conn,
                     "INSERT INTO modules (binary_name, main_category, sub_category, artefact_type, description, version)"
                     " VALUES ($1,$2,$3,$4,$5,$6)"
                     " ON CONFLICT (artefact_type) DO UPDATE SET binary_name=EXCLUDED.binary_name,"
                     " main_category=EXCLUDED.main_category, sub_category=EXCLUDED.sub_category,"
                     " description=EXCLUDED.description, version=EXCLUDED.version",
                     6, NULL, vals, NULL, NULL, 0);
    ok = r && PQresultStatus(r) == PGRES_COMMAND_OK;
    if (!ok)
        fprintf(stderr, "%s", PQerrorMessage(conn));
    PQclear(r);
    return ok ? 0 : -1;
}

static int ingest_case(const char *case_id)
{
    const char *url = getenv("FV_DATABASE_URL");
    PGconn *conn;
    PGresult *r;
    const char *idparam = case_id;
    char *export_path = NULL;
    char *work_path = NULL;
    char *ingest_id = NULL;
    struct modinfo *mods = NULL;
    size_t nmods = 0;
    size_t i;
    int count = 0;
    int failed = 0;
    const char *running = "running";

    if (!url || !url[0]) {
        fprintf(stderr, "FV_DATABASE_URL is not set\n");
        return 1;
    }
    conn = PQconnectdb(url);
    if (PQstatus(conn) != CONNECTION_OK) {
        fprintf(stderr, "%s", PQerrorMessage(conn));
        PQfinish(conn);
        return 1;
    }
    if (load_modules(&mods, &nmods) != 0) {
        PQfinish(conn);
        return 1;
    }
    for (i = 0; i < nmods; i++) {
        if (upsert_module(conn, &mods[i]) != 0) {
            failed = 1;
            goto done;
        }
    }
    r = PQexecParams(conn, "SELECT export_path, work_path FROM cases WHERE id=$1", 1, NULL, &idparam, NULL, NULL, 0);
    if (!r || PQresultStatus(r) != PGRES_TUPLES_OK || PQntuples(r) != 1) {
        fprintf(stderr, "case %s was not found\n", case_id);
        PQclear(r);
        failed = 1;
        goto done;
    }
    export_path = strdup(PQgetvalue(r, 0, 0));
    if (!PQgetisnull(r, 0, 1) && PQgetvalue(r, 0, 1) && PQgetvalue(r, 0, 1)[0])
        work_path = strdup(PQgetvalue(r, 0, 1));
    PQclear(r);
    if (!export_path) {
        failed = 1;
        goto done;
    }
    r = PQexecParams(conn, "UPDATE cases SET status=$1 WHERE id=$2", 2, NULL,
                     (const char *[]){running, case_id}, NULL, NULL, 0);
    if (!r || PQresultStatus(r) != PGRES_COMMAND_OK) {
        fprintf(stderr, "%s", PQerrorMessage(conn));
        PQclear(r);
        failed = 1;
        goto done;
    }
    PQclear(r);
    r = PQexecParams(conn, "INSERT INTO ingests (case_id, status) VALUES ($1, 'running') RETURNING id", 1, NULL,
                     &idparam, NULL, NULL, 0);
    if (!r || PQresultStatus(r) != PGRES_TUPLES_OK || PQntuples(r) != 1) {
        fprintf(stderr, "%s", PQerrorMessage(conn));
        PQclear(r);
        failed = 1;
        goto done;
    }
    ingest_id = strdup(PQgetvalue(r, 0, 0));
    PQclear(r);
    if (exec_sql(conn, "BEGIN") != 0) {
        failed = 1;
        goto done;
    }
    r = PQexecParams(conn, "DELETE FROM artefacts WHERE case_id=$1", 1, NULL, &idparam, NULL, NULL, 0);
    if (!r || PQresultStatus(r) != PGRES_COMMAND_OK) {
        fprintf(stderr, "%s", PQerrorMessage(conn));
        PQclear(r);
        exec_sql(conn, "ROLLBACK");
        failed = 1;
        goto done;
    }
    PQclear(r);
    for (i = 0; i < nmods; i++) {
        if (consume_module(conn, case_id, ingest_id, &mods[i], export_path, work_path, &count) != 0) {
            exec_sql(conn, "ROLLBACK");
            failed = 1;
            goto done;
        }
    }
    if (exec_sql(conn, "COMMIT") != 0) {
        exec_sql(conn, "ROLLBACK");
        failed = 1;
        goto done;
    }
    if (mark(conn, case_id, ingest_id, "ready", count, "") != 0) {
        failed = 1;
        goto done;
    }
    printf("{\"case_id\":%s,\"ingest_id\":%s,\"artefacts\":%d,\"modules\":%zu,\"status\":\"ready\"}\n", case_id,
           ingest_id, count, nmods);
done:
    if (failed && ingest_id)
        mark(conn, case_id, ingest_id, "failed", 0, "ingest failed");
    for (i = 0; i < nmods; i++)
        free_mod(&mods[i]);
    free(mods);
    free(export_path);
    free(work_path);
    free(ingest_id);
    PQfinish(conn);
    return failed ? 1 : 0;
}

static int list_only(void)
{
    struct modinfo *mods = NULL;
    size_t n = 0;
    size_t i;
    if (load_modules(&mods, &n) != 0)
        return 1;
    print_modules(mods, n);
    for (i = 0; i < n; i++)
        free_mod(&mods[i]);
    free(mods);
    return 0;
}

static int valid_id(const char *s)
{
    const char *p;
    if (!s || !s[0])
        return 0;
    for (p = s; *p; p++) {
        if (!isdigit((unsigned char)*p))
            return 0;
    }
    return strcmp(s, "0") != 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--list-modules") == 0)
        return list_only();
    if (argc == 3 && strcmp(argv[1], "--case-id") == 0 && valid_id(argv[2]))
        return ingest_case(argv[2]);
    fprintf(stderr, "usage: %s --list-modules | --case-id ID\n", argv[0]);
    return 2;
}
