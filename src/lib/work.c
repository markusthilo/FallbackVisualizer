#include "fv.h"

#include "util.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char g_work[4096];
static unsigned g_seq;
static int g_failed;

void fv_work_set(const char *work_root)
{
    g_seq = 0;
    g_failed = 0;
    g_work[0] = '\0';
    if (work_root && work_root[0])
        snprintf(g_work, sizeof g_work, "%s", work_root);
}

const char *fv_work_root(void)
{
    return g_work[0] ? g_work : NULL;
}

int fv_work_failed(void)
{
    return g_failed;
}

static int mkdir_p(const char *path)
{
    char tmp[4096];
    size_t n;
    size_t i;

    if (!path || !path[0])
        return -1;
    n = strlen(path);
    if (n >= sizeof tmp)
        return -1;
    memcpy(tmp, path, n + 1);
    for (i = 1; i < n; i++) {
        if (tmp[i] != '/')
            continue;
        tmp[i] = '\0';
        if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
            return -1;
        tmp[i] = '/';
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
        return -1;
    return 0;
}

static int write_file(const char *path, const char *data, size_t n)
{
    FILE *fp = fopen(path, "w");
    if (!fp)
        return -1;
    if (n && fwrite(data, 1, n, fp) != n) {
        fclose(fp);
        return -1;
    }
    if (fclose(fp) != 0)
        return -1;
    return 0;
}

static int relative_target(const char *target, const char *linkpath, char *out, size_t outlen)
{
    char link_dir[4096];
    char *slash;
    const char *t;
    const char *d;
    size_t n = 0;
    int ups = 0;

    if (!target || !linkpath)
        return -1;
    if (snprintf(link_dir, sizeof link_dir, "%s", linkpath) >= (int)sizeof link_dir)
        return -1;
    slash = strrchr(link_dir, '/');
    if (!slash || target[0] != '/') {
        if (snprintf(out, outlen, "%s", target) >= (int)outlen)
            return -1;
        return 0;
    }
    *slash = '\0';
    t = target;
    d = link_dir;
    while (*t && *d && *t == *d) {
        t++;
        d++;
    }
    if (*t != '/' && *t != '\0') {
        while (t > target && t[-1] != '/') {
            t--;
            d--;
        }
    }
    if (*d == '/')
        d++;
    while (*d) {
        if (*d == '/')
            ups++;
        d++;
    }
    if (link_dir[0])
        ups++;
    if (*t == '/')
        t++;
    while (ups--) {
        if (n + 3 >= outlen)
            return -1;
        out[n++] = '.';
        out[n++] = '.';
        out[n++] = '/';
    }
    if (snprintf(out + n, outlen - n, "%s", *t ? t : ".") >= (int)(outlen - n))
        return -1;
    return 0;
}

static int write_rel_symlink(const char *target, const char *linkpath)
{
    char rel[4096];

    unlink(linkpath);
    if (relative_target(target, linkpath, rel, sizeof rel) != 0)
        return -1;
    return symlink(rel, linkpath);
}

static int copy_file(const char *src, const char *dst)
{
    int in;
    int out;
    char buf[8192];

    unlink(dst);
    in = open(src, O_RDONLY | O_CLOEXEC);
    if (in < 0)
        return -1;
    out = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (out < 0) {
        close(in);
        return -1;
    }
    for (;;) {
        ssize_t n = read(in, buf, sizeof buf);
        ssize_t off = 0;
        if (n < 0) {
            if (errno == EINTR)
                continue;
            close(in);
            close(out);
            unlink(dst);
            return -1;
        }
        if (n == 0)
            break;
        while (off < n) {
            ssize_t w = write(out, buf + off, (size_t)(n - off));
            if (w < 0) {
                if (errno == EINTR)
                    continue;
                close(in);
                close(out);
                unlink(dst);
                return -1;
            }
            off += w;
        }
    }
    if (close(in) != 0) {
        close(out);
        unlink(dst);
        return -1;
    }
    return close(out) == 0 ? 0 : -1;
}

static int utf8_len(const unsigned char *p, size_t n)
{
    unsigned char c;

    if (n == 0)
        return 0;
    c = p[0];
    if (c < 0x80)
        return 1;
    if ((c & 0xe0) == 0xc0) {
        if (n < 2 || (p[1] & 0xc0) != 0x80 || c < 0xc2)
            return -1;
        return 2;
    }
    if ((c & 0xf0) == 0xe0) {
        if (n < 3 || (p[1] & 0xc0) != 0x80 || (p[2] & 0xc0) != 0x80)
            return -1;
        if (c == 0xe0 && p[1] < 0xa0)
            return -1;
        if (c == 0xed && p[1] >= 0xa0)
            return -1;
        return 3;
    }
    if ((c & 0xf8) == 0xf0) {
        if (n < 4 || (p[1] & 0xc0) != 0x80 || (p[2] & 0xc0) != 0x80 || (p[3] & 0xc0) != 0x80)
            return -1;
        if (c == 0xf0 && p[1] < 0x90)
            return -1;
        if (c > 0xf4 || (c == 0xf4 && p[1] >= 0x90))
            return -1;
        return 4;
    }
    return -1;
}

int fv_is_text(const fv_record *rec)
{
    size_t i = 0;
    size_t n;
    size_t printable = 0;

    if (!rec || rec->magic_len == 0)
        return 0;
    if (fv_is_jpeg(rec) || fv_is_png(rec) || fv_is_mpeg_audio(rec))
        return 0;
    n = rec->magic_len;
    while (i < n) {
        unsigned char c = rec->magic[i];
        int step;

        if (c == 0)
            return 0;
        if (c == '\n' || c == '\r' || c == '\t' || (c >= 32 && c < 127)) {
            printable++;
            i++;
            continue;
        }
        step = utf8_len(rec->magic + i, n - i);
        if (step < 0)
            return 0;
        printable += (size_t)step;
        i += (size_t)step;
    }
    return printable * 10 >= n * 8;
}

int fv_is_file(const fv_record *rec)
{
    return rec && rec->type && strcmp(rec->type, "file") == 0 && rec->abs_content;
}

/* The hit decides first, then the module, then the leading bytes of the file. */
static const char *view_kind(const fv_module *mod, const fv_record *rec, const fv_hit *hit)
{
    if (hit && hit->view && hit->view[0])
        return hit->view;
    if (mod && mod->view && mod->view[0])
        return mod->view;
    if (fv_is_jpeg(rec) || fv_is_png(rec))
        return "image";
    if (fv_is_mpeg_audio(rec))
        return "audio";
    if (fv_is_text(rec))
        return "text";
    return "hex";
}

static int write_hex(const char *path, const fv_record *rec)
{
    unsigned char buf[256];
    size_t n = 0;
    size_t i;
    FILE *fp;
    int fd;

    if (!rec || !rec->abs_content)
        return write_file(path, "", 0);
    fd = open(rec->abs_content, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return write_file(path, "", 0);
    while (n < sizeof buf) {
        ssize_t r = read(fd, buf + n, sizeof buf - n);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (r == 0)
            break;
        n += (size_t)r;
    }
    close(fd);
    fp = fopen(path, "w");
    if (!fp)
        return -1;
    for (i = 0; i < n; i += 16) {
        size_t j;
        fprintf(fp, "%08zx  ", i);
        for (j = 0; j < 16; j++) {
            if (i + j < n)
                fprintf(fp, "%02x ", buf[i + j]);
            else
                fputs("   ", fp);
        }
        fputc(' ', fp);
        for (j = 0; j < 16 && i + j < n; j++) {
            unsigned char c = buf[i + j];
            fputc((c >= 32 && c < 127) ? (char)c : '.', fp);
        }
        fputc('\n', fp);
    }
    return fclose(fp) == 0 ? 0 : -1;
}

static int write_text_preview(const char *path, const fv_record *rec)
{
    unsigned char *buf;
    size_t n = 0;
    size_t i;

    buf = fv_read_content(rec, 8192, &n);
    if (!buf)
        return write_file(path, "", 0);
    i = 0;
    while (i < n) {
        unsigned char c = buf[i];
        int step;
        if (c == '\n' || c == '\r' || c == '\t' || (c >= 32 && c < 127)) {
            i++;
            continue;
        }
        step = utf8_len(buf + i, n - i);
        if (step < 0) {
            buf[i] = '.';
            i++;
            continue;
        }
        i += (size_t)step;
    }
    if (write_file(path, (char *)buf, n) != 0) {
        free(buf);
        return -1;
    }
    free(buf);
    return 0;
}

#define FV_TEXT_MAX (512u * 1024u)

/* Decoded text is cut at a character boundary so the search index never sees half a character. */
static int write_hit_text(const char *path, const char *text)
{
    size_t n = strlen(text);
    char *clean;
    int rc;

    if (n > FV_TEXT_MAX) {
        n = FV_TEXT_MAX;
        while (n > 0 && ((unsigned char)text[n] & 0xc0) == 0x80)
            n--;
    }
    clean = fv_utf8_clean(text, n, 1);
    if (!clean)
        return -1;
    rc = write_file(path, clean, strlen(clean));
    free(clean);
    return rc;
}

int fv_work_write(const fv_module *mod, const fv_record *rec, const char *json_line)
{
    return fv_work_write_hit(mod, rec, json_line, NULL);
}

int fv_work_write_hit(const fv_module *mod, const fv_record *rec, const char *json_line, const fv_hit *hit)
{
    char dir[4096];
    char path[4096];
    fv_buf view;
    const char *kind;
    const char *type;
    int entry = hit && hit->entry;
    int has_content = rec && rec->abs_content;
    int copies = 0;
    int file_text;
    int has_text;

    if (!g_work[0] || !mod || !json_line)
        return 0;
    type = mod->artefact_type ? mod->artefact_type : "unknown";
    g_seq++;
    if (snprintf(dir, sizeof dir, "%s/%s/%06u", g_work, type, g_seq) >= (int)sizeof dir) {
        g_failed = 1;
        return -1;
    }
    if (mkdir_p(dir) != 0) {
        fprintf(stderr, "cannot create %s: %s\n", dir, strerror(errno));
        g_failed = 1;
        return -1;
    }
    if (snprintf(path, sizeof path, "%s/artefact.json", dir) >= (int)sizeof path ||
        write_file(path, json_line, strlen(json_line)) != 0) {
        g_failed = 1;
        return -1;
    }
    kind = view_kind(mod, rec, hit);
    copies = strcmp(kind, "image") == 0 || strcmp(kind, "audio") == 0;
    file_text = !entry && !(hit && hit->text) && has_content && (strcmp(kind, "text") == 0 || fv_is_text(rec));
    has_text = (hit && hit->text && hit->text[0]) || file_text;

    fv_buf_init(&view);
    if (fv_buf_printf(&view, "{\n  \"kind\": \"%s\",\n  \"module\": \"%s\",\n  \"id\": \"%06u\",\n", kind, type, g_seq) != 0 ||
        fv_buf_printf(&view, "  \"entry\": %s,\n  \"content\": %s,\n", entry ? "true" : "false",
                      has_content ? "\"content\"" : "null") != 0 ||
        fv_buf_printf(&view, "  \"preview\": %s,\n", copies && has_content ? "\"preview\"" : "null") != 0 ||
        fv_buf_printf(&view, "  \"hex\": %s,\n", entry ? "null" : "\"hex.txt\"") != 0 ||
        fv_buf_printf(&view, "  \"table\": %s,\n", hit && hit->table ? "\"table.json\"" : "null") != 0 ||
        fv_buf_printf(&view, "  \"text\": %s\n}\n", has_text ? "\"preview.txt\"" : "null") != 0 ||
        snprintf(path, sizeof path, "%s/view.json", dir) >= (int)sizeof path ||
        write_file(path, view.d, view.n) != 0) {
        fv_buf_free(&view);
        g_failed = 1;
        return -1;
    }
    fv_buf_free(&view);
    if (!entry) {
        if (snprintf(path, sizeof path, "%s/hex.txt", dir) >= (int)sizeof path || write_hex(path, rec) != 0) {
            g_failed = 1;
            return -1;
        }
    }
    if (hit && hit->text && hit->text[0]) {
        if (snprintf(path, sizeof path, "%s/preview.txt", dir) >= (int)sizeof path ||
            write_hit_text(path, hit->text) != 0) {
            g_failed = 1;
            return -1;
        }
    }
    if (hit && hit->table) {
        if (snprintf(path, sizeof path, "%s/table.json", dir) >= (int)sizeof path ||
            write_file(path, hit->table, strlen(hit->table)) != 0) {
            g_failed = 1;
            return -1;
        }
    }
    if (has_content) {
        if (snprintf(path, sizeof path, "%s/content", dir) >= (int)sizeof path)
            return -1;
        if (write_rel_symlink(rec->abs_content, path) != 0) {
            fprintf(stderr, "cannot link %s: %s\n", path, strerror(errno));
            g_failed = 1;
            return -1;
        }
        if (copies) {
            if (snprintf(path, sizeof path, "%s/preview", dir) >= (int)sizeof path)
                return -1;
            if (copy_file(rec->abs_content, path) != 0 && write_rel_symlink(rec->abs_content, path) != 0) {
                g_failed = 1;
                return -1;
            }
        }
        if (file_text) {
            if (snprintf(path, sizeof path, "%s/preview.txt", dir) >= (int)sizeof path ||
                write_text_preview(path, rec) != 0) {
                g_failed = 1;
                return -1;
            }
        }
    }
    return 0;
}
