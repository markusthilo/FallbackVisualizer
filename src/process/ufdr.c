#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include "json.h"
#include "util.h"
#include "zip.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>

static char g_err[512];

static void set_err(const char *msg)
{
    snprintf(g_err, sizeof g_err, "%s", msg ? msg : "ufdr failed");
}

static int is_dir(const char *path)
{
    struct stat st;
    return path && stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

static int is_file(const char *path)
{
    struct stat st;
    return path && stat(path, &st) == 0 && S_ISREG(st.st_mode);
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
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
        return -1;
    return 0;
}

static int rmtree(const char *path)
{
    DIR *d;
    struct dirent *de;
    struct stat st;

    if (lstat(path, &st) != 0)
        return 0;
    if (!S_ISDIR(st.st_mode))
        return unlink(path);
    d = opendir(path);
    if (!d)
        return -1;
    while ((de = readdir(d)) != NULL) {
        char child[4096];
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        if (snprintf(child, sizeof child, "%s/%s", path, de->d_name) >= (int)sizeof child)
            continue;
        rmtree(child);
    }
    closedir(d);
    return rmdir(path);
}

static const char *base_name(const char *path)
{
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

static void stem_of(const char *path, char *out, size_t n)
{
    const char *name = base_name(path);
    const char *dot = strrchr(name, '.');
    size_t len = dot && dot != name ? (size_t)(dot - name) : strlen(name);
    if (len >= n)
        len = n - 1;
    memcpy(out, name, len);
    out[len] = '\0';
}

static int ends_ci(const char *name, const char *ext)
{
    size_t n = strlen(name);
    size_t e = strlen(ext);
    size_t i;
    if (n < e)
        return 0;
    for (i = 0; i < e; i++) {
        if (tolower((unsigned char)name[n - e + i]) != tolower((unsigned char)ext[i]))
            return 0;
    }
    return 1;
}

static int looks_zip(const char *path)
{
    unsigned char mag[4];
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    ssize_t n;
    if (fd < 0)
        return 0;
    n = read(fd, mag, 4);
    close(fd);
    return n == 4 && mag[0] == 'P' && mag[1] == 'K';
}

static int has_report(const char *dir)
{
    char path[4096];
    if (snprintf(path, sizeof path, "%s/report.xml", dir) >= (int)sizeof path)
        return 0;
    return is_file(path);
}

static int is_ufdr_source(const char *path)
{
    if (is_file(path) && (ends_ci(path, ".ufdr") || looks_zip(path)))
        return 1;
    if (is_dir(path) && has_report(path))
        return 1;
    return 0;
}

static void size_human(long long size, char *out, size_t n)
{
    if (size >= 1024LL * 1024LL * 1024LL)
        snprintf(out, n, "%.1f GiB", size / (1024.0 * 1024.0 * 1024.0));
    else if (size >= 1024LL * 1024LL)
        snprintf(out, n, "%.1f MiB", size / (1024.0 * 1024.0));
    else if (size >= 1024)
        snprintf(out, n, "%.1f KiB", size / 1024.0);
    else
        snprintf(out, n, "%lld B", size);
}

static int copy_file(const char *src, const char *dst)
{
    int in, out;
    char buf[65536];
    char parent[4096];
    char *slash;

    snprintf(parent, sizeof parent, "%s", dst);
    slash = strrchr(parent, '/');
    if (slash) {
        *slash = '\0';
        if (mkdir_p(parent) != 0)
            return -1;
    }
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
        if (n < 0) {
            if (errno == EINTR)
                continue;
            close(in);
            close(out);
            return -1;
        }
        if (n == 0)
            break;
        if (write(out, buf, (size_t)n) != n) {
            close(in);
            close(out);
            return -1;
        }
    }
    close(in);
    close(out);
    return 0;
}

static int copy_tree(const char *src, const char *dst)
{
    DIR *d;
    struct dirent *de;
    struct stat st;

    if (lstat(src, &st) != 0)
        return -1;
    if (S_ISREG(st.st_mode))
        return copy_file(src, dst);
    if (!S_ISDIR(st.st_mode))
        return 0;
    if (mkdir_p(dst) != 0)
        return -1;
    d = opendir(src);
    if (!d)
        return -1;
    while ((de = readdir(d)) != NULL) {
        char from[4096];
        char to[4096];
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        if (snprintf(from, sizeof from, "%s/%s", src, de->d_name) >= (int)sizeof from ||
            snprintf(to, sizeof to, "%s/%s", dst, de->d_name) >= (int)sizeof to)
            continue;
        if (copy_tree(from, to) != 0) {
            closedir(d);
            return -1;
        }
    }
    closedir(d);
    return 0;
}

static int append_file(FILE *out, const char *path)
{
    FILE *in = fopen(path, "rb");
    char buf[65536];
    if (!in)
        return -1;
    for (;;) {
        size_t n = fread(buf, 1, sizeof buf, in);
        if (n && fwrite(buf, 1, n, out) != n) {
            fclose(in);
            return -1;
        }
        if (n < sizeof buf)
            break;
    }
    fclose(in);
    return 0;
}

/* Cellebrite splits a large report as name.z01, name.z02, ... and name.ufdr last. */
static int join_split(const char *ufdr, const char *joined)
{
    char stem_path[4096];
    char part[4128];
    FILE *out;
    int i;
    int saw = 0;

    stem_of(ufdr, stem_path, sizeof stem_path);
    {
        const char *slash = strrchr(ufdr, '/');
        if (slash) {
            size_t dir_len = (size_t)(slash - ufdr + 1);
            char dir[4096];
            if (dir_len >= sizeof dir)
                return -1;
            memcpy(dir, ufdr, dir_len);
            dir[dir_len] = '\0';
            if (snprintf(stem_path, sizeof stem_path, "%s%s", dir, stem_path) >= (int)sizeof stem_path)
                return -1;
        }
    }
    snprintf(part, sizeof part, "%s.z01", stem_path);
    if (!is_file(part))
        snprintf(part, sizeof part, "%s.Z01", stem_path);
    if (!is_file(part))
        return 0;
    out = fopen(joined, "wb");
    if (!out)
        return -1;
    for (i = 1; i < 100; i++) {
        snprintf(part, sizeof part, "%s.z%02d", stem_path, i);
        if (!is_file(part))
            snprintf(part, sizeof part, "%s.Z%02d", stem_path, i);
        if (!is_file(part))
            break;
        if (append_file(out, part) != 0) {
            fclose(out);
            return -1;
        }
        saw = 1;
    }
    if (!saw || append_file(out, ufdr) != 0) {
        fclose(out);
        return -1;
    }
    fclose(out);
    return 1;
}

static int inflate_member(const unsigned char *packed, size_t packed_len, FILE *out, uint64_t expect)
{
    z_stream z;
    unsigned char buf[65536];
    int rc;
    uint64_t wrote = 0;

    memset(&z, 0, sizeof z);
    if (inflateInit2(&z, -15) != Z_OK)
        return -1;
    z.next_in = (unsigned char *)packed;
    z.avail_in = packed_len > 0xFFFFFFFFu ? 0xFFFFFFFFu : (uInt)packed_len;
    do {
        z.next_out = buf;
        z.avail_out = sizeof buf;
        rc = inflate(&z, Z_NO_FLUSH);
        if (rc != Z_OK && rc != Z_STREAM_END && rc != Z_BUF_ERROR) {
            inflateEnd(&z);
            return -1;
        }
        {
            size_t got = sizeof buf - z.avail_out;
            if (got && fwrite(buf, 1, got, out) != got) {
                inflateEnd(&z);
                return -1;
            }
            wrote += got;
        }
    } while (rc != Z_STREAM_END && (z.avail_in || z.avail_out == 0));
    inflateEnd(&z);
    (void)expect;
    (void)wrote;
    return 0;
}

static int extract_zip(const char *zip_path, const char *dest)
{
    size_t len = 0;
    const unsigned char *data = fv_map(zip_path, &len);
    fv_zip *zip;
    size_t i;

    if (!data) {
        set_err("cannot read the UFDR archive");
        return -1;
    }
    zip = fv_zip_open(data, len);
    if (!zip) {
        fv_unmap(data, len);
        set_err("the UFDR file is not a readable ZIP archive");
        return -1;
    }
    if (mkdir_p(dest) != 0) {
        fv_zip_close(zip);
        fv_unmap(data, len);
        return -1;
    }
    for (i = 0; i < zip->count; i++) {
        const fv_zip_entry *e = &zip->entries[i];
        char path[4096];
        char parent[4096];
        char *slash;
        FILE *fp;
        const unsigned char *local;
        uint64_t start;

        if (!e->name || e->encrypted)
            continue;
        if (strstr(e->name, ".."))
            continue;
        if (snprintf(path, sizeof path, "%s/%s", dest, e->name) >= (int)sizeof path)
            continue;
        if (e->directory) {
            mkdir_p(path);
            continue;
        }
        snprintf(parent, sizeof parent, "%s", path);
        slash = strrchr(parent, '/');
        if (slash) {
            *slash = '\0';
            mkdir_p(parent);
        }
        if (e->offset + 30 > zip->len)
            continue;
        local = zip->data + e->offset;
        if (fv_le32(local) != 0x04034b50u)
            continue;
        start = e->offset + 30 + fv_le16(local + 26) + fv_le16(local + 28);
        if (start > zip->len || e->packed > zip->len - start)
            continue;
        fp = fopen(path, "wb");
        if (!fp)
            continue;
        if (e->method == 0) {
            if (e->packed && fwrite(zip->data + start, 1, (size_t)e->packed, fp) != (size_t)e->packed) {
                fclose(fp);
                continue;
            }
        } else if (e->method == 8) {
            if (inflate_member(zip->data + start, (size_t)e->packed, fp, e->size) != 0) {
                fclose(fp);
                unlink(path);
                continue;
            }
        } else {
            fclose(fp);
            unlink(path);
            continue;
        }
        fclose(fp);
    }
    fv_zip_close(zip);
    fv_unmap(data, len);
    return 0;
}

static void xml_unescape(const char *in, size_t n, fv_buf *out)
{
    size_t i = 0;
    while (i < n) {
        if (in[i] == '&') {
            if (i + 4 <= n && strncmp(in + i, "&lt;", 4) == 0) {
                fv_buf_putc(out, '<');
                i += 4;
                continue;
            }
            if (i + 4 <= n && strncmp(in + i, "&gt;", 4) == 0) {
                fv_buf_putc(out, '>');
                i += 4;
                continue;
            }
            if (i + 5 <= n && strncmp(in + i, "&amp;", 5) == 0) {
                fv_buf_putc(out, '&');
                i += 5;
                continue;
            }
            if (i + 6 <= n && strncmp(in + i, "&quot;", 6) == 0) {
                fv_buf_putc(out, '"');
                i += 6;
                continue;
            }
            if (i + 6 <= n && strncmp(in + i, "&apos;", 6) == 0) {
                fv_buf_putc(out, '\'');
                i += 6;
                continue;
            }
        }
        fv_buf_putc(out, in[i++]);
    }
}

static const char *local_name(const char *name)
{
    const char *colon = strrchr(name, ':');
    return colon ? colon + 1 : name;
}

static int attr_value(const char *tag, const char *key, char *out, size_t n)
{
    size_t klen = strlen(key);
    const char *p = tag;

    out[0] = '\0';
    while (*p) {
        while (*p && isspace((unsigned char)*p))
            p++;
        if (strncmp(p, key, klen) == 0 && (p[klen] == '=' || isspace((unsigned char)p[klen]))) {
            p += klen;
            while (*p && isspace((unsigned char)*p))
                p++;
            if (*p != '=')
                continue;
            p++;
            while (*p && isspace((unsigned char)*p))
                p++;
            if (*p == '"' || *p == '\'') {
                char q = *p++;
                size_t i = 0;
                while (*p && *p != q && i + 1 < n)
                    out[i++] = *p++;
                out[i] = '\0';
                return 1;
            }
        }
        while (*p && !isspace((unsigned char)*p))
            p++;
    }
    return 0;
}

static void sanitize_rel(const char *in, char *out, size_t n)
{
    size_t i = 0;
    const char *p = in ? in : "";

    while (*p == '/' || *p == '\\')
        p++;
    if (((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':')
        p += 2;
    while (*p == '/' || *p == '\\')
        p++;
    while (*p && i + 1 < n) {
        char c = *p++;
        if (c == '\\')
            c = '/';
        if (c == '/' && i && out[i - 1] == '/')
            continue;
        out[i++] = c;
    }
    while (i && out[i - 1] == '/')
        i--;
    out[i] = '\0';
    if (strstr(out, ".."))
        out[0] = '\0';
}

struct ufdr_file {
    char path[1024];
    char local[1024];
    char md5[40];
    char sha256[72];
    char size[32];
    char mtime[40];
    int deleted;
};

struct file_list {
    struct ufdr_file *v;
    size_t n;
    size_t cap;
};

static int add_file_row(struct file_list *list, const struct ufdr_file *row)
{
    if (list->n == list->cap) {
        size_t cap = list->cap ? list->cap * 2 : 64;
        struct ufdr_file *nv = realloc(list->v, cap * sizeof *nv);
        if (!nv)
            return -1;
        list->v = nv;
        list->cap = cap;
    }
    list->v[list->n++] = *row;
    return 0;
}

static void take_meta(struct ufdr_file *row, const char *name, const char *value)
{
    if (!name || !value)
        return;
    if (fv_ieq(name, "Local Path") || fv_ieq(name, "LocalPath"))
        snprintf(row->local, sizeof row->local, "%s", value);
    else if (fv_ieq(name, "MD5"))
        snprintf(row->md5, sizeof row->md5, "%s", value);
    else if (fv_ieq(name, "SHA256") || fv_ieq(name, "SHA-256"))
        snprintf(row->sha256, sizeof row->sha256, "%s", value);
    else if (fv_ieq(name, "Modify Time") || fv_ieq(name, "Modified") || fv_ieq(name, "Last Modified"))
        snprintf(row->mtime, sizeof row->mtime, "%s", value);
    else if (fv_ieq(name, "Size") && !row->size[0])
        snprintf(row->size, sizeof row->size, "%s", value);
}

static int parse_report_files(const char *xml, size_t n, struct file_list *list)
{
    size_t i = 0;

    while (i < n) {
        if (xml[i] != '<') {
            i++;
            continue;
        }
        if (i + 1 < n && xml[i + 1] == '/') {
            i++;
            continue;
        }
        if (i + 3 < n && xml[i + 1] == '!' )
            {
                i++;
                continue;
            }
        {
            size_t start = i + 1;
            size_t end = start;
            char tag[256];
            char name[64];
            int self = 0;
            size_t tlen;
            while (end < n && xml[end] != '>')
                end++;
            if (end >= n)
                break;
            tlen = end - start;
            if (tlen >= sizeof tag)
                tlen = sizeof tag - 1;
            memcpy(tag, xml + start, tlen);
            tag[tlen] = '\0';
            if (tlen && tag[tlen - 1] == '/') {
                self = 1;
                tag[tlen - 1] = '\0';
            }
            {
                size_t k = 0;
                while (tag[k] && !isspace((unsigned char)tag[k]) && k + 1 < sizeof name) {
                    name[k] = tag[k];
                    k++;
                }
                name[k] = '\0';
            }
            if (strcmp(local_name(name), "file") == 0) {
                struct ufdr_file row;
                char deleted[16];
                memset(&row, 0, sizeof row);
                attr_value(tag, "path", row.path, sizeof row.path);
                attr_value(tag, "size", row.size, sizeof row.size);
                if (attr_value(tag, "deleted", deleted, sizeof deleted) &&
                    (fv_ieq(deleted, "true") || strcmp(deleted, "1") == 0))
                    row.deleted = 1;
                if (!self) {
                    size_t j = end + 1;
                    int depth = 1;
                    while (j < n && depth > 0) {
                        if (xml[j] != '<') {
                            j++;
                            continue;
                        }
                        if (j + 1 < n && xml[j + 1] == '/') {
                            size_t e = j + 2;
                            char close[64];
                            size_t c = 0;
                            while (e < n && xml[e] != '>' && c + 1 < sizeof close)
                                close[c++] = xml[e++];
                            close[c] = '\0';
                            if (strcmp(local_name(close), "file") == 0)
                                depth--;
                            j = e < n ? e + 1 : n;
                            continue;
                        }
                        {
                            size_t s = j + 1;
                            size_t e = s;
                            char inner[256];
                            char iname[64];
                            char item_name[128];
                            size_t ilen;
                            int iself = 0;
                            while (e < n && xml[e] != '>')
                                e++;
                            if (e >= n)
                                break;
                            ilen = e - s;
                            if (ilen >= sizeof inner)
                                ilen = sizeof inner - 1;
                            memcpy(inner, xml + s, ilen);
                            inner[ilen] = '\0';
                            if (ilen && inner[ilen - 1] == '/') {
                                iself = 1;
                                inner[ilen - 1] = '\0';
                            }
                            {
                                size_t k = 0;
                                while (inner[k] && !isspace((unsigned char)inner[k]) && k + 1 < sizeof iname) {
                                    iname[k] = inner[k];
                                    k++;
                                }
                                iname[k] = '\0';
                            }
                            if (!iself && (strcmp(local_name(iname), "item") == 0 || strcmp(local_name(iname), "field") == 0)) {
                                fv_buf val;
                                size_t t = e + 1;
                                fv_buf_init(&val);
                                attr_value(inner, "name", item_name, sizeof item_name);
                                while (t < n && xml[t] != '<')
                                    t++;
                                xml_unescape(xml + e + 1, t - (e + 1), &val);
                                take_meta(&row, item_name, val.d ? val.d : "");
                                fv_buf_free(&val);
                            }
                            if (!iself && strcmp(local_name(iname), "file") == 0)
                                depth++;
                            j = e + 1;
                        }
                    }
                    i = j;
                } else {
                    i = end + 1;
                }
                if (row.path[0] || row.local[0])
                    add_file_row(list, &row);
                continue;
            }
            i = end + 1;
        }
    }
    return 0;
}

static void csv_field(FILE *fp, const char *s)
{
    fputc('"', fp);
    for (; s && *s; s++) {
        if (*s == '"')
            fputc('"', fp);
        fputc(*s, fp);
    }
    fputc('"', fp);
}

static void write_csv_row(FILE *fp, const char *exported, const char *volume, const char *name, const char *type,
                          long long size, long long mtime, const char *md5)
{
    csv_field(fp, exported);
    fputc(',', fp);
    csv_field(fp, exported);
    fputc(',', fp);
    csv_field(fp, volume);
    fputc(',', fp);
    csv_field(fp, "ufdr");
    fputc(',', fp);
    csv_field(fp, name);
    fputc(',', fp);
    csv_field(fp, type);
    fprintf(fp, ",0100644,rw-r--r--,0,0,%lld,1,0,0,0,0,%lld,0,%lld,0,0,", size, mtime, mtime);
    csv_field(fp, md5 ? md5 : "");
    fputs(",\"\",\"\",\"\",\"\"\n", fp);
}

static int catalog_tree(FILE *csv, const char *root, const char *rel, const char *volume)
{
    DIR *d;
    struct dirent *de;
    char dir[4096];

    if (rel[0]) {
        if (snprintf(dir, sizeof dir, "%s/%s", root, rel) >= (int)sizeof dir)
            return -1;
    } else if (snprintf(dir, sizeof dir, "%s", root) >= (int)sizeof dir) {
        return -1;
    }
    d = opendir(dir);
    if (!d)
        return 0;
    while ((de = readdir(d)) != NULL) {
        char child_rel[4096];
        char full[4096];
        char exported[4096];
        struct stat st;
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        if (rel[0]) {
            if (snprintf(child_rel, sizeof child_rel, "%s/%s", rel, de->d_name) >= (int)sizeof child_rel)
                continue;
        } else if (snprintf(child_rel, sizeof child_rel, "%s", de->d_name) >= (int)sizeof child_rel) {
            continue;
        }
        if (snprintf(full, sizeof full, "%s/%s", dir, de->d_name) >= (int)sizeof full)
            continue;
        if (lstat(full, &st) != 0)
            continue;
        if (snprintf(exported, sizeof exported, "%s/%s", volume, child_rel) >= (int)sizeof exported)
            continue;
        write_csv_row(csv, exported, "p1", de->d_name, S_ISDIR(st.st_mode) ? "directory" : "file",
                      (long long)st.st_size, (long long)st.st_mtime, "");
        if (S_ISDIR(st.st_mode))
            catalog_tree(csv, root, child_rel, volume);
    }
    closedir(d);
    return 0;
}

static int restore_paths(const char *stage, const char *volume_dir, struct file_list *files)
{
    size_t i;
    int restored = 0;

    for (i = 0; i < files->n; i++) {
        char local[1024];
        char orig[1024];
        char src[4096];
        char dst[4096];
        sanitize_rel(files->v[i].local, local, sizeof local);
        sanitize_rel(files->v[i].path, orig, sizeof orig);
        if (!local[0] || !orig[0])
            continue;
        if (snprintf(src, sizeof src, "%s/%s", stage, local) >= (int)sizeof src)
            continue;
        if (!is_file(src) && !is_dir(src))
            continue;
        if (snprintf(dst, sizeof dst, "%s/%s", volume_dir, orig) >= (int)sizeof dst)
            continue;
        if (copy_tree(src, dst) == 0)
            restored++;
    }
    return restored;
}

static int export_ufdr(const char *source, const char *dest)
{
    char stem[256];
    char stage[4096];
    char volume_rel[512];
    char volume_dir[4096];
    char report[4096];
    char csv_path[4096];
    char joined[4096];
    const char *zip_path = source;
    unsigned char *xml = NULL;
    size_t xml_len = 0;
    struct file_list files;
    FILE *csv;
    int joined_ok = 0;

    memset(&files, 0, sizeof files);
    if (!is_ufdr_source(source)) {
        set_err("not a Cellebrite UFDR source");
        return -1;
    }
    stem_of(source, stem, sizeof stem);
    if (is_dir(dest))
        rmtree(dest);
    if (mkdir_p(dest) != 0) {
        set_err("cannot create the export folder");
        return -1;
    }
    if (snprintf(stage, sizeof stage, "%s/stage", dest) >= (int)sizeof stage ||
        snprintf(volume_rel, sizeof volume_rel, "%s/p1", stem) >= (int)sizeof volume_rel ||
        snprintf(volume_dir, sizeof volume_dir, "%s/%s", dest, volume_rel) >= (int)sizeof volume_dir ||
        snprintf(csv_path, sizeof csv_path, "%s/files.csv", dest) >= (int)sizeof csv_path)
        return -1;
    if (is_dir(source)) {
        if (copy_tree(source, stage) != 0) {
            set_err("cannot copy the extracted UFDR folder");
            return -1;
        }
    } else {
        if (snprintf(joined, sizeof joined, "%s/joined.ufdr", dest) >= (int)sizeof joined)
            return -1;
        joined_ok = join_split(source, joined);
        if (joined_ok < 0) {
            set_err("cannot join the split UFDR segments");
            return -1;
        }
        if (joined_ok > 0)
            zip_path = joined;
        if (extract_zip(zip_path, stage) != 0)
            return -1;
        if (joined_ok > 0)
            unlink(joined);
    }
    if (snprintf(report, sizeof report, "%s/report.xml", stage) >= (int)sizeof report || !is_file(report)) {
        set_err("the UFDR source has no report.xml");
        rmtree(stage);
        return -1;
    }
    xml = fv_slurp(report, 512ull * 1024ull * 1024ull, &xml_len);
    if (xml)
        parse_report_files((const char *)xml, xml_len, &files);
    free(xml);
    if (mkdir_p(volume_dir) != 0)
        return -1;
    if (restore_paths(stage, volume_dir, &files) == 0) {
        /* Keep the Cellebrite layout when report.xml named no local files. */
        copy_tree(stage, volume_dir);
    } else {
        char dest_report[4096];
        snprintf(dest_report, sizeof dest_report, "%s/report.xml", volume_dir);
        copy_file(report, dest_report);
        /* Files that were not listed still belong in the case. */
        {
            DIR *d = opendir(stage);
            struct dirent *de;
            if (d) {
                while ((de = readdir(d)) != NULL) {
                    char from[4096];
                    char to[4096];
                    if (de->d_name[0] == '.')
                        continue;
                    if (strcmp(de->d_name, "report.xml") == 0 || strcmp(de->d_name, "files") == 0)
                        continue;
                    snprintf(from, sizeof from, "%s/%s", stage, de->d_name);
                    snprintf(to, sizeof to, "%s/ufdr/%s", volume_dir, de->d_name);
                    if (!is_file(to) && !is_dir(to))
                        copy_tree(from, to);
                }
                closedir(d);
            }
        }
    }
    rmtree(stage);
    csv = fopen(csv_path, "w");
    if (!csv) {
        set_err("cannot write files.csv");
        return -1;
    }
    fputs("path,exported,volume,filesystem,name,type,mode,permissions,uid,gid,size,nlink,inode,rdev,blocks,blksize,"
          "atime,atime_nsec,mtime,mtime_nsec,ctime,ctime_nsec,hash_limit,md5,sha1,hash_skipped,link,error,fs_meta\n",
          csv);
    catalog_tree(csv, volume_dir, "", volume_rel);
    fclose(csv);
    free(files.v);
    return 0;
}

static int probe_ufdr(const char *path)
{
    struct stat st;
    char human[32];
    long long size = 0;

    if (!is_ufdr_source(path)) {
        fprintf(stderr, "not a Cellebrite UFDR source\n");
        return 1;
    }
    if (stat(path, &st) == 0)
        size = (long long)st.st_size;
    size_human(size, human, sizeof human);
    printf("{\n  \"format\": \"ufdr\",\n  \"path\": ");
    {
        fv_buf b;
        fv_buf_init(&b);
        fv_buf_json_string(&b, path);
        fputs(b.d ? b.d : "\"\"", stdout);
        fv_buf_free(&b);
    }
    printf(",\n  \"size\": %lld,\n  \"volumes\": [\n    {\n      \"number\": 1,\n      \"mount\": true,\n"
           "      \"label\": \"UFDR\",\n      \"table\": \"ufdr\",\n      \"content\": \"Cellebrite UFDR\",\n"
           "      \"size\": %lld,\n      \"size_human\": \"%s\"\n    }\n  ]\n}\n",
           size, size, human);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 4 && strcmp(argv[1], "probe") == 0 && strcmp(argv[2], "-j") == 0)
        return probe_ufdr(argv[3]);
    if (argc == 4 && strcmp(argv[1], "export") == 0) {
        if (export_ufdr(argv[2], argv[3]) != 0) {
            fprintf(stderr, "%s\n", g_err[0] ? g_err : "ufdr export failed");
            return 1;
        }
        return 0;
    }
    fprintf(stderr, "usage: fv-ufdr probe -j FILE | fv-ufdr export FILE DEST\n");
    return 2;
}
