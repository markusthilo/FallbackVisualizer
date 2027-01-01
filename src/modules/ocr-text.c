#include "fv.h"

#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int looks_image(const fv_record *rec)
{
    if (rec->magic_len >= 3 && rec->magic[0] == 0xff && rec->magic[1] == 0xd8 && rec->magic[2] == 0xff)
        return 1;
    if (rec->magic_len >= 8 && memcmp(rec->magic, "\x89PNG\r\n\x1a\n", 8) == 0)
        return 1;
    if (rec->magic_len >= 6 && (memcmp(rec->magic, "GIF87a", 6) == 0 || memcmp(rec->magic, "GIF89a", 6) == 0))
        return 1;
    if (rec->magic_len >= 2 && rec->magic[0] == 'B' && rec->magic[1] == 'M')
        return 1;
    if (rec->magic_len >= 4 && memcmp(rec->magic, "%PDF", 4) == 0)
        return 1;
    return 0;
}

static int tesseract_ready(void)
{
    return access("/usr/bin/tesseract", X_OK) == 0;
}

static int ocr_file(const char *path, fv_buf *text)
{
    int fd[2];
    pid_t pid;
    char buf[4096];
    ssize_t got;

    if (pipe(fd) != 0)
        return -1;
    pid = fork();
    if (pid < 0) {
        close(fd[0]);
        close(fd[1]);
        return -1;
    }
    if (pid == 0) {
        dup2(fd[1], STDOUT_FILENO);
        close(fd[0]);
        close(fd[1]);
        execl("/usr/bin/tesseract", "tesseract", path, "stdout", "-l", "eng+deu+fra+spa+por+ita+nld", "--psm", "6",
              (char *)NULL);
        _exit(127);
    }
    close(fd[1]);
    while ((got = read(fd[0], buf, sizeof buf)) > 0)
        fv_buf_add(text, buf, (size_t)got);
    close(fd[0]);
    waitpid(pid, NULL, 0);
    if (text->n)
        return 0;
    /* Extra language data may be missing. English is always tried next. */
    if (pipe(fd) != 0)
        return -1;
    pid = fork();
    if (pid < 0) {
        close(fd[0]);
        close(fd[1]);
        return -1;
    }
    if (pid == 0) {
        dup2(fd[1], STDOUT_FILENO);
        close(fd[0]);
        close(fd[1]);
        execl("/usr/bin/tesseract", "tesseract", path, "stdout", "-l", "eng", "--psm", "6", (char *)NULL);
        _exit(127);
    }
    close(fd[1]);
    while ((got = read(fd[0], buf, sizeof buf)) > 0)
        fv_buf_add(text, buf, (size_t)got);
    close(fd[0]);
    waitpid(pid, NULL, 0);
    return text->n ? 0 : -1;
}

struct scan {
    const fv_module *mod;
    int hits;
};

static int on_record(const fv_record *rec, void *user)
{
    struct scan *scan = user;
    fv_buf text;
    fv_attrs *attrs;
    fv_hit hit;

    if (!fv_is_file(rec) || !rec->abs_content || !looks_image(rec))
        return 0;
    if (rec->has_size && rec->size > 20 * 1024 * 1024)
        return 0;
    fv_buf_init(&text);
    if (ocr_file(rec->abs_content, &text) != 0) {
        fv_buf_free(&text);
        return 0;
    }
    while (text.n && (text.d[text.n - 1] == '\n' || text.d[text.n - 1] == '\r' || text.d[text.n - 1] == ' '))
        text.d[--text.n] = '\0';
    if (text.n < 4) {
        fv_buf_free(&text);
        return 0;
    }
    attrs = fv_attrs_new();
    if (!attrs) {
        fv_buf_free(&text);
        return -1;
    }
    memset(&hit, 0, sizeof hit);
    fv_enrich_metadata(rec, attrs);
    fv_attrs_str(attrs, "ocr", "tesseract");
    hit.text = text.d;
    fv_emit_hit(scan->mod, rec, attrs, &hit);
    fv_attrs_free(attrs);
    fv_buf_free(&text);
    scan->hits++;
    return 0;
}

static int run(const char *export_root, const fv_module *mod)
{
    struct scan scan = {mod, 0};

    if (!tesseract_ready())
        return 0;
    if (fv_walk(export_root, on_record, &scan) != 0) {
        fprintf(stderr, "%s: %s\n", mod->artefact_type, fv_walk_error());
        return -1;
    }
    return scan.hits;
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "ocr-text",
        .main_category = "Analysis",
        .sub_category = "Keyword",
        .artefact_type = "ocr-text",
        .description = "Text recognised in a picture or PDF by Tesseract, when that program is installed.",
        .version = "1",
        .run = run,
        .view = "text",
    };
    return fv_module_main(argc, argv, &mod);
}
