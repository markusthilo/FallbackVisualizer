#define _GNU_SOURCE
#include "fv.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

struct scan {
    const fv_module *mod;
    int hits;
};

static int looks_video(const fv_record *rec)
{
    if (!fv_is_file(rec) || rec->magic_len < 12)
        return 0;
    if (memcmp(rec->magic + 4, "ftyp", 4) == 0)
        return 1;
    if (rec->magic[0] == 0x1A && rec->magic[1] == 0x45 && rec->magic[2] == 0xDF && rec->magic[3] == 0xA3)
        return 1;
    if (memcmp(rec->magic, "RIFF", 4) == 0)
        return 1;
    return 0;
}

static int ffmpeg_thumb(const char *src, const char *dst)
{
    pid_t pid = fork();
    int status = 0;
    if (pid < 0)
        return -1;
    if (pid == 0) {
        execl("/usr/bin/ffmpeg", "ffmpeg", "-y", "-loglevel", "error", "-ss", "1", "-i", src, "-frames:v", "1",
              "-vf", "scale=320:-1", dst, (char *)NULL);
        _exit(127);
    }
    waitpid(pid, &status, 0);
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
}

static int on_record(const fv_record *rec, void *user)
{
    struct scan *scan = user;
    fv_attrs *attrs;
    fv_hit hit;
    char tmp[] = "/tmp/fv-thumb-XXXXXX.jpg";
    int fd;

    if (!looks_video(rec) || !rec->abs_content)
        return 0;
    if (access("/usr/bin/ffmpeg", X_OK) != 0)
        return 0;
    fd = mkstemps(tmp, 4);
    if (fd < 0)
        return 0;
    close(fd);
    if (ffmpeg_thumb(rec->abs_content, tmp) != 0) {
        unlink(tmp);
        return 0;
    }
    attrs = fv_attrs_new();
    if (!attrs) {
        unlink(tmp);
        return -1;
    }
    memset(&hit, 0, sizeof hit);
    fv_enrich_metadata(rec, attrs);
    fv_attrs_str(attrs, "thumbnail", "ffmpeg");
    hit.view = "image";
    fv_emit_hit(scan->mod, rec, attrs, &hit);
    fv_attrs_free(attrs);
    /* The work writer copies the video as preview. Replace that with the still picture. */
    if (fv_work_root()) {
        char dest[4096];
        if (snprintf(dest, sizeof dest, "%s/video-thumb/%06d/preview", fv_work_root(), scan->hits + 1) < (int)sizeof dest) {
            FILE *in = fopen(tmp, "rb");
            FILE *out = fopen(dest, "wb");
            if (in && out) {
                char buf[4096];
                size_t n;
                while ((n = fread(buf, 1, sizeof buf, in)) > 0)
                    fwrite(buf, 1, n, out);
            }
            if (in)
                fclose(in);
            if (out)
                fclose(out);
        }
    }
    unlink(tmp);
    scan->hits++;
    return 0;
}

static int run(const char *export_root, const fv_module *mod)
{
    struct scan scan = {mod, 0};
    if (fv_walk(export_root, on_record, &scan) != 0)
        return -1;
    return scan.hits;
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "video-thumb",
        .main_category = "Multimedia",
        .sub_category = "Videos",
        .artefact_type = "video-thumb",
        .description = "Still picture taken from a video by ffmpeg, for the gallery.",
        .version = "1",
        .run = run,
        .view = "image",
    };
    return fv_module_main(argc, argv, &mod);
}
