#include "fv.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int sha256_of(const char *path, char *out, size_t n)
{
    int fd[2];
    pid_t pid;
    char buf[128];
    ssize_t got;
    size_t i = 0;

    if (!path || pipe(fd) != 0)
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
        if (getenv("FV_GPU") && getenv("FV_GPU")[0] == '1' && access("/usr/bin/fv-hash-gpu", X_OK) == 0)
            execl("/usr/bin/fv-hash-gpu", "fv-hash-gpu", "sha256", path, (char *)NULL);
        execlp("sha256sum", "sha256sum", path, (char *)NULL);
        _exit(127);
    }
    close(fd[1]);
    got = read(fd[0], buf, sizeof buf - 1);
    close(fd[0]);
    waitpid(pid, NULL, 0);
    if (got <= 0)
        return -1;
    buf[got] = '\0';
    while (buf[i] && i < n - 1 && ((buf[i] >= '0' && buf[i] <= '9') || (buf[i] >= 'a' && buf[i] <= 'f') ||
                                   (buf[i] >= 'A' && buf[i] <= 'F'))) {
        out[i] = buf[i];
        i++;
    }
    out[i] = '\0';
    if (i == 64)
        return 0;
    if (getenv("FV_GPU") && getenv("FV_GPU")[0] == '1') {
        unsetenv("FV_GPU");
        return sha256_of(path, out, n);
    }
    return -1;
}

static int accept(const fv_record *rec)
{
    return rec->type && strcmp(rec->type, "file") == 0 && rec->abs_content;
}

static void enrich(const fv_record *rec, fv_attrs *attrs)
{
    char hash[80];
    if (sha256_of(rec->abs_content, hash, sizeof hash) == 0)
        fv_attrs_str(attrs, "sha256", hash);
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "sha256-file",
        .main_category = "Analysis",
        .sub_category = "Integrity",
        .artefact_type = "sha256-file",
        .description = "SHA-256 of a file recorded for integrity checks.",
        .version = "1",
        .accept = accept,
        .enrich = enrich,
    };
    return fv_module_main(argc, argv, &mod);
}
