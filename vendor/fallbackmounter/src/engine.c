#include "internal.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/fs.h>

#define FM_MAX_LOOP 48
#define FM_MAX_DM 192
#define FM_MAX_IMAGES 8
#define FM_MAX_MOUNT 96
#define FM_MAX_CRYPT 24
#define FM_MAX_VG 8
#define FM_MAX_HELPER 16
#define FM_MAX_VSS 12
#define FM_MAX_BDE 24
#define FM_MAX_RAID 8
#define FM_MAX_MD 8
#define FM_MAX_MD_MEM 32
#define FM_MAX_LVM 32
#define FM_MAX_LDM 16
#define FM_MAX_PUB 160

typedef struct fm_state {
    char id[32];
    char dir[FM_PATH_MAX];
    char source[FM_PATH_MAX];
    char mountpoint[FM_PATH_MAX];
    char format[16];
    char backend[FM_PATH_MAX];
    char open_format[16];
    char fuse_mount[FM_PATH_MAX];
    pid_t fuse_pid;
    char nbd_dev[64];
    pid_t nbd_pid;
    char more_nbd[FM_MAX_IMAGES][64];
    pid_t more_nbd_pid[FM_MAX_IMAGES];
    int nmore_nbd;
    char aff_mount[FM_PATH_MAX];
    pid_t aff_pid;
    int created_mp;
    int bind_raw;
    int bind_info;
    int info_txt_created;
    int info_json_created;
    int allow_exec;
    mode_t file_mode;
    uid_t file_uid;
    gid_t file_gid;
    char loops[FM_MAX_LOOP][64];
    int nloops;
    char dms[FM_MAX_DM][80];
    int ndms;
    char mounts[FM_MAX_MOUNT][FM_PATH_MAX];
    int nmounts;
    char pubs[FM_MAX_PUB][FM_PATH_MAX];
    int npubs;
    int pub_bare;
    int nimages;
    char crypts[FM_MAX_CRYPT][80];
    int ncrypts;
    char vgs[FM_MAX_VG][128];
    int nvgs;
    char helpers[FM_MAX_HELPER][FM_PATH_MAX];
    int nhelpers;
    pid_t helper_pids[FM_MAX_HELPER];
    int nhelper_pids;
    char vss_devs[FM_MAX_VSS][64];
    pid_t vss_pids[FM_MAX_VSS];
    int nvss;
    char bde_devs[FM_MAX_BDE][64];
    pid_t bde_pids[FM_MAX_BDE];
    int nbde;
    char raid_devs[FM_MAX_RAID][64];
    pid_t raid_pids[FM_MAX_RAID];
    int nraidnbd;
    char mds[FM_MAX_MD][80];
    int nmds;
    char ldms[FM_MAX_LDM][80];
    int nldms;
} fm_state;

struct fm_raid_mem {
    char dev[80];
    int partno;
    char name[80];
    char md5[33];
};

struct fm_lvm_mem {
    char dev[80];
    int partno;
    int depth;
    char md5[33];
};

struct fm_staged {
    char dev[64];
    char name[80];
    char hint[32];
    char force[32];
    char md5[33];
    int partno;
    int layer;
};

typedef struct fm_decoded {
    fm_image *img;
    char backend[FM_PATH_MAX];
    char open_format[16];
    char detected[16];
    uint64_t hinted_size;
    char nbd_dev[64];
    pid_t nbd_pid;
    char aff_mount[FM_PATH_MAX];
    pid_t aff_pid;
    char note[FM_ERR_MAX];
    char tree[FM_PATH_MAX];
} fm_decoded;

typedef struct fm_job {
    fm_state *st;
    const fm_mount_opts *opt;
    fm_mount_report *rep;
    char *err;
    size_t errlen;
    uid_t uid;
    gid_t gid;
    int sector;
    char raw_path[FM_PATH_MAX];
    struct fm_raid_mem raid[FM_MAX_MD_MEM];
    int nraid;
    struct fm_lvm_mem lvm[FM_MAX_LVM];
    int nlvm;
    int layer_depth;                 /* assemble_layers() calls that are under way */
    char lv_names[FM_MAX_BDE][120];  /* logical volumes published so far */
    int nlv_names;
    char force_type[32];
    int want_ldm;
    int ldm_partno;
    char ldm_name[80];
    char image_md5[33];
    char ldm_md5[33];
    int image_index;
    const char *part_nbd;
    char secrets[8][512];
    int nsecrets;
} fm_job;

static void kill_pid(pid_t pid);

const char *fm_state_root(void)
{
    static char root[FM_PATH_MAX];
    if (root[0])
        return root;
    if (fm_mkdir_p("/run/fallbackmounter", 0755) == 0) {
        chmod("/run/fallbackmounter", 0755);
        snprintf(root, sizeof root, "/run/fallbackmounter");
        return root;
    }
    snprintf(root, sizeof root, "/tmp/fallbackmounter-%ld", (long)geteuid());
    if (fm_mkdir_p(root, 0700) != 0)
        snprintf(root, sizeof root, "/tmp");
    return root;
}

static void job_info(const fm_job *job, const char *line)
{
    if (job && job->opt && job->opt->on_info)
        job->opt->on_info(line, job->opt->info_ctx);
}

static void add_item(fm_mount_report *rep, int number, const char *name, const char *fs, int mounted,
                     const char *detail)
{
    fm_mount_item *it;
    if (!rep || rep->nitems >= FM_PART_MAX)
        return;
    it = &rep->items[rep->nitems++];
    memset(it, 0, sizeof *it);
    it->number = number;
    snprintf(it->name, sizeof it->name, "%s", name ? name : "");
    snprintf(it->fs, sizeof it->fs, "%s", fs ? fs : "");
    it->mounted = mounted;
    snprintf(it->detail, sizeof it->detail, "%s", detail ? detail : "");
}

static int state_path(const fm_state *st, char *out, size_t outlen)
{
    return snprintf(out, outlen, "%s/state", st->dir) < (int)outlen ? 0 : -1;
}

static int state_save(const fm_state *st)
{
    char path[FM_PATH_MAX];
    char tmp[FM_PATH_MAX];
    FILE *f;
    int i;

    if (state_path(st, path, sizeof path) != 0)
        return -1;
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    f = fopen(tmp, "w");
    if (!f)
        return -1;
    if (fchmod(fileno(f), 0600) != 0) {
        fclose(f);
        unlink(tmp);
        return -1;
    }
    fprintf(f, "id=%s\n", st->id);
    fprintf(f, "source=%s\n", st->source);
    fprintf(f, "mountpoint=%s\n", st->mountpoint);
    fprintf(f, "format=%s\n", st->format);
    fprintf(f, "backend=%s\n", st->backend);
    fprintf(f, "open_format=%s\n", st->open_format);
    fprintf(f, "fuse_mount=%s\n", st->fuse_mount);
    fprintf(f, "fuse_pid=%d\n", (int)st->fuse_pid);
    fprintf(f, "nbd_dev=%s\n", st->nbd_dev);
    fprintf(f, "nbd_pid=%d\n", (int)st->nbd_pid);
    for (i = 0; i < st->nmore_nbd; i++) {
        fprintf(f, "more_nbd=%s\n", st->more_nbd[i]);
        fprintf(f, "more_nbd_pid=%d\n", (int)st->more_nbd_pid[i]);
    }
    fprintf(f, "aff_mount=%s\n", st->aff_mount);
    fprintf(f, "aff_pid=%d\n", (int)st->aff_pid);
    fprintf(f, "created_mp=%d\n", st->created_mp);
    fprintf(f, "bind_raw=%d\n", st->bind_raw);
    fprintf(f, "bind_info=%d\n", st->bind_info);
    fprintf(f, "info_txt_created=%d\n", st->info_txt_created);
    fprintf(f, "info_json_created=%d\n", st->info_json_created);
    fprintf(f, "allow_exec=%d\n", st->allow_exec);
    fprintf(f, "file_mode=%o\n", (unsigned)st->file_mode);
    fprintf(f, "file_uid=%u\n", (unsigned)st->file_uid);
    fprintf(f, "file_gid=%u\n", (unsigned)st->file_gid);
    for (i = 0; i < st->nloops; i++)
        fprintf(f, "loop=%s\n", st->loops[i]);
    for (i = 0; i < st->ndms; i++)
        fprintf(f, "dm=%s\n", st->dms[i]);
    for (i = 0; i < st->nmounts; i++)
        fprintf(f, "mount=%s\n", st->mounts[i]);
    for (i = 0; i < st->npubs; i++)
        fprintf(f, "pub=%s\n", st->pubs[i]);
    fprintf(f, "pub_bare=%d\n", st->pub_bare);
    fprintf(f, "nimages=%d\n", st->nimages);
    for (i = 0; i < st->ncrypts; i++)
        fprintf(f, "crypt=%s\n", st->crypts[i]);
    for (i = 0; i < st->nvgs; i++)
        fprintf(f, "vg=%s\n", st->vgs[i]);
    for (i = 0; i < st->nhelpers; i++)
        fprintf(f, "helper=%s\n", st->helpers[i]);
    for (i = 0; i < st->nhelper_pids; i++)
        fprintf(f, "helper_pid=%d\n", (int)st->helper_pids[i]);
    for (i = 0; i < st->nvss; i++) {
        fprintf(f, "vss_dev=%s\n", st->vss_devs[i]);
        fprintf(f, "vss_pid=%d\n", (int)st->vss_pids[i]);
    }
    for (i = 0; i < st->nbde; i++) {
        fprintf(f, "bde_dev=%s\n", st->bde_devs[i]);
        fprintf(f, "bde_pid=%d\n", (int)st->bde_pids[i]);
    }
    for (i = 0; i < st->nraidnbd; i++) {
        fprintf(f, "raid_dev=%s\n", st->raid_devs[i]);
        fprintf(f, "raid_pid=%d\n", (int)st->raid_pids[i]);
    }
    for (i = 0; i < st->nmds; i++)
        fprintf(f, "md=%s\n", st->mds[i]);
    for (i = 0; i < st->nldms; i++)
        fprintf(f, "ldm=%s\n", st->ldms[i]);
    (void)fchown(fileno(f), st->file_uid, st->file_gid);
    if (fflush(f) != 0 || fsync(fileno(f)) != 0) {
        fclose(f);
        unlink(tmp);
        return -1;
    }
    fclose(f);
    if (rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

static void remember(char list[][FM_PATH_MAX], int *n, int max, const char *value)
{
    if (!value || !value[0] || *n >= max)
        return;
    snprintf(list[*n], FM_PATH_MAX, "%s", value);
    (*n)++;
}

static int state_load_file(const char *path, fm_state *st)
{
    FILE *f = fopen(path, "r");
    char line[FM_PATH_MAX + 64];

    if (!f)
        return -1;
    memset(st, 0, sizeof *st);
    while (fgets(line, sizeof line, f)) {
        char *eq = strchr(line, '=');
        char *key;
        char *val;
        if (!eq)
            continue;
        *eq = '\0';
        key = line;
        val = eq + 1;
        val[strcspn(val, "\n")] = '\0';
        if (strcmp(key, "id") == 0)
            snprintf(st->id, sizeof st->id, "%s", val);
        else if (strcmp(key, "source") == 0)
            snprintf(st->source, sizeof st->source, "%s", val);
        else if (strcmp(key, "mountpoint") == 0)
            snprintf(st->mountpoint, sizeof st->mountpoint, "%s", val);
        else if (strcmp(key, "format") == 0)
            snprintf(st->format, sizeof st->format, "%s", val);
        else if (strcmp(key, "backend") == 0)
            snprintf(st->backend, sizeof st->backend, "%s", val);
        else if (strcmp(key, "open_format") == 0)
            snprintf(st->open_format, sizeof st->open_format, "%s", val);
        else if (strcmp(key, "fuse_mount") == 0)
            snprintf(st->fuse_mount, sizeof st->fuse_mount, "%s", val);
        else if (strcmp(key, "fuse_pid") == 0)
            st->fuse_pid = (pid_t)atoi(val);
        else if (strcmp(key, "nbd_dev") == 0)
            snprintf(st->nbd_dev, sizeof st->nbd_dev, "%s", val);
        else if (strcmp(key, "nbd_pid") == 0)
            st->nbd_pid = (pid_t)atoi(val);
        else if (strcmp(key, "more_nbd") == 0) {
            if (st->nmore_nbd < FM_MAX_IMAGES)
                snprintf(st->more_nbd[st->nmore_nbd], sizeof st->more_nbd[0], "%s", val);
        } else if (strcmp(key, "more_nbd_pid") == 0) {
            if (st->nmore_nbd < FM_MAX_IMAGES) {
                st->more_nbd_pid[st->nmore_nbd] = (pid_t)atoi(val);
                st->nmore_nbd++;
            }
        }
        else if (strcmp(key, "aff_mount") == 0)
            snprintf(st->aff_mount, sizeof st->aff_mount, "%s", val);
        else if (strcmp(key, "aff_pid") == 0)
            st->aff_pid = (pid_t)atoi(val);
        else if (strcmp(key, "created_mp") == 0)
            st->created_mp = atoi(val);
        else if (strcmp(key, "bind_raw") == 0)
            st->bind_raw = atoi(val);
        else if (strcmp(key, "bind_info") == 0)
            st->bind_info = atoi(val);
        else if (strcmp(key, "info_txt_created") == 0)
            st->info_txt_created = atoi(val);
        else if (strcmp(key, "info_json_created") == 0)
            st->info_json_created = atoi(val);
        else if (strcmp(key, "allow_exec") == 0)
            st->allow_exec = atoi(val);
        else if (strcmp(key, "file_mode") == 0)
            st->file_mode = (mode_t)strtoul(val, NULL, 8);
        else if (strcmp(key, "file_uid") == 0)
            st->file_uid = (uid_t)strtoul(val, NULL, 10);
        else if (strcmp(key, "file_gid") == 0)
            st->file_gid = (gid_t)strtoul(val, NULL, 10);
        else if (strcmp(key, "loop") == 0) {
            if (st->nloops < FM_MAX_LOOP) {
                snprintf(st->loops[st->nloops], sizeof st->loops[0], "%s", val);
                st->nloops++;
            }
        } else if (strcmp(key, "dm") == 0) {
            if (st->ndms < FM_MAX_DM) {
                snprintf(st->dms[st->ndms], sizeof st->dms[0], "%s", val);
                st->ndms++;
            }
        } else if (strcmp(key, "mount") == 0)
            remember(st->mounts, &st->nmounts, FM_MAX_MOUNT, val);
        else if (strcmp(key, "pub") == 0)
            remember(st->pubs, &st->npubs, FM_MAX_PUB, val);
        else if (strcmp(key, "pub_bare") == 0)
            st->pub_bare = atoi(val);
        else if (strcmp(key, "nimages") == 0)
            st->nimages = atoi(val);
        else if (strcmp(key, "helper") == 0)
            remember(st->helpers, &st->nhelpers, FM_MAX_HELPER, val);
        else if (strcmp(key, "crypt") == 0) {
            if (st->ncrypts < FM_MAX_CRYPT) {
                snprintf(st->crypts[st->ncrypts], sizeof st->crypts[0], "%s", val);
                st->ncrypts++;
            }
        } else if (strcmp(key, "vg") == 0) {
            if (st->nvgs < FM_MAX_VG) {
                snprintf(st->vgs[st->nvgs], sizeof st->vgs[0], "%s", val);
                st->nvgs++;
            }
        } else if (strcmp(key, "helper_pid") == 0) {
            if (st->nhelper_pids < FM_MAX_HELPER)
                st->helper_pids[st->nhelper_pids++] = (pid_t)atoi(val);
        } else if (strcmp(key, "vss_dev") == 0) {
            if (st->nvss < FM_MAX_VSS) {
                snprintf(st->vss_devs[st->nvss], sizeof st->vss_devs[0], "%s", val);
                st->vss_pids[st->nvss] = 0;
                st->nvss++;
            }
        } else if (strcmp(key, "vss_pid") == 0) {
            if (st->nvss > 0)
                st->vss_pids[st->nvss - 1] = (pid_t)atoi(val);
        } else if (strcmp(key, "bde_dev") == 0) {
            if (st->nbde < FM_MAX_BDE) {
                snprintf(st->bde_devs[st->nbde], sizeof st->bde_devs[0], "%s", val);
                st->bde_pids[st->nbde] = 0;
                st->nbde++;
            }
        } else if (strcmp(key, "bde_pid") == 0) {
            if (st->nbde > 0)
                st->bde_pids[st->nbde - 1] = (pid_t)atoi(val);
        } else if (strcmp(key, "raid_dev") == 0) {
            if (st->nraidnbd < FM_MAX_RAID) {
                snprintf(st->raid_devs[st->nraidnbd], sizeof st->raid_devs[0], "%s", val);
                st->raid_pids[st->nraidnbd] = 0;
                st->nraidnbd++;
            }
        } else if (strcmp(key, "raid_pid") == 0) {
            if (st->nraidnbd > 0)
                st->raid_pids[st->nraidnbd - 1] = (pid_t)atoi(val);
        } else if (strcmp(key, "md") == 0) {
            if (st->nmds < FM_MAX_MD) {
                snprintf(st->mds[st->nmds], sizeof st->mds[0], "%s", val);
                st->nmds++;
            }
        } else if (strcmp(key, "ldm") == 0) {
            if (st->nldms < FM_MAX_LDM) {
                snprintf(st->ldms[st->nldms], sizeof st->ldms[0], "%s", val);
                st->nldms++;
            }
        }
    }
    fclose(f);
    snprintf(st->dir, sizeof st->dir, "%s/%s", fm_state_root(), st->id);
    return st->id[0] ? 0 : -1;
}

static int make_id(char *id, size_t idlen)
{
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    unsigned char buf[8];
    ssize_t n;
    if (fd < 0 || idlen < 17)
        return -1;
    n = read(fd, buf, sizeof buf);
    close(fd);
    if (n != (ssize_t)sizeof buf)
        return -1;
    snprintf(id, idlen, "%02x%02x%02x%02x%02x%02x%02x%02x", buf[0], buf[1], buf[2], buf[3], buf[4],
             buf[5], buf[6], buf[7]);
    return 0;
}

static pid_t spawn_helper(char *const argv[], const char *logfile)
{
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        int fd = logfile ? open(logfile, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600) : -1;
        int devnull = open("/dev/null", O_RDONLY | O_CLOEXEC);
        int i;
        if (devnull >= 0)
            dup2(devnull, STDIN_FILENO);
        if (fd >= 0) {
            dup2(fd, STDOUT_FILENO);
            dup2(fd, STDERR_FILENO);
        }
        setsid();
        for (i = 3; i < 256; i++)
            close(i);
        execvp(argv[0], argv);
        _exit(127);
    }
    return pid;
}

static int wait_pred(pid_t pid, int (*ready)(void *), void *ctx, char *err, size_t errlen, const char *what)
{
    int i;
    for (i = 0; i < 50; i++) {
        int st = 0;
        if (ready(ctx))
            return 0;
        if (pid > 0 && waitpid(pid, &st, WNOHANG) == pid) {
            snprintf(err, errlen, "%s stopped before it was ready", what);
            return -1;
        }
        usleep(100000);
    }
    snprintf(err, errlen, "timed out waiting for %s", what);
    return -1;
}

static int file_ready(void *ctx)
{
    struct stat st;
    return stat(ctx, &st) == 0 && S_ISREG(st.st_mode);
}

static int mount_ready(void *ctx)
{
    return fm_is_mounted(ctx);
}

static void note_join(char *note, size_t nlen, const char *extra)
{
    size_t n;
    if (!note || !extra || !extra[0])
        return;
    if (!note[0]) {
        snprintf(note, nlen, "%s", extra);
        return;
    }
    n = strlen(note);
    if (n + 2 >= nlen)
        return;
    snprintf(note + n, nlen - n, "; %s", extra);
}

static int find_regular_file(const char *dir, char *out, size_t outlen)
{
    DIR *d = opendir(dir);
    struct dirent *de;
    uint64_t best = 0;
    int found = 0;

    if (!d)
        return -1;
    while ((de = readdir(d)) != NULL) {
        char path[FM_PATH_MAX];
        struct stat st;
        if (de->d_name[0] == '.')
            continue;
        snprintf(path, sizeof path, "%s/%s", dir, de->d_name);
        if (stat(path, &st) != 0 || !S_ISREG(st.st_mode))
            continue;
        if (!found || (uint64_t)st.st_size >= best) {
            best = (uint64_t)st.st_size;
            snprintf(out, outlen, "%s", path);
            found = 1;
        }
    }
    closedir(d);
    return found ? 0 : -1;
}

static void decode_release(fm_decoded *d, int keep_external)
{
    if (!d)
        return;
    fm_image_close(d->img);
    d->img = NULL;
    if (keep_external)
        return;
    if (d->nbd_dev[0]) {
        fm_nbd_disconnect(d->nbd_dev);
        if (d->nbd_pid > 0) {
            kill(d->nbd_pid, SIGTERM);
            waitpid(d->nbd_pid, NULL, 0);
        }
        d->nbd_dev[0] = '\0';
    }
    if (d->aff_mount[0]) {
        fm_umount_path(d->aff_mount, 1, NULL, 0);
        if (d->aff_pid > 0) {
            kill(d->aff_pid, SIGTERM);
            waitpid(d->aff_pid, NULL, 0);
        }
        rmdir(d->aff_mount);
        d->aff_mount[0] = '\0';
    }
}

static int decode_open(const char *source, const char *workdir, const fm_mount_opts *opt, fm_decoded *d,
                        char *err, size_t errlen)
{
    char path[FM_PATH_MAX];
    const char *use;
    const char *qfmt;
    int tree = 0;

    memset(d, 0, sizeof *d);
    if (fm_unwrap(source, workdir, opt, path, sizeof path, &tree, d->detected, sizeof d->detected, d->note,
                  sizeof d->note, err, errlen) != 0)
        return -1;
    if (tree) {
        snprintf(d->tree, sizeof d->tree, "%s", path);
        snprintf(d->backend, sizeof d->backend, "%s", source);
        snprintf(d->open_format, sizeof d->open_format, "raw");
        d->img = fm_image_open(source, "raw", err, errlen);
        return d->img ? 0 : -1;
    }
    use = path;
    qfmt = fm_qemu_name(d->detected);
    snprintf(d->backend, sizeof d->backend, "%s", use);
    snprintf(d->open_format, sizeof d->open_format, "%s", d->detected);
    if (qfmt)
        note_join(d->note, sizeof d->note, "decoded by the program");
    else if (strcmp(d->detected, "aff") == 0)
        note_join(d->note, sizeof d->note, "decoded by the program");
    (void)workdir;
    d->img = fm_image_open(d->backend, d->open_format, err, errlen);
    if (!d->img)
        return -1;
    return 0;
}

static int default_media_parent(const char *path)
{
    return path && strcmp(path, "/run/media") == 0;
}

static int mkdir_p_owned(const char *path, mode_t mode, uid_t uid, gid_t gid)
{
    char tmp[FM_PATH_MAX];
    size_t len;
    size_t i;

    if (!path || !path[0] || strlen(path) >= sizeof tmp)
        return -1;
    snprintf(tmp, sizeof tmp, "%s", path);
    len = strlen(tmp);
    for (i = 1; i < len; i++) {
        if (tmp[i] != '/')
            continue;
        tmp[i] = '\0';
        if (access(tmp, F_OK) != 0) {
            if (mkdir(tmp, mode) != 0 && errno != EEXIST)
                return -1;
            (void)chown(tmp, uid, gid);
        }
        tmp[i] = '/';
    }
    if (access(tmp, F_OK) != 0) {
        if (mkdir(tmp, mode) != 0 && errno != EEXIST)
            return -1;
        (void)chown(tmp, uid, gid);
    }
    return 0;
}

static int resolve_mount_parent(const char *mountpoint, int no_fuse, char *resolved_mp, size_t outlen, int *created,
                                char *err, size_t errlen)
{
    uid_t uid;
    gid_t gid;

    if (created)
        *created = 0;
    if (!no_fuse && (!mountpoint || !mountpoint[0])) {
        if (fm_mkdir_p("/run/media", 0755) != 0) {
            snprintf(err, errlen, "cannot create /run/media: %s", strerror(errno));
            return -1;
        }
        snprintf(resolved_mp, outlen, "/run/media");
        return 0;
    }
    if (!mountpoint || !mountpoint[0]) {
        snprintf(err, errlen, "missing mount directory");
        return -1;
    }
    fm_invoking_user(&uid, &gid);
    if (!no_fuse && access(mountpoint, F_OK) != 0) {
        if (mkdir_p_owned(mountpoint, 0755, uid, gid) != 0) {
            snprintf(err, errlen, "cannot create %s: %s", mountpoint, strerror(errno));
            return -1;
        }
        if (created)
            *created = 1;
    }
    if (fm_resolve_create(mountpoint, resolved_mp, outlen) != 0) {
        snprintf(err, errlen, "cannot resolve mount directory %s", mountpoint);
        return -1;
    }
    return 0;
}

static int prepare_fuse_view(fm_state *st, int no_fuse, char *err, size_t errlen)
{
    if (no_fuse) {
        snprintf(st->fuse_mount, sizeof st->fuse_mount, "%s", st->mountpoint);
        return 0;
    }
    if (snprintf(st->fuse_mount, sizeof st->fuse_mount, "%s/view", st->dir) >= (int)sizeof st->fuse_mount) {
        snprintf(err, errlen, "session path is too long");
        return -1;
    }
    if (mkdir(st->fuse_mount, 0755) != 0 && errno != EEXIST) {
        snprintf(err, errlen, "cannot create %s: %s", st->fuse_mount, strerror(errno));
        return -1;
    }
    return 0;
}

static int dangerous_mountpoint(const char *path)
{
    static const char *blocked[] = {"/",   "/bin", "/boot", "/dev",  "/etc", "/lib",
                                    "/lib64", "/proc", "/root", "/run", "/sbin", "/sys",
                                    "/usr", "/var", NULL};
    int i;
    for (i = 0; blocked[i]; i++) {
        if (strcmp(path, blocked[i]) == 0)
            return 1;
    }
    return 0;
}

static void invoking_ids(uid_t *uid, gid_t *gid)
{
    fm_invoking_user(uid, gid);
}

static int mount_dir_usable(const char *path)
{
    DIR *d = opendir(path);
    struct dirent *de;
    if (!d)
        return 0;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        closedir(d);
        return 0;
    }
    closedir(d);
    return 1;
}

static int write_one_info(const char *path, const fm_probe_info *probe, const char *mountpoint,
                          const fm_mount_opts *opt, const fm_mount_report *rep, int json, gid_t gid, char *err,
                          size_t errlen)
{
    FILE *fp = fopen(path, "w");
    if (!fp) {
        snprintf(err, errlen, "mounted, but cannot write %s: %s", path, strerror(errno));
        return -1;
    }
    if (json)
        fm_write_info_json(fp, probe, mountpoint, opt, rep);
    else
        fm_write_info_text(fp, probe, mountpoint, opt, rep);
    if (fclose(fp) != 0) {
        snprintf(err, errlen, "mounted, but cannot write %s: %s", path, strerror(errno));
        return -1;
    }
    chmod(path, 0444);
    {
        uid_t uid;
        gid_t ugid;
        fm_invoking_user(&uid, &ugid);
        chown(path, uid, ugid);
    }
    (void)gid;
    return 0;
}

static int info_for_md5(const char *name, const char *md5)
{
    size_t n;
    if (!md5 || !md5[0])
        return 1;
    if (!name || !name[0])
        return 0;
    if (strncmp(name, "span_", 5) == 0)
        return 1;
    n = strlen(md5);
    return strncmp(name, md5, n) == 0 && name[n] == '_';
}

static int write_mount_info(const fm_state *st, const fm_probe_info *probe, const char *md5, const fm_mount_opts *opt,
                            const fm_mount_report *rep, char *err, size_t errlen)
{
    fm_mount_report one;
    char path[FM_PATH_MAX];
    char leaf[48];
    int i;
    memset(&one, 0, sizeof one);
    if (rep) {
        snprintf(one.format, sizeof one.format, "%s", rep->format);
        one.size = rep->size;
        snprintf(one.loop_summary, sizeof one.loop_summary, "%s", rep->loop_summary);
        for (i = 0; i < rep->nitems; i++) {
            if (!info_for_md5(rep->items[i].name, md5))
                continue;
            if (one.nitems >= FM_PART_MAX)
                break;
            one.items[one.nitems++] = rep->items[i];
        }
    }
    if (md5 && strlen(md5) == 32)
        snprintf(leaf, sizeof leaf, "%s_info.txt", md5);
    else
        snprintf(leaf, sizeof leaf, "info.txt");
    if (strlen(st->dir) + strlen(leaf) + 2 >= sizeof path) {
        snprintf(err, errlen, "mounted, but the info path does not fit");
        return -1;
    }
    snprintf(path, sizeof path, "%s/%s", st->dir, leaf);
    if (write_one_info(path, probe, st->mountpoint, opt, &one, 0, st->file_gid, err, errlen) != 0)
        return -1;
    memcpy(strrchr(leaf, '.'), ".json", 6);
    snprintf(path, sizeof path, "%s/%s", st->dir, leaf);
    return write_one_info(path, probe, st->mountpoint, opt, &one, 1, st->file_gid, err, errlen);
}

static int info_leaf_name(const char *name)
{
    size_t n;
    if (!name || !name[0])
        return 0;
    if (strcmp(name, "info.txt") == 0 || strcmp(name, "info.json") == 0)
        return 1;
    n = strlen(name);
    return (n > 9 && strcmp(name + n - 9, "_info.txt") == 0) ||
           (n > 10 && strcmp(name + n - 10, "_info.json") == 0);
}

static int volume_name_ok(const char *name)
{
    size_t i;
    if (!name || !name[0] || strlen(name) > 80)
        return 0;
    if (strcmp(name, "raw") == 0 || strcmp(name, "info.txt") == 0 || strcmp(name, "info.json") == 0)
        return 0;
    {
        size_t nlen = strlen(name);
        if ((nlen > 4 && strcmp(name + nlen - 4, ".raw") == 0) ||
            (nlen > 9 && strcmp(name + nlen - 9, "_info.txt") == 0) ||
            (nlen > 10 && strcmp(name + nlen - 10, "_info.json") == 0))
            return 0;
    }
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
        return 0;
    for (i = 0; name[i]; i++) {
        unsigned char c = (unsigned char)name[i];
        if (c <= 32 || c == '/' || c == '\\' || c == 127)
            return 0;
    }
    return 1;
}

static void volume_name_of(const char *line, char *name, size_t namelen)
{
    size_t i = 0;
    while (line[i] && line[i] != '\t' && line[i] != '\n' && i + 1 < namelen) {
        name[i] = line[i];
        i++;
    }
    name[i] = '\0';
}

static int volume_known(const char *path, const char *name)
{
    FILE *f = fopen(path, "r");
    char line[FM_PATH_MAX + 160];
    char field[96];
    if (!f)
        return 0;
    while (fgets(line, sizeof line, f)) {
        volume_name_of(line, field, sizeof field);
        if (strcmp(field, name) == 0) {
            fclose(f);
            return 1;
        }
    }
    fclose(f);
    return 0;
}

/* Publish a directory inside the FUSE mount.
   kind "fs" is read in this process from spec (a read-only device).
   kind "dir" is a directory produced by another userspace helper. */
static int publish_volume(fm_state *st, const char *name, const char *kind, const char *fstype, const char *spec,
                          char *err, size_t errlen)
{
    char path[FM_PATH_MAX];
    FILE *f;
    if (!volume_name_ok(name)) {
        snprintf(err, errlen, "invalid volume name");
        return -1;
    }
    snprintf(path, sizeof path, "%s/volumes", st->dir);
    if (volume_known(path, name))
        return 0;
    f = fopen(path, "a");
    if (!f) {
        snprintf(err, errlen, "cannot publish %s: %s", name, strerror(errno));
        return -1;
    }
    if (fprintf(f, "%s\t%s\t%s\t%s\n", name, kind ? kind : "dir", fstype ? fstype : "", spec ? spec : "") < 0 ||
        fflush(f) != 0 || fsync(fileno(f)) != 0) {
        fclose(f);
        snprintf(err, errlen, "cannot publish %s", name);
        return -1;
    }
    fclose(f);
    return 0;
}

static const char *volume_leaf(const char *name)
{
    size_t i;
    if (!name)
        return "";
    if (strlen(name) > 33 && name[32] == '_') {
        for (i = 0; i < 32; i++) {
            if (!isxdigit((unsigned char)name[i]))
                return name;
        }
        return name + 33;
    }
    return name;
}

static int md5_of_name(const char *name, char out[33])
{
    size_t i;
    if (!name || strlen(name) < 33 || name[32] != '_')
        return -1;
    for (i = 0; i < 32; i++) {
        if (!isxdigit((unsigned char)name[i]))
            return -1;
        out[i] = (char)tolower((unsigned char)name[i]);
    }
    out[32] = '\0';
    return 0;
}

static int stem_for_md5(const fm_state *st, const char *md5, char *out, size_t outlen)
{
    char path[FM_PATH_MAX];
    FILE *f;
    char line[FM_PATH_MAX + 80];

    if (snprintf(path, sizeof path, "%s/stems", st->dir) >= (int)sizeof path)
        return -1;
    f = fopen(path, "r");
    if (!f)
        return -1;
    while (fgets(line, sizeof line, f)) {
        char *tab = strchr(line, '\t');
        if (!tab)
            continue;
        *tab = '\0';
        if (md5 && md5[0] && strcmp(line, md5) != 0)
            continue;
        tab++;
        tab[strcspn(tab, "\n")] = '\0';
        snprintf(out, outlen, "%s", tab[0] ? tab : "image");
        fclose(f);
        return 0;
    }
    fclose(f);
    return -1;
}

static int write_stem(const fm_state *st, const char *md5, const char *source)
{
    char path[FM_PATH_MAX];
    char stem[FM_NAME_MAX];
    FILE *f;

    fm_image_stem(source, stem, sizeof stem);
    if (snprintf(path, sizeof path, "%s/stems", st->dir) >= (int)sizeof path)
        return -1;
    f = fopen(path, "a");
    if (!f)
        return -1;
    fprintf(f, "%s\t%s\n", md5 && md5[0] ? md5 : "-", stem);
    fclose(f);
    return 0;
}

static int public_join(const fm_state *st, const char *stem, const char *leaf, char *out, size_t outlen)
{
    (void)st;
    return snprintf(out, outlen, "%s/%s%s", st->mountpoint, stem, leaf) < (int)outlen ? 0 : -1;
}

static int public_path_for(const fm_state *st, const char *name, char *out, size_t outlen)
{
    char md5[33];
    char stem[FM_NAME_MAX];
    const char *leaf = volume_leaf(name);

    stem[0] = '\0';
    if (name && strncmp(name, "span_", 5) == 0) {
        stem_for_md5(st, NULL, stem, sizeof stem);
        if (!stem[0])
            fm_image_stem(st->source, stem, sizeof stem);
        return public_join(st, stem, name + 5, out, outlen);
    }
    if (md5_of_name(name, md5) == 0)
        stem_for_md5(st, md5, stem, sizeof stem);
    if (!stem[0])
        stem_for_md5(st, NULL, stem, sizeof stem);
    if (!stem[0])
        fm_image_stem(st->source, stem, sizeof stem);
    return public_join(st, stem, leaf[0] ? leaf : name, out, outlen);
}

static void show_volume(const fm_state *st, const char *name, char *out, size_t outlen)
{
    if (st->fuse_mount[0] && strcmp(st->fuse_mount, st->mountpoint) != 0) {
        if (public_path_for(st, name, out, outlen) == 0)
            return;
    }
    if (snprintf(out, outlen, "%s/%s", st->mountpoint, name) >= (int)outlen)
        snprintf(out, outlen, "%s", name);
}

static void announce_volume(const fm_job *job, const char *name, char *buf, size_t len)
{
    if (job->opt && job->opt->no_fuse)
        return;
    show_volume(job->st, name, buf, len);
    job_info(job, buf);
}

static int dir_ready(void *ctx)
{
    struct stat st;
    return stat(ctx, &st) == 0 && S_ISDIR(st.st_mode);
}

static int push_pub(fm_state *st, const char *path)
{
    if (st->npubs >= FM_MAX_PUB)
        return -1;
    snprintf(st->pubs[st->npubs], sizeof st->pubs[0], "%s", path);
    st->npubs++;
    state_save(st);
    return 0;
}

static int bind_public(fm_state *st, const char *src, const char *dst, int is_dir, char *err, size_t errlen)
{
    char local[256];
    struct stat stbuf;

    if (stat(dst, &stbuf) == 0) {
        snprintf(err, errlen, "%s already exists", dst);
        return -1;
    }
    {
        char parent[FM_PATH_MAX];
        char *slash;
        snprintf(parent, sizeof parent, "%s", dst);
        slash = strrchr(parent, '/');
        if (slash && slash != parent) {
            *slash = '\0';
            if (fm_mkdir_p(parent, 0755) != 0) {
                snprintf(err, errlen, "cannot create %s: %s", parent, strerror(errno));
                return -1;
            }
        }
    }
    if (is_dir) {
        if (mkdir(dst, 0755) != 0) {
            snprintf(err, errlen, "cannot create %s: %s", dst, strerror(errno));
            return -1;
        }
        (void)chown(dst, st->file_uid, st->file_gid);
    } else {
        int fd = open(dst, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0444);
        if (fd < 0) {
            snprintf(err, errlen, "cannot create %s: %s", dst, strerror(errno));
            return -1;
        }
        close(fd);
        (void)chown(dst, st->file_uid, st->file_gid);
    }
    if (fm_bind_mount(src, dst, local, sizeof local) != 0) {
        fm_trim_trailing(local);
        snprintf(err, errlen, "cannot bind %s: %s", dst, local[0] ? local : "mount failed");
        if (is_dir)
            rmdir(dst);
        else
            unlink(dst);
        return -1;
    }
    return push_pub(st, dst);
}

/* A volume that was published but does not appear in the mount is reported as skipped. It
   must not take the volumes that did mount down with it. */
static void mark_unreadable(fm_mount_report *rep, const fm_mount_opts *opt, const char *name, const char *why)
{
    char line[FM_PATH_MAX];
    int i;

    for (i = 0; rep && i < rep->nitems; i++) {
        if (strcmp(rep->items[i].name, name) != 0 || !rep->items[i].mounted)
            continue;
        rep->items[i].mounted = 0;
        snprintf(rep->items[i].detail, sizeof rep->items[i].detail, "%s", why);
    }
    snprintf(line, sizeof line, "skipped %s: %s", name, why);
    if (opt && opt->on_info)
        opt->on_info(line, opt->info_ctx);
}

static int expose_public(fm_state *st, const fm_mount_opts *opt, fm_mount_report *rep, char *err, size_t errlen)
{
    char list[FM_PATH_MAX];
    char line[FM_PATH_MAX + 160];
    FILE *f;
    DIR *d;
    struct dirent *de;

    if (opt && opt->no_fuse)
        return 0;
    if (!st->fuse_mount[0])
        return 0;
    snprintf(list, sizeof list, "%s/volumes", st->dir);
    f = fopen(list, "r");
    if (f) {
        while (fgets(line, sizeof line, f)) {
            char name[96];
            char src[FM_PATH_MAX];
            char dst[FM_PATH_MAX];
            volume_name_of(line, name, sizeof name);
            if (!name[0])
                continue;
            if (snprintf(src, sizeof src, "%s/%s", st->fuse_mount, name) >= (int)sizeof src ||
                public_path_for(st, name, dst, sizeof dst) != 0) {
                snprintf(err, errlen, "public mount path is too long");
                fclose(f);
                return -1;
            }
            if (wait_pred(st->fuse_pid, dir_ready, src, err, errlen, name) != 0) {
                if (st->fuse_pid > 0 && kill(st->fuse_pid, 0) != 0) {
                    fclose(f);
                    return -1; /* the mount itself is gone */
                }
                mark_unreadable(rep, opt, name, "the file system cannot be read");
                err[0] = '\0';
                continue;
            }
            if (bind_public(st, src, dst, 1, err, errlen) != 0) {
                fclose(f);
                return -1;
            }
        }
        fclose(f);
    }
    d = opendir(st->fuse_mount);
    if (d) {
        while ((de = readdir(d)) != NULL) {
            char src[FM_PATH_MAX];
            char dst[FM_PATH_MAX];
            struct stat stbuf;
            size_t n;
            if (de->d_name[0] == '.')
                continue;
            n = strlen(de->d_name);
            if (!((n > 4 && strcmp(de->d_name + n - 4, ".raw") == 0) || info_leaf_name(de->d_name)))
                continue;
            snprintf(src, sizeof src, "%s/%s", st->fuse_mount, de->d_name);
            if (stat(src, &stbuf) != 0 || !S_ISREG(stbuf.st_mode))
                continue;
            {
                char stem[FM_NAME_MAX];
                char md5[33];
                stem[0] = '\0';
                if (md5_of_name(de->d_name, md5) == 0 ||
                    (n > 4 && strcmp(de->d_name + n - 4, ".raw") == 0 && n >= 36)) {
                    memcpy(md5, de->d_name, 32);
                    md5[32] = '\0';
                    stem_for_md5(st, md5, stem, sizeof stem);
                }
                if (!stem[0])
                    fm_image_stem(st->source, stem, sizeof stem);
                if (n > 4 && strcmp(de->d_name + n - 4, ".raw") == 0)
                    snprintf(dst, sizeof dst, "%s/%s.raw", st->mountpoint, stem);
                else if (n > 9 && strcmp(de->d_name + n - 9, "_info.txt") == 0)
                    snprintf(dst, sizeof dst, "%s/%s_info.txt", st->mountpoint, stem);
                else
                    snprintf(dst, sizeof dst, "%s/%s_info.json", st->mountpoint, stem);
            }
            if (bind_public(st, src, dst, 0, err, errlen) != 0) {
                closedir(d);
                return -1;
            }
        }
        closedir(d);
    }
    return 0;
}

static int wanted_part(const fm_mount_opts *opt, const fm_part *part)
{
    int i;
    if (opt && opt->only_count > 0) {
        for (i = 0; i < opt->only_count; i++) {
            if (opt->only_parts[i] == part->number)
                return 1;
        }
        return 0;
    }
    return part->mount_default;
}

static int push_dm(fm_state *st, const char *name)
{
    if (st->ndms >= FM_MAX_DM)
        return -1;
    snprintf(st->dms[st->ndms], sizeof st->dms[0], "%s", name);
    st->ndms++;
    state_save(st);
    return 0;
}

static int read_dev_sector(const char *dev, uint64_t sector, uint8_t *buf)
{
    int fd;
    ssize_t n;

    fd = open(dev, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    n = pread(fd, buf, 512, (off_t)sector * 512);
    close(fd);
    return n == 512 ? 0 : -1;
}

static int dev_sector_count(const char *dev, uint64_t *sectors)
{
    int fd;
    uint64_t bytes = 0;

    fd = open(dev, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    if (ioctl(fd, BLKGETSIZE64, &bytes) != 0) {
        close(fd);
        return -1;
    }
    close(fd);
    if (bytes < 4096 || (bytes & 511ull) != 0)
        return -1;
    *sectors = bytes / 512;
    return 0;
}

/* Sleuth Kit reads the NTFS backup boot sector at the end of the volume, the FAT32
   backup at sector 6, and the exFAT backup at sector 12, when the first sector is
   not a boot sector. The substitute exists only as a read-only device-mapper view. */
static int windows_boot_view(fm_job *job, int partno, char *devpath, size_t devlen, const char *type, char *note,
                             size_t notelen)
{
    uint8_t primary[512];
    uint8_t backup[512];
    uint64_t sectors = 0;
    uint64_t src;
    int want;
    char name[80];
    char table[320];
    char err[FM_ERR_MAX];
    char node[64];
    (void)partno;

    note[0] = '\0';
    if (strcmp(type, "ntfs") == 0 || strcmp(type, "ntfs3") == 0)
        want = 1;
    else if (strcmp(type, "vfat") == 0)
        want = 2;
    else if (strcmp(type, "exfat") == 0)
        want = 3;
    else
        return -1;
    if (read_dev_sector(devpath, 0, primary) != 0)
        return -1;
    if (fm_boot_kind(primary, sizeof primary) == want)
        return -1;
    if (dev_sector_count(devpath, &sectors) != 0 || sectors < 16)
        return -1;
    src = want == 1 ? sectors - 1 : want == 2 ? 6 : 12;
    if (read_dev_sector(devpath, src, backup) != 0 || fm_boot_kind(backup, sizeof backup) != want)
        return -1;
    snprintf(name, sizeof name, "fm%sb%d", job->st->id, job->st->ndms);
    snprintf(table, sizeof table, "0 1 linear %s %llu\n1 %llu linear %s 1\n", devpath, (unsigned long long)src,
             (unsigned long long)(sectors - 1), devpath);
    if (fm_dm_table(name, table, node, sizeof node, err, sizeof err) != 0)
        return -1;
    if (push_dm(job->st, name) != 0) {
        fm_dm_remove(name);
        return -1;
    }
    snprintf(devpath, devlen, "%s", node);
    if (want == 1)
        snprintf(note, notelen, "backup boot sector");
    else if (want == 2)
        snprintf(note, notelen, "FAT32 backup boot sector");
    else
        snprintf(note, notelen, "exFAT backup boot sector");
    return 0;
}

static int attach_part(fm_job *job, int partno, uint64_t offset, uint64_t size, char *dev, size_t devlen)
{
    char name[80];
    char err[FM_ERR_MAX];

    const char *nbd = job->part_nbd && job->part_nbd[0] ? job->part_nbd : job->st->nbd_dev;
    if (!nbd || !nbd[0]) {
        snprintf(job->err, job->errlen, "no read-only block device for this image");
        return -1;
    }
    if (job->part_nbd && job->part_nbd[0])
        snprintf(name, sizeof name, "fm%si%dp%d", job->st->id, job->image_index, partno);
    else
        snprintf(name, sizeof name, "fm%sp%d", job->st->id, partno);
    if (fm_dm_linear(name, nbd, offset, size, dev, devlen, err, sizeof err) != 0) {
        /* udev may have assembled the member again after the device appeared */
        fm_nbd_release_kernel(nbd);
        if (fm_dm_linear(name, nbd, offset, size, dev, devlen, err, sizeof err) != 0) {
            snprintf(job->err, job->errlen, "%s", err);
            return -1;
        }
    }
    if (push_dm(job->st, name) != 0) {
        fm_dm_remove(name);
        snprintf(job->err, job->errlen, "too many device-mapper maps");
        return -1;
    }
    return 0;
}

int fm_recovery_password(const char *text)
{
    int digits = 0;
    if (!text || !text[0])
        return 0;
    for (; *text; text++) {
        if (*text >= '0' && *text <= '9')
            digits++;
        else if (*text != '-' && *text != ' ')
            return 0;
    }
    return digits == 48;
}

static void wipe_secrets(fm_job *job)
{
    int i;
    if (!job)
        return;
    for (i = 0; i < job->nsecrets; i++)
        explicit_bzero(job->secrets[i], sizeof job->secrets[i]);
    job->nsecrets = 0;
}

static void remember_secret(fm_job *job, const char *secret)
{
    int i;
    if (!job || !secret || !secret[0] || strlen(secret) >= sizeof job->secrets[0])
        return;
    for (i = 0; i < job->nsecrets; i++) {
        if (strcmp(job->secrets[i], secret) == 0)
            return;
    }
    if (job->nsecrets >= (int)(sizeof job->secrets / sizeof job->secrets[0]))
        return;
    snprintf(job->secrets[job->nsecrets], sizeof job->secrets[0], "%s", secret);
    job->nsecrets++;
}

static int obtain_secret(fm_job *job, const char *prompt, char *buf, size_t buflen)
{
    if (job->opt && job->opt->ask_secret)
        return job->opt->ask_secret(prompt, buf, buflen, job->opt->ask_ctx);
    (void)prompt;
    (void)buf;
    (void)buflen;
    return 1;
}

static int lvm_filter(fm_job *job, const char *dev, char *config, size_t configlen)
{
    /* LVM rejects a filter regex that ends in '$'. Session maps and arrays are
       accepted by prefix, so a volume group can see physical volumes that sit
       on different images. Host devices stay rejected. */
    (void)dev;
    return snprintf(config, configlen,
                    "devices { write_cache_state=0 obtain_device_list_from_udev=0 "
                    "filter=[\"a|^/dev/mapper/fm%s|\",\"a|^/dev/md/fm%s|\",\"r|.*|\"] }",
                    job->st->id, job->st->id) < (int)configlen
               ? 0
               : -1;
}

static int vg_ours(const fm_job *job, const char *name)
{
    int i;
    for (i = 0; i < job->st->nvgs; i++) {
        if (strcmp(job->st->vgs[i], name) == 0)
            return 1;
    }
    return 0;
}

static int dm_name_is_session(const fm_job *job, const char *dev)
{
    char path[160];
    char name[80];
    FILE *f;
    const char *base;
    size_t n;

    if (!dev || !dev[0])
        return 0;
    base = strrchr(dev, '/');
    base = base ? base + 1 : dev;
    snprintf(path, sizeof path, "/sys/block/%s/dm/name", base);
    f = fopen(path, "r");
    if (!f)
        return 0;
    if (!fgets(name, sizeof name, f)) {
        fclose(f);
        return 0;
    }
    fclose(f);
    fm_trim_trailing(name);
    n = strlen(job->st->id);
    return strncmp(name, "fm", 2) == 0 && strncmp(name + 2, job->st->id, n) == 0;
}

static int pv_is_session(const fm_job *job, const char *pv)
{
    char resolved[FM_PATH_MAX];
    char mapper[80];
    char md[80];
    const char *use;
    int i;

    if (!pv || !pv[0])
        return 0;
    use = pv;
    if (realpath(pv, resolved) != NULL)
        use = resolved;
    snprintf(mapper, sizeof mapper, "/dev/mapper/fm%s", job->st->id);
    snprintf(md, sizeof md, "/dev/md/fm%s", job->st->id);
    if (strncmp(pv, mapper, strlen(mapper)) == 0 || strncmp(use, mapper, strlen(mapper)) == 0 ||
        strncmp(pv, md, strlen(md)) == 0 || strncmp(use, md, strlen(md)) == 0)
        return 1;
    if (dm_name_is_session(job, use) || dm_name_is_session(job, pv))
        return 1;
    if (job->st->nbd_dev[0] && (strcmp(pv, job->st->nbd_dev) == 0 || strcmp(use, job->st->nbd_dev) == 0))
        return 1;
    for (i = 0; i < job->st->nmore_nbd; i++) {
        if (job->st->more_nbd[i][0] &&
            (strcmp(pv, job->st->more_nbd[i]) == 0 || strcmp(use, job->st->more_nbd[i]) == 0))
            return 1;
    }
    for (i = 0; i < job->st->nloops; i++) {
        if (strcmp(pv, job->st->loops[i]) == 0 || strcmp(use, job->st->loops[i]) == 0)
            return 1;
    }
    return 0;
}

static int vg_on_host(fm_job *job, const char *name)
{
    char *argv[] = {"lvm", "pvs", "--readonly", "--noheadings", "--separator", "|", "-o", "vg_name,pv_name",
                    NULL};
    char out[8192];
    char *line;
    char *save = NULL;
    int st = 0;
    int saw = 0;

    out[0] = '\0';
    if (fm_exec(argv, NULL, &st, out, sizeof out, NULL, 0) != 0)
        return 0;
    for (line = strtok_r(out, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        char *bar;
        while (*line == ' ' || *line == '\t')
            line++;
        bar = strchr(line, '|');
        if (!bar)
            continue;
        *bar = '\0';
        fm_trim_trailing(line);
        {
            char *pv = bar + 1;
            while (*pv == ' ' || *pv == '\t')
                pv++;
            fm_trim_trailing(pv);
            if (strcmp(line, name) != 0)
                continue;
            saw = 1;
            if (!pv_is_session(job, pv))
                return 1;
        }
    }
    (void)saw;
    return 0;
}

static int handle_volume(fm_job *job, const char *dev, int partno, const char *name, int depth,
                         const char *hint);
static void assemble_raids(fm_job *job);
static int activate_lvms(fm_job *job, int final);
static void assemble_ldm(fm_job *job);
static int type_is_layer(const char *type);
static void assemble_layers(fm_job *job);
static int stop_mds(fm_state *st, int strict, char *err, size_t errlen);

static int queue_lvm(fm_job *job, const char *dev, int partno, int depth)
{
    if (!job->opt->try_lvm) {
        add_item(job->rep, partno, "", "LVM2_member", 0, "LVM left inactive");
        return 0;
    }
    if (job->nlvm >= FM_MAX_LVM) {
        add_item(job->rep, partno, "", "LVM2_member", 0, "too many LVM physical volumes");
        return 0;
    }
    snprintf(job->lvm[job->nlvm].dev, sizeof job->lvm[0].dev, "%s", dev);
    snprintf(job->lvm[job->nlvm].md5, sizeof job->lvm[0].md5, "%s", job->image_md5);
    job->lvm[job->nlvm].partno = partno;
    job->lvm[job->nlvm].depth = depth;
    job->nlvm++;
    return 0;
}

/* The name under which a logical volume is published: p<N>-<volume>, and with the name of
   the group in it when another group of this session has a volume of the same name there. */
static void lv_dir_name(fm_job *job, int partno, const char *vg, const char *lvname, char *out, size_t outlen)
{
    char key[120];
    char vgname[64];
    int i;

    snprintf(out, outlen, "p%d-%s", partno, lvname);
    snprintf(key, sizeof key, "%s/%s", job->image_md5, out);
    for (i = 0; i < job->nlv_names; i++) {
        if (strcmp(job->lv_names[i], key) == 0)
            break;
    }
    if (i < job->nlv_names) {
        fm_sanitize_name(vg, vgname, sizeof vgname);
        snprintf(out, outlen, "p%d-%s-%s", partno, vgname, lvname);
        snprintf(key, sizeof key, "%s/%s", job->image_md5, out);
    }
    if (job->nlv_names < FM_MAX_BDE)
        snprintf(job->lv_names[job->nlv_names++], sizeof job->lv_names[0], "%s", key);
}

/* Serve the logical volumes of the volume groups on the queued physical volumes.

   A group of which a physical volume has not turned up is left in the queue unless final is
   set: what is missing may be an array or an encrypted volume that a later round opens. With
   final set such a group is opened as it is; its volumes that need the missing physical
   volume are reported, the others are served.

   Returns the number of groups that were taken out of the queue. */
static int activate_lvms(fm_job *job, int final)
{
    struct fm_lvm_mem mem[FM_MAX_LVM];
    const char *devs[FM_MAX_LVM];
    int take[FM_MAX_LVM];
    char err[FM_ERR_MAX];
    char line[FM_ERR_MAX + 160];
    fm_lvm *lv;
    int n = job->nlvm;
    int groups;
    int taken = 0;
    int i;
    int g;

    if (n <= 0)
        return 0;
    if (n > FM_MAX_LVM)
        n = FM_MAX_LVM;
    memcpy(mem, job->lvm, (size_t)n * sizeof mem[0]);
    for (i = 0; i < n; i++)
        devs[i] = mem[i].dev;
    job->nlvm = 0;
    err[0] = '\0';
    lv = fm_lvm_open(devs, n, err, sizeof err);
    if (!lv) {
        for (i = 0; i < n; i++)
            add_item(job->rep, mem[i].partno, "", "LVM2_member", 0,
                     err[0] ? err : "cannot read LVM physical volume");
        return 0;
    }
    groups = fm_lvm_groups(lv);
    for (g = 0; g < groups && g < FM_MAX_LVM; g++) {
        int here = 0;
        for (i = 0; i < n; i++)
            here += fm_lvm_device_group(lv, i) == g;
        /* a group none of whose physical volumes is here was only read about in old metadata */
        take[g] = here > 0 && (final || fm_lvm_group_missing(lv, g) == 0);
        if (!take[g])
            continue;
        taken++;
        if (fm_lvm_group_missing(lv, g) > 0) {
            snprintf(line, sizeof line, "volume group %s: %d of %d physical volumes are missing",
                     fm_lvm_group_name(lv, g), fm_lvm_group_missing(lv, g), fm_lvm_group_pvs(lv, g));
            job_info(job, line);
        }
    }
    for (i = 0; i < n; i++) {
        g = fm_lvm_device_group(lv, i);
        if (g < 0 || g >= FM_MAX_LVM) {
            add_item(job->rep, mem[i].partno, "", "LVM2_member", 0,
                     "physical volume without readable volume group metadata");
            continue;
        }
        if (!take[g])
            job->lvm[job->nlvm++] = mem[i]; /* waits for the rest of its group */
    }
    for (i = 0; i < fm_lvm_count(lv); i++) {
        char ndev[64];
        char log[FM_PATH_MAX];
        char lvname[64];
        char dir[112];
        char detail[192];
        const char *problem = fm_lvm_problem(lv, i);
        const char *md5 = NULL;
        pid_t pid = 0;
        int partno = 0;
        int depth = 0;
        int first = -1;
        int k;

        g = fm_lvm_group(lv, i);
        if (g < 0 || g >= FM_MAX_LVM || !take[g])
            continue;
        /* named after the first physical volume of the group; "span" when the group lies on
           more than one image */
        for (k = 0; k < n; k++) {
            if (fm_lvm_device_group(lv, k) != g)
                continue;
            if (first < 0) {
                first = k;
                partno = mem[k].partno;
                depth = mem[k].depth;
                md5 = mem[k].md5;
            } else if (strcmp(mem[k].md5, md5) != 0) {
                md5 = "span";
            }
            if (mem[k].depth > depth)
                depth = mem[k].depth;
        }
        if (first < 0)
            continue;
        snprintf(job->image_md5, sizeof job->image_md5, "%s", md5);
        fm_sanitize_name(fm_lvm_name(lv, i), lvname, sizeof lvname);
        lv_dir_name(job, partno, fm_lvm_group_name(lv, g), lvname, dir, sizeof dir);
        if (problem[0]) {
            add_item(job->rep, partno, dir, "LVM", 0, problem);
            snprintf(line, sizeof line, "skipped %s: %s", dir, problem);
            job_info(job, line);
            continue;
        }
        if (job->st->nbde >= FM_MAX_BDE) {
            add_item(job->rep, partno, dir, "LVM", 0, "too many volumes in one session");
            continue;
        }
        snprintf(log, sizeof log, "%s/lvm-%d-%s.log", job->st->dir, job->st->nbde, lvname);
        if (fm_nbd_serve_lvm(devs, n, i, log, ndev, sizeof ndev, &pid, err, sizeof err) != 0) {
            add_item(job->rep, partno, dir, "LVM", 0, err[0] ? err : "cannot serve logical volume");
            continue;
        }
        snprintf(job->st->bde_devs[job->st->nbde], sizeof job->st->bde_devs[0], "%s", ndev);
        job->st->bde_pids[job->st->nbde] = pid;
        job->st->nbde++;
        state_save(job->st);
        if (fm_lvm_note(lv, i)[0]) {
            snprintf(detail, sizeof detail, "%s: %s", dir, fm_lvm_note(lv, i));
            job_info(job, detail);
        }
        handle_volume(job, ndev, partno, dir, depth + 1, "");
    }
    fm_lvm_close(lv);
    return taken;
}

static int luks_try(fm_job *job, const char *dev, const char *key_path, const char *pass, char *nbd_out,
                    size_t nbdlen)
{
    char log[FM_PATH_MAX];
    char err[FM_ERR_MAX];
    pid_t pid = 0;

    snprintf(log, sizeof log, "%s/luks-%d.log", job->st->dir, job->st->nbde);
    err[0] = '\0';
    if (fm_nbd_serve_luks(dev, pass, key_path, log, nbd_out, nbdlen, &pid, err, sizeof err) != 0)
        return -1;
    if (job->st->nbde < FM_MAX_BDE) {
        snprintf(job->st->bde_devs[job->st->nbde], sizeof job->st->bde_devs[0], "%s", nbd_out);
        job->st->bde_pids[job->st->nbde] = pid;
        job->st->nbde++;
        state_save(job->st);
    }
    return 0;
}

static int handle_luks(fm_job *job, const char *dev, int partno, const char *name, int depth)
{
    char mapper[128];
    char prompt[160];
    char secret[512];
    int attempt;
    int i;

    mapper[0] = '\0';
    if (!job->opt->try_luks) {
        add_item(job->rep, partno, name, "crypto_LUKS", 0, "LUKS left closed");
        return 0;
    }
    if (job->opt->key_file && luks_try(job, dev, job->opt->key_file, NULL, mapper, sizeof mapper) == 0)
        goto opened;
    for (i = 0; job->opt->key_files && i < job->opt->nkey_files; i++) {
        const char *path = job->opt->key_files[i];
        if (!path || !path[0])
            continue;
        if (job->opt->key_file && strcmp(path, job->opt->key_file) == 0)
            continue;
        if (luks_try(job, dev, path, NULL, mapper, sizeof mapper) == 0)
            goto opened;
    }
    if (job->opt->passphrase && job->opt->passphrase[0] &&
        luks_try(job, dev, NULL, job->opt->passphrase, mapper, sizeof mapper) == 0) {
        remember_secret(job, job->opt->passphrase);
        goto opened;
    }
    for (i = 0; job->opt->passphrases && i < job->opt->npassphrases; i++) {
        const char *candidate = job->opt->passphrases[i];
        if (!candidate || !candidate[0])
            continue;
        if (luks_try(job, dev, NULL, candidate, mapper, sizeof mapper) == 0) {
            remember_secret(job, candidate);
            goto opened;
        }
    }
    for (i = 0; i < job->nsecrets; i++) {
        int supplied = job->opt->passphrase && strcmp(job->secrets[i], job->opt->passphrase) == 0;
        int p;
        for (p = 0; !supplied && job->opt->passphrases && p < job->opt->npassphrases; p++) {
            if (job->opt->passphrases[p] && strcmp(job->opt->passphrases[p], job->secrets[i]) == 0)
                supplied = 1;
        }
        if (supplied)
            continue;
        if (luks_try(job, dev, NULL, job->secrets[i], mapper, sizeof mapper) == 0)
            goto opened;
    }
    for (attempt = 0; attempt < 3; attempt++) {
        if (attempt == 0)
            snprintf(prompt, sizeof prompt, "LUKS passphrase for %s (empty skips)", name);
        else
            snprintf(prompt, sizeof prompt, "LUKS passphrase for %s did not open it, try another (empty skips)", name);
        secret[0] = '\0';
        if (obtain_secret(job, prompt, secret, sizeof secret) != 0) {
            int supplied = (job->opt->passphrase && job->opt->passphrase[0]) ||
                           (job->opt->key_file && job->opt->key_file[0]) || job->opt->npassphrases > 0 ||
                           job->opt->nkey_files > 0;
            explicit_bzero(secret, sizeof secret);
            add_item(job->rep, partno, name, "crypto_LUKS", 0,
                     supplied ? "passphrase did not open this volume" : "passphrase not provided");
            return 0;
        }
        if (luks_try(job, dev, NULL, secret, mapper, sizeof mapper) == 0) {
            remember_secret(job, secret);
            explicit_bzero(secret, sizeof secret);
            goto opened;
        }
        explicit_bzero(secret, sizeof secret);
    }
    add_item(job->rep, partno, name, "crypto_LUKS", 0, "passphrase did not open this volume");
    return 0;
opened:
    return handle_volume(job, mapper, partno, name, depth + 1, "");
}

static int bitlocker_try(fm_job *job, const char *dev, const char *name, const char *secret, const char *key_file,
                         char *nbd_out, size_t nbdlen)
{
    char log[FM_PATH_MAX];
    char err[FM_ERR_MAX];
    pid_t pid = 0;
    int slot;

    if (job->st->nbde >= FM_MAX_BDE)
        return -1;
    snprintf(log, sizeof log, "%s/bitlocker-%s.log", job->st->dir, name);
    err[0] = '\0';
    if (fm_nbd_serve_bde(dev, secret, key_file, log, nbd_out, nbdlen, &pid, err, sizeof err) != 0)
        return -1;
    slot = job->st->nbde;
    snprintf(job->st->bde_devs[slot], sizeof job->st->bde_devs[0], "%s", nbd_out);
    job->st->bde_pids[slot] = pid;
    job->st->nbde++;
    state_save(job->st);
    return 0;
}

static int handle_bitlocker(fm_job *job, const char *dev, int partno, const char *name, int depth)
{
    char target[64];
    char prompt[192];
    char secret[512];
    int attempt;
    int i;

    if (!job->opt->try_bitlocker) {
        add_item(job->rep, partno, name, "BitLocker", 0, "BitLocker left closed");
        return 0;
    }
    target[0] = '\0';
    if (bitlocker_try(job, dev, name, NULL, NULL, target, sizeof target) == 0)
        return handle_volume(job, target, partno, name, depth + 1, "");
    if (job->opt->key_file &&
        bitlocker_try(job, dev, name, NULL, job->opt->key_file, target, sizeof target) == 0)
        return handle_volume(job, target, partno, name, depth + 1, "");
    for (i = 0; job->opt->key_files && i < job->opt->nkey_files; i++) {
        const char *path = job->opt->key_files[i];
        if (!path || !path[0])
            continue;
        if (job->opt->key_file && strcmp(path, job->opt->key_file) == 0)
            continue;
        if (bitlocker_try(job, dev, name, NULL, path, target, sizeof target) == 0)
            return handle_volume(job, target, partno, name, depth + 1, "");
    }
    if (job->opt->passphrase && job->opt->passphrase[0] &&
        bitlocker_try(job, dev, name, job->opt->passphrase, NULL, target, sizeof target) == 0) {
        remember_secret(job, job->opt->passphrase);
        return handle_volume(job, target, partno, name, depth + 1, "");
    }
    for (i = 0; job->opt->passphrases && i < job->opt->npassphrases; i++) {
        const char *candidate = job->opt->passphrases[i];
        if (!candidate || !candidate[0])
            continue;
        if (bitlocker_try(job, dev, name, candidate, NULL, target, sizeof target) == 0) {
            remember_secret(job, candidate);
            return handle_volume(job, target, partno, name, depth + 1, "");
        }
    }
    for (i = 0; i < job->nsecrets; i++) {
        int supplied = job->opt->passphrase && strcmp(job->secrets[i], job->opt->passphrase) == 0;
        int p;
        for (p = 0; !supplied && job->opt->passphrases && p < job->opt->npassphrases; p++) {
            if (job->opt->passphrases[p] && strcmp(job->opt->passphrases[p], job->secrets[i]) == 0)
                supplied = 1;
        }
        if (supplied)
            continue;
        if (bitlocker_try(job, dev, name, job->secrets[i], NULL, target, sizeof target) == 0)
            return handle_volume(job, target, partno, name, depth + 1, "");
    }
    for (attempt = 0; attempt < 3; attempt++) {
        if (attempt == 0)
            snprintf(prompt, sizeof prompt, "BitLocker password for %s (empty skips)", name);
        else
            snprintf(prompt, sizeof prompt, "BitLocker password for %s did not open it, try another (empty skips)",
                     name);
        secret[0] = '\0';
        if (obtain_secret(job, prompt, secret, sizeof secret) != 0) {
            int supplied = (job->opt->passphrase && job->opt->passphrase[0]) ||
                           (job->opt->key_file && job->opt->key_file[0]) || job->opt->npassphrases > 0 ||
                           job->opt->nkey_files > 0;
            explicit_bzero(secret, sizeof secret);
            add_item(job->rep, partno, name, "BitLocker", 0,
                     supplied ? "password did not open this volume" : "password not provided");
            return 0;
        }
        if (bitlocker_try(job, dev, name, secret, NULL, target, sizeof target) == 0) {
            remember_secret(job, secret);
            explicit_bzero(secret, sizeof secret);
            return handle_volume(job, target, partno, name, depth + 1, "");
        }
        explicit_bzero(secret, sizeof secret);
    }
    add_item(job->rep, partno, name, "BitLocker", 0, "password did not open this volume");
    return 0;
}

static void drop_vss(fm_state *st, int slot)
{
    int wait_i;
    if (slot < 0 || slot >= st->nvss)
        return;
    if (st->vss_devs[slot][0])
        fm_nbd_disconnect(st->vss_devs[slot]);
    for (wait_i = 0; wait_i < 50 && st->vss_pids[slot] > 1 && kill(st->vss_pids[slot], 0) == 0; wait_i++)
        usleep(100000);
    kill_pid(st->vss_pids[slot]);
    if (slot != st->nvss - 1) {
        char moved[64];
        pid_t moved_pid = st->vss_pids[st->nvss - 1];
        memcpy(moved, st->vss_devs[st->nvss - 1], sizeof moved);
        memcpy(st->vss_devs[slot], moved, sizeof moved);
        st->vss_pids[slot] = moved_pid;
    }
    st->vss_devs[st->nvss - 1][0] = '\0';
    st->vss_pids[st->nvss - 1] = 0;
    st->nvss--;
    state_save(st);
}

static void mount_shadows(fm_job *job, const char *dev, int partno, const char *name)
{
    fm_vss *vss = NULL;
    char err[FM_ERR_MAX];
    int n;
    int i;

    err[0] = '\0';
    if (fm_vss_open(dev, &vss, err, sizeof err) != 0) {
        char label[80];
        snprintf(label, sizeof label, "%.60s-vss", name);
        add_item(job->rep, partno, label, "vss", 0, err[0] ? err : "cannot read volume shadow copies");
        return;
    }
    if (!vss)
        return;
    n = fm_vss_count(vss);
    for (i = 0; i < n; i++) {
        char sname[64];
        char target[FM_PATH_MAX];
        char ndev[64];
        char log[FM_PATH_MAX];
        char type[64];
        char label[128];
        char when[40];
        char detail[192];
        pid_t pid = 0;
        int slot;

        if (snprintf(sname, sizeof sname, "%ss%d", name, i + 1) >= (int)sizeof sname) {
            add_item(job->rep, partno, name, "vss", 0, "shadow copy name does not fit");
            continue;
        }
        if (strlen(job->st->mountpoint) + 1 + strlen(sname) >= FM_PATH_MAX) {
            add_item(job->rep, partno, sname, "vss", 0, "mount directory path is too long");
            continue;
        }
        if (job->st->nvss >= FM_MAX_VSS) {
            add_item(job->rep, partno, sname, "vss", 0, "no free device for another shadow copy");
            continue;
        }
        snprintf(log, sizeof log, "%s/vss-%s.log", job->st->dir, sname);
        err[0] = '\0';
        if (fm_nbd_serve_vss(dev, i, log, ndev, sizeof ndev, &pid, err, sizeof err) != 0) {
            add_item(job->rep, partno, sname, "vss", 0, err[0] ? err : "cannot rebuild shadow copy");
            continue;
        }
        slot = job->st->nvss;
        snprintf(job->st->vss_devs[slot], sizeof job->st->vss_devs[0], "%s", ndev);
        job->st->vss_pids[slot] = pid;
        job->st->nvss++;
        state_save(job->st);
        type[0] = '\0';
        label[0] = '\0';
        if (fm_blkid_type(ndev, type, sizeof type, label, sizeof label) != 0 || !type[0])
            snprintf(type, sizeof type, "ntfs");
        err[0] = '\0';
        if (!fm_volfs_supports(type)) {
            add_item(job->rep, partno, sname, type, 0, "no userspace filesystem reader");
            drop_vss(job->st, slot);
            continue;
        }
        {
            fm_volfs *probe = NULL;
            if (fm_volfs_open(type, ndev, &probe, err, sizeof err) != 0) {
                add_item(job->rep, partno, sname, type, 0, err[0] ? err : "cannot read filesystem");
                drop_vss(job->st, slot);
                continue;
            }
            fm_volfs_close(probe);
        }
        if (publish_volume(job->st, sname, "fs", type, ndev, err, sizeof err) != 0) {
            add_item(job->rep, partno, sname, type, 0, err[0] ? err : "cannot publish directory");
            drop_vss(job->st, slot);
            continue;
        }
        when[0] = '\0';
        fm_vss_created(vss, i, when, sizeof when);
        if (label[0])
            snprintf(detail, sizeof detail, "%s, volume shadow copy, %s", label, when);
        else
            snprintf(detail, sizeof detail, "volume shadow copy, %s", when);
        add_item(job->rep, partno, sname, type, 1, detail);
        announce_volume(job, sname, target, sizeof target);
    }
    fm_vss_close(vss);
}

static int raid_type(const char *type)
{
    return type && (strcmp(type, "linux_raid_member") == 0 || strcmp(type, "isw_raid_member") == 0 ||
                    strcmp(type, "ddf_raid_member") == 0);
}

static int type_is_layer(const char *type)
{
    return type && (strcmp(type, "crypto_LUKS") == 0 || strcmp(type, "BitLocker") == 0 ||
                    strcmp(type, "LVM2_member") == 0 || strcmp(type, "LDM") == 0 || raid_type(type));
}

/* Open what lies on top of what, round after round, until nothing new turns up: arrays,
   volume groups, dynamic disks. An array may hold a physical volume and a logical volume may
   be the member of an array, so neither can simply go first.

   A volume group is only opened with physical volumes missing when no round can produce
   them any more, and only by the outermost call: a call from inside a round (for the
   partitions found on an array) does not know what the rounds around it still have queued. */
static void assemble_layers(fm_job *job)
{
    int i;

    job->layer_depth++;
    for (i = 0; i < 16; i++) {
        int progress = 0;
        if (job->nraid > 0) {
            assemble_raids(job);
            progress = 1;
        }
        if (job->nlvm > 0 && activate_lvms(job, 0) > 0)
            progress = 1;
        if (job->want_ldm) {
            assemble_ldm(job);
            progress = 1;
        }
        if (progress)
            continue;
        if (job->layer_depth == 1 && job->nlvm > 0 && activate_lvms(job, 1) > 0)
            continue;
        break;
    }
    job->layer_depth--;
}

static int queue_raid(fm_job *job, const char *dev, int partno, const char *name)
{
    if (!job->opt->try_raid) {
        add_item(job->rep, partno, name, "linux_raid_member", 0, "RAID left unassembled");
        return 0;
    }
    if (job->nraid >= FM_MAX_MD_MEM) {
        add_item(job->rep, partno, name, "linux_raid_member", 0, "too many RAID members");
        return 0;
    }
    snprintf(job->raid[job->nraid].dev, sizeof job->raid[0].dev, "%s", dev);
    snprintf(job->raid[job->nraid].name, sizeof job->raid[0].name, "%s", name ? name : "");
    snprintf(job->raid[job->nraid].md5, sizeof job->raid[0].md5, "%s", job->image_md5);
    job->raid[job->nraid].partno = partno;
    job->nraid++;
    return 0;
}

static void canonical_type(const char *in, char *out, size_t len)
{
    char tmp[64];
    size_t i;

    for (i = 0; in && in[i] && i + 1 < sizeof tmp; i++)
        tmp[i] = (char)tolower((unsigned char)in[i]);
    tmp[i] = '\0';
    if (strcmp(tmp, "luks") == 0 || strcmp(tmp, "crypto_luks") == 0)
        snprintf(out, len, "crypto_LUKS");
    else if (strcmp(tmp, "bitlocker") == 0)
        snprintf(out, len, "BitLocker");
    else if (strcmp(tmp, "lvm") == 0 || strcmp(tmp, "lvm2") == 0 || strcmp(tmp, "lvm2_member") == 0)
        snprintf(out, len, "LVM2_member");
    else if (strcmp(tmp, "raid") == 0 || strcmp(tmp, "linux_raid") == 0 || strcmp(tmp, "md") == 0 ||
             strcmp(tmp, "linux_raid_member") == 0)
        snprintf(out, len, "linux_raid_member");
    else if (strcmp(tmp, "ntfs3") == 0)
        snprintf(out, len, "ntfs");
    else if (strcmp(tmp, "fat32") == 0 || strcmp(tmp, "fat16") == 0 || strcmp(tmp, "fat12") == 0)
        snprintf(out, len, "vfat");
    else if (strcmp(tmp, "zfs") == 0 || strcmp(tmp, "zfs_member") == 0)
        snprintf(out, len, "zfs_member");
    else if (strcmp(tmp, "hfs") == 0 || strcmp(tmp, "hfsx") == 0 || strcmp(tmp, "hfs+") == 0)
        snprintf(out, len, "hfsplus");
    else if (strcmp(tmp, "nilfs") == 0)
        snprintf(out, len, "nilfs2");
    else if (strcmp(tmp, "reiser") == 0)
        snprintf(out, len, "reiserfs");
    else if (strcmp(tmp, "ufs1") == 0 || strcmp(tmp, "ufs2") == 0)
        snprintf(out, len, "ufs");
    else if (strcmp(tmp, "ldm") == 0)
        snprintf(out, len, "LDM");
    else if (strcmp(tmp, "storage_spaces") == 0 || strcmp(tmp, "spaces") == 0 ||
             strcmp(tmp, "storage-spaces") == 0)
        snprintf(out, len, "storage_spaces");
    else
        snprintf(out, len, "%s", tmp);
}

struct fm_blk {
    int fd;
};

static int blk_read(void *ctx, void *buf, size_t n, uint64_t off)
{
    struct fm_blk *b = ctx;
    ssize_t got = pread(b->fd, buf, n, (off_t)off);
    return got == (ssize_t)n ? 0 : -1;
}

static int map_slice(fm_job *job, const char *parent, uint64_t offset, uint64_t length, char *dev, size_t devlen)
{
    char name[80];
    char err[FM_ERR_MAX];

    snprintf(name, sizeof name, "fm%si%d", job->st->id, job->st->ndms);
    if (fm_dm_linear(name, parent, offset, length, dev, devlen, err, sizeof err) != 0)
        return -1;
    if (push_dm(job->st, name) != 0) {
        fm_dm_remove(name);
        return -1;
    }
    return 0;
}

/* An opened LUKS, RAID, LVM, LDM, or BitLocker device may itself be a disk.
   Return 1 when its partition table was walked, 2 when type was filled from a
   whole-device probe, and 0 when this device is not a partition table. */
static int uncover(fm_job *job, const char *dev, int partno, const char *name, int depth, char *type, size_t typelen)
{
    struct fm_blk ctx;
    fm_part_table *table;
    uint64_t bytes = 0;
    int fd;
    int i;
    char (*child)[64];
    char line[160];

    fd = open(dev, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    if (ioctl(fd, BLKGETSIZE64, &bytes) != 0 || bytes < 4096) {
        close(fd);
        return 0;
    }
    ctx.fd = fd;
    table = calloc(1, sizeof *table);
    if (!table) {
        close(fd);
        return 0;
    }
    fm_part_scan_opt(blk_read, &ctx, bytes, table, job->opt->scan_step ? job->opt->scan_step : 512);
    close(fd);
    if (table->whole_disk || strcmp(table->scheme, "none") == 0 || table->nparts <= 0) {
        int rc = 0;
        if (table->nparts == 1 && table->parts[0].fs_guess[0]) {
            snprintf(type, typelen, "%s", table->parts[0].fs_guess);
            rc = 2;
        }
        free(table);
        return rc;
    }
    child = calloc((size_t)table->nparts, 64);
    if (!child) {
        free(table);
        return 0;
    }
    snprintf(line, sizeof line, "%s contains a %s partition table", name && name[0] ? name : dev, table->scheme);
    job_info(job, line);
    for (i = 0; i < table->nparts; i++) {
        fm_part *p = &table->parts[i];
        uint64_t poff = p->start + p->data_off;
        uint64_t plen = p->data_off < p->size ? p->size - p->data_off : 0;
        child[i][0] = '\0';
        if (p->container || plen < 512 || ((poff | plen) & 511ull) != 0)
            continue;
        if (map_slice(job, dev, poff, plen, child[i], 64) != 0)
            child[i][0] = '\0';
    }
    for (i = 0; i < table->nparts; i++) {
        fm_part *p = &table->parts[i];
        char cname[64];
        char type[64];
        char label[128];
        if (p->container || !child[i][0])
            continue;
        type[0] = '\0';
        label[0] = '\0';
        if (!type_is_layer(p->fs_guess)) {
            if (fm_blkid_type(child[i], type, sizeof type, label, sizeof label) != 0 || !type_is_layer(type))
                continue;
        }
        snprintf(cname, sizeof cname, "%.*sp%d", 48, name && name[0] ? name : "vol", p->number);
        handle_volume(job, child[i], partno, cname, depth + 1, p->fs_guess);
    }
    assemble_layers(job);
    for (i = 0; i < table->nparts; i++) {
        fm_part *p = &table->parts[i];
        char cname[64];
        char type[64];
        char label[128];
        if (p->container || !child[i][0])
            continue;
        type[0] = '\0';
        label[0] = '\0';
        if (type_is_layer(p->fs_guess))
            continue;
        if (fm_blkid_type(child[i], type, sizeof type, label, sizeof label) == 0 && type_is_layer(type))
            continue;
        snprintf(cname, sizeof cname, "%.*sp%d", 48, name && name[0] ? name : "vol", p->number);
        handle_volume(job, child[i], partno, cname, depth + 1, p->fs_guess);
    }
    assemble_layers(job);
    free(child);
    free(table);
    return 1;
}

static void publish_fs_views(fm_job *job, const char *dev, int partno, const char *name, const char *type)
{
    char views[16][80];
    int n;
    int i;
    const char *only = NULL;

    if (strcmp(type, "apfs") == 0)
        only = job->opt->apfs_volume;
    else if (strcmp(type, "btrfs") == 0)
        only = job->opt->btrfs_subvol;
    else if (strcmp(type, "zfs") == 0 || strcmp(type, "zfs_member") == 0)
        only = job->opt->zfs_dataset;
    if (only && only[0])
        return;
    n = fm_volfs_list_views(type, dev, views, 16);
    for (i = 1; i < n; i++) {
        char vname[80];
        char spec[FM_PATH_MAX];
        char target[FM_PATH_MAX];
        char err[FM_ERR_MAX];
        fm_volfs *probe = NULL;
        if (snprintf(vname, sizeof vname, "%sv%d", name, i) >= (int)sizeof vname)
            continue;
        if (snprintf(spec, sizeof spec, "%s#%s", dev, views[i]) >= (int)sizeof spec)
            continue;
        err[0] = '\0';
        if (fm_volfs_open(type, spec, &probe, err, sizeof err) != 0) {
            add_item(job->rep, partno, vname, type, 0, err[0] ? err : "cannot read extra volume");
            continue;
        }
        fm_volfs_close(probe);
        if (publish_volume(job->st, vname, "fs", type, spec, err, sizeof err) != 0) {
            add_item(job->rep, partno, vname, type, 0, err[0] ? err : "cannot publish extra volume");
            continue;
        }
        add_item(job->rep, partno, vname, type, 1, views[i]);
        announce_volume(job, vname, target, sizeof target);
    }
}

static int handle_volume(fm_job *job, const char *dev, int partno, const char *name, int depth,
                         const char *hint)
{
    char type[64];
    char label[128];
    char target[FM_PATH_MAX];
    char err[FM_ERR_MAX];
    char detail[192];
    char ignored[64];

    if (depth > 8) {
        add_item(job->rep, partno, name, hint ? hint : "", 0, "volume nesting is deeper than 8 layers");
        return 0;
    }
    if (depth == 0 && !(job->force_type[0]) && hint && strcmp(hint, "LDM") == 0) {
        if (!job->want_ldm) {
            job->want_ldm = 1;
            job->ldm_partno = partno;
            snprintf(job->ldm_name, sizeof job->ldm_name, "%s", name ? name : "");
            if (!job->ldm_md5[0])
                snprintf(job->ldm_md5, sizeof job->ldm_md5, "%s", job->image_md5);
        }
        return 0;
    }
    if (depth == 0 && !(job->force_type[0]) && hint && strcmp(hint, "storage_spaces") == 0) {
        add_item(job->rep, partno, name, "storage_spaces", 0, "Storage Spaces is not assembled");
        return 0;
    }
    type[0] = '\0';
    label[0] = '\0';
    if (depth == 0 && job->force_type[0]) {
        canonical_type(job->force_type, type, sizeof type);
        fm_blkid_type(dev, ignored, sizeof ignored, label, sizeof label);
    } else {
        fm_blkid_type(dev, type, sizeof type, label, sizeof label);
        if (hint && type_is_layer(hint))
            snprintf(type, sizeof type, "%s", hint);
        else if (!type[0] && hint && hint[0])
            snprintf(type, sizeof type, "%s", hint);
    }
    if (!type[0] && uncover(job, dev, partno, name, depth, type, sizeof type) == 1)
        return 0;
    if (strcmp(type, "swap") == 0) {
        add_item(job->rep, partno, name, "swap", 0, "swap is not mounted");
        return 0;
    }
    if (strcmp(type, "crypto_LUKS") == 0)
        return handle_luks(job, dev, partno, name, depth);
    if (strcmp(type, "LVM2_member") == 0)
        return queue_lvm(job, dev, partno, depth);
    if (strcmp(type, "BitLocker") == 0)
        return handle_bitlocker(job, dev, partno, name, depth);
    if (strcmp(type, "LDM") == 0) {
        if (!job->want_ldm) {
            job->want_ldm = 1;
            job->ldm_partno = partno;
            snprintf(job->ldm_name, sizeof job->ldm_name, "%s", name ? name : "");
            if (!job->ldm_md5[0])
                snprintf(job->ldm_md5, sizeof job->ldm_md5, "%s", job->image_md5);
        }
        return 0;
    }
    if (strcmp(type, "storage_spaces") == 0) {
        add_item(job->rep, partno, name, "storage_spaces", 0, "Storage Spaces is not assembled");
        return 0;
    }
    if (strcmp(type, "refs") == 0) {
        add_item(job->rep, partno, name, "refs", 0, "ReFS is not mounted");
        return 0;
    }
    if (raid_type(type)) {
        if (strncmp(dev, "/dev/md/", 8) == 0) {
            add_item(job->rep, partno, name, type, 0, "RAID container has no filesystem");
            return 0;
        }
        return queue_raid(job, dev, partno, name);
    }
    if (!type[0]) {
        add_item(job->rep, partno, name, hint ? hint : "", 0, "no filesystem recognized");
        return 0;
    }
    err[0] = '\0';
    {
        char view[FM_PATH_MAX];
        char boot_note[64];
        char line[FM_ERR_MAX + 64];
        const char *mount_dev = dev;
        fm_volfs *probe = NULL;
        boot_note[0] = '\0';
        snprintf(view, sizeof view, "%s", dev);
        if (strcmp(type, "ntfs") == 0 || strcmp(type, "ntfs3") == 0 || strcmp(type, "vfat") == 0 ||
            strcmp(type, "exfat") == 0) {
            if (windows_boot_view(job, partno, view, sizeof view, type, boot_note, sizeof boot_note) == 0) {
                mount_dev = view;
                snprintf(line, sizeof line, "%s: %s", name, boot_note);
                job_info(job, line);
            }
        }
        if (!fm_volfs_supports(type)) {
            add_item(job->rep, partno, name, type, 0, "no userspace filesystem reader");
            snprintf(line, sizeof line, "skipped %s: no userspace filesystem reader", name);
            job_info(job, line);
            return 0;
        }
        {
            const char *only = NULL;
            if (strcmp(type, "apfs") == 0)
                only = job->opt->apfs_volume;
            else if (strcmp(type, "btrfs") == 0)
                only = job->opt->btrfs_subvol;
            else if (strcmp(type, "zfs") == 0 || strcmp(type, "zfs_member") == 0)
                only = job->opt->zfs_dataset;
            if (only && only[0]) {
                if (snprintf(view, sizeof view, "%s#%s", mount_dev, only) < (int)sizeof view)
                    mount_dev = view;
            }
        }
        if (fm_volfs_open(type, mount_dev, &probe, err, sizeof err) != 0) {
            add_item(job->rep, partno, name, type, 0, err[0] ? err : "cannot read filesystem");
            snprintf(line, sizeof line, "skipped %s: %s", name, err[0] ? err : "cannot read filesystem");
            job_info(job, line);
            return 0;
        }
        fm_volfs_close(probe);
        if (publish_volume(job->st, name, "fs", type, mount_dev, err, sizeof err) != 0) {
            add_item(job->rep, partno, name, type, 0, err[0] ? err : "cannot publish directory");
            return 0;
        }
        publish_fs_views(job, mount_dev, partno, name, type);
        if (strcmp(type, "ntfs") == 0 || strcmp(type, "ntfs3") == 0)
            mount_shadows(job, mount_dev, partno, name);
        if (boot_note[0] && label[0])
            snprintf(detail, sizeof detail, "%s, %s, read-only", label, boot_note);
        else if (boot_note[0])
            snprintf(detail, sizeof detail, "%s, read-only", boot_note);
        else if (label[0])
            snprintf(detail, sizeof detail, "%s, read-only", label);
        else
            snprintf(detail, sizeof detail, "read-only");
    }
    add_item(job->rep, partno, name, type, 1, detail);
    announce_volume(job, name, target, sizeof target);
    return 0;
}

static int exe_path(char *out, size_t outlen)
{
    ssize_t n = readlink("/proc/self/exe", out, outlen - 1);
    if (n < 0)
        return -1;
    out[n] = '\0';
    return 0;
}

static int start_fuse(fm_state *st, char *err, size_t errlen)
{
    char exe[FM_PATH_MAX];
    char log[FM_PATH_MAX];
    char raw[FM_PATH_MAX];
    pid_t pid;

    if (exe_path(exe, sizeof exe) != 0) {
        snprintf(err, errlen, "cannot find fallbackmounter executable");
        return -1;
    }
    snprintf(log, sizeof log, "%s/fuse.log", st->dir);
    pid = fork();
    if (pid < 0) {
        snprintf(err, errlen, "fork: %s", strerror(errno));
        return -1;
    }
    if (pid == 0) {
        int fd = open(log, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        int devnull = open("/dev/null", O_RDONLY | O_CLOEXEC);
        int i;
        if (devnull >= 0)
            dup2(devnull, STDIN_FILENO);
        if (fd >= 0) {
            dup2(fd, STDOUT_FILENO);
            dup2(fd, STDERR_FILENO);
        }
        setsid();
        for (i = 3; i < 256; i++)
            close(i);
        execl(exe, "fallbackmounter", "--fuse-worker", st->dir, (char *)NULL);
        _exit(127);
    }
    st->fuse_pid = pid;
    state_save(st);
    {
        char leaf[64];
        char list[FM_PATH_MAX];
        FILE *rf;
        leaf[0] = '\0';
        snprintf(list, sizeof list, "%s/raws", st->dir);
        rf = fopen(list, "r");
        if (rf) {
            if (fgets(leaf, sizeof leaf, rf)) {
                char *tab = strchr(leaf, '\t');
                if (tab)
                    *tab = '\0';
            }
            fclose(rf);
        }
        if (!leaf[0])
            snprintf(leaf, sizeof leaf, "raw");
        snprintf(raw, sizeof raw, "%s/%s", st->fuse_mount, leaf);
    }
    if (wait_pred(pid, file_ready, raw, err, errlen, "raw image") != 0) {
        char msg[512];
        FILE *f = fopen(log, "r");
        msg[0] = '\0';
        if (f) {
            if (!fgets(msg, sizeof msg, f))
                msg[0] = '\0';
            fclose(f);
        }
        fm_trim_trailing(msg);
        if (msg[0])
            snprintf(err, errlen, "%s", msg);
        return -1;
    }
    return 0;
}

static int eq_fold(const char *a, const char *b)
{
    while (*a && *b) {
        unsigned char ca = (unsigned char)*a;
        unsigned char cb = (unsigned char)*b;
        if (ca >= 'A' && ca <= 'Z')
            ca = (unsigned char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z')
            cb = (unsigned char)(cb - 'A' + 'a');
        if (ca != cb)
            return 0;
        a++;
        b++;
    }
    return *a == *b;
}

static int md_sysfs(const char *block, const char *attr, char *buf, size_t len)
{
    char path[160];
    FILE *f;

    snprintf(path, sizeof path, "/sys/block/%s/md/%s", block, attr);
    f = fopen(path, "r");
    if (!f)
        return -1;
    if (!fgets(buf, (int)len, f)) {
        fclose(f);
        return -1;
    }
    fclose(f);
    fm_trim_trailing(buf);
    return 0;
}

static int md_examine(const char *dev, char *uuid, size_t uuidlen, char *level, size_t levellen, char *mdname,
                      size_t mdnamelen, int *devices)
{
    fm_raid_geo geo;
    char err[512];

    uuid[0] = '\0';
    level[0] = '\0';
    mdname[0] = '\0';
    *devices = 0;
    err[0] = '\0';
    if (fm_raid_read_member(dev, &geo, err, sizeof err) != 0)
        return -1;
    snprintf(uuid, uuidlen, "%s", geo.uuid);
    fm_raid_level_name(geo.level, level, levellen);
    *devices = geo.raid_disks;
    return uuid[0] ? 0 : -1;
}

static int md_uuid_active(const char *uuid)
{
    DIR *d;
    struct dirent *de;

    d = opendir("/sys/block");
    if (!d)
        return 0;
    while ((de = readdir(d)) != NULL) {
        char got[80];
        if (strncmp(de->d_name, "md", 2) != 0 || !isdigit((unsigned char)de->d_name[2]))
            continue;
        if (md_sysfs(de->d_name, "uuid", got, sizeof got) == 0 && eq_fold(got, uuid)) {
            closedir(d);
            return 1;
        }
    }
    closedir(d);
    return 0;
}

static int md_is_readonly(const char *block)
{
    char state[64];
    if (md_sysfs(block, "array_state", state, sizeof state) != 0)
        return 0;
    return strcmp(state, "readonly") == 0;
}

static int md_set_readonly(const char *block)
{
    char path[160];
    int fd;

    if (md_is_readonly(block))
        return 0;
    snprintf(path, sizeof path, "/sys/block/%s/md/array_state", block);
    fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    if (write(fd, "readonly\n", 9) < 0) {
        close(fd);
        return -1;
    }
    close(fd);
    return md_is_readonly(block) ? 0 : -1;
}

static int md_stop(const char *dev)
{
    int fd;
    if (!dev || !dev[0])
        return 0;
    fd = open(dev, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT ? 0 : -1;
    if (ioctl(fd, _IO(9, 0x32), 0) != 0 && errno != EINVAL && errno != ENODEV) {
        close(fd);
        return -1;
    }
    close(fd);
    return 0;
}

static int stop_mds(fm_state *st, int strict, char *err, size_t errlen)
{
    char kept[FM_MAX_MD][80];
    int nkept = 0;
    int i;

    for (i = 0; i < st->nmds; i++) {
        if (md_stop(st->mds[i]) == 0)
            continue;
        if (nkept < FM_MAX_MD)
            snprintf(kept[nkept], sizeof kept[0], "%s", st->mds[i]);
        nkept++;
    }
    st->nmds = 0;
    for (i = 0; i < nkept && i < FM_MAX_MD; i++) {
        snprintf(st->mds[i], sizeof st->mds[0], "%s", kept[i]);
        st->nmds++;
    }
    state_save(st);
    if (strict && st->nmds > 0) {
        if (err && errlen)
            snprintf(err, errlen, "cannot stop %s", st->mds[0]);
        return -1;
    }
    return 0;
}

static int md_list(char names[][32], int max)
{
    DIR *d;
    struct dirent *de;
    int n = 0;

    d = opendir("/sys/block");
    if (!d)
        return 0;
    while ((de = readdir(d)) != NULL && n < max) {
        if (strncmp(de->d_name, "md", 2) != 0 || !isdigit((unsigned char)de->d_name[2]))
            continue;
        snprintf(names[n], 32, "%s", de->d_name);
        n++;
    }
    closedir(d);
    return n;
}

static int slave_of_nbd(const char *slave, const char *nbd)
{
    size_t n = strlen(nbd);
    if (strncmp(slave, nbd, n) != 0)
        return 0;
    return slave[n] == '\0' || slave[n] == 'p';
}

static int array_uses_only(const char *block, const char *nbd)
{
    char path[160];
    DIR *d;
    struct dirent *de;
    int slaves = 0;

    snprintf(path, sizeof path, "/sys/block/%s/slaves", block);
    d = opendir(path);
    if (!d)
        return 0;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.')
            continue;
        slaves++;
        if (!slave_of_nbd(de->d_name, nbd)) {
            closedir(d);
            return 0;
        }
    }
    closedir(d);
    return slaves > 0;
}

static int slave_is_session(const char *slave, const fm_state *st)
{
    char path[160];
    char name[80];
    FILE *f;
    int i;
    const char *nbd;

    if (st->nbd_dev[0]) {
        nbd = strrchr(st->nbd_dev, '/');
        nbd = nbd ? nbd + 1 : st->nbd_dev;
        if (slave_of_nbd(slave, nbd))
            return 1;
    }
    snprintf(path, sizeof path, "/sys/block/%s/dm/name", slave);
    f = fopen(path, "r");
    if (!f)
        return 0;
    if (!fgets(name, (int)sizeof name, f)) {
        fclose(f);
        return 0;
    }
    fclose(f);
    fm_trim_trailing(name);
    for (i = 0; i < st->ndms; i++) {
        if (strcmp(name, st->dms[i]) == 0)
            return 1;
    }
    return 0;
}

static void release_session_raid(const fm_state *st)
{
    char names[64][32];
    int n;
    int i;

    n = md_list(names, 64);
    for (i = 0; i < n; i++) {
        char path[160];
        char dev[80];
        DIR *d;
        struct dirent *de;
        int slaves = 0;
        int foreign = 0;

        snprintf(path, sizeof path, "/sys/block/%s/slaves", names[i]);
        d = opendir(path);
        if (!d)
            continue;
        while ((de = readdir(d)) != NULL) {
            if (de->d_name[0] == '.')
                continue;
            slaves++;
            if (!slave_is_session(de->d_name, st))
                foreign = 1;
        }
        closedir(d);
        if (slaves == 0 || foreign)
            continue;
        snprintf(dev, sizeof dev, "/dev/%s", names[i]);
        md_stop(dev);
    }
}

static void release_image_raid(const char *nbd_dev)
{
    char names[64][32];
    const char *nbd;
    int n;
    int i;

    if (!nbd_dev || strncmp(nbd_dev, "/dev/nbd", 8) != 0)
        return;
    nbd = strrchr(nbd_dev, '/');
    nbd = nbd ? nbd + 1 : nbd_dev;
    n = md_list(names, 64);
    for (i = 0; i < n; i++) {
        char dev[80];
        if (!array_uses_only(names[i], nbd))
            continue;
        snprintf(dev, sizeof dev, "/dev/%s", names[i]);
        md_stop(dev);
    }
}

static int slave_is_member(const char *slave, const int *group, const struct fm_raid_mem *mem, int ng)
{
    int j;
    for (j = 0; j < ng; j++) {
        char resolved[FM_PATH_MAX];
        const char *base;
        if (realpath(mem[group[j]].dev, resolved) == NULL)
            continue;
        base = strrchr(resolved, '/');
        base = base ? base + 1 : resolved;
        if (strcmp(base, slave) == 0)
            return 1;
    }
    return 0;
}

static int array_holding(const int *group, const struct fm_raid_mem *mem, int ng, char *block, size_t len)
{
    char names[64][32];
    int n;
    int a;

    n = md_list(names, 64);
    for (a = 0; a < n; a++) {
        char path[160];
        DIR *d;
        struct dirent *de;
        int slaves = 0;
        int foreign = 0;

        snprintf(path, sizeof path, "/sys/block/%s/slaves", names[a]);
        d = opendir(path);
        if (!d)
            continue;
        while ((de = readdir(d)) != NULL) {
            if (de->d_name[0] == '.')
                continue;
            slaves++;
            if (!slave_is_member(de->d_name, group, mem, ng))
                foreign = 1;
        }
        closedir(d);
        if (slaves > 0 && !foreign) {
            snprintf(block, len, "%s", names[a]);
            return 0;
        }
    }
    return -1;
}

static int md_known(char names[][32], int n, const char *block)
{
    int i;
    for (i = 0; i < n; i++) {
        if (strcmp(names[i], block) == 0)
            return 1;
    }
    return 0;
}

static int raid_order_slot(const char *token, const struct fm_raid_mem *mem, int n)
{
    int i;
    if (!token || !token[0] || strcmp(token, "missing") == 0)
        return -2;
    for (i = 0; i < n; i++) {
        char pnum[16];
        snprintf(pnum, sizeof pnum, "p%d", mem[i].partno);
        if (strcmp(token, mem[i].name) == 0 || strcmp(token, mem[i].dev) == 0 || strcmp(token, pnum) == 0)
            return i;
        if (token[0] == 'p' && atoi(token + 1) == mem[i].partno)
            return i;
    }
    if (token[0] >= '0' && token[0] <= '9') {
        int partno = atoi(token);
        for (i = 0; i < n; i++) {
            if (mem[i].partno == partno)
                return i;
        }
    }
    return -1;
}

static int reconstruct_raid(fm_job *job, struct fm_raid_mem *mem, int *group, int ng, const char *level_hint,
                            char *dev_out, size_t devlen, pid_t *pid_out, char *err, size_t errlen)
{
    fm_raid_geo geo;
    int have_sb = 0;
    const char *ordered[FM_RAID_MAX];
    char spec[FM_PATH_MAX];
    char log[FM_PATH_MAX];
    int roles[FM_RAID_MAX];
    int i;
    int disks;
    int slot;

    memset(&geo, 0, sizeof geo);
    geo.role = -1;
    for (i = 0; i < FM_RAID_MAX; i++) {
        ordered[i] = "missing";
        roles[i] = -1;
    }
    /* The member that was written last describes the array. A member whose update counter is
       behind was dropped from the array earlier and holds stale data: it is left out, and the
       array is read through its redundancy instead. */
    {
        const char *devs[FM_MAX_MD_MEM];
        int role[FM_MAX_MD_MEM];
        char local[FM_ERR_MAX];

        local[0] = '\0';
        for (i = 0; i < ng; i++)
            devs[i] = mem[group[i]].dev;
        if (fm_raid_arrange(devs, ng, &geo, role, local, sizeof local) < 0) {
            if (!job->opt->raid_level_set) {
                snprintf(err, errlen, "%s", local[0] ? local : "cannot read the md superblock");
                return -1;
            }
            memset(&geo, 0, sizeof geo);
            geo.role = -1;
        } else {
            have_sb = 1;
            for (i = 0; i < ng; i++) {
                if (role[i] == -2)
                    add_item(job->rep, mem[group[i]].partno, mem[group[i]].name, "linux_raid_member", 0,
                             "out of date, left out of the array");
                else if (role[i] >= 0)
                    roles[role[i]] = group[i];
            }
        }
    }
    if (job->opt->raid_level_set)
        geo.level = job->opt->raid_level;
    else if (!geo.raid_disks && level_hint) {
        if (strcmp(level_hint, "linear") == 0)
            geo.level = -1;
        else if (strcmp(level_hint, "raid0") == 0)
            geo.level = 0;
        else if (strcmp(level_hint, "raid1") == 0)
            geo.level = 1;
        else if (strcmp(level_hint, "raid4") == 0)
            geo.level = 4;
        else if (strcmp(level_hint, "raid5") == 0)
            geo.level = 5;
        else if (strcmp(level_hint, "raid6") == 0)
            geo.level = 6;
        else if (strcmp(level_hint, "raid10") == 0)
            geo.level = 10;
    }
    if (job->opt->raid_chunk_set)
        geo.chunk = job->opt->raid_chunk;
    if (job->opt->raid_layout_set)
        geo.layout = job->opt->raid_layout;
    disks = geo.raid_disks > 0 ? geo.raid_disks : ng;
    if (job->opt->raid_missing_set && disks < FM_RAID_MAX)
        disks = disks > ng ? disks : ng + 1;
    if (disks < 1 || disks > FM_RAID_MAX) {
        snprintf(err, errlen, "RAID geometry is not usable");
        return -1;
    }
    geo.raid_disks = disks;
    if (job->opt->raid_order && job->opt->raid_order[0]) {
        char copy[512];
        char *save = NULL;
        char *tok;
        int at = 0;
        if (strlen(job->opt->raid_order) >= sizeof copy) {
            snprintf(err, errlen, "RAID order list is too long");
            return -1;
        }
        snprintf(copy, sizeof copy, "%s", job->opt->raid_order);
        for (tok = strtok_r(copy, ",", &save); tok && at < disks; tok = strtok_r(NULL, ",", &save)) {
            int which = raid_order_slot(tok, mem, job->nraid > 0 ? job->nraid : FM_MAX_MD_MEM);
            /* job->nraid was cleared; search the group instead */
            which = -1;
            for (i = 0; i < ng; i++) {
                char pnum[16];
                snprintf(pnum, sizeof pnum, "p%d", mem[group[i]].partno);
                if (strcmp(tok, mem[group[i]].name) == 0 || strcmp(tok, mem[group[i]].dev) == 0 ||
                    strcmp(tok, pnum) == 0 || (tok[0] >= '0' && atoi(tok) == mem[group[i]].partno))
                    which = group[i];
            }
            if (strcmp(tok, "missing") == 0)
                ordered[at++] = "missing";
            else if (which >= 0)
                ordered[at++] = mem[which].dev;
            else {
                snprintf(err, errlen, "RAID order member %s was not found", tok);
                return -1;
            }
        }
        disks = at > 0 ? at : disks;
        geo.raid_disks = disks;
        if (job->opt->raid_missing_set && job->opt->raid_missing >= 0 && job->opt->raid_missing < disks)
            ordered[job->opt->raid_missing] = "missing";
    } else {
        int placed = 0;
        for (i = 0; i < disks; i++) {
            if (roles[i] >= 0) {
                ordered[i] = mem[roles[i]].dev;
                placed++;
            }
        }
        if (!placed && !have_sb) {
            /* no superblock: the order given on the command line is the order of the array */
            for (i = 0; i < ng && i < disks; i++)
                ordered[i] = mem[group[i]].dev;
        } else if (!placed) {
            snprintf(err, errlen, "no member of the array is in a usable state");
            return -1;
        }
        if (job->opt->raid_missing_set && job->opt->raid_missing >= 0 && job->opt->raid_missing < disks)
            ordered[job->opt->raid_missing] = "missing";
    }
    if (geo.chunk == 0 && geo.level != 1 && geo.level != -1)
        geo.chunk = 65536;
    if (job->st->nraidnbd >= FM_MAX_RAID) {
        snprintf(err, errlen, "too many reconstructed RAID arrays");
        return -1;
    }
    slot = job->st->nraidnbd;
    snprintf(spec, sizeof spec, "%s/raid-%d.spec", job->st->dir, slot);
    snprintf(log, sizeof log, "%s/raid-%d.log", job->st->dir, slot);
    if (fm_raid_write_spec(spec, &geo, ordered, disks, err, errlen) != 0)
        return -1;
    if (fm_nbd_serve_raid(spec, log, dev_out, devlen, pid_out, err, errlen) != 0)
        return -1;
    snprintf(job->st->raid_devs[slot], sizeof job->st->raid_devs[0], "%s", dev_out);
    job->st->raid_pids[slot] = *pid_out;
    job->st->nraidnbd++;
    state_save(job->st);
    return 0;
}

static void assemble_raids(fm_job *job)
{
    struct fm_raid_mem mem[FM_MAX_MD_MEM];
    struct {
        int ok;
        char uuid[64];
        char level[32];
        int devices;
    } info[FM_MAX_MD_MEM];
    int used[FM_MAX_MD_MEM];
    int n;
    int i;

    n = job->nraid;
    if (n <= 0)
        return;
    if (n > FM_MAX_MD_MEM)
        n = FM_MAX_MD_MEM;
    memcpy(mem, job->raid, (size_t)n * sizeof mem[0]);
    job->nraid = 0;
    memset(used, 0, sizeof used);
    memset(info, 0, sizeof info);
    for (i = 0; i < n; i++) {
        char mdname[64];
        if (md_examine(mem[i].dev, info[i].uuid, sizeof info[i].uuid, info[i].level, sizeof info[i].level, mdname,
                       sizeof mdname, &info[i].devices) == 0)
            info[i].ok = 1;
        else {
            fm_raid_geo geo;
            char local[FM_ERR_MAX];
            local[0] = '\0';
            if (fm_raid_read_member(mem[i].dev, &geo, local, sizeof local) == 0) {
                info[i].ok = 1;
                snprintf(info[i].uuid, sizeof info[i].uuid, "%s", geo.uuid);
                fm_raid_level_name(geo.level, info[i].level, sizeof info[i].level);
                info[i].devices = geo.raid_disks;
            }
        }
        if (!info[i].ok && job->opt->raid_level_set) {
            info[i].ok = 1;
            snprintf(info[i].uuid, sizeof info[i].uuid, "manual");
            snprintf(info[i].level, sizeof info[i].level, "raid%d", job->opt->raid_level);
            info[i].devices = 0;
        } else if (!info[i].ok)
            add_item(job->rep, mem[i].partno, mem[i].name, "linux_raid_member", 0, "cannot read the md superblock");
    }
    for (i = 0; i < n; i++) {
        int group[FM_MAX_MD_MEM];
        int ng = 0;
        int j;
        int partno;
        int slot;
        char path[80];
        char resolved[80];
        char detail[192];
        char err[FM_ERR_MAX];
        char *argv[FM_MAX_MD_MEM + 8];
        int argc = 0;
        char before[64][32];
        char after[64][32];
        int nbefore;
        int nafter;
        const char *mount_dev = NULL;
        char mount_node[80];

        if (!info[i].ok || used[i])
            continue;
        for (j = i; j < n; j++) {
            if (!info[j].ok || used[j] || !eq_fold(info[j].uuid, info[i].uuid))
                continue;
            group[ng++] = j;
            used[j] = 1;
        }
        if (job->st->nmds >= FM_MAX_MD) {
            add_item(job->rep, mem[group[0]].partno, mem[group[0]].name, info[i].level, 0,
                     "too many RAID arrays");
            continue;
        }
        slot = job->st->nmds;
        snprintf(path, sizeof path, "/dev/md/fm%sm%d", job->st->id, slot);
        nbefore = md_list(before, 64);
        {
            char held[32];
            int ready = 0;

            if (array_holding(group, mem, ng, held, sizeof held) == 0) {
                if (md_is_readonly(held) || md_set_readonly(held) == 0) {
                    snprintf(path, sizeof path, "/dev/%s", held);
                    ready = 1;
                } else {
                    char helddev[80];
                    snprintf(helddev, sizeof helddev, "/dev/%s", held);
                    md_stop(helddev);
                }
            } else if (md_uuid_active(info[i].uuid)) {
                char msg[192];
                snprintf(msg, sizeof msg, "array %s is already active on this host; not assembled", info[i].uuid);
                for (j = 0; j < ng; j++)
                    add_item(job->rep, mem[group[j]].partno, mem[group[j]].name, "linux_raid_member", 0, msg);
                continue;
            }
            if (!ready) {
                char ndev[64];
                pid_t pid = 0;
                (void)argv;
                (void)argc;
                err[0] = '\0';
                if (reconstruct_raid(job, mem, group, ng, info[i].level, ndev, sizeof ndev, &pid, err,
                                     sizeof err) != 0) {
                    add_item(job->rep, mem[group[0]].partno, mem[group[0]].name, info[i].level, 0,
                             err[0] ? err : "cannot reconstruct the RAID array");
                    continue;
                }
                snprintf(path, sizeof path, "%s", ndev);
            }
        }
        if (realpath(path, resolved) == NULL)
            snprintf(resolved, sizeof resolved, "%s", path);
        if (strncmp(path, "/dev/nbd", 8) != 0) {
            snprintf(job->st->mds[slot], sizeof job->st->mds[0], "%s", path);
            job->st->nmds++;
            state_save(job->st);
        }
        partno = mem[group[0]].partno;
        for (j = 1; j < ng; j++) {
            if (mem[group[j]].partno < partno)
                partno = mem[group[j]].partno;
        }
        if (info[i].devices > ng)
            snprintf(detail, sizeof detail, "%s, read-only, %d of %d devices", info[i].level[0] ? info[i].level : "raid",
                     ng, info[i].devices);
        else
            snprintf(detail, sizeof detail, "%s, read-only", info[i].level[0] ? info[i].level : "raid");
        {
            char tag[40];
            int jtag;
            tag[0] = '\0';
            if (mem[group[0]].md5[0]) {
                snprintf(tag, sizeof tag, "%s", mem[group[0]].md5);
                for (jtag = 1; jtag < ng; jtag++) {
                    if (strcmp(mem[group[jtag]].md5, tag) != 0) {
                        snprintf(tag, sizeof tag, "span");
                        break;
                    }
                }
            }
            if (tag[0])
                snprintf(mount_node, sizeof mount_node, "%s_md%d", tag, slot);
            else
                snprintf(mount_node, sizeof mount_node, "md%d", slot);
        }
        add_item(job->rep, partno, mount_node, info[i].level[0] ? info[i].level : "raid", 1, detail);
        if (strncmp(mount_node, "span_", 5) == 0)
            snprintf(job->image_md5, sizeof job->image_md5, "span");
        else if (mem[group[0]].md5[0])
            snprintf(job->image_md5, sizeof job->image_md5, "%s", mem[group[0]].md5);
        mount_dev = resolved;
        if (strcmp(info[i].level, "container") == 0) {
            nafter = md_list(after, 64);
            for (j = 0; j < nafter; j++) {
                char level[32];
                char node[80];
                if (md_known(before, nbefore, after[j]))
                    continue;
                if (md_sysfs(after[j], "level", level, sizeof level) == 0 && strcmp(level, "container") == 0)
                    continue;
                if (!md_is_readonly(after[j]) && md_set_readonly(after[j]) != 0)
                    continue;
                snprintf(node, sizeof node, "/dev/%s", after[j]);
                handle_volume(job, node, partno, mount_node, 1, "");
                mount_dev = NULL;
            }
        }
        if (mount_dev)
            handle_volume(job, mount_dev, partno, mount_node, 1, "");
        job_info(job, path);
    }
}

static void kill_pid(pid_t pid)
{
    int st;
    if (pid <= 1)
        return;
    if (waitpid(pid, &st, WNOHANG) == pid)
        return;
    kill(pid, SIGTERM);
    usleep(200000);
    if (waitpid(pid, &st, WNOHANG) == 0) {
        kill(pid, SIGKILL);
        waitpid(pid, &st, 0);
    }
}

static int remove_ldms(fm_state *st, int strict, char *err, size_t errlen)
{
    char kept[FM_MAX_LDM][80];
    int nkept = 0;
    int i;

    for (i = st->nldms - 1; i >= 0; i--) {
        if (fm_dm_remove(st->ldms[i]) != 0) {
            if (nkept < FM_MAX_LDM)
                snprintf(kept[nkept], sizeof kept[0], "%s", st->ldms[i]);
            nkept++;
        }
    }
    st->nldms = 0;
    for (i = 0; i < nkept && i < FM_MAX_LDM; i++) {
        snprintf(st->ldms[st->nldms], sizeof st->ldms[0], "%s", kept[i]);
        st->nldms++;
    }
    if (strict && st->nldms > 0) {
        if (err && errlen)
            snprintf(err, errlen, "LDM volume %s is still in use", st->ldms[0]);
        return -1;
    }
    return 0;
}

static int teardown(fm_state *st, int lazy, int strict, char *err, size_t errlen)
{
    int i;
    char local[FM_ERR_MAX];

    /* Public bind mounts sit on the FUSE tree, so they have to go first. */
    for (i = st->npubs - 1; i >= 0; i--) {
        struct stat pubst;
        int is_dir = 0;
        if (stat(st->pubs[i], &pubst) == 0)
            is_dir = S_ISDIR(pubst.st_mode);
        if (fm_umount_path(st->pubs[i], lazy, local, sizeof local) != 0 && strict && !lazy) {
            if (err && errlen)
                snprintf(err, errlen, "%s: %s", st->pubs[i], local[0] ? local : "busy");
            state_save(st);
            return -1;
        }
        if (is_dir)
            rmdir(st->pubs[i]);
        else
            unlink(st->pubs[i]);
    }
    st->npubs = 0;

    /* The FUSE process is what holds the volume devices open. It has to exit
       before device-mapper, LUKS, and NBD can be released. */
    if (st->fuse_mount[0]) {
        fm_umount_path(st->fuse_mount, lazy, NULL, 0);
    }
    kill_pid(st->fuse_pid);
    st->fuse_pid = 0;

    for (i = st->nmounts - 1; i >= 0; i--) {
        if (fm_umount_path(st->mounts[i], lazy, local, sizeof local) != 0 && strict && !lazy) {
            if (err && errlen)
                snprintf(err, errlen, "%s: %s", st->mounts[i], local[0] ? local : "busy");
            state_save(st);
            return -1;
        }
        rmdir(st->mounts[i]);
    }
    st->nmounts = 0;
    stop_mds(st, 0, NULL, 0);
    for (i = 0; i < st->ncrypts; i++)
        fm_dm_ioctl_remove(st->crypts[i]);
    st->ncrypts = 0;
    for (i = 0; i < st->nvgs; i++)
        fm_dm_ioctl_remove(st->vgs[i]);
    st->nvgs = 0;
    if (stop_mds(st, strict && !lazy, err, errlen) != 0) {
        state_save(st);
        return -1;
    }
    if (remove_ldms(st, strict && !lazy, err, errlen) != 0) {
        state_save(st);
        return -1;
    }
    release_session_raid(st);
    for (i = st->nloops - 1; i >= 0; i--)
        fm_loop_detach(st->loops[i]);
    st->nloops = 0;
    for (i = st->nhelpers - 1; i >= 0; i--)
        fm_umount_path(st->helpers[i], 1, NULL, 0);
    st->nhelpers = 0;
    for (i = st->nvss - 1; i >= 0; i--) {
        int wait_i;
        if (st->vss_devs[i][0])
            fm_nbd_disconnect(st->vss_devs[i]);
        for (wait_i = 0; wait_i < 50 && st->vss_pids[i] > 1 && kill(st->vss_pids[i], 0) == 0; wait_i++)
            usleep(100000);
        kill_pid(st->vss_pids[i]);
        st->vss_devs[i][0] = '\0';
        st->vss_pids[i] = 0;
    }
    st->nvss = 0;
    for (i = st->nbde - 1; i >= 0; i--) {
        int wait_i;
        if (st->bde_devs[i][0])
            fm_nbd_disconnect(st->bde_devs[i]);
        for (wait_i = 0; wait_i < 50 && st->bde_pids[i] > 1 && kill(st->bde_pids[i], 0) == 0; wait_i++)
            usleep(100000);
        kill_pid(st->bde_pids[i]);
        st->bde_devs[i][0] = '\0';
        st->bde_pids[i] = 0;
    }
    st->nbde = 0;
    for (i = st->nraidnbd - 1; i >= 0; i--) {
        int wait_i;
        if (st->raid_devs[i][0])
            fm_nbd_disconnect(st->raid_devs[i]);
        for (wait_i = 0; wait_i < 50 && st->raid_pids[i] > 1 && kill(st->raid_pids[i], 0) == 0; wait_i++)
            usleep(100000);
        kill_pid(st->raid_pids[i]);
        st->raid_devs[i][0] = '\0';
        st->raid_pids[i] = 0;
    }
    st->nraidnbd = 0;
    for (i = st->ndms - 1; i >= 0; i--) {
        if (fm_dm_remove(st->dms[i]) != 0 && strict && !lazy) {
            if (err && errlen)
                snprintf(err, errlen, "device-mapper map %s is still in use", st->dms[i]);
            state_save(st);
            return -1;
        }
    }
    st->ndms = 0;
    if (st->bind_raw && st->mountpoint[0]) {
        char raw[FM_PATH_MAX];
        snprintf(raw, sizeof raw, "%s/raw", st->mountpoint);
        fm_umount_path(raw, 1, NULL, 0);
        unlink(raw);
        st->bind_raw = 0;
    }
    if (st->bind_info && st->mountpoint[0]) {
        char path[FM_PATH_MAX];
        snprintf(path, sizeof path, "%s/info.txt", st->mountpoint);
        fm_umount_path(path, 1, NULL, 0);
        if (st->info_txt_created)
            unlink(path);
        snprintf(path, sizeof path, "%s/info.json", st->mountpoint);
        fm_umount_path(path, 1, NULL, 0);
        if (st->info_json_created)
            unlink(path);
        st->bind_info = 0;
        st->info_txt_created = 0;
        st->info_json_created = 0;
    }
    if (st->nbd_dev[0]) {
        int wait_i;
        fm_nbd_release_kernel(st->nbd_dev);
        fm_nbd_disconnect(st->nbd_dev);
        for (wait_i = 0; wait_i < 50 && st->nbd_pid > 1 && kill(st->nbd_pid, 0) == 0; wait_i++)
            usleep(100000);
        kill_pid(st->nbd_pid);
        st->nbd_dev[0] = '\0';
        st->nbd_pid = 0;
    }
    for (i = st->nmore_nbd - 1; i >= 0; i--) {
        int wait_i;
        if (st->more_nbd[i][0]) {
            fm_nbd_release_kernel(st->more_nbd[i]);
            fm_nbd_disconnect(st->more_nbd[i]);
        }
        for (wait_i = 0; wait_i < 50 && st->more_nbd_pid[i] > 1 && kill(st->more_nbd_pid[i], 0) == 0; wait_i++)
            usleep(100000);
        kill_pid(st->more_nbd_pid[i]);
        st->more_nbd[i][0] = '\0';
        st->more_nbd_pid[i] = 0;
    }
    st->nmore_nbd = 0;
    if (st->aff_mount[0]) {
        fm_umount_path(st->aff_mount, 1, NULL, 0);
        kill_pid(st->aff_pid);
        rmdir(st->aff_mount);
        st->aff_mount[0] = '\0';
    }
    for (i = 0; i < st->nhelper_pids; i++)
        kill_pid(st->helper_pids[i]);
    st->nhelper_pids = 0;
    if (st->created_mp && st->mountpoint[0] && strcmp(st->mountpoint, "/run/media") != 0)
        rmdir(st->mountpoint);
    if (st->fuse_mount[0] && strncmp(st->fuse_mount, st->dir, strlen(st->dir)) == 0)
        rmdir(st->fuse_mount);
    if (st->dir[0]) {
        char path[FM_PATH_MAX];
        DIR *d;
        struct dirent *de;
        d = opendir(st->dir);
        if (d) {
            while ((de = readdir(d)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
                    continue;
                snprintf(path, sizeof path, "%s/%s", st->dir, de->d_name);
                fm_rm_tree(path);
            }
            closedir(d);
        }
        if (strncmp(st->fuse_mount, st->dir, strlen(st->dir)) == 0 && st->fuse_mount[strlen(st->dir)] == '/')
            rmdir(st->fuse_mount);
        rmdir(st->dir);
    }
    fm_block_restore_rw();
    return 0;
}

static int find_state(const char *mountpoint, fm_state *st)
{
    DIR *d;
    struct dirent *de;
    char resolved[FM_PATH_MAX];
    const char *root = fm_state_root();
    const char *needle = mountpoint;
    int i;

    if (fm_realpath(mountpoint, resolved, sizeof resolved) == 0)
        needle = resolved;
    d = opendir(root);
    if (!d)
        return -1;
    while ((de = readdir(d)) != NULL) {
        char path[FM_PATH_MAX];
        if (de->d_name[0] == '.')
            continue;
        snprintf(path, sizeof path, "%s/%s/state", root, de->d_name);
        if (state_load_file(path, st) != 0)
            continue;
        if (strcmp(st->mountpoint, needle) == 0 && strcmp(st->mountpoint, "/run/media") != 0) {
            closedir(d);
            return 0;
        }
        if (strcmp(st->source, needle) == 0) {
            closedir(d);
            return 0;
        }
        for (i = 0; i < st->npubs; i++) {
            char pubres[FM_PATH_MAX];
            const char *pub = st->pubs[i];
            if (fm_realpath(st->pubs[i], pubres, sizeof pubres) == 0)
                pub = pubres;
            if (strcmp(pub, needle) == 0 || strcmp(st->pubs[i], mountpoint) == 0) {
                closedir(d);
                return 0;
            }
        }
    }
    closedir(d);
    return -1;
}

int fm_probe(const char *source, const fm_mount_opts *opt, fm_probe_info *out, char *err, size_t errlen)
{
    fm_decoded dec;
    char resolved[FM_PATH_MAX];
    char work[FM_PATH_MAX];
    int rc;

    if (!source || !out) {
        snprintf(err, errlen, "missing source");
        return -1;
    }
    memset(out, 0, sizeof *out);
    if (fm_realpath(source, resolved, sizeof resolved) != 0) {
        snprintf(err, errlen, "cannot resolve %s: %s", source, strerror(errno));
        return -1;
    }
    snprintf(out->source, sizeof out->source, "%s", resolved);
    snprintf(work, sizeof work, "/tmp/fmnt-probe-XXXXXX");
    if (!mkdtemp(work)) {
        snprintf(err, errlen, "cannot create a probe work directory: %s", strerror(errno));
        return -1;
    }
    memset(&dec, 0, sizeof dec);
    rc = decode_open(resolved, work, opt, &dec, err, errlen);
    snprintf(out->format, sizeof out->format, "%s", dec.detected);
    if (dec.note[0])
        snprintf(out->note, sizeof out->note, "%s", dec.note);
    if (rc != 0) {
        if (dec.hinted_size && !out->size)
            out->size = dec.hinted_size;
        decode_release(&dec, 0);
        fm_rm_tree(work);
        fm_block_restore_rw();
        return -1;
    }
    out->size = fm_image_size(dec.img);
    if (dec.tree[0]) {
        fm_part *p = &out->table.parts[0];
        snprintf(out->table.scheme, sizeof out->table.scheme, "archive");
        out->table.sector_size = 512;
        out->table.whole_disk = 1;
        memset(p, 0, sizeof *p);
        p->number = 1;
        p->size = out->size;
        p->mount_default = 1;
        snprintf(p->type_name, sizeof p->type_name, "archive");
        snprintf(p->fs_guess, sizeof p->fs_guess, "files");
        snprintf(p->detail, sizeof p->detail, "%s", dec.note);
        out->table.nparts = 1;
    } else {
        fm_part_scan_opt(fm_image_read_fn, dec.img, out->size, &out->table, opt && opt->scan_step ? opt->scan_step : 512);
    }
    fm_image_ewf_meta(dec.img, out->ewf_meta, sizeof out->ewf_meta);
    decode_release(&dec, 0);
    fm_rm_tree(work);
    fm_block_restore_rw();
    return 0;
}

static int mapper_cmp(const void *a, const void *b)
{
    return strcmp((const char *)a, (const char *)b);
}

static int list_mapper(char names[][64], int max)
{
    DIR *d = opendir("/dev/mapper");
    struct dirent *de;
    int n = 0;

    if (!d)
        return 0;
    while ((de = readdir(d)) != NULL && n < max) {
        if (de->d_name[0] == '.' || strcmp(de->d_name, "control") == 0)
            continue;
        snprintf(names[n], 64, "%s", de->d_name);
        n++;
    }
    closedir(d);
    return n;
}

static int mapper_listed(char names[][64], int n, const char *name)
{
    int i;
    for (i = 0; i < n; i++) {
        if (strcmp(names[i], name) == 0)
            return 1;
    }
    return 0;
}

static int slaves_ours(const char *dev, const char *nbd)
{
    struct stat st;
    char path[96];
    char base[32];
    const char *slash;
    DIR *d;
    struct dirent *de;
    size_t n;
    int match = 0;

    if (!dev || !nbd || !nbd[0] || stat(dev, &st) != 0 || !S_ISBLK(st.st_mode))
        return 0;
    slash = strrchr(nbd, '/');
    snprintf(base, sizeof base, "%s", slash ? slash + 1 : nbd);
    n = strlen(base);
    snprintf(path, sizeof path, "/sys/dev/block/%u:%u/slaves", major(st.st_rdev), minor(st.st_rdev));
    d = opendir(path);
    if (!d)
        return 0;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.')
            continue;
        if (strcmp(de->d_name, base) == 0 || (strncmp(de->d_name, base, n) == 0 && de->d_name[n] == 'p'))
            match = 1;
    }
    closedir(d);
    return match;
}

static int force_ro(const char *dev)
{
    struct stat st;
    char path[80];
    int fd;
    int on = 1;
    FILE *f;

    if (stat(dev, &st) != 0 || !S_ISBLK(st.st_mode))
        return -1;
    snprintf(path, sizeof path, "/sys/dev/block/%u:%u/ro", major(st.st_rdev), minor(st.st_rdev));
    f = fopen(path, "r");
    if (f) {
        int c = fgetc(f);
        fclose(f);
        if (c == '1')
            return 0;
    }
    fd = open(dev, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    if (ioctl(fd, BLKROSET, &on) != 0) {
        close(fd);
        return -1;
    }
    close(fd);
    f = fopen(path, "r");
    if (!f)
        return -1;
    on = fgetc(f);
    fclose(f);
    return on == '1' ? 0 : -1;
}

static void assemble_ldm(fm_job *job)
{
    char before[128][64];
    char after[128][64];
    char fresh[FM_MAX_LDM][64];
    int nbefore;
    int nfresh = 0;
    int pass;
    int i;
    char err[FM_ERR_MAX];
    const char *nbd;
    int partno;
    const char *pname;

    if (!job->want_ldm)
        return;
    partno = job->ldm_partno;
    pname = job->ldm_name[0] ? job->ldm_name : "ldm";
    job->want_ldm = 0;
    if (!job->opt->try_ldm) {
        add_item(job->rep, partno, pname, "LDM", 0, "LDM left unassembled");
        return;
    }
    nbd = job->st->nbd_dev;
    if (!nbd || !nbd[0]) {
        add_item(job->rep, partno, pname, "LDM", 0, "no read-only disk device for LDM");
        return;
    }
    {
        fm_ldm *ld = fm_ldm_open(nbd, err, sizeof err);
        int nvol;
        if (!ld) {
            add_item(job->rep, partno, pname, "LDM", 0, err[0] ? err : "cannot read the LDM database");
            return;
        }
        nvol = fm_ldm_count(ld);
        fm_ldm_close(ld);
        nfresh = nvol;
    }
    (void)before;
    (void)after;
    (void)nbefore;
    (void)pass;
    for (i = 0; i < nfresh; i++) {
        char node[96];
        char mount_name[80];
        char log[FM_PATH_MAX];
        pid_t pid = 0;
        snprintf(log, sizeof log, "%s/ldm-%d.log", job->st->dir, i);
        if (fm_nbd_serve_ldm(nbd, i, log, node, sizeof node, &pid, err, sizeof err) != 0) {
            add_item(job->rep, partno, pname, "LDM", 0, err[0] ? err : "cannot serve LDM volume");
            continue;
        }
        if (job->st->nbde < FM_MAX_BDE) {
            snprintf(job->st->bde_devs[job->st->nbde], sizeof job->st->bde_devs[0], "%s", node);
            job->st->bde_pids[job->st->nbde] = pid;
            job->st->nbde++;
        }
        snprintf(fresh[i], sizeof fresh[0], "%s", node);
        if (job->ldm_md5[0])
            snprintf(mount_name, sizeof mount_name, "%s_ldm%d", job->ldm_md5, i);
        else
            snprintf(mount_name, sizeof mount_name, "ldm%d", i);
        add_item(job->rep, partno, mount_name, "LDM", 1, "read-only");
        handle_volume(job, node, partno, mount_name, 1, "");
        job_info(job, node);
    }
}

static void tag_leaf(const fm_job *job, char *name, size_t namelen)
{
    char leaf[80];
    size_t n;
    if (!job || !job->image_md5[0] || !name || !name[0])
        return;
    n = strlen(job->image_md5);
    if (strncmp(name, job->image_md5, n) == 0 && name[n] == '_')
        return;
    snprintf(leaf, sizeof leaf, "%s", name);
    snprintf(name, namelen, "%s_%s", job->image_md5, leaf);
}

static const char *job_nbd(const fm_job *job)
{
    if (job->part_nbd && job->part_nbd[0])
        return job->part_nbd;
    return job->st->nbd_dev;
}

/* Attach every selected range before any volume is opened, so a volume group
   or RAID set that spans these maps can see every member. */
static void stage_disk(fm_job *job, const fm_probe_info *probe, struct fm_staged *ready, int *nready, int cap)
{
    const fm_mount_opts *opt = job->opt;
    const char *nbd = job_nbd(job);
    char *err = job->err;
    fm_mount_report *rep = job->rep;
    char msg[256];
    int i;

    if (opt->nregions > 0) {
        for (i = 0; i < opt->nregions; i++) {
            const fm_region *region = &opt->regions[i];
            uint64_t length = region->length;
            uint64_t offset = region->offset;
            uint64_t end = probe->size;
            int partno = 20001 + i;
            int matched = 0;
            int p;
            char name[80];
            char hint[32];
            char dev[64];
            if (region->imageno > 0 && region->imageno != job->image_index + 1)
                continue;
            hint[0] = '\0';
            snprintf(name, sizeof name, "o%d", i + 1);
            tag_leaf(job, name, sizeof name);
            if (region->partno > 0) {
                int found = 0;
                for (p = 0; p < probe->table.nparts; p++) {
                    if (probe->table.parts[p].number == region->partno) {
                        offset = probe->table.parts[p].start;
                        found = 1;
                        break;
                    }
                }
                if (!found) {
                    snprintf(name, sizeof name, "p%d", region->partno);
                    tag_leaf(job, name, sizeof name);
                    add_item(rep, region->partno, name, region->type, 0, "partition was not found");
                    continue;
                }
            }
            if ((offset & 511ull) != 0 || offset >= probe->size) {
                add_item(rep, 0, name, region->type, 0, "offset is not a 512-byte boundary inside the image");
                continue;
            }
            for (p = 0; p < probe->table.nparts; p++) {
                const fm_part *part = &probe->table.parts[p];
                if (part->container)
                    continue;
                if (part->start == offset) {
                    partno = part->number;
                    snprintf(name, sizeof name, "p%d", part->number);
                    tag_leaf(job, name, sizeof name);
                    snprintf(hint, sizeof hint, "%s", part->fs_guess);
                    if (length == 0)
                        length = part->size;
                    matched = 1;
                    break;
                }
                if (part->start > offset && part->start < end)
                    end = part->start;
            }
            if (!matched && length == 0) {
                if (end <= offset)
                    length = 0;
                else
                    length = (end - offset) & ~511ull;
            }
            if (length == 0 || (length & 511ull) != 0 || offset + length < offset || offset + length > probe->size) {
                add_item(rep, partno, name, region->type, 0, "offset and length do not fit in the image");
                continue;
            }
            snprintf(msg, sizeof msg, "manual %s offset %llu length %llu%s%s", name, (unsigned long long)offset,
                     (unsigned long long)length, region->type[0] ? " type " : "", region->type);
            if (opt->on_info)
                opt->on_info(msg, opt->info_ctx);
            if (region->type[0])
                snprintf(job->force_type, sizeof job->force_type, "%s", region->type);
            else
                job->force_type[0] = '\0';
            dev[0] = '\0';
            if (attach_part(job, partno, offset, length, dev, sizeof dev) != 0) {
                release_image_raid(nbd);
                dev[0] = '\0';
                if (attach_part(job, partno, offset, length, dev, sizeof dev) != 0) {
                    add_item(rep, partno, name, hint, 0, err);
                    continue;
                }
            }
            if (rep && rep->loop_summary[0] == '\0')
                snprintf(rep->loop_summary, sizeof rep->loop_summary, "%s", dev);
            if (!ready || *nready >= cap) {
                add_item(rep, partno, name, hint, 0, "too many volumes");
                continue;
            }
            snprintf(ready[*nready].dev, sizeof ready[0].dev, "%s", dev);
            snprintf(ready[*nready].name, sizeof ready[0].name, "%s", name);
            snprintf(ready[*nready].hint, sizeof ready[0].hint, "%s", hint);
            snprintf(ready[*nready].force, sizeof ready[0].force, "%s", job->force_type);
            snprintf(ready[*nready].md5, sizeof ready[0].md5, "%s", job->image_md5);
            ready[*nready].partno = partno;
            (*nready)++;
        }
        return;
    }
    if (opt->force_type && opt->force_type[0])
        snprintf(job->force_type, sizeof job->force_type, "%s", opt->force_type);
    else
        job->force_type[0] = '\0';
    for (i = 0; i < probe->table.nparts; i++) {
        const fm_part *part = &probe->table.parts[i];
        char dev[64];
        char name[80];
        uint64_t poff;
        uint64_t plen;
        if (!wanted_part(opt, part))
            continue;
        if (part->container)
            continue;
        snprintf(name, sizeof name, "p%d", part->number);
        tag_leaf(job, name, sizeof name);
        poff = part->start + part->data_off;
        plen = part->data_off < part->size ? part->size - part->data_off : 0;
        if (plen < 512 || ((poff | plen) & 511ull) != 0) {
            add_item(rep, part->number, name, part->fs_guess, 0, "volume offset is not usable");
            continue;
        }
        dev[0] = '\0';
        if (attach_part(job, part->number, poff, plen, dev, sizeof dev) != 0) {
            release_image_raid(nbd);
            dev[0] = '\0';
            if (attach_part(job, part->number, poff, plen, dev, sizeof dev) != 0) {
                add_item(rep, part->number, name, part->fs_guess, 0, err);
                continue;
            }
        }
        snprintf(msg, sizeof msg, "%s on %s", name, dev);
        if (rep && rep->loop_summary[0] == '\0')
            snprintf(rep->loop_summary, sizeof rep->loop_summary, "%s", dev);
        if (!ready || *nready >= cap) {
            add_item(rep, part->number, name, part->fs_guess, 0, "too many volumes");
            continue;
        }
        snprintf(ready[*nready].dev, sizeof ready[0].dev, "%s", dev);
        snprintf(ready[*nready].name, sizeof ready[0].name, "%s", name);
        snprintf(ready[*nready].hint, sizeof ready[0].hint, "%s", part->fs_guess);
        snprintf(ready[*nready].force, sizeof ready[0].force, "%s", job->force_type);
        snprintf(ready[*nready].md5, sizeof ready[0].md5, "%s", job->image_md5);
        ready[*nready].partno = part->number;
        (*nready)++;
    }
}

static int staged_is_layer(const struct fm_staged *ready)
{
    char type[64];
    char label[128];
    char force[32];

    type[0] = '\0';
    label[0] = '\0';
    if (ready->force[0]) {
        canonical_type(ready->force, force, sizeof force);
        return type_is_layer(force);
    }
    if (type_is_layer(ready->hint))
        return 1;
    if (fm_blkid_type(ready->dev, type, sizeof type, label, sizeof label) == 0 && type_is_layer(type))
        return 1;
    return 0;
}

static void finish_staged(fm_job *job, struct fm_staged *ready, int nready)
{
    int i;
    /* Rebuild LVM and RAID, and decrypt LUKS and BitLocker, before ordinary partitions. */
    for (i = 0; i < nready; i++) {
        ready[i].layer = staged_is_layer(&ready[i]);
        if (!ready[i].layer)
            continue;
        snprintf(job->image_md5, sizeof job->image_md5, "%s", ready[i].md5);
        snprintf(job->force_type, sizeof job->force_type, "%s", ready[i].force);
        handle_volume(job, ready[i].dev, ready[i].partno, ready[i].name, 0, ready[i].hint);
    }
    assemble_layers(job);
    for (i = 0; i < nready; i++) {
        if (ready[i].layer)
            continue;
        snprintf(job->image_md5, sizeof job->image_md5, "%s", ready[i].md5);
        snprintf(job->force_type, sizeof job->force_type, "%s", ready[i].force);
        handle_volume(job, ready[i].dev, ready[i].partno, ready[i].name, 0, ready[i].hint);
    }
    assemble_layers(job);
}

int fm_mount(const char *source, const char *mountpoint, const fm_mount_opts *opt, fm_mount_report *rep,
             char *err, size_t errlen)
{
    fm_mount_opts default_opt;
    fm_state st;
    fm_decoded dec;
    fm_job job;
    fm_probe_info probe;
    char resolved_src[FM_PATH_MAX];
    char resolved_mp[FM_PATH_MAX];
    char archive_tree[FM_PATH_MAX];
    char md5[33];
    struct stat stbuf;
    int i;
    int created_parent = 0;
    char msg[256];

    memset(&default_opt, 0, sizeof default_opt);
    default_opt.try_lvm = 1;
    default_opt.try_luks = 1;
    default_opt.try_bitlocker = 1;
    default_opt.try_raid = 1;
    default_opt.try_ldm = 1;
    if (!opt)
        opt = &default_opt;
    if (opt->nregions > 0 && opt->only_count > 0) {
        snprintf(err, errlen, "use -p/--part");
        return -1;
    }
    if (rep)
        memset(rep, 0, sizeof *rep);
    if (!fm_is_root()) {
        snprintf(err, errlen, "mounting needs root");
        return -1;
    }
    if (fm_realpath(source, resolved_src, sizeof resolved_src) != 0) {
        snprintf(err, errlen, "cannot resolve %s: %s", source, strerror(errno));
        return -1;
    }
    if (stat(resolved_src, &stbuf) != 0) {
        snprintf(err, errlen, "cannot stat %s: %s", resolved_src, strerror(errno));
        return -1;
    }
    if (!S_ISREG(stbuf.st_mode) && !S_ISBLK(stbuf.st_mode)) {
        snprintf(err, errlen, "%s is not a file or block device", resolved_src);
        return -1;
    }
    if (S_ISBLK(stbuf.st_mode) && fm_block_force_ro(resolved_src, err, errlen) != 0)
        return -1;
    if (resolve_mount_parent(mountpoint, opt->no_fuse, resolved_mp, sizeof resolved_mp, &created_parent, err, errlen) !=
        0) {
        fm_block_restore_rw();
        return -1;
    }
    if (dangerous_mountpoint(resolved_mp) || strncmp(resolved_mp, fm_state_root(), strlen(fm_state_root())) == 0) {
        snprintf(err, errlen, "refusing to mount on %s", resolved_mp);
        fm_block_restore_rw();
        return -1;
    }
    if (strchr(resolved_src, '\n') || strchr(resolved_mp, '\n')) {
        snprintf(err, errlen, "paths containing newlines are not supported");
        fm_block_restore_rw();
        return -1;
    }
    if (strlen(resolved_mp) + 16 >= FM_PATH_MAX) {
        snprintf(err, errlen, "mount directory path is too long");
        fm_block_restore_rw();
        return -1;
    }
    if (stat(resolved_mp, &stbuf) == 0) {
        if (!S_ISDIR(stbuf.st_mode)) {
            snprintf(err, errlen, "%s is not a directory", resolved_mp);
            return -1;
        }
        if (!default_media_parent(resolved_mp) && !mount_dir_usable(resolved_mp)) {
            snprintf(err, errlen, "%s is not empty", resolved_mp);
            return -1;
        }
    }

    memset(&st, 0, sizeof st);
    if (make_id(st.id, sizeof st.id) != 0) {
        snprintf(err, errlen, "cannot create a session id");
        return -1;
    }
    snprintf(st.dir, sizeof st.dir, "%s/%s", fm_state_root(), st.id);
    snprintf(st.source, sizeof st.source, "%s", resolved_src);
    snprintf(st.mountpoint, sizeof st.mountpoint, "%s", resolved_mp);
    invoking_ids(&st.file_uid, &st.file_gid);
    st.file_mode = 0444;
    st.allow_exec = 0;
    st.nimages = 1;
    st.pub_bare = 0;
    st.created_mp = created_parent;
    if (fm_mkdir_p(st.dir, 0750) != 0) {
        snprintf(err, errlen, "cannot create %s", st.dir);
        fm_block_restore_rw();
        return -1;
    }
    chown(st.dir, st.file_uid, st.file_gid);
    if (decode_open(resolved_src, st.dir, opt, &dec, err, errlen) != 0) {
        decode_release(&dec, 0);
        teardown(&st, 1, 0, NULL, 0);
        return -1;
    }
    snprintf(st.format, sizeof st.format, "%s", dec.detected);
    snprintf(st.backend, sizeof st.backend, "%s", dec.backend);
    snprintf(st.open_format, sizeof st.open_format, "%s", dec.open_format);
    snprintf(st.nbd_dev, sizeof st.nbd_dev, "%s", dec.nbd_dev);
    st.nbd_pid = dec.nbd_pid;
    snprintf(st.aff_mount, sizeof st.aff_mount, "%s", dec.aff_mount);
    st.aff_pid = dec.aff_pid;
    archive_tree[0] = '\0';
    if (dec.tree[0])
        snprintf(archive_tree, sizeof archive_tree, "%s", dec.tree);
    memset(&probe, 0, sizeof probe);
    probe.size = fm_image_size(dec.img);
    snprintf(probe.source, sizeof probe.source, "%s", resolved_src);
    snprintf(probe.format, sizeof probe.format, "%s", dec.detected);
    if (dec.note[0])
        snprintf(probe.note, sizeof probe.note, "%s", dec.note);
    if (archive_tree[0]) {
        fm_part *p = &probe.table.parts[0];
        snprintf(probe.table.scheme, sizeof probe.table.scheme, "archive");
        probe.table.sector_size = 512;
        probe.table.whole_disk = 1;
        memset(p, 0, sizeof *p);
        p->number = 1;
        p->size = probe.size;
        p->mount_default = 1;
        snprintf(p->type_name, sizeof p->type_name, "archive");
        snprintf(p->fs_guess, sizeof p->fs_guess, "files");
        snprintf(p->detail, sizeof p->detail, "%s", dec.note);
        probe.table.nparts = 1;
    } else {
        fm_part_scan_opt(fm_image_read_fn, dec.img, probe.size, &probe.table, opt->scan_step ? opt->scan_step : 512);
    }
    md5[0] = '\0';
    if (fm_image_ewf_md5(dec.img, md5) != 0)
        fm_source_md5(resolved_src, md5, NULL, 0);
    fm_image_ewf_meta(dec.img, probe.ewf_meta, sizeof probe.ewf_meta);
    write_stem(&st, md5, resolved_src);
    decode_release(&dec, 1);
    if (rep) {
        snprintf(rep->format, sizeof rep->format, "%s", probe.format);
        rep->size = probe.size;
    }
    state_save(&st);

    if (!st.nbd_dev[0]) {
        char nbd_log[FM_PATH_MAX];
        snprintf(nbd_log, sizeof nbd_log, "%s/nbd.log", st.dir);
        if (fm_nbd_serve(st.backend, st.open_format, nbd_log, st.nbd_dev, sizeof st.nbd_dev, &st.nbd_pid, err,
                         errlen) != 0) {
            teardown(&st, 1, 0, NULL, 0);
            return -1;
        }
        state_save(&st);
    }

    if (stat(resolved_mp, &stbuf) != 0) {
        if (fm_mkdir_p(resolved_mp, 0755) != 0) {
            snprintf(err, errlen, "cannot create %s: %s", resolved_mp, strerror(errno));
            teardown(&st, 1, 0, NULL, 0);
            return -1;
        }
        st.created_mp = 1;
        (void)chown(resolved_mp, st.file_uid, st.file_gid);
    } else if (created_parent) {
        st.created_mp = 1;
        (void)chown(resolved_mp, st.file_uid, st.file_gid);
    }
    if (prepare_fuse_view(&st, opt->no_fuse, err, errlen) != 0) {
        teardown(&st, 1, 0, NULL, 0);
        return -1;
    }
    state_save(&st);
    if (!opt->no_fuse && start_fuse(&st, err, errlen) != 0) {
        teardown(&st, 1, 0, NULL, 0);
        return -1;
    }
    snprintf(msg, sizeof msg, opt->no_fuse ? "image ready" : "raw image ready");
    if (opt->on_info)
        opt->on_info(msg, opt->info_ctx);

    memset(&job, 0, sizeof job);
    job.st = &st;
    job.opt = opt;
    job.rep = rep;
    job.err = err;
    job.errlen = errlen;
    invoking_ids(&job.uid, &job.gid);
    job.sector = probe.table.sector_size ? probe.table.sector_size : 512;
    snprintf(job.raw_path, sizeof job.raw_path, "%s/raw", st.mountpoint);

    release_image_raid(st.nbd_dev);
    for (i = 0; i < probe.table.nparts; i++) {
        fm_part *part = &probe.table.parts[i];
        if (part->data_off)
            snprintf(msg, sizeof msg, "assumed p%d %s %s begins +%llu%s%s", part->number,
                     part->type_name[0] ? part->type_name : "unknown",
                     part->fs_guess[0] ? part->fs_guess : "unrecognized", (unsigned long long)part->data_off,
                     part->detail[0] ? "  " : "", part->detail);
        else
            snprintf(msg, sizeof msg, "assumed p%d %s %s%s%s", part->number,
                     part->type_name[0] ? part->type_name : "unknown",
                     part->fs_guess[0] ? part->fs_guess : "unrecognized", part->detail[0] ? "  " : "", part->detail);
        if (opt->on_info)
            opt->on_info(msg, opt->info_ctx);
    }
    if (archive_tree[0] && opt->nregions == 0) {
        if (probe.table.nparts == 1 && wanted_part(opt, &probe.table.parts[0])) {
            if (publish_volume(&st, "p1", "dir", "files", archive_tree, err, errlen) != 0)
                add_item(rep, 1, "p1", "files", 0, err[0] ? err : "cannot publish archive files");
            else {
                add_item(rep, 1, "p1", "files", 1, probe.note[0] ? probe.note : "files from the archive");
                snprintf(msg, sizeof msg, "p1 files from the archive");
                if (opt->on_info)
                    opt->on_info(msg, opt->info_ctx);
            }
        }
    } else {
        struct fm_staged *ready = calloc(512, sizeof *ready);
        int nready = 0;
        if (!ready) {
            snprintf(err, errlen, "out of memory");
            teardown(&st, 1, 0, NULL, 0);
            return -1;
        }
        stage_disk(&job, &probe, ready, &nready, 512);
        finish_staged(&job, ready, nready);
        free(ready);
    }
    if (!opt->try_raid)
        release_session_raid(&st);
    state_save(&st);
    if (write_mount_info(&st, &probe, md5, opt, rep, err, errlen) != 0) {
        add_item(rep, 0, "info", "", 0, err[0] ? err : "cannot publish info files");
        if (opt->on_info)
            opt->on_info(err, opt->info_ctx);
    }
    if (expose_public(&st, opt, rep, err, errlen) != 0) {
        teardown(&st, 1, 0, NULL, 0);
        wipe_secrets(&job);
        return -1;
    }
    wipe_secrets(&job);
    return 0;
}

static int remember_nbd(fm_state *st, const char *dev, pid_t pid)
{
    if (!dev || !dev[0])
        return -1;
    if (!st->nbd_dev[0]) {
        snprintf(st->nbd_dev, sizeof st->nbd_dev, "%s", dev);
        st->nbd_pid = pid;
        return 0;
    }
    if (st->nmore_nbd >= FM_MAX_IMAGES)
        return -1;
    snprintf(st->more_nbd[st->nmore_nbd], sizeof st->more_nbd[0], "%s", dev);
    st->more_nbd_pid[st->nmore_nbd] = pid;
    st->nmore_nbd++;
    return 0;
}

static int write_raw_index(const fm_state *st, char md5[][33], char backend[][FM_PATH_MAX], char format[][16], int n)
{
    char path[FM_PATH_MAX];
    FILE *f;
    int i;
    if (snprintf(path, sizeof path, "%s/raws", st->dir) >= (int)sizeof path)
        return -1;
    f = fopen(path, "w");
    if (!f)
        return -1;
    for (i = 0; i < n; i++) {
        if (fprintf(f, "%s.raw\t%s\t%s\n", md5[i], backend[i], format[i]) < 0) {
            fclose(f);
            return -1;
        }
    }
    if (fflush(f) != 0 || fsync(fileno(f)) != 0) {
        fclose(f);
        return -1;
    }
    fclose(f);
    return 0;
}

int fm_mount_images(const char **sources, int nsources, const char *mountpoint, const fm_mount_opts *opt,
                    fm_mount_report *rep, char *err, size_t errlen)
{
    fm_mount_opts default_opt;
    fm_state st;
    fm_job job;
    struct img_slot {
        char source[FM_PATH_MAX];
        char md5[33];
        char nbd[64];
        pid_t nbd_pid;
        char backend[FM_PATH_MAX];
        char open_format[16];
        fm_part_table table;
        uint64_t size;
        char note[256];
        char format[16];
        char ewf_meta[8192];
    } *slot;
    char resolved_mp[FM_PATH_MAX];
    struct fm_staged *ready = NULL;
    struct stat stbuf;
    int nopen = 0;
    int nready = 0;
    int i;
    int created_parent = 0;
    char msg[256];

    memset(&default_opt, 0, sizeof default_opt);
    default_opt.try_lvm = 1;
    default_opt.try_luks = 1;
    default_opt.try_bitlocker = 1;
    default_opt.try_raid = 1;
    default_opt.try_ldm = 1;
    if (!opt)
        opt = &default_opt;
    if (opt->nregions > 0 && opt->only_count > 0) {
        snprintf(err, errlen, "use -p/--part");
        return -1;
    }
    if (rep)
        memset(rep, 0, sizeof *rep);
    if (!sources || nsources < 1) {
        snprintf(err, errlen, "missing image");
        return -1;
    }
    if (nsources > FM_MAX_IMAGES) {
        snprintf(err, errlen, "at most %d images can be mounted together", FM_MAX_IMAGES);
        return -1;
    }
    if (!fm_is_root()) {
        snprintf(err, errlen, "mounting needs root");
        return -1;
    }
    if (resolve_mount_parent(mountpoint, opt->no_fuse, resolved_mp, sizeof resolved_mp, &created_parent, err, errlen) !=
        0)
        return -1;
    if (dangerous_mountpoint(resolved_mp) || strncmp(resolved_mp, fm_state_root(), strlen(fm_state_root())) == 0) {
        snprintf(err, errlen, "refusing to mount on %s", resolved_mp);
        return -1;
    }
    if (stat(resolved_mp, &stbuf) == 0) {
        if (!S_ISDIR(stbuf.st_mode)) {
            snprintf(err, errlen, "%s is not a directory", resolved_mp);
            return -1;
        }
        if (!default_media_parent(resolved_mp) && !mount_dir_usable(resolved_mp)) {
            snprintf(err, errlen, "%s is not empty", resolved_mp);
            return -1;
        }
    }
    slot = calloc((size_t)nsources, sizeof *slot);
    if (!slot) {
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    memset(&st, 0, sizeof st);
    if (make_id(st.id, sizeof st.id) != 0) {
        snprintf(err, errlen, "cannot create a session id");
        free(slot);
        return -1;
    }
    snprintf(st.dir, sizeof st.dir, "%s/%s", fm_state_root(), st.id);
    snprintf(st.mountpoint, sizeof st.mountpoint, "%s", resolved_mp);
    invoking_ids(&st.file_uid, &st.file_gid);
    st.file_mode = 0444;
    st.nimages = nsources;
    st.pub_bare = 0;
    st.created_mp = created_parent;
    if (fm_mkdir_p(st.dir, 0750) != 0) {
        snprintf(err, errlen, "cannot create %s", st.dir);
        fm_block_restore_rw();
        free(slot);
        return -1;
    }
    chown(st.dir, st.file_uid, st.file_gid);
    for (i = 0; i < nsources; i++) {
        fm_decoded dec;
        fm_probe_info probe;
        char resolved[FM_PATH_MAX];
        char format[16];
        char md5[33];
        int seen;
        if (fm_realpath(sources[i], resolved, sizeof resolved) != 0) {
            snprintf(msg, sizeof msg, "cannot resolve %s", sources[i]);
            add_item(rep, 0, "", "", 0, msg);
            if (opt->on_info)
                opt->on_info(msg, opt->info_ctx);
            continue;
        }
        if (stat(resolved, &stbuf) != 0 || (!S_ISREG(stbuf.st_mode) && !S_ISBLK(stbuf.st_mode))) {
            snprintf(msg, sizeof msg, "%s is not a readable disk image or block device", resolved);
            add_item(rep, 0, "", "", 0, msg);
            if (opt->on_info)
                opt->on_info(msg, opt->info_ctx);
            continue;
        }
        if (fm_detect_format(resolved, format, sizeof format, NULL, err, errlen) != 0) {
            snprintf(msg, sizeof msg, "%s cannot be identified: %s", resolved, err[0] ? err : "unknown format");
            add_item(rep, 0, "", "", 0, msg);
            if (opt->on_info)
                opt->on_info(msg, opt->info_ctx);
            continue;
        }
        if (S_ISBLK(stbuf.st_mode) && fm_block_force_ro(resolved, err, errlen) != 0) {
            add_item(rep, 0, "", "", 0, err[0] ? err : "block device could not be set read-only");
            if (opt->on_info)
                opt->on_info(err, opt->info_ctx);
            continue;
        }
        if (decode_open(resolved, st.dir, opt, &dec, err, errlen) != 0) {
            decode_release(&dec, 0);
            add_item(rep, 0, "", "", 0, err);
            if (opt->on_info)
                opt->on_info(err, opt->info_ctx);
            continue;
        }
        md5[0] = '\0';
        if (fm_image_ewf_md5(dec.img, md5) != 0 && fm_source_md5(resolved, md5, err, errlen) != 0) {
            decode_release(&dec, 0);
            snprintf(msg, sizeof msg, "%s has no usable source identifier", resolved);
            add_item(rep, 0, "", "", 0, msg);
            if (opt->on_info)
                opt->on_info(msg, opt->info_ctx);
            continue;
        }
        for (seen = 0; seen < nopen; seen++) {
            if (strcmp(slot[seen].md5, md5) == 0)
                break;
        }
        if (seen < nopen) {
            decode_release(&dec, 0);
            snprintf(msg, sizeof msg, "%s has the same MD5 as another image", resolved);
            add_item(rep, 0, "", "", 0, msg);
            if (opt->on_info)
                opt->on_info(msg, opt->info_ctx);
            continue;
        }
        memset(&probe, 0, sizeof probe);
        probe.size = fm_image_size(dec.img);
        snprintf(probe.source, sizeof probe.source, "%s", resolved);
        snprintf(probe.format, sizeof probe.format, "%s", dec.detected);
        if (dec.note[0])
            snprintf(probe.note, sizeof probe.note, "%s", dec.note);
        fm_part_scan_opt(fm_image_read_fn, dec.img, probe.size, &probe.table, opt->scan_step ? opt->scan_step : 512);
        fm_image_ewf_meta(dec.img, probe.ewf_meta, sizeof probe.ewf_meta);
        write_stem(&st, md5, resolved);
        if (nopen == 0) {
            snprintf(st.source, sizeof st.source, "%s", resolved);
            snprintf(st.format, sizeof st.format, "%s", dec.detected);
            snprintf(st.backend, sizeof st.backend, "%s", dec.backend);
            snprintf(st.open_format, sizeof st.open_format, "%s", dec.open_format);
            if (rep) {
                snprintf(rep->format, sizeof rep->format, "%s", probe.format);
                rep->size = probe.size;
            }
        }
        snprintf(slot[nopen].source, sizeof slot[0].source, "%s", resolved);
        snprintf(slot[nopen].md5, sizeof slot[0].md5, "%s", md5);
        snprintf(slot[nopen].backend, sizeof slot[0].backend, "%s", dec.backend);
        snprintf(slot[nopen].open_format, sizeof slot[0].open_format, "%s", dec.open_format);
        slot[nopen].table = probe.table;
        slot[nopen].size = probe.size;
        snprintf(slot[nopen].note, sizeof slot[0].note, "%s", dec.note);
        snprintf(slot[nopen].format, sizeof slot[0].format, "%s", probe.format);
        snprintf(slot[nopen].ewf_meta, sizeof slot[0].ewf_meta, "%s", probe.ewf_meta);
        if (dec.nbd_dev[0]) {
            snprintf(slot[nopen].nbd, sizeof slot[0].nbd, "%s", dec.nbd_dev);
            slot[nopen].nbd_pid = dec.nbd_pid;
        }
        decode_release(&dec, 1);
        if (!slot[nopen].nbd[0]) {
            char nbd_log[FM_PATH_MAX];
            pid_t pid = 0;
            snprintf(nbd_log, sizeof nbd_log, "%s/nbd-%d.log", st.dir, nopen);
            if (fm_nbd_serve(slot[nopen].backend, slot[nopen].open_format, nbd_log, slot[nopen].nbd,
                             sizeof slot[0].nbd, &pid, err, errlen) != 0) {
                add_item(rep, 0, slot[nopen].md5, "", 0, err);
                if (opt->on_info)
                    opt->on_info(err, opt->info_ctx);
                continue;
            }
            if (remember_nbd(&st, slot[nopen].nbd, pid) != 0) {
                fm_nbd_disconnect(slot[nopen].nbd);
                kill_pid(pid);
                snprintf(msg, sizeof msg, "too many disk devices");
                add_item(rep, 0, slot[nopen].md5, "", 0, msg);
                continue;
            }
        } else if (remember_nbd(&st, slot[nopen].nbd, slot[nopen].nbd_pid) != 0) {
            fm_nbd_disconnect(slot[nopen].nbd);
            kill_pid(slot[nopen].nbd_pid);
            snprintf(msg, sizeof msg, "too many disk devices");
            add_item(rep, 0, slot[nopen].md5, "", 0, msg);
            continue;
        }
        state_save(&st);
        nopen++;
    }
    if (nopen == 0) {
        snprintf(err, errlen, "no disk image or block device could be opened");
        teardown(&st, 1, 0, NULL, 0);
        free(slot);
        return -1;
    }
    st.nimages = nopen;
    st.pub_bare = 0;
    {
        char md5s[FM_MAX_IMAGES][33];
        char backs[FM_MAX_IMAGES][FM_PATH_MAX];
        char fmts[FM_MAX_IMAGES][16];
        for (i = 0; i < nopen; i++) {
            snprintf(md5s[i], sizeof md5s[0], "%s", slot[i].md5);
            snprintf(backs[i], sizeof backs[0], "%s", slot[i].backend);
            snprintf(fmts[i], sizeof fmts[0], "%s", slot[i].open_format);
        }
        write_raw_index(&st, md5s, backs, fmts, nopen);
    }
    if (stat(resolved_mp, &stbuf) != 0) {
        if (fm_mkdir_p(resolved_mp, 0755) != 0) {
            snprintf(err, errlen, "cannot create %s: %s", resolved_mp, strerror(errno));
            teardown(&st, 1, 0, NULL, 0);
            free(slot);
            return -1;
        }
        st.created_mp = 1;
        (void)chown(resolved_mp, st.file_uid, st.file_gid);
    } else if (created_parent) {
        st.created_mp = 1;
        (void)chown(resolved_mp, st.file_uid, st.file_gid);
    }
    if (prepare_fuse_view(&st, opt->no_fuse, err, errlen) != 0) {
        teardown(&st, 1, 0, NULL, 0);
        free(slot);
        return -1;
    }
    state_save(&st);
    if (!opt->no_fuse && start_fuse(&st, err, errlen) != 0) {
        teardown(&st, 1, 0, NULL, 0);
        free(slot);
        return -1;
    }
    snprintf(msg, sizeof msg, opt->no_fuse ? "images ready" : "raw images ready");
    if (opt->on_info)
        opt->on_info(msg, opt->info_ctx);
    ready = calloc(512, sizeof *ready);
    if (!ready) {
        snprintf(err, errlen, "out of memory");
        teardown(&st, 1, 0, NULL, 0);
        free(slot);
        return -1;
    }
    memset(&job, 0, sizeof job);
    job.st = &st;
    job.opt = opt;
    job.rep = rep;
    job.err = err;
    job.errlen = errlen;
    invoking_ids(&job.uid, &job.gid);
    for (i = 0; i < nopen; i++) {
        fm_probe_info probe;
        int p;
        memset(&probe, 0, sizeof probe);
        probe.size = slot[i].size;
        probe.table = slot[i].table;
        snprintf(probe.source, sizeof probe.source, "%s", slot[i].source);
        job.part_nbd = slot[i].nbd;
        job.image_index = i;
        snprintf(job.image_md5, sizeof job.image_md5, "%s", slot[i].md5);
        job.sector = probe.table.sector_size ? probe.table.sector_size : 512;
        release_image_raid(slot[i].nbd);
        for (p = 0; p < probe.table.nparts; p++) {
            fm_part *part = &probe.table.parts[p];
            if (part->data_off)
                snprintf(msg, sizeof msg, "assumed %s_p%d %s %s begins +%llu%s%s", slot[i].md5, part->number,
                         part->type_name[0] ? part->type_name : "unknown",
                         part->fs_guess[0] ? part->fs_guess : "unrecognized", (unsigned long long)part->data_off,
                         part->detail[0] ? "  " : "", part->detail);
            else
                snprintf(msg, sizeof msg, "assumed %s_p%d %s %s%s%s", slot[i].md5, part->number,
                         part->type_name[0] ? part->type_name : "unknown",
                         part->fs_guess[0] ? part->fs_guess : "unrecognized", part->detail[0] ? "  " : "",
                         part->detail);
            if (opt->on_info)
                opt->on_info(msg, opt->info_ctx);
        }
        stage_disk(&job, &probe, ready, &nready, ready ? 512 : 0);
    }
    job.part_nbd = NULL;
    finish_staged(&job, ready, nready);
    free(ready);
    if (!opt->try_raid)
        release_session_raid(&st);
    state_save(&st);
    for (i = 0; i < nopen; i++) {
        fm_probe_info one;
        memset(&one, 0, sizeof one);
        one.size = slot[i].size;
        one.table = slot[i].table;
        snprintf(one.source, sizeof one.source, "%s", slot[i].source);
        snprintf(one.format, sizeof one.format, "%s", slot[i].format);
        snprintf(one.note, sizeof one.note, "%s", slot[i].note);
        if (nopen > 1) {
            char extra[64];
            snprintf(extra, sizeof extra, "%d EWF images, assembled together", nopen);
            if (one.note[0] && strlen(one.note) + strlen(extra) + 3 < sizeof one.note)
                snprintf(one.note + strlen(one.note), sizeof one.note - strlen(one.note), "; %s", extra);
            else if (!one.note[0])
                snprintf(one.note, sizeof one.note, "%s", extra);
        }
        snprintf(one.ewf_meta, sizeof one.ewf_meta, "%s", slot[i].ewf_meta);
        if (write_mount_info(&st, &one, slot[i].md5, opt, rep, err, errlen) != 0) {
            add_item(rep, 0, "info", "", 0, err[0] ? err : "cannot publish info files");
            if (opt->on_info)
                opt->on_info(err, opt->info_ctx);
            err[0] = '\0';
        }
    }
    if (expose_public(&st, opt, rep, err, errlen) != 0) {
        teardown(&st, 1, 0, NULL, 0);
        wipe_secrets(&job);
        free(slot);
        return -1;
    }
    wipe_secrets(&job);
    free(slot);
    return 0;
}

int fm_umount(const char *mountpoint, int lazy, char *err, size_t errlen)
{
    fm_state st;
    if (find_state(mountpoint, &st) != 0) {
        snprintf(err, errlen, "no fallbackmounter session for %s", mountpoint);
        return -1;
    }
    return teardown(&st, lazy, 1, err, errlen);
}

int fm_sessions(fm_session_info *out, int max)
{
    DIR *d;
    struct dirent *de;
    int n = 0;
    const char *root = fm_state_root();

    d = opendir(root);
    if (!d)
        return 0;
    while ((de = readdir(d)) != NULL && n < max) {
        char path[FM_PATH_MAX];
        fm_state st;
        if (de->d_name[0] == '.')
            continue;
        snprintf(path, sizeof path, "%s/%s/state", root, de->d_name);
        if (state_load_file(path, &st) != 0)
            continue;
        snprintf(out[n].id, sizeof out[n].id, "%s", st.id);
        snprintf(out[n].source, sizeof out[n].source, "%s", st.source);
        if (st.npubs > 0)
            snprintf(out[n].mountpoint, sizeof out[n].mountpoint, "%s", st.pubs[0]);
        else
            snprintf(out[n].mountpoint, sizeof out[n].mountpoint, "%s", st.mountpoint);
        snprintf(out[n].format, sizeof out[n].format, "%s", st.format);
        n++;
    }
    closedir(d);
    return n;
}

int fm_doctor(void)
{
    static const char *cmds[] = {NULL};
    static const char *readers[] = {"ext2", "ext3", "ext4", "ntfs", "apfs", "vfat", "exfat",
                                    "iso9660", "xfs", "f2fs", "jfs", "squashfs", "minix",
                                    "btrfs", "zfs", "hfs", "hfsplus", "hfsx", "udf", "ufs", "reiserfs", "nilfs2",
                                    "bitlocker", NULL};
    int i;

    char pronom[FM_PATH_MAX];

    printf("fallbackmounter %s\n", FM_VERSION);
    printf("privileges: %s\n", fm_is_root() ? "root" : "user (mount, export, and unmount need root)");
    printf("/dev/fuse: %s\n", access("/dev/fuse", R_OK | W_OK) == 0 ? "usable" : "not usable");
    printf("/sys/block/nbd0: %s\n", access("/sys/block/nbd0/size", F_OK) == 0 ? "present" : "missing");
    printf("device-mapper: %s\n", access("/dev/mapper/control", F_OK) == 0 ? "usable" : "created when mounting");
    if (fm_find_pronom(pronom, sizeof pronom) == 0)
        printf("pronom signatures: %s\n", pronom);
    else
        printf("pronom signatures: missing\n");
    (void)cmds;
    printf("in-tree filesystem readers:\n");
    for (i = 0; readers[i]; i++)
        printf("  %-14s %s\n", readers[i],
               strcmp(readers[i], "bitlocker") == 0 ? "yes" : (fm_volfs_supports(readers[i]) ? "yes" : "no"));
    return 0;
}
