#include "fm.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

static int g_argc;
static char **g_argv;

static int require_source(const char *path);

static int parse_int_text(const char *text, int *out)
{
    char *end = NULL;
    long n;
    if (!text || !text[0] || !out)
        return -1;
    n = strtol(text, &end, 10);
    if (!end || *end || n < INT_MIN || n > INT_MAX)
        return -1;
    *out = (int)n;
    return 0;
}

static int need_root(void)
{
    if (fm_is_root())
        return 0;
    return fm_ensure_root(g_argc, g_argv);
}

static void usage(FILE *fp)
{
    fprintf(fp,
            " _____     _ _ _           _   _____             _\n"
            "|   __|___| | | |_ ___ ___| |_|     |___ _ _ ___| |_ ___ ___\n"
            "|   __| .'| | | . | .'|  _| '_| | | | . | | |   |  _| -_|  _|\n"
            "|__|  |__,|_|_|___|__,|___|_,_|_|_|_|___|___|_|_|_| |___|_|\n"
            "Version %s\n"
            "Read-only mount and export of disk images and live disks.\n"
            "\n"
            "Usage:\n"
            "  fallbackmounter                         interactive session\n"
            "  fallbackmounter mount [options] IMAGE [DIR]\n"
            "  fallbackmounter mount -m|--multi [options] IMAGE IMAGE... [DIR]\n"
            "  fallbackmounter export [options] IMAGE... TARGETDIR\n"
            "  fallbackmounter umount [--lazy] DIR|IMAGE\n"
            "  fallbackmounter probe [-j|--json] [--passphrase TEXT] [--pass-list FILE] IMAGE...\n"
            "  fallbackmounter sessions | doctor | --self-test | -h | -V\n"
            "\n"
            "Mount:\n"
            "  /run/media/<name>p1 ...          or DIR/<name>p1 ...\n"
            "  <name>.raw, <name>_info.txt, <name>_info.json\n"
            "  <name>p1s1  shadow copy    <name>md0  RAID\n"
            "  <name>ldm0  LDM            <name>p1v1 extra volume    <name>o1  offset\n"
            "  <name>p1-lv LVM logical volume\n"
            "  name is the file name; an EWF suffix such as .E01 is removed\n"
            "  DIR is the last argument when it is an empty directory\n"
            "  Default: rebuild LVM, RAID, and LDM, decrypt LUKS and BitLocker,\n"
            "  then mount every mountable partition. A BitLocker clear key opens\n"
            "  without a password. -p mounts only the named volumes.\n"
            "\n"
            "Options:\n"
            "  -m, --multi              one session; RAID, LVM, and LDM span every image\n"
            "  -p, --part PART,TYPE     PART: p1, i1p1, 2048, 0x800, b20, 1M:32M\n"
            "                           TYPE: auto, ntfs, vfat, fat32, or another reader\n"
            "  --key-file FILE          LUKS key file or BitLocker startup key\n"
            "  --passphrase TEXT        LUKS, BitLocker, or encrypted archive\n"
            "  --pass-list FILE         one password per line\n"
            "  --scan-step BYTES        lost-volume scan step (default 512)\n"
            "  --raid-level N           0, 1, 4, 5, 6, or 10\n"
            "  --raid-order LIST        for example p1,p2,missing,p3\n"
            "  --chunk BYTES            RAID chunk size\n"
            "  --parity-layout NAME     left-asymmetric, right-asymmetric,\n"
            "                           left-symmetric, or right-symmetric\n"
            "  --missing-member N       absent RAID slot, counted from 0\n"
            "  --apfs-volume NAME       open this APFS volume\n"
            "  --btrfs-subvol NAME      open this btrfs subvolume\n"
            "  --zfs-dataset NAME       open this ZFS dataset\n"
            "\n"
            "Export:\n"
            "  TARGETDIR/<image>/<partition>/...  original tree, metadata fitted to the target\n"
            "  TARGETDIR/<md5>_info.txt, <md5>_info.json\n"
            "  -c, --csv FILE           write paths, metadata, and hashes as CSV\n"
            "  -s, --sqlite FILE        write paths, metadata, and hashes as SQLite\n"
            "  Carved files are listed in those files with type carved\n"
            "  Carving is on by default: <image>/carved, <image>/<partition>.carved\n"
            "  --maxhashsize SIZE       hash files up to SIZE (default 1 GiB)\n"
            "  -d, --depth N            dig into archives and image files (default 0)\n"
            "  -j, --jobs N             worker threads (default 0 = CPU cores)\n"
            "  --no-carving             copy files only\n"
            "  --carving-only           carve only\n"
            "  --signatures FILE        PRONOM signature file\n"
            "\n"
            "Sources: EWF, raw, split, virtual disk, archive, live block device.\n"
            "The source is opened read-only. Mount, export, and umount need root.\n"
            "Runtime needs the Linux kernel: FUSE, NBD, device-mapper, and bind mounts.\n",
            FM_VERSION);
}

static pthread_mutex_t cli_mu = PTHREAD_MUTEX_INITIALIZER;

typedef struct {
    struct timespec start;
    struct timespec drawn;
    int shown;
    int spin;
} cli_view;

static cli_view g_view;

static void cli_reset_view(void)
{
    pthread_mutex_lock(&cli_mu);
    memset(&g_view, 0, sizeof g_view);
    clock_gettime(CLOCK_MONOTONIC, &g_view.start);
    pthread_mutex_unlock(&cli_mu);
}

static void cli_end_progress_locked(void)
{
    if (!g_view.shown)
        return;
    fputs("\r\033[K", stdout);
    fflush(stdout);
    g_view.shown = 0;
}

static int cli_problem(const char *line)
{
    if (!line)
        return 0;
    if (strncmp(line, "cannot ", 7) == 0 || strncmp(line, "skipped ", 8) == 0)
        return 1;
    if (strstr(line, "failed") || strstr(line, "error"))
        return 1;
    return 0;
}

static void cli_info(const char *line, void *ctx)
{
    (void)ctx;
    if (!line || !line[0])
        return;
    pthread_mutex_lock(&cli_mu);
    cli_end_progress_locked();
    if (cli_problem(line)) {
        fprintf(stderr, "%s\n", line);
        fflush(stderr);
    } else {
        printf("  %s\n", line);
        fflush(stdout);
    }
    pthread_mutex_unlock(&cli_mu);
}

static int cli_secret(const char *prompt, char *buf, size_t len, void *ctx)
{
    struct termios old;
    struct termios now;
    int have_term = 0;
    size_t n = 0;
    (void)ctx;

    if (!isatty(STDIN_FILENO))
        return 1;
    pthread_mutex_lock(&cli_mu);
    cli_end_progress_locked();
    pthread_mutex_unlock(&cli_mu);
    fprintf(stderr, "%s: ", prompt);
    fflush(stderr);
    if (tcgetattr(STDIN_FILENO, &old) == 0) {
        now = old;
        now.c_lflag &= ~(ECHO);
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &now);
        have_term = 1;
    }
    if (!fgets(buf, (int)len, stdin))
        buf[0] = '\0';
    if (have_term)
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &old);
    fputc('\n', stderr);
    buf[strcspn(buf, "\r\n")] = '\0';
    n = strlen(buf);
    return n ? 0 : 1;
}

#define FM_PASS_MAX 256
#define FM_PASS_LEN 512

static int add_password(char *store, const char **passes, int *npasses, const char *text);
static int load_passlist(const char *path, char *store, const char **passes, int *npasses);
static int take_pass_opt(int argc, char **argv, int *index, char *store, const char **passes, int *npasses);
static void wipe_passwords(char *store);

static int cmd_probe(int argc, char **argv)
{
    fm_probe_info probe;
    fm_mount_opts opt;
    const char *sources[8];
    int nsources = 0;
    char *pass_store = NULL;
    const char *passes[FM_PASS_MAX];
    int npasses = 0;
    char err[FM_ERR_MAX];
    int json = 0;
    int i;

    pass_store = calloc((size_t)FM_PASS_MAX, FM_PASS_LEN);
    if (!pass_store) {
        fprintf(stderr, "out of memory\n");
        return 2;
    }
    memset(&opt, 0, sizeof opt);
    opt.ask_secret = cli_secret;
    for (i = 0; i < argc; i++) {
        int taken = take_pass_opt(argc, argv, &i, pass_store, passes, &npasses);
        if (taken < 0) {
            wipe_passwords(pass_store);
            return 2;
        }
        if (taken == 0)
            continue;
        if (strcmp(argv[i], "-j") == 0 || strcmp(argv[i], "--json") == 0) {
            json = 1;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "unknown option %s\n", argv[i]);
            wipe_passwords(pass_store);
            return 2;
        } else if (nsources < 8) {
            sources[nsources++] = argv[i];
        } else {
            fprintf(stderr, "at most 8 images can be given\n");
            wipe_passwords(pass_store);
            return 2;
        }
    }
    if (nsources == 0) {
        wipe_passwords(pass_store);
        usage(stderr);
        return 2;
    }
    for (i = 0; i < nsources; i++) {
        if (access(sources[i], R_OK) != 0 && (errno == EACCES || errno == EPERM) && need_root() != 0) {
            wipe_passwords(pass_store);
            return 1;
        }
    }
    for (i = 0; i < nsources; i++) {
        if (require_source(sources[i]) != 0) {
            wipe_passwords(pass_store);
            return 2;
        }
    }
    opt.passphrases = npasses ? passes : NULL;
    opt.npassphrases = npasses;
    for (i = 0; i < nsources; i++) {
        err[0] = '\0';
        if (fm_probe(sources[i], &opt, &probe, err, sizeof err) != 0) {
            fprintf(stderr, "probe: %s\n", err[0] ? err : "failed");
            if (probe.format[0])
                fprintf(stderr, "format: %s\n", probe.format);
            wipe_passwords(pass_store);
            return 1;
        }
        if (i > 0 && !json)
            fputc('\n', stdout);
        if (json)
            fm_write_info_json(stdout, &probe, NULL, NULL, NULL);
        else
            fm_print_probe(&probe, stdout);
    }
    wipe_passwords(pass_store);
    return 0;
}

static int cmd_sessions(void)
{
    fm_session_info info[64];
    int n;
    if (!fm_is_root() && access("/run/fallbackmounter", R_OK | X_OK) != 0 && need_root() != 0)
        return 1;
    n = fm_sessions(info, 64);
    int i;
    if (n == 0) {
        printf("no active sessions\n");
        return 0;
    }
    for (i = 0; i < n; i++)
        printf("%s  %s  %s  %s\n", info[i].id, info[i].format, info[i].mountpoint, info[i].source);
    return 0;
}

static int add_password(char *store, const char **passes, int *npasses, const char *text)
{
    size_t n;

    if (!text || !text[0])
        return 0;
    n = strlen(text);
    if (n >= FM_PASS_LEN) {
        fprintf(stderr, "a password is longer than %d bytes\n", FM_PASS_LEN - 1);
        return -1;
    }
    if (*npasses >= FM_PASS_MAX) {
        fprintf(stderr, "at most %d passwords can be tried\n", FM_PASS_MAX);
        return -1;
    }
    memcpy(store + (size_t)(*npasses) * FM_PASS_LEN, text, n + 1);
    passes[*npasses] = store + (size_t)(*npasses) * FM_PASS_LEN;
    (*npasses)++;
    return 0;
}

static int load_passlist(const char *path, char *store, const char **passes, int *npasses)
{
    FILE *fp;
    char *line = NULL;
    size_t cap = 0;
    long lineno = 0;
    int rc = 0;

    fp = fopen(path, "r");
    if (!fp) {
        fprintf(stderr, "cannot read password list %s\n", path);
        return -1;
    }
    for (;;) {
        ssize_t got = getline(&line, &cap, fp);
        size_t len;
        if (got < 0)
            break;
        lineno++;
        len = (size_t)got;
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r'))
            line[--len] = '\0';
        if (lineno == 1 && len >= 3 && (unsigned char)line[0] == 0xEF && (unsigned char)line[1] == 0xBB &&
            (unsigned char)line[2] == 0xBF) {
            memmove(line, line + 3, len - 2);
            len -= 3;
        }
        if (len == 0)
            continue;
        if (len >= FM_PASS_LEN) {
            fprintf(stderr, "password list %s: line %ld is longer than %d bytes\n", path, lineno, FM_PASS_LEN - 1);
            rc = -1;
            break;
        }
        if (*npasses >= FM_PASS_MAX) {
            fprintf(stderr, "password list %s: more than %d passwords\n", path, FM_PASS_MAX);
            rc = -1;
            break;
        }
        if (add_password(store, passes, npasses, line) != 0) {
            rc = -1;
            break;
        }
    }
    if (rc == 0 && ferror(fp)) {
        fprintf(stderr, "cannot read password list %s\n", path);
        rc = -1;
    }
    if (line && cap > 0)
        explicit_bzero(line, cap);
    free(line);
    fclose(fp);
    return rc;
}

static int take_pass_opt(int argc, char **argv, int *index, char *store, const char **passes, int *npasses)
{
    const char *arg = argv[*index];
    const char *value = NULL;

    if (strcmp(arg, "--passphrase") == 0) {
        if (*index + 1 >= argc) {
            fprintf(stderr, "--passphrase needs a password\n");
            return -1;
        }
        return add_password(store, passes, npasses, argv[++*index]) == 0 ? 0 : -1;
    }
    if (strncmp(arg, "--passphrase=", 13) == 0) {
        if (!arg[13]) {
            fprintf(stderr, "--passphrase needs a password\n");
            return -1;
        }
        return add_password(store, passes, npasses, arg + 13) == 0 ? 0 : -1;
    }
    if (strcmp(arg, "--pass-list") != 0 && strcmp(arg, "--passlist") != 0 && strncmp(arg, "--pass-list=", 12) != 0)
        return 1;
    value = strncmp(arg, "--pass-list=", 12) == 0 ? arg + 12 : NULL;
    if (!value) {
        if (*index + 1 >= argc) {
            fprintf(stderr, "--pass-list needs a file\n");
            return -1;
        }
        value = argv[++*index];
    }
    return load_passlist(value, store, passes, npasses) == 0 ? 0 : -1;
}

static void wipe_passwords(char *store)
{
    if (!store)
        return;
    explicit_bzero(store, (size_t)FM_PASS_MAX * FM_PASS_LEN);
    free(store);
}

static int add_key_file(const char **keys, int *nkeys, const char *path)
{
    int i;
    if (!path || !path[0]) {
        fprintf(stderr, "--key-file needs a file\n");
        return -1;
    }
    if (access(path, R_OK) != 0) {
        fprintf(stderr, "cannot read key file %s\n", path);
        return -1;
    }
    if (*nkeys >= FM_PASS_MAX) {
        fprintf(stderr, "at most %d key files can be tried\n", FM_PASS_MAX);
        return -1;
    }
    for (i = 0; i < *nkeys; i++) {
        if (strcmp(keys[i], path) == 0)
            return 0;
    }
    keys[(*nkeys)++] = path;
    return 0;
}

static int parse_job(int argc, char **argv, fm_mount_opts *opt, fm_region *regions, int *nregions, int *parts,
                     int *nparts, char *pass_store, const char **passes, int *npasses, const char **key_files,
                     int *nkey_files, const char **pos, int *npos, int poscap, const char **signatures, int hash_opt,
                     int min_pos)
{
    int i;

    *npos = 0;
    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--key-file") == 0 || strncmp(argv[i], "--key-file=", 11) == 0) {
            const char *value = strncmp(argv[i], "--key-file=", 11) == 0 ? argv[i] + 11 : NULL;
            if (!value) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "--key-file needs a file\n");
                    return 2;
                }
                value = argv[++i];
            }
            if (add_key_file(key_files, nkey_files, value) != 0)
                return 2;
        } else if (strncmp(argv[i], "--pass", 6) == 0) {
            int taken = take_pass_opt(argc, argv, &i, pass_store, passes, npasses);
            if (taken < 0)
                return 2;
            if (taken > 0) {
                fprintf(stderr, "unknown option %s\n", argv[i]);
                return 2;
            }
        } else if (hash_opt && (strcmp(argv[i], "-d") == 0 || strcmp(argv[i], "--depth") == 0 ||
                                strncmp(argv[i], "--depth=", 8) == 0 ||
                                (strncmp(argv[i], "-d", 2) == 0 && argv[i][2] >= '0' && argv[i][2] <= '9'))) {
            const char *value = NULL;
            char *end = NULL;
            long n;
            if (strncmp(argv[i], "--depth=", 8) == 0)
                value = argv[i] + 8;
            else if (strncmp(argv[i], "-d", 2) == 0 && argv[i][2])
                value = argv[i] + 2;
            if (!value) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "--depth needs a number\n");
                    return 2;
                }
                value = argv[++i];
            }
            n = strtol(value, &end, 10);
            if (!value[0] || !end || *end || n < 0 || n > 1000000) {
                fprintf(stderr, "cannot parse depth %s\n", value);
                return 2;
            }
            opt->nest_depth = (int)n;
            opt->nest_depth_set = 1;
        } else if (hash_opt && (strcmp(argv[i], "-j") == 0 || strcmp(argv[i], "--jobs") == 0 ||
                                strncmp(argv[i], "--jobs=", 7) == 0 ||
                                (strncmp(argv[i], "-j", 2) == 0 && argv[i][2] >= '0' && argv[i][2] <= '9'))) {
            const char *value = NULL;
            char *end = NULL;
            long n;
            if (strncmp(argv[i], "--jobs=", 7) == 0)
                value = argv[i] + 7;
            else if (strncmp(argv[i], "-j", 2) == 0 && argv[i][2])
                value = argv[i] + 2;
            if (!value) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "--jobs needs a number\n");
                    return 2;
                }
                value = argv[++i];
            }
            n = strtol(value, &end, 10);
            if (!value[0] || !end || *end || n < 0 || n > 1024) {
                fprintf(stderr, "cannot parse thread count %s\n", value);
                return 2;
            }
            opt->jobs = (int)n;
            opt->jobs_set = 1;
        } else if (hash_opt && (strcmp(argv[i], "-c") == 0 || strcmp(argv[i], "--csv") == 0 ||
                                strncmp(argv[i], "--csv=", 6) == 0)) {
            const char *value = strncmp(argv[i], "--csv=", 6) == 0 ? argv[i] + 6 : NULL;
            if (!value) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "--csv needs a file\n");
                    return 2;
                }
                value = argv[++i];
            }
            if (!value[0]) {
                fprintf(stderr, "--csv needs a file\n");
                return 2;
            }
            opt->csv_path = value;
        } else if (hash_opt && (strcmp(argv[i], "-s") == 0 || strcmp(argv[i], "--sqlite") == 0 ||
                                strncmp(argv[i], "--sqlite=", 9) == 0)) {
            const char *value = strncmp(argv[i], "--sqlite=", 9) == 0 ? argv[i] + 9 : NULL;
            if (!value) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "--sqlite needs a file\n");
                    return 2;
                }
                value = argv[++i];
            }
            if (!value[0]) {
                fprintf(stderr, "--sqlite needs a file\n");
                return 2;
            }
            opt->sqlite_path = value;
        } else if (hash_opt && strcmp(argv[i], "--no-carving") == 0) {
            opt->no_carving = 1;
        } else if (hash_opt && strcmp(argv[i], "--carving-only") == 0) {
            opt->carving_only = 1;
        } else if (hash_opt && (strcmp(argv[i], "--maxhashsize") == 0 || strncmp(argv[i], "--maxhashsize=", 14) == 0)) {
            const char *value = strncmp(argv[i], "--maxhashsize=", 14) == 0 ? argv[i] + 14 : NULL;
            uint64_t limit = 0;
            if (!value) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "--maxhashsize needs a size\n");
                    return 2;
                }
                value = argv[++i];
            }
            if (fm_parse_hash_size(value, &limit) != 0) {
                fprintf(stderr, "cannot parse hash size %s\n", value);
                return 2;
            }
            opt->max_hash = limit;
            opt->max_hash_set = 1;
        } else if (signatures && (strcmp(argv[i], "--signatures") == 0 || strncmp(argv[i], "--signatures=", 13) == 0)) {
            const char *value = strncmp(argv[i], "--signatures=", 13) == 0 ? argv[i] + 13 : NULL;
            if (!value) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "--signatures needs a file\n");
                    return 2;
                }
                value = argv[++i];
            }
            *signatures = value;
        } else if (strcmp(argv[i], "--scan-lost") == 0) {
            opt->scan_lost = 1;
        } else if (strcmp(argv[i], "--scan-step") == 0 || strncmp(argv[i], "--scan-step=", 12) == 0) {
            const char *value = strncmp(argv[i], "--scan-step=", 12) == 0 ? argv[i] + 12 : NULL;
            uint64_t step = 0;
            if (!value) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "--scan-step needs a byte count\n");
                    return 2;
                }
                value = argv[++i];
            }
            if (fm_parse_hash_size(value, &step) != 0 || step < 512) {
                fprintf(stderr, "cannot parse scan step %s\n", value);
                return 2;
            }
            opt->scan_step = step;
            opt->scan_lost = 1;
        } else if (strcmp(argv[i], "--raid-level") == 0 || strncmp(argv[i], "--raid-level=", 13) == 0) {
            const char *value = strncmp(argv[i], "--raid-level=", 13) == 0 ? argv[i] + 13 : NULL;
            int level;
            if (!value) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "--raid-level needs a number\n");
                    return 2;
                }
                value = argv[++i];
            }
            if (strncmp(value, "raid", 4) == 0)
                value += 4;
            if (parse_int_text(value, &level) != 0 ||
                (level != 0 && level != 1 && level != 4 && level != 5 && level != 6 && level != 10)) {
                fprintf(stderr, "RAID level %s is not supported\n", value);
                return 2;
            }
            opt->raid_level = level;
            opt->raid_level_set = 1;
        } else if (strcmp(argv[i], "--raid-order") == 0 || strncmp(argv[i], "--raid-order=", 13) == 0) {
            const char *value = strncmp(argv[i], "--raid-order=", 13) == 0 ? argv[i] + 13 : NULL;
            if (!value) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "--raid-order needs a member list\n");
                    return 2;
                }
                value = argv[++i];
            }
            opt->raid_order = value;
        } else if (strcmp(argv[i], "--chunk") == 0 || strncmp(argv[i], "--chunk=", 8) == 0) {
            const char *value = strncmp(argv[i], "--chunk=", 8) == 0 ? argv[i] + 8 : NULL;
            uint64_t chunk = 0;
            if (!value) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "--chunk needs a size\n");
                    return 2;
                }
                value = argv[++i];
            }
            if (fm_parse_hash_size(value, &chunk) != 0 || chunk < 512 || chunk > 16ull * 1024 * 1024) {
                fprintf(stderr, "cannot parse RAID chunk %s\n", value);
                return 2;
            }
            opt->raid_chunk = (uint32_t)chunk;
            opt->raid_chunk_set = 1;
        } else if (strcmp(argv[i], "--parity-layout") == 0 || strncmp(argv[i], "--parity-layout=", 16) == 0) {
            const char *value = strncmp(argv[i], "--parity-layout=", 16) == 0 ? argv[i] + 16 : NULL;
            if (!value) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "--parity-layout needs a name\n");
                    return 2;
                }
                value = argv[++i];
            }
            if (strcmp(value, "left-asymmetric") == 0 || strcmp(value, "la") == 0)
                opt->raid_layout = 0;
            else if (strcmp(value, "right-asymmetric") == 0 || strcmp(value, "ra") == 0)
                opt->raid_layout = 1;
            else if (strcmp(value, "left-symmetric") == 0 || strcmp(value, "ls") == 0)
                opt->raid_layout = 2;
            else if (strcmp(value, "right-symmetric") == 0 || strcmp(value, "rs") == 0)
                opt->raid_layout = 3;
            else {
                fprintf(stderr, "parity layout %s is not supported\n", value);
                return 2;
            }
            opt->raid_layout_set = 1;
        } else if (strcmp(argv[i], "--missing-member") == 0 || strncmp(argv[i], "--missing-member=", 17) == 0) {
            const char *value = strncmp(argv[i], "--missing-member=", 17) == 0 ? argv[i] + 17 : NULL;
            if (!value) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "--missing-member needs a slot number\n");
                    return 2;
                }
                value = argv[++i];
            }
            if (parse_int_text(value, &opt->raid_missing) != 0 || opt->raid_missing < 0 ||
                opt->raid_missing >= 32) {
                fprintf(stderr, "missing member %s is not a usable slot\n", value);
                return 2;
            }
            opt->raid_missing_set = 1;
        } else if (strcmp(argv[i], "--apfs-volume") == 0 || strncmp(argv[i], "--apfs-volume=", 14) == 0) {
            const char *value = strncmp(argv[i], "--apfs-volume=", 14) == 0 ? argv[i] + 14 : NULL;
            if (!value) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "--apfs-volume needs a name or index\n");
                    return 2;
                }
                value = argv[++i];
            }
            opt->apfs_volume = value;
        } else if (strcmp(argv[i], "--btrfs-subvol") == 0 || strncmp(argv[i], "--btrfs-subvol=", 15) == 0) {
            const char *value = strncmp(argv[i], "--btrfs-subvol=", 15) == 0 ? argv[i] + 15 : NULL;
            if (!value) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "--btrfs-subvol needs a name or id\n");
                    return 2;
                }
                value = argv[++i];
            }
            opt->btrfs_subvol = value;
        } else if (strcmp(argv[i], "--zfs-dataset") == 0 || strncmp(argv[i], "--zfs-dataset=", 14) == 0) {
            const char *value = strncmp(argv[i], "--zfs-dataset=", 14) == 0 ? argv[i] + 14 : NULL;
            if (!value) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "--zfs-dataset needs a dataset name\n");
                    return 2;
                }
                value = argv[++i];
            }
            opt->zfs_dataset = value;
        } else if (strcmp(argv[i], "-p") == 0 || strncmp(argv[i], "-p=", 3) == 0 ||
                   strcmp(argv[i], "--part") == 0 || strncmp(argv[i], "--part=", 7) == 0) {
            const char *value = NULL;
            uint64_t off = 0;
            uint64_t len = 0;
            int partno = 0;
            int imageno = 0;
            if (strncmp(argv[i], "-p=", 3) == 0)
                value = argv[i] + 3;
            else if (strncmp(argv[i], "--part=", 7) == 0)
                value = argv[i] + 7;
            if (!value) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "%s needs PART,TYPE\n", argv[i]);
                    return 2;
                }
                value = argv[++i];
            }
            memset(&regions[*nregions], 0, sizeof regions[0]);
            if (*nregions >= FM_PART_MAX ||
                fm_parse_part(value, &off, &len, &partno, &imageno, regions[*nregions].type,
                              sizeof regions[0].type) != 0) {
                fprintf(stderr, "cannot parse -p/--part %s\n", value);
                return 2;
            }
            if (strcasecmp(regions[*nregions].type, "auto") == 0)
                regions[*nregions].type[0] = '\0';
            regions[*nregions].offset = off;
            regions[*nregions].length = len;
            regions[*nregions].partno = partno;
            regions[*nregions].imageno = imageno;
            (*nregions)++;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "unknown option %s\n", argv[i]);
            return 2;
        } else if (*npos < poscap) {
            pos[(*npos)++] = argv[i];
        } else {
            fprintf(stderr, "at most %d images can be given\n", poscap - 1);
            return 2;
        }
    }
    if (*npos < min_pos) {
        usage(stderr);
        return 2;
    }
    opt->key_files = *nkey_files ? key_files : NULL;
    opt->nkey_files = *nkey_files;
    opt->passphrases = *npasses ? passes : NULL;
    opt->npassphrases = *npasses;
    opt->force_type = NULL;
    opt->regions = *nregions ? regions : NULL;
    opt->nregions = *nregions;
    opt->only_parts = *nparts ? parts : NULL;
    opt->only_count = *nparts;
    opt->ask_secret = cli_secret;
    opt->on_info = cli_info;
    return 0;
}

static int require_source(const char *path)
{
    char format[16];
    char err[FM_ERR_MAX];
    struct stat st;
    if (!path || stat(path, &st) != 0 || (!S_ISREG(st.st_mode) && !S_ISBLK(st.st_mode))) {
        fprintf(stderr, "%s is not a readable disk image or block device\n", path ? path : "");
        return -1;
    }
    if (fm_detect_format(path, format, sizeof format, NULL, err, sizeof err) != 0) {
        fprintf(stderr, "%s cannot be identified: %s\n", path, err[0] ? err : "unknown format");
        return -1;
    }
    if (S_ISBLK(st.st_mode) && fm_is_root() && fm_block_force_ro(path, err, sizeof err) != 0) {
        fprintf(stderr, "%s\n", err[0] ? err : "block device could not be set read-only");
        return -1;
    }
    return 0;
}

static int path_is_source(const char *path)
{
    char format[16];
    char err[FM_ERR_MAX];
    struct stat st;
    if (!path || stat(path, &st) != 0 || (!S_ISREG(st.st_mode) && !S_ISBLK(st.st_mode)))
        return 0;
    return fm_detect_format(path, format, sizeof format, NULL, err, sizeof err) == 0;
}

static int path_is_dir(const char *path)
{
    struct stat st;
    return path && stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

static int dir_is_empty(const char *path)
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

static int cmd_mount(int argc, char **argv)
{
    fm_mount_opts opt;
    fm_mount_report rep;
    fm_region regions[FM_PART_MAX];
    int parts[FM_PART_MAX];
    int nparts = 0;
    int nregions = 0;
    char *pass_store = NULL;
    const char *passes[FM_PASS_MAX];
    int npasses = 0;
    const char *key_files[FM_PASS_MAX];
    int nkey_files = 0;
    const char *pos[9];
    int npos = 0;
    char err[FM_ERR_MAX];
    char **args = NULL;
    int nargs = 0;
    int multi = 0;
    int status;
    int i;

    if (need_root() != 0)
        return 1;
    args = calloc((size_t)argc, sizeof *args);
    if (!args) {
        fprintf(stderr, "out of memory\n");
        return 2;
    }
    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "-m") == 0 || strcmp(argv[i], "--multi") == 0) {
            multi = 1;
            continue;
        }
        args[nargs++] = argv[i];
    }
    pass_store = calloc((size_t)FM_PASS_MAX, FM_PASS_LEN);
    if (!pass_store) {
        fprintf(stderr, "out of memory\n");
        free(args);
        return 2;
    }
    memset(&opt, 0, sizeof opt);
    opt.try_lvm = 1;
    opt.try_luks = 1;
    opt.try_bitlocker = 1;
    opt.try_raid = 1;
    opt.try_ldm = 1;
    status = parse_job(nargs, args, &opt, regions, &nregions, parts, &nparts, pass_store, passes, &npasses, key_files,
                       &nkey_files, pos, &npos, 9, NULL, 0, 1);
    free(args);
    if (status != 0) {
        wipe_passwords(pass_store);
        return status;
    }
    {
        int nimg = npos;
        const char *dir = NULL;
        if (npos >= 1 && !path_is_source(pos[npos - 1])) {
            dir = pos[npos - 1];
            nimg = npos - 1;
            if (path_is_dir(dir) && !dir_is_empty(dir)) {
                fprintf(stderr, "%s is not empty\n", dir);
                wipe_passwords(pass_store);
                return 2;
            }
            if (!path_is_dir(dir) && access(dir, F_OK) == 0) {
                fprintf(stderr, "%s is not an empty directory\n", dir);
                wipe_passwords(pass_store);
                return 2;
            }
        }
        if (nimg < 1) {
            wipe_passwords(pass_store);
            usage(stderr);
            return 2;
        }
        if (multi && nimg < 2) {
            fprintf(stderr, "-m/--multi needs at least two images\n");
            wipe_passwords(pass_store);
            return 2;
        }
        if (!multi && nimg > 1) {
            fprintf(stderr, "use -m/--multi to mount several images\n");
            wipe_passwords(pass_store);
            return 2;
        }
        for (i = 0; i < nimg; i++) {
            if (require_source(pos[i]) != 0) {
                wipe_passwords(pass_store);
                return 2;
            }
        }
        for (i = 0; i < nregions; i++) {
            if (regions[i].imageno > nimg) {
                fprintf(stderr, "image %d was not given\n", regions[i].imageno);
                wipe_passwords(pass_store);
                return 2;
            }
            if (nimg > 1 && regions[i].imageno == 0) {
                fprintf(stderr, "on -m/--multi use i1p1,TYPE for image 1 partition 1\n");
                wipe_passwords(pass_store);
                return 2;
            }
        }
        err[0] = '\0';
        printf("mounting");
        for (i = 0; i < nimg; i++)
            printf(" %s", pos[i]);
        if (dir)
            printf(" on %s\n", dir);
        else
            printf(" under /run/media\n");
        if (fm_mount_images(pos, nimg, dir, &opt, &rep, err, sizeof err) != 0) {
            fprintf(stderr, "mount: %s\n", err[0] ? err : "failed");
            wipe_passwords(pass_store);
            return 1;
        }
        printf("format: %s\n", rep.format);
        for (i = 0; i < rep.nitems; i++) {
            printf("%s  %-12s  %s  %s\n", rep.items[i].mounted ? "mounted" : "skipped ",
                   rep.items[i].name[0] ? rep.items[i].name : "-", rep.items[i].fs, rep.items[i].detail);
        }
        printf("leave this in place until: fallbackmounter umount %s\n", dir ? dir : pos[0]);
    }
    wipe_passwords(pass_store);
    return 0;
}

static int term_cols(void)
{
    struct winsize ws;
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 1)
        return (int)ws.ws_col;
    return 80;
}

static void cli_finish_progress(void)
{
    pthread_mutex_lock(&cli_mu);
    if (g_view.shown) {
        fputc('\n', stdout);
        fflush(stdout);
        g_view.shown = 0;
    }
    pthread_mutex_unlock(&cli_mu);
}

static void cli_on_progress(const fm_carve_progress *st, void *ctx)
{
    struct timespec now;
    char line[128];
    char shown[160];
    double elapsed;
    double since;
    int finished;
    int cols;
    int n;
    char mark;
    (void)ctx;
    clock_gettime(CLOCK_MONOTONIC, &now);
    pthread_mutex_lock(&cli_mu);
    finished = st && st->total > 0 && st->done >= st->total;
    if (st && st->done == 0)
        g_view.start = now;
    if (g_view.drawn.tv_sec != 0 || g_view.drawn.tv_nsec != 0) {
        since = (double)(now.tv_sec - g_view.drawn.tv_sec) +
                (double)(now.tv_nsec - g_view.drawn.tv_nsec) / 1000000000.0;
        if (!finished && since < 1.0) {
            pthread_mutex_unlock(&cli_mu);
            return;
        }
    }
    elapsed = (double)(now.tv_sec - g_view.start.tv_sec) +
              (double)(now.tv_nsec - g_view.start.tv_nsec) / 1000000000.0;
    fm_carve_status(line, sizeof line, st, elapsed);
    mark = "|/-\\"[g_view.spin & 3];
    g_view.spin++;
    n = snprintf(shown, sizeof shown, "%s %c", line, mark);
    if (isatty(STDOUT_FILENO)) {
        cols = term_cols();
        if (n >= cols && cols > 1) {
            shown[cols - 1] = '\0';
            shown[cols - 2] = mark;
        }
        fprintf(stdout, "\r\033[K%s", shown);
        g_view.shown = 1;
    } else {
        fprintf(stdout, "%s\n", shown);
        g_view.shown = 0;
    }
    fflush(stdout);
    g_view.drawn = now;
    pthread_mutex_unlock(&cli_mu);
}

static int cmd_export(int argc, char **argv)
{
    fm_mount_opts opt;
    fm_export_report rep;
    fm_region regions[FM_PART_MAX];
    int parts[FM_PART_MAX];
    int nparts = 0;
    int nregions = 0;
    char *pass_store = NULL;
    const char *passes[FM_PASS_MAX];
    int npasses = 0;
    const char *key_files[FM_PASS_MAX];
    int nkey_files = 0;
    const char *pos[9];
    int npos = 0;
    const char *sig = NULL;
    char err[FM_ERR_MAX];
    int status;
    int i;

    if (need_root() != 0)
        return 1;
    pass_store = calloc((size_t)FM_PASS_MAX, FM_PASS_LEN);
    if (!pass_store) {
        fprintf(stderr, "out of memory\n");
        return 2;
    }
    memset(&opt, 0, sizeof opt);
    opt.try_lvm = 1;
    opt.try_luks = 1;
    opt.try_bitlocker = 1;
    opt.try_raid = 1;
    opt.try_ldm = 1;
    status = parse_job(argc, argv, &opt, regions, &nregions, parts, &nparts, pass_store, passes, &npasses, key_files,
                       &nkey_files, pos, &npos, 9, &sig, 1, 2);
    if (status != 0) {
        wipe_passwords(pass_store);
        return status;
    }
    for (i = 0; i < npos - 1; i++) {
        if (require_source(pos[i]) != 0) {
            wipe_passwords(pass_store);
            return 2;
        }
    }
    for (i = 0; i < nregions; i++) {
        if (regions[i].imageno > npos - 1) {
            fprintf(stderr, "image %d was not given\n", regions[i].imageno);
            wipe_passwords(pass_store);
            return 2;
        }
    }
    if (opt.no_carving && opt.carving_only) {
        fprintf(stderr, "use either --no-carving or --carving-only\n");
        wipe_passwords(pass_store);
        return 2;
    }
    memset(&rep, 0, sizeof rep);
    cli_reset_view();
    err[0] = '\0';
    printf("exporting");
    for (i = 0; i < npos - 1; i++)
        printf(" %s", pos[i]);
    printf(" into %s\n", pos[npos - 1]);
    fflush(stdout);
    status = fm_export_images(pos, npos - 1, pos[npos - 1], &opt, sig, cli_on_progress, NULL, &rep, err, sizeof err);
    cli_finish_progress();
    if (status != 0)
        fprintf(stderr, "export: %s\n", err[0] ? err : "failed");
    if (status == 0 || rep.volumes || rep.files || rep.directories || rep.carved_files) {
        if (!opt.carving_only) {
            printf("copied %d file%s, %d director%s, %d link%s\n", rep.files, rep.files == 1 ? "" : "s",
                   rep.directories, rep.directories == 1 ? "y" : "ies", rep.links, rep.links == 1 ? "" : "s");
            if (rep.skipped)
                printf("skipped %d entr%s\n", rep.skipped, rep.skipped == 1 ? "y" : "ies");
        }
        if (!opt.no_carving)
            printf("carved %d file%s into %s\n", rep.carved_files, rep.carved_files == 1 ? "" : "s", pos[npos - 1]);
        if (rep.containers)
            printf("opened %d archive or disk image%s\n", rep.containers, rep.containers == 1 ? "" : "s");
        fflush(stdout);
    }
    wipe_passwords(pass_store);
    return status != 0 ? 1 : 0;
}

static int cmd_umount(int argc, char **argv)
{
    int lazy = 0;
    const char *dir = NULL;
    char err[FM_ERR_MAX];
    int i;
    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--lazy") == 0)
            lazy = 1;
        else if (argv[i][0] == '-') {
            fprintf(stderr, "unknown option %s\n", argv[i]);
            return 2;
        } else {
            dir = argv[i];
        }
    }
    if (!dir) {
        usage(stderr);
        return 2;
    }
    if (need_root() != 0)
        return 1;
    if (fm_umount(dir, lazy, err, sizeof err) != 0) {
        fprintf(stderr, "umount: %s\n", err[0] ? err : "failed");
        return 1;
    }
    printf("unmounted %s\n", dir);
    return 0;
}

int main(int argc, char **argv)
{
    g_argc = argc;
    g_argv = argv;
    if (argc >= 2 && strcmp(argv[1], "--fuse-worker") == 0) {
        if (argc < 3) {
            fprintf(stderr, "missing session directory\n");
            return 2;
        }
        return fm_fuse_worker(argv[2]);
    }
    if (argc < 2) {
        if (isatty(STDIN_FILENO) && isatty(STDOUT_FILENO))
            return fm_tui_main();
        usage(stdout);
        return 0;
    }
    if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "help") == 0) {
        usage(stdout);
        return 0;
    }
    if (strcmp(argv[1], "--version") == 0 || strcmp(argv[1], "-V") == 0) {
        printf("fallbackmounter %s\n", FM_VERSION);
        return 0;
    }
    if (strcmp(argv[1], "--self-test") == 0)
        return fm_selftest();
    if (strcmp(argv[1], "doctor") == 0)
        return fm_doctor();
    if (strcmp(argv[1], "probe") == 0)
        return cmd_probe(argc - 2, argv + 2);
    if (strcmp(argv[1], "sessions") == 0)
        return cmd_sessions();
    if (strcmp(argv[1], "export") == 0)
        return cmd_export(argc - 2, argv + 2);
    if (strcmp(argv[1], "mount") == 0)
        return cmd_mount(argc - 2, argv + 2);
    if (strcmp(argv[1], "umount") == 0 || strcmp(argv[1], "unmount") == 0)
        return cmd_umount(argc - 2, argv + 2);
    fprintf(stderr, "unknown command %s\n", argv[1]);
    usage(stderr);
    return 2;
}
