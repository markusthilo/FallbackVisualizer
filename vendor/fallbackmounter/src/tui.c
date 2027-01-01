#include "fm.h"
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
#include <termios.h>
#include <time.h>
#include <unistd.h>

enum {
    KEY_UP = 1000,
    KEY_DOWN,
    KEY_LEFT,
    KEY_RIGHT,
    KEY_PGUP,
    KEY_PGDN,
    KEY_HOME,
    KEY_END,
    KEY_BTAB,
    KEY_DEL,
    KEY_MOUSE,
    KEY_NONE,
    KEY_BACKSPACE = 127
};

/* Normal intensity and bold of the eight ANSI colours, plus reverse video.
   No faint, no 256-colour, and no RGB: those are missing on some terminals
   reached over SSH or telnet. */
#define C_TITLE "\033[1;36m"
#define C_OK "\033[32m"
#define C_WARN "\033[33m"
#define C_ERR "\033[31m"
#define C_MARK "\033[1;32m"

static struct termios g_orig;
static int g_raw;
static int g_color;
static int g_mouse_on;
static int g_rows = 24;
static int g_cols = 80;
static int g_line;
static int g_col;
static int g_mouse_x;
static int g_mouse_y;
static int g_mouse_button;
static int g_mouse_release;
static int g_hit_y[512];
static int g_hit_x[512];
static int g_hit_w[512];
static int g_hit_id[512];
static int g_nhits;
static volatile sig_atomic_t g_winch;
static char g_image[FM_PATH_MAX];

static void remember_image(const char *path)
{
    snprintf(g_image, sizeof g_image, "%s", path ? path : "");
}

static void offer_save_probe(const fm_probe_info *probe);

static void mouse_tracking(int on)
{
    if (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO))
        return;
    if (on == g_mouse_on)
        return;
    /* 1000 reports presses, releases, and the wheel. 1006 encodes them as
       ASCII digits, so a telnet IAC byte cannot appear in a click. Motion
       tracking is left off; it floods a remote session. A terminal that
       ignores these sequences keeps working from the keyboard. */
    fputs(on ? "\033[?1000h\033[?1006h" : "\033[?1006l\033[?1000l", stdout);
    g_mouse_on = on;
}

static void tui_leave(void)
{
    if (!g_raw)
        return;
    mouse_tracking(0);
    fputs("\033[?25h\033[0m", stdout);
    fflush(stdout);
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &g_orig);
    g_raw = 0;
}

static void on_int(int sig)
{
    (void)sig;
    tui_leave();
    _exit(130);
}

static void on_winch(int sig)
{
    (void)sig;
    g_winch = 1;
}

static void tui_enter(void)
{
    struct termios raw;
    if (!g_raw) {
        tcgetattr(STDIN_FILENO, &g_orig);
        raw = g_orig;
        raw.c_lflag &= ~(ICANON | ECHO);
        raw.c_cc[VMIN] = 1;
        raw.c_cc[VTIME] = 0;
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw);
        g_raw = 1;
    }
    fputs("\033[?25l", stdout);
    mouse_tracking(1);
    fflush(stdout);
}

static void size_update(void)
{
    struct winsize ws;
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_row > 0 && ws.ws_col > 0) {
        g_rows = ws.ws_row;
        g_cols = ws.ws_col;
    }
}

static void draw_begin(void)
{
    size_update();
    g_nhits = 0;
    fputs("\033[?25l\033[H", stdout);
    g_line = 1;
}

static void draw_end(void)
{
    if (g_line <= g_rows)
        printf("\033[%d;1H\033[J", g_line);
    fflush(stdout);
}

static void draw_text(const char *text, int inverse, const char *color)
{
    char shown[512];
    int room = g_cols > 1 ? g_cols - 1 : 1;
    if (room > (int)sizeof shown - 1)
        room = (int)sizeof shown - 1;
    snprintf(shown, (size_t)room + 1, "%s", text ? text : "");
    if (g_line > g_rows)
        return;
    printf("\033[%d;1H\033[K", g_line++);
    if (inverse)
        printf("\033[7m%s\033[0m", shown);
    else if (g_color && color)
        printf("%s%s\033[0m", color, shown);
    else
        fputs(shown, stdout);
}

static void draw_banner(void)
{
    static const char *lines[] = {
        " _____     _ _ _           _   _____             _",
        "|   __|___| | | |_ ___ ___| |_|     |___ _ _ ___| |_ ___ ___",
        "|   __| .'| | | . | .'|  _| '_| | | | . | | |   |  _| -_|  _|",
        "|__|  |__,|_|_|___|__,|___|_,_|_|_|_|___|___|_|_|_| |___|_|",
    };
    int i;
    for (i = 0; i < 4; i++)
        draw_text(lines[i], 0, C_TITLE);
}

static void note_hit(int id, int x, int w)
{
    if (id < 0 || w < 1)
        return;
    if (g_nhits < (int)(sizeof g_hit_id / sizeof g_hit_id[0]) && g_line >= 1 && g_line <= g_rows) {
        g_hit_y[g_nhits] = g_line;
        g_hit_x[g_nhits] = x;
        g_hit_w[g_nhits] = w;
        g_hit_id[g_nhits] = id;
        g_nhits++;
    }
}

static void line_open(void)
{
    if (g_line > g_rows)
        return;
    printf("\033[%d;1H\033[K", g_line);
    g_col = 1;
}

static void line_put(const char *text, int inverse)
{
    if (!text || g_line > g_rows)
        return;
    if (inverse)
        printf("\033[7m%s\033[0m", text);
    else
        fputs(text, stdout);
    g_col += (int)strlen(text);
}

static void line_close(void)
{
    if (g_line <= g_rows)
        g_line++;
    g_col = 1;
}

/* `[ Label ]`. Reverse video covers the words only. */
static void draw_button(const char *label, int focused, int id)
{
    int x = g_col;
    line_put("[ ", 0);
    line_put(label ? label : "", focused);
    line_put(" ]", 0);
    note_hit(id, x, g_col - x);
}

static void draw_btn_row(const char *label, int focused, int id)
{
    line_open();
    line_put(" ", 0);
    draw_button(label, focused, id);
    line_close();
}

/* Label, then a field filled to the end of the line. A path field keeps a cursor. */
static void draw_field(const char *label, const char *value, size_t cursor, int focused, int id, int path,
                       int *edit_y, size_t *edit_col, size_t *skip_out, size_t *val_col)
{
    char lab[40];
    char shown[512];
    size_t n = value ? strlen(value) : 0;
    size_t start = 0;
    int room;
    int x;
    int i;
    if (!value)
        value = "";
    if (cursor > n)
        cursor = n;
    snprintf(lab, sizeof lab, " %-16s: ", label ? label : "");
    line_open();
    line_put(lab, 0);
    x = g_col;
    room = g_cols - g_col;
    if (room < 1)
        room = 1;
    if (room > (int)sizeof shown - 1)
        room = (int)sizeof shown - 1;
    if (path && cursor >= (size_t)room)
        start = cursor - (size_t)room + 1;
    for (i = 0; i < room; i++) {
        size_t at = start + (size_t)i;
        shown[i] = at < n ? value[at] : ' ';
    }
    shown[room] = '\0';
    line_put(shown, focused);
    note_hit(id, 1, g_cols > 1 ? g_cols - 1 : 1);
    if (path && focused) {
        if (edit_y)
            *edit_y = g_line;
        if (edit_col)
            *edit_col = (size_t)x + (cursor - start);
        if (skip_out)
            *skip_out = start;
        if (val_col)
            *val_col = (size_t)x;
    }
    line_close();
}

static void draw_item(const char *text, int selected, int id)
{
    note_hit(id, 1, g_cols > 1 ? g_cols - 1 : 1);
    draw_text(text, selected, NULL);
}

static int hit_at(int x, int y)
{
    int i;
    for (i = g_nhits - 1; i >= 0; i--) {
        if (g_hit_y[i] == y && x >= g_hit_x[i] && x < g_hit_x[i] + g_hit_w[i])
            return g_hit_id[i];
    }
    return -1;
}

/* 0: not a mouse event. 1: cursor moved or the click was empty.
   2: the selected row was clicked again, which confirms like Enter. */
static int mouse_adjust(int key, int *cursor, int count)
{
    int id;
    if (key != KEY_MOUSE)
        return 0;
    if (g_mouse_button == 64) {
        if (cursor && *cursor > 0)
            (*cursor)--;
        return 1;
    }
    if (g_mouse_button == 65) {
        if (cursor && count > 0 && *cursor + 1 < count)
            (*cursor)++;
        return 1;
    }
    if (g_mouse_button != 0)
        return 1;
    id = hit_at(g_mouse_x, g_mouse_y);
    if (id < 0 || (count > 0 && id >= count))
        return 1;
    if (cursor && id == *cursor)
        return 2;
    if (cursor)
        *cursor = id;
    return 1;
}

static int mouse_clicked(int key)
{
    return key == KEY_MOUSE && g_mouse_button == 0;
}

static int read_wait(unsigned char *c, int timeout_us)
{
    fd_set fds;
    struct timeval tv;
    int rc;
    FD_ZERO(&fds);
    FD_SET(STDIN_FILENO, &fds);
    tv.tv_sec = timeout_us / 1000000;
    tv.tv_usec = timeout_us % 1000000;
    rc = select(STDIN_FILENO + 1, &fds, NULL, NULL, &tv);
    if (rc < 0)
        return errno == EINTR ? 0 : -1;
    if (rc == 0)
        return 0;
    if (read(STDIN_FILENO, c, 1) != 1)
        return -1;
    return 1;
}

static void note_button(int button, int release)
{
    int base = button & ~(4 | 8 | 16);
    g_mouse_release = release;
    if (base & 32) {
        g_mouse_button = -1;
        return;
    }
    if (base & 64) {
        g_mouse_button = (base & 1) ? 65 : 64;
        return;
    }
    if ((base & 3) == 3) {
        g_mouse_release = 1;
        g_mouse_button = 0;
        return;
    }
    g_mouse_button = base & 3;
}

static int read_sgr(void)
{
    int vals[4];
    int nvals = 0;
    int acc = 0;
    int in_num = 0;
    int i;
    unsigned char c;
    for (i = 0; i < 48; i++) {
        if (read_wait(&c, 20000) <= 0)
            return KEY_NONE;
        if (c >= '0' && c <= '9') {
            acc = acc * 10 + (c - '0');
            if (acc > 100000)
                acc = 100000;
            in_num = 1;
        } else if (c == ';') {
            if (nvals < 4)
                vals[nvals++] = in_num ? acc : 0;
            acc = 0;
            in_num = 0;
        } else if (c == 'M' || c == 'm') {
            if (nvals < 4)
                vals[nvals++] = in_num ? acc : 0;
            if (nvals < 3)
                return KEY_NONE;
            note_button(vals[0], c == 'm');
            g_mouse_x = vals[1] > 0 ? vals[1] : 1;
            g_mouse_y = vals[2] > 0 ? vals[2] : 1;
            return KEY_MOUSE;
        } else {
            return KEY_NONE;
        }
    }
    return KEY_NONE;
}

static int read_x10(void)
{
    unsigned char b[3];
    int i;
    int x;
    int y;
    for (i = 0; i < 3; i++) {
        if (read_wait(&b[i], 20000) <= 0)
            return KEY_NONE;
    }
    x = (int)b[1] - 32;
    y = (int)b[2] - 32;
    note_button((int)b[0] - 32, 0);
    g_mouse_x = x > 0 ? x : 1;
    g_mouse_y = y > 0 ? y : 1;
    return KEY_MOUSE;
}

static int read_csi(void)
{
    unsigned char c;
    unsigned char seq[8];
    int n = 0;
    if (read_wait(&c, 20000) <= 0)
        return KEY_NONE;
    if (c == '<')
        return read_sgr();
    if (c == 'M')
        return read_x10();
    seq[n++] = c;
    if (c < 0x40 || c > 0x7e) {
        while (n < 6) {
            if (read_wait(&c, 15000) <= 0)
                break;
            seq[n++] = c;
            if (c >= 0x40 && c <= 0x7e)
                break;
        }
    }
    if (n >= 1 && seq[n - 1] == 'Z')
        return KEY_BTAB;
    if (n >= 1) {
        if (seq[0] == 'A')
            return KEY_UP;
        if (seq[0] == 'B')
            return KEY_DOWN;
        if (seq[0] == 'C')
            return KEY_RIGHT;
        if (seq[0] == 'D')
            return KEY_LEFT;
        if (seq[0] == 'H')
            return KEY_HOME;
        if (seq[0] == 'F')
            return KEY_END;
    }
    if (n >= 2 && seq[1] == '~') {
        if (seq[0] == '5')
            return KEY_PGUP;
        if (seq[0] == '6')
            return KEY_PGDN;
        if (seq[0] == '1' || seq[0] == '7')
            return KEY_HOME;
        if (seq[0] == '4' || seq[0] == '8')
            return KEY_END;
        if (seq[0] == '3')
            return KEY_DEL;
    }
    if (n >= 3 && seq[0] == '1' && seq[1] == ';' && seq[2] >= 0x40)
        return KEY_NONE;
    return KEY_NONE;
}

static int read_key_once(void)
{
    unsigned char c;
    for (;;) {
        if (read(STDIN_FILENO, &c, 1) == 1)
            break;
        if (errno != EINTR)
            return -1;
    }
    if (c != 0x1b)
        return c;
    if (read_wait(&c, 40000) <= 0)
        return 0x1b;
    if (c == '[')
        return read_csi();
    if (c == 'O') {
        if (read_wait(&c, 15000) <= 0)
            return KEY_NONE;
        if (c == 'H')
            return KEY_HOME;
        if (c == 'F')
            return KEY_END;
        return KEY_NONE;
    }
    return KEY_NONE;
}

static int read_key(void)
{
    for (;;) {
        int key = read_key_once();
        if (key != KEY_MOUSE)
            return key;
        if (g_mouse_button < 0 || g_mouse_release)
            continue;
        return KEY_MOUSE;
    }
}

static void sniff_kind(const char *path, char *kind, size_t kindlen)
{
    uint8_t b[16];
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    ssize_t n;
    snprintf(kind, kindlen, "file");
    if (fd < 0)
        return;
    n = read(fd, b, sizeof b);
    close(fd);
    if (n >= 4 && b[0] == 'E' && b[1] == 'V' && b[2] == 'F')
        snprintf(kind, kindlen, "ewf");
    else if (n >= 4 && memcmp(b, "QFI\xfb", 4) == 0)
        snprintf(kind, kindlen, "qcow");
    else if (n >= 4 && memcmp(b, "KDMV", 4) == 0)
        snprintf(kind, kindlen, "vmdk");
    else if (n >= 8 && memcmp(b, "vhdxfile", 8) == 0)
        snprintf(kind, kindlen, "vhdx");
    else if (n >= 4 && memcmp(b, "<<< ", 4) == 0)
        snprintf(kind, kindlen, "vdi");
    else if (n >= 3 && memcmp(b, "AFF", 3) == 0)
        snprintf(kind, kindlen, "aff");
    else if (n >= 2 && b[0] == 0x1f && b[1] == 0x8b)
        snprintf(kind, kindlen, "gzip");
    else if (n >= 4 && memcmp(b, "PK\x03\x04", 4) == 0)
        snprintf(kind, kindlen, "zip");
    else if (n >= 6 && memcmp(b, "Rar!\x1a\x07", 6) == 0)
        snprintf(kind, kindlen, "rar");
    else if (n >= 4 && memcmp(b, "QED", 3) == 0 && b[3] == 0)
        snprintf(kind, kindlen, "qed");
}

typedef struct picker_ent {
    char name[256];
    int is_dir;
    uint64_t size;
    char kind[16];
} picker_ent;

static int ent_cmp(const void *a, const void *b)
{
    const picker_ent *ea = a;
    const picker_ent *eb = b;
    if (ea->is_dir != eb->is_dir)
        return eb->is_dir - ea->is_dir;
    return strcasecmp(ea->name, eb->name);
}

static int load_dir(const char *dir, picker_ent **out, int *nout, const char *filter)
{
    DIR *d = opendir(dir);
    struct dirent *de;
    picker_ent *items = NULL;
    int n = 0;
    int cap = 0;
    if (!d)
        return -1;
    while ((de = readdir(d)) != NULL) {
        picker_ent item;
        char path[FM_PATH_MAX];
        struct stat st;
        if (strcmp(de->d_name, ".") == 0)
            continue;
        if (filter && filter[0] && strcmp(de->d_name, "..") != 0 &&
            strcasestr(de->d_name, filter) == NULL)
            continue;
        memset(&item, 0, sizeof item);
        snprintf(item.name, sizeof item.name, "%s", de->d_name);
        snprintf(path, sizeof path, "%s/%s", dir, de->d_name);
        if (stat(path, &st) != 0)
            continue;
        item.is_dir = S_ISDIR(st.st_mode);
        item.size = S_ISREG(st.st_mode) ? (uint64_t)st.st_size : 0;
        if (item.is_dir)
            snprintf(item.kind, sizeof item.kind, "dir");
        else if (S_ISBLK(st.st_mode))
            snprintf(item.kind, sizeof item.kind, "block");
        else
            sniff_kind(path, item.kind, sizeof item.kind);
        if (n == cap) {
            int ncap = cap ? cap * 2 : 64;
            picker_ent *grown = realloc(items, (size_t)ncap * sizeof *items);
            if (!grown)
                break;
            items = grown;
            cap = ncap;
        }
        items[n++] = item;
        if (n >= 4000)
            break;
    }
    closedir(d);
    if (n > 1)
        qsort(items, (size_t)n, sizeof *items, ent_cmp);
    *out = items;
    *nout = n;
    return 0;
}

static int load_blocks(picker_ent **out, int *nout)
{
    DIR *d = opendir("/sys/block");
    struct dirent *de;
    picker_ent *items = NULL;
    int n = 0;
    if (!d)
        return -1;
    while ((de = readdir(d)) != NULL) {
        char path[256];
        FILE *f;
        unsigned long long sectors = 0;
        picker_ent item;
        if (de->d_name[0] == '.')
            continue;
        if (strncmp(de->d_name, "loop", 4) == 0 || strncmp(de->d_name, "ram", 3) == 0 ||
            strncmp(de->d_name, "nbd", 3) == 0 || strncmp(de->d_name, "dm-", 3) == 0 ||
            strncmp(de->d_name, "zram", 4) == 0)
            continue;
        snprintf(path, sizeof path, "/sys/block/%s/size", de->d_name);
        f = fopen(path, "r");
        if (f) {
            if (fscanf(f, "%llu", &sectors) != 1)
                sectors = 0;
            fclose(f);
        }
        memset(&item, 0, sizeof item);
        snprintf(item.name, sizeof item.name, "/dev/%s", de->d_name);
        item.size = sectors * 512ull;
        snprintf(item.kind, sizeof item.kind, "disk");
        items = realloc(items, (size_t)(n + 1) * sizeof *items);
        if (!items) {
            closedir(d);
            return -1;
        }
        items[n++] = item;
    }
    closedir(d);
    if (n > 1)
        qsort(items, (size_t)n, sizeof *items, ent_cmp);
    *out = items;
    *nout = n;
    return 0;
}

static int pick_path(const char *start, char *chosen, size_t chosenlen, int want_dir)
{
    char cwd[FM_PATH_MAX];
    char filter[128];
    picker_ent *items = NULL;
    int nitems = 0;
    int cursor = 0;
    int scroll = 0;
    int blocks = 0;
    int reload = 1;
    int focus = -1;

    filter[0] = '\0';
    if (!start || !start[0] || fm_realpath(start, cwd, sizeof cwd) != 0) {
        if (fm_realpath(".", cwd, sizeof cwd) != 0)
            snprintf(cwd, sizeof cwd, "/");
    }
    for (;;) {
        int key;
        int body;
        int i;
        int visible;
        if (reload) {
            free(items);
            items = NULL;
            nitems = 0;
            if (blocks)
                load_blocks(&items, &nitems);
            else
                load_dir(cwd, &items, &nitems, filter);
            if (cursor >= nitems)
                cursor = nitems ? nitems - 1 : 0;
            reload = 0;
        }
        draw_begin();
        draw_text(blocks ? " Block devices" : " Choose a path", 1, NULL);
        draw_text(blocks ? " Block devices on this machine" : cwd, 0, NULL);
        if (filter[0]) {
            char line[160];
            snprintf(line, sizeof line, " filter: %s", filter);
            draw_text(line, 0, C_WARN);
        }
        body = g_rows - g_line - 3;
        if (body < 3)
            body = 3;
        if (cursor < scroll)
            scroll = cursor;
        if (cursor >= scroll + body)
            scroll = cursor - body + 1;
        visible = 0;
        for (i = scroll; i < nitems && visible < body; i++, visible++) {
            char line[512];
            char sz[32];
            fm_human_size(items[i].size, sz, sizeof sz);
            if (items[i].is_dir)
                snprintf(line, sizeof line, " %s%s/", i == cursor ? "" : "", items[i].name);
            else
                snprintf(line, sizeof line, " %s%-8s %10s", items[i].name, items[i].kind, sz);
            if (items[i].is_dir)
                snprintf(line, sizeof line, " %-40s dir", items[i].name);
            else
                snprintf(line, sizeof line, " %-32s %-8s %10s", items[i].name, items[i].kind, sz);
            draw_item(line, focus < 0 && i == cursor, i);
        }
        if (nitems == 0)
            draw_text(" (empty)", 0, NULL);
        line_open();
        line_put(" ", 0);
        draw_button(want_dir && !blocks ? "Select directory" : "Open", focus == 0, 10000);
        line_put(" ", 0);
        draw_button(blocks ? "Directories" : "Block devices", focus == 1, 10001);
        line_put(" ", 0);
        draw_button("Cancel", focus == 2, 10002);
        line_close();
        draw_text(" Arrows move the list   Tab reaches the buttons   Esc cancels", 0, NULL);
        draw_end();
        key = read_key();
        if (key < 0)
            break;
        if (key == KEY_MOUSE && g_mouse_button == 0) {
            int id = hit_at(g_mouse_x, g_mouse_y);
            if (id >= 10000 && id <= 10002) {
                if (focus == id - 10000)
                    key = '\n';
                else {
                    focus = id - 10000;
                    continue;
                }
            } else if (id >= 0 && id < nitems)
                focus = -1;
        }
        if (focus < 0) {
            int acted = mouse_adjust(key, &cursor, nitems);
            if (acted == 1)
                continue;
            if (acted == 2)
                key = '\n';
        }
        if (focus >= 0 && (key == '\n' || key == '\r')) {
            if (focus == 2) {
                free(items);
                return -1;
            }
            if (focus == 1) {
                blocks = !blocks;
                cursor = 0;
                scroll = 0;
                reload = 1;
                continue;
            }
            if (want_dir && !blocks) {
                snprintf(chosen, chosenlen, "%s", cwd);
                free(items);
                return 0;
            }
            focus = -1;
            key = '\n';
        }
        if (focus >= 0 && (key == KEY_LEFT || key == KEY_BTAB || key == KEY_UP || key == 'k')) {
            if (focus == 0)
                focus = -1;
            else
                focus--;
            continue;
        }
        if (focus >= 0 && (key == KEY_RIGHT || key == '\t' || key == KEY_DOWN || key == 'j')) {
            if (focus + 1 < 3)
                focus++;
            continue;
        }
        if (focus >= 0 && (key == 0x1b || key == 'q')) {
            free(items);
            return -1;
        }
        if (focus >= 0)
            continue;
        if (key == '\t') {
            focus = 0;
            continue;
        }
        if (key == KEY_UP || key == 'k') {
            if (cursor > 0)
                cursor--;
        } else if (key == KEY_DOWN || key == 'j') {
            if (cursor + 1 < nitems)
                cursor++;
        } else if (key == KEY_PGUP) {
            cursor -= body;
            if (cursor < 0)
                cursor = 0;
        } else if (key == KEY_PGDN) {
            cursor += body;
            if (cursor >= nitems)
                cursor = nitems ? nitems - 1 : 0;
        } else if (key == KEY_HOME) {
            cursor = 0;
        } else if (key == KEY_END) {
            cursor = nitems ? nitems - 1 : 0;
        } else if (key == 0x1b || key == 'q') {
            free(items);
            return -1;
        } else if (key == 2) {
            blocks = !blocks;
            cursor = 0;
            scroll = 0;
            reload = 1;
        } else if (key == 21) {
            filter[0] = '\0';
            reload = 1;
        } else if ((key == KEY_BACKSPACE || key == 127 || key == 8) && filter[0]) {
            filter[strlen(filter) - 1] = '\0';
            reload = 1;
        } else if (key == 19 && want_dir && !blocks) {
            snprintf(chosen, chosenlen, "%s", cwd);
            free(items);
            return 0;
        } else if (key == '\n' || key == '\r' || key == KEY_RIGHT) {
            picker_ent *it;
            char next[FM_PATH_MAX];
            if (nitems == 0)
                continue;
            it = &items[cursor];
            if (blocks) {
                snprintf(chosen, chosenlen, "%s", it->name);
                free(items);
                return 0;
            }
            if (strcmp(it->name, "..") == 0) {
                char *slash = strrchr(cwd, '/');
                if (slash && slash != cwd)
                    *slash = '\0';
                else
                    snprintf(cwd, sizeof cwd, "/");
                cursor = 0;
                reload = 1;
                continue;
            }
            snprintf(next, sizeof next, "%s/%s", strcmp(cwd, "/") == 0 ? "" : cwd, it->name);
            if (it->is_dir && !(want_dir && key == KEY_RIGHT)) {
                snprintf(cwd, sizeof cwd, "%s", next);
                cursor = 0;
                filter[0] = '\0';
                reload = 1;
                continue;
            }
            if (it->is_dir && want_dir && key == KEY_RIGHT) {
                snprintf(cwd, sizeof cwd, "%s", next);
                cursor = 0;
                reload = 1;
                continue;
            }
            if (!it->is_dir && !want_dir) {
                snprintf(chosen, chosenlen, "%s", next);
                free(items);
                return 0;
            }
        } else if (isprint(key) && strlen(filter) + 1 < sizeof filter) {
            size_t fl = strlen(filter);
            filter[fl] = (char)key;
            filter[fl + 1] = '\0';
            cursor = 0;
            reload = 1;
        }
    }
    free(items);
    return -1;
}

enum { PE_CANCEL = -1, PE_STAY = 0, PE_NEXT = 1, PE_PREV = 2, PE_ACCEPT = 3, PE_BROWSE = 4, PE_IGNORE = 5 };

struct path_ed {
    size_t cursor;
    int cycling;
    int index;
    char stem[FM_PATH_MAX];
    char typed[256];
    char tail[FM_PATH_MAX];
};

struct comp_hit {
    char name[256];
    int is_dir;
};

static int comp_cmp(const void *a, const void *b)
{
    return strcmp(((const struct comp_hit *)a)->name, ((const struct comp_hit *)b)->name);
}

static int gather_matches(const char *scan, const char *prefix, struct comp_hit **out, int *nout)
{
    DIR *d;
    struct dirent *de;
    struct comp_hit *hits = NULL;
    int n = 0;
    int cap = 0;
    size_t plen = strlen(prefix);

    *out = NULL;
    *nout = 0;
    d = opendir(scan[0] ? scan : ".");
    if (!d)
        return -1;
    while ((de = readdir(d)) != NULL) {
        struct comp_hit item;
        char path[FM_PATH_MAX];
        struct stat st;
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        if (de->d_name[0] == '.' && prefix[0] != '.')
            continue;
        if (strncmp(de->d_name, prefix, plen) != 0)
            continue;
        if (strlen(de->d_name) >= sizeof item.name)
            continue;
        snprintf(path, sizeof path, "%s%s%s", scan, scan[0] && strcmp(scan, "/") != 0 ? "/" : "", de->d_name);
        if (stat(path, &st) != 0)
            continue;
        memset(&item, 0, sizeof item);
        snprintf(item.name, sizeof item.name, "%s", de->d_name);
        item.is_dir = S_ISDIR(st.st_mode);
        if (n == cap) {
            int ncap = cap ? cap * 2 : 32;
            struct comp_hit *grown;
            if (ncap > 512)
                break;
            grown = realloc(hits, (size_t)ncap * sizeof *hits);
            if (!grown)
                break;
            hits = grown;
            cap = ncap;
        }
        hits[n++] = item;
    }
    closedir(d);
    if (n > 1)
        qsort(hits, (size_t)n, sizeof *hits, comp_cmp);
    *out = hits;
    *nout = n;
    return 0;
}

static void common_name(const struct comp_hit *hits, int n, char *out, size_t outlen)
{
    size_t len;
    int i;
    if (n <= 0 || outlen == 0) {
        if (outlen)
            out[0] = '\0';
        return;
    }
    len = strlen(hits[0].name);
    for (i = 1; i < n; i++) {
        size_t j = 0;
        while (j < len && hits[0].name[j] == hits[i].name[j])
            j++;
        len = j;
    }
    if (len >= outlen)
        len = outlen - 1;
    memcpy(out, hits[0].name, len);
    out[len] = '\0';
}

static int scan_directory(const char *stem, char *scan, size_t scanlen)
{
    size_t n;
    if (!stem[0]) {
        snprintf(scan, scanlen, ".");
        return 0;
    }
    if (stem[0] == '~' && (stem[1] == '/' || stem[1] == '\0')) {
        const char *home = getenv("HOME");
        if (!home || !home[0])
            return -1;
        snprintf(scan, scanlen, "%s%s", home, stem + 1);
    } else {
        snprintf(scan, scanlen, "%s", stem);
    }
    n = strlen(scan);
    if (n > 1 && scan[n - 1] == '/')
        scan[n - 1] = '\0';
    return 0;
}

static int apply_match(char *buf, size_t buflen, struct path_ed *ed, const char *stem, const char *name, const char *tail,
                       int slash)
{
    size_t sl = strlen(stem);
    size_t nl = strlen(name);
    size_t tl = strlen(tail);
    size_t extra = slash ? 1 : 0;
    if (sl + nl + extra + tl + 1 > buflen)
        return -1;
    memcpy(buf, stem, sl);
    memcpy(buf + sl, name, nl);
    if (slash)
        buf[sl + nl] = '/';
    memcpy(buf + sl + nl + extra, tail, tl + 1);
    ed->cursor = sl + nl + extra;
    return 0;
}

static void split_at_cursor(const char *buf, size_t cursor, char *stem, size_t stemlen, char *prefix, size_t prelen,
                            char *tail, size_t taillen)
{
    size_t comp = cursor;
    size_t n = strlen(buf);
    size_t end;
    if (cursor > n)
        cursor = n;
    while (comp > 0 && buf[comp - 1] != '/')
        comp--;
    end = comp;
    while (end < n && buf[end] != '/')
        end++;
    snprintf(stem, stemlen, "%.*s", (int)comp, buf);
    snprintf(prefix, prelen, "%.*s", (int)(end - comp), buf + comp);
    snprintf(tail, taillen, "%s", buf + end);
}

/* Tab completes the path. Up and down move between fields. Tab moves to the
   next field only when no further name can be completed. */
static int path_key(char *buf, size_t buflen, struct path_ed *ed, int key, char *note, size_t notelen)
{
    size_t len = strlen(buf);
    if (ed->cursor > len)
        ed->cursor = len;
    if (note && notelen && key != '\t')
        note[0] = '\0';
    if (key == 0x1b)
        return PE_CANCEL;
    if (key == '\n' || key == '\r')
        return PE_ACCEPT;
    if (key == 2)
        return PE_BROWSE;
    if (key == KEY_UP || key == KEY_BTAB)
        return PE_PREV;
    if (key == KEY_DOWN)
        return PE_NEXT;
    if (key == KEY_LEFT) {
        ed->cycling = 0;
        if (ed->cursor > 0)
            ed->cursor--;
        return PE_STAY;
    }
    if (key == KEY_RIGHT) {
        ed->cycling = 0;
        if (ed->cursor < len)
            ed->cursor++;
        return PE_STAY;
    }
    if (key == KEY_HOME) {
        ed->cycling = 0;
        ed->cursor = 0;
        return PE_STAY;
    }
    if (key == KEY_END) {
        ed->cycling = 0;
        ed->cursor = len;
        return PE_STAY;
    }
    if ((key == 127 || key == 8 || key == KEY_BACKSPACE) && ed->cursor > 0) {
        ed->cycling = 0;
        memmove(buf + ed->cursor - 1, buf + ed->cursor, len - ed->cursor + 1);
        ed->cursor--;
        return PE_STAY;
    }
    if (key == KEY_DEL && ed->cursor < len) {
        ed->cycling = 0;
        memmove(buf + ed->cursor, buf + ed->cursor + 1, len - ed->cursor);
        return PE_STAY;
    }
    if (key == '\t') {
        char stem[FM_PATH_MAX];
        char prefix[256];
        char tail[FM_PATH_MAX];
        stem[0] = '\0';
        prefix[0] = '\0';
        tail[0] = '\0';
        char scan[FM_PATH_MAX];
        char shared[256];
        struct comp_hit *hits = NULL;
        int n = 0;
        const char *use_prefix;
        if (note && notelen)
            note[0] = '\0';
        if (!ed->cycling) {
            split_at_cursor(buf, ed->cursor, stem, sizeof stem, prefix, sizeof prefix, tail, sizeof tail);
            if (stem[0] == '\0' && strcmp(prefix, "~") == 0) {
                const char *home = getenv("HOME");
                if (home && home[0] && apply_match(buf, buflen, ed, "", "~/", tail, 0) == 0)
                    return PE_STAY;
                return PE_NEXT;
            }
            snprintf(ed->stem, sizeof ed->stem, "%s", stem);
            snprintf(ed->typed, sizeof ed->typed, "%s", prefix);
            snprintf(ed->tail, sizeof ed->tail, "%s", tail);
        }
        use_prefix = ed->cycling ? ed->typed : prefix;
        if (!ed->cycling && scan_directory(stem, scan, sizeof scan) != 0)
            return PE_NEXT;
        if (ed->cycling && scan_directory(ed->stem, scan, sizeof scan) != 0) {
            ed->cycling = 0;
            return PE_NEXT;
        }
        if (gather_matches(scan, use_prefix, &hits, &n) != 0 || n == 0) {
            free(hits);
            ed->cycling = 0;
            return PE_NEXT;
        }
        common_name(hits, n, shared, sizeof shared);
        if (!ed->cycling && strlen(shared) > strlen(use_prefix)) {
            int slash = n == 1 && hits[0].is_dir && ed->tail[0] != '/';
            int rc = apply_match(buf, buflen, ed, ed->stem, shared, ed->tail, slash);
            if (note && notelen && n > 1)
                snprintf(note, notelen, "%d matches", n);
            free(hits);
            return rc == 0 ? PE_STAY : PE_NEXT;
        }
        if (n == 1) {
            int same;
            int slash = hits[0].is_dir && ed->tail[0] != '/';
            char name[256];
            char full[FM_PATH_MAX];
            snprintf(name, sizeof name, "%s", hits[0].name);
            snprintf(full, sizeof full, "%s%s%s", ed->stem, name, slash ? "/" : "");
            same = strncmp(buf, full, strlen(full)) == 0 && ed->cursor == strlen(full);
            free(hits);
            ed->cycling = 0;
            if (same)
                return PE_NEXT;
            if (apply_match(buf, buflen, ed, ed->stem, name, ed->tail, slash) != 0)
                return PE_NEXT;
            return PE_STAY;
        }
        if (!ed->cycling) {
            ed->cycling = 1;
            ed->index = 0;
        } else {
            ed->index++;
            if (ed->index >= n) {
                ed->cycling = 0;
                free(hits);
                return PE_NEXT;
            }
        }
        if (note && notelen)
            snprintf(note, notelen, "%d of %d", ed->index + 1, n);
        apply_match(buf, buflen, ed, ed->stem, hits[ed->index].name, ed->tail,
                    hits[ed->index].is_dir && ed->tail[0] != '/');
        free(hits);
        return PE_STAY;
    }
    if (isprint(key) && len + 1 < buflen) {
        ed->cycling = 0;
        memmove(buf + ed->cursor + 1, buf + ed->cursor, len - ed->cursor + 1);
        buf[ed->cursor] = (char)key;
        ed->cursor++;
        return PE_STAY;
    }
    return PE_IGNORE;
}

static void place_path_cursor(int y, size_t col)
{
    if (y < 1)
        return;
    printf("\033[?25h\033[%d;%zuH", y, col);
    fflush(stdout);
}

static int browse_into(char *field, size_t fieldlen, struct path_ed *ed, int want_dir)
{
    char chosen[FM_PATH_MAX];
    char parent[FM_PATH_MAX];
    char *slash;
    const char *fallback = want_dir ? "/mnt" : ".";
    snprintf(parent, sizeof parent, "%s", field[0] ? field : fallback);
    slash = strrchr(parent, '/');
    if (slash && slash != parent)
        *slash = '\0';
    else if (!slash)
        snprintf(parent, sizeof parent, "%s", fallback);
    if (pick_path(field[0] ? parent : fallback, chosen, sizeof chosen, want_dir) != 0)
        return -1;
    snprintf(field, fieldlen, "%s", chosen);
    ed->cursor = strlen(field);
    ed->cycling = 0;
    return 0;
}

static int edit_line(const char *title, char *buf, size_t buflen, int want_dir)
{
    struct path_ed ed;
    char note[80];
    int cursor = 0;
    memset(&ed, 0, sizeof ed);
    ed.cursor = strlen(buf);
    note[0] = '\0';
    for (;;) {
        int edit_y = 0;
        size_t edit_col = 1;
        size_t skip = 0;
        size_t val_col = 1;
        int key;
        int act;
        draw_begin();
        draw_text(title, 1, NULL);
        draw_text("", 0, NULL);
        draw_field("Path", buf, cursor == 0 ? ed.cursor : strlen(buf), cursor == 0, 0, 1, &edit_y, &edit_col, &skip,
                   &val_col);
        draw_btn_row("Browse", cursor == 1, 1);
        draw_btn_row("Accept", cursor == 2, 2);
        draw_btn_row("Cancel", cursor == 3, 3);
        if (note[0])
            draw_text(note, 0, C_WARN);
        draw_text(" Arrows  Tab  Shift+Tab    Tab completes, then the next field", 0, NULL);
        draw_end();
        if (cursor == 0 && edit_y > 0)
            place_path_cursor(edit_y, edit_col);
        key = read_key();
        if (key == KEY_MOUSE && g_mouse_button == 0 && cursor == 0) {
            int id = hit_at(g_mouse_x, g_mouse_y);
            if (id == 0) {
                int rel = g_mouse_x - (int)val_col;
                if (rel < 0)
                    rel = 0;
                ed.cursor = skip + (size_t)rel;
                if (ed.cursor > strlen(buf))
                    ed.cursor = strlen(buf);
                ed.cycling = 0;
                continue;
            }
        }
        {
            int acted = mouse_adjust(key, &cursor, 4);
            if (acted == 1)
                continue;
            if (acted == 2 && cursor > 0)
                key = '\n';
            else if (acted == 2)
                continue;
        }
        if (cursor == 0) {
            act = path_key(buf, buflen, &ed, key, note, sizeof note);
            if (act == PE_ACCEPT)
                return 0;
            if (act == PE_CANCEL)
                return -1;
            if (act == PE_BROWSE) {
                if (browse_into(buf, buflen, &ed, want_dir) == 0)
                    note[0] = '\0';
                continue;
            }
            if (act == PE_STAY || act == PE_PREV)
                continue;
            if (act == PE_NEXT) {
                cursor = 1;
                continue;
            }
        }
        if (key == 0x1b || key == 'q')
            return -1;
        if (key == KEY_UP || key == 'k' || key == KEY_BTAB) {
            if (cursor > 0)
                cursor--;
            continue;
        }
        if (key == KEY_DOWN || key == 'j' || key == '\t') {
            if (cursor + 1 < 4)
                cursor++;
            continue;
        }
        if (key == '\n' || key == '\r' || key == 2) {
            if (cursor == 1) {
                if (browse_into(buf, buflen, &ed, want_dir) == 0)
                    note[0] = '\0';
            } else if (cursor == 2)
                return 0;
            else if (cursor == 3)
                return -1;
        }
    }
}

static void tui_probe_source(const char *source, fm_probe_info *probe, int *have, int *checked, char *status, size_t statuslen)
{
    char err[FM_ERR_MAX];
    int i;
    if (!source[0]) {
        *have = 0;
        status[0] = '\0';
        return;
    }
    snprintf(status, statuslen, "Probing %s", source);
    draw_begin();
    draw_text(status, 0, C_WARN);
    draw_end();
    err[0] = '\0';
    if (fm_probe(source, NULL, probe, err, sizeof err) != 0) {
        *have = 0;
        snprintf(status, statuslen, "%s", err[0] ? err : "probe failed");
        return;
    }
    *have = 1;
    for (i = 0; i < probe->table.nparts && i < FM_PART_MAX; i++)
        checked[i] = probe->table.parts[i].mount_default && !probe->table.parts[i].container;
    snprintf(status, statuslen, "%s, %d partition entr%s", probe->format, probe->table.nparts,
             probe->table.nparts == 1 ? "y" : "ies");
}

static int launch_root(const char *const *args)
{
    tui_leave();
    printf("\n");
    fm_run_root(args);
    printf("\nPress enter to return to the menu.");
    fflush(stdout);
    getchar();
    tui_enter();
    return 0;
}

static int wizard(void)
{
    char source[FM_PATH_MAX];
    char mp[FM_PATH_MAX];
    char pass[256];
    char view[80];
    char status[FM_ERR_MAX];
    char note[80];
    char probed[FM_PATH_MAX];
    fm_probe_info probe;
    struct path_ed source_ed;
    struct path_ed mp_ed;
    struct path_ed pass_ed;
    struct path_ed view_ed;
    int checked[FM_PART_MAX];
    int have_probe = 0;
    int cursor = 0;
    int scroll = 0;
    int i;

    snprintf(source, sizeof source, "%s", g_image);
    note[0] = '\0';
    probed[0] = '\0';
    mp[0] = '\0';
    pass[0] = '\0';
    view[0] = '\0';
    status[0] = '\0';
    memset(&probe, 0, sizeof probe);
    memset(&source_ed, 0, sizeof source_ed);
    memset(&mp_ed, 0, sizeof mp_ed);
    memset(&pass_ed, 0, sizeof pass_ed);
    memset(&view_ed, 0, sizeof view_ed);
    source_ed.cursor = strlen(source);
    mp_ed.cursor = strlen(mp);
    memset(checked, 0, sizeof checked);
    if (source[0]) {
        tui_probe_source(source, &probe, &have_probe, checked, status, sizeof status);
        snprintf(probed, sizeof probed, "%s", source);
    }

    for (;;) {
        typedef struct {
            int kind;
            int part;
        } row;
        row rows[FM_PART_MAX + 16];
        int nrows = 0;
        int key;
        int body;
        int visible;
        int edit_y = 0;
        size_t edit_col = 1;
        size_t shown_skip = 0;
        size_t shown_val = 1;
        char line[512];
        rows[nrows].kind = 0;
        rows[nrows].part = -1;
        nrows++;
        rows[nrows].kind = 20;
        rows[nrows].part = -1;
        nrows++;
        rows[nrows].kind = 1;
        rows[nrows].part = -1;
        nrows++;
        rows[nrows].kind = 21;
        rows[nrows].part = -1;
        nrows++;
        rows[nrows].kind = 22;
        rows[nrows].part = -1;
        nrows++;
        rows[nrows].kind = 23;
        rows[nrows].part = -1;
        nrows++;
        if (have_probe) {
            for (i = 0; i < probe.table.nparts; i++) {
                rows[nrows].kind = 6;
                rows[nrows].part = i;
                nrows++;
            }
            rows[nrows].kind = 11;
            rows[nrows].part = -1;
            nrows++;
        }
        rows[nrows].kind = 7;
        rows[nrows].part = -1;
        nrows++;
        rows[nrows].kind = 8;
        rows[nrows].part = -1;
        nrows++;
        if (cursor >= nrows)
            cursor = nrows - 1;
        draw_begin();
        draw_text(" Mount an image", 1, NULL);
        draw_text(fm_is_root() ? " running as root" : " mount, export, and unmount need root",
                  0, NULL);
        body = g_rows - 6;
        if (body < 4)
            body = 4;
        if (cursor < scroll)
            scroll = cursor;
        if (cursor >= scroll + body)
            scroll = cursor - body + 1;
        visible = 0;
        for (i = scroll; i < nrows && visible < body; i++, visible++) {
            int sel = i == cursor;
            fm_part *p;
            char sz[32];
            switch (rows[i].kind) {
            case 0:
                draw_field("Source", source, sel ? source_ed.cursor : strlen(source), sel, i, 1, sel ? &edit_y : NULL,
                           sel ? &edit_col : NULL, sel ? &shown_skip : NULL, sel ? &shown_val : NULL);
                continue;
            case 20:
                draw_btn_row("Browse", sel, i);
                continue;
            case 1:
                draw_field("Mount directory", mp[0] ? mp : "/run/media", sel ? mp_ed.cursor : strlen(mp), sel, i, 1,
                           sel ? &edit_y : NULL, sel ? &edit_col : NULL, sel ? &shown_skip : NULL,
                           sel ? &shown_val : NULL);
                continue;
            case 21:
                draw_btn_row("Browse", sel, i);
                continue;
            case 22:
                draw_field("Passphrase", pass, sel ? pass_ed.cursor : strlen(pass), sel, i, 0, sel ? &edit_y : NULL,
                           sel ? &edit_col : NULL, sel ? &shown_skip : NULL, sel ? &shown_val : NULL);
                continue;
            case 23:
                draw_field("Volume name", view, sel ? view_ed.cursor : strlen(view), sel, i, 0, sel ? &edit_y : NULL,
                           sel ? &edit_col : NULL, sel ? &shown_skip : NULL, sel ? &shown_val : NULL);
                continue;
            case 6:
                p = &probe.table.parts[rows[i].part];
                fm_human_size(p->size, sz, sizeof sz);
                snprintf(line, sizeof line, " [%c] p%-3d %8s  %-18s %s", checked[rows[i].part] ? 'x' : ' ',
                         p->number, sz, p->type_name, p->fs_guess[0] ? p->fs_guess : "");
                break;
            case 11:
                draw_btn_row("Save description", sel, i);
                continue;
            case 7:
                draw_btn_row("Mount", sel, i);
                continue;
            default:
                draw_btn_row("Back", sel, i);
                continue;
            }
            draw_item(line, sel, i);
        }
        if (note[0])
            draw_text(note, 0, C_WARN);
        else if (status[0])
            draw_text(status, 0, C_WARN);
        if (rows[cursor].kind == 0 || rows[cursor].kind == 1 || rows[cursor].kind == 22 || rows[cursor].kind == 23)
            draw_text(" Tab completes, then the next field    Up and down move    [ Browse ] lists paths", 0, NULL);
        else
            draw_text(" Arrows  Tab  Shift+Tab    Enter confirms    Space toggles    Esc back", 0, NULL);
        draw_end();
        if (edit_y > 0)
            place_path_cursor(edit_y, edit_col);
        key = read_key();
        if (key == KEY_MOUSE) {
            int id = -1;
            int kind;
            if (g_mouse_button == 64 || g_mouse_button == 65) {
                if (rows[cursor].kind == 0 && strcmp(source, probed) != 0) {
                    tui_probe_source(source, &probe, &have_probe, checked, status, sizeof status);
                    snprintf(probed, sizeof probed, "%s", source);
                }
                if (g_mouse_button == 64 && cursor > 0)
                    cursor--;
                if (g_mouse_button == 65 && cursor + 1 < nrows)
                    cursor++;
                continue;
            }
            if (g_mouse_button != 0)
                continue;
            id = hit_at(g_mouse_x, g_mouse_y);
            if (id < 0 || id >= nrows)
                continue;
            kind = rows[id].kind;
            if ((kind == 0 || kind == 1 || kind == 22 || kind == 23) && id == cursor) {
                struct path_ed *ed = kind == 0 ? &source_ed : kind == 1 ? &mp_ed : kind == 22 ? &pass_ed : &view_ed;
                const char *field = kind == 0 ? source : kind == 1 ? mp : kind == 22 ? pass : view;
                int rel = g_mouse_x - (int)shown_val;
                size_t pos;
                if (rel < 0)
                    rel = 0;
                pos = shown_skip + (size_t)rel;
                if (pos > strlen(field))
                    pos = strlen(field);
                ed->cursor = pos;
                ed->cycling = 0;
                continue;
            }
            if ((kind == 0 || kind == 1 || kind == 22 || kind == 23) && id != cursor) {
                if (rows[cursor].kind == 0 && strcmp(source, probed) != 0) {
                    tui_probe_source(source, &probe, &have_probe, checked, status, sizeof status);
                    snprintf(probed, sizeof probed, "%s", source);
                }
                cursor = id;
                continue;
            }
            if (kind == 6) {
                cursor = id;
                key = ' ';
            } else if (id == cursor) {
                key = '\n';
            } else {
                if (rows[cursor].kind == 0 && strcmp(source, probed) != 0) {
                    tui_probe_source(source, &probe, &have_probe, checked, status, sizeof status);
                    snprintf(probed, sizeof probed, "%s", source);
                }
                cursor = id;
                continue;
            }
        }
        if (rows[cursor].kind == 20 || rows[cursor].kind == 21) {
            int want_dir = rows[cursor].kind == 21;
            char *field = want_dir ? mp : source;
            struct path_ed *ed = want_dir ? &mp_ed : &source_ed;
            if (key == 0x1b || key == 'q') {
                remember_image(source);
                return 0;
            }
            if ((key == KEY_UP || key == 'k' || key == KEY_BTAB) && cursor > 0)
                cursor--;
            else if ((key == KEY_DOWN || key == 'j' || key == '\t') && cursor + 1 < nrows)
                cursor++;
            else if (key == '\n' || key == '\r' || key == 2) {
                if (browse_into(field, FM_PATH_MAX, ed, want_dir) == 0) {
                    note[0] = '\0';
                    if (!want_dir) {
                        tui_probe_source(source, &probe, &have_probe, checked, status, sizeof status);
                        snprintf(probed, sizeof probed, "%s", source);
                    }
                }
            }
            continue;
        }
        if (rows[cursor].kind == 0 || rows[cursor].kind == 1 || rows[cursor].kind == 22 || rows[cursor].kind == 23) {
            int kind = rows[cursor].kind;
            struct path_ed *ed = kind == 0 ? &source_ed : kind == 1 ? &mp_ed : kind == 22 ? &pass_ed : &view_ed;
            char *field = kind == 0 ? source : kind == 1 ? mp : kind == 22 ? pass : view;
            size_t flen = kind == 22 ? sizeof pass : kind == 23 ? sizeof view : FM_PATH_MAX;
            int act = path_key(field, flen, ed, key, note, sizeof note);
            if (act == PE_CANCEL) {
                remember_image(source);
                return 0;
            }
            if (act == PE_BROWSE) {
                int want_dir = rows[cursor].kind == 1;
                if (rows[cursor].kind != 22 && rows[cursor].kind != 23 &&
                    browse_into(field, FM_PATH_MAX, ed, want_dir) == 0) {
                    note[0] = '\0';
                    if (!want_dir) {
                        tui_probe_source(source, &probe, &have_probe, checked, status, sizeof status);
                        snprintf(probed, sizeof probed, "%s", source);
                    }
                }
                continue;
            }
            if (act == PE_STAY)
                continue;
            if (act == PE_PREV || act == PE_NEXT || act == PE_ACCEPT) {
                int kind = rows[cursor].kind;
                if (kind == 0 && strcmp(source, probed) != 0) {
                    tui_probe_source(source, &probe, &have_probe, checked, status, sizeof status);
                    snprintf(probed, sizeof probed, "%s", source);
                }
                if (act == PE_PREV && cursor > 0)
                    cursor--;
                else if (act == PE_NEXT && cursor + 1 < nrows)
                    cursor++;
                else if (act == PE_ACCEPT && kind == 1 && cursor + 1 < nrows)
                    cursor++;
                continue;
            }
        }
        if (key == '\t') {
            if (cursor + 1 < nrows)
                cursor++;
            continue;
        }
        if (key == KEY_BTAB) {
            if (cursor > 0)
                cursor--;
            continue;
        }
        if (key == 'q' || key == 0x1b) {
            remember_image(source);
            return 0;
        }
        if (key == KEY_UP || key == 'k') {
            if (cursor > 0)
                cursor--;
        } else if (key == KEY_DOWN || key == 'j') {
            if (cursor + 1 < nrows)
                cursor++;
        } else if (key == ' ') {
            int kind = rows[cursor].kind;
            if (kind == 6)
                checked[rows[cursor].part] = !checked[rows[cursor].part];
        } else if (key == 'b' || key == '\n' || key == '\r') {
            int kind = rows[cursor].kind;
            if (kind == 8) {
                remember_image(source);
                return 0;
            }
            if (kind == 11 && (key == '\n' || key == '\r')) {
                offer_save_probe(&probe);
            } else if (kind == 7 && (key == '\n' || key == '\r')) {
                const char *args[FM_PART_MAX * 2 + 16];
                char partno[FM_PART_MAX][16];
                int n = 0;
                int p;
                if (!source[0]) {
                    snprintf(status, sizeof status, "choose a source");
                    continue;
                }
                args[n++] = "mount";
                {
                    int any = 0;
                    for (p = 0; have_probe && p < probe.table.nparts && p < FM_PART_MAX; p++) {
                        if (!checked[p])
                            continue;
                        any = 1;
                        snprintf(partno[p], sizeof partno[p], "p%d,auto", probe.table.parts[p].number);
                        args[n++] = "-p";
                        args[n++] = partno[p];
                    }
                    if (have_probe && !any) {
                        snprintf(status, sizeof status, "select at least one partition");
                        continue;
                    }
                }
                if (pass[0]) {
                    args[n++] = "--passphrase";
                    args[n++] = pass;
                }
                if (view[0]) {
                    args[n++] = "--apfs-volume";
                    args[n++] = view;
                    args[n++] = "--btrfs-subvol";
                    args[n++] = view;
                    args[n++] = "--zfs-dataset";
                    args[n++] = view;
                }
                args[n++] = source;
                if (mp[0])
                    args[n++] = mp;
                args[n] = NULL;
                launch_root(args);
                remember_image(source);
                return 0;
            }
        }
    }
}

static void suggest_info_path(int kind, char *out, size_t outlen)
{
    const char *name = kind == 1 ? "info.json" : kind == 2 ? "hash.txt" : "info.txt";
    char cwd[FM_PATH_MAX];

    if (getcwd(cwd, sizeof cwd) == NULL || !cwd[0])
        snprintf(cwd, sizeof cwd, ".");
    if (strcmp(cwd, "/") == 0)
        snprintf(out, outlen, "/%s", name);
    else
        snprintf(out, outlen, "%s/%s", cwd, name);
}

/* 1: write. 0: the user left the file in place. A missing path is not a conflict. */
static int confirm_replace(const char *path)
{
    struct stat st;
    int cursor = 1;
    char line[FM_PATH_MAX + 8];

    if (!path || !path[0] || stat(path, &st) != 0 || !S_ISREG(st.st_mode))
        return 1;
    snprintf(line, sizeof line, " %s", path);
    for (;;) {
        int key;
        draw_begin();
        draw_text(" Replace existing file?", 1, NULL);
        draw_text(line, 0, C_WARN);
        draw_text("", 0, NULL);
        draw_btn_row("Replace", cursor == 0, 0);
        draw_btn_row("Back", cursor == 1, 1);
        draw_text("", 0, NULL);
        draw_text(" Arrows  Tab  Shift+Tab    Enter selects    Esc back", 0, NULL);
        draw_end();
        key = read_key();
        if (key < 0)
            return 0;
        {
            int acted = mouse_adjust(key, &cursor, 2);
            if (acted == 1)
                continue;
            if (acted == 2)
                key = '\n';
        }
        if (key == 'q' || key == 0x1b)
            return 0;
        if (key == KEY_UP || key == 'k' || key == KEY_BTAB) {
            if (cursor > 0)
                cursor--;
        } else if (key == KEY_DOWN || key == 'j' || key == '\t') {
            if (cursor + 1 < 2)
                cursor++;
        } else if (key == '\n' || key == '\r')
            return cursor == 0;
    }
}

static int write_probe_file(const fm_probe_info *probe, int kind, const char *path, char *err, size_t errlen)
{
    FILE *fp;
    int bad;
    int hashes;

    if (!path || !path[0]) {
        snprintf(err, errlen, "no file name");
        return -1;
    }
    fp = fopen(path, "w");
    if (!fp) {
        snprintf(err, errlen, "cannot write %s: %s", path, strerror(errno));
        return -1;
    }
    if (kind == 1)
        fm_write_info_json(fp, probe, NULL, NULL, NULL);
    else if (kind == 2) {
        hashes = fm_write_hashcat(fp, probe);
        if (hashes == 0) {
            fclose(fp);
            remove(path);
            snprintf(err, errlen, "no user-password hash");
            return -1;
        }
    } else
        fm_write_info_text(fp, probe, NULL, NULL, NULL);
    bad = ferror(fp);
    if (fclose(fp) != 0 || bad) {
        snprintf(err, errlen, "cannot write %s: %s", path, strerror(errno));
        return -1;
    }
    return 0;
}

static void offer_save_probe(const fm_probe_info *probe)
{
    char status[FM_PATH_MAX + 64];
    char summary[160];
    int cursor = 0;
    int saved = 0;

    status[0] = '\0';
    snprintf(summary, sizeof summary, " %s, %d volume%s", probe->format[0] ? probe->format : "image",
             probe->table.nparts, probe->table.nparts == 1 ? "" : "s");
    for (;;) {
        const char *rows[] = {"Save as text", "Save as JSON", "Save password hashes", "Back"};
        int key;
        int i;
        draw_begin();
        draw_text(" Save the description", 1, NULL);
        draw_text(probe->source, 0, NULL);
        draw_text(summary, 0, NULL);
        draw_text("", 0, NULL);
        for (i = 0; i < 4; i++)
            draw_btn_row(rows[i], i == cursor, i);
        if (status[0])
            draw_text(status, 0, saved ? C_OK : C_WARN);
        draw_text("", 0, NULL);
        draw_text(" Arrows  Tab  Shift+Tab    Enter selects    Esc back", 0, NULL);
        draw_end();
        key = read_key();
        {
            int acted = mouse_adjust(key, &cursor, 4);
            if (acted == 1)
                continue;
            if (acted == 2)
                key = '\n';
        }
        if (key < 0 || key == 'q' || key == 0x1b)
            return;
        if (key == KEY_UP || key == 'k' || key == KEY_BTAB) {
            if (cursor > 0)
                cursor--;
        } else if (key == KEY_DOWN || key == 'j' || key == '\t') {
            if (cursor + 1 < 4)
                cursor++;
        } else if ((key == '\n' || key == '\r') && cursor == 3) {
            return;
        } else if (key == '\n' || key == '\r') {
            char path[FM_PATH_MAX];
            char err[FM_ERR_MAX];
            const char *title = cursor == 1 ? " JSON file"
                                : cursor == 2 ? " Password hashes, one per line"
                                              : " Text file";
            suggest_info_path(cursor, path, sizeof path);
            if (edit_line(title, path, sizeof path, 0) != 0)
                continue;
            if (!confirm_replace(path))
                continue;
            err[0] = '\0';
            if (write_probe_file(probe, cursor, path, err, sizeof err) != 0) {
                saved = 0;
                snprintf(status, sizeof status, " %s", err[0] ? err : "cannot write the file");
            } else {
                saved = 1;
                snprintf(status, sizeof status, " saved %s", path);
            }
        }
    }
}

static int read_cursor_row(void)
{
    unsigned char c;
    int row = 0;
    int seen_esc = 0;
    int seen_br = 0;

    fputs("\033[6n", stdout);
    fflush(stdout);
    for (;;) {
        if (read_wait(&c, 200000) <= 0)
            return 1;
        if (!seen_esc) {
            if (c == 0x1b)
                seen_esc = 1;
            continue;
        }
        if (!seen_br) {
            if (c == '[')
                seen_br = 1;
            else
                seen_esc = 0;
            continue;
        }
        if (c >= '0' && c <= '9') {
            row = row * 10 + (c - '0');
            if (row > 10000)
                row = 10000;
            continue;
        }
        if (c == ';') {
            while (read_wait(&c, 200000) > 0 && c != 'R')
                ;
            return row > 0 ? row : 1;
        }
        return row > 0 ? row : 1;
    }
}

static void draw_probe_save(int start, int cursor, const char *status, int saved)
{
    const char *rows[] = {"Save as text", "Save as JSON", "Save password hashes", "Back"};
    int i;

    g_nhits = 0;
    g_line = start > 0 ? start : 1;
    for (i = 0; i < 4; i++)
        draw_btn_row(rows[i], i == cursor, i);
    if (status && status[0])
        draw_text(status, 0, saved ? C_OK : C_WARN);
    draw_text(" Arrows  Tab  Shift+Tab    Enter selects    Esc back", 0, NULL);
    draw_end();
}

/* The description stays on screen. The save question is drawn under it. */
static void probe_show_and_save(const fm_probe_info *probe)
{
    char status[FM_PATH_MAX + 64];
    int saved = 0;
    int cursor = 0;

    status[0] = '\0';
    for (;;) {
        int start;
        int picked = -1;
        tui_leave();
        fputs("\033[H\033[J", stdout);
        fm_print_probe(probe, stdout);
        fputc('\n', stdout);
        fflush(stdout);
        tui_enter();
        size_update();
        start = read_cursor_row();
        if (start + 6 > g_rows) {
            int n = start + 6 - g_rows;
            while (n-- > 0)
                fputc('\n', stdout);
            fflush(stdout);
            start = g_rows - 5;
            if (start < 1)
                start = 1;
        }
        for (;;) {
            int key;
            draw_probe_save(start, cursor, status, saved);
            key = read_key();
            if (key < 0)
                return;
            {
                int acted = mouse_adjust(key, &cursor, 4);
                if (acted == 1)
                    continue;
                if (acted == 2)
                    key = '\n';
            }
            if (key == 'q' || key == 0x1b)
                return;
            if (key == KEY_UP || key == 'k' || key == KEY_BTAB) {
                if (cursor > 0)
                    cursor--;
            } else if (key == KEY_DOWN || key == 'j' || key == '\t') {
                if (cursor + 1 < 4)
                    cursor++;
            } else if (key == '\n' || key == '\r') {
                if (cursor == 3)
                    return;
                picked = cursor;
                break;
            }
        }
        {
            char path[FM_PATH_MAX];
            char err[FM_ERR_MAX];
            const char *title = picked == 1 ? " JSON file"
                                : picked == 2 ? " Password hashes, one per line"
                                              : " Text file";
            suggest_info_path(picked, path, sizeof path);
            if (edit_line(title, path, sizeof path, 0) != 0)
                continue;
            if (!confirm_replace(path))
                continue;
            err[0] = '\0';
            if (write_probe_file(probe, picked, path, err, sizeof err) != 0) {
                saved = 0;
                snprintf(status, sizeof status, " %s", err[0] ? err : "cannot write the file");
            } else {
                saved = 1;
                snprintf(status, sizeof status, " saved %s", path);
            }
        }
    }
}

static int probe_screen(void)
{
    char source[FM_PATH_MAX];
    fm_probe_info probe;
    char err[FM_ERR_MAX];

    snprintf(source, sizeof source, "%s", g_image);
    if (edit_line(" Image path", source, sizeof source, 0) != 0)
        return 0;
    remember_image(source);
    if (!source[0])
        return 0;
    draw_begin();
    draw_text(" Probing", 0, C_TITLE);
    draw_text(source, 0, NULL);
    draw_end();
    if (access(source, R_OK) != 0) {
        const char *args[3];
        args[0] = "probe";
        args[1] = source;
        args[2] = NULL;
        launch_root(args);
        return 0;
    }
    err[0] = '\0';
    memset(&probe, 0, sizeof probe);
    if (fm_probe(source, NULL, &probe, err, sizeof err) != 0) {
        char line[FM_ERR_MAX + 16];
        int key;
        snprintf(line, sizeof line, " %s", err[0] ? err : "probe failed");
        for (;;) {
            draw_begin();
            draw_text(" Probe", 1, NULL);
            draw_text(source, 0, NULL);
            draw_text(line, 0, C_ERR);
            draw_text("", 0, NULL);
            draw_btn_row("Back", 1, 0);
            draw_end();
            key = read_key();
            if (key == '\n' || key == '\r' || key == 'q' || key == 0x1b || key < 0 || mouse_clicked(key))
                return 0;
        }
    }
    probe_show_and_save(&probe);
    return 0;
}

static int sessions_screen(void)
{
    for (;;) {
        fm_session_info info[64];
        int n = fm_sessions(info, 64);
        int cursor = 0;
        int which = 0;
        int key;
        int i;
        if (n == 0) {
            draw_begin();
            draw_text(" Sessions", 1, NULL);
            draw_text(" none", 0, NULL);
            draw_btn_row("Back", 1, 0);
            draw_end();
            key = read_key();
            if (key == 'q' || key == 0x1b || key == '\n' || mouse_clicked(key))
                return 0;
            continue;
        }
        for (;;) {
            draw_begin();
            draw_text(" Sessions", 1, NULL);
            for (i = 0; i < n; i++) {
                char line[512];
                snprintf(line, sizeof line, " %s  %s", info[i].mountpoint, info[i].source);
                draw_item(line, i == (cursor < n ? cursor : which), i);
            }
            draw_btn_row("Unmount", cursor == n, n);
            draw_btn_row("Back", cursor == n + 1, n + 1);
            draw_end();
            key = read_key();
            {
                int acted = mouse_adjust(key, &cursor, n + 2);
                if (acted == 1) {
                    if (cursor < n)
                        which = cursor;
                    continue;
                }
                if (acted == 2)
                    key = '\n';
            }
            if (cursor < n)
                which = cursor;
            if (key == 'q' || key == 0x1b)
                return 0;
            if (key == KEY_UP || key == 'k' || key == KEY_BTAB) {
                if (cursor > 0)
                    cursor--;
            } else if (key == KEY_DOWN || key == 'j' || key == '\t') {
                if (cursor + 1 < n + 2)
                    cursor++;
            } else if (key == '\n' || key == '\r') {
                int use;
                if (cursor == n + 1)
                    return 0;
                use = cursor < n ? cursor : which;
                {
                    const char *args[3];
                    args[0] = "umount";
                    args[1] = info[use].mountpoint;
                    args[2] = NULL;
                    launch_root(args);
                }
                break;
            }
        }
    }
}

static int export_screen(void)
{
    char source[FM_PATH_MAX];
    char dest[FM_PATH_MAX];
    char pass[256];
    char status[FM_ERR_MAX];
    char note[80];
    struct path_ed source_ed;
    struct path_ed dest_ed;
    struct path_ed pass_ed;
    int cursor = 0;
    int carve = 0;

    snprintf(source, sizeof source, "%s", g_image);
    dest[0] = '\0';
    pass[0] = '\0';
    status[0] = '\0';
    note[0] = '\0';
    memset(&source_ed, 0, sizeof source_ed);
    memset(&dest_ed, 0, sizeof dest_ed);
    memset(&pass_ed, 0, sizeof pass_ed);
    source_ed.cursor = strlen(source);
    for (;;) {
        int key;
        int edit_y = 0;
        size_t edit_col = 1;
        size_t shown_skip = 0;
        size_t shown_val = 1;
        int on_path = cursor == 0 || cursor == 2 || cursor == 4;
        draw_begin();
        draw_text(" Export files", 1, NULL);
        draw_text(" Copies each volume, including shadow copies, and carves the image.", 0, NULL);
        draw_text("", 0, NULL);
        draw_field("Source", source, cursor == 0 ? source_ed.cursor : strlen(source), cursor == 0, 0, 1, &edit_y,
                   &edit_col, &shown_skip, &shown_val);
        draw_btn_row("Browse", cursor == 1, 1);
        draw_field("Destination", dest, cursor == 2 ? dest_ed.cursor : strlen(dest), cursor == 2, 2, 1, &edit_y,
                   &edit_col, &shown_skip, &shown_val);
        draw_btn_row("Browse", cursor == 3, 3);
        draw_field("Passphrase", pass, cursor == 4 ? pass_ed.cursor : strlen(pass), cursor == 4, 4, 0, &edit_y,
                   &edit_col, &shown_skip, &shown_val);
        draw_btn_row(carve == 1 ? "Carving: files only" : carve == 2 ? "Carving: carve only" : "Carving: files and carve",
                     cursor == 5, 5);
        draw_btn_row("Export", cursor == 6, 6);
        draw_btn_row("Back", cursor == 7, 7);
        if (note[0])
            draw_text(note, 0, C_WARN);
        else if (status[0])
            draw_text(status, 0, C_WARN);
        draw_text("", 0, NULL);
        if (on_path)
            draw_text(" Tab completes, then the next field    Up and down move    [ Browse ] lists paths", 0, NULL);
        else
            draw_text(" Arrows  Tab  Shift+Tab    Enter confirms    Esc back", 0, NULL);
        draw_end();
        if (on_path && edit_y > 0)
            place_path_cursor(edit_y, edit_col);
        key = read_key();
        if (key < 0) {
            remember_image(source);
            return 0;
        }
        if (key == KEY_MOUSE && g_mouse_button == 0 && on_path) {
            int id = hit_at(g_mouse_x, g_mouse_y);
            if (id == cursor) {
                struct path_ed *ed = cursor == 0 ? &source_ed : cursor == 2 ? &dest_ed : &pass_ed;
                const char *field = cursor == 0 ? source : cursor == 2 ? dest : pass;
                int rel = g_mouse_x - (int)shown_val;
                size_t pos;
                if (rel < 0)
                    rel = 0;
                pos = shown_skip + (size_t)rel;
                if (pos > strlen(field))
                    pos = strlen(field);
                ed->cursor = pos;
                ed->cycling = 0;
                continue;
            }
        }
        {
            int acted = mouse_adjust(key, &cursor, 8);
            if (acted == 1)
                continue;
            if (acted == 2 && !on_path)
                key = '\n';
            else if (acted == 2)
                continue;
        }
        if (on_path) {
            struct path_ed *ed = cursor == 0 ? &source_ed : cursor == 2 ? &dest_ed : &pass_ed;
            char *field = cursor == 0 ? source : cursor == 2 ? dest : pass;
            size_t flen = cursor == 4 ? sizeof pass : FM_PATH_MAX;
            int act = path_key(field, flen, ed, key, note, sizeof note);
            if (act == PE_CANCEL) {
                remember_image(source);
                return 0;
            }
            if (act == PE_BROWSE) {
                if (cursor != 4 && browse_into(field, FM_PATH_MAX, ed, cursor == 2) == 0) {
                    note[0] = '\0';
                    status[0] = '\0';
                }
                continue;
            }
            if (act == PE_STAY)
                continue;
            if (act == PE_PREV && cursor > 0)
                cursor--;
            else if ((act == PE_NEXT || act == PE_ACCEPT) && cursor + 1 < 8)
                cursor++;
            continue;
        }
        if (cursor == 1 || cursor == 3) {
            struct path_ed *ed = cursor == 1 ? &source_ed : &dest_ed;
            char *field = cursor == 1 ? source : dest;
            if (key == 'q' || key == 0x1b) {
                remember_image(source);
                return 0;
            }
            if ((key == KEY_UP || key == 'k' || key == KEY_BTAB) && cursor > 0)
                cursor--;
            else if ((key == KEY_DOWN || key == 'j' || key == '\t') && cursor + 1 < 8)
                cursor++;
            else if (key == '\n' || key == '\r' || key == 2) {
                if (browse_into(field, FM_PATH_MAX, ed, cursor == 3) == 0) {
                    note[0] = '\0';
                    status[0] = '\0';
                }
            }
            continue;
        }
        if (key == 'q' || key == 0x1b) {
            remember_image(source);
            return 0;
        }
        if (key == KEY_UP || key == 'k' || key == KEY_BTAB) {
            if (cursor > 0)
                cursor--;
        } else if (key == KEY_DOWN || key == 'j' || key == '\t') {
            if (cursor + 1 < 8)
                cursor++;
        } else if (key == '\n' || key == '\r') {
            if (cursor == 7) {
                remember_image(source);
                return 0;
            }
            if (cursor == 5) {
                carve = (carve + 1) % 3;
                continue;
            }
            if (cursor == 6) {
                if (!source[0] || !dest[0]) {
                    snprintf(status, sizeof status, "choose an image and a destination directory");
                    continue;
                }
                {
                    const char *args[8];
                    int n = 0;
                    args[n++] = "export";
                    if (pass[0]) {
                        args[n++] = "--passphrase";
                        args[n++] = pass;
                    }
                    if (carve == 1)
                        args[n++] = "--no-carving";
                    else if (carve == 2)
                        args[n++] = "--carving-only";
                    args[n++] = source;
                    args[n++] = dest;
                    args[n] = NULL;
                    launch_root(args);
                }
                remember_image(source);
                return 0;
            }
        }
    }
}

static void help_screen(void)
{
    int key;
    draw_begin();
    draw_text(" FallbackMounter", 0, C_TITLE);
    draw_text(" ", 0, NULL);
    draw_text(" Each partition is mounted read-only on its own mount point.", 0, NULL);
    draw_text(" fallbackmounter mount IMAGE uses /run/media/<name>p1, p2, ...", 0, NULL);
    draw_text(" fallbackmounter mount IMAGE DIR uses DIR/<name>p1, DIR/<name>p2, ...", 0, NULL);
    draw_text(" Beside those mounts: <name>.raw, <name>_info.txt, <name>_info.json.", 0, NULL);
    draw_text(" fallbackmounter mount -p p1,ntfs IMAGE mounts that partition as NTFS.", 0, NULL);
    draw_text(" fallbackmounter mount -p p1,auto IMAGE mounts only that partition.", 0, NULL);
    draw_text(" fallbackmounter mount -m IMAGE IMAGE mounts several images as one session.", 0, NULL);
    draw_text(" LVM and RAID are rebuilt, and LUKS and BitLocker decrypted, first.", 0, NULL);
    draw_text(" NTFS shadow copies are rebuilt as p1s1, p1s2, ...", 0, NULL);
    draw_text(" Linux RAID and LVM are assembled across every image in a -m session.", 0, NULL);
    draw_text(" Windows dynamic disks are assembled read-only as ldm0, ldm1, ...", 0, NULL);
    draw_text(" Storage Spaces pools are identified and left unassembled.", 0, NULL);
    draw_text(" probe shows the assumed structure and can save it as text, JSON, or password hashes.", 0, NULL);
    draw_text(" The volume mounts exist only while the image is mounted.", 0, NULL);
    draw_text(" umount removes those mounts.", 0, NULL);
    draw_text(" Mount, export, and unmount need root.", 0, NULL);
    draw_text(" export IMAGE... TARGETDIR copies each volume into <image-name>/<partition>.", 0, NULL);
    draw_text(" Archives stay closed unless export is given -d 1 or more, which writes NAME._content_.", 0, NULL);
    draw_text(" export -c FILE and -s FILE write paths, metadata, MD5, and SHA1 as CSV or SQLite.", 0, NULL);
    draw_text(" Export carves the image, each partition, and unknown container files.", 0, NULL);
    draw_text(" --no-carving skips carving. --carving-only carves without copying files.", 0, NULL);
    draw_text(" Mount and export take --passphrase and --pass-list.", 0, NULL);
    draw_text(" Journal replay is disabled, so the image is not modified.", 0, NULL);
    draw_text(" There is no write-overlay cache.", 0, NULL);
    draw_text(" ", 0, NULL);
    draw_text(" Raw, split raw, block devices and EWF are read directly.", 0, NULL);
    draw_text(" qcow, vmdk, vdi, vhd, vhdx, qed, parallels, bochs and dmg are read by this program.", 0, NULL);
    draw_text(" zip, tar, rar, 7z, gzip, bzip2, xz, zstd and lz4 can be the source.", 0, NULL);
    draw_text(" An encrypted archive uses --passphrase or --pass-list.", 0, NULL);
    draw_text(" AFF is read by this program.", 0, NULL);
    draw_text(" Filesystems are read by this program. Kernel filesystem drivers are not used.", 0, NULL);
    draw_text(" Runtime needs the Linux kernel: FUSE, NBD, device-mapper, and bind mounts.", 0, NULL);
    draw_text(" ", 0, NULL);
    draw_text(" A path field is the first control. Tab completes it, then moves on.", 0, NULL);
    draw_text(" [ Browse ] opens the arrow-key list. Buttons are [ Label ].", 0, NULL);
    draw_text(" Arrows, Tab and Shift+Tab move. Enter confirms. Space toggles.", 0, NULL);
    draw_text(" A click selects. A second click confirms. The wheel moves.", 0, NULL);
    draw_text(" Keys keep working over SSH and telnet when the terminal has no mouse.", 0, NULL);
    draw_text(" ", 0, NULL);
    draw_btn_row("Back", 1, 0);
    draw_end();
    do {
        key = read_key();
    } while (key != 'q' && key != 0x1b && key != '\n' && key != '\r' && !mouse_clicked(key) && key >= 0);
}

int fm_tui_main(void)
{
    int cursor = 0;
    const char *items[] = {"Mount an image", "Probe an image", "Export files",
                           "Sessions",      "Help",           "Quit"};
    int nitems = 6;
    struct sigaction sa;

    g_color = getenv("NO_COLOR") == NULL && isatty(STDOUT_FILENO);
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_winch;
    sigaction(SIGWINCH, &sa, NULL);
    sa.sa_handler = on_int;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    tui_enter();
    for (;;) {
        int key;
        int i;
        char title[128];
        draw_begin();
        draw_banner();
        snprintf(title, sizeof title, " v%s: Mount raw and forensic images", FM_VERSION);
        draw_text(title, 0, NULL);
        draw_text("", 0, NULL);
        for (i = 0; i < nitems; i++)
            draw_btn_row(items[i], i == cursor, i);
        draw_text("", 0, NULL);
        draw_text(" Arrows  Tab  Shift+Tab    Enter selects    Esc quits", 0, NULL);
        draw_end();
        key = read_key();
        {
            int acted = mouse_adjust(key, &cursor, nitems);
            if (acted == 1)
                continue;
            if (acted == 2)
                key = '\n';
        }
        if (key == 'q' || key == 0x1b) {
            tui_leave();
            return 0;
        }
        if (key == KEY_UP || key == 'k' || key == KEY_BTAB) {
            if (cursor > 0)
                cursor--;
        } else if (key == KEY_DOWN || key == 'j' || key == '\t') {
            if (cursor + 1 < nitems)
                cursor++;
        } else if (key == '\n' || key == '\r') {
            if (cursor == 0)
                wizard();
            else if (cursor == 1)
                probe_screen();
            else if (cursor == 2)
                export_screen();
            else if (cursor == 3)
                sessions_screen();
            else if (cursor == 4)
                help_screen();
            else {
                tui_leave();
                return 0;
            }
        }
    }
}
