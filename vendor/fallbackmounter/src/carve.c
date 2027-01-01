#include "internal.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define CARVE_BOF_MAX 96
#define CARVE_EOF_MAX 48
#define CARVE_SIG_MAX 8192
#define CARVE_HIT_MAX 200000
#define CARVE_EOF_WINDOW (32ull << 20)
#define CARVE_ZIP_WINDOW (64ull << 20)
#define CARVE_HEADER_CAP (1ull << 20)
#define CARVE_BLOCK 512u

typedef struct carve_sig {
    uint8_t bof[CARVE_BOF_MAX];
    uint8_t eof[CARVE_EOF_MAX];
    uint16_t boflen;
    uint16_t eoflen;
    uint16_t eof_slack;
    uint32_t bof_back;
    uint8_t partial;
    int next;
    int id;
    char ext[12];
    char name[80];
    char puid[24];
} carve_sig;

typedef struct {
    uint64_t off;
    uint64_t end;
    int sig;
    int footer;
} carve_hit;

typedef struct {
    uint64_t start;
    uint64_t end;
    int block;
} carve_span;

static int hex_nibble(int c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static int hex_decode(const char *text, uint8_t *out, int max)
{
    int n = 0;
    int hi = -1;
    const char *s = text;

    while (*s) {
        int v;
        if (*s == ' ' || *s == '\n' || *s == '\r' || *s == '\t') {
            s++;
            continue;
        }
        v = hex_nibble((unsigned char)*s);
        if (v < 0)
            return -1;
        if (hi < 0) {
            hi = v;
        } else {
            if (n >= max)
                return -1;
            out[n++] = (uint8_t)((hi << 4) | v);
            hi = -1;
        }
        s++;
    }
    return hi < 0 ? n : -1;
}

static const char *tag_end(const char *p, const char *end)
{
    int quote = 0;
    while (p < end) {
        if (quote) {
            if (*p == quote)
                quote = 0;
        } else if (*p == '"' || *p == '\'') {
            quote = *p;
        } else if (*p == '>') {
            return p + 1;
        }
        p++;
    }
    return NULL;
}

static int attr_get(const char *start, const char *gt, const char *name, char *out, size_t outlen)
{
    size_t nlen = strlen(name);
    const char *p = start;

    out[0] = '\0';
    while (p + nlen + 3 < gt) {
        if ((p == start || p[-1] == ' ' || p[-1] == '\n' || p[-1] == '\t') && strncmp(p, name, nlen) == 0 &&
            p[nlen] == '=') {
            char q = p[nlen + 1];
            const char *v;
            size_t i = 0;
            if (q != '"' && q != '\'')
                return -1;
            v = p + nlen + 2;
            while (v < gt && *v != q && i + 1 < outlen)
                out[i++] = *v++;
            out[i] = '\0';
            return i ? 0 : -1;
        }
        p++;
    }
    return -1;
}

static const char *find_local(const char *p, const char *end, const char *local)
{
    size_t n = strlen(local);
    while (p < end) {
        const char *hit = memmem(p, (size_t)(end - p), local, n);
        const char *lt;
        char before;
        char after;
        if (!hit)
            return NULL;
        lt = hit;
        while (lt > p && lt[-1] != '<')
            lt--;
        if (lt == p || lt[-1] != '<') {
            p = hit + 1;
            continue;
        }
        before = hit == lt || hit[-1] == ':' ? 1 : 0;
        after = hit + n < end ? hit[n] : 0;
        if (before && (after == ' ' || after == '>' || after == '/' || after == '\n' || after == '\t'))
            return lt - 1;
        p = hit + 1;
    }
    return NULL;
}

static int element_text(const char *body, const char *end, const char *local, char *out, size_t outlen)
{
    const char *tag = find_local(body, end, local);
    const char *gt;
    const char *text;
    size_t i = 0;

    if (!tag)
        return -1;
    gt = tag_end(tag, end);
    if (!gt)
        return -1;
    if (gt[-2] == '/')
        return -1;
    text = gt;
    while (text < end && *text != '<' && i + 1 < outlen) {
        if (*text != ' ' && *text != '\n' && *text != '\r' && *text != '\t')
            out[i++] = *text;
        text++;
    }
    out[i] = '\0';
    return i ? 0 : -1;
}

static int same_bytes(const uint8_t *p, int n)
{
    int i;
    for (i = 1; i < n; i++) {
        if (p[i] != p[0])
            return 0;
    }
    return 1;
}

static int sig_score(const carve_sig *s)
{
    return (int)s->boflen + (s->eoflen >= 2 ? 64 : 0);
}

/* A signature whose extra sequences were not checked loses to one that was fully checked. */
static int prefer_sig(const carve_sig *cand, const carve_sig *have)
{
    if (cand->partial != have->partial)
        return !cand->partial;
    return sig_score(cand) > sig_score(have);
}

static int leaf_text(const char *gt, const char *end, char *out, size_t outlen)
{
    size_t i = 0;
    while (gt < end && *gt != '<' && i + 1 < outlen) {
        if (*gt != ' ' && *gt != '\n' && *gt != '\r' && *gt != '\t')
            out[i++] = *gt;
        gt++;
    }
    out[i] = '\0';
    return i ? 0 : -1;
}

static int ext_rank(const char *ext)
{
    static const char *pref[] = {"jpg", "jpeg", "png", "gif", "pdf", "zip", "tif", "tiff", "xml",
                                 "html", "htm", "txt", "doc", "docx", "xls", "xlsx", NULL};
    int i;
    for (i = 0; pref[i]; i++) {
        if (strcmp(ext, pref[i]) == 0)
            return i;
    }
    return 100;
}

static void apply_format(carve_sig *sigs, int n, int id, const char *name, const char *puid, const char *ext)
{
    int i;
    int rank = ext && ext[0] ? ext_rank(ext) : 100;
    for (i = 0; i < n; i++) {
        if (sigs[i].id != id)
            continue;
        if (ext && ext[0] && (!sigs[i].ext[0] || rank < ext_rank(sigs[i].ext)))
            snprintf(sigs[i].ext, sizeof sigs[i].ext, "%s", ext);
        if (!sigs[i].name[0] && name && name[0])
            snprintf(sigs[i].name, sizeof sigs[i].name, "%s", name);
        if (!sigs[i].puid[0] && puid && puid[0])
            snprintf(sigs[i].puid, sizeof sigs[i].puid, "%s", puid);
    }
}

static int load_signatures(char *xml, size_t len, carve_sig **out, int *nout, char *version, size_t versionlen)
{
    const char *end = xml + len;
    const char *p = xml;
    carve_sig *sigs = NULL;
    int n = 0;
    int cap = 0;

    version[0] = '\0';
    {
        const char *root = find_local(xml, end, "FFSignatureFile");
        char ver[16];
        const char *gt;
        if (root && (gt = tag_end(root, end)) != NULL && attr_get(root, gt, "Version", ver, sizeof ver) == 0)
            snprintf(version, versionlen, "%s", ver);
    }
    while ((p = find_local(p, end, "InternalSignature")) != NULL) {
        const char *gt = tag_end(p, end);
        const char *close;
        char idbuf[16];
        const char *cursor;
        carve_sig sig;
        int saw_bof = 0;

        if (!gt)
            break;
        close = find_local(gt, end, "InternalSignature");
        if (!close)
            close = end;
        memset(&sig, 0, sizeof sig);
        sig.next = -1;
        if (attr_get(p, gt, "ID", idbuf, sizeof idbuf) == 0)
            sig.id = atoi(idbuf);
        cursor = gt;
        while (cursor < close) {
            const char *bs = find_local(cursor, close, "ByteSequence");
            const char *bsgt;
            const char *sub;
            const char *subgt;
            char ref[24];
            char seq[CARVE_BOF_MAX * 2 + 8];
            char off[16];
            uint8_t raw[CARVE_BOF_MAX];
            int nbytes;
            int slack;
            if (!bs)
                break;
            bsgt = tag_end(bs, close);
            if (!bsgt)
                break;
            ref[0] = '\0';
            attr_get(bs, bsgt, "Reference", ref, sizeof ref);
            sub = find_local(bsgt, close, "SubSequence");
            if (!sub) {
                cursor = bsgt;
                continue;
            }
            subgt = tag_end(sub, close);
            if (!subgt || element_text(subgt, close, "Sequence", seq, sizeof seq) != 0) {
                cursor = bsgt;
                continue;
            }
            nbytes = hex_decode(seq, raw, (int)sizeof raw);
            if (strcmp(ref, "BOFoffset") == 0 && !saw_bof && nbytes >= 3 && !same_bytes(raw, nbytes)) {
                memcpy(sig.bof, raw, (size_t)nbytes);
                sig.boflen = (uint16_t)nbytes;
                off[0] = '\0';
                if (attr_get(sub, subgt, "SubSeqMinOffset", off, sizeof off) == 0) {
                    unsigned long minoff = strtoul(off, NULL, 10);
                    char maxbuf[16];
                    unsigned long maxoff = minoff;
                    if (attr_get(sub, subgt, "SubSeqMaxOffset", maxbuf, sizeof maxbuf) == 0)
                        maxoff = strtoul(maxbuf, NULL, 10);
                    if (minoff > 0 && minoff == maxoff && minoff <= 4096)
                        sig.bof_back = (uint32_t)minoff;
                }
                saw_bof = 1;
                {
                    const char *limit = find_local(bsgt, close, "ByteSequence");
                    const char *more;
                    if (!limit)
                        limit = close;
                    more = find_local(subgt, limit, "SubSequence");
                    if (!more)
                        more = find_local(subgt, limit, "LeftFragment");
                    if (!more)
                        more = find_local(subgt, limit, "RightFragment");
                    if (more)
                        sig.partial = 1;
                }
            } else if (strcmp(ref, "EOFoffset") == 0 && sig.eoflen == 0 && nbytes >= 2 && nbytes <= CARVE_EOF_MAX) {
                memcpy(sig.eof, raw, (size_t)nbytes);
                sig.eoflen = (uint16_t)nbytes;
                slack = 0;
                if (attr_get(sub, subgt, "SubSeqMaxOffset", off, sizeof off) == 0)
                    slack = atoi(off);
                if (slack < 0)
                    slack = 0;
                if (slack > 16)
                    slack = 16;
                sig.eof_slack = (uint16_t)slack;
            }
            cursor = bsgt;
        }
        if (saw_bof && (sig.eoflen >= 2 || sig.boflen >= 6 ||
                        (sig.boflen == 4 && memcmp(sig.bof, "PK\x03\x04", 4) == 0))) {
            if (n == cap) {
                int ncap = cap ? cap * 2 : 256;
                carve_sig *grown = realloc(sigs, (size_t)ncap * sizeof *sigs);
                if (!grown) {
                    free(sigs);
                    return -1;
                }
                sigs = grown;
                cap = ncap;
            }
            sigs[n++] = sig;
        }
        if (close >= end)
            break;
        p = close;
    }
    p = xml;
    while ((p = find_local(p, end, "FileFormat")) != NULL) {
        const char *gt = tag_end(p, end);
        const char *close;
        char name[80];
        char puid[24];
        const char *ic;
        if (!gt)
            break;
        if (gt[-2] == '/') {
            p = gt;
            continue;
        }
        close = find_local(gt, end, "FileFormat");
        if (!close)
            close = end;
        name[0] = '\0';
        puid[0] = '\0';
        attr_get(p, gt, "Name", name, sizeof name);
        attr_get(p, gt, "PUID", puid, sizeof puid);
        ic = gt;
        while (ic < close && (ic = find_local(ic, close, "InternalSignatureID")) != NULL) {
            const char *igt = tag_end(ic, close);
            const char *ec;
            char idbuf[16];
            int id;
            if (!igt)
                break;
            if (leaf_text(igt, close, idbuf, sizeof idbuf) != 0) {
                ic = igt;
                continue;
            }
            id = atoi(idbuf);
            apply_format(sigs, n, id, name, puid, NULL);
            ec = gt;
            while (ec < close && (ec = find_local(ec, close, "Extension")) != NULL) {
                const char *egt = tag_end(ec, close);
                char ext[12];
                if (!egt)
                    break;
                if (leaf_text(egt, close, ext, sizeof ext) == 0)
                    apply_format(sigs, n, id, name, puid, ext);
                ec = egt;
            }
            ic = igt;
        }
        if (close >= end)
            break;
        p = close;
    }
    *out = sigs;
    *nout = n;
    return 0;
}

static int build_index(carve_sig *sigs, int n, int **out)
{
    int *heads = malloc(65536u * sizeof *heads);
    int i;
    if (!heads)
        return -1;
    for (i = 0; i < 65536; i++)
        heads[i] = -1;
    for (i = 0; i < n; i++) {
        unsigned key;
        if (sigs[i].boflen < 2)
            continue;
        key = ((unsigned)sigs[i].bof[0] << 8) | sigs[i].bof[1];
        sigs[i].next = heads[key];
        heads[key] = i;
    }
    *out = heads;
    return 0;
}

static int match_here(const uint8_t *p, int avail, const carve_sig *sigs, const int *heads, int *best)
{
    int head;
    *best = -1;
    if (avail < 2)
        return 0;
    head = heads[((unsigned)p[0] << 8) | p[1]];
    while (head >= 0) {
        const carve_sig *sig = &sigs[head];
        if (sig->boflen <= avail && memcmp(p, sig->bof, sig->boflen) == 0) {
            if (*best < 0 || prefer_sig(sig, &sigs[*best]))
                *best = head;
        }
        head = sig->next;
    }
    return *best >= 0;
}

typedef struct {
    fm_carve_progress_fn fn;
    void *ctx;
    uint64_t last_ms;
} carve_prog;

static void emit_progress(carve_prog *prog, int phase, uint64_t done, uint64_t total, int files, int force);

static void emit_file(carve_prog *prog, int index, int nhits, int files, uint64_t part, uint64_t span, int force)
{
    uint64_t total = (uint64_t)(nhits > 0 ? nhits : 1) * 1000ull;
    uint64_t done = (uint64_t)index * 1000ull;
    if (span > 0) {
        if (part > span)
            part = span;
        done += part * 1000ull / span;
    }
    if (done > total)
        done = total;
    emit_progress(prog, 1, done, total, files, force);
}

static int find_bytes(fm_image *img, uint64_t from, uint64_t until, const uint8_t *pat, int n, uint64_t *found,
                      carve_prog *prog, uint64_t image_size, int files)
{
    uint8_t buf[65536 + CARVE_EOF_MAX];
    uint64_t pos = from;
    int have = 0;

    if (n <= 0 || n > CARVE_EOF_MAX || from >= until)
        return -1;
    while (pos < until) {
        size_t want = sizeof buf - (size_t)have;
        int got;
        int limit;
        int i;
        uint64_t remain = until - pos;
        if (want > remain)
            want = (size_t)remain;
        got = fm_image_pread(img, buf + have, want, pos);
        if (got < 0)
            return -1;
        if (got == 0)
            break;
        have += got;
        pos += (uint64_t)got;
        if (prog)
            emit_progress(prog, 0, pos > image_size ? image_size : pos, image_size, files, 0);
        limit = have;
        if (pos < until && have > n - 1)
            limit = have - (n - 1);
        for (i = 0; i + n <= limit; i++) {
            if (memcmp(buf + i, pat, (size_t)n) == 0) {
                *found = pos - (uint64_t)have + (uint64_t)i;
                return 0;
            }
        }
        if (pos >= until)
            break;
        {
            int keep = have - limit;
            if (keep > 0)
                memmove(buf, buf + limit, (size_t)keep);
            have = keep;
        }
    }
    return -1;
}

static uint64_t zip_end(fm_image *img, uint64_t from, uint64_t size, carve_prog *prog, int files)
{
    static const uint8_t eocd[4] = {0x50, 0x4b, 0x05, 0x06};
    uint64_t until = from + CARVE_ZIP_WINDOW;
    uint64_t cursor = from;
    if (until > size)
        until = size;
    while (cursor < until) {
        uint64_t found = 0;
        uint8_t rec[22];
        unsigned comment;
        if (find_bytes(img, cursor, until, eocd, 4, &found, prog, size, files) != 0)
            return 0;
        if (found + sizeof rec <= size && fm_image_pread(img, rec, sizeof rec, found) == (int)sizeof rec) {
            comment = (unsigned)rec[20] | ((unsigned)rec[21] << 8);
            if (found + 22ull + comment <= size)
                return found + 22ull + comment;
        }
        cursor = found + 1;
    }
    return 0;
}

static uint64_t carve_end(fm_image *img, const carve_sig *sig, uint64_t match, uint64_t size, int *footer,
                          carve_prog *prog, int files)
{
    uint64_t from;
    uint64_t until;
    uint64_t found = 0;
    *footer = 0;
    from = match + sig->boflen;
    if (from > size)
        return 0;
    if (sig->boflen == 4 && memcmp(sig->bof, "PK\x03\x04", 4) == 0) {
        uint64_t end = zip_end(img, from, size, prog, files);
        if (end) {
            *footer = 1;
            return end;
        }
    }
    if (sig->eoflen >= 2) {
        until = match + CARVE_EOF_WINDOW;
        if (until > size)
            until = size;
        if (find_bytes(img, from, until, sig->eof, sig->eoflen, &found, prog, size, files) != 0)
            return 0;
        *footer = 1;
        found += (uint64_t)sig->eoflen + sig->eof_slack;
        return found > size ? size : found;
    }
    if (sig->boflen >= 6) {
        until = match + CARVE_HEADER_CAP;
        return until > size ? size : until;
    }
    return 0;
}

static int add_hit(carve_hit **hits, int *nhits, int *cap, uint64_t off, uint64_t end, int footer, int sig,
                   const carve_sig *sigs)
{
    if (*nhits > 0 && (*hits)[*nhits - 1].off == off) {
        if (prefer_sig(&sigs[sig], &sigs[(*hits)[*nhits - 1].sig])) {
            (*hits)[*nhits - 1].sig = sig;
            (*hits)[*nhits - 1].end = end;
            (*hits)[*nhits - 1].footer = footer;
        }
        return 0;
    }
    if (*nhits >= CARVE_HIT_MAX)
        return 1;
    if (*nhits == *cap) {
        int ncap = *cap ? *cap * 2 : 1024;
        carve_hit *grown = realloc(*hits, (size_t)ncap * sizeof *grown);
        if (!grown)
            return -1;
        *hits = grown;
        *cap = ncap;
    }
    (*hits)[*nhits].off = off;
    (*hits)[*nhits].end = end;
    (*hits)[*nhits].footer = footer;
    (*hits)[*nhits].sig = sig;
    (*nhits)++;
    return 0;
}

static uint64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

static void carve_warn(const fm_mount_opts *opt, const char *line)
{
    if (!line || !line[0])
        return;
    if (opt && opt->on_info)
        opt->on_info(line, opt->info_ctx);
    else
        fprintf(stderr, "%s\n", line);
}

static void emit_progress(carve_prog *prog, int phase, uint64_t done, uint64_t total, int files, int force)
{
    fm_carve_progress st;
    uint64_t now;
    if (!prog || !prog->fn)
        return;
    now = mono_ms();
    if (!force && prog->last_ms && now - prog->last_ms < 100)
        return;
    prog->last_ms = now;
    st.phase = phase;
    st.done = done;
    st.total = total;
    st.files = files;
    prog->fn(&st, prog->ctx);
}

static void fmt_clock(char *buf, size_t len, double sec)
{
    long s = sec < 0 ? 0 : (long)(sec + 0.5);
    long h = s / 3600;
    long m = (s % 3600) / 60;
    s %= 60;
    if (h > 0)
        snprintf(buf, len, "%ld:%02ld:%02ld", h, m, s);
    else
        snprintf(buf, len, "%02ld:%02ld", m, s);
}

void fm_carve_status(char *buf, size_t len, const fm_carve_progress *st, double elapsed_sec)
{
    double pct = 0;
    char elapsed[16];
    char left[16];
    const char *phase = "scanning";

    if (!buf || len == 0)
        return;
    buf[0] = '\0';
    if (!st)
        return;
    if (st->phase != 0)
        phase = "writing";
    if (st->total > 0)
        pct = 100.0 * (double)st->done / (double)st->total;
    else if (st->phase != 0)
        pct = 100.0;
    if (pct < 0)
        pct = 0;
    if (pct > 100)
        pct = 100;
    fmt_clock(elapsed, sizeof elapsed, elapsed_sec);
    if (st->total > 0 && st->done >= st->total)
        fmt_clock(left, sizeof left, 0);
    else if (st->done > 0 && st->total > st->done && elapsed_sec >= 0.2) {
        double rate = (double)st->done / elapsed_sec;
        fmt_clock(left, sizeof left, ((double)st->total - (double)st->done) / rate);
    } else
        snprintf(left, sizeof left, "--:--");
    snprintf(buf, len, "%-8s %5.1f%%   elapsed %s   remaining %s   %d file%s", phase, pct, elapsed, left,
             st->files, st->files == 1 ? "" : "s");
}

static int volume_fs(const char *fs)
{
    static const char *skip[] = {"crypto_LUKS", "BitLocker",        "linux_raid_member", "isw_raid_member",
                                 "ddf_raid_member", "LVM2_member",   "zfs_member",        "LDM",
                                 "storage_spaces",  "swap",          "files",             NULL};
    int i;
    if (!fs || !fs[0])
        return 0;
    for (i = 0; skip[i]; i++) {
        if (strcmp(fs, skip[i]) == 0)
            return 0;
    }
    return 1;
}

static uint64_t align_up_from(uint64_t pos, uint64_t origin, uint64_t block)
{
    uint64_t rel;
    uint64_t rem;
    if (block <= 1 || pos <= origin)
        return pos;
    rel = pos - origin;
    rem = rel % block;
    if (rem == 0)
        return pos;
    if (pos > UINT64_MAX - (block - rem))
        return UINT64_MAX;
    return pos + (block - rem);
}

static int collect_spans(const char *path, const fm_mount_opts *opt, uint64_t size, carve_span **out, int *nout,
                         int *block_scan)
{
    fm_probe_info *probe = NULL;
    carve_span *spans = NULL;
    uint64_t vs[FM_PART_MAX];
    uint64_t ve[FM_PART_MAX];
    char err[FM_ERR_MAX];
    int nv = 0;
    int nspans = 0;
    int i;
    int j;
    uint64_t cursor = 0;

    *out = NULL;
    *nout = 0;
    *block_scan = 0;
    if (size == 0)
        return 0;
    probe = calloc(1, sizeof *probe);
    spans = calloc((size_t)FM_PART_MAX * 2 + 2, sizeof *spans);
    if (!probe || !spans) {
        free(probe);
        free(spans);
        return -1;
    }
    err[0] = '\0';
    if (fm_probe(path, opt, probe, err, sizeof err) == 0) {
        for (i = 0; i < probe->table.nparts && nv < FM_PART_MAX; i++) {
            const fm_part *p = &probe->table.parts[i];
            uint64_t start;
            uint64_t end;
            if (p->container || p->data_off >= p->size || !volume_fs(p->fs_guess))
                continue;
            start = p->start + p->data_off;
            end = p->start + p->size;
            if (start >= size)
                continue;
            if (end > size)
                end = size;
            if (end <= start)
                continue;
            vs[nv] = start;
            ve[nv] = end;
            nv++;
        }
    }
    free(probe);
    for (i = 0; i < nv; i++) {
        for (j = i + 1; j < nv; j++) {
            if (vs[j] < vs[i]) {
                uint64_t tmp = vs[i];
                vs[i] = vs[j];
                vs[j] = tmp;
                tmp = ve[i];
                ve[i] = ve[j];
                ve[j] = tmp;
            }
        }
    }
    for (i = 0; i < nv; i++) {
        if (i > 0 && vs[i] <= ve[i - 1]) {
            if (ve[i] > ve[i - 1])
                ve[i - 1] = ve[i];
            vs[i] = vs[i - 1];
            ve[i] = ve[i - 1];
        }
    }
    for (i = 0; i < nv; i++) {
        if (i > 0 && vs[i] == vs[i - 1])
            continue;
        if (vs[i] > cursor) {
            spans[nspans].start = cursor;
            spans[nspans].end = vs[i];
            spans[nspans].block = 1;
            nspans++;
        }
        spans[nspans].start = vs[i];
        spans[nspans].end = ve[i];
        spans[nspans].block = (int)CARVE_BLOCK;
        nspans++;
        *block_scan = 1;
        cursor = ve[i];
    }
    if (cursor < size) {
        spans[nspans].start = cursor;
        spans[nspans].end = size;
        spans[nspans].block = 1;
        nspans++;
    }
    if (nspans == 0) {
        spans[nspans].start = 0;
        spans[nspans].end = size;
        spans[nspans].block = 1;
        nspans++;
    }
    *out = spans;
    *nout = nspans;
    return 0;
}

static int scan_hits(fm_image *img, const carve_sig *sigs, const int *heads, carve_hit **hits, int *nhits,
                     int *truncated, carve_prog *prog, const fm_mount_opts *opt, const carve_span *spans, int nspans)
{
    enum { WIN = 1 << 20 };
    uint8_t *buf = malloc(WIN);
    uint64_t size = fm_image_size(img);
    uint64_t win_base = 0;
    uint64_t reported = 0;
    int fill = 0;
    int cap = 0;
    int rc = 0;
    int s;

    *hits = NULL;
    *nhits = 0;
    *truncated = 0;
    if (!buf)
        return -1;
    if (size == 0) {
        emit_progress(prog, 0, 1, 1, 0, 1);
        free(buf);
        return 0;
    }
    emit_progress(prog, 0, 0, size, 0, 1);
    for (s = 0; s < nspans; s++) {
        uint64_t pos = spans[s].start;
        uint64_t origin = spans[s].start;
        uint64_t step = spans[s].block > 1 ? (uint64_t)spans[s].block : 1;
        while (pos < spans[s].end) {
            int best = -1;
            int avail;
            uint64_t next;
            {
                uint64_t need = CARVE_BOF_MAX;
                if (pos >= size)
                    break;
                if (pos + need > size)
                    need = size - pos;
                if (pos < win_base || pos + need > win_base + (uint64_t)fill) {
                size_t want = WIN;
                int got;
                if ((uint64_t)want > size - pos)
                    want = (size_t)(size - pos);
                got = fm_image_pread(img, buf, want, pos);
                if (got < 0) {
                    char msg[160];
                    snprintf(msg, sizeof msg, "cannot read image at offset %llu", (unsigned long long)pos);
                    carve_warn(opt, msg);
                    next = pos + (want > step ? want : step);
                    if (next <= pos || next > spans[s].end)
                        next = spans[s].end;
                    pos = next;
                    fill = 0;
                    continue;
                }
                if (got == 0)
                    break;
                win_base = pos;
                fill = got;
                }
            }
            avail = fill - (int)(pos - win_base);
            if (match_here(buf + (pos - win_base), avail, sigs, heads, &best)) {
                int footer = 0;
                uint64_t end = carve_end(img, &sigs[best], pos, size, &footer, prog, *nhits);
                int add;
                if (end <= pos)
                    end = 0;
                if (end > pos) {
                    add = add_hit(hits, nhits, &cap, pos, end, footer, best, sigs);
                    if (add < 0) {
                        carve_warn(opt, "cannot store another carved file");
                        *truncated = 1;
                        rc = 0;
                        goto done;
                    }
                    if (add > 0) {
                        *truncated = 1;
                        goto done;
                    }
                    next = step > 1 ? align_up_from(end, origin, step) : end;
                    if (next <= pos)
                        next = pos + step;
                } else {
                    next = pos + step;
                }
            } else {
                next = pos + step;
            }
            if (next <= pos)
                next = spans[s].end;
            if (next > spans[s].end)
                next = spans[s].end;
            pos = next;
            if (pos < reported || pos - reported >= 65536 || pos >= spans[s].end) {
                emit_progress(prog, 0, pos > size ? size : pos, size, *nhits, pos >= size);
                reported = pos;
            }
        }
    }
    emit_progress(prog, 0, size, size, *nhits, 1);
done:
    free(buf);
    return rc;
}

static int hit_cmp(const void *a, const void *b)
{
    const carve_hit *x = a;
    const carve_hit *y = b;
    if (x->off < y->off)
        return -1;
    if (x->off > y->off)
        return 1;
    return 0;
}

static void clean_ext(char *ext, size_t len, const char *in)
{
    size_t j = 0;
    size_t i;
    for (i = 0; in && in[i] && j + 1 < len && j < 8; i++) {
        unsigned char c = (unsigned char)in[i];
        if (isalnum(c))
            ext[j++] = (char)tolower(c);
    }
    if (j == 0)
        snprintf(ext, len, "bin");
    else
        ext[j] = '\0';
}

static int write_range(fm_image *img, uint64_t start, uint64_t end, const char *path, carve_prog *prog, int index,
                       int nhits, int files)
{
    uint8_t buf[1 << 16];
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    uint64_t off = start;
    uint64_t span = end > start ? end - start : 1;
    if (fd < 0)
        return -1;
    while (off < end) {
        size_t n = sizeof buf;
        int got;
        size_t put = 0;
        if ((uint64_t)n > end - off)
            n = (size_t)(end - off);
        got = fm_image_pread(img, buf, n, off);
        if (got <= 0) {
            close(fd);
            unlink(path);
            return -1;
        }
        while (put < (size_t)got) {
            ssize_t w = write(fd, buf + put, (size_t)got - put);
            if (w < 0) {
                if (errno == EINTR)
                    continue;
                close(fd);
                unlink(path);
                return -1;
            }
            if (w == 0) {
                close(fd);
                unlink(path);
                return -1;
            }
            put += (size_t)w;
        }
        off += (uint64_t)got;
        if (prog)
            emit_file(prog, index, nhits, files, off - start, span, 0);
    }
    if (close(fd) != 0) {
        unlink(path);
        return -1;
    }
    return 0;
}

static int locate_signatures(char *out, size_t outlen);

int fm_find_pronom(char *out, size_t outlen)
{
    return locate_signatures(out, outlen);
}

static int locate_signatures(char *out, size_t outlen)
{
    const char *env = getenv("FALLBACKMOUNTER_PRONOM");
    char exe[FM_PATH_MAX];
    ssize_t n;
    const char *cands[10];
    char beside[FM_PATH_MAX];
    char installed[FM_PATH_MAX];
    char visualizer[FM_PATH_MAX];
    int i;

    if (env && env[0] && access(env, R_OK) == 0) {
        snprintf(out, outlen, "%s", env);
        return 0;
    }
    beside[0] = '\0';
    installed[0] = '\0';
    visualizer[0] = '\0';
    n = readlink("/proc/self/exe", exe, sizeof exe - 1);
    if (n > 0) {
        char *slash;
        exe[n] = '\0';
        slash = strrchr(exe, '/');
        if (slash) {
            *slash = '\0';
            snprintf(beside, sizeof beside, "%s/share/pronom-binary-signature.xml", exe);
            snprintf(installed, sizeof installed, "%s/../share/fallbackmounter/pronom-binary-signature.xml", exe);
            snprintf(visualizer, sizeof visualizer, "%s/../share/fallbackvisualizer/pronom-binary-signature.xml", exe);
        }
    }
    cands[0] = beside;
    cands[1] = visualizer;
    cands[2] = installed;
    cands[3] = "share/pronom-binary-signature.xml";
    cands[4] = "vendor/fallbackmounter/share/pronom-binary-signature.xml";
    cands[5] = "/usr/local/share/fallbackvisualizer/pronom-binary-signature.xml";
    cands[6] = "/usr/share/fallbackvisualizer/pronom-binary-signature.xml";
    cands[7] = "/usr/local/share/fallbackmounter/pronom-binary-signature.xml";
    cands[8] = "/usr/share/fallbackmounter/pronom-binary-signature.xml";
    cands[9] = NULL;
    for (i = 0; cands[i]; i++) {
        if (cands[i][0] && access(cands[i], R_OK) == 0) {
            snprintf(out, outlen, "%s", cands[i]);
            return 0;
        }
    }
    return -1;
}

int fm_carve(const char *source, const char *dest, const char *sigfile, FILE *list,
             fm_carve_progress_fn on_progress, void *progress_ctx, fm_carve_report *rep,
             const fm_mount_opts *opt, char *err, size_t errlen)
{
    char path[FM_PATH_MAX];
    char resolved[FM_PATH_MAX];
    char work[] = "/tmp/fmnt-carve-XXXXXX";
    char opened[FM_PATH_MAX];
    char note[FM_ERR_MAX];
    int is_tree = 0;
    int have_work = 0;
    char *xml = NULL;
    FILE *sf = NULL;
    FILE *manifest = NULL;
    fm_image *img = NULL;
    carve_sig *sigs = NULL;
    carve_span *spans = NULL;
    int *heads = NULL;
    carve_hit *hits = NULL;
    struct stat st;
    long sz;
    int nsigs = 0;
    int nhits = 0;
    int truncated = 0;
    int files = 0;
    int nspans = 0;
    int block_scan = 0;
    int i;
    uint64_t covered = 0;
    char version[16];
    carve_prog progress;

    memset(&progress, 0, sizeof progress);
    progress.fn = on_progress;
    progress.ctx = progress_ctx;

    if (rep)
        memset(rep, 0, sizeof *rep);
    if (!source || !dest) {
        snprintf(err, errlen, "missing image or destination");
        return -1;
    }
    if (sigfile && sigfile[0])
        snprintf(path, sizeof path, "%s", sigfile);
    else if (locate_signatures(path, sizeof path) != 0) {
        snprintf(err, errlen, "PRONOM signature file not found (set FALLBACKMOUNTER_PRONOM)");
        return -1;
    }
    sf = fopen(path, "r");
    if (!sf) {
        snprintf(err, errlen, "cannot read %s: %s", path, strerror(errno));
        return -1;
    }
    if (fseek(sf, 0, SEEK_END) != 0 || (sz = ftell(sf)) < 0 || sz > 64L * 1024 * 1024) {
        fclose(sf);
        snprintf(err, errlen, "signature file is unusable");
        return -1;
    }
    rewind(sf);
    xml = malloc((size_t)sz + 1);
    if (!xml || fread(xml, 1, (size_t)sz, sf) != (size_t)sz) {
        free(xml);
        fclose(sf);
        snprintf(err, errlen, "cannot load signature file");
        return -1;
    }
    xml[sz] = '\0';
    fclose(sf);
    if (load_signatures(xml, (size_t)sz, &sigs, &nsigs, version, sizeof version) != 0 || nsigs == 0) {
        free(xml);
        free(sigs);
        snprintf(err, errlen, "no usable signatures in %s", path);
        return -1;
    }
    free(xml);
    if (build_index(sigs, nsigs, &heads) != 0) {
        free(sigs);
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    if (fm_realpath(source, resolved, sizeof resolved) != 0) {
        snprintf(err, errlen, "cannot resolve %s: %s", source, strerror(errno));
        goto fail;
    }
    if (!mkdtemp(work)) {
        snprintf(err, errlen, "cannot create a work directory: %s", strerror(errno));
        goto fail;
    }
    have_work = 1;
    if (fm_unwrap(resolved, work, opt, opened, sizeof opened, &is_tree, path, sizeof path, note, sizeof note, err,
                  errlen) != 0)
        goto fail;
    img = fm_image_open(is_tree ? resolved : opened, is_tree ? "raw" : NULL, err, errlen);
    if (!img)
        goto fail;
    if (stat(dest, &st) != 0) {
        if (fm_mkdir_p(dest, 0755) != 0) {
            snprintf(err, errlen, "cannot create %s: %s", dest, strerror(errno));
            goto fail;
        }
        chmod(dest, 0755);
    } else if (!S_ISDIR(st.st_mode)) {
        snprintf(err, errlen, "%s is not a directory", dest);
        goto fail;
    } else if (fm_dir_empty(dest) != 1) {
        snprintf(err, errlen, "%s is not empty", dest);
        goto fail;
    }
    if (collect_spans(is_tree ? resolved : opened, opt, fm_image_size(img), &spans, &nspans, &block_scan) != 0) {
        snprintf(err, errlen, "out of memory");
        goto fail;
    }
    {
        char human[32];
        char msg[FM_PATH_MAX + 192];
        fm_human_size(fm_image_size(img), human, sizeof human);
        if (block_scan)
            snprintf(msg, sizeof msg, "scanning %s, %s, %d signatures, volume headers every %u bytes", resolved, human,
                     nsigs, CARVE_BLOCK);
        else
            snprintf(msg, sizeof msg, "scanning %s, %s, %d signatures", resolved, human, nsigs);
        carve_warn(opt, msg);
    }
    if (scan_hits(img, sigs, heads, &hits, &nhits, &truncated, &progress, opt, spans, nspans) != 0) {
        snprintf(err, errlen, "cannot scan %s", resolved);
        goto fail;
    }
    if (nhits > 1)
        qsort(hits, (size_t)nhits, sizeof *hits, hit_cmp);
    snprintf(path, sizeof path, "%s/manifest.tsv", dest);
    manifest = fopen(path, "w");
    if (!manifest) {
        char msg[FM_PATH_MAX + 64];
        snprintf(msg, sizeof msg, "cannot write %s: %s", path, strerror(errno));
        carve_warn(opt, msg);
    } else {
        fprintf(manifest, "index\toffset\tlength\thow\tpuid\tformat\tfile\n");
    }
    {
        char msg[FM_PATH_MAX + 80];
        snprintf(msg, sizeof msg, "writing %d match%s from %s", nhits, nhits == 1 ? "" : "es", resolved);
        carve_warn(opt, msg);
    }
    if (nhits > 0)
        emit_progress(&progress, 1, 0, (uint64_t)nhits * 1000ull, 0, 1);
    for (i = 0; i < nhits; i++) {
        const carve_sig *sig = &sigs[hits[i].sig];
        uint64_t start = hits[i].off;
        uint64_t end = hits[i].end;
        int footer = hits[i].footer;
        char ext[12];
        char file[64];
        char out[FM_PATH_MAX];
        if (sig->bof_back && start >= sig->bof_back)
            start -= sig->bof_back;
        if (start < covered)
            goto next_hit;
        if (end <= hits[i].off || end <= start || (!footer && end - start < 32))
            goto next_hit;
        clean_ext(ext, sizeof ext, sig->ext);
        snprintf(file, sizeof file, "%06d_%llx.%s", files + 1, (unsigned long long)start, ext);
        snprintf(out, sizeof out, "%s/%s", dest, file);
        if (strlen(dest) + strlen(file) + 2 >= sizeof out) {
            carve_warn(opt, "cannot write carved file: destination path is too long");
            goto next_hit;
        }
        if (write_range(img, start, end, out, &progress, i, nhits, files) != 0) {
            char msg[FM_PATH_MAX + 64];
            snprintf(msg, sizeof msg, "cannot write %s: %s", out, strerror(errno));
            carve_warn(opt, msg);
            goto next_hit;
        }
        files++;
        if (footer)
            covered = end;
        if (manifest)
            fprintf(manifest, "%d\t%llu\t%llu\t%s\t%s\t%s\t%s\n", files, (unsigned long long)start,
                    (unsigned long long)(end - start), footer ? "footer" : "bounded", sig->puid, sig->name, file);
        if (list)
            fprintf(list, "%s  offset %llu  length %llu  %s  %s\n", file, (unsigned long long)start,
                    (unsigned long long)(end - start), footer ? "footer" : "bounded",
                    sig->name[0] ? sig->name : sig->puid);
    next_hit:
        emit_progress(&progress, 1, (uint64_t)(i + 1) * 1000ull, (uint64_t)(nhits > 0 ? nhits : 1) * 1000ull, files,
                      i + 1 == nhits);
    }
    fclose(manifest);
    manifest = NULL;
    {
        uid_t uid;
        gid_t gid;
        DIR *owned;
        struct dirent *de;
        fm_invoking_user(&uid, &gid);
        chown(dest, uid, gid);
        chmod(dest, 0755);
        owned = opendir(dest);
        if (owned) {
            while ((de = readdir(owned)) != NULL) {
                char owned_path[FM_PATH_MAX];
                struct stat owned_st;
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
                    continue;
                if (snprintf(owned_path, sizeof owned_path, "%s/%s", dest, de->d_name) >= (int)sizeof owned_path)
                    continue;
                if (lstat(owned_path, &owned_st) != 0)
                    continue;
                chown(owned_path, uid, gid);
                if (!S_ISLNK(owned_st.st_mode))
                    chmod(owned_path, S_ISDIR(owned_st.st_mode) ? 0755 : 0644);
            }
            closedir(owned);
        }
    }
    fm_image_close(img);
    if (have_work)
        fm_rm_tree(work);
    free(heads);
    free(spans);
    free(sigs);
    free(hits);
    if (rep) {
        rep->files = files;
        rep->patterns = nsigs;
        rep->truncated = truncated;
        snprintf(rep->version, sizeof rep->version, "%s", version);
    }
    return 0;
fail:
    if (manifest)
        fclose(manifest);
    if (img)
        fm_image_close(img);
    if (have_work)
        fm_rm_tree(work);
    free(heads);
    free(spans);
    free(sigs);
    free(hits);
    return -1;
}
