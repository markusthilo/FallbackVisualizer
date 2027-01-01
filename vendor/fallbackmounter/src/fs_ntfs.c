#include "internal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* In-tree NTFS reader. Layout follows the public NTFS on-disk description
   used by forensic tools. The volume is opened read-only. $LogFile is not
   replayed, so a dirty or hibernated volume is shown as it sits on disk.
   A bad MFT record or index entry is skipped. */

#define NT_ROOT 5u
#define AT_STANDARD 0x10u
#define AT_FILENAME 0x30u
#define AT_DATA 0x80u
#define AT_INDEX_ROOT 0x90u
#define AT_INDEX_ALLOC 0xa0u
#define AT_REPARSE 0xc0u
#define AT_END 0xffffffffu
#define MAX_RUNS 4096
#define MAX_PATH 64
#define MAX_REC 4096

typedef struct nt_run {
    int64_t vcn;
    int64_t lcn;
    int64_t len;
} nt_run;

typedef struct nt_file {
    uint64_t mft;
    uint64_t size;
} nt_file;

typedef struct nt_fs {
    int fd;
    uint32_t bps;
    uint32_t spc;
    uint32_t cluster;
    uint32_t rec_size;
    uint32_t idx_size;
    uint64_t mft_off;
    uint64_t size;
    nt_run *mft_runs;
    int nmft;
    nt_file *open[64];
    int nopen;
} nt_fs;

static int pread_full(int fd, void *buf, size_t n, off_t off)
{
    uint8_t *p = buf;
    size_t got = 0;
    while (got < n) {
        ssize_t r = pread(fd, p + got, n - got, off + (off_t)got);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (r == 0)
            return -1;
        got += (size_t)r;
    }
    return 0;
}

static int64_t signed_le(const uint8_t *p, int n)
{
    uint64_t v = 0;
    int i;
    if (n <= 0 || n > 8)
        return 0;
    for (i = 0; i < n; i++)
        v |= (uint64_t)p[i] << (8 * i);
    if (n < 8 && (p[n - 1] & 0x80))
        v |= ~0ull << (8 * n);
    return (int64_t)v;
}

static int parse_runs(const uint8_t *p, size_t n, nt_run *runs, int cap, int *nout)
{
    size_t i = 0;
    int64_t vcn = 0;
    int64_t lcn = 0;
    int count = 0;
    while (i < n && p[i]) {
        int len_sz = p[i] & 0x0f;
        int off_sz = p[i] >> 4;
        int64_t len;
        if (len_sz == 0 || len_sz > 8 || off_sz > 8 || i + 1 + (size_t)len_sz + (size_t)off_sz > n)
            return -1;
        len = signed_le(p + i + 1, len_sz);
        if (len <= 0)
            return -1;
        i += 1 + (size_t)len_sz;
        if (off_sz)
            lcn += signed_le(p + i, off_sz);
        if (count >= cap)
            return -1;
        runs[count].vcn = vcn;
        runs[count].lcn = off_sz ? lcn : -1;
        runs[count].len = len;
        count++;
        vcn += len;
        i += (size_t)off_sz;
    }
    *nout = count;
    return 0;
}

static int apply_fixup(uint8_t *rec, uint32_t size, uint32_t bps)
{
    uint16_t usa = fm_le16(rec + 4);
    uint16_t n = fm_le16(rec + 6);
    uint16_t i;
    if (usa < 8 || n == 0 || (uint32_t)usa + (uint32_t)n * 2 > size)
        return -1;
    if ((uint32_t)(n - 1) * bps > size)
        return -1;
    for (i = 1; i < n; i++) {
        uint32_t end = (uint32_t)i * bps;
        if (end < 2 || end > size)
            return -1;
        rec[end - 2] = rec[usa + i * 2];
        rec[end - 1] = rec[usa + i * 2 + 1];
    }
    return 0;
}

static int read_clusters(const nt_fs *fs, const nt_run *runs, int nruns, uint64_t vcn, uint8_t *buf, uint32_t clusters)
{
    uint32_t done = 0;
    while (done < clusters) {
        int i;
        int found = 0;
        for (i = 0; i < nruns; i++) {
            if ((int64_t)(vcn + done) >= runs[i].vcn && (int64_t)(vcn + done) < runs[i].vcn + runs[i].len) {
                uint32_t chunk = (uint32_t)(runs[i].vcn + runs[i].len - (int64_t)(vcn + done));
                uint64_t off;
                if (chunk > clusters - done)
                    chunk = clusters - done;
                if (runs[i].lcn < 0) {
                    memset(buf + done * fs->cluster, 0, chunk * fs->cluster);
                } else {
                    off = (uint64_t)(runs[i].lcn + ((int64_t)(vcn + done) - runs[i].vcn)) * fs->cluster;
                    if (off + (uint64_t)chunk * fs->cluster > fs->size)
                        return -1;
                    if (pread_full(fs->fd, buf + done * fs->cluster, chunk * fs->cluster, (off_t)off) != 0)
                        return -1;
                }
                done += chunk;
                found = 1;
                break;
            }
        }
        if (!found)
            return -1;
    }
    return 0;
}

static int read_mft_bytes(const nt_fs *fs, uint64_t off, uint8_t *buf, uint32_t n)
{
    uint64_t vcn;
    uint32_t inner;
    uint8_t *tmp;
    uint32_t clusters;
    if (!fs->mft_runs || fs->nmft <= 0)
        return -1;
    vcn = off / fs->cluster;
    inner = (uint32_t)(off % fs->cluster);
    clusters = (inner + n + fs->cluster - 1) / fs->cluster;
    tmp = malloc((size_t)clusters * fs->cluster);
    if (!tmp)
        return -1;
    if (read_clusters(fs, fs->mft_runs, fs->nmft, vcn, tmp, clusters) != 0) {
        free(tmp);
        return -1;
    }
    memcpy(buf, tmp + inner, n);
    free(tmp);
    return 0;
}

static int load_record(const nt_fs *fs, uint64_t mft, uint8_t *rec)
{
    uint64_t off = mft * fs->rec_size;
    if (fs->mft_runs)
        return read_mft_bytes(fs, off, rec, fs->rec_size) == 0 && memcmp(rec, "FILE", 4) == 0 &&
                       apply_fixup(rec, fs->rec_size, fs->bps) == 0
                   ? 0
                   : -1;
    if (fs->mft_off + off + fs->rec_size > fs->size)
        return -1;
    if (pread_full(fs->fd, rec, fs->rec_size, (off_t)(fs->mft_off + off)) != 0)
        return -1;
    if (memcmp(rec, "FILE", 4) != 0)
        return -1;
    return apply_fixup(rec, fs->rec_size, fs->bps);
}

static const uint8_t *find_attr(const uint8_t *rec, uint32_t rec_size, uint32_t type, const char *name)
{
    uint16_t off = fm_le16(rec + 20);
    int hops = 0;
    while ((uint32_t)off + 16 <= rec_size && hops++ < 128) {
        uint32_t atype = fm_le32(rec + off);
        uint32_t alen = fm_le32(rec + off + 4);
        uint8_t nlen = rec[off + 9];
        uint16_t noff = fm_le16(rec + off + 10);
        if (atype == AT_END)
            break;
        if (alen < 16 || off + alen > rec_size)
            break;
        if (atype == type) {
            if (!name && nlen == 0)
                return rec + off;
            if (name && nlen == strlen(name)) {
                char tmp[64];
                unsigned i;
                if ((uint32_t)noff + (uint32_t)nlen * 2 > alen)
                    return NULL;
                for (i = 0; i < nlen && i + 1 < sizeof tmp; i++)
                    tmp[i] = (char)rec[off + noff + i * 2];
                tmp[i] = '\0';
                if (strcmp(tmp, name) == 0)
                    return rec + off;
            }
        }
        off = (uint16_t)(off + alen);
    }
    return NULL;
}

static int attr_runs(const uint8_t *attr, nt_run *runs, int cap, int *n, uint64_t *size)
{
    uint32_t alen = fm_le32(attr + 4);
    uint16_t run_off;
    if (!attr[8])
        return -1;
    run_off = fm_le16(attr + 32);
    if (run_off >= alen)
        return -1;
    *size = fm_le64(attr + 48);
    return parse_runs(attr + run_off, alen - run_off, runs, cap, n);
}

static int utf16_to_utf8(const uint8_t *src, unsigned nchars, char *out, size_t outlen)
{
    size_t o = 0;
    unsigned i;
    for (i = 0; i < nchars; i++) {
        unsigned c = src[i * 2] | (src[i * 2 + 1] << 8);
        if (c < 0x80) {
            if (o + 1 >= outlen)
                break;
            out[o++] = (char)c;
        } else if (c < 0x800) {
            if (o + 2 >= outlen)
                break;
            out[o++] = (char)(0xc0 | (c >> 6));
            out[o++] = (char)(0x80 | (c & 0x3f));
        } else {
            if (o + 3 >= outlen)
                break;
            out[o++] = (char)(0xe0 | (c >> 12));
            out[o++] = (char)(0x80 | ((c >> 6) & 0x3f));
            out[o++] = (char)(0x80 | (c & 0x3f));
        }
    }
    out[o] = '\0';
    return (int)o;
}

static int name_eq(const char *a, const char *b)
{
    while (*a && *b) {
        unsigned ca = (unsigned char)*a++;
        unsigned cb = (unsigned char)*b++;
        if (ca >= 'A' && ca <= 'Z')
            ca += 32;
        if (cb >= 'A' && cb <= 'Z')
            cb += 32;
        if (ca != cb)
            return 0;
    }
    return *a == *b;
}

static int walk_index(const nt_fs *fs, const uint8_t *rec, const char *want, uint64_t *found,
                      int (*cb)(void *, const char *), void *user);

static int walk_index_block(const uint8_t *block, uint32_t size, const char *want, uint64_t *found,
                            int (*cb)(void *, const char *), void *user)
{
    uint32_t off;
    int hops = 0;
    if (size < 32 || memcmp(block, "INDX", 4) != 0)
        return 0;
    off = 24 + fm_le32(block + 24);
    while (off + 16 <= size && hops++ < 4096) {
        uint16_t elen = fm_le16(block + off + 8);
        uint16_t klen = fm_le16(block + off + 10);
        uint16_t flags = fm_le16(block + off + 12);
        if (elen < 16 || off + elen > size)
            break;
        if (flags & 2)
            break;
        if (klen >= 66 && off + 16 + klen <= size) {
            const uint8_t *fn = block + off + 16;
            unsigned nlen = fn[64];
            unsigned ns = fn[65];
            char name[512];
            if (ns != 2 && nlen && 66 + nlen * 2 <= klen) {
                utf16_to_utf8(fn + 66, nlen, name, sizeof name);
                if (want && name_eq(name, want)) {
                    *found = fm_le64(block + off) & 0x0000ffffffffffffull;
                    return 1;
                }
                if (cb && strcmp(name, ".") != 0 && strcmp(name, "..") != 0 && cb(user, name) != 0)
                    return 1;
            }
        }
        off += elen;
    }
    return 0;
}

static int walk_index(const nt_fs *fs, const uint8_t *rec, const char *want, uint64_t *found,
                      int (*cb)(void *, const char *), void *user)
{
    const uint8_t *root = find_attr(rec, fs->rec_size, AT_INDEX_ROOT, "$I30");
    const uint8_t *alloc = find_attr(rec, fs->rec_size, AT_INDEX_ALLOC, "$I30");
    if (!root)
        root = find_attr(rec, fs->rec_size, AT_INDEX_ROOT, NULL);
    if (!root || root[8])
        return 0;
    {
        uint16_t voff = fm_le16(root + 20);
        uint32_t vlen = fm_le32(root + 16);
        const uint8_t *val;
        uint32_t eoff;
        int hops = 0;
        if ((uint64_t)voff + vlen > fm_le32(root + 4) || vlen < 32)
            return 0;
        val = root + voff;
        eoff = 16 + fm_le32(val + 16);
        while (eoff + 16 <= vlen && hops++ < 4096) {
            uint16_t elen = fm_le16(val + eoff + 8);
            uint16_t klen = fm_le16(val + eoff + 10);
            uint16_t flags = fm_le16(val + eoff + 12);
            if (elen < 16 || eoff + elen > vlen)
                break;
            if (flags & 2)
                break;
            if (klen >= 66 && eoff + 16 + klen <= vlen) {
                const uint8_t *fn = val + eoff + 16;
                unsigned nlen = fn[64];
                unsigned ns = fn[65];
                char name[512];
                if (ns != 2 && nlen && 66 + nlen * 2 <= klen) {
                    utf16_to_utf8(fn + 66, nlen, name, sizeof name);
                    if (want && name_eq(name, want)) {
                        *found = fm_le64(val + eoff) & 0x0000ffffffffffffull;
                        return 1;
                    }
                    if (cb && strcmp(name, ".") != 0 && strcmp(name, "..") != 0 && cb(user, name) != 0)
                        return 1;
                }
            }
            eoff += elen;
        }
    }
    if (alloc && alloc[8]) {
        nt_run runs[MAX_RUNS];
        int nruns = 0;
        uint64_t asize = 0;
        uint8_t *block;
        uint64_t off = 0;
        if (attr_runs(alloc, runs, MAX_RUNS, &nruns, &asize) != 0)
            return 0;
        block = malloc(fs->idx_size);
        if (!block)
            return 0;
        while (off + fs->idx_size <= asize) {
            uint64_t vcn = off / fs->cluster;
            uint32_t clusters = fs->idx_size / fs->cluster;
            if (clusters == 0)
                clusters = 1;
            if (read_clusters(fs, runs, nruns, vcn, block, clusters) == 0) {
                apply_fixup(block, fs->idx_size, fs->bps);
                if (walk_index_block(block, fs->idx_size, want, found, cb, user)) {
                    free(block);
                    return 1;
                }
            }
            off += fs->idx_size;
        }
        free(block);
    }
    return 0;
}

static int lookup_child(const nt_fs *fs, uint64_t dir, const char *name, uint64_t *out)
{
    uint8_t *rec = malloc(fs->rec_size);
    int rc = -1;
    if (!rec)
        return -1;
    if (load_record(fs, dir, rec) == 0 && walk_index(fs, rec, name, out, NULL, NULL))
        rc = 0;
    free(rec);
    return rc;
}

static int resolve_path(const nt_fs *fs, const char *path, uint64_t *mft)
{
    char tmp[4096];
    char *save = NULL;
    char *tok;
    uint64_t cur = NT_ROOT;
    int depth = 0;
    if (!path || !path[0] || strcmp(path, "/") == 0) {
        *mft = NT_ROOT;
        return 0;
    }
    if (strlen(path) >= sizeof tmp)
        return -1;
    snprintf(tmp, sizeof tmp, "%s", path);
    tok = strtok_r(tmp, "/", &save);
    while (tok) {
        if (++depth > MAX_PATH) {
            return -1;
        }
        if (strcmp(tok, ".") != 0 && strcmp(tok, "..") != 0 && lookup_child(fs, cur, tok, &cur) != 0)
            return -1;
        tok = strtok_r(NULL, "/", &save);
    }
    *mft = cur;
    return 0;
}

static time_t nt_time(uint64_t t, long *nsec)
{
    if (t < 116444736000000000ull) {
        *nsec = 0;
        return 0;
    }
    t -= 116444736000000000ull;
    *nsec = (long)((t % 10000000ull) * 100);
    return (time_t)(t / 10000000ull);
}

static int file_info(const nt_fs *fs, uint64_t mft, uint8_t *rec, struct stat *st, uint64_t *size_out)
{
    const uint8_t *std;
    const uint8_t *data;
    uint16_t flags;
    int is_dir;
    if (load_record(fs, mft, rec) != 0)
        return -1;
    flags = fm_le16(rec + 22);
    is_dir = (flags & 2) != 0;
    std = find_attr(rec, fs->rec_size, AT_STANDARD, NULL);
    data = find_attr(rec, fs->rec_size, AT_DATA, NULL);
    memset(st, 0, sizeof *st);
    st->st_ino = mft;
    st->st_nlink = fm_le16(rec + 18) ? fm_le16(rec + 18) : 1;
    st->st_mode = is_dir ? (S_IFDIR | 0555) : (S_IFREG | 0444);
    if (find_attr(rec, fs->rec_size, AT_REPARSE, NULL))
        st->st_mode = S_IFLNK | 0777;
    st->st_blksize = (blksize_t)fs->cluster;
    if (data) {
        if (!data[8]) {
            st->st_size = fm_le32(data + 16);
        } else {
            st->st_size = (off_t)fm_le64(data + 48);
            st->st_blocks = (blkcnt_t)(fm_le64(data + 40) / 512);
        }
    }
    if (std && !std[8] && fm_le32(std + 16) >= 32) {
        uint16_t voff = fm_le16(std + 20);
        uint32_t alen = fm_le32(std + 4);
        if (voff >= 24 && (uint32_t)voff + 32 <= alen && std + voff + 32 <= rec + fs->rec_size) {
            const uint8_t *v = std + voff;
            long nsec;
            st->st_ctim.tv_sec = nt_time(fm_le64(v), &nsec);
            st->st_ctim.tv_nsec = nsec;
            st->st_mtim.tv_sec = nt_time(fm_le64(v + 8), &nsec);
            st->st_mtim.tv_nsec = nsec;
            st->st_atim.tv_sec = nt_time(fm_le64(v + 24), &nsec);
            st->st_atim.tv_nsec = nsec;
        }
    }
    if (size_out)
        *size_out = (uint64_t)st->st_size;
    return 0;
}

static int lznt1_chunk(const uint8_t *src, size_t slen, uint8_t *dst, size_t dlen, size_t *got)
{
    size_t si = 0;
    size_t di = 0;
    while (si + 2 <= slen && di < dlen) {
        uint16_t hdr = (uint16_t)src[si] | ((uint16_t)src[si + 1] << 8);
        size_t chunk;
        size_t cend;
        size_t chunk_di;
        if (hdr == 0)
            break;
        si += 2;
        chunk = (size_t)(hdr & 0x0fffu) + 1u;
        if (si + chunk > slen)
            return -1;
        cend = si + chunk;
        chunk_di = di;
        if ((hdr & 0x8000u) == 0) {
            size_t n = chunk;
            if (n > 4096)
                n = 4096;
            if (di + n > dlen)
                n = dlen - di;
            memcpy(dst + di, src + si, n);
            di += n;
            si = cend;
            continue;
        }
        while (si < cend && di < dlen && di - chunk_di < 4096) {
            uint8_t flags = src[si++];
            int bit;
            for (bit = 0; bit < 8 && si < cend && di < dlen && di - chunk_di < 4096; bit++) {
                if ((flags & (1u << bit)) == 0) {
                    dst[di++] = src[si++];
                } else {
                    uint16_t tok;
                    size_t pos = di - chunk_di;
                    int off_bits = 4;
                    int len_bits;
                    int length;
                    int back;
                    int k;
                    if (si + 2 > cend)
                        return -1;
                    tok = (uint16_t)src[si] | ((uint16_t)src[si + 1] << 8);
                    si += 2;
                    while (pos > (1u << off_bits) && off_bits < 12)
                        off_bits++;
                    len_bits = 16 - off_bits;
                    length = (int)(tok & ((1u << len_bits) - 1u)) + 3;
                    back = (int)(tok >> len_bits) + 1;
                    if (back <= 0 || (size_t)back > di - chunk_di)
                        return -1;
                    for (k = 0; k < length && di < dlen && di - chunk_di < 4096; k++) {
                        dst[di] = dst[di - (size_t)back];
                        di++;
                    }
                }
            }
        }
        si = cend;
    }
    *got = di;
    return 0;
}

static int read_compressed(const nt_fs *fs, const uint8_t *data, uint64_t off, void *buf, size_t n)
{
    nt_run runs[MAX_RUNS];
    int nruns = 0;
    uint64_t size = 0;
    uint8_t unit_shift = data[34];
    uint32_t unit_clusters;
    uint32_t unit_bytes;
    uint8_t *raw;
    uint8_t *plain;
    uint8_t *out = buf;
    size_t done = 0;
    if (unit_shift == 0 || unit_shift > 8)
        unit_shift = 4;
    unit_clusters = 1u << unit_shift;
    if (fs->cluster == 0 || unit_clusters > 64 || fs->cluster > 65536)
        return -1;
    unit_bytes = unit_clusters * fs->cluster;
    if (unit_bytes == 0 || unit_bytes > 1024u * 1024u)
        return -1;
    if (attr_runs(data, runs, MAX_RUNS, &nruns, &size) != 0)
        return -1;
    if (off >= size)
        return 0;
    if (off + n > size)
        n = (size_t)(size - off);
    raw = malloc(unit_bytes);
    plain = malloc(unit_bytes);
    if (!raw || !plain) {
        free(raw);
        free(plain);
        return -1;
    }
    while (done < n) {
        uint64_t pos = off + done;
        uint64_t unit = pos / unit_bytes;
        uint32_t inner = (uint32_t)(pos % unit_bytes);
        size_t take = unit_bytes - inner;
        size_t plain_len = 0;
        uint32_t c;
        int sparse = 1;
        if (take > n - done)
            take = n - done;
        memset(raw, 0, unit_bytes);
        for (c = 0; c < unit_clusters; c++) {
            uint64_t vcn = unit * unit_clusters + c;
            int i;
            for (i = 0; i < nruns; i++) {
                if ((int64_t)vcn >= runs[i].vcn && (int64_t)vcn < runs[i].vcn + runs[i].len) {
                    if (runs[i].lcn >= 0) {
                        uint64_t disk = (uint64_t)(runs[i].lcn + ((int64_t)vcn - runs[i].vcn)) * fs->cluster;
                        if (disk + fs->cluster > fs->size ||
                            pread_full(fs->fd, raw + c * fs->cluster, fs->cluster, (off_t)disk) != 0) {
                            /* an allocated cluster that cannot be read is an error, not a hole */
                            free(raw);
                            free(plain);
                            return -1;
                        }
                        sparse = 0;
                    }
                    break;
                }
            }
        }
        if (sparse) {
            memset(plain, 0, unit_bytes);
            plain_len = unit_bytes;
        } else if (lznt1_chunk(raw, unit_bytes, plain, unit_bytes, &plain_len) != 0) {
            /* An uncompressed unit stores the raw clusters. */
            memcpy(plain, raw, unit_bytes);
            plain_len = unit_bytes;
        }
        if (inner >= plain_len) {
            memset(out + done, 0, take);
        } else {
            if (take > plain_len - inner)
                take = plain_len - inner;
            memcpy(out + done, plain + inner, take);
        }
        done += take;
    }
    free(raw);
    free(plain);
    return (int)done;
}

static int read_data(const nt_fs *fs, const uint8_t *rec, uint64_t off, void *buf, size_t n)
{
    const uint8_t *data = find_attr(rec, fs->rec_size, AT_DATA, NULL);
    uint8_t *out = buf;
    if (!data)
        return 0;
    if (fm_le16(data + 12) & 0x4000)
        return -1;
    if ((fm_le16(data + 12) & 0x0001) && data[8])
        return read_compressed(fs, data, off, buf, n);
    if (!data[8]) {
        uint32_t vlen = fm_le32(data + 16);
        uint16_t voff = fm_le16(data + 20);
        if (off >= vlen)
            return 0;
        if (off + n > vlen)
            n = (size_t)(vlen - off);
        if ((uint64_t)voff + (uint64_t)off + n > fm_le32(data + 4))
            return -1;
        memcpy(out, data + voff + off, n);
        return (int)n;
    }
    {
        nt_run runs[MAX_RUNS];
        int nruns = 0;
        uint64_t size = 0;
        uint64_t done = 0;
        if (attr_runs(data, runs, MAX_RUNS, &nruns, &size) != 0)
            return -1;
        if (off >= size)
            return 0;
        if (off + n > size)
            n = (size_t)(size - off);
        while (done < n) {
            uint64_t pos = off + done;
            uint64_t vcn = pos / fs->cluster;
            uint32_t inner = (uint32_t)(pos % fs->cluster);
            size_t chunk = fs->cluster - inner;
            uint8_t *cluster = malloc(fs->cluster);
            int i;
            int found = 0;
            if (!cluster)
                return -1;
            if (chunk > n - done)
                chunk = n - done;
            for (i = 0; i < nruns; i++) {
                if ((int64_t)vcn >= runs[i].vcn && (int64_t)vcn < runs[i].vcn + runs[i].len) {
                    if (runs[i].lcn < 0) {
                        memset(cluster, 0, fs->cluster);
                    } else {
                        uint64_t disk = (uint64_t)(runs[i].lcn + ((int64_t)vcn - runs[i].vcn)) * fs->cluster;
                        if (disk + fs->cluster > fs->size ||
                            pread_full(fs->fd, cluster, fs->cluster, (off_t)disk) != 0) {
                            /* an allocated cluster that cannot be read is an error, not zeros */
                            free(cluster);
                            return -1;
                        }
                    }
                    found = 1;
                    break;
                }
            }
            if (!found)
                memset(cluster, 0, fs->cluster);
            memcpy(out + done, cluster + inner, chunk);
            free(cluster);
            done += chunk;
        }
        return (int)done;
    }
}

static void *nt_open(const char *dev, char *err, size_t errlen)
{
    nt_fs *fs = calloc(1, sizeof *fs);
    uint8_t boot[512];
    uint8_t rec[MAX_REC];
    off_t end;
    int8_t rec_cl;
    int8_t idx_cl;
    const uint8_t *data;
    if (!fs) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    fs->fd = open(dev, O_RDONLY | O_CLOEXEC);
    if (fs->fd < 0) {
        snprintf(err, errlen, "cannot open %s: %s", dev, strerror(errno));
        free(fs);
        return NULL;
    }
    end = lseek(fs->fd, 0, SEEK_END);
    if (end < 512 || pread_full(fs->fd, boot, sizeof boot, 0) != 0 || memcmp(boot + 3, "NTFS    ", 8) != 0) {
        snprintf(err, errlen, "not an NTFS volume");
        close(fs->fd);
        free(fs);
        return NULL;
    }
    fs->size = (uint64_t)end;
    fs->bps = fm_le16(boot + 11);
    fs->spc = boot[13];
    rec_cl = (int8_t)boot[64];
    idx_cl = (int8_t)boot[68];
    if (fs->bps < 256 || fs->bps > 4096 || fs->spc == 0) {
        snprintf(err, errlen, "NTFS boot sector is not usable");
        close(fs->fd);
        free(fs);
        return NULL;
    }
    fs->cluster = fs->bps * fs->spc;
    if ((rec_cl < 0 && -rec_cl >= 32) || (idx_cl < 0 && -idx_cl >= 32)) {
        snprintf(err, errlen, "NTFS geometry is not usable");
        close(fs->fd);
        free(fs);
        return NULL;
    }
    fs->rec_size = rec_cl < 0 ? (1u << (unsigned)(-rec_cl)) : (uint32_t)rec_cl * fs->cluster;
    fs->idx_size = idx_cl < 0 ? (1u << (unsigned)(-idx_cl)) : (uint32_t)idx_cl * fs->cluster;
    fs->mft_off = fm_le64(boot + 48) * fs->cluster;
    if (fs->cluster == 0 || fs->cluster > 65536 || fs->rec_size < 512 || fs->rec_size > MAX_REC ||
        fs->idx_size < 512 || fs->idx_size > 65536 || fs->mft_off + fs->rec_size > fs->size) {
        snprintf(err, errlen, "NTFS geometry is not usable");
        close(fs->fd);
        free(fs);
        return NULL;
    }
    if (pread_full(fs->fd, rec, fs->rec_size, (off_t)fs->mft_off) != 0 || memcmp(rec, "FILE", 4) != 0 ||
        apply_fixup(rec, fs->rec_size, fs->bps) != 0) {
        snprintf(err, errlen, "NTFS MFT cannot be read");
        close(fs->fd);
        free(fs);
        return NULL;
    }
    data = find_attr(rec, fs->rec_size, AT_DATA, NULL);
    if (data && data[8]) {
        fs->mft_runs = calloc(MAX_RUNS, sizeof *fs->mft_runs);
        if (!fs->mft_runs || attr_runs(data, fs->mft_runs, MAX_RUNS, &fs->nmft, &fs->size) != 0) {
            /* keep sequential fallback from the boot MFT offset */
            free(fs->mft_runs);
            fs->mft_runs = NULL;
            fs->nmft = 0;
            fs->size = (uint64_t)end;
        } else {
            fs->size = (uint64_t)end;
        }
    }
    return fs;
}

static void nt_close(void *priv)
{
    nt_fs *fs = priv;
    int i;
    if (!fs)
        return;
    for (i = 0; i < fs->nopen; i++)
        free(fs->open[i]);
    free(fs->mft_runs);
    close(fs->fd);
    free(fs);
}

static int nt_getattr(void *priv, const char *path, struct stat *st)
{
    nt_fs *fs = priv;
    uint64_t mft;
    uint8_t *rec = malloc(fs->rec_size);
    int rc;
    if (!rec)
        return -ENOMEM;
    if (resolve_path(fs, path, &mft) != 0) {
        free(rec);
        return -ENOENT;
    }
    rc = file_info(fs, mft, rec, st, NULL);
    free(rec);
    return rc == 0 ? 0 : -EIO;
}

struct nt_list {
    int (*cb)(void *, const char *);
    void *user;
};

static int nt_list_cb(void *ctx, const char *name)
{
    struct nt_list *list = ctx;
    return list->cb(list->user, name);
}

static int nt_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user)
{
    nt_fs *fs = priv;
    uint64_t mft;
    uint8_t *rec;
    struct stat st;
    struct nt_list list;
    if (resolve_path(fs, path, &mft) != 0)
        return -ENOENT;
    rec = malloc(fs->rec_size);
    if (!rec)
        return -ENOMEM;
    if (file_info(fs, mft, rec, &st, NULL) != 0) {
        free(rec);
        return -EIO;
    }
    if (!S_ISDIR(st.st_mode)) {
        free(rec);
        return -ENOTDIR;
    }
    list.cb = cb;
    list.user = user;
    walk_index(fs, rec, NULL, NULL, nt_list_cb, &list);
    free(rec);
    return 0;
}

static int nt_readlink(void *priv, const char *path, char *buf, size_t buflen)
{
    nt_fs *fs = priv;
    uint64_t mft;
    uint8_t *rec;
    const uint8_t *rp;
    uint16_t off;
    uint16_t len;
    if (buflen == 0)
        return -EINVAL;
    if (resolve_path(fs, path, &mft) != 0)
        return -ENOENT;
    rec = malloc(fs->rec_size);
    if (!rec)
        return -ENOMEM;
    if (load_record(fs, mft, rec) != 0) {
        free(rec);
        return -EIO;
    }
    rp = find_attr(rec, fs->rec_size, AT_REPARSE, NULL);
    if (!rp || rp[8] || fm_le32(rp + 16) < 16) {
        free(rec);
        return -EINVAL;
    }
    {
        uint16_t voff = fm_le16(rp + 20);
        uint32_t alen = fm_le32(rp + 4);
        uint32_t n = fm_le32(rp + 16);
        const uint8_t *v;
        uint32_t tag;
        unsigned path_base;
        uint16_t subst_off, subst_len, print_off, print_len;
        const uint8_t *name;
        if (voff < 24 || (uint32_t)voff + n > alen || rp + voff + n > rec + fs->rec_size) {
            free(rec);
            return -EIO;
        }
        v = rp + voff;
        tag = fm_le32(v);
        if (tag == 0xa000000cu) {
            if (n < 20) {
                free(rec);
                return -EIO;
            }
            path_base = 20;
        } else if (tag == 0xa0000003u) {
            path_base = 16;
        } else {
            free(rec);
            return -EINVAL;
        }
        subst_off = fm_le16(v + 8);
        subst_len = fm_le16(v + 10);
        print_off = fm_le16(v + 12);
        print_len = fm_le16(v + 14);
        if (print_len && (print_len & 1u) == 0 && path_base + print_off + print_len <= n) {
            off = print_off;
            len = print_len;
        } else if (subst_len && (subst_len & 1u) == 0 && path_base + subst_off + subst_len <= n) {
            off = subst_off;
            len = subst_len;
        } else {
            free(rec);
            return -EIO;
        }
        name = v + path_base + off;
        utf16_to_utf8(name, len / 2, buf, buflen);
        if (strncmp(buf, "\\??\\", 4) == 0)
            memmove(buf, buf + 4, strlen(buf + 4) + 1);
    }
    free(rec);
    return 0;
}

static int nt_open_file(void *priv, const char *path, uint64_t *fh)
{
    nt_fs *fs = priv;
    uint64_t mft;
    uint8_t *rec;
    struct stat st;
    nt_file *slot;
    int i;
    if (resolve_path(fs, path, &mft) != 0)
        return -ENOENT;
    rec = malloc(fs->rec_size);
    if (!rec)
        return -ENOMEM;
    if (file_info(fs, mft, rec, &st, NULL) != 0) {
        free(rec);
        return -EIO;
    }
    free(rec);
    if (S_ISDIR(st.st_mode))
        return -EISDIR;
    for (i = 0; i < fs->nopen; i++) {
        if (!fs->open[i])
            break;
    }
    if (i == fs->nopen) {
        if (fs->nopen >= (int)(sizeof fs->open / sizeof fs->open[0]))
            return -EMFILE;
        fs->nopen++;
    }
    slot = calloc(1, sizeof *slot);
    if (!slot)
        return -ENOMEM;
    slot->mft = mft;
    slot->size = (uint64_t)st.st_size;
    fs->open[i] = slot;
    *fh = (uint64_t)i + 1;
    return 0;
}

static int nt_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off)
{
    nt_fs *fs = priv;
    uint8_t *rec;
    int got;
    if (fh == 0 || fh > (uint64_t)fs->nopen || !fs->open[fh - 1])
        return -EBADF;
    if (off < 0)
        return -EINVAL;
    rec = malloc(fs->rec_size);
    if (!rec)
        return -ENOMEM;
    if (load_record(fs, fs->open[fh - 1]->mft, rec) != 0) {
        free(rec);
        return -EIO;
    }
    got = read_data(fs, rec, (uint64_t)off, buf, n);
    free(rec);
    return got;
}

static void nt_release(void *priv, uint64_t fh)
{
    nt_fs *fs = priv;
    if (fh == 0 || fh > (uint64_t)fs->nopen)
        return;
    free(fs->open[fh - 1]);
    fs->open[fh - 1] = NULL;
}

static const char *nt_names[] = {"ntfs", "ntfs3", NULL};

const char **fm_nt_names(void)
{
    return nt_names;
}
void *fm_nt_open(const char *dev, char *err, size_t errlen)
{
    return nt_open(dev, err, errlen);
}
void fm_nt_close(void *priv)
{
    nt_close(priv);
}
int fm_nt_getattr(void *priv, const char *path, struct stat *st)
{
    return nt_getattr(priv, path, st);
}
int fm_nt_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user)
{
    return nt_readdir(priv, path, cb, user);
}
int fm_nt_readlink(void *priv, const char *path, char *buf, size_t buflen)
{
    return nt_readlink(priv, path, buf, buflen);
}
int fm_nt_open_file(void *priv, const char *path, uint64_t *fh)
{
    return nt_open_file(priv, path, fh);
}
int fm_nt_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off)
{
    return nt_pread(priv, fh, buf, n, off);
}
void fm_nt_release(void *priv, uint64_t fh)
{
    nt_release(priv, fh);
}
void fm_nt_meta(void *priv, const char *path, FILE *fp)
{
    nt_fs *fs = priv;
    uint64_t mft;
    uint8_t *rec;
    struct stat st;
    const uint8_t *std;
    if (resolve_path(fs, path, &mft) != 0)
        return;
    rec = malloc(fs->rec_size);
    if (!rec)
        return;
    if (file_info(fs, mft, rec, &st, NULL) != 0) {
        free(rec);
        return;
    }
    fprintf(fp, ",\"flags\":\"0x%x\",\"data_size\":%lld,\"allocated_size\":%lld", fm_le16(rec + 22),
            (long long)st.st_size, (long long)st.st_blocks * 512);
    std = find_attr(rec, fs->rec_size, AT_STANDARD, NULL);
    if (std && !std[8] && fm_le32(std + 16) >= 8) {
        uint16_t voff = fm_le16(std + 20);
        uint32_t alen = fm_le32(std + 4);
        const uint8_t *v;
        long nsec;
        time_t created;
        if (voff < 24 || (uint32_t)voff + 24 > alen || std + voff + 24 > rec + fs->rec_size) {
            free(rec);
            return;
        }
        v = std + voff;
        created = nt_time(fm_le64(v + 16), &nsec);
        fprintf(fp, ",\"creation_time\":%lld,\"creation_time_nsec\":%ld", (long long)created, nsec);
    }
    free(rec);
}
