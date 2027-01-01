#include "internal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>
#include <lzma.h>
#include <lz4.h>
#include <zstd.h>

#define SQ_NAME 256
#define SQ_META 8192

typedef struct sq_file {
    uint64_t size;
    uint64_t start;
    uint32_t fragment;
    uint32_t frag_off;
    uint32_t nblocks;
    uint32_t *blocks;
} sq_file;

typedef struct sq_fs {
    int fd;
    uint32_t block_size;
    uint16_t compression;
    uint64_t inode_table;
    uint64_t dir_table;
    uint64_t frag_table;
    uint64_t id_table;
    uint64_t bytes_used;
    uint64_t root;
    int nopen;
    sq_file *open[32];
} sq_fs;

static int pread_full(int fd, void *buf, size_t n, off_t off)
{
    uint8_t *p = buf;
    size_t got = 0;
    while (got < n) {
        ssize_t r = pread(fd, p + got, n - got, off + (off_t)got);
        if (r == 0)
            break;
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        got += (size_t)r;
    }
    return got == n ? 0 : -1;
}

static int inflate_to(const uint8_t *src, unsigned n, uint8_t *dst, size_t cap, size_t *out)
{
    uLongf dest = (uLongf)cap;
    if (uncompress(dst, &dest, src, n) != Z_OK)
        return -1;
    *out = dest;
    return 0;
}

static int lzo1x_decode(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len, size_t *got)
{
    const uint8_t *ip = in;
    const uint8_t *ip_end = in + in_len;
    uint8_t *op = out;
    uint8_t *op_end = out + out_len;
    const uint8_t *m_pos;
    size_t t;
    size_t next;
    size_t state = 0;

    if (in_len < 3)
        return -1;
    if (in_len >= 5 && *ip == 17)
        ip += 2;
    if (ip >= ip_end)
        return -1;
    if (*ip > 17) {
        t = (size_t)(*ip++ - 17);
        if (t < 4) {
            next = t;
            goto match_next;
        }
        goto copy_literal_run;
    }
    for (;;) {
        if (ip >= ip_end)
            return -1;
        t = *ip++;
        if (t < 16) {
            if (state == 0) {
                if (t == 0) {
                    const uint8_t *ip_last = ip;
                    size_t offset;
                    while (ip < ip_end && *ip == 0)
                        ip++;
                    if (ip >= ip_end)
                        return -1;
                    offset = (size_t)(ip - ip_last);
                    t += (offset << 8) - offset + 15u + *ip++;
                }
                t += 3;
copy_literal_run:
                if (t > (size_t)(op_end - op) || t > (size_t)(ip_end - ip))
                    return -1;
                memcpy(op, ip, t);
                op += t;
                ip += t;
                state = 4;
                continue;
            }
            if (state != 4) {
                if (ip >= ip_end)
                    return -1;
                next = t & 3u;
                m_pos = op - 1 - (t >> 2) - ((size_t)*ip++ << 2);
                if (m_pos < out || op + 2 > op_end)
                    return -1;
                op[0] = m_pos[0];
                op[1] = m_pos[1];
                op += 2;
                goto match_next;
            }
            if (ip >= ip_end)
                return -1;
            next = t & 3u;
            m_pos = op - (1 + 0x0800) - (t >> 2) - ((size_t)*ip++ << 2);
            t = 3;
        } else if (t >= 64) {
            if (ip >= ip_end)
                return -1;
            next = t & 3u;
            m_pos = op - 1 - ((t >> 2) & 7u) - ((size_t)*ip++ << 3);
            t = (t >> 5) + 1u;
        } else if (t >= 32) {
            uint16_t packed;
            t = (t & 31u) + 2u;
            if (t == 2) {
                const uint8_t *ip_last = ip;
                size_t offset;
                while (ip < ip_end && *ip == 0)
                    ip++;
                if (ip >= ip_end)
                    return -1;
                offset = (size_t)(ip - ip_last);
                t += (offset << 8) - offset + 31u + *ip++;
            }
            if (ip + 2 > ip_end)
                return -1;
            packed = (uint16_t)(ip[0] | ((uint16_t)ip[1] << 8));
            ip += 2;
            m_pos = op - 1 - (packed >> 2);
            next = packed & 3u;
        } else {
            unsigned token = (unsigned)t;
            uint16_t packed;
            t = (token & 7u) + 2u;
            if (t == 2) {
                const uint8_t *ip_last = ip;
                size_t offset;
                while (ip < ip_end && *ip == 0)
                    ip++;
                if (ip >= ip_end)
                    return -1;
                offset = (size_t)(ip - ip_last);
                t += (offset << 8) - offset + 7u + *ip++;
            }
            if (ip + 2 > ip_end)
                return -1;
            packed = (uint16_t)(ip[0] | ((uint16_t)ip[1] << 8));
            ip += 2;
            m_pos = op - ((token & 8u) << 11) - (packed >> 2);
            next = packed & 3u;
            if (m_pos == op) {
                *got = (size_t)(op - out);
                return 0;
            }
            m_pos -= 0x4000;
        }
        if (m_pos < out || t > (size_t)(op_end - op))
            return -1;
        while (t--) {
            *op = *m_pos;
            op++;
            m_pos++;
        }
match_next:
        state = next;
        if (next > (size_t)(ip_end - ip) || next > (size_t)(op_end - op))
            return -1;
        memcpy(op, ip, next);
        op += next;
        ip += next;
    }
}

static int lzma_alone_to(const uint8_t *src, unsigned n, uint8_t *dst, size_t cap, size_t *out)
{
    lzma_stream strm = LZMA_STREAM_INIT;
    lzma_ret rc;
    if (lzma_alone_decoder(&strm, UINT64_MAX) != LZMA_OK)
        return -1;
    strm.next_in = src;
    strm.avail_in = n;
    strm.next_out = dst;
    strm.avail_out = cap;
    rc = lzma_code(&strm, LZMA_FINISH);
    *out = cap - strm.avail_out;
    lzma_end(&strm);
    return (rc == LZMA_STREAM_END || (rc == LZMA_OK && strm.avail_out == 0)) ? 0 : -1;
}

static int xz_to(const uint8_t *src, unsigned n, uint8_t *dst, size_t cap, size_t *out)
{
    uint64_t memlimit = UINT64_MAX;
    size_t in_pos = 0;
    size_t out_pos = 0;
    if (lzma_stream_buffer_decode(&memlimit, 0, NULL, src, &in_pos, n, dst, &out_pos, cap) != LZMA_OK)
        return -1;
    *out = out_pos;
    return 0;
}

static int sq_decompress(uint16_t alg, const uint8_t *src, unsigned n, uint8_t *dst, size_t cap, size_t *out)
{
    if (alg == 1)
        return inflate_to(src, n, dst, cap, out);
    if (alg == 2)
        return lzma_alone_to(src, n, dst, cap, out);
    if (alg == 3)
        return lzo1x_decode(src, n, dst, cap, out);
    if (alg == 4)
        return xz_to(src, n, dst, cap, out);
    if (alg == 5) {
        int got = LZ4_decompress_safe((const char *)src, (char *)dst, (int)n, (int)cap);
        if (got < 0)
            return -1;
        *out = (size_t)got;
        return 0;
    }
    if (alg == 6) {
        size_t frame = ZSTD_findFrameCompressedSize(src, n);
        size_t got;
        if (!ZSTD_isError(frame) && frame > 0 && frame <= n)
            n = (unsigned)frame;
        got = ZSTD_decompress(dst, cap, src, n);
        if (ZSTD_isError(got))
            return -1;
        *out = got;
        return 0;
    }
    return -1;
}

static uint64_t sq_table_limit(const sq_fs *s, uint64_t table)
{
    uint64_t lim = s->bytes_used ? s->bytes_used : ~(uint64_t)0;
    uint64_t tabs[4];
    int i;
    tabs[0] = s->id_table;
    tabs[1] = s->inode_table;
    tabs[2] = s->dir_table;
    tabs[3] = s->frag_table;
    for (i = 0; i < 4; i++) {
        if (tabs[i] > table && tabs[i] < lim)
            lim = tabs[i];
    }
    return lim;
}

static int meta_read_ex(const sq_fs *s, uint64_t table, uint32_t block, uint32_t offset, void *buf, size_t n, int pad)
{
    uint8_t *dst = buf;
    size_t done = 0;
    off_t pos = (off_t)(table + block);
    uint64_t lim = sq_table_limit(s, table);
    while (done < n) {
        uint8_t hdrb[2];
        uint8_t raw[SQ_META];
        uint8_t plain[SQ_META];
        unsigned csize;
        int plain_len;
        const uint8_t *src;
        uint16_t hdr;
        if ((uint64_t)pos >= lim || pread_full(s->fd, hdrb, 2, pos) != 0) {
            if (pad && done) {
                memset(dst + done, 0, n - done);
                return 0;
            }
            return -1;
        }
        hdr = fm_le16(hdrb);
        csize = hdr & 0x7fffu;
        if (csize == 0 || csize > SQ_META || pread_full(s->fd, raw, csize, pos + 2) != 0)
            return -1;
        if (hdr & 0x8000u) {
            memcpy(plain, raw, csize);
            plain_len = (int)csize;
        } else {
            size_t got = 0;
            if (sq_decompress(s->compression, raw, csize, plain, sizeof plain, &got) != 0)
                return -1;
            plain_len = (int)got;
        }
        if ((int)offset >= plain_len)
            return -1;
        src = plain + offset;
        plain_len -= (int)offset;
        offset = 0;
        if ((size_t)plain_len > n - done)
            plain_len = (int)(n - done);
        memcpy(dst + done, src, (size_t)plain_len);
        done += (size_t)plain_len;
        pos += 2 + (off_t)csize;
    }
    return 0;
}

static int meta_read(const sq_fs *s, uint64_t table, uint32_t block, uint32_t offset, void *buf, size_t n)
{
    return meta_read_ex(s, table, block, offset, buf, n, 0);
}

static int load_inode(const sq_fs *s, uint32_t block, uint32_t offset, uint8_t *buf, size_t n)
{
    return meta_read_ex(s, s->inode_table, block, offset, buf, n, 1);
}

static int frag_read(const sq_fs *s, uint32_t index, uint32_t offset, void *buf, size_t n)
{
    uint8_t loc[8];
    uint8_t ent[16];
    uint64_t start;
    uint32_t size;
    uint8_t *comp;
    uint8_t *plain;
    size_t got = 0;
    uint32_t which = index / (SQ_META / 16);
    uint32_t slot = index % (SQ_META / 16);
    if (s->frag_table == 0 || pread_full(s->fd, loc, 8, (off_t)s->frag_table + (off_t)which * 8) != 0)
        return -1;
    if (meta_read(s, fm_le64(loc), 0, slot * 16, ent, 16) != 0)
        return -1;
    start = fm_le64(ent);
    size = fm_le32(ent + 8);
    if ((size & 0xffffffu) == 0)
        return -1;
    comp = malloc(size & 0xffffffu);
    plain = malloc(s->block_size);
    if (!comp || !plain) {
        free(comp);
        free(plain);
        return -1;
    }
    if (pread_full(s->fd, comp, size & 0xffffffu, (off_t)start) != 0) {
        free(comp);
        free(plain);
        return -1;
    }
    if (size & 0x1000000u) {
        if (offset + n > (size & 0xffffffu)) {
            free(comp);
            free(plain);
            return -1;
        }
        memcpy(buf, comp + offset, n);
    } else {
        if (sq_decompress(s->compression, comp, size & 0xffffffu, plain, s->block_size, &got) != 0 ||
            offset + n > got) {
            free(comp);
            free(plain);
            return -1;
        }
        memcpy(buf, plain + offset, n);
    }
    free(comp);
    free(plain);
    return 0;
}

static int sq_is_dir(uint16_t type)
{
    return type == 1 || type == 8;
}

static int sq_is_reg(uint16_t type)
{
    return type == 2 || type == 9;
}

static int sq_is_lnk(uint16_t type)
{
    return type == 3 || type == 10;
}

static int sq_dir_info(const uint8_t *ino, size_t n, uint32_t *start, uint16_t *off, uint32_t *dsize)
{
    uint16_t type = fm_le16(ino);
    if (type == 1) {
        if (n < 32)
            return -1;
        *start = fm_le32(ino + 16);
        *dsize = fm_le16(ino + 24);
        *off = fm_le16(ino + 26);
        return 0;
    }
    if (type == 8) {
        if (n < 40)
            return -1;
        *dsize = fm_le32(ino + 20);
        *start = fm_le32(ino + 24);
        *off = fm_le16(ino + 34);
        return 0;
    }
    return -1;
}

static int dir_find(const sq_fs *s, const uint8_t *ino, const char *name, uint32_t *block, uint32_t *offset)
{
    uint32_t start = 0;
    uint16_t off = 0;
    uint32_t dsize = 0;
    uint8_t *data;
    uint32_t pos = 0;
    if (sq_dir_info(ino, 64, &start, &off, &dsize) != 0 || dsize < 3)
        return -1;
    if (dsize > 1024u * 1024u)
        return -1;
    data = malloc(dsize);
    if (!data)
        return -1;
    if (meta_read(s, s->dir_table, start, off, data, dsize) != 0) {
        free(data);
        return -1;
    }
    while (pos + 12 <= dsize) {
        uint32_t count = fm_le32(data + pos) + 1;
        uint32_t iblock = fm_le32(data + pos + 4);
        uint32_t i;
        pos += 12;
        for (i = 0; i < count && pos + 8 <= dsize; i++) {
            uint16_t ioff = fm_le16(data + pos);
            uint16_t nlen = (uint16_t)(fm_le16(data + pos + 6) + 1);
            char ent[SQ_NAME];
            if (pos + 8 + nlen > dsize || nlen >= SQ_NAME) {
                free(data);
                return -1;
            }
            memcpy(ent, data + pos + 8, nlen);
            ent[nlen] = '\0';
            if (strcmp(ent, name) == 0) {
                *block = iblock;
                *offset = ioff;
                free(data);
                return 0;
            }
            pos += 8u + nlen;
        }
    }
    free(data);
    return -1;
}

static int lookup(const sq_fs *s, const char *path, uint8_t *ino, size_t inolen, uint32_t *block, uint32_t *offset)
{
    uint8_t *cur;
    size_t curlen = inolen > 64 ? inolen : 64;
    uint32_t b = (uint32_t)(s->root >> 16);
    uint32_t o = (uint32_t)(s->root & 0xffffu);
    const char *p = path ? path : "";
    if (curlen > 16u * 1024u * 1024u)
        curlen = 16u * 1024u * 1024u;
    cur = malloc(curlen);
    if (!cur)
        return -1;
    if (load_inode(s, b, o, cur, curlen) != 0) {
        free(cur);
        return -1;
    }
    while (*p == '/')
        p++;
    while (*p) {
        char name[SQ_NAME];
        size_t n = 0;
        uint32_t cb = 0;
        uint32_t co = 0;
        while (p[n] && p[n] != '/' && n + 1 < sizeof name) {
            name[n] = p[n];
            n++;
        }
        name[n] = '\0';
        p += n;
        while (*p == '/')
            p++;
        if (!n)
            continue;
        if (dir_find(s, cur, name, &cb, &co) != 0 || load_inode(s, cb, co, cur, curlen) != 0) {
            free(cur);
            return -1;
        }
        b = cb;
        o = co;
    }
    if (inolen > curlen)
        inolen = curlen;
    memcpy(ino, cur, inolen);
    free(cur);
    if (block)
        *block = b;
    if (offset)
        *offset = o;
    return 0;
}

static void fill_stat(const uint8_t *ino, struct stat *st)
{
    uint16_t type = fm_le16(ino);
    memset(st, 0, sizeof *st);
    st->st_mode = fm_le16(ino + 2);
    st->st_uid = fm_le16(ino + 4);
    st->st_gid = fm_le16(ino + 6);
    st->st_mtime = (time_t)fm_le32(ino + 8);
    st->st_atime = st->st_mtime;
    st->st_ctime = st->st_mtime;
    st->st_nlink = 1;
    st->st_ino = fm_le32(ino + 12);
    if (type == 1) {
        st->st_mode |= S_IFDIR;
        st->st_nlink = fm_le32(ino + 20);
        st->st_size = fm_le16(ino + 24);
    } else if (type == 8) {
        st->st_mode |= S_IFDIR;
        st->st_nlink = fm_le32(ino + 16);
        st->st_size = fm_le32(ino + 20);
    } else if (type == 2) {
        st->st_mode |= S_IFREG;
        st->st_size = fm_le32(ino + 28);
    } else if (type == 9) {
        st->st_mode |= S_IFREG;
        st->st_size = (off_t)fm_le64(ino + 24);
        st->st_nlink = fm_le32(ino + 40);
    } else if (type == 3 || type == 10) {
        st->st_mode |= S_IFLNK;
        st->st_nlink = fm_le32(ino + 16);
        st->st_size = fm_le32(ino + 20);
    }
}

static int sq_getattr(void *priv, const char *path, struct stat *st)
{
    uint8_t ino[256];
    if (lookup(priv, path, ino, sizeof ino, NULL, NULL) != 0)
        return -ENOENT;
    fill_stat(ino, st);
    return 0;
}

static int sq_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user)
{
    sq_fs *s = priv;
    uint8_t ino[64];
    uint32_t start;
    uint16_t off;
    uint32_t dsize;
    uint8_t *data;
    uint32_t pos = 0;
    if (lookup(s, path, ino, sizeof ino, NULL, NULL) != 0)
        return -ENOENT;
    if (!sq_is_dir(fm_le16(ino)))
        return -ENOTDIR;
    {
        uint32_t dsz = 0;
        if (sq_dir_info(ino, sizeof ino, &start, &off, &dsz) != 0)
            return -EIO;
        dsize = dsz;
    }
    data = malloc(dsize ? dsize : 1);
    if (!data)
        return -ENOMEM;
    if (dsize && meta_read(s, s->dir_table, start, off, data, dsize) != 0) {
        free(data);
        return -EIO;
    }
    while (pos + 12 <= dsize) {
        uint32_t count = fm_le32(data + pos) + 1;
        uint32_t i;
        pos += 12;
        for (i = 0; i < count && pos + 8 <= dsize; i++) {
            uint16_t nlen = (uint16_t)(fm_le16(data + pos + 6) + 1);
            char ent[SQ_NAME];
            if (pos + 8 + nlen > dsize || nlen == 0 || nlen >= SQ_NAME)
                break;
            memcpy(ent, data + pos + 8, nlen);
            ent[nlen] = '\0';
            if (strcmp(ent, ".") != 0 && strcmp(ent, "..") != 0 && cb(user, ent) != 0) {
                free(data);
                return 0;
            }
            pos += 8u + nlen;
        }
    }
    free(data);
    return 0;
}

static int sq_readlink(void *priv, const char *path, char *buf, size_t buflen)
{
    uint8_t ino[256];
    uint32_t size;
    if (!buflen || lookup(priv, path, ino, sizeof ino, NULL, NULL) != 0)
        return -ENOENT;
    if (!sq_is_lnk(fm_le16(ino)))
        return -EINVAL;
    size = fm_le32(ino + 20);
    if (fm_le16(ino) == 10) {
        if (size >= buflen || 28 + size > sizeof ino)
            return -EIO;
        memcpy(buf, ino + 28, size);
    } else {
        if (size >= buflen || 24 + size > sizeof ino)
            return -EIO;
        memcpy(buf, ino + 24, size);
    }
    buf[size] = '\0';
    return 0;
}

static int sq_open_file(void *priv, const char *path, uint64_t *fh)
{
    sq_fs *s = priv;
    uint8_t ino[256];
    sq_file *slot;
    uint64_t size;
    uint32_t nblocks;
    uint16_t type;
    size_t hdr;
    int i;
    int slotn;
    uint32_t bi;
    if (lookup(s, path, ino, sizeof ino, NULL, NULL) != 0)
        return -ENOENT;
    type = fm_le16(ino);
    if (sq_is_dir(type))
        return -EISDIR;
    if (!sq_is_reg(type))
        return -EINVAL;
    for (i = 0; i < s->nopen; i++) {
        if (!s->open[i])
            break;
    }
    if (i == s->nopen) {
        if (s->nopen >= (int)(sizeof s->open / sizeof s->open[0]))
            return -EMFILE;
        s->nopen++;
    }
    slotn = i;
    slot = calloc(1, sizeof *slot);
    if (!slot)
        return -ENOMEM;
    if (type == 9) {
        size = fm_le64(ino + 24);
        slot->start = fm_le64(ino + 16);
        slot->fragment = fm_le32(ino + 44);
        slot->frag_off = fm_le32(ino + 48);
        hdr = 56;
    } else {
        size = fm_le32(ino + 28);
        slot->start = fm_le32(ino + 16);
        slot->fragment = fm_le32(ino + 20);
        slot->frag_off = fm_le32(ino + 24);
        hdr = 32;
    }
    nblocks = s->block_size ? (uint32_t)(size / s->block_size) : 0;
    if (slot->fragment == 0xffffffffu && s->block_size && (size % s->block_size) != 0)
        nblocks++;
    if (nblocks > (16u * 1024u * 1024u - 64u) / 4u) {
        free(slot);
        return -EIO;
    }
    slot->size = size;
    slot->nblocks = nblocks;
    if (nblocks) {
        slot->blocks = calloc(nblocks, sizeof(uint32_t));
        if (!slot->blocks) {
            free(slot);
            return -ENOMEM;
        }
        {
            size_t need = hdr + (size_t)nblocks * 4u;
            uint8_t *full = malloc(need);
            if (!full) {
                free(slot->blocks);
                free(slot);
                return -ENOMEM;
            }
            if (lookup(s, path, full, need, NULL, NULL) != 0) {
                free(full);
                free(slot->blocks);
                free(slot);
                return -EIO;
            }
            for (bi = 0; bi < nblocks; bi++)
                slot->blocks[bi] = fm_le32(full + hdr + bi * 4);
            free(full);
        }
    }
    s->open[slotn] = slot;
    *fh = (uint64_t)slotn + 1;
    return 0;
}

static int read_data_block(const sq_fs *s, uint32_t desc, off_t pos, void *buf, size_t n, size_t skip)
{
    uint32_t csize = desc & 0xffffffu;
    int plain = (desc & 0x1000000u) != 0;
    uint8_t *comp;
    uint8_t *out;
    size_t got = 0;
    if (csize == 0) {
        memset(buf, 0, n);
        return 0;
    }
    comp = malloc(csize);
    out = malloc(s->block_size);
    if (!comp || !out) {
        free(comp);
        free(out);
        return -1;
    }
    if (pread_full(s->fd, comp, csize, pos) != 0) {
        free(comp);
        free(out);
        return -1;
    }
    if (plain) {
        if (skip + n > csize) {
            free(comp);
            free(out);
            return -1;
        }
        memcpy(buf, comp + skip, n);
    } else if (sq_decompress(s->compression, comp, csize, out, s->block_size, &got) != 0 || skip + n > got) {
        free(comp);
        free(out);
        return -1;
    } else {
        memcpy(buf, out + skip, n);
    }
    free(comp);
    free(out);
    return 0;
}

static int sq_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off)
{
    sq_fs *s = priv;
    sq_file *slot;
    uint8_t *dst = buf;
    size_t done = 0;
    off_t pos;
    uint32_t i;
    if (fh == 0 || fh > (uint64_t)s->nopen || !s->open[fh - 1] || off < 0)
        return -EBADF;
    slot = s->open[fh - 1];
    if ((uint64_t)off >= slot->size)
        return 0;
    if ((uint64_t)off + n > slot->size)
        n = (size_t)(slot->size - (uint64_t)off);
    pos = (off_t)slot->start;
    for (i = 0; i < slot->nblocks && done < n; i++) {
        uint64_t begin = (uint64_t)i * s->block_size;
        uint64_t end = begin + s->block_size;
        uint32_t csize = slot->blocks[i] & 0xffffffu;
        if ((uint64_t)off < end && (uint64_t)off + done < end) {
            size_t skip = (uint64_t)off + done > begin ? (size_t)((uint64_t)off + done - begin) : 0;
            size_t chunk = s->block_size - skip;
            if (chunk > n - done)
                chunk = n - done;
            if (read_data_block(s, slot->blocks[i], pos, dst + done, chunk, skip) != 0)
                return -EIO;
            done += chunk;
        }
        pos += csize ? (off_t)csize : 0;
    }
    if (done < n) {
        if (slot->fragment == 0xffffffffu)
            return -EIO;
        {
            uint64_t file_pos = (uint64_t)off + done;
            uint64_t tail = (uint64_t)slot->nblocks * s->block_size;
            uint32_t frag_at = slot->frag_off;
            if (file_pos > tail)
                frag_at += (uint32_t)(file_pos - tail);
            if (frag_read(s, slot->fragment, frag_at, dst + done, n - done) != 0)
                return -EIO;
        }
    }
    return (int)n;
}

static void sq_release(void *priv, uint64_t fh)
{
    sq_fs *s = priv;
    if (fh == 0 || fh > (uint64_t)s->nopen || !s->open[fh - 1])
        return;
    free(s->open[fh - 1]->blocks);
    free(s->open[fh - 1]);
    s->open[fh - 1] = NULL;
}

static void sq_meta(void *priv, const char *path, FILE *fp)
{
    uint8_t ino[64];
    if (lookup(priv, path, ino, sizeof ino, NULL, NULL) != 0)
        return;
    fprintf(fp, ",\"inode\":%u,\"type\":%u", fm_le32(ino + 12), fm_le16(ino));
}

static void *sq_open(const char *dev, char *err, size_t errlen)
{
    uint8_t sb[96];
    sq_fs *s;
    int fd = open(dev, O_RDONLY);
    if (fd < 0) {
        snprintf(err, errlen, "cannot open %s", dev);
        return NULL;
    }
    if (pread_full(fd, sb, sizeof sb, 0) != 0 || fm_le32(sb) != 0x73717368u || fm_le16(sb + 28) != 4) {
        close(fd);
        snprintf(err, errlen, "squashfs superblock was not found");
        return NULL;
    }
    s = calloc(1, sizeof *s);
    if (!s) {
        close(fd);
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    s->fd = fd;
    s->block_size = fm_le32(sb + 12);
    s->compression = fm_le16(sb + 20);
    s->root = fm_le64(sb + 32);
    s->id_table = fm_le64(sb + 48);
    s->inode_table = fm_le64(sb + 64);
    s->dir_table = fm_le64(sb + 72);
    s->frag_table = fm_le64(sb + 80);
    s->bytes_used = fm_le64(sb + 40);
    if (s->block_size < 512 || s->block_size > (1u << 20) || s->compression > 6) {
        close(fd);
        free(s);
        snprintf(err, errlen, "squashfs filesystem cannot be read");
        return NULL;
    }
    return s;
}

static void sq_close(void *priv)
{
    sq_fs *s = priv;
    int i;
    if (!s)
        return;
    for (i = 0; i < s->nopen; i++) {
        if (!s->open[i])
            continue;
        free(s->open[i]->blocks);
        free(s->open[i]);
    }
    if (s->fd >= 0)
        close(s->fd);
    free(s);
}

static const char *sq_names[] = {"squashfs", NULL};

const char **fm_squash_names(void)
{
    return sq_names;
}
void *fm_squash_open(const char *dev, char *err, size_t errlen)
{
    return sq_open(dev, err, errlen);
}
void fm_squash_close(void *priv)
{
    sq_close(priv);
}
int fm_squash_getattr(void *priv, const char *path, struct stat *st)
{
    return sq_getattr(priv, path, st);
}
int fm_squash_readdir(void *priv, const char *path, int (*cb)(void *, const char *), void *user)
{
    return sq_readdir(priv, path, cb, user);
}
int fm_squash_readlink(void *priv, const char *path, char *buf, size_t buflen)
{
    return sq_readlink(priv, path, buf, buflen);
}
int fm_squash_open_file(void *priv, const char *path, uint64_t *fh)
{
    return sq_open_file(priv, path, fh);
}
int fm_squash_pread(void *priv, uint64_t fh, void *buf, size_t n, off_t off)
{
    return sq_pread(priv, fh, buf, n, off);
}
void fm_squash_release(void *priv, uint64_t fh)
{
    sq_release(priv, fh);
}
void fm_squash_meta(void *priv, const char *path, FILE *fp)
{
    sq_meta(priv, path, fp);
}
