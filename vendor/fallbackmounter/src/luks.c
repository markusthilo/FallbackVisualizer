/* Read-only LUKS1 and LUKS2.
 *
 *   passphrase or key file -> key slot -> anti-forensic split -> master key -> payload
 *
 * LUKS1: the binary header and one key slot for each passphrase. LUKS2: the JSON metadata,
 * keyslots with their key derivation (argon2i, argon2id, pbkdf2), area, anti-forensic split and
 * encryption, the digests that tie a keyslot to a segment, and the segment itself. The
 * secondary header is tried when the primary one cannot be read.
 *
 * Encryption: aes-xts-plain64 and aes-cbc-* with plain, plain64, essiv:<hash> and benbi
 * initialisation vectors; 512 or 4096 byte sectors.
 *
 * Not supported, and said so instead of being decoded wrongly: other ciphers, LUKS2 inline
 * integrity and authenticated encryption, ciphers that use less than 128 bit keys.
 */
#include "internal.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <linux/fs.h>
#include <argon2.h>

#define LUKS_SLOTS 8
#define LUKS2_HDR_MAX (16u * 1024u * 1024u)
#define LUKS_KEY_MAX 64u
#define AF_STRIPES_MAX 100000ull

typedef struct fm_luks {
    int fd;
    uint64_t size;    /* of the opened volume */
    uint64_t payload; /* where the encrypted data begins */
    unsigned sector;  /* bytes per encrypted sector: 512 or 4096 */
    unsigned key_bytes;
    uint8_t master[LUKS_KEY_MAX];
    int xts;          /* otherwise CBC */
    int iv;           /* 0 plain, 1 plain64, 2 essiv, 3 benbi */
    char iv_hash[24]; /* of essiv */
} fm_luks;

enum { IV_PLAIN, IV_PLAIN64, IV_ESSIV, IV_BENBI };

static int pread_all(int fd, void *buf, size_t n, uint64_t off)
{
    uint8_t *p = buf;
    size_t got = 0;
    while (got < n) {
        ssize_t r = pread(fd, p + got, n - got, (off_t)(off + got));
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

static uint64_t dev_size(int fd)
{
    struct stat st;
    uint64_t bytes = 0;
    if (fstat(fd, &st) != 0)
        return 0;
    if (S_ISREG(st.st_mode))
        return (uint64_t)st.st_size;
    if (ioctl(fd, BLKGETSIZE64, &bytes) == 0)
        return bytes;
    return 0;
}

static void xor_buf(uint8_t *dst, const uint8_t *src, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++)
        dst[i] ^= src[i];
}

/* Key sizes the AES code can take: the key itself, or both halves of an XTS key. */
static int key_len_ok(unsigned bytes)
{
    return bytes == 16 || bytes == 32 || bytes == 64;
}

/* Cipher and mode of one key slot or of the payload, given separately (LUKS1) or as the one
   word LUKS2 writes ("aes-xts-plain64"). 0, or -1 with the reason in why. */
static int parse_cipher(fm_luks *lk, const char *cipher, const char *mode, char *why, size_t whylen)
{
    char both[80];
    char *dash;

    if (!mode) {
        snprintf(both, sizeof both, "%s", cipher);
        dash = strchr(both, '-');
        if (!dash) {
            snprintf(why, whylen, "cipher %s names no mode", cipher);
            return -1;
        }
        *dash = '\0';
        return parse_cipher(lk, both, dash + 1, why, whylen);
    }
    const char *iv;

    if (strcmp(cipher, "aes") != 0) {
        snprintf(why, whylen, "cipher %s is not supported", cipher);
        return -1;
    }
    iv = strchr(mode, ':');
    iv = iv ? iv + 1 : "";
    if (strncmp(mode, "xts-", 4) == 0) {
        lk->xts = 1;
        lk->iv = strcmp(iv, "benbi") == 0 ? IV_BENBI : IV_PLAIN64;
    } else if (strncmp(mode, "cbc-", 4) == 0) {
        lk->xts = 0;
        if (strcmp(iv, "plain") == 0)
            lk->iv = IV_PLAIN;
        else if (strcmp(iv, "plain64") == 0 || strncmp(iv, "plain64be", 9) == 0)
            lk->iv = IV_PLAIN64;
        else if (strncmp(iv, "essiv:", 6) == 0 && fm_digest_size(iv + 6)) {
            lk->iv = IV_ESSIV;
            snprintf(lk->iv_hash, sizeof lk->iv_hash, "%s", iv + 6);
        } else {
            snprintf(why, whylen, "cipher mode %s is not supported", mode);
            return -1;
        }
    } else {
        snprintf(why, whylen, "cipher mode %s is not supported", mode);
        return -1;
    }
    return 0;
}

/* The initialisation vector of a sector, before any ESSIV encryption. The number is the
   sector's offset in 512-byte units, even when the encrypted sector is larger: a 4096-byte
   sector is numbered 0, 8, 16, ... The number is little endian, in the first 4 bytes (plain)
   or all 8 (plain64, essiv); benbi counts from 1. */
static void plain_iv(int kind, uint64_t sec512, uint8_t iv[16])
{
    uint64_t ivno = kind == IV_BENBI ? sec512 + 1 : sec512;
    int i;

    memset(iv, 0, 16);
    for (i = 0; i < (kind == IV_PLAIN ? 4 : 8); i++)
        iv[i] = (uint8_t)(ivno >> (8 * i));
}

/* Decrypt len bytes in place with the key of one key slot. */
static int slot_decrypt(const fm_luks *lk, const uint8_t *key, unsigned key_bytes, uint8_t *buf, size_t len)
{
    uint64_t sec;

    if (len % lk->sector || !key_len_ok(key_bytes))
        return -1;
    for (sec = 0; sec * lk->sector < len; sec++) {
        uint8_t *block = buf + sec * lk->sector;
        uint8_t iv[16];
        int rc;

        plain_iv(lk->iv, sec * (lk->sector / 512u), iv);
        if (lk->iv == IV_ESSIV) {
            uint8_t salt[64];
            fm_digest(lk->iv_hash, key, key_bytes, salt);
            rc = fm_aes_ecb(salt, fm_digest_size(lk->iv_hash) >= 32 ? 32 : 16, iv, iv, 1);
            if (rc != 0)
                return -1;
        }
        if (lk->xts)
            rc = fm_aes_xts(key, key_bytes, iv, block, block, lk->sector, 0);
        else
            rc = fm_aes_cbc(key, key_bytes / 2, iv, block, block, lk->sector, 0);
        if (rc != 0)
            return -1;
    }
    return 0;
}

/* The anti-forensic split of AFSplit.c: diffuse, merge, diffuse, merge, ... */
static int af_diffuse(const char *hash, uint8_t *src, unsigned bytes)
{
    size_t dsize = fm_digest_size(hash);
    unsigned full = bytes / (unsigned)dsize;
    unsigned rest = bytes % (unsigned)dsize;
    uint8_t d[64];
    uint8_t counter[4];
    unsigned i;

    for (i = 0; i < full; i++) {
        memset(counter, 0, sizeof counter);
        counter[3] = (uint8_t)i;
        memcpy(d, counter, 4);
        memcpy(d + 4, src + i * dsize, dsize);
        fm_digest(hash, d, 4 + dsize, src + i * dsize);
    }
    if (rest) {
        memset(counter, 0, sizeof counter);
        counter[3] = (uint8_t)i;
        memcpy(d, counter, 4);
        memcpy(d + 4, src + i * dsize, rest);
        fm_digest(hash, d, 4 + rest, d);
        memcpy(src + i * dsize, d, rest);
    }
    return 0;
}

static int af_merge(const char *hash, const uint8_t *src, unsigned stripes, unsigned bytes, uint8_t *out)
{
    uint8_t *buf = calloc(1, bytes);
    unsigned i;

    if (!buf || !fm_digest_size(hash)) {
        free(buf);
        return -1;
    }
    for (i = 0; i < stripes - 1; i++) {
        xor_buf(buf, src + (size_t)i * bytes, bytes);
        af_diffuse(hash, buf, bytes);
    }
    xor_buf(buf, src + (size_t)(stripes - 1) * bytes, bytes);
    memcpy(out, buf, bytes);
    memset(buf, 0, bytes);
    free(buf);
    return 0;
}

/* ---- LUKS1 ---- */

static int try_slot1(fm_luks *lk, const uint8_t *hdr, int slot, const uint8_t *pass, size_t passlen, const char *hash)
{
    const uint8_t *ks = hdr + 208 + slot * 48;
    uint32_t active = fm_be32(ks);
    uint32_t iter = fm_be32(ks + 4);
    uint32_t mat_off = fm_be32(ks + 40);
    uint32_t stripes = fm_be32(ks + 44);
    uint8_t derived[LUKS_KEY_MAX];
    uint8_t master[LUKS_KEY_MAX];
    uint8_t check[64];
    uint8_t *af;
    size_t af_len;
    size_t read_len;
    int pass_no;
    int rc = -1;

    if (active != 0x00ac71f3u)
        return -1;
    if (iter == 0 || stripes == 0 || stripes > AF_STRIPES_MAX || mat_off < 8)
        return -1;
    af_len = (size_t)stripes * lk->key_bytes;
    read_len = (af_len + 4095) / 4096 * 4096;
    af = calloc(1, read_len);
    if (!af)
        return -1;
    if (fm_pbkdf2(hash, pass, passlen, ks + 8, 32, iter, derived, lk->key_bytes) != 0)
        goto out;
    if (pread_all(lk->fd, af, read_len, (uint64_t)mat_off * 512ull) != 0)
        goto out;
    if (slot_decrypt(lk, derived, lk->key_bytes, af, read_len) != 0)
        goto out;
    /* The anti-forensic split uses SHA-1 in the specification. Volumes made by current
       cryptsetup use the hash of the header instead, so both are tried. */
    for (pass_no = 0; pass_no < 2; pass_no++) {
        const char *af_hash = pass_no == 0 ? hash : "sha1";
        if (pass_no == 1 && strcmp(hash, "sha1") == 0)
            break;
        if (af_merge(af_hash, af, stripes, lk->key_bytes, master) != 0)
            continue;
        if (fm_pbkdf2(hash, master, lk->key_bytes, hdr + 132, 32, fm_be32(hdr + 164), check, 20) != 0)
            continue;
        if (memcmp(check, hdr + 112, 20) == 0) {
            memcpy(lk->master, master, lk->key_bytes);
            rc = 0;
            break;
        }
    }
out:
    memset(af, 0, read_len);
    free(af);
    memset(master, 0, sizeof master);
    memset(derived, 0, sizeof derived);
    return rc;
}

static int parse_luks1(fm_luks *lk, const uint8_t *pass, size_t passlen, char *err, size_t errlen)
{
    uint8_t hdr[592];
    char cipher[40];
    char mode[40];
    char hash[40];
    char why[120] = "";
    int slot;

    if (pread_all(lk->fd, hdr, sizeof hdr, 0) != 0) {
        snprintf(err, errlen, "cannot read LUKS1 header");
        return -1;
    }
    memcpy(cipher, hdr + 8, 32);
    cipher[32] = '\0';
    memcpy(mode, hdr + 40, 32);
    mode[32] = '\0';
    memcpy(hash, hdr + 72, 32);
    hash[32] = '\0';
    lk->payload = (uint64_t)fm_be32(hdr + 104) * 512ull;
    lk->key_bytes = fm_be32(hdr + 108);
    lk->sector = 512;
    if (!fm_digest_size(hash)) {
        snprintf(err, errlen, "LUKS hash %s is not supported", hash);
        return -1;
    }
    if (!key_len_ok(lk->key_bytes)) {
        snprintf(err, errlen, "LUKS key size of %u bytes is not supported", lk->key_bytes);
        return -1;
    }
    if (parse_cipher(lk, cipher, mode, why, sizeof why) != 0) {
        snprintf(err, errlen, "LUKS: %s", why);
        return -1;
    }
    for (slot = 0; slot < LUKS_SLOTS; slot++) {
        if (try_slot1(lk, hdr, slot, pass, passlen, hash) == 0)
            return 0;
    }
    snprintf(err, errlen, "LUKS passphrase did not open this volume");
    return -1;
}

/* ---- LUKS2: JSON ---- */

typedef enum { JV_NULL, JV_BOOL, JV_NUM, JV_STR, JV_ARR, JV_OBJ } jv_type;

typedef struct jv {
    jv_type type;
    const char *key; /* inside an object */
    size_t keylen;
    const char *str; /* JV_STR: the raw text between the quotes */
    size_t strlen_;
    const char *num;
    struct jv *child;
    struct jv *next;
} jv;

static void jv_free(jv *v)
{
    while (v) {
        jv *next = v->next;
        jv_free(v->child);
        free(v);
        v = next;
    }
}

static const char *jv_ws(const char *p)
{
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
        p++;
    return p;
}

static jv *jv_parse(const char **pp, int depth)
{
    const char *p = jv_ws(*pp);
    jv *v = calloc(1, sizeof *v);

    if (!v || depth > 32) {
        free(v);
        return NULL;
    }
    if (*p == '{' || *p == '[') {
        char close = *p == '{' ? '}' : ']';
        jv **tail = &v->child;
        v->type = *p == '{' ? JV_OBJ : JV_ARR;
        p = jv_ws(p + 1);
        if (*p == close) {
            *pp = p + 1;
            return v;
        }
        for (;;) {
            jv *item;
            p = jv_ws(p);
            if (v->type == JV_OBJ) {
                const char *key;
                size_t keylen;
                if (*p != '"')
                    break;
                key = ++p;
                while (*p && *p != '"')
                    p += *p == '\\' && p[1] ? 2 : 1;
                if (*p != '"')
                    break;
                keylen = (size_t)(p - key);
                p = jv_ws(p + 1);
                if (*p != ':')
                    break;
                p++;
                item = jv_parse(&p, depth + 1);
                if (!item)
                    break;
                item->key = key;
                item->keylen = keylen;
            } else {
                item = jv_parse(&p, depth + 1);
                if (!item)
                    break;
            }
            *tail = item;
            tail = &item->next;
            p = jv_ws(p);
            if (*p == ',') {
                p++;
                continue;
            }
            if (*p == close) {
                *pp = p + 1;
                return v;
            }
            break;
        }
        jv_free(v);
        return NULL;
    }
    if (*p == '"') {
        v->type = JV_STR;
        v->str = ++p;
        while (*p && *p != '"')
            p += *p == '\\' && p[1] ? 2 : 1;
        if (*p != '"') {
            jv_free(v);
            return NULL;
        }
        v->strlen_ = (size_t)(p - v->str);
        *pp = p + 1;
        return v;
    }
    if (*p == '-' || isdigit((unsigned char)*p)) {
        v->type = JV_NUM;
        v->num = p;
        if (*p == '-')
            p++;
        while (isdigit((unsigned char)*p) || *p == '.' || *p == 'e' || *p == 'E' || *p == '+' || *p == '-')
            p++;
        *pp = p;
        return v;
    }
    if (strncmp(p, "true", 4) == 0 || strncmp(p, "false", 5) == 0 || strncmp(p, "null", 4) == 0) {
        v->type = *p == 'n' ? JV_NULL : JV_BOOL;
        *pp = p + (*p == 'f' ? 5 : 4);
        return v;
    }
    jv_free(v);
    return NULL;
}

static const jv *jv_get(const jv *obj, const char *key)
{
    const jv *c;
    if (!obj || obj->type != JV_OBJ)
        return NULL;
    for (c = obj->child; c; c = c->next) {
        if (c->key && strlen(key) == c->keylen && memcmp(c->key, key, c->keylen) == 0)
            return c;
    }
    return NULL;
}

/* One \uXXXX escape as UTF-8. */
static size_t jv_utf8(unsigned cp, char *out, size_t room)
{
    if (cp < 0x80) {
        if (room < 1)
            return 0;
        out[0] = (char)cp;
        return 1;
    }
    if (cp < 0x800) {
        if (room < 2)
            return 0;
        out[0] = (char)(0xc0 | cp >> 6);
        out[1] = (char)(0x80 | (cp & 0x3f));
        return 2;
    }
    if (room < 3)
        return 0;
    out[0] = (char)(0xe0 | cp >> 12);
    out[1] = (char)(0x80 | ((cp >> 6) & 0x3f));
    out[2] = (char)(0x80 | (cp & 0x3f));
    return 3;
}

static unsigned jv_hex4(const char *p)
{
    unsigned v = 0;
    int i;
    for (i = 0; i < 4; i++) {
        int c = (unsigned char)p[i];
        v <<= 4;
        if (c >= '0' && c <= '9')
            v |= (unsigned)(c - '0');
        else if ((c | 0x20) >= 'a' && (c | 0x20) <= 'f')
            v |= (unsigned)((c | 0x20) - 'a' + 10);
        else
            return 0xffffu + 1u;
    }
    return v;
}

/* The text of a string with its escapes resolved. LUKS2 writes every slash as \/. */
static int jv_unstr(const jv *v, char *out, size_t outlen)
{
    size_t n = 0;
    size_t i = 0;
    out[0] = '\0';
    if (!v || v->type != JV_STR)
        return -1;
    while (i < v->strlen_ && n + 1 < outlen) {
        char c = v->str[i++];
        if (c != '\\' || i >= v->strlen_) {
            out[n++] = c;
            continue;
        }
        c = v->str[i++];
        switch (c) {
        case 'n': c = '\n'; break;
        case 't': c = '\t'; break;
        case 'r': c = '\r'; break;
        case 'b': c = '\b'; break;
        case 'f': c = '\f'; break;
        case 'u': {
            unsigned cp = i + 4 <= v->strlen_ ? jv_hex4(v->str + i) : 0xffffu + 1u;
            if (cp > 0xffffu)
                return -1;
            i += 4;
            n += jv_utf8(cp, out + n, outlen - 1 - n);
            continue;
        }
        default:
            break; /* \" \\ \/ */
        }
        out[n++] = c;
    }
    out[n] = '\0';
    return i == v->strlen_ ? 0 : -1;
}

/* Strings are copied with their escapes resolved. */
static int jv_str(const jv *obj, const char *key, char *out, size_t outlen)
{
    return jv_unstr(jv_get(obj, key), out, outlen);
}

/* Numbers are written as strings in LUKS2 ("offset": "32768"); plain numbers are accepted too. */
static int jv_u64(const jv *obj, const char *key, uint64_t *out)
{
    const jv *v = jv_get(obj, key);
    char tmp[40];
    if (!v)
        return -1;
    if (v->type == JV_NUM) {
        *out = strtoull(v->num, NULL, 10);
        return *v->num == '-' ? -1 : 0;
    }
    if (jv_str(obj, key, tmp, sizeof tmp) != 0 || !isdigit((unsigned char)tmp[0]))
        return -1;
    *out = strtoull(tmp, NULL, 10);
    return 0;
}

static int b64_decode(const char *in, uint8_t *out, size_t outlen, size_t *got)
{
    static const char *tab = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t n = 0;
    unsigned val = 0;
    int bits = 0;
    if (!in)
        return -1;
    for (; *in && *in != '='; in++) {
        const char *p;
        if (*in == '\n' || *in == '\r' || *in == ' ')
            continue;
        p = strchr(tab, *in);
        if (!p)
            return -1;
        val = (val << 6) | (unsigned)(p - tab);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (n >= outlen)
                return -1;
            out[n++] = (uint8_t)((val >> bits) & 0xff);
        }
    }
    if (got)
        *got = n;
    return 0;
}

/* ---- LUKS2 ---- */

/* Does the digest name this keyslot, and this segment (segment NULL: any)? */
static int digest_covers(const jv *digest, const char *slot, const char *segment)
{
    const jv *list;
    const jv *c;
    int slot_ok = 0;
    int seg_ok = segment == NULL;

    list = jv_get(digest, "keyslots");
    for (c = list && list->type == JV_ARR ? list->child : NULL; c; c = c->next) {
        if (c->type == JV_STR && strlen(slot) == c->strlen_ && memcmp(c->str, slot, c->strlen_) == 0)
            slot_ok = 1;
    }
    list = jv_get(digest, "segments");
    for (c = segment && list && list->type == JV_ARR ? list->child : NULL; c; c = c->next) {
        if (c->type == JV_STR && strlen(segment) == c->strlen_ && memcmp(c->str, segment, c->strlen_) == 0)
            seg_ok = 1;
    }
    return slot_ok && seg_ok;
}

/* The master key of the segment against one digest. */
static int digest_matches(const jv *digest, const uint8_t *master, unsigned bytes)
{
    char type[24];
    char hash[24];
    char db64[200];
    char sb64[200];
    uint8_t want[64];
    uint8_t salt[64];
    uint8_t check[64];
    size_t wantlen = 0;
    size_t saltlen = 0;
    uint64_t iter = 0;

    if (jv_str(digest, "type", type, sizeof type) != 0 || strcmp(type, "pbkdf2") != 0)
        return -1;
    if (jv_str(digest, "hash", hash, sizeof hash) != 0 || jv_str(digest, "digest", db64, sizeof db64) != 0 ||
        jv_str(digest, "salt", sb64, sizeof sb64) != 0 || jv_u64(digest, "iterations", &iter) != 0)
        return -1;
    if (b64_decode(db64, want, sizeof want, &wantlen) != 0 || b64_decode(sb64, salt, sizeof salt, &saltlen) != 0 ||
        !wantlen || wantlen > sizeof want || !saltlen || !iter || iter > 0xffffffffull || !fm_digest_size(hash))
        return -1;
    if (fm_pbkdf2(hash, master, bytes, salt, saltlen, (unsigned)iter, check, wantlen) != 0)
        return -1;
    return memcmp(check, want, wantlen) == 0 ? 0 : -1;
}

static int kdf2(const jv *kdf, const uint8_t *pass, size_t passlen, uint8_t *out, size_t outlen, char *why,
                size_t whylen)
{
    char type[24];
    char hash[24];
    char saltb64[200];
    uint8_t salt[64];
    size_t saltlen = 0;
    uint64_t v = 0;

    if (jv_str(kdf, "type", type, sizeof type) != 0) {
        snprintf(why, whylen, "key slot without a key derivation");
        return -1;
    }
    if (jv_str(kdf, "salt", saltb64, sizeof saltb64) != 0 || b64_decode(saltb64, salt, sizeof salt, &saltlen) != 0 ||
        !saltlen) {
        snprintf(why, whylen, "key slot with an unreadable salt");
        return -1;
    }
    if (strcmp(type, "pbkdf2") == 0) {
        if (jv_u64(kdf, "iterations", &v) != 0 || !v || v > 0xffffffffull ||
            jv_str(kdf, "hash", hash, sizeof hash) != 0 || !fm_digest_size(hash)) {
            snprintf(why, whylen, "key slot with an unsupported pbkdf2 setting");
            return -1;
        }
        return fm_pbkdf2(hash, pass, passlen, salt, saltlen, (unsigned)v, out, outlen);
    }
    if (strcmp(type, "argon2i") == 0 || strcmp(type, "argon2id") == 0) {
        uint64_t time = 0, memory = 0, cpus = 0;
        int rc;
        jv_u64(kdf, "time", &time);
        jv_u64(kdf, "memory", &memory);
        jv_u64(kdf, "cpus", &cpus);
        if (!time || !memory || time > 0xffffffffull || memory > 0xffffffffull || cpus > 64) {
            snprintf(why, whylen, "key slot with an unsupported argon2 setting");
            return -1;
        }
        if (!cpus)
            cpus = 1;
        if (strcmp(type, "argon2i") == 0)
            rc = argon2i_hash_raw((uint32_t)time, (uint32_t)memory, (uint32_t)cpus, pass, passlen, salt, saltlen, out,
                                  outlen);
        else
            rc = argon2id_hash_raw((uint32_t)time, (uint32_t)memory, (uint32_t)cpus, pass, passlen, salt, saltlen, out,
                                   outlen);
        if (rc != ARGON2_OK) {
            snprintf(why, whylen, "argon2 failed: %s", argon2_error_message(rc));
            return -1;
        }
        return 0;
    }
    snprintf(why, whylen, "key derivation %s is not supported", type);
    return -1;
}

/* One keyslot: derive, decrypt the area, merge, and check against the digests of the segment.
   0 when this is the master key. */
static int try_slot2(fm_luks *lk, const jv *slots, const jv *digests, const char *slot, const char *segment,
                     const uint8_t *pass, size_t passlen, char *why, size_t whylen)
{
    const jv *ks = jv_get(slots, slot);
    const jv *d;
    fm_luks cipher;
    uint64_t area_off = 0, area_size = 0, key_size = 0, stripes = 0;
    char type[24];
    char area_type[24];
    char enc[40];
    char af_type[24];
    char af_hash[24];
    uint8_t derived[LUKS_KEY_MAX];
    uint8_t master[LUKS_KEY_MAX];
    uint8_t *af;
    uint64_t v = 0;
    int rc = -1;

    if (!ks || jv_str(ks, "type", type, sizeof type) != 0)
        return -1;
    if (strcmp(type, "luks2") != 0) {
        snprintf(why, whylen, "key slot of type %s is not supported", type);
        return -1;
    }
    if (jv_u64(ks, "key_size", &key_size) != 0 || !key_len_ok((unsigned)key_size)) {
        snprintf(why, whylen, "key slot with a key size of %llu bytes is not supported", (unsigned long long)key_size);
        return -1;
    }
    if (jv_get(ks, "area") == NULL || jv_str(jv_get(ks, "area"), "type", area_type, sizeof area_type) != 0 ||
        strcmp(area_type, "raw") != 0 || jv_u64(jv_get(ks, "area"), "offset", &area_off) != 0 ||
        jv_u64(jv_get(ks, "area"), "size", &area_size) != 0) {
        snprintf(why, whylen, "key slot whose key material is not stored in the header area");
        return -1;
    }
    if (jv_str(jv_get(ks, "af"), "type", af_type, sizeof af_type) != 0 || strcmp(af_type, "luks1") != 0 ||
        jv_str(jv_get(ks, "af"), "hash", af_hash, sizeof af_hash) != 0 || !fm_digest_size(af_hash) ||
        jv_u64(jv_get(ks, "af"), "stripes", &stripes) != 0 || !stripes || stripes > AF_STRIPES_MAX) {
        snprintf(why, whylen, "key slot with an unsupported anti-forensic split");
        return -1;
    }
    if (jv_str(jv_get(ks, "area"), "encryption", enc, sizeof enc) != 0) {
        snprintf(why, whylen, "key slot without a cipher");
        return -1;
    }
    memset(&cipher, 0, sizeof cipher);
    cipher.sector = 512;
    if (jv_u64(jv_get(ks, "area"), "encryption_sector_size", &v) == 0 && v >= 512 && v <= 4096)
        cipher.sector = (unsigned)v;
    if (parse_cipher(&cipher, enc, NULL, why, whylen) != 0)
        return -1;
    if (area_size < stripes * key_size || area_size > 64u * 1024u * 1024u || area_size % cipher.sector) {
        snprintf(why, whylen, "key slot with an area of unusable size");
        return -1;
    }
    if (kdf2(jv_get(ks, "kdf"), pass, passlen, derived, (size_t)key_size, why, whylen) != 0)
        return -1;
    af = calloc(1, (size_t)area_size);
    if (!af)
        return -1;
    if (pread_all(lk->fd, af, (size_t)area_size, area_off) == 0 &&
        slot_decrypt(&cipher, derived, (unsigned)key_size, af, (size_t)area_size) == 0 &&
        af_merge(af_hash, af, (unsigned)stripes, (unsigned)key_size, master) == 0) {
        for (d = digests && digests->type == JV_OBJ ? digests->child : NULL; d; d = d->next) {
            if (!digest_covers(d, slot, segment) || digest_matches(d, master, (unsigned)key_size) != 0)
                continue;
            memcpy(lk->master, master, (size_t)key_size);
            lk->key_bytes = (unsigned)key_size;
            rc = 0;
            break;
        }
    }
    memset(af, 0, (size_t)area_size);
    free(af);
    memset(derived, 0, sizeof derived);
    memset(master, 0, sizeof master);
    return rc;
}

static int luks2_json(fm_luks *lk, uint64_t hdr_off, uint64_t *hdr_size, char **json_out)
{
    uint8_t bin[4096];
    char *json;
    uint64_t size;

    if (pread_all(lk->fd, bin, sizeof bin, hdr_off) != 0)
        return -1;
    if (hdr_off == 0) {
        if (memcmp(bin, "LUKS\xba\xbe", 6) != 0 || fm_be16(bin + 6) != 2)
            return -1;
    } else if (memcmp(bin, "SKUL\xba\xbe", 6) != 0) {
        return -1;
    }
    size = fm_be64(bin + 8);
    if (size < 4096 + 512 || size > LUKS2_HDR_MAX)
        return -1;
    json = malloc((size_t)(size - 4096) + 1);
    if (!json)
        return -1;
    if (pread_all(lk->fd, json, (size_t)(size - 4096), hdr_off + 4096) != 0) {
        free(json);
        return -1;
    }
    json[size - 4096] = '\0';
    *hdr_size = size;
    *json_out = json;
    return 0;
}

static int parse_luks2(fm_luks *lk, const uint8_t *pass, size_t passlen, char *err, size_t errlen)
{
    uint64_t hdr_size = 0;
    char *json = NULL;
    const char *p;
    jv *root = NULL;
    const jv *slots;
    const jv *segments;
    const jv *digests;
    const jv *seg = NULL;
    const jv *ks;
    char seg_name[24] = "";
    char type[24];
    char enc[40];
    char why[160] = "the passphrase did not open this volume";
    uint64_t v = 0;
    uint64_t seg_size = 0;
    int have_size;
    int opened = 0;
    int tried = 0;

    if (luks2_json(lk, 0, &hdr_size, &json) != 0) {
        /* the primary header is gone: the secondary one follows it */
        uint8_t bin[4096];
        uint64_t first = 16384;
        if (pread_all(lk->fd, bin, sizeof bin, 0) == 0 && fm_be64(bin + 8) >= 4096 && fm_be64(bin + 8) <= LUKS2_HDR_MAX)
            first = fm_be64(bin + 8);
        if (luks2_json(lk, first, &hdr_size, &json) != 0) {
            snprintf(err, errlen, "neither LUKS2 header can be read");
            return -1;
        }
    }
    p = json; /* the tree points into this text; freed at the end */
    root = jv_parse(&p, 0);
    slots = jv_get(root, "keyslots");
    segments = jv_get(root, "segments");
    digests = jv_get(root, "digests");
    if (!root || !slots || !segments || !digests) {
        jv_free(root);
        free(json);
        snprintf(err, errlen, "LUKS2 metadata cannot be read");
        return -1;
    }
    /* the segment that holds the data: the one called "0", otherwise the only crypt segment */
    for (seg = segments->type == JV_OBJ ? segments->child : NULL; seg; seg = seg->next) {
        if (seg->key && seg->keylen == 1 && seg->key[0] == '0')
            break;
    }
    if (!seg) {
        int n = 0;
        for (seg = segments->type == JV_OBJ ? segments->child : NULL; seg; seg = seg->next) {
            if (jv_str(seg, "type", type, sizeof type) == 0 && strcmp(type, "crypt") == 0) {
                n++;
                if (!seg_name[0] && seg->keylen < sizeof seg_name) {
                    memcpy(seg_name, seg->key, seg->keylen);
                    seg_name[seg->keylen] = '\0';
                }
            }
        }
        if (n != 1) {
            jv_free(root);
        free(json);
            snprintf(err, errlen, "LUKS2 volume with %d encrypted segments is not supported", n);
            return -1;
        }
        seg = jv_get(segments, seg_name);
    } else {
        snprintf(seg_name, sizeof seg_name, "0");
    }
    if (jv_str(seg, "type", type, sizeof type) != 0 || strcmp(type, "crypt") != 0) {
        jv_free(root);
        free(json);
        snprintf(err, errlen, "LUKS2 segment of type %s is not supported", type);
        return -1;
    }
    if (jv_get(seg, "integrity")) {
        jv_free(root);
        free(json);
        snprintf(err, errlen, "LUKS2 volume with inline integrity is not supported");
        return -1;
    }
    if (jv_u64(seg, "offset", &lk->payload) != 0 || jv_str(seg, "encryption", enc, sizeof enc) != 0) {
        jv_free(root);
        free(json);
        snprintf(err, errlen, "LUKS2 segment cannot be read");
        return -1;
    }
    lk->sector = 512;
    if (jv_u64(seg, "sector_size", &v) == 0 && (v == 512 || v == 1024 || v == 2048 || v == 4096))
        lk->sector = (unsigned)v;
    if (parse_cipher(lk, enc, NULL, why, sizeof why) != 0) {
        jv_free(root);
        free(json);
        snprintf(err, errlen, "LUKS2: %s", why);
        return -1;
    }
    for (ks = slots->type == JV_OBJ ? slots->child : NULL; ks && !opened; ks = ks->next) {
        char slot[24];
        if (!ks->key || ks->keylen >= sizeof slot)
            continue;
        memcpy(slot, ks->key, ks->keylen);
        slot[ks->keylen] = '\0';
        tried++;
        if (try_slot2(lk, slots, digests, slot, seg_name, pass, passlen, why, sizeof why) == 0)
            opened = 1;
    }
    have_size = jv_u64(seg, "size", &seg_size) == 0; /* "dynamic": the rest of the device */
    jv_free(root);
    free(json);
    if (!opened) {
        snprintf(err, errlen, "LUKS2: %s", tried ? why : "the volume has no key slot");
        return -1;
    }
    if (have_size)
        lk->size = seg_size;
    else if (lk->size > lk->payload)
        lk->size -= lk->payload;
    else
        lk->size = 0;
    return 0;
}

fm_luks *fm_luks_open(const char *path, const char *secret, const char *key_file, char *err, size_t errlen)
{
    fm_luks *lk = calloc(1, sizeof *lk);
    uint8_t magic[8];
    uint8_t pass[4096];
    size_t passlen = 0;
    uint16_t ver;

    if (err && errlen)
        err[0] = '\0';
    if (!lk) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    lk->fd = open(path, O_RDONLY | O_CLOEXEC);
    if (lk->fd < 0) {
        snprintf(err, errlen, "open %s: %s", path, strerror(errno));
        free(lk);
        return NULL;
    }
    lk->size = dev_size(lk->fd);
    if (pread_all(lk->fd, magic, sizeof magic, 0) != 0 || memcmp(magic, "LUKS\xba\xbe", 6) != 0) {
        /* only the secondary header may be left */
        uint8_t bin[8];
        if (lk->size > 32768 && pread_all(lk->fd, bin, sizeof bin, 16384) == 0 && memcmp(bin, "SKUL\xba\xbe", 6) == 0)
            magic[6] = 0, magic[7] = 2;
        else {
            snprintf(err, errlen, "not a LUKS volume");
            fm_luks_close(lk);
            return NULL;
        }
    }
    ver = fm_be16(magic + 6);
    if (key_file && key_file[0]) {
        int kfd = open(key_file, O_RDONLY | O_CLOEXEC);
        ssize_t n;
        if (kfd < 0) {
            snprintf(err, errlen, "cannot read key file %s", key_file);
            fm_luks_close(lk);
            return NULL;
        }
        /* a LUKS key file is used as it is, line ends included, up to the key size of the slot */
        n = read(kfd, pass, sizeof pass);
        close(kfd);
        if (n < 0)
            n = 0;
        passlen = (size_t)n;
    } else if (secret) {
        passlen = strlen(secret);
        if (passlen > sizeof pass)
            passlen = sizeof pass;
        memcpy(pass, secret, passlen);
    }
    if (ver == 2) {
        if (parse_luks2(lk, pass, passlen, err, errlen) != 0) {
            fm_luks_close(lk);
            return NULL;
        }
        return lk;
    }
    if (ver != 1) {
        snprintf(err, errlen, "LUKS version %u is not supported", ver);
        fm_luks_close(lk);
        return NULL;
    }
    if (parse_luks1(lk, pass, passlen, err, errlen) != 0) {
        fm_luks_close(lk);
        return NULL;
    }
    if (lk->size > lk->payload)
        lk->size -= lk->payload;
    else
        lk->size = 0;
    return lk;
}

static void payload_iv(const fm_luks *lk, uint64_t sec, uint8_t iv[16])
{
    plain_iv(lk->iv, sec * (lk->sector / 512u), iv);
    if (lk->iv == IV_ESSIV) {
        uint8_t salt[64];
        size_t dsize = fm_digest_size(lk->iv_hash);
        fm_digest(lk->iv_hash, lk->master, lk->key_bytes, salt);
        fm_aes_ecb(salt, dsize >= 32 ? 32 : 16, iv, iv, 1);
    }
}

int fm_luks_pread(fm_luks *lk, void *buf, size_t n, uint64_t off)
{
    uint8_t *out = buf;
    size_t done = 0;

    if (!lk)
        return -1;
    if (off >= lk->size)
        return 0;
    if (n > lk->size - off)
        n = (size_t)(lk->size - off);
    while (done < n) {
        uint64_t pos = off + done;
        uint64_t sec = pos / lk->sector;
        uint32_t in = (uint32_t)(pos % lk->sector);
        size_t chunk = lk->sector - in;
        uint8_t cipher[4096];
        uint8_t plain[4096];
        uint8_t iv[16];
        int rc;

        if (chunk > n - done)
            chunk = n - done;
        if (sec * lk->sector >= lk->size || lk->sector > lk->size - sec * lk->sector)
            return -1; /* the last sector of the volume is incomplete */
        if (pread_all(lk->fd, cipher, lk->sector, lk->payload + sec * lk->sector) != 0)
            return -1;
        payload_iv(lk, sec, iv);
        if (lk->xts)
            rc = fm_aes_xts(lk->master, lk->key_bytes, iv, cipher, plain, lk->sector, 0);
        else
            rc = fm_aes_cbc(lk->master, lk->key_bytes / 2, iv, cipher, plain, lk->sector, 0);
        if (rc != 0)
            return -1;
        memcpy(out + done, plain + in, chunk);
        done += chunk;
    }
    return (int)n;
}

uint64_t fm_luks_size(const fm_luks *lk)
{
    return lk ? lk->size : 0;
}

void fm_luks_close(fm_luks *lk)
{
    if (!lk)
        return;
    memset(lk->master, 0, sizeof lk->master);
    if (lk->fd >= 0)
        close(lk->fd);
    free(lk);
}
