#include "fv.h"

#include "hash.h"
#include "util.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_SCAN (4u * 1024u * 1024u)
#define MAX_PER_FILE 2000

static const char B58_BITCOIN[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
static const char B58_RIPPLE[] = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz";
static const char BECH32[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

struct scan {
    const fv_module *mod;
    int hits;
    int err;
};

/* Base58 text to bytes, most significant first. Returns the byte count, or 0 when a character is foreign. */
static size_t base58(const char *s, size_t n, const char *alphabet, unsigned char *out, size_t cap)
{
    unsigned char num[128];
    size_t used = 0;
    size_t zeros = 0;
    size_t i, j;

    if (n > 120)
        return 0;
    while (zeros < n && s[zeros] == alphabet[0])
        zeros++;
    for (i = zeros; i < n; i++) {
        const char *at = strchr(alphabet, s[i]);
        unsigned carry;
        if (!at || !s[i])
            return 0;
        carry = (unsigned)(at - alphabet);
        for (j = 0; j < used; j++) {
            carry += (unsigned)num[j] * 58u;
            num[j] = (unsigned char)(carry & 0xFF);
            carry >>= 8;
        }
        while (carry) {
            if (used >= sizeof num)
                return 0;
            num[used++] = (unsigned char)(carry & 0xFF);
            carry >>= 8;
        }
    }
    if (zeros + used > cap)
        return 0;
    memset(out, 0, zeros);
    for (j = 0; j < used; j++)
        out[zeros + j] = num[used - 1 - j];
    return zeros + used;
}

/* The last four bytes repeat the start of the double SHA-256 of everything before them. */
static int check58(const unsigned char *raw, size_t n)
{
    unsigned char a[32], b[32];

    if (n < 5)
        return 0;
    fv_sha256_once(raw, n - 4, a);
    fv_sha256_once(a, 32, b);
    return memcmp(b, raw + n - 4, 4) == 0;
}

static int bech32_ok(const char *s, size_t n, const char **variant)
{
    uint32_t chk = 1;
    size_t sep = 0;
    size_t i;
    int lower = 0;
    int upper = 0;

    if (n < 14 || n > 90)
        return 0;
    for (i = 0; i < n; i++) {
        if (s[i] == '1')
            sep = i;
        lower |= islower((unsigned char)s[i]) != 0;
        upper |= isupper((unsigned char)s[i]) != 0;
    }
    if (lower && upper)
        return 0;
    if (sep < 1 || sep + 7 > n)
        return 0;
#define POLY(v)                                                                                                        \
    do {                                                                                                               \
        uint32_t top = chk >> 25;                                                                                      \
        chk = ((chk & 0x1ffffff) << 5) ^ (uint32_t)(v);                                                                \
        if (top & 1)                                                                                                   \
            chk ^= 0x3b6a57b2;                                                                                         \
        if (top & 2)                                                                                                   \
            chk ^= 0x26508e6d;                                                                                         \
        if (top & 4)                                                                                                   \
            chk ^= 0x1ea119fa;                                                                                         \
        if (top & 8)                                                                                                   \
            chk ^= 0x3d4233dd;                                                                                         \
        if (top & 16)                                                                                                  \
            chk ^= 0x2a1462b3;                                                                                         \
    } while (0)
    for (i = 0; i < sep; i++)
        POLY(tolower((unsigned char)s[i]) >> 5);
    POLY(0);
    for (i = 0; i < sep; i++)
        POLY(tolower((unsigned char)s[i]) & 31);
    for (i = sep + 1; i < n; i++) {
        const char *at = strchr(BECH32, tolower((unsigned char)s[i]));
        if (!at || !s[i])
            return 0;
        POLY(at - BECH32);
    }
#undef POLY
    if (chk == 1) {
        *variant = "bech32";
        return 1;
    }
    if (chk == 0x2bc830a3) {
        *variant = "bech32m";
        return 1;
    }
    return 0;
}

/* EIP-55: a hex digit is upper case where the matching nibble of the Keccak hash of the lower-case text is 8 or more. */
static int eip55(const char *hex40, int *checked)
{
    char lower[41];
    unsigned char digest[32];
    int has_lower = 0;
    int has_upper = 0;
    int i;

    for (i = 0; i < 40; i++) {
        if (!isxdigit((unsigned char)hex40[i]))
            return 0;
        has_lower |= hex40[i] >= 'a' && hex40[i] <= 'f';
        has_upper |= hex40[i] >= 'A' && hex40[i] <= 'F';
        lower[i] = (char)tolower((unsigned char)hex40[i]);
    }
    lower[40] = '\0';
    *checked = 0;
    if (!(has_lower && has_upper))
        return 1;
    fv_keccak256((const unsigned char *)lower, 40, digest);
    for (i = 0; i < 40; i++) {
        int nibble = (digest[i / 2] >> (i % 2 ? 0 : 4)) & 0xF;
        if (isalpha((unsigned char)hex40[i]) && ((nibble >= 8) != (isupper((unsigned char)hex40[i]) != 0)))
            return 0;
    }
    *checked = 1;
    return 1;
}

/* Monero codes eight bytes as eleven characters, block by block, and checks with Keccak. */
static int monero_ok(const char *s, size_t n, unsigned char *network)
{
    static const int block_chars[] = {0, 2, 3, 5, 6, 7, 9, 10, 11};
    unsigned char raw[80];
    unsigned char digest[32];
    size_t out = 0;
    size_t i = 0;

    if (n != 95 && n != 106)
        return 0;
    while (i < n) {
        size_t take = n - i >= 11 ? 11 : n - i;
        size_t bytes = 0;
        unsigned long long value = 0;
        size_t k;

        for (k = 1; k <= 8; k++)
            if ((size_t)block_chars[k] == take)
                bytes = k;
        if (!bytes || out + bytes > sizeof raw)
            return 0;
        /* Each block is one number of fixed width, so leading zero digits are padding and not bytes. */
        for (k = 0; k < take; k++) {
            const char *at = strchr(B58_BITCOIN, s[i + k]);
            unsigned digit;
            if (!at || !s[i + k])
                return 0;
            digit = (unsigned)(at - B58_BITCOIN);
            if (value > (0xFFFFFFFFFFFFFFFFull - digit) / 58ull)
                return 0;
            value = value * 58ull + digit;
        }
        if (bytes < 8 && (value >> (bytes * 8)) != 0)
            return 0;
        for (k = 0; k < bytes; k++)
            raw[out + k] = (unsigned char)(value >> (8 * (bytes - 1 - k)));
        out += bytes;
        i += take;
    }
    if (out < 5)
        return 0;
    fv_keccak256(raw, out - 4, digest);
    if (memcmp(digest, raw + out - 4, 4) != 0)
        return 0;
    *network = raw[0];
    return 1;
}

struct found {
    const char *currency;
    const char *kind;
    const char *check;
};

static int classify(const char *t, size_t n, struct found *f)
{
    unsigned char raw[128];
    size_t len;
    const char *variant;
    int checked;

    f->check = "checksum valid";
    if (n == 42 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X')) {
        if (!eip55(t + 2, &checked))
            return 0;
        f->currency = "Ethereum";
        f->kind = "account address";
        f->check = checked ? "checksum valid" : "no checksum in this spelling";
        return 1;
    }
    if (n >= 14 && (fv_istarts(t, "bc1") || fv_istarts(t, "ltc1") || fv_istarts(t, "tb1")) && bech32_ok(t, n, &variant)) {
        f->currency = fv_istarts(t, "ltc1") ? "Litecoin" : fv_istarts(t, "tb1") ? "Bitcoin testnet" : "Bitcoin";
        f->kind = strcmp(variant, "bech32m") == 0 ? "taproot address" : "segwit address";
        return 1;
    }
    if ((n == 95 || n == 106) && (t[0] == '4' || t[0] == '8')) {
        unsigned char network = 0;
        if (monero_ok(t, n, &network) && (network == 18 || network == 19 || network == 42)) {
            f->currency = "Monero";
            f->kind = network == 18 ? "standard address" : network == 19 ? "integrated address" : "subaddress";
            return 1;
        }
        return 0;
    }
    if (n >= 25 && n <= 35 && t[0] == 'r') {
        len = base58(t, n, B58_RIPPLE, raw, sizeof raw);
        if (len == 25 && raw[0] == 0 && check58(raw, len)) {
            f->currency = "XRP";
            f->kind = "account address";
            return 1;
        }
    }
    if (n < 26 || n > 112)
        return 0;
    len = base58(t, n, B58_BITCOIN, raw, sizeof raw);
    if (!len || !check58(raw, len))
        return 0;
    if (len == 25) {
        f->kind = "address";
        switch (raw[0]) {
        case 0x00:
            f->currency = "Bitcoin";
            f->kind = "pay-to-key address";
            return 1;
        case 0x05:
            f->currency = "Bitcoin";
            f->kind = "pay-to-script address";
            return 1;
        case 0x6F:
        case 0xC4:
            f->currency = "Bitcoin testnet";
            return 1;
        case 0x30:
        case 0x32:
            f->currency = "Litecoin";
            return 1;
        case 0x1E:
        case 0x16:
            f->currency = "Dogecoin";
            return 1;
        case 0x4C:
        case 0x10:
            f->currency = "Dash";
            return 1;
        case 0x41:
            f->currency = "TRON";
            return 1;
        default:
            return 0;
        }
    }
    if (len == 26 && raw[0] == 0x1C && (raw[1] == 0xB8 || raw[1] == 0xBD)) {
        f->currency = "Zcash";
        f->kind = "transparent address";
        return 1;
    }
    if ((len == 37 || len == 38) && raw[0] == 0x80) {
        f->currency = "Bitcoin";
        f->kind = "private key";
        return 1;
    }
    if (len == 82 && raw[0] == 0x04 && raw[1] == 0x88 && raw[2] == 0xB2 && raw[3] == 0x1E) {
        f->currency = "Bitcoin";
        f->kind = "extended public key";
        return 1;
    }
    if (len == 82 && raw[0] == 0x04 && raw[1] == 0x88 && raw[2] == 0xAD && raw[3] == 0xE4) {
        f->currency = "Bitcoin";
        f->kind = "extended private key";
        return 1;
    }
    return 0;
}

static int on_record(const fv_record *rec, void *user)
{
    struct scan *scan = user;
    unsigned char *buf;
    size_t n = 0;
    size_t i = 0;
    fv_buf seen;
    int found = 0;

    if (!fv_is_file(rec) || !fv_is_text(rec))
        return 0;
    buf = fv_read_content(rec, MAX_SCAN, &n);
    if (!buf)
        return 0;
    fv_buf_init(&seen);
    while (i < n && found < MAX_PER_FILE) {
        size_t start;
        size_t len;
        char token[120];
        struct found f;

        if (!isalnum(buf[i])) {
            i++;
            continue;
        }
        start = i;
        while (i < n && isalnum(buf[i]))
            i++;
        len = i - start;
        if (len < 14 || len >= sizeof token)
            continue;
        memcpy(token, buf + start, len);
        token[len] = '\0';
        memset(&f, 0, sizeof f);
        if (!classify(token, len, &f))
            continue;
        /* The same address repeated in one file is one hit. */
        {
            char key[124];
            snprintf(key, sizeof key, "\n%s\n", token);
            if (seen.d && strstr(seen.d, key))
                continue;
            if (!seen.n)
                fv_buf_putc(&seen, '\n');
            fv_buf_cstr(&seen, token);
            fv_buf_putc(&seen, '\n');
        }
        {
            fv_attrs *attrs = fv_attrs_new();
            fv_hit hit;
            char line[400];
            size_t from = start > 60 ? start - 60 : 0;
            size_t to = i + 60 < n ? i + 60 : n;
            char *context;

            if (!attrs) {
                scan->err = 1;
                break;
            }
            memset(&hit, 0, sizeof hit);
            context = fv_utf8_clean((const char *)buf + from, to - from, 1);
            fv_enrich_metadata(rec, attrs);
            fv_attrs_str(attrs, "keyword_kind", "wallet");
            fv_attrs_str(attrs, "keyword", token);
            fv_attrs_str(attrs, "currency", f.currency);
            fv_attrs_str(attrs, "wallet_kind", f.kind ? f.kind : "address");
            fv_attrs_str(attrs, "validation", f.check);
            fv_attrs_i64(attrs, "offset", (long long)start);
            snprintf(line, sizeof line, "%s %s: %s\n%s\n\n", f.currency, f.kind ? f.kind : "address", token, f.check);
            if (context) {
                fv_buf text;
                fv_buf_init(&text);
                fv_buf_cstr(&text, line);
                fv_buf_cstr(&text, context);
                hit.text = text.d;
                fv_emit_hit(scan->mod, rec, attrs, &hit);
                fv_buf_free(&text);
            } else {
                hit.text = line;
                fv_emit_hit(scan->mod, rec, attrs, &hit);
            }
            free(context);
            fv_attrs_free(attrs);
            scan->hits++;
            found++;
        }
    }
    fv_buf_free(&seen);
    free(buf);
    return scan->err ? -1 : 0;
}

static int run(const char *export_root, const fv_module *mod)
{
    struct scan scan = {mod, 0, 0};

    if (fv_walk(export_root, on_record, &scan) != 0 || scan.err) {
        fprintf(stderr, "%s: %s\n", mod->artefact_type, fv_walk_error());
        return -1;
    }
    return scan.hits;
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "crypto-wallet-hit",
        .main_category = "Analysis",
        .sub_category = "Keyword",
        .artefact_type = "crypto-wallet-hit",
        .description = "Cryptocurrency address or key in a text file whose built-in checksum is correct: "
                       "Bitcoin, Litecoin, Dogecoin, Dash, Zcash, TRON, XRP, Ethereum and Monero.",
        .version = "1",
        .run = run,
        .view = "text",
    };
    return fv_module_main(argc, argv, &mod);
}
