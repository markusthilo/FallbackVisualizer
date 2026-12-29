#include "fv.h"

#include "cfb.h"
#include "util.h"
#include "zip.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HEAD 4096

struct scan {
    const fv_module *mod;
    int hits;
};

struct verdict {
    const char *format;
    char detail[200];
};

static int starts(const unsigned char *d, size_t n, const char *sig, size_t len)
{
    return n >= len && memcmp(d, sig, len) == 0;
}

/* A variable-length integer of the RAR 5 layout. */
static size_t vint(const unsigned char *d, size_t n, size_t off, unsigned long long *value)
{
    unsigned shift = 0;

    *value = 0;
    while (off < n && shift < 64) {
        *value |= (unsigned long long)(d[off] & 0x7F) << shift;
        if (!(d[off++] & 0x80))
            return off;
        shift += 7;
    }
    return 0;
}

static int rar(const unsigned char *d, size_t n, struct verdict *v)
{
    if (starts(d, n, "Rar!\x1a\x07\x01\x00", 8)) {
        unsigned long long size, type;
        size_t off = vint(d, n, 12, &size);
        if (off && vint(d, n, off, &type) && type == 4) {
            v->format = "RAR archive";
            snprintf(v->detail, sizeof v->detail, "file names and content are encrypted");
            return 1;
        }
        /* Otherwise walk the headers for a file header that carries an encryption record. */
        off = 8;
        while (off + 7 < n) {
            size_t head = vint(d, n, off + 4, &size);
            unsigned long long flags, extra = 0, data = 0;
            size_t at;
            if (!head || size == 0 || size > n)
                break;
            at = vint(d, n, head, &type);
            if (!at || !(at = vint(d, n, at, &flags)))
                break;
            if ((flags & 1) && !(at = vint(d, n, at, &extra)))
                break;
            if ((flags & 2) && !(at = vint(d, n, at, &data)))
                break;
            if ((type == 2 || type == 3) && extra && extra < size) {
                size_t rec = head + (size_t)size - (size_t)extra;
                size_t end = head + (size_t)size;
                while (rec < end && end <= n) {
                    unsigned long long rsize, rtype;
                    size_t body = vint(d, n, rec, &rsize);
                    if (!body || !vint(d, n, body, &rtype))
                        break;
                    if (rtype == 1) {
                        v->format = "RAR archive";
                        snprintf(v->detail, sizeof v->detail, "a member is encrypted");
                        return 1;
                    }
                    rec = body + (size_t)rsize;
                }
            }
            if (data > n)
                break;
            off = head + (size_t)size + (size_t)data;
        }
        return 0;
    }
    if (starts(d, n, "Rar!\x1a\x07\x00", 7) && n >= 20) {
        unsigned flags = fv_le16(d + 10);
        size_t off = 7 + fv_le16(d + 12);
        if (flags & 0x0080) {
            v->format = "RAR archive";
            snprintf(v->detail, sizeof v->detail, "file names and content are encrypted");
            return 1;
        }
        if (off + 7 <= n && d[off + 2] == 0x74 && (fv_le16(d + off + 3) & 0x0004)) {
            v->format = "RAR archive";
            snprintf(v->detail, sizeof v->detail, "a member is encrypted");
            return 1;
        }
    }
    return 0;
}

/* The AES coder of 7-Zip has the id 06 F1 07 01. It shows in the header that lists the coders. */
static int seven_zip(const fv_record *rec, const unsigned char *d, size_t n, struct verdict *v)
{
    static const char coder[] = "\x06\xF1\x07\x01";
    const unsigned char *all;
    size_t len = 0;
    uint64_t off, size;
    int found = 0;

    if (!starts(d, n, "7z\xBC\xAF\x27\x1C", 6) || n < 32)
        return 0;
    off = fv_le64(d + 12);
    size = fv_le64(d + 20);
    all = fv_map(rec->abs_content, &len);
    if (!all)
        return 0;
    if (off < len && 32 + off < len && size <= len - 32 - off && size < 64u * 1024u * 1024u)
        found = fv_memfind(all + 32 + off, (size_t)size, coder, 4) != NULL;
    fv_unmap(all, len);
    if (!found)
        return 0;
    v->format = "7-Zip archive";
    snprintf(v->detail, sizeof v->detail, "AES-256 coder in the archive header");
    return 1;
}

static int zip(const fv_record *rec, const unsigned char *d, size_t n, struct verdict *v)
{
    const unsigned char *all;
    size_t len = 0;
    fv_zip *z;
    size_t i;
    long enc = 0;
    int aes = 0;

    if (!fv_zip_is(d, n))
        return 0;
    all = fv_map(rec->abs_content, &len);
    if (!all)
        return 0;
    z = fv_zip_open(all, len);
    if (z) {
        for (i = 0; i < z->count; i++) {
            enc += z->entries[i].encrypted;
            aes |= z->entries[i].encrypted && z->entries[i].method == 99;
        }
        if (enc) {
            v->format = "ZIP archive";
            snprintf(v->detail, sizeof v->detail, "%ld of %zu members encrypted with %s", enc, z->count,
                     aes ? "AES" : "the legacy ZIP cipher");
        }
        fv_zip_close(z);
    }
    fv_unmap(all, len);
    return enc > 0;
}

/* Office: a new-format file is an OLE container around an EncryptedPackage stream; old formats set a flag. */
static int office(const fv_record *rec, const unsigned char *d, size_t n, struct verdict *v)
{
    const unsigned char *all;
    size_t len = 0;
    fv_cfb *cfb;
    int index;
    int hit = 0;

    if (!fv_cfb_is(d, n))
        return 0;
    all = fv_map(rec->abs_content, &len);
    if (!all)
        return 0;
    cfb = fv_cfb_open(all, len);
    if (cfb) {
        if (fv_cfb_find(cfb, "EncryptedPackage") >= 0) {
            v->format = "Office document";
            snprintf(v->detail, sizeof v->detail, "password to open (EncryptedPackage stream)");
            hit = 1;
        } else if ((index = fv_cfb_find(cfb, "WordDocument")) >= 0) {
            size_t got = 0;
            unsigned char *fib = fv_cfb_read(cfb, (size_t)index, 64u * 1024u * 1024u, &got);
            if (fib && got >= 12 && (fv_le16(fib + 10) & 0x0100)) {
                v->format = "Word document";
                snprintf(v->detail, sizeof v->detail, "password to open (encryption flag in the file header)");
                hit = 1;
            }
            free(fib);
        } else if ((index = fv_cfb_find(cfb, "Workbook")) >= 0 || (index = fv_cfb_find(cfb, "Book")) >= 0) {
            size_t got = 0;
            unsigned char *book = fv_cfb_read(cfb, (size_t)index, 64u * 1024u * 1024u, &got);
            size_t off = 0;
            int records = 0;
            /* The FILEPASS record follows the first BOF record when the workbook is encrypted. */
            while (book && off + 4 <= got && records < 8) {
                unsigned type = fv_le16(book + off);
                unsigned size = fv_le16(book + off + 2);
                if (type == 0x002F) {
                    v->format = "Excel workbook";
                    snprintf(v->detail, sizeof v->detail, "password to open (FILEPASS record)");
                    hit = 1;
                    break;
                }
                off += 4 + (size_t)size;
                records++;
            }
            free(book);
        }
        fv_cfb_close(cfb);
    }
    fv_unmap(all, len);
    return hit;
}

static int pdf(const fv_record *rec, const unsigned char *d, size_t n, struct verdict *v)
{
    const unsigned char *all;
    size_t len = 0;
    int hit;

    if (!fv_memfind(d, n < 1024 ? n : 1024, "%PDF-", 5))
        return 0;
    all = fv_map(rec->abs_content, &len);
    if (!all)
        return 0;
    hit = fv_memfind(all, len, "/Encrypt", 8) != NULL;
    fv_unmap(all, len);
    if (hit) {
        v->format = "PDF document";
        snprintf(v->detail, sizeof v->detail, "encryption dictionary present");
    }
    return hit;
}

static int text_has(const unsigned char *d, size_t n, const char *needle)
{
    return fv_memfind(d, n, needle, strlen(needle)) != NULL;
}

/* The cipher name of an OpenSSH private key sits in the first base64 line. "none" means the key is not protected. */
static int openssh_key(const unsigned char *d, size_t n, struct verdict *v)
{
    static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const unsigned char *p = fv_memfind(d, n, "-----BEGIN OPENSSH PRIVATE KEY-----", 35);
    unsigned char raw[96];
    size_t o = 0;
    unsigned acc = 0;
    int bits = 0;
    size_t i;
    uint32_t len;

    if (!p)
        return 0;
    for (i = (size_t)(p - d) + 35; i < n && o < sizeof raw; i++) {
        const char *at = d[i] ? strchr(b64, d[i]) : NULL;
        if (!at) {
            if (d[i] == '-' || d[i] == '=')
                break;
            continue;
        }
        acc = (acc << 6) | (unsigned)(at - b64);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            raw[o++] = (unsigned char)((acc >> bits) & 0xFF);
        }
    }
    if (o < 24 || memcmp(raw, "openssh-key-v1\0", 15) != 0)
        return 0;
    len = fv_be32(raw + 15);
    if (len == 0 || len > 40 || 19 + len > o)
        return 0;
    if (len == 4 && memcmp(raw + 19, "none", 4) == 0)
        return 0;
    v->format = "OpenSSH private key";
    snprintf(v->detail, sizeof v->detail, "passphrase protected, cipher %.*s", (int)len, raw + 19);
    return 1;
}

static int signatures(const unsigned char *d, size_t n, struct verdict *v)
{
    if (starts(d, n, "LUKS\xBA\xBE", 6) && n >= 8) {
        v->format = "LUKS volume";
        snprintf(v->detail, sizeof v->detail, "version %u", fv_be16(d + 6));
        return 1;
    }
    if (n >= 11 && memcmp(d + 3, "-FVE-FS-", 8) == 0) {
        v->format = "BitLocker volume";
        snprintf(v->detail, sizeof v->detail, "volume boot record of an encrypted volume");
        return 1;
    }
    if (starts(d, n, "\x03\xD9\xA2\x9A\x67\xFB\x4B\xB5", 8) || starts(d, n, "\x03\xD9\xA2\x9A\x65\xFB\x4B\xB5", 8)) {
        v->format = "KeePass database";
        snprintf(v->detail, sizeof v->detail, "%s", d[4] == 0x67 ? "KDBX format" : "KDB format");
        return 1;
    }
    if (starts(d, n, "Salted__", 8)) {
        v->format = "OpenSSL encrypted file";
        snprintf(v->detail, sizeof v->detail, "salted password-based encryption");
        return 1;
    }
    if (starts(d, n, "age-encryption.org/v1", 21)) {
        v->format = "age encrypted file";
        v->detail[0] = '\0';
        return 1;
    }
    if (starts(d, n, "encrcdsa", 8) || starts(d, n, "cdsaencr", 8)) {
        v->format = "Apple disk image";
        snprintf(v->detail, sizeof v->detail, "encrypted disk image header");
        return 1;
    }
    if (starts(d, n, "ANDROID BACKUP\n", 15)) {
        /* Line 4 names the cipher, or says none. */
        const unsigned char *p = d + 15;
        int line = 1;
        while (p < d + n && line < 3) {
            if (*p++ == '\n')
                line++;
        }
        if (p < d + n && line == 3 && memcmp(p, "none", n - (size_t)(p - d) < 4 ? n - (size_t)(p - d) : 4) != 0) {
            size_t len = 0;
            while (p + len < d + n && p[len] != '\n' && len < 30)
                len++;
            v->format = "Android backup";
            snprintf(v->detail, sizeof v->detail, "cipher %.*s", (int)len, p);
            return 1;
        }
        return 0;
    }
    if (text_has(d, n < 256 ? n : 256, "-----BEGIN PGP MESSAGE-----")) {
        v->format = "PGP message";
        snprintf(v->detail, sizeof v->detail, "armoured");
        return 1;
    }
    if (n >= 3 && d[0] == 0x8C && d[1] == 0x0D && d[2] == 0x04) {
        v->format = "PGP message";
        snprintf(v->detail, sizeof v->detail, "encrypted with a passphrase");
        return 1;
    }
    if (n >= 4 && d[0] == 0x85 && (d[1] == 0x01 || d[1] == 0x02) && d[3] == 0x03) {
        v->format = "PGP message";
        snprintf(v->detail, sizeof v->detail, "encrypted to a public key");
        return 1;
    }
    if (text_has(d, n, "-----BEGIN ENCRYPTED PRIVATE KEY-----")) {
        v->format = "private key";
        snprintf(v->detail, sizeof v->detail, "PKCS #8, passphrase protected");
        return 1;
    }
    if (text_has(d, n, "PRIVATE KEY-----") && text_has(d, n, "Proc-Type: 4,ENCRYPTED")) {
        v->format = "private key";
        snprintf(v->detail, sizeof v->detail, "PEM, passphrase protected");
        return 1;
    }
    if (text_has(d, n, "PuTTY-User-Key-File-") && text_has(d, n, "Encryption: ") && !text_has(d, n, "Encryption: none")) {
        v->format = "PuTTY private key";
        snprintf(v->detail, sizeof v->detail, "passphrase protected");
        return 1;
    }
    return openssh_key(d, n, v);
}

static int on_record(const fv_record *rec, void *user)
{
    struct scan *scan = user;
    unsigned char *head;
    size_t n = 0;
    struct verdict v;
    fv_attrs *attrs;
    fv_hit hit;
    char text[320];

    if (!fv_is_file(rec) || rec->magic_len < 8)
        return 0;
    head = fv_read_content(rec, HEAD, &n);
    if (!head)
        return 0;
    memset(&v, 0, sizeof v);
    if (!(signatures(head, n, &v) || rar(head, n, &v) || zip(rec, head, n, &v) || office(rec, head, n, &v) ||
          pdf(rec, head, n, &v) || seven_zip(rec, head, n, &v))) {
        free(head);
        return 0;
    }
    free(head);
    attrs = fv_attrs_new();
    if (!attrs)
        return 0;
    memset(&hit, 0, sizeof hit);
    fv_enrich_metadata(rec, attrs);
    fv_attrs_str(attrs, "encrypted_format", v.format);
    if (v.detail[0])
        fv_attrs_str(attrs, "encryption_detail", v.detail);
    snprintf(text, sizeof text, "%s\n%s\n", v.format, v.detail);
    hit.text = text;
    hit.view = "record";
    fv_emit_hit(scan->mod, rec, attrs, &hit);
    scan->hits++;
    fv_attrs_free(attrs);
    return 0;
}

static int run(const char *export_root, const fv_module *mod)
{
    struct scan scan = {mod, 0};

    if (fv_walk(export_root, on_record, &scan) != 0) {
        fprintf(stderr, "%s: %s\n", mod->artefact_type, fv_walk_error());
        return -1;
    }
    return scan.hits;
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "encrypted-file",
        .main_category = "Analysis",
        .sub_category = "Encryption",
        .artefact_type = "encrypted-file",
        .description = "File that its own format marks as encrypted: ZIP, RAR and 7-Zip archives, Office and "
                       "PDF documents, LUKS and BitLocker volumes, KeePass databases, PGP, OpenSSL and age "
                       "files, Android backups and protected private keys.",
        .version = "1",
        .run = run,
        .view = "record",
    };
    return fv_module_main(argc, argv, &mod);
}
