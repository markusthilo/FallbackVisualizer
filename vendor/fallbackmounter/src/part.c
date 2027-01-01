#include "internal.h"

#include <ctype.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <linux/fs.h>

#ifndef BLKGETSIZE64
#define BLKGETSIZE64 _IOR(0x12, 114, size_t)
#endif

static int read_exact(fm_read_fn rd, void *ctx, void *buf, size_t n, uint64_t off)
{
    uint8_t *p = buf;
    size_t got = 0;

    memset(buf, 0, n);
    while (got < n) {
        int r = rd(ctx, p + got, n - got, off + got);
        if (r < 0)
            return -1;
        if (r == 0)
            break;
        got += (size_t)r;
    }
    return 0;
}

static void copy_text(char *dst, size_t dstlen, const uint8_t *src, size_t n)
{
    size_t i;
    size_t j = 0;

    if (dstlen == 0)
        return;
    for (i = 0; i < n && j + 1 < dstlen; i++) {
        unsigned char c = src[i];
        if (c == 0)
            break;
        if (c < 32 || c > 126)
            continue;
        dst[j++] = (char)c;
    }
    while (j > 0 && dst[j - 1] == ' ')
        j--;
    dst[j] = '\0';
}

static void detail_set(fm_part *part, const char *text)
{
    snprintf(part->detail, sizeof part->detail, "%s", text ? text : "");
}

static const char *raid_level_name(int32_t level)
{
    switch (level) {
    case 0: return "raid0";
    case 1: return "raid1";
    case 4: return "raid4";
    case 5: return "raid5";
    case 6: return "raid6";
    case 10: return "raid10";
    case -1: return "linear";
    default: return "raid";
    }
}

static void uuid_bytes(const uint8_t *p, char *out, size_t len)
{
    snprintf(out, len, "%02x%02x%02x%02x:%02x%02x%02x%02x:%02x%02x%02x%02x:%02x%02x%02x%02x", p[0], p[1], p[2],
             p[3], p[4], p[5], p[6], p[7], p[8], p[9], p[10], p[11], p[12], p[13], p[14], p[15]);
}

static void ext_uuid(const uint8_t *p, char *out, size_t len)
{
    snprintf(out, len, "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x", fm_le32(p), fm_le16(p + 4),
             fm_le16(p + 6), p[8], p[9], p[10], p[11], p[12], p[13], p[14], p[15]);
}

static int json_string(const char *json, const char *key, char *out, size_t outlen)
{
    char pat[64];
    const char *p;
    size_t i = 0;

    snprintf(pat, sizeof pat, "\"%s\"", key);
    p = strstr(json, pat);
    if (!p)
        return -1;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
        p++;
    if (*p != ':')
        return -1;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
        p++;
    if (*p != '"')
        return -1;
    p++;
    while (*p && *p != '"' && i + 1 < outlen) {
        if (*p == '\\' && p[1])
            p++;
        out[i++] = *p++;
    }
    out[i] = '\0';
    return i ? 0 : -1;
}

static int take_ident(const char *s, char *out, size_t outlen, const char **end)
{
    size_t n = 0;
    if (!((*s >= 'A' && *s <= 'Z') || (*s >= 'a' && *s <= 'z') || *s == '_'))
        return -1;
    while (isalnum((unsigned char)*s) || *s == '_' || *s == '-' || *s == '+' || *s == '.') {
        if (n + 1 < outlen)
            out[n++] = *s;
        s++;
    }
    out[n] = '\0';
    *end = s;
    return n ? 0 : -1;
}

static void lvm_list(const char *text, char *vg, size_t vglen, char *lvs, size_t lvslen)
{
    const char *p = text;
    int depth = 0;
    int in_str = 0;
    int lv_depth = -1;
    int nlv = 0;

    vg[0] = '\0';
    lvs[0] = '\0';
    while (*p) {
        char id[64];
        const char *next;
        if (*p == '#') {
            while (*p && *p != '\n')
                p++;
            continue;
        }
        if (*p == '"') {
            in_str = !in_str;
            p++;
            continue;
        }
        if (in_str) {
            p++;
            continue;
        }
        if (*p == '{') {
            depth++;
            p++;
            continue;
        }
        if (*p == '}') {
            depth--;
            p++;
            continue;
        }
        if (take_ident(p, id, sizeof id, &next) != 0) {
            p++;
            continue;
        }
        p = next;
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
            p++;
        if (strcmp(id, "logical_volumes") == 0)
            lv_depth = depth;
        else if (lv_depth >= 0 && depth == lv_depth + 1 && *p == '{') {
            size_t used = strlen(lvs);
            if (nlv >= 8) {
                if (used + 5 < lvslen && !strstr(lvs, "..."))
                    snprintf(lvs + used, lvslen - used, "%s...", used ? ", " : "");
            } else if (used + strlen(id) + 3 < lvslen) {
                snprintf(lvs + used, lvslen - used, "%s%s", used ? ", " : "", id);
                nlv++;
            }
        } else if (!vg[0] && depth == 0 && *p == '{') {
            snprintf(vg, vglen, "%s", id);
        }
    }
}

static uint64_t vol_base(const fm_part *p)
{
    return p->start + p->data_off;
}

static uint64_t vol_span(const fm_part *p)
{
    if (p->data_off >= p->size)
        return 0;
    return p->size - p->data_off;
}

static void describe_lvm(fm_read_fn rd, void *ctx, fm_part *part)
{
    uint8_t sector[512];
    uint8_t *meta = NULL;
    uint32_t contents;
    uint64_t moff = 0;
    uint64_t msz = 0;
    int list = 0;
    size_t pos;
    char vg[64];
    char lvs[160];
    char line[240];

    if (read_exact(rd, ctx, sector, sizeof sector, vol_base(part) + 512) != 0)
        return;
    if (memcmp(sector, "LABELONE", 8) != 0)
        return;
    contents = fm_le32(sector + 20);
    if (contents < 32 || contents > sizeof sector - 72)
        return;
    pos = contents + 40;
    while (pos + 16 <= sizeof sector && list < 2) {
        uint64_t off = fm_le64(sector + pos);
        uint64_t sz = fm_le64(sector + pos + 8);
        pos += 16;
        if (off == 0 && sz == 0) {
            list++;
            continue;
        }
        if (list == 1 && sz > 0 && msz == 0) {
            moff = off;
            msz = sz;
        }
    }
    if (moff == 0 || msz < 64 || moff >= vol_span(part))
        return;
    if (msz > 128 * 1024)
        msz = 128 * 1024;
    if (moff + msz > vol_span(part))
        msz = vol_span(part) - moff;
    meta = malloc((size_t)msz + 1);
    if (!meta)
        return;
    if (read_exact(rd, ctx, meta, (size_t)msz, vol_base(part) + moff) != 0) {
        free(meta);
        return;
    }
    meta[msz] = '\0';
    if (msz > 56 && memcmp(meta + 4, " LVM2 x[5A%r0N*>", 16) == 0) {
        uint64_t ro = fm_le64(meta + 40);
        uint64_t rs = fm_le64(meta + 48);
        if (ro >= msz || rs == 0 || ro + rs > msz) {
            free(meta);
            detail_set(part, "LVM2 physical volume");
            return;
        }
        memmove(meta, meta + ro, (size_t)rs);
        meta[rs] = '\0';
    }
    lvm_list((char *)meta, vg, sizeof vg, lvs, sizeof lvs);
    free(meta);
    if (vg[0] && lvs[0])
        snprintf(line, sizeof line, "volume group \"%s\", logical volumes: %s", vg, lvs);
    else if (vg[0])
        snprintf(line, sizeof line, "volume group \"%s\"", vg);
    else
        snprintf(line, sizeof line, "LVM2 physical volume");
    detail_set(part, line);
}

static void describe_luks(fm_read_fn rd, void *ctx, fm_part *part)
{
    uint8_t hdr[592];
    unsigned version;
    char uuid[48];
    char cipher[40];
    char mode[40];
    char hash[40];
    char label[56];
    char line[240];

    if (read_exact(rd, ctx, hdr, sizeof hdr, vol_base(part)) != 0)
        return;
    version = fm_be16(hdr + 6);
    copy_text(uuid, sizeof uuid, hdr + 168, 40);
    if (version == 1) {
        int slots = 0;
        int s;
        copy_text(cipher, sizeof cipher, hdr + 8, 32);
        copy_text(mode, sizeof mode, hdr + 40, 32);
        copy_text(hash, sizeof hash, hdr + 72, 32);
        for (s = 0; s < 8; s++) {
            if (208 + (s + 1) * 48 <= (int)sizeof hdr && fm_be32(hdr + 208 + s * 48) == 0x00ac71f3u)
                slots++;
        }
        snprintf(line, sizeof line, "LUKS1, %s%s%s%s%s, %d keyslot%s, uuid %s", cipher,
                 mode[0] ? "-" : "", mode, hash[0] ? ", " : "", hash, slots, slots == 1 ? "" : "s",
                 uuid[0] ? uuid : "unknown");
        detail_set(part, line);
        return;
    }
    copy_text(label, sizeof label, hdr + 24, 48);
    cipher[0] = '\0';
    if (vol_span(part) > 8192) {
        char *json = malloc(128 * 1024 + 1);
        if (json) {
            size_t n = 128 * 1024;
            if ((uint64_t)n > vol_span(part) - 4096)
                n = (size_t)(vol_span(part) - 4096);
            if (read_exact(rd, ctx, json, n, vol_base(part) + 4096) == 0) {
                json[n] = '\0';
                json_string(json, "encryption", cipher, sizeof cipher);
            }
            free(json);
        }
    }
    if (cipher[0] && label[0])
        snprintf(line, sizeof line, "LUKS2, %s, uuid %s, label \"%s\"", cipher, uuid[0] ? uuid : "unknown", label);
    else if (cipher[0])
        snprintf(line, sizeof line, "LUKS2, %s, uuid %s", cipher, uuid[0] ? uuid : "unknown");
    else
        snprintf(line, sizeof line, "LUKS%u, uuid %s", version, uuid[0] ? uuid : "unknown");
    detail_set(part, line);
}

static void describe_raid(fm_read_fn rd, void *ctx, fm_part *part)
{
    uint8_t sb[256];
    uint64_t rel = 0;
    const char *meta = NULL;
    char uuid[48];
    char name[40];
    char line[240];
    int32_t level;
    unsigned disks;
    unsigned devno;

    if (vol_span(part) >= 8 && read_exact(rd, ctx, sb, 8, vol_base(part)) == 0 && fm_le32(sb) == 0xa92b4efcu &&
        fm_le32(sb + 4) == 1) {
        rel = 0;
        meta = "1.1";
    } else if (vol_span(part) >= 4096 + 8 && read_exact(rd, ctx, sb, 8, vol_base(part) + 4096) == 0 &&
               fm_le32(sb) == 0xa92b4efcu && fm_le32(sb + 4) == 1) {
        rel = 4096;
        meta = "1.2";
    } else if (vol_span(part) >= 128 * 1024) {
        rel = (vol_span(part) & ~((uint64_t)65536 - 1)) - 65536;
        if (read_exact(rd, ctx, sb, 8, vol_base(part) + rel) != 0 || fm_le32(sb) != 0xa92b4efcu)
            return;
        meta = fm_le32(sb + 4) == 0 ? "0.90" : "1.0";
    } else {
        return;
    }
    if (read_exact(rd, ctx, sb, sizeof sb, vol_base(part) + rel) != 0)
        return;
    if (strcmp(meta, "0.90") == 0) {
        level = (int32_t)fm_le32(sb + 28);
        disks = fm_le32(sb + 40);
        snprintf(uuid, sizeof uuid, "%08x:%08x:%08x:%08x", fm_le32(sb + 20), fm_le32(sb + 52), fm_le32(sb + 56),
                 fm_le32(sb + 60));
        snprintf(line, sizeof line, "%s, %u devices, metadata %s, uuid %s", raid_level_name(level), disks, meta, uuid);
        detail_set(part, line);
        return;
    }
    uuid_bytes(sb + 16, uuid, sizeof uuid);
    copy_text(name, sizeof name, sb + 32, 32);
    level = (int32_t)fm_le32(sb + 72);
    disks = fm_le32(sb + 92);
    devno = fm_le32(sb + 160);
    if (name[0])
        snprintf(line, sizeof line, "%s, %u devices, metadata %s, uuid %s, name %s, device %u", raid_level_name(level),
                 disks, meta, uuid, name, devno);
    else
        snprintf(line, sizeof line, "%s, %u devices, metadata %s, uuid %s, device %u", raid_level_name(level), disks,
                 meta, uuid, devno);
    detail_set(part, line);
}

static void describe_btrfs(fm_read_fn rd, void *ctx, fm_part *part)
{
    uint8_t sb[640];
    char label[128];
    char names[160];
    char line[240];
    uint64_t root;
    uint32_t nodesize;
    unsigned level;
    unsigned nritems;
    unsigned i;
    int nnames = 0;
    uint8_t *node;

    if (vol_span(part) < 0x10000 + sizeof sb)
        return;
    if (read_exact(rd, ctx, sb, sizeof sb, vol_base(part) + 0x10000) != 0)
        return;
    if (memcmp(sb + 0x40, "_BHRfS_M", 8) != 0)
        return;
    copy_text(label, sizeof label, sb + 0x12b, 256);
    root = fm_le64(sb + 80);
    nodesize = fm_le32(sb + 148);
    level = sb[198];
    names[0] = '\0';
    if (level == 0 && nodesize >= 512 && nodesize <= 65536 && root > 0 && root + nodesize <= vol_span(part)) {
        node = malloc(nodesize);
        if (node && read_exact(rd, ctx, node, nodesize, vol_base(part) + root) == 0) {
            nritems = fm_le32(node + 96);
            if (nritems > 256)
                nritems = 256;
            for (i = 0; i < nritems; i++) {
                const uint8_t *item = node + 101 + (size_t)i * 25;
                uint32_t doff;
                uint32_t dsz;
                unsigned namelen;
                char one[64];
                size_t used;
                if (101 + (size_t)(i + 1) * 25 > nodesize)
                    break;
                if (item[8] != 144)
                    continue;
                doff = fm_le32(item + 17);
                dsz = fm_le32(item + 21);
                if ((uint64_t)doff + dsz > nodesize || dsz < 18)
                    continue;
                namelen = fm_le16(node + doff + 16);
                if (namelen == 0 || namelen > 48 || 18u + namelen > dsz)
                    continue;
                copy_text(one, sizeof one, node + doff + 18, namelen);
                if (!one[0])
                    continue;
                used = strlen(names);
                if (nnames >= 8) {
                    if (used + 5 < sizeof names)
                        snprintf(names + used, sizeof names - used, "%s...", used ? ", " : "");
                    break;
                }
                if (used + strlen(one) + 3 >= sizeof names)
                    break;
                snprintf(names + used, sizeof names - used, "%s%s", used ? ", " : "", one);
                nnames++;
            }
        }
        free(node);
    }
    if (label[0] && names[0])
        snprintf(line, sizeof line, "label \"%s\", subvolumes: %s", label, names);
    else if (names[0])
        snprintf(line, sizeof line, "subvolumes: %s", names);
    else if (label[0])
        snprintf(line, sizeof line, "label \"%s\"", label);
    else if (level != 0)
        snprintf(line, sizeof line, "subvolume names are in a multi-level tree");
    else
        line[0] = '\0';
    if (line[0])
        detail_set(part, line);
}

static void describe_ext(fm_read_fn rd, void *ctx, fm_part *part)
{
    uint8_t sb[256];
    char label[20];
    char uuid[48];
    char line[120];

    if (read_exact(rd, ctx, sb, sizeof sb, vol_base(part) + 1024) != 0)
        return;
    copy_text(label, sizeof label, sb + 120, 16);
    ext_uuid(sb + 104, uuid, sizeof uuid);
    if (label[0])
        snprintf(line, sizeof line, "label \"%s\", uuid %s", label, uuid);
    else
        snprintf(line, sizeof line, "uuid %s", uuid);
    detail_set(part, line);
}

static void describe_ntfs(fm_read_fn rd, void *ctx, fm_part *part)
{
    static const uint8_t guid[16] = {0x6b, 0x87, 0x08, 0x38, 0x76, 0xc1, 0x48, 0x4e,
                                      0xb7, 0xae, 0x04, 0x04, 0x6e, 0x6c, 0xc7, 0x52};
    uint8_t hdr[24];
    if (vol_span(part) < 7680 + sizeof hdr)
        return;
    if (read_exact(rd, ctx, hdr, sizeof hdr, vol_base(part) + 7680) != 0)
        return;
    if (memcmp(hdr, guid, sizeof guid) == 0 && fm_le32(hdr + 20) == 1)
        detail_set(part, "volume shadow copies present");
}

static void describe_xfs(fm_read_fn rd, void *ctx, fm_part *part)
{
    uint8_t sb[128];
    char label[16];
    char line[48];
    if (read_exact(rd, ctx, sb, sizeof sb, vol_base(part)) != 0)
        return;
    copy_text(label, sizeof label, sb + 108, 12);
    if (!label[0])
        return;
    snprintf(line, sizeof line, "label \"%s\"", label);
    detail_set(part, line);
}

static void hash_add(fm_part *part, const char *line)
{
    size_t used = strlen(part->hashes);
    size_t add = strlen(line);
    if (used + add + 2 >= sizeof part->hashes)
        return;
    if (used)
        part->hashes[used++] = '\n';
    memcpy(part->hashes + used, line, add + 1);
}

static void hex_bytes(char *dst, const uint8_t *src, size_t n)
{
    static const char *hexd = "0123456789abcdef";
    size_t i;
    for (i = 0; i < n; i++) {
        dst[i * 2] = hexd[src[i] >> 4];
        dst[i * 2 + 1] = hexd[src[i] & 0x0f];
    }
    dst[n * 2] = '\0';
}

static void bitlocker_password_hash(fm_part *part, const uint8_t *vmk, size_t vmklen)
{
    size_t pos = 28;
    uint8_t salt[16];
    int have_salt = 0;

    if (vmklen < 28)
        return;
    while (pos + 8 <= vmklen) {
        unsigned esize = fm_le16(vmk + pos);
        unsigned vtype;
        const uint8_t *data;
        unsigned dlen;
        if (esize < 8 || pos + esize > vmklen)
            break;
        vtype = fm_le16(vmk + pos + 4);
        data = vmk + pos + 8;
        dlen = esize - 8;
        if (vtype == 3 && dlen >= 20) {
            memcpy(salt, data + 4, 16);
            have_salt = 1;
        } else if (vtype == 5 && have_salt && dlen >= 28 && dlen - 12 <= 256) {
            char shex[33];
            char nhex[25];
            char blob[513];
            char line[700];
            unsigned maclen = dlen - 12;
            int version;
            hex_bytes(shex, salt, 16);
            hex_bytes(nhex, data, 12);
            hex_bytes(blob, data + 12, maclen);
            for (version = 0; version <= 1; version++) {
                snprintf(line, sizeof line, "$bitlocker$%d$16$%s$1048576$12$%s$%u$%s", version, shex, nhex, maclen,
                         blob);
                hash_add(part, line);
            }
        }
        pos += esize;
    }
}

static const char *bitlocker_cipher(unsigned method)
{
    switch (method) {
    case 0x8000:
        return "AES-128-CBC with diffuser";
    case 0x8001:
        return "AES-256-CBC with diffuser";
    case 0x8002:
        return "AES-128-CBC";
    case 0x8003:
        return "AES-256-CBC";
    case 0x8004:
        return "AES-128-XTS";
    case 0x8005:
        return "AES-256-XTS";
    default:
        return NULL;
    }
}

static void bitlocker_vmk(fm_part *part, const uint8_t *data, size_t len, int *clear_key, int *tpm, int *startup,
                          int *recovery, int *password)
{
    unsigned kind;
    if (len < 28)
        return;
    kind = fm_le16(data + 26);
    if (kind == 0)
        *clear_key = 1;
    else if (kind == 0x100 || kind == 0x500 || kind == 0x600 || kind == 0x700)
        *tpm = 1;
    else if (kind == 0x200)
        *startup = 1;
    else if (kind == 0x800)
        *recovery = 1;
    else if (kind == 0x2000) {
        *password = 1;
        bitlocker_password_hash(part, data, len);
    }
    if (kind == 0x200 || kind == 0x600 || kind == 0x700)
        *startup = 1;
}

static int bitlocker_metadata(fm_part *part, const uint8_t *block, size_t len)
{
    size_t pos;
    uint32_t msize;
    unsigned method = 0;
    int clear_key = 0;
    int tpm = 0;
    int startup = 0;
    int recovery = 0;
    int password = 0;
    int any = 0;
    char words[160];
    char line[240];
    const char *cipher;

    if (len < 112 || memcmp(block, "-FVE-FS-", 8) != 0)
        return 0;
    msize = fm_le32(block + 64);
    if (msize < 112 || msize > len)
        return 0;
    method = fm_le16(block + 64 + 36);
    pos = 112;
    while (pos + 8 <= msize) {
        unsigned esize = fm_le16(block + pos);
        unsigned vtype;
        if (esize < 8 || pos + esize > msize)
            break;
        vtype = fm_le16(block + pos + 4);
        if (vtype == 8) {
            bitlocker_vmk(part, block + pos + 8, esize - 8, &clear_key, &tpm, &startup, &recovery, &password);
            any = 1;
        }
        pos += esize;
    }
    if (!any && method == 0)
        return 0;
    part->clear_key = clear_key;
    part->tpm = tpm;
    words[0] = '\0';
    if (clear_key)
        snprintf(words, sizeof words, "clear key");
    if (tpm) {
        snprintf(line, sizeof line, "%s%sTPM", words, words[0] ? ", " : "");
        snprintf(words, sizeof words, "%s", line);
    }
    if (startup) {
        snprintf(line, sizeof line, "%s%sstartup key", words, words[0] ? ", " : "");
        snprintf(words, sizeof words, "%s", line);
    }
    if (recovery) {
        snprintf(line, sizeof line, "%s%srecovery password", words, words[0] ? ", " : "");
        snprintf(words, sizeof words, "%s", line);
    }
    if (password) {
        snprintf(line, sizeof line, "%s%spassword", words, words[0] ? ", " : "");
        snprintf(words, sizeof words, "%s", line);
    }
    cipher = bitlocker_cipher(method);
    if (cipher && words[0])
        snprintf(line, sizeof line, "%s, %s", cipher, words);
    else if (cipher)
        snprintf(line, sizeof line, "%s", cipher);
    else if (words[0])
        snprintf(line, sizeof line, "%s", words);
    else
        snprintf(line, sizeof line, "encrypted");
    detail_set(part, line);
    return 1;
}

static void describe_bitlocker(fm_read_fn rd, void *ctx, fm_part *part)
{
    uint8_t boot[512];
    uint64_t base;
    int i;

    if (vol_span(part) < sizeof boot || read_exact(rd, ctx, boot, sizeof boot, vol_base(part)) != 0)
        return;
    if (memcmp(boot + 3, "-FVE-FS-", 8) == 0)
        base = 0xb0;
    else if (memcmp(boot + 3, "MSWIN4.1", 8) == 0)
        base = 0x1b8;
    else
        return;
    for (i = 0; i < 3; i++) {
        uint64_t off = fm_le64(boot + base + (unsigned)i * 8);
        uint8_t head[128];
        uint8_t *block;
        uint32_t msize;
        if (off < sizeof boot || off >= vol_span(part) || vol_span(part) - off < sizeof head)
            continue;
        if (read_exact(rd, ctx, head, sizeof head, vol_base(part) + off) != 0)
            continue;
        if (memcmp(head, "-FVE-FS-", 8) != 0)
            continue;
        msize = fm_le32(head + 64);
        if (msize < 128 || msize > 65536 || off + msize > vol_span(part))
            continue;
        block = malloc(msize);
        if (!block)
            continue;
        if (read_exact(rd, ctx, block, msize, vol_base(part) + off) == 0 &&
            bitlocker_metadata(part, block, msize)) {
            free(block);
            return;
        }
        free(block);
    }
    detail_set(part, "encrypted");
}

static int privhead_valid(const uint8_t *b)
{
    uint16_t major;
    uint16_t minor;

    if (memcmp(b, "PRIVHEAD", 8) != 0)
        return 0;
    major = fm_be16(b + 0x0c);
    minor = fm_be16(b + 0x0e);
    return major == 2 && (minor == 11 || minor == 12);
}

static int ldm_named(const fm_part *part)
{
    return strcmp(part->type_name, "Windows dynamic") == 0 ||
           strcmp(part->type_name, "Microsoft LDM metadata") == 0 ||
           strcmp(part->type_name, "Microsoft LDM data") == 0;
}

static uint64_t find_privhead(fm_read_fn rd, void *ctx, const fm_part *part, uint8_t *out)
{
    uint64_t cand[4];
    int n = 0;
    int i;

    if (ldm_named(part) || part->start == 0)
        cand[n++] = 0xc00;
    if (ldm_named(part)) {
        cand[n++] = part->start;
        if (part->size >= 512)
            cand[n++] = part->start + part->size - 512;
    }
    for (i = 0; i < n; i++) {
        int j;
        int seen = 0;
        for (j = 0; j < i; j++) {
            if (cand[j] == cand[i])
                seen = 1;
        }
        if (seen)
            continue;
        if (read_exact(rd, ctx, out, 512, cand[i]) != 0)
            continue;
        if (privhead_valid(out))
            return cand[i];
    }
    return UINT64_MAX;
}

static void ldm_append(char *dst, size_t dstlen, const char *text)
{
    size_t n = strlen(dst);
    size_t m = strlen(text);

    if (n + 2 + m >= dstlen)
        return;
    if (n) {
        dst[n++] = ',';
        dst[n++] = ' ';
        dst[n] = '\0';
    }
    memcpy(dst + n, text, m + 1);
}

static void describe_ldm(fm_read_fn rd, void *ctx, fm_part *part)
{
    uint8_t ph[512];
    uint64_t where;
    char disk[72];
    char group[40];
    char line[256];

    where = find_privhead(rd, ctx, part, ph);
    if (where == UINT64_MAX) {
        detail_set(part, "dynamic disk");
        return;
    }
    copy_text(disk, sizeof disk, ph + 0x30, 64);
    copy_text(group, sizeof group, ph + 0xf0, 31);
    snprintf(line, sizeof line, "%u.%u", fm_be16(ph + 0x0c), fm_be16(ph + 0x0e));
    if (group[0]) {
        char tmp[80];
        snprintf(tmp, sizeof tmp, "group %s", group);
        ldm_append(line, sizeof line, tmp);
    }
    if (disk[0]) {
        char tmp[96];
        snprintf(tmp, sizeof tmp, "disk %s", disk);
        ldm_append(line, sizeof line, tmp);
    }
    detail_set(part, line);
}

static void describe_spaces(fm_read_fn rd, void *ctx, fm_part *part)
{
    uint8_t b[16];
    uint8_t mark[8];

    if (read_exact(rd, ctx, b, sizeof b, vol_base(part)) == 0 && memcmp(b, "SPACEDB", 7) == 0) {
        if (vol_span(part) > 0x1000 + 4 && read_exact(rd, ctx, mark, 4, vol_base(part) + 0x1000) == 0 &&
            memcmp(mark, "SDBC", 4) == 0)
            detail_set(part, "pool member, metadata present, not assembled");
        else
            detail_set(part, "pool member, not assembled");
        return;
    }
    detail_set(part, "pool member, not assembled");
}

static void fill_detail(fm_read_fn rd, void *ctx, fm_part *part)
{
    if (strcmp(part->fs_guess, "crypto_LUKS") == 0)
        describe_luks(rd, ctx, part);
    else if (strcmp(part->fs_guess, "BitLocker") == 0)
        describe_bitlocker(rd, ctx, part);
    else if (strcmp(part->fs_guess, "linux_raid_member") == 0)
        describe_raid(rd, ctx, part);
    else if (strcmp(part->fs_guess, "isw_raid_member") == 0)
        detail_set(part, "Intel IMSM/RST container");
    else if (strcmp(part->fs_guess, "ddf_raid_member") == 0)
        detail_set(part, "DDF RAID container");
    else if (strcmp(part->fs_guess, "LVM2_member") == 0)
        describe_lvm(rd, ctx, part);
    else if (strcmp(part->fs_guess, "btrfs") == 0)
        describe_btrfs(rd, ctx, part);
    else if (strcmp(part->fs_guess, "ext2") == 0 || strcmp(part->fs_guess, "ext3") == 0 ||
             strcmp(part->fs_guess, "ext4") == 0)
        describe_ext(rd, ctx, part);
    else if (strcmp(part->fs_guess, "ntfs") == 0)
        describe_ntfs(rd, ctx, part);
    else if (strcmp(part->fs_guess, "xfs") == 0)
        describe_xfs(rd, ctx, part);
    else if (strcmp(part->fs_guess, "apfs") == 0)
        detail_set(part, "container; the first volume is mounted");
    else if (strcmp(part->fs_guess, "zfs_member") == 0)
        detail_set(part, "pool member, read in userspace");
    else if (strcmp(part->fs_guess, "LDM") == 0)
        describe_ldm(rd, ctx, part);
    else if (strcmp(part->fs_guess, "storage_spaces") == 0)
        describe_spaces(rd, ctx, part);
    else if (strcmp(part->fs_guess, "refs") == 0)
        detail_set(part, "ReFS, not mounted");
    else if (strcmp(part->fs_guess, "reiserfs") == 0)
        detail_set(part, "reiserfs, read by the program");
    else if (strcmp(part->fs_guess, "ufs") == 0)
        detail_set(part, "ufs, read by the program");
    else if (strcmp(part->fs_guess, "hfsplus") == 0)
        detail_set(part, "hfsplus, read by the program");
    else if (strcmp(part->fs_guess, "udf") == 0)
        detail_set(part, "udf, read by the program");
    else if (strcmp(part->fs_guess, "nilfs2") == 0)
        detail_set(part, "nilfs2, read by the program");
    else if (strcmp(part->fs_guess, "minix") == 0)
        detail_set(part, "minix");
}

/* Two-byte signatures turn up by chance in encrypted or compressed data: a scan in 512-byte
   steps over 100 MiB of random bytes meets each of them several times. The rest of the
   superblock has to make sense as well before a volume is reported. */
static int ext_sb_ok(const uint8_t *sb, size_t n)
{
    uint32_t log;
    uint32_t bsize;
    uint32_t bpg;
    uint32_t ipg;

    if (n < 100 || fm_le16(sb + 56) != 0xef53)
        return 0;
    log = fm_le32(sb + 24);
    if (log > 6)
        return 0;
    bsize = 1024u << log;
    bpg = fm_le32(sb + 32);
    ipg = fm_le32(sb + 40);
    if (fm_le32(sb) == 0 || bpg == 0 || ipg == 0 || ipg > 8u * bsize)
        return 0;
    if (!(fm_le32(sb + 96) & 0x200u) && bpg > 8u * bsize) /* only bigalloc has larger groups */
        return 0;
    if (fm_le32(sb + 20) > 1)   /* first data block */
        return 0;
    if (fm_le16(sb + 58) > 0x3f || fm_le16(sb + 60) > 3) /* state, behaviour on errors */
        return 0;
    if (fm_le32(sb + 72) > 4 || fm_le32(sb + 76) > 1)    /* creator OS, revision */
        return 0;
    return 1;
}

static const char *ext_kind(const uint8_t *sb)
{
    uint32_t incompat = fm_le32(sb + 96);
    uint32_t compat = fm_le32(sb + 92);
    if (incompat & (0x40u | 0x80u | 0x200u))
        return "ext4";
    if (compat & 0x4u)
        return "ext3";
    return "ext2";
}

static int hfs_sb_ok(const uint8_t *p, size_t n)
{
    if (n < 48)
        return 0;
    if (p[0] == 'H' && (p[1] == '+' || p[1] == 'X')) {
        uint32_t bsize = fm_be32(p + 40);
        if (fm_be16(p + 2) != (p[1] == '+' ? 4 : 5))
            return 0;
        return bsize >= 512 && (bsize & (bsize - 1)) == 0 && fm_be32(p + 44) != 0;
    }
    if (p[0] == 'B' && p[1] == 'D') {
        uint32_t bsize = fm_be32(p + 20);
        /* the volume bitmap of classic HFS always starts in block 3 */
        return fm_be16(p + 14) == 3 && bsize != 0 && bsize % 512 == 0 && fm_be16(p + 18) != 0;
    }
    return 0;
}

static int nilfs_sb_ok(const uint8_t *p, size_t n)
{
    if (n < 52 || fm_le16(p + 6) != 0x3434)
        return 0;
    return fm_le32(p) == 2 && fm_le16(p + 8) >= 64 && fm_le16(p + 8) <= 1024 && fm_le32(p + 20) <= 6 &&
           fm_le64(p + 24) != 0 && fm_le32(p + 48) >= 16;
}

static int minix_sb_ok(const uint8_t *p, size_t n)
{
    uint16_t ninodes, nzones, imap, zmap, first, magic;
    uint32_t meta;

    if (n < 20)
        return 0;
    magic = fm_le16(p + 16);
    if (magic != 0x137f && magic != 0x138f)
        return 0;
    ninodes = fm_le16(p);
    nzones = fm_le16(p + 2);
    imap = fm_le16(p + 4);
    zmap = fm_le16(p + 6);
    first = fm_le16(p + 8);
    if (!ninodes || !imap || imap > 9 || !zmap || zmap > 9 || fm_le16(p + 10) != 0 || fm_le16(p + 18) > 3)
        return 0;
    meta = 2u + imap + zmap;
    return first > meta && first <= meta + (ninodes + 31u) / 32u + 1u && nzones > first;
}

/* Is buf, read from byte offset off of a device, an md superblock that belongs there?
   Version 1 records its own position, which keeps the superblock of a nested or neighbouring
   device from being taken for this one. tail selects the version 0.90 form (end of device,
   native byte order of the machine that wrote it). */
static int md_sb_here(const uint8_t *buf, uint64_t off, int tail)
{
    if (tail)
        return (fm_le32(buf) == 0xa92b4efcu && fm_le32(buf + 4) == 0) ||
               (fm_be32(buf) == 0xa92b4efcu && fm_be32(buf + 4) == 0);
    return fm_le32(buf) == 0xa92b4efcu && fm_le32(buf + 4) == 1 && fm_le64(buf + 144) * 512ull == off;
}

/* md superblock offsets to try on a device of the given size: 1.1, 1.2, 1.0, 0.90. */
static int md_sb_places(uint64_t span, uint64_t off[4], int tail[4])
{
    int n = 0;
    if (span >= 4096) {
        off[n] = 0;
        tail[n++] = 0;
    }
    if (span >= 8192) {
        off[n] = 4096;
        tail[n++] = 0;
    }
    if (span >= 16 * 512) {
        off[n] = ((span / 512 - 16) & ~7ull) * 512ull;
        tail[n++] = 0;
    }
    if (span >= 128 * 1024) {
        off[n] = (span & ~((uint64_t)65536 - 1)) - 65536;
        tail[n++] = 1;
    }
    return n;
}

static int md_member_rd(fm_read_fn rd, void *ctx, uint64_t base, uint64_t span)
{
    uint64_t off[4];
    int tail[4];
    int n = md_sb_places(span, off, tail);
    int i;
    for (i = 0; i < n; i++) {
        uint8_t sb[152];
        if (off[i] + sizeof sb > span)
            continue;
        if (read_exact(rd, ctx, sb, sizeof sb, base + off[i]) == 0 && md_sb_here(sb, off[i], tail[i]))
            return 1;
    }
    return 0;
}

static int bitlocker_to_go(fm_read_fn rd, void *ctx, const fm_part *part, const uint8_t *boot)
{
    uint64_t offs[3];
    int i;

    offs[0] = fm_le64(boot + 440);
    offs[1] = fm_le64(boot + 448);
    offs[2] = fm_le64(boot + 456);
    for (i = 0; i < 3; i++) {
        uint8_t meta[8];
        if (offs[i] < 512 || offs[i] >= vol_span(part) || vol_span(part) - offs[i] < sizeof meta)
            continue;
        if (read_exact(rd, ctx, meta, sizeof meta, vol_base(part) + offs[i]) == 0 &&
            memcmp(meta, "-FVE-FS-", 8) == 0)
            return 1;
    }
    return 0;
}

static void probe_origin(fm_read_fn rd, void *ctx, fm_part *part)
{
    uint8_t b[4096];
    uint8_t page[8192];
    uint64_t off = vol_base(part);
    const char *guess = NULL;

    part->fs_guess[0] = '\0';
    part->detail[0] = '\0';
    if (part->container || vol_span(part) < 512)
        return;
    if (read_exact(rd, ctx, b, sizeof b, off) != 0)
        return;

    do {
        /* Containers win over a filesystem signature at the start. Metadata 0.9 and 1.0,
           IMSM, and DDF keep the filesystem visible and store their own superblock at the end. */
        if (memcmp(b, "LUKS\xba\xbe", 6) == 0) {
            guess = "crypto_LUKS";
            break;
        }
        if (memcmp(b + 3, "-FVE-FS-", 8) == 0 ||
            (memcmp(b + 3, "MSWIN4.1", 8) == 0 && bitlocker_to_go(rd, ctx, part, b))) {
            guess = "BitLocker";
            break;
        }
        /* md before LVM: with metadata 0.90 or 1.0 the superblock sits at the end and the start
           of the member is the start of the array, so an array that carries LVM shows the LVM
           label at the start of every member. It is an array member all the same. */
        if (md_member_rd(rd, ctx, off, vol_span(part))) {
            guess = "linux_raid_member";
            break;
        }
        if (vol_span(part) > 512 + 8 && read_exact(rd, ctx, page, 600, off + 512) == 0 &&
            memcmp(page, "LABELONE", 8) == 0 && memcmp(page + 24, "LVM2 001", 8) == 0) {
            guess = "LVM2_member";
            break;
        }
        if (vol_span(part) >= 1024) {
            uint8_t tail[512];
            if (read_exact(rd, ctx, tail, sizeof tail, off + vol_span(part) - 512) == 0) {
                if (memmem(tail, sizeof tail, "Intel Raid ISM Cfg Sig.", 23) != NULL) {
                    guess = "isw_raid_member";
                    break;
                }
                if (fm_le32(tail) == 0xde11de11u || memcmp(tail, "\x11\xde\x11\xde", 4) == 0) {
                    guess = "ddf_raid_member";
                    break;
                }
            }
        }
        if (memcmp(b, "XFSB", 4) == 0) {
            guess = "xfs";
            break;
        }
        if (memcmp(b, "hsqs", 4) == 0 || memcmp(b, "sqsh", 4) == 0) {
            guess = "squashfs";
            break;
        }
        if (memcmp(b + 3, "NTFS    ", 8) == 0) {
            guess = "ntfs";
            break;
        }
        if (memcmp(b + 3, "ReFS    ", 8) == 0) {
            guess = "refs";
            break;
        }
        if (memcmp(b + 3, "EXFAT   ", 8) == 0) {
            guess = "exfat";
            break;
        }
        if (memcmp(b, "SPACEDB", 7) == 0) {
            guess = "storage_spaces";
            break;
        }
        if (memcmp(b + 0x52, "FAT32   ", 8) == 0 || memcmp(b + 0x36, "FAT16   ", 8) == 0 ||
            memcmp(b + 0x36, "FAT12   ", 8) == 0 || memcmp(b + 0x36, "FAT     ", 8) == 0) {
            guess = "vfat";
            break;
        }
        if (memcmp(b + 32, "NXSB", 4) == 0) {
            guess = "apfs";
            break;
        }
        if (read_exact(rd, ctx, page, 1024, off + 1024) == 0) {
            if (ext_sb_ok(page, 1024)) {
                guess = ext_kind(page);
                break;
            }
            if (hfs_sb_ok(page, 1024)) {
                guess = "hfsplus";
                break;
            }
            if (fm_le32(page) == 0xf2f52010u) {
                guess = "f2fs";
                break;
            }
            if (nilfs_sb_ok(page, 1024)) {
                guess = "nilfs2";
                break;
            }
        }
        if (vol_span(part) > 0x8000 + 4) {
            uint8_t j[4];
            if (read_exact(rd, ctx, j, 4, off + 0x8000) == 0 && memcmp(j, "JFS1", 4) == 0) {
                guess = "jfs";
                break;
            }
        }
        if (vol_span(part) > 0x10040 + 8) {
            uint8_t m[8];
            if (read_exact(rd, ctx, m, 8, off + 0x10040) == 0 && memcmp(m, "_BHRfS_M", 8) == 0) {
                guess = "btrfs";
                break;
            }
        }
        if (vol_span(part) > 0x10034 + 9) {
            uint8_t r[12];
            if (read_exact(rd, ctx, r, 9, off + 0x10034) == 0 &&
                (memcmp(r, "ReIsEr2Fs", 9) == 0 || memcmp(r, "ReIsEr3Fs", 9) == 0 || memcmp(r, "ReIsErFs", 8) == 0)) {
                guess = "reiserfs";
                break;
            }
        }
        if (vol_span(part) > 0x400 + 20) {
            uint8_t mx[20];
            if (read_exact(rd, ctx, mx, sizeof mx, off + 0x400) == 0 && minix_sb_ok(mx, sizeof mx)) {
                guess = "minix";
                break;
            }
        }
        if (vol_span(part) > 8192 + 1372 + 4) {
            uint8_t u[4];
            if (read_exact(rd, ctx, u, 4, off + 8192 + 1372) == 0 &&
                (fm_le32(u) == 0x011954u || fm_le32(u) == 0x19540119u)) {
                guess = "ufs";
                break;
            }
        }
        if (vol_span(part) > 65536 + 1372 + 4) {
            uint8_t u[4];
            if (read_exact(rd, ctx, u, 4, off + 65536 + 1372) == 0 &&
                (fm_le32(u) == 0x011954u || fm_le32(u) == 0x19540119u)) {
                guess = "ufs";
                break;
            }
        }
        if (vol_span(part) > 32769 + 5) {
            uint8_t iso[8];
            if (read_exact(rd, ctx, iso, 5, off + 32769) == 0 && memcmp(iso, "CD001", 5) == 0) {
                guess = "iso9660";
                break;
            }
            if (read_exact(rd, ctx, iso, 5, off + 32769) == 0 && memcmp(iso, "BEA01", 5) == 0) {
                guess = "udf";
                break;
            }
        }
        if (vol_span(part) >= 4096) {
            uint8_t sw[16];
            if (read_exact(rd, ctx, sw, 10, off + 4096 - 10) == 0 &&
                (memcmp(sw, "SWAPSPACE2", 10) == 0 || memcmp(sw, "SWAP-SPACE", 10) == 0)) {
                guess = "swap";
                break;
            }
        }
        if (vol_span(part) > 0x20000 + 8) {
            uint8_t z[8];
            if (read_exact(rd, ctx, z, 8, off + 0x20000) == 0 && fm_le64(z) == 0x00bab10cULL) {
                guess = "zfs_member";
                break;
            }
        }
    } while (0);

    if (!guess)
        return;
    snprintf(part->fs_guess, sizeof part->fs_guess, "%s", guess);
    fill_detail(rd, ctx, part);
}

#define FM_HEAD_SCAN ((uint64_t)4 * 1024 * 1024)
#define FM_HEAD_EXTRA ((uint64_t)256 * 1024)

static const char *header_magic(const uint8_t *p, size_t n)
{
    if (n >= 11 && (memcmp(p + 3, "NTFS    ", 8) == 0))
        return "ntfs";
    if (n >= 11 && memcmp(p + 3, "ReFS    ", 8) == 0)
        return "refs";
    if (n >= 11 && memcmp(p + 3, "EXFAT   ", 8) == 0)
        return "exfat";
    if (n >= 11 && memcmp(p + 3, "-FVE-FS-", 8) == 0)
        return "BitLocker";
    if (n >= 7 && memcmp(p, "SPACEDB", 7) == 0)
        return "storage_spaces";
    if (n >= 6 && memcmp(p, "LUKS\xba\xbe", 6) == 0)
        return "crypto_LUKS";
    if (n >= 4 && memcmp(p, "XFSB", 4) == 0)
        return "xfs";
    if (n >= 4 && (memcmp(p, "hsqs", 4) == 0 || memcmp(p, "sqsh", 4) == 0))
        return "squashfs";
    if (n >= 0x5a && (memcmp(p + 0x52, "FAT32   ", 8) == 0 || memcmp(p + 0x36, "FAT16   ", 8) == 0 ||
                     memcmp(p + 0x36, "FAT12   ", 8) == 0 || memcmp(p + 0x36, "FAT     ", 8) == 0))
        return "vfat";
    if (n >= 36 && memcmp(p + 32, "NXSB", 4) == 0)
        return "apfs";
    if (n >= 152 && md_sb_here(p, 0, 0))
        return "linux_raid_member";
    if (n >= 0x400 + 20 && minix_sb_ok(p + 0x400, n - 0x400))
        return "minix";
    if (n >= 512 + 32 && memcmp(p + 512, "LABELONE", 8) == 0 && memcmp(p + 536, "LVM2 001", 8) == 0)
        return "LVM2_member";
    if (n >= 1024 + 100 && ext_sb_ok(p + 1024, n - 1024))
        return ext_kind(p + 1024);
    if (n >= 1024 + 48 && hfs_sb_ok(p + 1024, n - 1024))
        return "hfsplus";
    if (n >= 1028 && fm_le32(p + 1024) == 0xf2f52010u)
        return "f2fs";
    if (n >= 1024 + 52 && nilfs_sb_ok(p + 1024, n - 1024))
        return "nilfs2";
    if (n >= 0x8004 && memcmp(p + 0x8000, "JFS1", 4) == 0)
        return "jfs";
    if (n >= 0x10048 && memcmp(p + 0x10040, "_BHRfS_M", 8) == 0)
        return "btrfs";
    if (n >= 0x1003d && (memcmp(p + 0x10034, "ReIsEr2Fs", 9) == 0 || memcmp(p + 0x10034, "ReIsEr3Fs", 9) == 0 ||
                        memcmp(p + 0x10034, "ReIsErFs", 8) == 0))
        return "reiserfs";
    if (n >= 32774 && memcmp(p + 32769, "CD001", 5) == 0)
        return "iso9660";
    if (n >= 32774 && memcmp(p + 32769, "BEA01", 5) == 0)
        return "udf";
    if (n >= 4096 + 152 && md_sb_here(p + 4096, 4096, 0))
        return "linux_raid_member";
    if (n >= 4096 && (memcmp(p + 4086, "SWAPSPACE2", 10) == 0 || memcmp(p + 4086, "SWAP-SPACE", 10) == 0))
        return "swap";
    if (n >= 8192 + 1376 && (fm_le32(p + 8192 + 1372) == 0x011954u || fm_le32(p + 8192 + 1372) == 0x19540119u))
        return "ufs";
    if (n >= 65536 + 1376 && (fm_le32(p + 65536 + 1372) == 0x011954u || fm_le32(p + 65536 + 1372) == 0x19540119u))
        return "ufs";
    if (n >= 0x20008 && fm_le64(p + 0x20000) == 0x00bab10cULL)
        return "zfs_member";
    return NULL;
}

static int scan_skipped(const fm_part *part)
{
    const char *t = part->type_name;

    if (part->container)
        return 1;
    if (strcmp(t, "Microsoft LDM metadata") == 0 || strcmp(t, "Microsoft LDM data") == 0 ||
        strcmp(t, "Windows dynamic") == 0 || strcmp(t, "Microsoft Storage Spaces") == 0 ||
        strcmp(t, "Microsoft reserved") == 0 || strcmp(t, "BIOS boot") == 0 || strcmp(t, "extended") == 0)
        return 1;
    return 0;
}

static void set_fs_guess(fm_read_fn rd, void *ctx, fm_part *part)
{
    uint8_t ph[512];
    uint8_t *buf = NULL;
    uint64_t need;
    uint64_t limit;
    uint64_t off;

    part->data_off = 0;
    part->fs_guess[0] = '\0';
    part->detail[0] = '\0';
    part->clear_key = 0;
    part->tpm = 0;
    part->hashes[0] = '\0';
    if (part->container || part->size < 512)
        return;
    if (ldm_named(part) || (part->start == 0 && find_privhead(rd, ctx, part, ph) != UINT64_MAX)) {
        snprintf(part->fs_guess, sizeof part->fs_guess, "LDM");
        fill_detail(rd, ctx, part);
        return;
    }
    probe_origin(rd, ctx, part);
    if (part->fs_guess[0])
        return;
    if (strcmp(part->type_name, "Microsoft Storage Spaces") == 0) {
        snprintf(part->fs_guess, sizeof part->fs_guess, "storage_spaces");
        fill_detail(rd, ctx, part);
        return;
    }
    if (scan_skipped(part) || part->size <= 1024)
        return;
    need = part->size < FM_HEAD_SCAN + FM_HEAD_EXTRA ? part->size : FM_HEAD_SCAN + FM_HEAD_EXTRA;
    buf = malloc((size_t)need);
    if (!buf)
        return;
    if (read_exact(rd, ctx, buf, (size_t)need, part->start) != 0) {
        free(buf);
        return;
    }
    limit = part->size < FM_HEAD_SCAN ? part->size : FM_HEAD_SCAN;
    for (off = 512; off + 512 <= limit; off += 512) {
        if (off >= need)
            break;
        if (!header_magic(buf + off, (size_t)(need - off)))
            continue;
        part->data_off = off;
        probe_origin(rd, ctx, part);
        if (part->fs_guess[0]) {
            free(buf);
            return;
        }
        part->data_off = 0;
    }
    part->data_off = 0;
    part->fs_guess[0] = '\0';
    part->detail[0] = '\0';
    free(buf);
}

static int add_part(fm_part_table *t, int number, uint64_t start, uint64_t size,
                    const char *type_name, const char *gpt_name, int container)
{
    fm_part *p;
    if (t->nparts >= FM_PART_MAX)
        return -1;
    if (size == 0)
        return 0;
    p = &t->parts[t->nparts++];
    memset(p, 0, sizeof *p);
    p->number = number;
    p->start = start;
    p->size = size;
    snprintf(p->type_name, sizeof p->type_name, "%s", type_name ? type_name : "");
    if (gpt_name)
        snprintf(p->gpt_name, sizeof p->gpt_name, "%s", gpt_name);
    p->container = container;
    p->mount_default = container ? 0 : 1;
    return 0;
}

static const char *mbr_type_name(uint8_t type)
{
    switch (type) {
    case 0x01: return "FAT12";
    case 0x04:
    case 0x06: return "FAT16";
    case 0x05:
    case 0x0f:
    case 0x85: return "extended";
    case 0x07: return "NTFS/exFAT/HPFS";
    case 0x0b:
    case 0x0c: return "FAT32";
    case 0x0e: return "FAT16 LBA";
    case 0x11: return "hidden FAT";
    case 0x27: return "Windows recovery";
    case 0x39: return "Plan 9";
    case 0x42: return "Windows dynamic";
    case 0x82: return "Linux swap";
    case 0x83: return "Linux";
    case 0x8e: return "Linux LVM";
    case 0xa5: return "FreeBSD";
    case 0xa6: return "OpenBSD";
    case 0xa8: return "macOS UFS";
    case 0xa9: return "NetBSD";
    case 0xab: return "macOS boot";
    case 0xaf: return "macOS HFS/APFS";
    case 0xee: return "GPT protective";
    case 0xef: return "EFI system";
    case 0xfd: return "Linux RAID";
    default: return "MBR partition";
    }
}

static int mbr_plausible(const uint8_t *e, uint64_t disk_sectors)
{
    uint8_t status = e[0];
    uint8_t type = e[4];
    uint32_t start = fm_le32(e + 8);
    uint32_t count = fm_le32(e + 12);

    if (type == 0 || count == 0 || start == 0)
        return 0;
    if (status != 0x00 && status != 0x80)
        return 0;
    if (disk_sectors > 0 && (uint64_t)start + count > disk_sectors + 2048)
        return 0;
    return 1;
}

static int is_extended(uint8_t type)
{
    return type == 0x05 || type == 0x0f || type == 0x85;
}

static void walk_ebr(fm_read_fn rd, void *ctx, fm_part_table *t, uint64_t ext_start,
                     uint64_t ext_size, int sector)
{
    uint64_t ebr = ext_start;
    int logical = 5;
    int guard = 0;
    uint64_t seen[FM_PART_MAX];
    int nseen = 0;

    while (logical < 64 && guard++ < FM_PART_MAX) {
        uint8_t sec[512];
        uint32_t rel;
        uint32_t count;
        uint32_t next;
        int i;
        int known = 0;

        for (i = 0; i < nseen; i++) {
            if (seen[i] == ebr)
                return;
        }
        if (nseen < FM_PART_MAX)
            seen[nseen++] = ebr;
        if (read_exact(rd, ctx, sec, sizeof sec, ebr * (uint64_t)sector) != 0)
            return;
        if (sec[510] != 0x55 || sec[511] != 0xaa)
            return;
        rel = fm_le32(sec + 0x1be + 8);
        count = fm_le32(sec + 0x1be + 12);
        if (sec[0x1be + 4] != 0 && count > 0) {
            uint64_t start = (ebr + (uint64_t)rel) * (uint64_t)sector;
            uint64_t size = (uint64_t)count * (uint64_t)sector;
            add_part(t, logical, start, size, mbr_type_name(sec[0x1be + 4]), NULL, 0);
            logical++;
        }
        next = fm_le32(sec + 0x1ce + 8);
        count = fm_le32(sec + 0x1ce + 12);
        if (!is_extended(sec[0x1ce + 4]) || next == 0 || count == 0)
            return;
        ebr = ext_start + (uint64_t)next;
        if (ebr < ext_start || ebr >= ext_start + ext_size)
            return;
        (void)known;
    }
}

static int looks_like_fs_boot(const uint8_t *b)
{
    if (memcmp(b + 3, "NTFS    ", 8) == 0 || memcmp(b + 3, "EXFAT   ", 8) == 0)
        return 1;
    if (memcmp(b + 0x52, "FAT32   ", 8) == 0 || memcmp(b + 0x36, "FAT16   ", 8) == 0 ||
        memcmp(b + 0x36, "FAT12   ", 8) == 0)
        return 1;
    if (memcmp(b, "XFSB", 4) == 0 || memcmp(b, "hsqs", 4) == 0)
        return 1;
    if (memcmp(b, "LUKS\xba\xbe", 6) == 0)
        return 1;
    return 0;
}

static void utf16le_to_utf8(const uint8_t *in, size_t nchar, char *out, size_t outlen)
{
    size_t o = 0;
    size_t i;
    if (outlen == 0)
        return;
    for (i = 0; i < nchar && o + 1 < outlen; i++) {
        uint16_t u = fm_le16(in + i * 2);
        if (u == 0)
            break;
        if (u < 0x80) {
            out[o++] = (char)u;
        } else if (u < 0x800 && o + 2 < outlen) {
            out[o++] = (char)(0xc0 | (u >> 6));
            out[o++] = (char)(0x80 | (u & 0x3f));
        } else if (o + 3 < outlen) {
            out[o++] = (char)(0xe0 | (u >> 12));
            out[o++] = (char)(0x80 | ((u >> 6) & 0x3f));
            out[o++] = (char)(0x80 | (u & 0x3f));
        }
    }
    out[o] = '\0';
}

struct gpt_map {
    const char *guid;
    const char *name;
    int mount_default;
};

static const struct gpt_map gpt_types[] = {
    {"c12a7328f81f11d2ba4b00a0c93ec93b", "EFI system", 1},
    {"e3c9e3160b5c4db8817df92df00215ae", "Microsoft reserved", 0},
    {"ebd0a0a2b9e5443387c068b6b72699c7", "Microsoft basic data", 1},
    {"de94bba406d14d40a16abfd50179d6ac", "Windows recovery", 1},
    {"5808c8aa7e9f424fa40b96e9a05a3c6f", "Microsoft LDM metadata", 0},
    {"af9b60a014314a62895a0b2a8d4a8c4a", "Microsoft LDM data", 1},
    {"e75caf8ff6804ceeafa3b001e56efc2d", "Microsoft Storage Spaces", 0},
    {"e75caf8f3b4b4f5ea3b6c8b0b8e8e8e8", "unknown", 1},
    {"0fc63daf848347728e793d69d8477de4", "Linux filesystem", 1},
    {"0657fd6da4ab43c484e50933c84b4f4f", "Linux swap", 0},
    {"e6d6d379f50744c2a23c238f2a3df928", "Linux LVM", 1},
    {"a19d880f05fc4d3ba006743f0f84911e", "Linux RAID", 1},
    {"ca7d7ccb63ed4c53861c1742536059cc", "Linux LUKS", 1},
    {"2168614864496e6f744e656564454649", "BIOS boot", 0},
    {"48465300000011aaaa1100306543ecac", "Apple HFS+", 1},
    {"7c3457ef000011aaaa1100306543ecac", "Apple APFS", 1},
    {"55465300000011aaaa1100306543ecac", "Apple UFS", 1},
    {"426f6f74000011aaaa1100306543ecac", "Apple boot", 0},
    {"6a898cc33b6b4c4ba89a4c3c5a0b0b0b", "unknown", 1},
    {NULL, NULL, 1}
};

static void guid_hex(const uint8_t *g, char *out)
{
    static const int order[16] = {3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15};
    int i;
    for (i = 0; i < 16; i++)
        snprintf(out + i * 2, 3, "%02x", g[order[i]]);
}

static const struct gpt_map *lookup_gpt(const char *hex)
{
    const struct gpt_map *m;
    for (m = gpt_types; m->guid; m++) {
        if (strcmp(m->guid, hex) == 0)
            return m;
    }
    return NULL;
}

static int parse_gpt(fm_read_fn rd, void *ctx, uint64_t size, int sector, fm_part_table *t)
{
    uint8_t hdr[512];
    uint64_t entry_lba;
    uint32_t count;
    uint32_t entsz;
    uint32_t i;
    uint8_t *entries = NULL;
    size_t bytes;
    int ok = 0;

    if (read_exact(rd, ctx, hdr, sizeof hdr, (uint64_t)sector) != 0)
        return 0;
    if (memcmp(hdr, "EFI PART", 8) != 0)
        return 0;
    entry_lba = fm_le64(hdr + 72);
    count = fm_le32(hdr + 80);
    entsz = fm_le32(hdr + 84);
    if (entsz < 128 || entsz > 512 || count == 0 || count > 256)
        return 0;
    if (entry_lba > size / (uint64_t)sector)
        return 0;
    bytes = (size_t)count * entsz;
    entries = malloc(bytes);
    if (!entries)
        return 0;
    if (read_exact(rd, ctx, entries, bytes, entry_lba * (uint64_t)sector) != 0) {
        free(entries);
        return 0;
    }
    t->sector_size = sector;
    snprintf(t->scheme, sizeof t->scheme, "gpt");
    for (i = 0; i < count && t->nparts < FM_PART_MAX; i++) {
        const uint8_t *e = entries + (size_t)i * entsz;
        int unused = 1;
        size_t k;
        char hex[40];
        char name[80];
        const struct gpt_map *map;
        uint64_t start_lba;
        uint64_t end_lba;
        for (k = 0; k < 16; k++) {
            if (e[k] != 0)
                unused = 0;
        }
        if (unused)
            continue;
        start_lba = fm_le64(e + 32);
        end_lba = fm_le64(e + 40);
        if (end_lba < start_lba)
            continue;
        if (sector <= 0 || start_lba > UINT64_MAX / (uint64_t)sector)
            continue;
        {
            uint64_t start = start_lba * (uint64_t)sector;
            uint64_t span_lba = end_lba - start_lba + 1;
            uint64_t span;
            if (span_lba > UINT64_MAX / (uint64_t)sector)
                continue;
            span = span_lba * (uint64_t)sector;
            if (start >= size || span > size - start)
                continue;
            guid_hex(e, hex);
            utf16le_to_utf8(e + 56, 36, name, sizeof name);
            map = lookup_gpt(hex);
            add_part(t, (int)i + 1, start, span, map ? map->name : "GPT partition", name, 0);
        }
        if (map && !map->mount_default && t->nparts > 0)
            t->parts[t->nparts - 1].mount_default = 0;
        ok = 1;
    }
    free(entries);
    return ok;
}

static int parse_apm(fm_read_fn rd, void *ctx, uint64_t size, fm_part_table *t)
{
    uint8_t ddm[512];
    uint16_t sig;
    uint16_t bsize;
    uint32_t map_count = 0;
    uint32_t i;

    if (size < 1024)
        return 0;
    if (read_exact(rd, ctx, ddm, sizeof ddm, 0) != 0)
        return 0;
    sig = fm_be16(ddm);
    if (sig != 0x4552)
        return 0;
    bsize = fm_be16(ddm + 2);
    if (bsize != 512 && bsize != 1024 && bsize != 2048 && bsize != 4096)
        bsize = 512;
    for (i = 1; i < 64; i++) {
        uint8_t ent[512];
        uint32_t start;
        uint32_t count;
        char name[33];
        char type[33];
        int container;
        if ((uint64_t)i * bsize + sizeof ent > size && size > 0)
            break;
        if (read_exact(rd, ctx, ent, bsize > sizeof ent ? sizeof ent : bsize, (uint64_t)i * bsize) != 0)
            return 0;
        if (fm_be16(ent) != 0x504d)
            break;
        if (i == 1)
            map_count = fm_be32(ent + 4);
        start = fm_be32(ent + 8);
        count = fm_be32(ent + 12);
        memcpy(name, ent + 16, 32);
        name[32] = '\0';
        memcpy(type, ent + 48, 32);
        type[32] = '\0';
        container = strcmp(type, "Apple_partition_map") == 0 || strcmp(type, "Apple_Free") == 0 ||
                    strcmp(type, "Apple_Driver") == 0 || strcmp(type, "Apple_Driver43") == 0 ||
                    strcmp(type, "Apple_Patches") == 0;
        add_part(t, (int)i, (uint64_t)start * bsize, (uint64_t)count * bsize, type, name, container);
        if (strcmp(type, "Apple_Free") == 0 && t->nparts)
            t->parts[t->nparts - 1].mount_default = 0;
        if (map_count && i >= map_count)
            break;
    }
    if (t->nparts == 0)
        return 0;
    t->sector_size = bsize;
    snprintf(t->scheme, sizeof t->scheme, "apm");
    return 1;
}

static const char *bsd_fstype(uint8_t type)
{
    switch (type) {
    case 1: return "BSD swap";
    case 7: return "BSD UFS";
    case 8: return "BSD FAT";
    case 10: return "BSD journal";
    case 11: return "BSD vinum";
    default: return "BSD partition";
    }
}

static void add_bsd_parts(fm_read_fn rd, void *ctx, fm_part_table *t, uint64_t label_off, uint64_t parent_off,
                          uint64_t parent_size, uint64_t disk_size)
{
    uint8_t lab[512];
    uint32_t sec;
    uint16_t npart;
    int i;

    if (label_off + sizeof lab > disk_size && disk_size)
        return;
    if (read_exact(rd, ctx, lab, sizeof lab, label_off) != 0)
        return;
    if (fm_le32(lab) != 0x82564557u || fm_le32(lab + 132) != 0x82564557u)
        return;
    npart = fm_le16(lab + 138);
    if (npart == 0 || npart > 16)
        return;
    sec = fm_le32(lab + 40);
    if (sec != 512 && sec != 1024 && sec != 2048 && sec != 4096)
        sec = 512;
    for (i = 0; i < (int)npart && t->nparts < FM_PART_MAX; i++) {
        const uint8_t *ent = lab + 148 + (size_t)i * 16;
        uint32_t psize;
        uint32_t poff;
        uint64_t bytes;
        uint64_t abs;
        char name[40];
        int swap;
        if (148 + (size_t)i * 16 + 16 > sizeof lab)
            break;
        psize = fm_le32(ent);
        poff = fm_le32(ent + 4);
        if (ent[12] == 0 || psize == 0)
            continue;
        bytes = (uint64_t)psize * sec;
        abs = (uint64_t)poff * sec;
        if (parent_size == 0 || abs < parent_off || abs + bytes > parent_off + parent_size || abs + bytes < abs) {
            uint64_t rel = parent_off + abs;
            if (rel + bytes < rel || (disk_size && rel + bytes > disk_size))
                continue;
            if (parent_size && (rel < parent_off || rel + bytes > parent_off + parent_size))
                continue;
            abs = rel;
        } else if (disk_size && (abs + bytes < abs || abs + bytes > disk_size)) {
            continue;
        }
        if (parent_size && abs == parent_off && bytes == parent_size)
            continue;
        swap = ent[12] == 1;
        snprintf(name, sizeof name, "%s %c", bsd_fstype(ent[12]), i < 26 ? 'a' + i : '?');
        add_part(t, t->nparts + 1, abs, bytes, name, NULL, swap);
        if (swap && t->nparts)
            t->parts[t->nparts - 1].mount_default = 0;
    }
}

static int parse_mbr_at(fm_read_fn rd, void *ctx, uint64_t size, uint64_t base, fm_part_table *t)
{
    uint8_t mbr[512];
    uint64_t sectors;
    int i;
    int n = 0;

    if (base < 512 || base + sizeof mbr > size)
        return 0;
    if (read_exact(rd, ctx, mbr, sizeof mbr, base) != 0)
        return 0;
    if (mbr[510] != 0x55 || mbr[511] != 0xaa || looks_like_fs_boot(mbr))
        return 0;
    sectors = (size - base) / 512;
    for (i = 0; i < 4; i++) {
        const uint8_t *e = mbr + 0x1be + i * 16;
        uint32_t start;
        uint32_t count;
        uint64_t abs;
        uint64_t bytes;
        if (!mbr_plausible(e, sectors) || is_extended(e[4]))
            continue;
        start = fm_le32(e + 8);
        count = fm_le32(e + 12);
        abs = base + (uint64_t)start * 512;
        bytes = (uint64_t)count * 512;
        if (abs + bytes < abs || abs + bytes > size)
            continue;
        add_part(t, i + 1, abs, bytes, mbr_type_name(e[4]), NULL, 0);
        n++;
    }
    if (!n)
        return 0;
    t->sector_size = 512;
    t->whole_disk = 0;
    snprintf(t->scheme, sizeof t->scheme, "mbr");
    return 1;
}

static int parse_gpt_at(fm_read_fn rd, void *ctx, uint64_t size, uint64_t header_off, fm_part_table *t)
{
    uint8_t hdr[512];
    uint8_t *entries = NULL;
    uint64_t current;
    uint64_t entry_lba;
    int64_t bias;
    uint32_t count;
    uint32_t entsz;
    uint32_t i;
    int ok = 0;
    size_t bytes;

    if (header_off < 512 || header_off + sizeof hdr > size)
        return 0;
    if (read_exact(rd, ctx, hdr, sizeof hdr, header_off) != 0)
        return 0;
    if (memcmp(hdr, "EFI PART", 8) != 0)
        return 0;
    current = fm_le64(hdr + 24);
    entry_lba = fm_le64(hdr + 72);
    count = fm_le32(hdr + 80);
    entsz = fm_le32(hdr + 84);
    if (current == 0 || entsz < 128 || entsz > 512 || count == 0 || count > 256)
        return 0;
    if (current > (uint64_t)INT64_MAX / 512 || entry_lba > (uint64_t)INT64_MAX / 512)
        return 0;
    bias = (int64_t)header_off - (int64_t)current * 512;
    if (bias != 0 && current != 1)
        return 0;
    if ((int64_t)entry_lba * 512 + bias < 0)
        return 0;
    bytes = (size_t)count * entsz;
    entries = malloc(bytes);
    if (!entries)
        return 0;
    if (read_exact(rd, ctx, entries, bytes, (uint64_t)((int64_t)entry_lba * 512 + bias)) != 0) {
        free(entries);
        return 0;
    }
    for (i = 0; i < count && t->nparts < FM_PART_MAX; i++) {
        const uint8_t *e = entries + (size_t)i * entsz;
        int unused = 1;
        size_t k;
        char hex[40];
        char name[80];
        const struct gpt_map *map;
        uint64_t start_lba;
        uint64_t end_lba;
        int64_t start;
        uint64_t span;
        for (k = 0; k < 16; k++) {
            if (e[k] != 0)
                unused = 0;
        }
        if (unused)
            continue;
        start_lba = fm_le64(e + 32);
        end_lba = fm_le64(e + 40);
        if (end_lba < start_lba)
            continue;
        if (start_lba > (uint64_t)INT64_MAX / 512)
            continue;
        start = (int64_t)start_lba * 512 + bias;
        {
            uint64_t span_lba = end_lba - start_lba + 1;
            if (span_lba > UINT64_MAX / 512)
                continue;
            span = span_lba * 512;
        }
        if (start < 0 || (uint64_t)start >= size || span > size - (uint64_t)start)
            continue;
        guid_hex(e, hex);
        utf16le_to_utf8(e + 56, 36, name, sizeof name);
        map = lookup_gpt(hex);
        add_part(t, (int)i + 1, (uint64_t)start, span, map ? map->name : "GPT partition", name, 0);
        if (map && !map->mount_default && t->nparts > 0)
            t->parts[t->nparts - 1].mount_default = 0;
        ok = 1;
    }
    free(entries);
    if (!ok)
        return 0;
    t->sector_size = 512;
    t->whole_disk = 0;
    snprintf(t->scheme, sizeof t->scheme, "gpt");
    return 1;
}

static int parse_head(fm_read_fn rd, void *ctx, uint64_t size, fm_part_table *t)
{
    uint64_t limit = size < FM_HEAD_SCAN ? size : FM_HEAD_SCAN;
    uint64_t off;

    for (off = 512; off + 512 <= limit; off += 512) {
        uint8_t sec[8];
        if (read_exact(rd, ctx, sec, sizeof sec, off) != 0)
            return 0;
        if (memcmp(sec, "EFI PART", 8) == 0 && parse_gpt_at(rd, ctx, size, off, t))
            return 1;
        if (parse_mbr_at(rd, ctx, size, off, t))
            return 1;
    }
    return 0;
}

static int parse_bsd_disk(fm_read_fn rd, void *ctx, uint64_t size, fm_part_table *t)
{
    int before = t->nparts;

    add_bsd_parts(rd, ctx, t, 512, 0, size, size);
    if (t->nparts == before)
        return 0;
    t->sector_size = 512;
    t->whole_disk = 0;
    snprintf(t->scheme, sizeof t->scheme, "bsd");
    return 1;
}

static int parse_mbr(fm_read_fn rd, void *ctx, uint64_t size, fm_part_table *t)
{
    uint8_t mbr[512];
    uint64_t disk_sectors;
    int plausible = 0;
    int i;
    int sector = 512;

    if (size < 512)
        return 0;
    if (read_exact(rd, ctx, mbr, sizeof mbr, 0) != 0)
        return -1;
    if (mbr[510] != 0x55 || mbr[511] != 0xaa)
        return 0;
    disk_sectors = size / 512;
    for (i = 0; i < 4; i++) {
        if (mbr_plausible(mbr + 0x1be + i * 16, disk_sectors))
            plausible++;
    }
    if (!plausible && looks_like_fs_boot(mbr))
        return 0;
    if (parse_gpt(rd, ctx, size, 512, t))
        return 1;
    if (parse_gpt(rd, ctx, size, 4096, t))
        return 1;
    if (!plausible)
        return 0;

    snprintf(t->scheme, sizeof t->scheme, "mbr");
    t->sector_size = sector;
    for (i = 0; i < 4; i++) {
        const uint8_t *e = mbr + 0x1be + i * 16;
        uint8_t type = e[4];
        uint32_t start = fm_le32(e + 8);
        uint32_t count = fm_le32(e + 12);
        if (!mbr_plausible(e, disk_sectors))
            continue;
        if (is_extended(type)) {
            add_part(t, i + 1, (uint64_t)start * 512, (uint64_t)count * 512, "extended", NULL, 1);
            walk_ebr(rd, ctx, t, start, count, 512);
        } else {
            add_part(t, i + 1, (uint64_t)start * 512, (uint64_t)count * 512, mbr_type_name(type), NULL, 0);
        }
    }
    {
        int have = t->nparts;
        int p;
        for (p = 0; p < have; p++) {
            if (strcmp(t->parts[p].type_name, "FreeBSD") == 0 || strcmp(t->parts[p].type_name, "OpenBSD") == 0 ||
                strcmp(t->parts[p].type_name, "NetBSD") == 0)
                add_bsd_parts(rd, ctx, t, t->parts[p].start + 512, t->parts[p].start, t->parts[p].size, size);
        }
    }
    return t->nparts > 0;
}

static void whole_disk(fm_part_table *t, uint64_t size)
{
    snprintf(t->scheme, sizeof t->scheme, "none");
    t->sector_size = 512;
    t->whole_disk = 1;
    add_part(t, 1, 0, size, "whole disk", NULL, 0);
}

static void apply_guess_and_policy(fm_read_fn rd, void *ctx, fm_part_table *t)
{
    int i;
    for (i = 0; i < t->nparts; i++) {
        fm_part *p = &t->parts[i];
        set_fs_guess(rd, ctx, p);
        if (p->container)
            p->mount_default = 0;
        if (strcmp(p->fs_guess, "swap") == 0)
            p->mount_default = 0;
        if (strcmp(p->type_name, "Linux swap") == 0 && p->fs_guess[0] == '\0')
            p->mount_default = 0;
        if (strcmp(p->type_name, "Microsoft reserved") == 0 ||
            strcmp(p->type_name, "BIOS boot") == 0)
            p->mount_default = 0;
        if (strcmp(p->fs_guess, "storage_spaces") == 0 || strcmp(p->fs_guess, "refs") == 0)
            p->mount_default = 0;
        if (strcmp(p->fs_guess, "LDM") == 0)
            p->mount_default = 1;
        if (strcmp(p->fs_guess, "linux_raid_member") == 0 || strcmp(p->fs_guess, "isw_raid_member") == 0 ||
            strcmp(p->fs_guess, "ddf_raid_member") == 0)
            p->mount_default = 1;
    }
}

/* skip is the index of an entry that stands for the whole disk and takes nothing, or -1. */
static int range_taken(const fm_part_table *t, uint64_t start, uint64_t size, int skip)
{
    int i;
    uint64_t end = start + size;
    for (i = 0; i < t->nparts; i++) {
        uint64_t ps = t->parts[i].start;
        uint64_t pe = ps + t->parts[i].size;
        if (i == skip)
            continue;
        if (start < pe && ps < end)
            return 1;
    }
    return 0;
}

static int hit_known(const fm_part_table *t, uint64_t start)
{
    int i;
    for (i = 0; i < t->nparts; i++) {
        if (t->parts[i].start == start || t->parts[i].start + t->parts[i].data_off == start)
            return 1;
    }
    return 0;
}

/* How many bytes the volume of the given kind that begins at base says it occupies; 0 when
   its own headers do not tell. The caller decides whether a size past remain is usable. */
static uint64_t volume_extent(fm_read_fn rd, void *ctx, uint64_t base, uint64_t remain, const char *kind)
{
    uint8_t b[2048];
    uint64_t size = 0;

    if (!kind || remain < sizeof b || read_exact(rd, ctx, b, sizeof b, base) != 0)
        return 0;
    if (strcmp(kind, "ntfs") == 0) {
        uint16_t bps = fm_le16(b + 0x0b);
        uint64_t sectors = fm_le64(b + 0x28);
        if (bps >= 512 && sectors && sectors < (1ull << 52))
            size = (sectors + 1) * bps; /* the backup boot sector follows the volume */
    } else if (strcmp(kind, "vfat") == 0) {
        uint16_t bps = fm_le16(b + 0x0b);
        uint16_t small = fm_le16(b + 0x13);
        uint32_t large = fm_le32(b + 0x20);
        uint64_t sectors = small ? small : large;
        if (bps >= 512 && sectors)
            size = sectors * bps;
    } else if (strcmp(kind, "exfat") == 0) {
        uint64_t sectors = fm_le64(b + 72);
        unsigned shift = b[108];
        if (shift >= 9 && shift <= 12 && sectors && sectors < (1ull << 50))
            size = sectors << shift;
    } else if (strcmp(kind, "ext2") == 0 || strcmp(kind, "ext3") == 0 || strcmp(kind, "ext4") == 0) {
        uint64_t blocks = fm_le32(b + 1024 + 4);
        uint32_t log = fm_le32(b + 1024 + 24);
        if (fm_le32(b + 1024 + 96) & 0x80u) /* 64bit */
            blocks |= (uint64_t)fm_le32(b + 1024 + 336) << 32;
        if (log <= 6 && blocks && blocks < (1ull << 48))
            size = blocks << (10 + log);
    } else if (strcmp(kind, "xfs") == 0) {
        uint32_t bsize = fm_be32(b + 4);
        uint64_t blocks = fm_be64(b + 8);
        if (bsize >= 512 && bsize <= 65536 && blocks && blocks < (1ull << 48))
            size = blocks * bsize;
    } else if (strcmp(kind, "hfsplus") == 0 && b[1024] == 'H') {
        size = (uint64_t)fm_be32(b + 1024 + 40) * fm_be32(b + 1024 + 44);
    } else if (strcmp(kind, "apfs") == 0) {
        uint32_t bsize = fm_le32(b + 36);
        uint64_t blocks = fm_le64(b + 40);
        if (bsize >= 4096 && bsize <= 65536 && blocks && blocks < (1ull << 48))
            size = blocks * bsize;
    } else if (strcmp(kind, "squashfs") == 0 && memcmp(b, "hsqs", 4) == 0) {
        size = fm_le64(b + 40);
    } else if (strcmp(kind, "f2fs") == 0) {
        uint32_t log = fm_le32(b + 1024 + 16);
        uint64_t blocks = fm_le64(b + 1024 + 36);
        if (log >= 12 && log <= 16 && blocks && blocks < (1ull << 48))
            size = blocks << log;
    } else if (strcmp(kind, "LVM2_member") == 0) {
        uint32_t hdr = fm_le32(b + 512 + 20);
        if (hdr >= 32 && hdr <= 512 - 40)
            size = fm_le64(b + 512 + hdr + 32);
    } else if (strcmp(kind, "linux_raid_member") == 0) {
        uint8_t sb[152];
        uint64_t at;
        for (at = 0; at <= 4096 && !size; at += 4096) {
            if (remain < at + sizeof sb || read_exact(rd, ctx, sb, sizeof sb, base + at) != 0 ||
                !md_sb_here(sb, at, 0))
                continue;
            if (fm_le64(sb + 128) < (1ull << 48) && fm_le64(sb + 136) && fm_le64(sb + 136) < (1ull << 48))
                size = (fm_le64(sb + 128) + fm_le64(sb + 136)) * 512ull;
        }
    }
    return size;
}

/* Whether nothing but the named content can be expected behind its start: a container hides
   what it holds, and what looks like a volume inside it is a piece of one. */
static int is_container_kind(const char *kind)
{
    return strcmp(kind, "crypto_LUKS") == 0 || strcmp(kind, "BitLocker") == 0 || strcmp(kind, "LVM2_member") == 0 ||
           strcmp(kind, "linux_raid_member") == 0 || strcmp(kind, "isw_raid_member") == 0 ||
           strcmp(kind, "ddf_raid_member") == 0 || strcmp(kind, "zfs_member") == 0 || strcmp(kind, "LDM") == 0 ||
           strcmp(kind, "storage_spaces") == 0 || strcmp(kind, "swap") == 0;
}

static const char *probe_lost_at(fm_read_fn rd, void *ctx, uint64_t size, uint64_t off, uint8_t *buf, size_t buflen,
                                 size_t *got)
{
    size_t need = 4096;
    const char *magic;

    *got = 0;
    if (off + 512 > size)
        return NULL;
    if (need > size - off)
        need = (size_t)(size - off);
    if (need > buflen)
        need = buflen;
    if (read_exact(rd, ctx, buf, need, off) != 0)
        return NULL;
    *got = need;
    magic = header_magic(buf, need);
    if (magic)
        return magic;
    if ((off & 4095ull) == 0 || (need >= 512 && buf[510] == 0x55 && buf[511] == 0xaa)) {
        size_t wide = 0x20008;
        if (wide > size - off)
            wide = (size_t)(size - off);
        if (wide > buflen)
            wide = buflen;
        if (wide > need && read_exact(rd, ctx, buf, wide, off) == 0) {
            *got = wide;
            return header_magic(buf, wide);
        }
    }
    return NULL;
}

static void scan_lost_volumes(fm_read_fn rd, void *ctx, uint64_t size, fm_part_table *t, uint64_t step)
{
    uint8_t *buf;
    uint64_t off;
    uint64_t own_start = 0;
    uint64_t own_end = 0;
    int whole = t->whole_disk && t->nparts == 1 ? 0 : -1;
    int next;

    if (step < 512)
        step = 512;
    step &= ~511ull;
    if (step < 512)
        step = 512;
    if (whole == 0 && t->parts[0].fs_guess[0]) {
        /* A disk without a partition table whose content was recognised. What that content
           occupies is not searched: a RAID member, a physical volume or an encrypted volume is
           full of things that look like the start of a volume and are pieces of one. */
        const fm_part *p = &t->parts[0];
        uint64_t ext = volume_extent(rd, ctx, vol_base(p), vol_span(p), p->fs_guess);
        if (ext > vol_span(p))
            ext = vol_span(p);
        if (p->data_off == 0 && (ext == 0 || is_container_kind(p->fs_guess)))
            return;
        if (ext == 0 && is_container_kind(p->fs_guess))
            return;
        own_start = p->data_off;
        own_end = ext ? p->data_off + ext : p->data_off;
    }
    buf = malloc(0x20008);
    if (!buf)
        return;
    next = 1;
    while (next <= t->nparts) {
        int i;
        int used = 0;
        for (i = 0; i < t->nparts; i++) {
            if (t->parts[i].number == next)
                used = 1;
        }
        if (!used)
            break;
        next++;
    }
    for (off = 0; off + 512 <= size && t->nparts < FM_PART_MAX; off += step) {
        const char *magic;
        size_t got = 0;
        uint64_t vsize;
        if (hit_known(t, off) || range_taken(t, off, 512, whole))
            continue;
        if (whole == 0 && (off < FM_HEAD_SCAN || (off >= own_start && off < own_end)))
            continue;
        magic = probe_lost_at(rd, ctx, size, off, buf, 0x20008, &got);
        if (!magic)
            continue;
        vsize = volume_extent(rd, ctx, off, size - off, magic);
        if (vsize > size - off)
            continue;
        if (vsize == 0)
            vsize = size - off;
        if (vsize < 512)
            continue;
        if (add_part(t, next, off, vsize, "lost volume", NULL, 0) != 0)
            break;
        snprintf(t->parts[t->nparts - 1].fs_guess, sizeof t->parts[0].fs_guess, "%s", magic);
        snprintf(t->parts[t->nparts - 1].detail, sizeof t->parts[0].detail, "found by lost-volume scan");
        t->parts[t->nparts - 1].mount_default = 1;
        if (strcmp(magic, "swap") == 0 || strcmp(magic, "refs") == 0 || strcmp(magic, "storage_spaces") == 0)
            t->parts[t->nparts - 1].mount_default = 0;
        next++;
        t->whole_disk = 0;
        if (strcmp(t->scheme, "none") == 0)
            snprintf(t->scheme, sizeof t->scheme, "lost");
    }
    free(buf);
}

static int parse_gpt_backup(fm_read_fn rd, void *ctx, uint64_t size, fm_part_table *t)
{
    if (size >= 1024 && parse_gpt_at(rd, ctx, size, size - 512, t))
        return 1;
    if (size >= 8192 && parse_gpt_at(rd, ctx, size, size - 4096, t))
        return 1;
    return 0;
}

int fm_part_scan_opt(fm_read_fn rd, void *ctx, uint64_t size, fm_part_table *out, uint64_t scan_step)
{
    int have_table = 0;

    memset(out, 0, sizeof *out);
    out->sector_size = 512;
    if (size < 512) {
        whole_disk(out, size);
        apply_guess_and_policy(rd, ctx, out);
        return 0;
    }
    if (parse_mbr(rd, ctx, size, out) == 1 && out->nparts > 0) {
        have_table = 1;
    } else {
        memset(out, 0, sizeof *out);
        if (parse_gpt(rd, ctx, size, 512, out) == 1 && out->nparts > 0)
            have_table = 1;
        else {
            memset(out, 0, sizeof *out);
            if (parse_gpt(rd, ctx, size, 4096, out) == 1 && out->nparts > 0)
                have_table = 1;
            else {
                memset(out, 0, sizeof *out);
                if (parse_gpt_backup(rd, ctx, size, out) == 1 && out->nparts > 0)
                    have_table = 1;
                else {
                    memset(out, 0, sizeof *out);
                    if (parse_bsd_disk(rd, ctx, size, out) == 1 && out->nparts > 0)
                        have_table = 1;
                    else {
                        memset(out, 0, sizeof *out);
                        if (parse_apm(rd, ctx, size, out) == 1 && out->nparts > 0)
                            have_table = 1;
                        else {
                            /* A table that is not at the start of the disk is only looked for
                               when the disk itself is not a container: the members of an array
                               that holds a partitioned disk carry that table at their data
                               offset, and it describes the array, not the member. */
                            memset(out, 0, sizeof *out);
                            whole_disk(out, size);
                            probe_origin(rd, ctx, &out->parts[0]);
                            if (!is_container_kind(out->parts[0].fs_guess)) {
                                memset(out, 0, sizeof *out);
                                if (parse_head(rd, ctx, size, out) == 1 && out->nparts > 0)
                                    have_table = 1;
                            }
                        }
                    }
                }
            }
        }
    }
    if (!have_table) {
        memset(out, 0, sizeof *out);
        whole_disk(out, size);
    }
    apply_guess_and_policy(rd, ctx, out);
    scan_lost_volumes(rd, ctx, size, out, scan_step ? scan_step : 512);
    apply_guess_and_policy(rd, ctx, out);
    return 0;
}

int fm_part_scan(fm_read_fn rd, void *ctx, uint64_t size, fm_part_table *out)
{
    return fm_part_scan_opt(rd, ctx, size, out, 512);
}

static void print_hash_lines(FILE *fp, const char *hashes)
{
    const char *hash = hashes;
    while (hash && hash[0]) {
        const char *nl = strchr(hash, '\n');
        size_t n = nl ? (size_t)(nl - hash) : strlen(hash);
        if (n && hash[0] == '$')
            fprintf(fp, "%.*s\n", (int)n, hash);
        if (!nl)
            break;
        hash = nl + 1;
    }
}

int fm_write_hashcat(FILE *fp, const fm_probe_info *probe)
{
    int i;
    int n = 0;
    if (!fp || !probe)
        return 0;
    for (i = 0; i < probe->table.nparts; i++) {
        const char *hash = probe->table.parts[i].hashes;
        while (hash && hash[0]) {
            const char *nl = strchr(hash, '\n');
            size_t len = nl ? (size_t)(nl - hash) : strlen(hash);
            if (len && hash[0] == '$') {
                fprintf(fp, "%.*s\n", (int)len, hash);
                n++;
            }
            if (!nl)
                break;
            hash = nl + 1;
        }
    }
    return n;
}

void fm_print_probe(const fm_probe_info *probe, FILE *fp)
{
    char size[32];
    int i;
    int nenc = 0;
    int nraid = 0;
    int nlvm = 0;
    int nbtrfs = 0;
    int nldm = 0;
    int nspaces = 0;

    if (!probe || !fp)
        return;
    fm_human_size(probe->size, size, sizeof size);
    fprintf(fp, "source: %s\n", probe->source);
    fprintf(fp, "format: %s\n", probe->format);
    fprintf(fp, "size:   %s (%llu bytes)\n", size, (unsigned long long)probe->size);
    fprintf(fp, "scheme: %s\n", probe->table.scheme);
    fprintf(fp, "sector: %d\n", probe->table.sector_size);
    if (probe->note[0])
        fprintf(fp, "note:   %s\n", probe->note);
    if (probe->table.whole_disk)
        fprintf(fp, "layout: no partition table; the image is one volume\n");
    fprintf(fp, "\nassumed structure:\n");
    for (i = 0; i < probe->table.nparts; i++) {
        const fm_part *p = &probe->table.parts[i];
        char psz[32];
        fm_human_size(p->size, psz, sizeof psz);
        fprintf(fp, "p%-3d %8s  start %-14llu (0x%llx)", p->number, psz, (unsigned long long)p->start,
                (unsigned long long)p->start);
        if (p->gpt_name[0])
            fprintf(fp, "  \"%s\"", p->gpt_name);
        fprintf(fp, "\n");
        fprintf(fp, "     table    %s\n", p->type_name[0] ? p->type_name : "unknown");
        fprintf(fp, "     content  %s\n", p->fs_guess[0] ? p->fs_guess : "unrecognized");
        if (p->data_off)
            fprintf(fp, "     begins   +%llu (0x%llx)\n", (unsigned long long)p->data_off,
                    (unsigned long long)p->data_off);
        if (p->detail[0])
            fprintf(fp, "     detail   %s\n", p->detail);
        if (strcmp(p->fs_guess, "BitLocker") == 0) {
            fprintf(fp, "     clear key %s\n", p->clear_key ? "yes" : "no");
            fprintf(fp, "     tpm       %s\n", p->tpm ? "yes" : "no");
            fprintf(fp, "     password  %s\n", p->hashes[0] ? "yes" : "no");
        }
        if (p->hashes[0])
            print_hash_lines(fp, p->hashes);
        fprintf(fp, "     mount    %s\n", p->container || !p->mount_default ? "no" : "yes");
        if (strcmp(p->fs_guess, "crypto_LUKS") == 0 || strcmp(p->fs_guess, "BitLocker") == 0)
            nenc++;
        if (strcmp(p->fs_guess, "linux_raid_member") == 0 || strcmp(p->fs_guess, "isw_raid_member") == 0 ||
            strcmp(p->fs_guess, "ddf_raid_member") == 0)
            nraid++;
        if (strcmp(p->fs_guess, "LVM2_member") == 0)
            nlvm++;
        if (strcmp(p->fs_guess, "btrfs") == 0)
            nbtrfs++;
        if (strcmp(p->fs_guess, "LDM") == 0)
            nldm++;
        if (strcmp(p->fs_guess, "storage_spaces") == 0)
            nspaces++;
    }
    if (nenc || nraid || nlvm || nbtrfs || nldm || nspaces) {
        fprintf(fp, "\nnotes:\n");
        if (nenc)
            fprintf(fp, "  %d encrypted volume%s. LUKS and BitLocker are opened read-only during mount.\n"
                        "  A BitLocker clear key is an unwrapped volume key. A TPM protector and a recovery password have no password hash.\n"
                        "  A user password is written below, one hash per line, with nothing in front of it.\n"
                        "  LUKS keyslot material is not copied here.\n",
                    nenc, nenc == 1 ? "" : "s");
        if (nraid)
            fprintf(fp, "  %d RAID member%s. Members are assembled or reconstructed read-only on mount.\n",
                    nraid, nraid == 1 ? "" : "s");
        if (nlvm)
            fprintf(fp, "  LVM logical volumes are activated read-only on mount.\n");
        if (nbtrfs)
            fprintf(fp, "  A btrfs mount publishes the default subvolume and each other subvolume. Names above are the ones stored in the root tree.\n");
        if (nldm)
            fprintf(fp, "  %d Windows dynamic disk%s. Volumes are assembled read-only on mount.\n"
                        "  A mirror with a missing disk stays read-only. RAID-5 with a missing disk is reconstructed read-only.\n",
                    nldm, nldm == 1 ? "" : "s");
        if (nspaces)
            fprintf(fp, "  %d Storage Spaces pool member%s. The pool is identified and not assembled.\n", nspaces,
                    nspaces == 1 ? "" : "s");
    }
    {
        int nh = 0;
        for (i = 0; i < probe->table.nparts; i++)
            if (probe->table.parts[i].hashes[0])
                nh++;
        if (nh) {
            fprintf(fp, "\npasswords:\n");
            for (i = 0; i < probe->table.nparts; i++)
                if (probe->table.parts[i].hashes[0])
                    print_hash_lines(fp, probe->table.parts[i].hashes);
        }
    }
}

static void json_mem(FILE *fp, const char *s, size_t n)
{
    size_t i;
    fputc('"', fp);
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"' || c == '\\')
            fprintf(fp, "\\%c", c);
        else if (c == '\n')
            fputs("\\n", fp);
        else if (c == '\r')
            fputs("\\r", fp);
        else if (c == '\t')
            fputs("\\t", fp);
        else if (c < 0x20)
            fprintf(fp, "\\u%04x", c);
        else
            fputc(c, fp);
    }
    fputc('"', fp);
}

static void json_str(FILE *fp, const char *s)
{
    if (!s)
        s = "";
    json_mem(fp, s, strlen(s));
}

static uint64_t region_offset(const fm_region *region, const fm_part_table *table, int *found)
{
    int i;
    if (found)
        *found = 1;
    if (!region || region->partno <= 0)
        return region ? region->offset : 0;
    if (found)
        *found = 0;
    if (!table)
        return 0;
    for (i = 0; i < table->nparts; i++) {
        if (table->parts[i].number == region->partno) {
            if (found)
                *found = 1;
            return table->parts[i].start;
        }
    }
    return 0;
}

static void text_yes(FILE *fp, const char *key, int on)
{
    fprintf(fp, "%-12s %s\n", key, on ? "yes" : "no");
}

static void json_mem(FILE *fp, const char *s, size_t n);

static void write_ewf_text(FILE *fp, const char *meta)
{
    const char *p;
    if (!fp || !meta || !meta[0])
        return;
    fprintf(fp, "\newf:\n");
    for (p = meta; *p;) {
        const char *nl = strchr(p, '\n');
        const char *tab = strchr(p, '\t');
        size_t n = nl ? (size_t)(nl - p) : strlen(p);
        if (tab && (size_t)(tab - p) < n) {
            int klen = (int)(tab - p);
            int vlen = (int)(n - (size_t)klen - 1);
            fprintf(fp, "  %-28.*s %.*s\n", klen, p, vlen, tab + 1);
        }
        if (!nl)
            break;
        p = nl + 1;
    }
}

static void write_ewf_json(FILE *fp, const char *meta)
{
    const char *p;
    int first = 1;
    if (!fp || !meta || !meta[0])
        return;
    fprintf(fp, ",\n  \"ewf\": {\n");
    for (p = meta; *p;) {
        const char *nl = strchr(p, '\n');
        const char *tab = strchr(p, '\t');
        size_t n = nl ? (size_t)(nl - p) : strlen(p);
        if (tab && (size_t)(tab - p) < n) {
            fprintf(fp, "%s    ", first ? "" : ",\n");
            json_mem(fp, p, (size_t)(tab - p));
            fputs(": ", fp);
            json_mem(fp, tab + 1, n - (size_t)(tab - p) - 1);
            first = 0;
        }
        if (!nl)
            break;
        p = nl + 1;
    }
    fprintf(fp, "\n  }");
}

void fm_write_info_text(FILE *fp, const fm_probe_info *probe, const char *mountpoint, const fm_mount_opts *opt,
                        const fm_mount_report *rep)
{
    int i;
    if (!fp || !probe)
        return;
    fm_print_probe(probe, fp);
    write_ewf_text(fp, probe->ewf_meta);
    if (!mountpoint)
        return;
    fprintf(fp, "\nmounted:\n");
    fprintf(fp, "%-12s %s\n", "directory", mountpoint);
    if (opt) {
        text_yes(fp, "lvm", opt->try_lvm);
        text_yes(fp, "raid", opt->try_raid);
        text_yes(fp, "ldm", opt->try_ldm);
        text_yes(fp, "luks", opt->try_luks);
        text_yes(fp, "bitlocker", opt->try_bitlocker);
        if (opt->force_type && opt->force_type[0])
            fprintf(fp, "%-12s %s\n", "type", opt->force_type);
        if (opt->only_count > 0 && opt->only_parts) {
            fprintf(fp, "%-12s", "parts");
            for (i = 0; i < opt->only_count; i++)
                fprintf(fp, " %d", opt->only_parts[i]);
            fputc('\n', fp);
        }
        for (i = 0; opt->regions && i < opt->nregions; i++) {
            int found = 1;
            uint64_t off = region_offset(&opt->regions[i], probe ? &probe->table : NULL, &found);
            fprintf(fp, "offset      %llu", (unsigned long long)off);
            if (opt->regions[i].partno > 0)
                fprintf(fp, " partition p%d%s", opt->regions[i].partno, found ? "" : " missing");
            if (opt->regions[i].length)
                fprintf(fp, " length %llu", (unsigned long long)opt->regions[i].length);
            if (opt->regions[i].type[0])
                fprintf(fp, " type %s", opt->regions[i].type);
            fputc('\n', fp);
        }
    }
    fprintf(fp, "results:\n");
    if (!rep || rep->nitems == 0) {
        fprintf(fp, "  none\n");
        return;
    }
    for (i = 0; i < rep->nitems; i++) {
        const fm_mount_item *it = &rep->items[i];
        fprintf(fp, "  %-8s %-12s %-18s %s\n", it->mounted ? "mounted" : "skipped",
                it->name[0] ? it->name : "-", it->fs[0] ? it->fs : "-", it->detail);
    }
}

void fm_write_info_json(FILE *fp, const fm_probe_info *probe, const char *mountpoint, const fm_mount_opts *opt,
                        const fm_mount_report *rep)
{
    char human[32];
    int i;
    if (!fp || !probe)
        return;
    fm_human_size(probe->size, human, sizeof human);
    fprintf(fp, "{\n");
    fprintf(fp, "  \"source\": ");
    json_str(fp, probe->source);
    fprintf(fp, ",\n  \"format\": ");
    json_str(fp, probe->format);
    fprintf(fp, ",\n  \"size\": %llu", (unsigned long long)probe->size);
    fprintf(fp, ",\n  \"size_human\": ");
    json_str(fp, human);
    fprintf(fp, ",\n  \"note\": ");
    json_str(fp, probe->note);
    fprintf(fp, ",\n  \"scheme\": ");
    json_str(fp, probe->table.scheme);
    fprintf(fp, ",\n  \"sector_size\": %d", probe->table.sector_size);
    fprintf(fp, ",\n  \"whole_disk\": %s", probe->table.whole_disk ? "true" : "false");
    fprintf(fp, ",\n  \"volumes\": [\n");
    for (i = 0; i < probe->table.nparts; i++) {
        const fm_part *p = &probe->table.parts[i];
        fm_human_size(p->size, human, sizeof human);
        fprintf(fp, "    {\n");
        fprintf(fp, "      \"number\": %d,\n", p->number);
        fprintf(fp, "      \"start\": %llu,\n", (unsigned long long)p->start);
        fprintf(fp, "      \"size\": %llu,\n", (unsigned long long)p->size);
        fprintf(fp, "      \"data_offset\": %llu,\n", (unsigned long long)p->data_off);
        fprintf(fp, "      \"size_human\": ");
        json_str(fp, human);
        fprintf(fp, ",\n      \"table\": ");
        json_str(fp, p->type_name);
        fprintf(fp, ",\n      \"label\": ");
        json_str(fp, p->gpt_name);
        fprintf(fp, ",\n      \"content\": ");
        json_str(fp, p->fs_guess);
        fprintf(fp, ",\n      \"detail\": ");
        json_str(fp, p->detail);
        fprintf(fp, ",\n      \"container\": %s", p->container ? "true" : "false");
        fprintf(fp, ",\n      \"mount\": %s", p->container || !p->mount_default ? "false" : "true");
        if (strcmp(p->fs_guess, "BitLocker") == 0 || p->hashes[0]) {
            const char *hash = p->hashes;
            int first = 1;
            if (strcmp(p->fs_guess, "BitLocker") == 0) {
                fprintf(fp, ",\n      \"clear_key\": %s", p->clear_key ? "true" : "false");
                fprintf(fp, ",\n      \"tpm\": %s", p->tpm ? "true" : "false");
            }
            fprintf(fp, ",\n      \"hashes\": [");
            while (hash && hash[0]) {
                const char *nl = strchr(hash, '\n');
                size_t n = nl ? (size_t)(nl - hash) : strlen(hash);
                if (n && hash[0] == '$') {
                    fprintf(fp, "%s\n        ", first ? "" : ",");
                    json_mem(fp, hash, n);
                    first = 0;
                }
                if (!nl)
                    break;
                hash = nl + 1;
            }
            fprintf(fp, "%s]", first ? "" : "\n      ");
        }
        fprintf(fp, "\n    }%s\n", i + 1 < probe->table.nparts ? "," : "");
    }
    fprintf(fp, "  ]");
    write_ewf_json(fp, probe->ewf_meta);
    if (mountpoint) {
        fprintf(fp, ",\n  \"mount\": {\n    \"directory\": ");
        json_str(fp, mountpoint);
        fprintf(fp, ",\n    \"lvm\": %s", opt && opt->try_lvm ? "true" : "false");
        fprintf(fp, ",\n    \"raid\": %s", opt && opt->try_raid ? "true" : "false");
        fprintf(fp, ",\n    \"ldm\": %s", opt && opt->try_ldm ? "true" : "false");
        fprintf(fp, ",\n    \"luks\": %s", opt && opt->try_luks ? "true" : "false");
        fprintf(fp, ",\n    \"bitlocker\": %s", opt && opt->try_bitlocker ? "true" : "false");
        fprintf(fp, ",\n    \"type\": ");
        json_str(fp, opt && opt->force_type ? opt->force_type : "");
        fprintf(fp, ",\n    \"parts\": [");
        if (opt && opt->only_parts) {
            for (i = 0; i < opt->only_count; i++)
                fprintf(fp, "%s%d", i ? ", " : "", opt->only_parts[i]);
        }
        fprintf(fp, "],\n    \"offsets\": [\n");
        if (opt && opt->regions) {
            for (i = 0; i < opt->nregions; i++) {
                uint64_t off = region_offset(&opt->regions[i], &probe->table, NULL);
                fprintf(fp, "      {\"offset\": %llu, \"length\": %llu, \"partition\": %d, \"type\": ",
                        (unsigned long long)off, (unsigned long long)opt->regions[i].length,
                        opt->regions[i].partno);
                json_str(fp, opt->regions[i].type);
                fprintf(fp, "}%s\n", i + 1 < opt->nregions ? "," : "");
            }
        }
        fprintf(fp, "    ],\n    \"results\": [\n");
        if (rep) {
            for (i = 0; i < rep->nitems; i++) {
                const fm_mount_item *it = &rep->items[i];
                fprintf(fp, "      {\"number\": %d, \"name\": ", it->number);
                json_str(fp, it->name);
                fprintf(fp, ", \"filesystem\": ");
                json_str(fp, it->fs);
                fprintf(fp, ", \"mounted\": %s, \"detail\": ", it->mounted ? "true" : "false");
                json_str(fp, it->detail);
                fprintf(fp, "}%s\n", i + 1 < rep->nitems ? "," : "");
            }
        }
        fprintf(fp, "    ]\n  }\n");
    } else {
        fputc('\n', fp);
    }
    fprintf(fp, "}\n");
}

static int identify_read(int fd, void *buf, size_t n, uint64_t off)
{
    return pread(fd, buf, n, (off_t)off) == (ssize_t)n ? 0 : -1;
}

int fm_identify_path(const char *path, char *type, size_t typelen, char *label, size_t labellen)
{
    int fd;
    uint64_t size = 0;
    uint8_t head[8192];
    const char *guess = NULL;
    struct stat st;

    if (type && typelen)
        type[0] = '\0';
    if (label && labellen)
        label[0] = '\0';
    if (!path)
        return -1;
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    if (fstat(fd, &st) == 0) {
        if (S_ISREG(st.st_mode))
            size = (uint64_t)st.st_size;
        else if (S_ISBLK(st.st_mode)) {
            uint64_t bytes = 0;
            if (ioctl(fd, BLKGETSIZE64, &bytes) == 0)
                size = bytes;
        }
    }
    memset(head, 0, sizeof head);
    if (identify_read(fd, head, 512, 0) != 0) {
        close(fd);
        return -1;
    }
    if (size >= sizeof head)
        (void)identify_read(fd, head, sizeof head, 0);
    else if (size > 512)
        (void)identify_read(fd, head, (size_t)size, 0);
    if (memcmp(head, "LUKS\xba\xbe", 6) == 0)
        guess = "crypto_LUKS";
    else if (memcmp(head + 3, "-FVE-FS-", 8) == 0)
        guess = "BitLocker";
    else if (memcmp(head + 3, "MSWIN4.1", 8) == 0) {
        uint64_t offs[3];
        int i;
        offs[0] = fm_le64(head + 440);
        offs[1] = fm_le64(head + 448);
        offs[2] = fm_le64(head + 456);
        for (i = 0; i < 3; i++) {
            uint8_t meta[8];
            if (offs[i] < 512 || (size && offs[i] + 8 > size))
                continue;
            if (identify_read(fd, meta, sizeof meta, offs[i]) == 0 && memcmp(meta, "-FVE-FS-", 8) == 0) {
                guess = "BitLocker";
                break;
            }
        }
    }
    /* md before LVM, for the reason given in probe_origin() */
    if (!guess) {
        uint64_t off[4];
        int tail[4];
        int n = md_sb_places(size, off, tail);
        int i;
        for (i = 0; i < n && !guess; i++) {
            uint8_t sb[152];
            if (off[i] + sizeof sb <= size && identify_read(fd, sb, sizeof sb, off[i]) == 0 &&
                md_sb_here(sb, off[i], tail[i]))
                guess = "linux_raid_member";
        }
    }
    if (!guess && size > 512 + 32) {
        uint8_t lvm[32];
        if (identify_read(fd, lvm, sizeof lvm, 512) == 0 && memcmp(lvm, "LABELONE", 8) == 0 &&
            memcmp(lvm + 24, "LVM2 001", 8) == 0)
            guess = "LVM2_member";
    }
    if (!guess && size >= 6 * 512) {
        uint8_t ph[16];
        if (identify_read(fd, ph, 8, 6 * 512) == 0 && memcmp(ph, "PRIVHEAD", 8) == 0)
            guess = "LDM";
    }
    if (!guess && size >= 512) {
        uint8_t tail[512];
        if (identify_read(fd, tail, sizeof tail, size - 512) == 0) {
            if (memmem(tail, sizeof tail, "Intel Raid ISM Cfg Sig.", 23) != NULL)
                guess = "isw_raid_member";
            else if (fm_le32(tail) == 0xde11de11u || memcmp(tail, "\x11\xde\x11\xde", 4) == 0)
                guess = "ddf_raid_member";
        }
    }
    if (!guess)
        guess = header_magic(head, sizeof head);
    if (!guess && size > 1024 + 56) {
        uint8_t sb[128];
        if (identify_read(fd, sb, sizeof sb, 1024) == 0 && ext_sb_ok(sb, sizeof sb)) {
            guess = ext_kind(sb);
            if (label && labellen)
                copy_text(label, labellen, sb + 120, 16);
        }
    }
    if (guess && type && typelen)
        snprintf(type, typelen, "%s", guess);
    if (label && labellen && !label[0]) {
        if (guess && (strcmp(guess, "vfat") == 0 || strcmp(guess, "exfat") == 0)) {
            if (memcmp(head + 0x52, "FAT32   ", 8) == 0)
                copy_text(label, labellen, head + 0x47, 11);
            else
                copy_text(label, labellen, head + 0x2b, 11);
        } else if (guess && strcmp(guess, "xfs") == 0)
            copy_text(label, labellen, head + 108, 12);
    }
    close(fd);
    return type && type[0] ? 0 : -1;
}
