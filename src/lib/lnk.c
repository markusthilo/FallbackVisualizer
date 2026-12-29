#include "lnk.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LNK_HAS_IDLIST 0x01u
#define LNK_HAS_LINKINFO 0x02u
#define LNK_HAS_NAME 0x04u
#define LNK_HAS_RELPATH 0x08u
#define LNK_HAS_WORKDIR 0x10u
#define LNK_HAS_ARGS 0x20u
#define LNK_HAS_ICON 0x40u
#define LNK_UNICODE 0x80u

static const unsigned char LNK_CLSID[16] = {0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
                                            0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46};

void fv_guid_text(const unsigned char *p, char out[40])
{
    snprintf(out, 40, "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x", (unsigned)fv_le32(p), fv_le16(p + 4),
             fv_le16(p + 6), p[8], p[9], p[10], p[11], p[12], p[13], p[14], p[15]);
}

int fv_lnk_is(const unsigned char *data, size_t len)
{
    return len >= 20 && fv_le32(data) == 0x4C && memcmp(data + 4, LNK_CLSID, 16) == 0;
}

/* A NUL-terminated single-byte string inside [data, data+len). */
static char *ansi_dup(const unsigned char *data, size_t len)
{
    size_t n = 0;
    char *out;

    while (n < len && data[n])
        n++;
    out = malloc(n * 2 + 1);
    if (!out)
        return NULL;
    fv_latin1_utf8(data, n, out, n * 2 + 1);
    return out;
}

/* A NUL-terminated UTF-16LE string inside [data, data+len). */
static char *wide_dup(const unsigned char *data, size_t len)
{
    size_t n = 0;

    while (n + 1 < len && (data[n] || data[n + 1]))
        n += 2;
    return fv_utf16le_dup(data, n);
}

static char *join_path(const char *base, const char *suffix)
{
    size_t a = base ? strlen(base) : 0;
    size_t b = suffix ? strlen(suffix) : 0;
    char *out = malloc(a + b + 2);

    if (!out)
        return NULL;
    memcpy(out, base ? base : "", a);
    if (a && b && out[a - 1] != '\\' && suffix[0] != '\\')
        out[a++] = '\\';
    memcpy(out + a, suffix ? suffix : "", b);
    out[a + b] = '\0';
    return out;
}

static const char *drive_type_name(unsigned type)
{
    switch (type) {
    case 1:
        return "no root directory";
    case 2:
        return "removable";
    case 3:
        return "fixed";
    case 4:
        return "network";
    case 5:
        return "optical";
    case 6:
        return "RAM disk";
    default:
        return "unknown";
    }
}

/* One file or directory item of the list, with its long name when the item carries one. */
static char *file_item_name(const unsigned char *item, size_t size)
{
    unsigned type = item[2];
    size_t ext;
    char *name = NULL;

    if (size >= 16) {
        ext = fv_le16(item + size - 2);
        if (ext >= 14 && ext + 24 <= size && fv_le32(item + ext + 4) == 0xBEEF0004u) {
            unsigned version = fv_le16(item + ext + 2);
            size_t at = version >= 9 ? 46 : version >= 8 ? 42 : version >= 7 ? 38 : version >= 3 ? 20 : 0;
            if (at && ext + at + 2 <= size)
                name = wide_dup(item + ext + at, size - ext - at);
        }
    }
    if (name && name[0])
        return name;
    free(name);
    if (size <= 14)
        return NULL;
    if (type & 0x04u)
        return wide_dup(item + 14, size - 14);
    return ansi_dup(item + 14, size - 14);
}

char *fv_shell_items_path(const unsigned char *list, size_t len)
{
    fv_buf path;
    size_t off = 0;

    fv_buf_init(&path);
    while (off + 2 <= len) {
        size_t size = fv_le16(list + off);
        const unsigned char *item = list + off;
        unsigned type;
        char *part = NULL;

        if (size < 3 || off + size > len)
            break;
        type = item[2];
        if ((type & 0x70u) == 0x20u && size >= 4) {
            /* Volume item: the drive as "C:\". */
            part = ansi_dup(item + 3, size - 3);
        } else if ((type & 0x70u) == 0x30u) {
            part = file_item_name(item, size);
        } else if ((type & 0x70u) == 0x40u && size > 5) {
            /* Network location item. */
            part = ansi_dup(item + 5, size - 5);
        }
        if (part && part[0]) {
            if (path.n && path.d[path.n - 1] != '\\')
                fv_buf_putc(&path, '\\');
            fv_buf_cstr(&path, part);
        }
        free(part);
        off += size;
    }
    return fv_buf_steal(&path);
}

static void parse_link_info(const unsigned char *info, size_t size, fv_lnk *out)
{
    unsigned header = fv_le32(info + 4);
    unsigned flags = fv_le32(info + 8);
    unsigned volume_off = fv_le32(info + 12);
    unsigned base_off = fv_le32(info + 16);
    unsigned net_off = fv_le32(info + 20);
    unsigned suffix_off = fv_le32(info + 24);
    unsigned base_wide = header >= 0x24 && size >= 36 ? fv_le32(info + 28) : 0;
    unsigned suffix_wide = header >= 0x24 && size >= 36 ? fv_le32(info + 32) : 0;
    char *suffix = NULL;
    char *base = NULL;

    if (suffix_wide && suffix_wide < size)
        suffix = wide_dup(info + suffix_wide, size - suffix_wide);
    else if (suffix_off && suffix_off < size)
        suffix = ansi_dup(info + suffix_off, size - suffix_off);

    if (flags & 1u) {
        if (volume_off && volume_off + 16 <= size) {
            const unsigned char *vol = info + volume_off;
            unsigned vsize = fv_le32(vol);
            unsigned label_off = fv_le32(vol + 12);
            if (vsize >= 16 && volume_off + vsize <= size) {
                out->has_volume = 1;
                out->drive_type = drive_type_name(fv_le32(vol + 4));
                out->drive_serial = fv_le32(vol + 8);
                if (label_off == 0x14 && vsize >= 20) {
                    unsigned wide = fv_le32(vol + 16);
                    if (wide < vsize)
                        out->volume_label = wide_dup(vol + wide, vsize - wide);
                } else if (label_off && label_off < vsize) {
                    out->volume_label = ansi_dup(vol + label_off, vsize - label_off);
                }
            }
        }
        if (base_wide && base_wide < size)
            base = wide_dup(info + base_wide, size - base_wide);
        else if (base_off && base_off < size)
            base = ansi_dup(info + base_off, size - base_off);
        if (base)
            out->local_path = join_path(base, suffix);
        free(base);
    }
    if ((flags & 2u) && net_off && net_off + 20 <= size) {
        const unsigned char *net = info + net_off;
        unsigned nsize = fv_le32(net);
        unsigned name_off = fv_le32(net + 8);
        char *share = NULL;
        if (nsize >= 20 && net_off + nsize <= size) {
            if (name_off > 0x14 && nsize >= 28) {
                unsigned wide = fv_le32(net + 20);
                if (wide && wide < nsize)
                    share = wide_dup(net + wide, nsize - wide);
            }
            if (!share && name_off && name_off < nsize)
                share = ansi_dup(net + name_off, nsize - name_off);
        }
        if (share)
            out->network_path = join_path(share, suffix);
        free(share);
    }
    free(suffix);
}

static char *string_data(const unsigned char *data, size_t len, size_t *off, int unicode)
{
    size_t chars;
    size_t bytes;
    char *out;

    if (*off + 2 > len)
        return NULL;
    chars = fv_le16(data + *off);
    bytes = unicode ? chars * 2 : chars;
    *off += 2;
    if (*off + bytes > len) {
        *off = len;
        return NULL;
    }
    if (unicode) {
        out = fv_utf16le_dup(data + *off, bytes);
    } else {
        out = malloc(bytes * 2 + 1);
        if (out)
            fv_latin1_utf8(data + *off, bytes, out, bytes * 2 + 1);
    }
    *off += bytes;
    return out;
}

static void parse_extra(const unsigned char *data, size_t len, size_t *off, fv_lnk *out)
{
    while (*off + 4 <= len) {
        size_t size = fv_le32(data + *off);
        const unsigned char *block = data + *off;
        unsigned sig;

        if (size < 4) {
            *off += 4;
            return;
        }
        if (size < 8 || *off + size > len)
            return;
        sig = fv_le32(block + 4);
        if (sig == 0xA0000003u && size >= 0x60) {
            /* Distributed link tracker: the machine and the object identifiers of the target. */
            size_t n = 0;
            while (n < 16 && block[16 + n])
                n++;
            fv_latin1_utf8(block + 16, n, out->machine_id, sizeof out->machine_id);
            fv_guid_text(block + 32, out->droid_volume);
            fv_guid_text(block + 48, out->droid_file);
            /* A version 1 UUID ends with the network card address of the machine that made it. */
            if ((block[48 + 7] >> 4) == 1)
                snprintf(out->mac, sizeof out->mac, "%02x:%02x:%02x:%02x:%02x:%02x", block[58], block[59], block[60],
                         block[61], block[62], block[63]);
        } else if (sig == 0xA0000001u && size >= 0x314) {
            char *wide = wide_dup(block + 8 + 260, 520);
            if (wide && wide[0]) {
                out->env_target = wide;
            } else {
                free(wide);
                out->env_target = ansi_dup(block + 8, 260);
            }
        }
        *off += size;
    }
}

int fv_lnk_parse(const unsigned char *data, size_t len, fv_lnk *out)
{
    size_t off = 76;
    int unicode;
    long long t;

    memset(out, 0, sizeof *out);
    if (len < 76 || !fv_lnk_is(data, len))
        return -1;
    out->flags = fv_le32(data + 20);
    out->attributes = fv_le32(data + 24);
    out->file_size = fv_le32(data + 52);
    if (fv_filetime_unix(fv_le64(data + 28), &t)) {
        out->ctime = t;
        out->has_ctime = 1;
    }
    if (fv_filetime_unix(fv_le64(data + 36), &t)) {
        out->atime = t;
        out->has_atime = 1;
    }
    if (fv_filetime_unix(fv_le64(data + 44), &t)) {
        out->mtime = t;
        out->has_mtime = 1;
    }
    unicode = (out->flags & LNK_UNICODE) != 0;

    if (out->flags & LNK_HAS_IDLIST) {
        size_t size;
        if (off + 2 > len)
            goto done;
        size = fv_le16(data + off);
        off += 2;
        if (off + size > len)
            goto done;
        out->item_path = fv_shell_items_path(data + off, size);
        off += size;
    }
    if (out->flags & LNK_HAS_LINKINFO) {
        size_t size;
        if (off + 4 > len)
            goto done;
        size = fv_le32(data + off);
        if (size < 28 || off + size > len)
            goto done;
        parse_link_info(data + off, size, out);
        off += size;
    }
    if (out->flags & LNK_HAS_NAME)
        out->description = string_data(data, len, &off, unicode);
    if (out->flags & LNK_HAS_RELPATH)
        out->relative_path = string_data(data, len, &off, unicode);
    if (out->flags & LNK_HAS_WORKDIR)
        out->working_dir = string_data(data, len, &off, unicode);
    if (out->flags & LNK_HAS_ARGS)
        out->arguments = string_data(data, len, &off, unicode);
    if (out->flags & LNK_HAS_ICON)
        out->icon = string_data(data, len, &off, unicode);
    parse_extra(data, len, &off, out);
done:
    out->used = off < len ? off : len;
    {
        const char *best = out->local_path && out->local_path[0]       ? out->local_path
                           : out->network_path && out->network_path[0] ? out->network_path
                           : out->env_target && out->env_target[0]     ? out->env_target
                           : out->item_path && out->item_path[0]       ? out->item_path
                           : out->relative_path;
        out->target = best ? fv_strdup(best) : NULL;
    }
    return 0;
}

void fv_lnk_free(fv_lnk *lnk)
{
    free(lnk->target);
    free(lnk->local_path);
    free(lnk->network_path);
    free(lnk->item_path);
    free(lnk->volume_label);
    free(lnk->description);
    free(lnk->relative_path);
    free(lnk->working_dir);
    free(lnk->arguments);
    free(lnk->icon);
    free(lnk->env_target);
    memset(lnk, 0, sizeof *lnk);
}

static void put(fv_attrs *attrs, fv_buf *text, const char *key, const char *value)
{
    if (!value || !value[0])
        return;
    if (attrs)
        fv_attrs_str(attrs, key, value);
    if (text)
        fv_buf_printf(text, "%s: %s\n", key, value);
}

static void put_time(fv_attrs *attrs, fv_buf *text, const char *key, int has, long long t)
{
    char iso[40];

    if (!has)
        return;
    fv_time_iso(t, iso, sizeof iso);
    put(attrs, text, key, iso);
}

void fv_lnk_report(const fv_lnk *lnk, fv_attrs *attrs, fv_buf *text)
{
    char num[32];

    put(attrs, text, "target", lnk->target);
    put(attrs, text, "local_path", lnk->local_path);
    put(attrs, text, "network_path", lnk->network_path);
    put(attrs, text, "item_path", lnk->item_path);
    put(attrs, text, "relative_path", lnk->relative_path);
    put(attrs, text, "working_directory", lnk->working_dir);
    put(attrs, text, "arguments", lnk->arguments);
    put(attrs, text, "description", lnk->description);
    put(attrs, text, "icon", lnk->icon);
    put(attrs, text, "environment_target", lnk->env_target);
    put_time(attrs, text, "target_created", lnk->has_ctime, lnk->ctime);
    put_time(attrs, text, "target_modified", lnk->has_mtime, lnk->mtime);
    put_time(attrs, text, "target_accessed", lnk->has_atime, lnk->atime);
    if (attrs)
        fv_attrs_i64(attrs, "target_size", lnk->file_size);
    if (text)
        fv_buf_printf(text, "target_size: %u\n", lnk->file_size);
    if (lnk->has_volume) {
        put(attrs, text, "drive_type", lnk->drive_type);
        snprintf(num, sizeof num, "%04X-%04X", lnk->drive_serial >> 16, lnk->drive_serial & 0xffffu);
        put(attrs, text, "volume_serial", num);
        put(attrs, text, "volume_label", lnk->volume_label);
    }
    put(attrs, text, "machine_id", lnk->machine_id);
    put(attrs, text, "mac_address", lnk->mac);
    put(attrs, text, "droid_volume", lnk->droid_volume);
    put(attrs, text, "droid_file", lnk->droid_file);
}
