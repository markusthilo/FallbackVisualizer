#include "evtx.h"

#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define EVTX_CHUNK 65536u
#define EVTX_MAX_DEPTH 24
#define EVTX_MAX_XML (2u * 1024u * 1024u)
#define EVTX_MAX_SUBS 4096u

int fv_evtx_is(const unsigned char *data, size_t len)
{
    return len >= 8 && memcmp(data, "ElfFile", 8) == 0;
}

struct sub {
    const unsigned char *data;
    size_t size;
    unsigned type;
};

struct render {
    const unsigned char *chunk; /* all name and template offsets count from here */
    size_t chunk_len;
    fv_buf out;
    char *stack[EVTX_MAX_DEPTH * 4];
    int depth;
    int in_attr;
    int open_tag;
    int failed;
};

static void put_escaped(struct render *r, const char *s)
{
    for (; *s; s++) {
        switch (*s) {
        case '&':
            fv_buf_cstr(&r->out, "&amp;");
            break;
        case '<':
            fv_buf_cstr(&r->out, "&lt;");
            break;
        case '>':
            fv_buf_cstr(&r->out, "&gt;");
            break;
        case '"':
            fv_buf_cstr(&r->out, "&quot;");
            break;
        default:
            fv_buf_putc(&r->out, *s);
        }
    }
    if (r->out.n > EVTX_MAX_XML)
        r->failed = 1;
}

static void put_utf16(struct render *r, const unsigned char *p, size_t bytes)
{
    char *text;

    while (bytes >= 2 && !p[bytes - 2] && !p[bytes - 1])
        bytes -= 2;
    text = fv_utf16le_dup(p, bytes);
    if (text)
        put_escaped(r, text);
    free(text);
}

/* A name record in the chunk: next offset, hash, length in characters, then UTF-16. */
static char *name_at(const struct render *r, uint32_t off)
{
    size_t chars;

    if ((size_t)off + 8 > r->chunk_len)
        return NULL;
    chars = fv_le16(r->chunk + off + 6);
    if ((size_t)off + 8 + chars * 2 > r->chunk_len)
        return NULL;
    return fv_utf16le_dup(r->chunk + off + 8, chars * 2);
}

/* Size of an inline name record, counted from its start. */
static size_t name_size(const struct render *r, uint32_t off)
{
    if ((size_t)off + 8 > r->chunk_len)
        return 0;
    return 8 + ((size_t)fv_le16(r->chunk + off + 6) + 1) * 2;
}

static void close_attr(struct render *r)
{
    if (r->in_attr) {
        fv_buf_putc(&r->out, '"');
        r->in_attr = 0;
    }
}

static void put_filetime(struct render *r, uint64_t ft)
{
    long long secs;
    char iso[40];

    if (!fv_filetime_unix(ft, &secs)) {
        fv_buf_printf(&r->out, "%llu", (unsigned long long)ft);
        return;
    }
    fv_time_iso(secs, iso, sizeof iso);
    /* Keep the fraction the log stored: replace the trailing Z. */
    iso[strlen(iso) - 1] = '\0';
    fv_buf_printf(&r->out, "%s.%07uZ", iso, (unsigned)(ft % 10000000ull));
}

static void put_sid(struct render *r, const unsigned char *p, size_t n)
{
    unsigned count;
    unsigned i;
    uint64_t authority = 0;

    if (n < 8)
        return;
    count = p[1];
    for (i = 0; i < 6; i++)
        authority = (authority << 8) | p[2 + i];
    fv_buf_printf(&r->out, "S-%u-%llu", p[0], (unsigned long long)authority);
    for (i = 0; i < count && 8 + (size_t)(i + 1) * 4 <= n; i++)
        fv_buf_printf(&r->out, "-%u", (unsigned)fv_le32(p + 8 + i * 4));
}

static void render_fragment(struct render *r, const unsigned char *p, size_t n, const struct sub *subs, size_t nsubs,
                            int depth);

static void put_value(struct render *r, unsigned type, const unsigned char *p, size_t n, int depth)
{
    char guid[48];
    size_t i;

    switch (type) {
    case 0x00:
        break;
    case 0x01:
        put_utf16(r, p, n & ~(size_t)1);
        break;
    case 0x02: {
        char *text = malloc(n * 2 + 1);
        size_t len = n;
        while (len && !p[len - 1])
            len--;
        if (text) {
            fv_latin1_utf8(p, len, text, n * 2 + 1);
            put_escaped(r, text);
        }
        free(text);
        break;
    }
    case 0x03:
        if (n >= 1)
            fv_buf_printf(&r->out, "%d", (int)(signed char)p[0]);
        break;
    case 0x04:
        if (n >= 1)
            fv_buf_printf(&r->out, "%u", p[0]);
        break;
    case 0x05:
        if (n >= 2)
            fv_buf_printf(&r->out, "%d", (int)(int16_t)fv_le16(p));
        break;
    case 0x06:
        if (n >= 2)
            fv_buf_printf(&r->out, "%u", fv_le16(p));
        break;
    case 0x07:
        if (n >= 4)
            fv_buf_printf(&r->out, "%d", (int)(int32_t)fv_le32(p));
        break;
    case 0x08:
        if (n >= 4)
            fv_buf_printf(&r->out, "%u", (unsigned)fv_le32(p));
        break;
    case 0x09:
        if (n >= 8)
            fv_buf_printf(&r->out, "%lld", (long long)fv_le64(p));
        break;
    case 0x0A:
        if (n >= 8)
            fv_buf_printf(&r->out, "%llu", (unsigned long long)fv_le64(p));
        break;
    case 0x0B:
        if (n >= 4) {
            float f;
            memcpy(&f, p, 4);
            fv_buf_printf(&r->out, "%g", (double)f);
        }
        break;
    case 0x0C:
        if (n >= 8) {
            double d;
            memcpy(&d, p, 8);
            fv_buf_printf(&r->out, "%g", d);
        }
        break;
    case 0x0D:
        if (n >= 1)
            fv_buf_cstr(&r->out, p[0] ? "true" : "false");
        break;
    case 0x0F:
        if (n >= 16) {
            snprintf(guid, sizeof guid, "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", (unsigned)fv_le32(p),
                     fv_le16(p + 4), fv_le16(p + 6), p[8], p[9], p[10], p[11], p[12], p[13], p[14], p[15]);
            fv_buf_cstr(&r->out, guid);
        }
        break;
    case 0x10:
    case 0x15:
        if (n >= 8)
            fv_buf_printf(&r->out, "0x%016llx", (unsigned long long)fv_le64(p));
        else if (n >= 4)
            fv_buf_printf(&r->out, "0x%08x", (unsigned)fv_le32(p));
        break;
    case 0x14:
        if (n >= 4)
            fv_buf_printf(&r->out, "0x%08x", (unsigned)fv_le32(p));
        break;
    case 0x11:
        if (n >= 8)
            put_filetime(r, fv_le64(p));
        break;
    case 0x12:
        if (n >= 16)
            fv_buf_printf(&r->out, "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ", fv_le16(p), fv_le16(p + 2), fv_le16(p + 6),
                          fv_le16(p + 8), fv_le16(p + 10), fv_le16(p + 12), fv_le16(p + 14));
        break;
    case 0x13:
        put_sid(r, p, n);
        break;
    case 0x21:
        render_fragment(r, p, n, NULL, 0, depth + 1);
        break;
    case 0x81: {
        /* Strings one after another, each ended by a NUL. */
        size_t start = 0;
        int first = 1;
        for (i = 0; i + 1 < n + 2; i += 2) {
            if (i < (n & ~(size_t)1) && (p[i] || p[i + 1]))
                continue;
            if (i > start) {
                if (!first)
                    fv_buf_cstr(&r->out, "; ");
                put_utf16(r, p + start, i - start);
                first = 0;
            }
            start = i + 2;
        }
        break;
    }
    default:
        for (i = 0; i < n && i < 4096; i++)
            fv_buf_printf(&r->out, "%02X", p[i]);
        break;
    }
}

static void push_name(struct render *r, char *name)
{
    if (r->depth < (int)(sizeof r->stack / sizeof r->stack[0]))
        r->stack[r->depth++] = name;
    else {
        free(name);
        r->failed = 1;
    }
}

static void pop_name(struct render *r, int write_end)
{
    if (r->depth <= 0)
        return;
    r->depth--;
    if (write_end)
        fv_buf_printf(&r->out, "</%s>", r->stack[r->depth] ? r->stack[r->depth] : "");
    free(r->stack[r->depth]);
    r->stack[r->depth] = NULL;
}

/* A template instance: the definition, inline or earlier in the chunk, then the values that fill it. */
static size_t render_template(struct render *r, const unsigned char *p, size_t n, int depth)
{
    size_t off = 1;
    uint32_t def_off;
    uint32_t body_size;
    uint32_t count;
    struct sub *subs;
    size_t i;
    size_t values;

    if (off + 9 > n)
        return 0;
    def_off = fv_le32(p + off + 5);
    off += 9;
    if ((size_t)def_off + 24 > r->chunk_len)
        return 0;
    body_size = fv_le32(r->chunk + def_off + 20);
    if ((size_t)def_off + 24 + body_size > r->chunk_len)
        return 0;
    /* The definition sits right here the first time a chunk uses it. */
    if (p + off == r->chunk + def_off)
        off += 24 + (size_t)body_size;
    if (off + 4 > n)
        return 0;
    count = fv_le32(p + off);
    off += 4;
    if (count > EVTX_MAX_SUBS || off + (size_t)count * 4 > n)
        return 0;
    subs = calloc(count ? count : 1, sizeof *subs);
    if (!subs)
        return 0;
    values = off + (size_t)count * 4;
    for (i = 0; i < count; i++) {
        size_t size = fv_le16(p + off + i * 4);
        if (values + size > n) {
            free(subs);
            return 0;
        }
        subs[i].data = p + values;
        subs[i].size = size;
        subs[i].type = p[off + i * 4 + 2];
        values += size;
    }
    render_fragment(r, r->chunk + def_off + 24, body_size, subs, count, depth + 1);
    free(subs);
    return values;
}

static void render_fragment(struct render *r, const unsigned char *p, size_t n, const struct sub *subs, size_t nsubs,
                            int depth)
{
    size_t off = 0;
    int base_depth = r->depth;

    if (depth > EVTX_MAX_DEPTH) {
        r->failed = 1;
        return;
    }
    while (off < n && !r->failed) {
        unsigned token = p[off] & 0x0Fu;
        int more = (p[off] & 0x40u) != 0;

        switch (token) {
        case 0x00: /* end of stream */
            off = n;
            break;
        case 0x0F: /* fragment header */
            off += 4;
            break;
        case 0x01: { /* open start element */
            uint32_t name_off;
            char *name;
            size_t pos;
            if (off + 11 > n) {
                r->failed = 1;
                break;
            }
            close_attr(r);
            name_off = fv_le32(p + off + 7);
            pos = off + 11;
            if (p + pos == r->chunk + name_off)
                pos += name_size(r, name_off);
            if (more)
                pos += 4;
            name = name_at(r, name_off);
            if (!name || pos > n) {
                free(name);
                r->failed = 1;
                break;
            }
            fv_buf_printf(&r->out, "<%s", name);
            push_name(r, name);
            r->open_tag = 1;
            off = pos;
            break;
        }
        case 0x02: /* close start element */
            close_attr(r);
            fv_buf_putc(&r->out, '>');
            r->open_tag = 0;
            off++;
            break;
        case 0x03: /* close empty element */
            close_attr(r);
            fv_buf_cstr(&r->out, "/>");
            r->open_tag = 0;
            pop_name(r, 0);
            off++;
            break;
        case 0x04: /* end element */
            pop_name(r, 1);
            off++;
            break;
        case 0x05: { /* value */
            unsigned type;
            size_t size;
            if (off + 4 > n) {
                r->failed = 1;
                break;
            }
            type = p[off + 1];
            if (type == 0x01) {
                size = (size_t)fv_le16(p + off + 2) * 2;
                if (off + 4 + size > n) {
                    r->failed = 1;
                    break;
                }
                put_utf16(r, p + off + 4, size);
                off += 4 + size;
            } else {
                /* Only strings are written as literal values in practice. */
                r->failed = 1;
            }
            break;
        }
        case 0x06: { /* attribute */
            uint32_t name_off;
            char *name;
            size_t pos;
            if (off + 5 > n) {
                r->failed = 1;
                break;
            }
            close_attr(r);
            name_off = fv_le32(p + off + 1);
            pos = off + 5;
            if (p + pos == r->chunk + name_off)
                pos += name_size(r, name_off);
            name = name_at(r, name_off);
            if (!name || pos > n) {
                free(name);
                r->failed = 1;
                break;
            }
            fv_buf_printf(&r->out, " %s=\"", name);
            free(name);
            r->in_attr = 1;
            off = pos;
            break;
        }
        case 0x07: { /* CDATA section */
            size_t size;
            if (off + 3 > n) {
                r->failed = 1;
                break;
            }
            size = (size_t)fv_le16(p + off + 1) * 2;
            if (off + 3 + size > n) {
                r->failed = 1;
                break;
            }
            put_utf16(r, p + off + 3, size);
            off += 3 + size;
            break;
        }
        case 0x08: /* character reference */
            if (off + 3 > n) {
                r->failed = 1;
                break;
            }
            fv_buf_printf(&r->out, "&#%u;", fv_le16(p + off + 1));
            off += 3;
            break;
        case 0x09: { /* entity reference */
            uint32_t name_off;
            char *name;
            size_t pos;
            if (off + 5 > n) {
                r->failed = 1;
                break;
            }
            name_off = fv_le32(p + off + 1);
            pos = off + 5;
            if (p + pos == r->chunk + name_off)
                pos += name_size(r, name_off);
            name = name_at(r, name_off);
            if (name)
                fv_buf_printf(&r->out, "&%s;", name);
            free(name);
            off = pos;
            break;
        }
        case 0x0C: { /* template instance */
            size_t used = render_template(r, p + off, n - off, depth);
            if (!used)
                r->failed = 1;
            off += used;
            break;
        }
        case 0x0D:   /* substitution */
        case 0x0E: { /* substitution that may be absent */
            unsigned id;
            if (off + 4 > n) {
                r->failed = 1;
                break;
            }
            id = fv_le16(p + off + 1);
            if (subs && id < nsubs)
                put_value(r, subs[id].type, subs[id].data, subs[id].size, depth);
            off += 4;
            break;
        }
        default:
            r->failed = 1;
            break;
        }
    }
    close_attr(r);
    /* A fragment that stopped early must not leave the caller's elements unbalanced. */
    while (r->depth > base_depth)
        pop_name(r, !r->failed);
}

long fv_evtx_each(const unsigned char *data, size_t len, fv_evtx_cb cb, void *user)
{
    size_t chunk_off;
    long records = 0;
    size_t header = 4096;

    if (!fv_evtx_is(data, len) || len < 4096)
        return 0;
    if (fv_le16(data + 40) >= 128 && fv_le16(data + 40) <= 4096)
        header = fv_le16(data + 40);
    for (chunk_off = header; chunk_off + EVTX_CHUNK <= len; chunk_off += EVTX_CHUNK) {
        const unsigned char *chunk = data + chunk_off;
        size_t off = 512;
        size_t end;

        if (memcmp(chunk, "ElfChnk", 8) != 0)
            continue;
        end = fv_le32(chunk + 48);
        if (end < 512 || end > EVTX_CHUNK)
            end = EVTX_CHUNK;
        while (off + 28 <= end) {
            uint32_t size;
            struct render r;
            fv_evtx_record rec;
            int stop = 0;

            if (fv_le32(chunk + off) != 0x00002A2Au)
                break;
            size = fv_le32(chunk + off + 4);
            if (size < 28 || off + size > EVTX_CHUNK)
                break;
            memset(&r, 0, sizeof r);
            memset(&rec, 0, sizeof rec);
            r.chunk = chunk;
            r.chunk_len = EVTX_CHUNK;
            fv_buf_init(&r.out);
            render_fragment(&r, chunk + off + 24, size - 28, NULL, 0, 0);
            rec.id = fv_le64(chunk + off + 8);
            rec.has_written = fv_filetime_unix(fv_le64(chunk + off + 16), &rec.written);
            if (r.out.d && r.out.n) {
                rec.xml = r.out.d;
                stop = cb(&rec, user);
                records++;
            }
            fv_buf_free(&r.out);
            off += size;
            if (stop)
                return records;
        }
    }
    return records;
}

void fv_xml_unescape(char *text)
{
    static const struct {
        const char *from;
        char to;
    } map[] = {{"&amp;", '&'}, {"&lt;", '<'}, {"&gt;", '>'}, {"&quot;", '"'}, {"&apos;", '\''}};
    char *in = text;
    char *out = text;

    while (*in) {
        size_t i;
        int done = 0;
        if (*in == '&') {
            for (i = 0; i < sizeof map / sizeof map[0]; i++) {
                size_t n = strlen(map[i].from);
                if (strncmp(in, map[i].from, n) == 0) {
                    *out++ = map[i].to;
                    in += n;
                    done = 1;
                    break;
                }
            }
        }
        if (!done)
            *out++ = *in++;
    }
    *out = '\0';
}

/* The start of the first tag <element that is followed by a space, '>' or '/'. */
static const char *find_tag(const char *xml, const char *element)
{
    size_t n = strlen(element);
    const char *p = xml;

    while ((p = strchr(p, '<')) != NULL) {
        if (strncmp(p + 1, element, n) == 0 && (p[1 + n] == ' ' || p[1 + n] == '>' || p[1 + n] == '/'))
            return p;
        p++;
    }
    return NULL;
}

char *fv_xml_text(const char *xml, const char *element)
{
    const char *tag = find_tag(xml, element);
    const char *start;
    const char *end;
    char *out;

    if (!tag)
        return NULL;
    start = strchr(tag, '>');
    if (!start || start[-1] == '/')
        return NULL;
    start++;
    end = strchr(start, '<');
    if (!end)
        return NULL;
    out = malloc((size_t)(end - start) + 1);
    if (!out)
        return NULL;
    memcpy(out, start, (size_t)(end - start));
    out[end - start] = '\0';
    fv_xml_unescape(out);
    return out;
}

char *fv_xml_attr(const char *xml, const char *element, const char *attribute)
{
    const char *tag = find_tag(xml, element);
    const char *close;
    const char *p;
    size_t n = strlen(attribute);

    if (!tag)
        return NULL;
    close = strchr(tag, '>');
    if (!close)
        return NULL;
    for (p = tag; p < close; p++) {
        if (*p == ' ' && strncmp(p + 1, attribute, n) == 0 && p[1 + n] == '=' && p[2 + n] == '"') {
            const char *start = p + 3 + n;
            const char *end = strchr(start, '"');
            char *out;
            if (!end || end > close)
                return NULL;
            out = malloc((size_t)(end - start) + 1);
            if (!out)
                return NULL;
            memcpy(out, start, (size_t)(end - start));
            out[end - start] = '\0';
            fv_xml_unescape(out);
            return out;
        }
    }
    return NULL;
}

const char *fv_evtx_meaning(const char *provider, long id)
{
    static const struct {
        const char *provider; /* substring of the provider name */
        long id;
        const char *meaning;
    } known[] = {
        {"Security-Auditing", 4624, "account logged on"},
        {"Security-Auditing", 4625, "logon failed"},
        {"Security-Auditing", 4634, "account logged off"},
        {"Security-Auditing", 4647, "user began logoff"},
        {"Security-Auditing", 4648, "logon with explicit credentials"},
        {"Security-Auditing", 4672, "special privileges given to logon"},
        {"Security-Auditing", 4688, "process created"},
        {"Security-Auditing", 4689, "process ended"},
        {"Security-Auditing", 4697, "service installed"},
        {"Security-Auditing", 4698, "scheduled task created"},
        {"Security-Auditing", 4699, "scheduled task deleted"},
        {"Security-Auditing", 4702, "scheduled task changed"},
        {"Security-Auditing", 4616, "system time changed"},
        {"Security-Auditing", 4720, "user account created"},
        {"Security-Auditing", 4722, "user account enabled"},
        {"Security-Auditing", 4723, "password change attempted"},
        {"Security-Auditing", 4724, "password reset attempted"},
        {"Security-Auditing", 4725, "user account disabled"},
        {"Security-Auditing", 4726, "user account deleted"},
        {"Security-Auditing", 4728, "member added to global group"},
        {"Security-Auditing", 4732, "member added to local group"},
        {"Security-Auditing", 4738, "user account changed"},
        {"Security-Auditing", 4740, "user account locked out"},
        {"Security-Auditing", 4768, "Kerberos ticket requested"},
        {"Security-Auditing", 4769, "Kerberos service ticket requested"},
        {"Security-Auditing", 4776, "credentials validated"},
        {"Security-Auditing", 4778, "session reconnected"},
        {"Security-Auditing", 4779, "session disconnected"},
        {"Security-Auditing", 4800, "workstation locked"},
        {"Security-Auditing", 4801, "workstation unlocked"},
        {"Security-Auditing", 5140, "network share accessed"},
        {"Security-Auditing", 5145, "network share object checked"},
        {"Security-Auditing", 5156, "network connection allowed"},
        {"Eventlog", 1102, "audit log cleared"},
        {"Eventlog", 104, "event log cleared"},
        {"EventLog", 6005, "event log service started"},
        {"EventLog", 6006, "event log service stopped"},
        {"EventLog", 6008, "previous shutdown was unexpected"},
        {"EventLog", 6009, "system version at boot"},
        {"EventLog", 6013, "system uptime"},
        {"Service Control Manager", 7034, "service ended unexpectedly"},
        {"Service Control Manager", 7035, "service control sent"},
        {"Service Control Manager", 7036, "service changed state"},
        {"Service Control Manager", 7040, "service start type changed"},
        {"Service Control Manager", 7045, "service installed"},
        {"Kernel-General", 12, "system started"},
        {"Kernel-General", 13, "system shut down"},
        {"Kernel-General", 1, "system time changed"},
        {"Kernel-Power", 41, "system restarted without clean shutdown"},
        {"Kernel-Power", 42, "system entering sleep"},
        {"Power-Troubleshooter", 1, "system woke from sleep"},
        {"USER32", 1074, "shutdown or restart requested"},
        {"Winlogon", 7001, "user logon notification"},
        {"Winlogon", 7002, "user logoff notification"},
        {"UserPnp", 20001, "device driver installed"},
        {"UserPnp", 20003, "device service installed"},
        {"DriverFrameworks-UserMode", 2003, "device connected"},
        {"DriverFrameworks-UserMode", 2100, "device disconnected"},
        {"Partition", 1006, "disk partition seen"},
        {"RemoteConnectionManager", 1149, "remote desktop authentication succeeded"},
        {"LocalSessionManager", 21, "remote desktop session logon"},
        {"LocalSessionManager", 23, "remote desktop session logoff"},
        {"LocalSessionManager", 24, "remote desktop session disconnected"},
        {"LocalSessionManager", 25, "remote desktop session reconnected"},
        {"TerminalServices-RDPClient", 1024, "remote desktop connection attempted"},
        {"PowerShell", 4103, "PowerShell module logged"},
        {"PowerShell", 4104, "PowerShell script block logged"},
        {"PowerShell", 400, "PowerShell engine started"},
        {"PowerShell", 403, "PowerShell engine stopped"},
        {"PowerShell", 600, "PowerShell provider started"},
        {"TaskScheduler", 106, "scheduled task registered"},
        {"TaskScheduler", 140, "scheduled task updated"},
        {"TaskScheduler", 141, "scheduled task deleted"},
        {"TaskScheduler", 200, "scheduled task action started"},
        {"TaskScheduler", 201, "scheduled task action completed"},
        {"Windows Defender", 1116, "malware detected"},
        {"Windows Defender", 1117, "malware action taken"},
        {"Windows Defender", 5001, "real-time protection disabled"},
        {"WLAN-AutoConfig", 8001, "wireless network connected"},
        {"WLAN-AutoConfig", 8003, "wireless network disconnected"},
        {"NetworkProfile", 10000, "network connected"},
        {"NetworkProfile", 10001, "network disconnected"},
        {"Sysmon", 1, "process created"},
        {"Sysmon", 3, "network connection"},
        {"Sysmon", 11, "file created"},
        {"Sysmon", 13, "registry value set"},
        {"Sysmon", 22, "DNS query"},
        {"MsiInstaller", 1033, "product installed"},
        {"MsiInstaller", 1034, "product removed"},
        {"MsiInstaller", 11707, "installation completed"},
        {"Application Error", 1000, "application crashed"},
        {"Application Hang", 1002, "application stopped responding"},
    };
    size_t i;

    if (!provider)
        return NULL;
    for (i = 0; i < sizeof known / sizeof known[0]; i++) {
        if (known[i].id == id && fv_ifind(provider, known[i].provider))
            return known[i].meaning;
    }
    return NULL;
}
