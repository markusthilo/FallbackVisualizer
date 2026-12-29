#include "fv.h"

#include "cfb.h"
#include "markup.h"
#include "util.h"

#include <ctype.h>
#include <iconv.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define MAX_MAIL_FILE (8192ull * 1024ull * 1024ull)
#define MAX_BODY (480u * 1024u)
#define MAX_PART_DEPTH 12
#define MAX_MESSAGES 500000

struct scan {
    const fv_module *mod;
    int hits;
};

/* ---- character sets and transfer encodings ---- */

/* Bytes in the named character set as UTF-8. Unknown sets are read as Latin-1, so nothing is lost. */
static char *to_utf8(const char *bytes, size_t n, const char *charset)
{
    iconv_t cd;
    char *out;

    if (!charset || !charset[0] || fv_ieq(charset, "utf-8") || fv_ieq(charset, "utf8") || fv_ieq(charset, "us-ascii"))
        return fv_utf8_clean(bytes, n, 0);
    cd = iconv_open("UTF-8", charset);
    if (cd != (iconv_t)-1) {
        size_t cap = n * 4 + 8;
        char *buf = malloc(cap);
        char *in = (char *)bytes;
        char *dst = buf;
        size_t in_left = n;
        size_t out_left = cap - 1;
        if (buf) {
            while (in_left > 0) {
                if (iconv(cd, &in, &in_left, &dst, &out_left) != (size_t)-1)
                    break;
                if (out_left < 8)
                    break;
                /* Skip a byte the set does not define. */
                *dst++ = '?';
                out_left--;
                in++;
                in_left--;
            }
            iconv_close(cd);
            out = fv_utf8_clean(buf, (size_t)(dst - buf), 0);
            free(buf);
            return out;
        }
        iconv_close(cd);
    }
    out = malloc(n * 2 + 1);
    if (out)
        fv_latin1_utf8((const unsigned char *)bytes, n, out, n * 2 + 1);
    return out;
}

static int b64_value(unsigned char c)
{
    if (c >= 'A' && c <= 'Z')
        return c - 'A';
    if (c >= 'a' && c <= 'z')
        return c - 'a' + 26;
    if (c >= '0' && c <= '9')
        return c - '0' + 52;
    if (c == '+' || c == '-')
        return 62;
    if (c == '/' || c == '_')
        return 63;
    return -1;
}

static size_t decode_base64(const char *s, size_t n, char *out)
{
    size_t o = 0;
    unsigned acc = 0;
    int bits = 0;
    size_t i;

    for (i = 0; i < n; i++) {
        int v = b64_value((unsigned char)s[i]);
        if (v < 0)
            continue;
        acc = (acc << 6) | (unsigned)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[o++] = (char)((acc >> bits) & 0xFF);
        }
    }
    return o;
}

static int hex_value(unsigned char c)
{
    return isdigit(c) ? c - '0' : isxdigit(c) ? tolower(c) - 'a' + 10 : -1;
}

/* Quoted-printable. In a header word an underscore stands for a space. */
static size_t decode_qp(const char *s, size_t n, char *out, int header)
{
    size_t o = 0;
    size_t i = 0;

    while (i < n) {
        if (s[i] == '=' && i + 2 < n + 0 && hex_value((unsigned char)s[i + 1]) >= 0 &&
            hex_value((unsigned char)s[i + 2]) >= 0) {
            out[o++] = (char)(hex_value((unsigned char)s[i + 1]) * 16 + hex_value((unsigned char)s[i + 2]));
            i += 3;
        } else if (s[i] == '=' && i + 1 < n && (s[i + 1] == '\n' || s[i + 1] == '\r')) {
            i++;
            if (i < n && s[i] == '\r')
                i++;
            if (i < n && s[i] == '\n')
                i++;
        } else if (header && s[i] == '_') {
            out[o++] = ' ';
            i++;
        } else {
            out[o++] = s[i++];
        }
    }
    return o;
}

/* Header text with RFC 2047 words such as =?utf-8?B?...?= decoded. */
static char *decode_words(const char *raw)
{
    fv_buf out;
    const char *p = raw;

    fv_buf_init(&out);
    while (*p) {
        const char *start = strstr(p, "=?");
        const char *q1, *q2, *end;

        if (!start) {
            fv_buf_cstr(&out, p);
            break;
        }
        q1 = strchr(start + 2, '?');
        q2 = q1 ? strchr(q1 + 1, '?') : NULL;
        end = q2 ? strstr(q2 + 1, "?=") : NULL;
        if (!q1 || !q2 || !end || q2 - q1 != 2) {
            fv_buf_add(&out, p, (size_t)(start - p) + 2);
            p = start + 2;
            continue;
        }
        /* White space between two encoded words is not part of the text. */
        {
            const char *gap = p;
            while (gap < start && (*gap == ' ' || *gap == '\t'))
                gap++;
            if (gap != start || p == raw)
                fv_buf_add(&out, p, (size_t)(start - p));
        }
        {
            char charset[64];
            size_t cn = (size_t)(q1 - start - 2);
            size_t len = (size_t)(end - q2 - 1);
            char *bytes = malloc(len + 1);
            size_t got;
            char *text;
            char *star;

            if (cn >= sizeof charset)
                cn = sizeof charset - 1;
            memcpy(charset, start + 2, cn);
            charset[cn] = '\0';
            if ((star = strchr(charset, '*')) != NULL)
                *star = '\0';
            if (bytes) {
                got = (q1[1] == 'B' || q1[1] == 'b') ? decode_base64(q2 + 1, len, bytes)
                                                     : decode_qp(q2 + 1, len, bytes, 1);
                text = to_utf8(bytes, got, charset);
                if (text)
                    fv_buf_cstr(&out, text);
                free(text);
                free(bytes);
            }
        }
        p = end + 2;
    }
    if (!out.d)
        return fv_strdup("");
    return fv_buf_steal(&out);
}

/* ---- headers ---- */

/* Length of the header block, and where the body starts. */
static size_t header_block(const char *msg, size_t n, size_t *body)
{
    size_t i;

    for (i = 0; i + 1 < n; i++) {
        if (msg[i] == '\n' && msg[i + 1] == '\n') {
            *body = i + 2;
            return i + 1;
        }
        if (msg[i] == '\n' && msg[i + 1] == '\r' && i + 2 < n && msg[i + 2] == '\n') {
            *body = i + 3;
            return i + 1;
        }
    }
    *body = n;
    return n;
}

/* The unfolded value of a header, undecoded. Caller frees. */
static char *header_raw(const char *head, size_t n, const char *name)
{
    size_t name_len = strlen(name);
    size_t i = 0;

    while (i < n) {
        size_t line = i;
        if (i + name_len < n && strncasecmp(head + i, name, name_len) == 0 && head[i + name_len] == ':') {
            fv_buf out;
            size_t j = i + name_len + 1;
            fv_buf_init(&out);
            for (;;) {
                size_t start = j;
                while (j < n && head[j] != '\n')
                    j++;
                {
                    size_t end = j;
                    while (end > start && (head[end - 1] == '\r' || head[end - 1] == ' ' || head[end - 1] == '\t'))
                        end--;
                    while (start < end && (head[start] == ' ' || head[start] == '\t'))
                        start++;
                    if (out.n && end > start)
                        fv_buf_putc(&out, ' ');
                    fv_buf_add(&out, head + start, end - start);
                }
                if (j + 1 < n && (head[j + 1] == ' ' || head[j + 1] == '\t'))
                    j++;
                else
                    break;
            }
            if (!out.d)
                return fv_strdup("");
            return fv_buf_steal(&out);
        }
        while (i < n && head[i] != '\n')
            i++;
        i++;
        if (i == line)
            break;
    }
    return NULL;
}

static char *header_text(const char *head, size_t n, const char *name)
{
    char *raw = header_raw(head, n, name);
    char *clean;
    char *text;

    if (!raw)
        return NULL;
    clean = fv_utf8_clean(raw, strlen(raw), 0);
    free(raw);
    if (!clean)
        return NULL;
    text = decode_words(clean);
    free(clean);
    if (text && !text[0]) {
        free(text);
        return NULL;
    }
    return text;
}

/* A parameter of a header value: boundary, charset, name, filename. Quotes are removed. */
static int header_param(const char *value, const char *param, char *out, size_t outlen)
{
    size_t pn = strlen(param);
    const char *p = value;

    out[0] = '\0';
    while (p && (p = fv_ifind(p, param)) != NULL) {
        const char *q = p + pn;
        int boundary_ok = p == value || p[-1] == ';' || p[-1] == ' ' || p[-1] == '\t';
        if (boundary_ok && (*q == '=' || (*q == '*' && q[1] == '='))) {
            size_t k = 0;
            q = strchr(q, '=') + 1;
            if (*q == '"') {
                q++;
                while (*q && *q != '"' && k + 1 < outlen)
                    out[k++] = *q++;
            } else {
                while (*q && *q != ';' && *q != ' ' && *q != '\t' && k + 1 < outlen)
                    out[k++] = *q++;
            }
            out[k] = '\0';
            return 1;
        }
        p += pn;
    }
    return 0;
}

/* The addresses of a header value, lower case, separated by ", ". */
static char *addresses(const char *value)
{
    fv_buf out;
    const char *p = value;

    fv_buf_init(&out);
    while (p && *p) {
        const char *at = strchr(p, '@');
        const char *start;
        const char *end;
        if (!at)
            break;
        start = at;
        while (start > value && (isalnum((unsigned char)start[-1]) || strchr("._%+-", start[-1])))
            start--;
        end = at + 1;
        while (*end && (isalnum((unsigned char)*end) || *end == '.' || *end == '-'))
            end++;
        if (start < at && end > at + 1) {
            const char *c;
            if (out.n)
                fv_buf_cstr(&out, ", ");
            for (c = start; c < end; c++)
                fv_buf_putc(&out, (char)tolower((unsigned char)*c));
        }
        p = end;
    }
    return fv_buf_steal(&out);
}

/* "Tue, 31 Jan 2024 12:00:00 +0100" as unix seconds. */
static int mail_date(const char *s, long long *out)
{
    static const char *const months = "janfebmaraprmayjunjulaugsepoctnovdec";
    int day, year, hour = 0, min = 0, sec = 0;
    char mon[4];
    char zone[8];
    const char *p = s;
    const char *m;
    int fields;
    long offset = 0;

    while (*p && !isdigit((unsigned char)*p))
        p++;
    zone[0] = '\0';
    fields = sscanf(p, "%d %3s %d %d:%d:%d %7s", &day, mon, &year, &hour, &min, &sec, zone);
    if (fields < 6) {
        sec = 0;
        fields = sscanf(p, "%d %3s %d %d:%d %7s", &day, mon, &year, &hour, &min, zone);
        if (fields < 5)
            return 0;
    }
    mon[0] = (char)tolower((unsigned char)mon[0]);
    mon[1] = (char)tolower((unsigned char)mon[1]);
    mon[2] = (char)tolower((unsigned char)mon[2]);
    m = strstr(months, mon);
    if (!m || (m - months) % 3)
        return 0;
    if (year < 100)
        year += year < 70 ? 2000 : 1900;
    if ((zone[0] == '+' || zone[0] == '-') && strlen(zone) >= 5) {
        long hh = (zone[1] - '0') * 10 + (zone[2] - '0');
        long mm = (zone[3] - '0') * 10 + (zone[4] - '0');
        offset = (hh * 60 + mm) * 60;
        if (zone[0] == '-')
            offset = -offset;
    }
    *out = fv_timegm(year, (int)((m - months) / 3) + 1, day, hour, min, sec) - offset;
    return *out > 0;
}

/* ---- MIME parts ---- */

struct parts {
    fv_buf plain;
    fv_buf html;
    fv_table *attachments;
    long attachment_count;
};

static void walk_part(const char *msg, size_t n, struct parts *parts, int depth)
{
    size_t body = 0;
    size_t head = header_block(msg, n, &body);
    char *type = header_raw(msg, head, "Content-Type");
    char *encoding = header_raw(msg, head, "Content-Transfer-Encoding");
    char *disposition = header_raw(msg, head, "Content-Disposition");
    char boundary[256];
    char charset[64];
    char file_name[256];
    int has_name;

    charset[0] = '\0';
    file_name[0] = '\0';
    if (type)
        header_param(type, "charset", charset, sizeof charset);
    has_name = (disposition && header_param(disposition, "filename", file_name, sizeof file_name)) ||
               (type && header_param(type, "name", file_name, sizeof file_name));

    if (type && fv_istarts(type, "multipart/") && header_param(type, "boundary", boundary, sizeof boundary) &&
        depth < MAX_PART_DEPTH) {
        char mark[260];
        size_t mark_len = (size_t)snprintf(mark, sizeof mark, "--%s", boundary);
        const char *p = msg + body;
        size_t left = n - body;
        const unsigned char *at = fv_memfind((const unsigned char *)p, left, mark, mark_len);

        while (at) {
            const char *start = (const char *)at + mark_len;
            size_t rest = n - (size_t)(start - msg);
            const unsigned char *next;
            if (rest >= 2 && start[0] == '-' && start[1] == '-')
                break;
            while (rest && *start != '\n') {
                start++;
                rest--;
            }
            if (rest) {
                start++;
                rest--;
            }
            next = fv_memfind((const unsigned char *)start, rest, mark, mark_len);
            walk_part(start, next ? (size_t)((const char *)next - start) : rest, parts, depth + 1);
            at = next;
        }
    } else if (type && fv_istarts(type, "message/rfc822") && depth < MAX_PART_DEPTH) {
        walk_part(msg + body, n - body, parts, depth + 1);
    } else {
        size_t len = n - body;
        char *bytes = malloc(len + 1);
        size_t got = len;
        int is_text = !type || fv_istarts(type, "text/");
        int is_html = type && fv_istarts(type, "text/html");

        if (bytes) {
            if (encoding && fv_istarts(encoding, "base64"))
                got = decode_base64(msg + body, len, bytes);
            else if (encoding && fv_istarts(encoding, "quoted-printable"))
                got = decode_qp(msg + body, len, bytes, 0);
            else
                memcpy(bytes, msg + body, len);
            if (has_name || !is_text) {
                char size[24];
                const char *cells[3];
                char *name = decode_words(file_name);
                char kind[96];
                size_t kn = type ? strcspn(type, "; ") : 0;
                if (kn >= sizeof kind)
                    kn = sizeof kind - 1;
                memcpy(kind, type ? type : "", kn);
                kind[kn] = '\0';
                snprintf(size, sizeof size, "%zu", got);
                cells[0] = name && name[0] ? name : "(unnamed)";
                cells[1] = kind;
                cells[2] = size;
                fv_table_row(parts->attachments, cells);
                parts->attachment_count++;
                free(name);
            } else {
                fv_buf *target = is_html ? &parts->html : &parts->plain;
                if (target->n < MAX_BODY) {
                    char *text = to_utf8(bytes, got, charset);
                    if (text) {
                        if (is_html)
                            fv_markup_text(text, strlen(text), 1, target);
                        else
                            fv_buf_cstr(target, text);
                        fv_buf_putc(target, '\n');
                    }
                    free(text);
                }
            }
            free(bytes);
        }
    }
    free(type);
    free(encoding);
    free(disposition);
}

static void emit_message(struct scan *scan, const fv_record *rec, const char *msg, size_t n, int entry,
                         const char *format)
{
    static const char *const heads[] = {"attachment", "type", "bytes"};
    size_t body = 0;
    size_t head = header_block(msg, n, &body);
    fv_attrs *attrs = fv_attrs_new();
    struct parts parts;
    fv_buf text;
    fv_hit hit;
    char *from = header_text(msg, head, "From");
    char *to = header_text(msg, head, "To");
    char *cc = header_text(msg, head, "Cc");
    char *bcc = header_text(msg, head, "Bcc");
    char *subject = header_text(msg, head, "Subject");
    char *date = header_text(msg, head, "Date");
    char *id = header_text(msg, head, "Message-ID");
    char *reply = header_text(msg, head, "In-Reply-To");
    char *agent = header_text(msg, head, "User-Agent");
    char *origin = header_text(msg, head, "X-Originating-IP");
    char *from_addr = from ? addresses(from) : NULL;
    fv_buf all_to;
    char *to_addr;
    long long when;

    memset(&parts, 0, sizeof parts);
    memset(&hit, 0, sizeof hit);
    fv_buf_init(&text);
    fv_buf_init(&all_to);
    fv_buf_init(&parts.plain);
    fv_buf_init(&parts.html);
    parts.attachments = fv_table_new(3, heads);
    if (!attrs || !parts.attachments)
        goto done;
    if (!agent)
        agent = header_text(msg, head, "X-Mailer");
    if (to)
        fv_buf_cstr(&all_to, to);
    if (cc)
        fv_buf_printf(&all_to, ", %s", cc);
    if (bcc)
        fv_buf_printf(&all_to, ", %s", bcc);
    to_addr = all_to.d ? addresses(all_to.d) : NULL;

    hit.entry = entry;
    if (!entry)
        fv_enrich_metadata(rec, attrs);
    fv_attrs_str(attrs, "format", format);
    /* from and to hold bare addresses, which is what the link graph joins on. */
    fv_note(attrs, NULL, "from", from_addr && from_addr[0] ? from_addr : from);
    fv_note(attrs, NULL, "to", to_addr && to_addr[0] ? to_addr : to);
    fv_note(attrs, NULL, "sender", from);
    fv_note(attrs, NULL, "recipients", to);
    fv_note(attrs, NULL, "cc", cc);
    fv_note(attrs, NULL, "bcc", bcc);
    fv_note(attrs, NULL, "subject", subject);
    fv_note(attrs, NULL, "date", date);
    fv_note(NULL, &text, "From", from);
    fv_note(NULL, &text, "To", to);
    fv_note(NULL, &text, "Cc", cc);
    fv_note(NULL, &text, "Bcc", bcc);
    fv_note(NULL, &text, "Subject", subject);
    fv_note(NULL, &text, "Date", date);
    fv_note(attrs, &text, "message_id", id);
    fv_note(attrs, &text, "in_reply_to", reply);
    fv_note(attrs, &text, "mail_program", agent);
    fv_note(attrs, &text, "originating_ip", origin);
    if (date && mail_date(date, &when)) {
        hit.time = when;
        hit.has_time = 1;
        fv_attrs_str(attrs, "event", "message sent");
        fv_note_time(attrs, NULL, "sent", when);
    }
    walk_part(msg, n, &parts, 0);
    fv_attrs_i64(attrs, "attachments", parts.attachment_count);
    fv_buf_putc(&text, '\n');
    if (parts.plain.n) {
        fv_buf_add(&text, parts.plain.d, parts.plain.n > MAX_BODY ? MAX_BODY : parts.plain.n);
    } else if (parts.html.n) {
        fv_buf_add(&text, parts.html.d, parts.html.n > MAX_BODY ? MAX_BODY : parts.html.n);
    }
    hit.name = entry ? (subject ? subject : "(no subject)") : NULL;
    hit.text = text.d ? text.d : "";
    if (parts.attachment_count)
        hit.table = fv_table_json(parts.attachments);
    fv_emit_hit(scan->mod, rec, attrs, &hit);
    scan->hits++;
    free(to_addr);
done:
    fv_buf_free(&text);
    fv_buf_free(&all_to);
    fv_buf_free(&parts.plain);
    fv_buf_free(&parts.html);
    fv_table_free(parts.attachments);
    fv_attrs_free(attrs);
    free(from);
    free(to);
    free(cc);
    free(bcc);
    free(subject);
    free(date);
    free(id);
    free(reply);
    free(agent);
    free(origin);
    free(from_addr);
}

/* ---- recognising the formats ---- */

static int looks_like_headers(const char *d, size_t n)
{
    size_t body = 0;
    size_t head = header_block(d, n < 65536 ? n : 65536, &body);
    size_t colon = 0;
    char *from;
    char *other;
    int ok;

    /* The first line must be a header field: a name without spaces, then a colon. */
    while (colon < head && colon < 80 && d[colon] != ':' && d[colon] != '\n' && d[colon] != ' ')
        colon++;
    if (colon == 0 || colon >= head || d[colon] != ':')
        return 0;
    from = header_raw(d, head, "From");
    other = header_raw(d, head, "Date");
    if (!other)
        other = header_raw(d, head, "Subject");
    if (!other)
        other = header_raw(d, head, "Message-ID");
    if (!other)
        other = header_raw(d, head, "Received");
    ok = from != NULL && other != NULL;
    free(from);
    free(other);
    return ok;
}

/* An mbox message starts with "From " at the start of a line that follows an empty line. */
static const char *next_from(const char *p, size_t n)
{
    const unsigned char *hit = fv_memfind((const unsigned char *)p, n, "\n\nFrom ", 7);
    const unsigned char *crlf = fv_memfind((const unsigned char *)p, n, "\r\n\r\nFrom ", 9);

    if (crlf && (!hit || crlf < hit))
        return (const char *)crlf + 4;
    return hit ? (const char *)hit + 2 : NULL;
}

static void mbox(struct scan *scan, const fv_record *rec, const char *d, size_t n)
{
    const char *p = d;
    size_t left = n;
    int count = 0;

    while (left > 5 && count < MAX_MESSAGES) {
        const char *line_end = memchr(p, '\n', left);
        const char *next;
        const char *msg;
        size_t msg_len;

        if (!line_end)
            break;
        msg = line_end + 1;
        next = next_from(msg, left - (size_t)(msg - p));
        msg_len = next ? (size_t)(next - msg) : left - (size_t)(msg - p);
        if (looks_like_headers(msg, msg_len)) {
            emit_message(scan, rec, msg, msg_len, 1, "mbox");
            count++;
        }
        if (!next)
            break;
        left -= (size_t)(next - p);
        p = next;
    }
}

/* ---- Outlook message files ---- */

static char *msg_string(const fv_cfb *cfb, const char *property)
{
    char name[40];
    int index;
    size_t len = 0;
    unsigned char *bytes;
    char *text;

    snprintf(name, sizeof name, "__substg1.0_%s001F", property);
    index = fv_cfb_find(cfb, name);
    if (index >= 0) {
        bytes = fv_cfb_read(cfb, (size_t)index, 64u * 1024u * 1024u, &len);
        if (!bytes)
            return NULL;
        text = fv_utf16le_dup(bytes, len & ~(size_t)1);
        free(bytes);
        return text;
    }
    snprintf(name, sizeof name, "__substg1.0_%s001E", property);
    index = fv_cfb_find(cfb, name);
    if (index < 0)
        return NULL;
    bytes = fv_cfb_read(cfb, (size_t)index, 64u * 1024u * 1024u, &len);
    if (!bytes)
        return NULL;
    text = malloc(len * 2 + 1);
    if (text)
        fv_latin1_utf8(bytes, len, text, len * 2 + 1);
    free(bytes);
    return text;
}

/* A time property from the fixed-size property stream: 16-byte entries behind a 32-byte header. */
static int msg_time(const fv_cfb *cfb, unsigned property, long long *out)
{
    int index = fv_cfb_find(cfb, "__properties_version1.0");
    size_t len = 0;
    unsigned char *p = index >= 0 ? fv_cfb_read(cfb, (size_t)index, 4u * 1024u * 1024u, &len) : NULL;
    size_t off;
    int ok = 0;

    if (!p)
        return 0;
    for (off = 32; off + 16 <= len && !ok; off += 16) {
        if (fv_le16(p + off) == 0x0040 && fv_le16(p + off + 2) == property)
            ok = fv_filetime_unix(fv_le64(p + off + 8), out);
    }
    free(p);
    return ok;
}

static void outlook_msg(struct scan *scan, const fv_record *rec, const unsigned char *d, size_t n)
{
    static const char *const heads[] = {"attachment"};
    fv_cfb *cfb = fv_cfb_open(d, n);
    fv_attrs *attrs;
    fv_table *table;
    fv_buf text;
    fv_hit hit;
    char *subject, *from_name, *from_addr, *to, *cc, *body, *headers;
    long long when;
    size_t i;
    long attachments = 0;

    if (!cfb)
        return;
    if (fv_cfb_find(cfb, "__properties_version1.0") < 0 || fv_cfb_find(cfb, "__nameid_version1.0") < 0) {
        fv_cfb_close(cfb);
        return;
    }
    attrs = fv_attrs_new();
    table = fv_table_new(1, heads);
    if (!attrs || !table) {
        fv_attrs_free(attrs);
        fv_table_free(table);
        fv_cfb_close(cfb);
        return;
    }
    fv_buf_init(&text);
    memset(&hit, 0, sizeof hit);
    subject = msg_string(cfb, "0037");
    from_name = msg_string(cfb, "0C1A");
    from_addr = msg_string(cfb, "5D01");
    if (!from_addr)
        from_addr = msg_string(cfb, "0C1F");
    to = msg_string(cfb, "0E04");
    cc = msg_string(cfb, "0E03");
    body = msg_string(cfb, "1000");
    headers = msg_string(cfb, "007D");

    fv_enrich_metadata(rec, attrs);
    fv_attrs_str(attrs, "format", "Outlook message");
    fv_note(attrs, NULL, "from", from_addr ? from_addr : from_name);
    fv_note(attrs, NULL, "to", to);
    if (from_name && from_addr)
        fv_buf_printf(&text, "From: %s <%s>\n", from_name, from_addr);
    else
        fv_note(NULL, &text, "From", from_name ? from_name : from_addr);
    fv_note(attrs, NULL, "sender", from_name ? from_name : from_addr);
    fv_note(attrs, NULL, "recipients", to);
    fv_note(attrs, NULL, "cc", cc);
    fv_note(attrs, NULL, "subject", subject);
    fv_note(NULL, &text, "To", to);
    fv_note(NULL, &text, "Cc", cc);
    fv_note(NULL, &text, "Subject", subject);
    if (msg_time(cfb, 0x0039, &when) || msg_time(cfb, 0x0E06, &when)) {
        hit.time = when;
        hit.has_time = 1;
        fv_attrs_str(attrs, "event", "message sent");
        fv_note_time(attrs, &text, "sent", when);
    }
    /* Attachment file names: the long name, one per attachment storage. */
    for (i = 0; i < fv_cfb_count(cfb); i++) {
        if (fv_cfb_type(cfb, i) == FV_CFB_STREAM && fv_ieq(fv_cfb_name(cfb, i), "__substg1.0_3707001F")) {
            size_t len = 0;
            unsigned char *bytes = fv_cfb_read(cfb, i, 65536, &len);
            char *name = bytes ? fv_utf16le_dup(bytes, len & ~(size_t)1) : NULL;
            const char *cells[1];
            if (name && name[0]) {
                cells[0] = name;
                fv_table_row(table, cells);
                attachments++;
            }
            free(name);
            free(bytes);
        }
    }
    fv_attrs_i64(attrs, "attachments", attachments);
    fv_buf_putc(&text, '\n');
    if (body)
        fv_buf_add(&text, body, strlen(body) > MAX_BODY ? MAX_BODY : strlen(body));
    if (headers && headers[0])
        fv_buf_printf(&text, "\n\n--- transport headers ---\n%.60000s", headers);
    hit.text = text.d ? text.d : "";
    if (attachments)
        hit.table = fv_table_json(table);
    fv_emit_hit(scan->mod, rec, attrs, &hit);
    scan->hits++;
    free(subject);
    free(from_name);
    free(from_addr);
    free(to);
    free(cc);
    free(body);
    free(headers);
    fv_buf_free(&text);
    fv_table_free(table);
    fv_attrs_free(attrs);
    fv_cfb_close(cfb);
}

static int on_record(const fv_record *rec, void *user)
{
    struct scan *scan = user;
    const unsigned char *d;
    size_t n = 0;
    int ole;
    int printable = 1;
    size_t i;

    if (!fv_is_file(rec) || !rec->abs_content || rec->magic_len < 16)
        return 0;
    if (rec->has_size && (unsigned long long)rec->size > MAX_MAIL_FILE)
        return 0;
    ole = fv_cfb_is(rec->magic, rec->magic_len);
    for (i = 0; i < rec->magic_len && printable; i++) {
        unsigned char c = rec->magic[i];
        printable = c >= 0x20 || c == '\n' || c == '\r' || c == '\t';
    }
    if (!ole && !printable)
        return 0;
    d = fv_map(rec->abs_content, &n);
    if (!d)
        return 0;
    if (ole) {
        outlook_msg(scan, rec, d, n);
    } else if (n > 5 && memcmp(d, "From ", 5) == 0) {
        const char *line = memchr(d, '\n', n);
        if (line && looks_like_headers(line + 1, n - (size_t)(line + 1 - (const char *)d)))
            mbox(scan, rec, (const char *)d, n);
    } else if (looks_like_headers((const char *)d, n)) {
        emit_message(scan, rec, (const char *)d, n, 0, "message file");
    }
    fv_unmap(d, n);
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
        .name = "email-message",
        .main_category = "Communication",
        .sub_category = "E-mail",
        .artefact_type = "email-message",
        .description = "E-mail message from a message file (EML), a mailbox file (mbox, one hit per message) "
                       "or an Outlook message file (MSG): sender, recipients, subject, date, body text and "
                       "the list of attachments.",
        .version = "1",
        .run = run,
        .view = "email",
    };
    return fv_module_main(argc, argv, &mod);
}
