#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include "fv.h"
#include "util.h"

#include <ctype.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>

struct kind {
    const char *binary;
    const char *model;
    const char *main_category;
    const char *sub_category;
    const char *artefact_type;
    const char *description;
    const char *view;
};

static const struct kind KINDS[] = {
    {"ufdr-chat", "Chat", "Chats", "Others Chats", "ufdr-chat", "Chat decoded from a Cellebrite UFDR report.", "chat"},
    {"ufdr-instant-message", "InstantMessage", "Instant Messages Artifacts", "Instant Messages", "ufdr-instant-message",
     "Instant message decoded from a Cellebrite UFDR report.", "chat"},
    {"ufdr-sms", "SMS", "SMS Messages", "SMS Messages", "ufdr-sms", "SMS decoded from a Cellebrite UFDR report.", "chat"},
    {"ufdr-mms", "MMS", "MMS Messages", "MMS Messages", "ufdr-mms", "MMS decoded from a Cellebrite UFDR report.", "chat"},
    {"ufdr-call", "Call", "Calls", "Phone Calls", "ufdr-call", "Call decoded from a Cellebrite UFDR report.", "record"},
    {"ufdr-contact", "Contact", "Contacts", "Contacts", "ufdr-contact", "Contact decoded from a Cellebrite UFDR report.",
     "record"},
    {"ufdr-email", "Email", "Emails and Mailboxes", "Emails", "ufdr-email", "Email decoded from a Cellebrite UFDR report.",
     "email"},
    {"ufdr-location", "Location", "Locations", "Locations", "ufdr-location",
     "Location decoded from a Cellebrite UFDR report.", "record"},
    {"ufdr-journey", "Journey", "Journeys", "Journeys", "ufdr-journey", "Journey decoded from a Cellebrite UFDR report.",
     "record"},
    {"ufdr-cookie", "Cookie", "Cookies", "Cookies", "ufdr-cookie", "Cookie decoded from a Cellebrite UFDR report.",
     "record"},
    {"ufdr-password", "Password", "Passwords", "Passwords", "ufdr-password",
     "Password decoded from a Cellebrite UFDR report.", "record"},
    {"ufdr-user-account", "UserAccount", "User Accounts", "User Accounts", "ufdr-user-account",
     "User account decoded from a Cellebrite UFDR report.", "record"},
    {"ufdr-installed-app", "InstalledApplication", "Programs and Libraries", "Android Applications", "ufdr-installed-app",
     "Installed application decoded from a Cellebrite UFDR report.", "record"},
    {"ufdr-wireless", "WirelessNetwork", "Wireless Networks", "Wireless Networks", "ufdr-wireless",
     "Wireless network decoded from a Cellebrite UFDR report.", "record"},
    {"ufdr-calendar", "CalendarEntry", "Calendar", "Calendar", "ufdr-calendar",
     "Calendar entry decoded from a Cellebrite UFDR report.", "record"},
    {"ufdr-search", "SearchedItem", "Searches", "Searches", "ufdr-search", "Search decoded from a Cellebrite UFDR report.",
     "record"},
    {"ufdr-notification", "Notification", "Notifications", "Notifications", "ufdr-notification",
     "Notification decoded from a Cellebrite UFDR report.", "record"},
    {"ufdr-device-info", "DeviceInfoEntry", "Device Information", "Device Information", "ufdr-device-info",
     "Device information decoded from a Cellebrite UFDR report.", "record"},
    {"ufdr-note", "Note", "Notes", "Notes", "ufdr-note", "Note decoded from a Cellebrite UFDR report.", "text"},
    {"ufdr-visited-page", "VisitedPage", "Browser Artifacts", "Internet History Entries", "ufdr-visited-page",
     "Visited page decoded from a Cellebrite UFDR report.", "record"},
    {"ufdr-bookmark", "WebBookmark", "Browser Artifacts", "Web Bookmarks", "ufdr-bookmark",
     "Bookmark decoded from a Cellebrite UFDR report.", "record"},
    {"ufdr-log", "LogEntry", "Logs", "Logs", "ufdr-log", "Log entry decoded from a Cellebrite UFDR report.", "record"},
    {"ufdr-bluetooth", "BluetoothDevice", "Bluetooth Devices", "Bluetooth Devices", "ufdr-bluetooth",
     "Bluetooth device decoded from a Cellebrite UFDR report.", "record"},
    {"ufdr-cell-tower", "CellTower", "Cell Towers", "Cell Towers", "ufdr-cell-tower",
     "Cell tower decoded from a Cellebrite UFDR report.", "record"},
    {"ufdr-app-usage", "ApplicationUsage", "Applications Usage", "Applications Usage", "ufdr-app-usage",
     "Application usage decoded from a Cellebrite UFDR report.", "record"},
    {"ufdr-social", "SocialMediaActivity", "Social Media Activities", "Social Media Activities", "ufdr-social",
     "Social media activity decoded from a Cellebrite UFDR report.", "record"},
    {"ufdr-file-upload", "FileUpload", "File Uploads", "File Uploads", "ufdr-file-upload",
     "File upload decoded from a Cellebrite UFDR report.", "record"},
    {"ufdr-file-download", "FileDownload", "File Downloads", "File Downloads", "ufdr-file-download",
     "File download decoded from a Cellebrite UFDR report.", "record"},
    {"ufdr-device-event", "DeviceEvent", "Device Events", "Device Events", "ufdr-device-event",
     "Device event decoded from a Cellebrite UFDR report.", "record"},
    {"ufdr-device-connectivity", "DeviceConnectivity", "Device Connectivity", "Device Connectivity",
     "ufdr-device-connectivity", "Device connectivity decoded from a Cellebrite UFDR report.", "record"},
    {NULL, NULL, NULL, NULL, NULL, NULL, NULL},
};

static const struct kind *g_kind;

static const char *local_name(const char *name)
{
    const char *colon = strrchr(name, ':');
    return colon ? colon + 1 : name;
}

static int attr_value(const char *tag, const char *key, char *out, size_t n)
{
    size_t klen = strlen(key);
    const char *p = tag;

    out[0] = '\0';
    while (*p) {
        while (*p && isspace((unsigned char)*p))
            p++;
        if (strncmp(p, key, klen) == 0 && (p[klen] == '=' || isspace((unsigned char)p[klen]))) {
            p += klen;
            while (*p && isspace((unsigned char)*p))
                p++;
            if (*p != '=')
                continue;
            p++;
            while (*p && isspace((unsigned char)*p))
                p++;
            if (*p == '"' || *p == '\'') {
                char q = *p++;
                size_t i = 0;
                while (*p && *p != q && i + 1 < n)
                    out[i++] = *p++;
                out[i] = '\0';
                return 1;
            }
        }
        while (*p && !isspace((unsigned char)*p))
            p++;
    }
    return 0;
}

static void xml_unescape(const char *in, size_t n, fv_buf *out)
{
    size_t i = 0;
    while (i < n) {
        if (in[i] == '&') {
            if (i + 4 <= n && strncmp(in + i, "&lt;", 4) == 0) {
                fv_buf_putc(out, '<');
                i += 4;
                continue;
            }
            if (i + 4 <= n && strncmp(in + i, "&gt;", 4) == 0) {
                fv_buf_putc(out, '>');
                i += 4;
                continue;
            }
            if (i + 5 <= n && strncmp(in + i, "&amp;", 5) == 0) {
                fv_buf_putc(out, '&');
                i += 5;
                continue;
            }
            if (i + 6 <= n && strncmp(in + i, "&quot;", 6) == 0) {
                fv_buf_putc(out, '"');
                i += 6;
                continue;
            }
        }
        fv_buf_putc(out, in[i++]);
    }
}

static void key_name(const char *in, char *out, size_t n)
{
    size_t i = 0;
    size_t o = 0;
    if (!in)
        in = "";
    while (in[i] && o + 1 < n) {
        unsigned char c = (unsigned char)in[i++];
        if (c == ' ' || c == '-')
            out[o++] = '_';
        else
            out[o++] = (char)tolower(c);
    }
    out[o] = '\0';
}

struct field {
    char key[64];
    char *value;
};

struct model {
    char type[64];
    struct field *fields;
    size_t n;
    size_t cap;
};

static void model_free(struct model *m)
{
    size_t i;
    for (i = 0; i < m->n; i++)
        free(m->fields[i].value);
    free(m->fields);
    memset(m, 0, sizeof *m);
}

static int model_add(struct model *m, const char *key, const char *value)
{
    char norm[64];
    if (!value || !value[0])
        return 0;
    key_name(key, norm, sizeof norm);
    if (m->n == m->cap) {
        size_t cap = m->cap ? m->cap * 2 : 8;
        struct field *nv = realloc(m->fields, cap * sizeof *nv);
        if (!nv)
            return -1;
        m->fields = nv;
        m->cap = cap;
    }
    snprintf(m->fields[m->n].key, sizeof m->fields[m->n].key, "%s", norm);
    m->fields[m->n].value = fv_strdup(value);
    if (!m->fields[m->n].value)
        return -1;
    m->n++;
    return 0;
}

static const char *model_get(const struct model *m, const char *key)
{
    size_t i;
    for (i = 0; i < m->n; i++) {
        if (strcmp(m->fields[i].key, key) == 0)
            return m->fields[i].value;
    }
    return NULL;
}

static void chat_sub(const char *source, char *out, size_t n)
{
    if (!source) {
        snprintf(out, n, "Others Chats");
        return;
    }
    if (fv_ifind(source, "whatsapp"))
        snprintf(out, n, "WhatsApp");
    else if (fv_ifind(source, "telegram"))
        snprintf(out, n, "Telegram");
    else if (fv_ifind(source, "skype"))
        snprintf(out, n, "Skype");
    else if (fv_ifind(source, "signal"))
        snprintf(out, n, "Signal");
    else if (fv_ifind(source, "facebook") || fv_ifind(source, "messenger"))
        snprintf(out, n, "Facebook");
    else if (fv_ifind(source, "instagram"))
        snprintf(out, n, "Instagram");
    else if (fv_ifind(source, "viber"))
        snprintf(out, n, "Viber");
    else if (fv_ifind(source, "discord"))
        snprintf(out, n, "Discord");
    else if (fv_ifind(source, "snapchat"))
        snprintf(out, n, "Snapchat");
    else if (fv_ifind(source, "tiktok"))
        snprintf(out, n, "TikTok");
    else if (fv_ifind(source, "threema"))
        snprintf(out, n, "Threema");
    else
        snprintf(out, n, "Others Chats");
}

static int emit_model(const fv_module *mod, const fv_record *rec, struct model *m)
{
    fv_attrs *attrs;
    fv_buf text;
    fv_hit hit;
    const char *body;
    const char *name;
    const char *stamp;
    long long when = 0;
    char sub[64];
    size_t i;

    attrs = fv_attrs_new();
    if (!attrs)
        return -1;
    fv_buf_init(&text);
    fv_enrich_metadata(rec, attrs);
    fv_note(attrs, &text, "model", m->type);
    for (i = 0; i < m->n; i++)
        fv_note(attrs, &text, m->fields[i].key, m->fields[i].value);
    body = model_get(m, "body");
    if (!body)
        body = model_get(m, "text");
    if (!body)
        body = model_get(m, "name");
    name = body && body[0] ? body : m->type;
    stamp = model_get(m, "timestamp");
    if (!stamp)
        stamp = model_get(m, "time");
    if (!stamp)
        stamp = model_get(m, "starttime");
    memset(&hit, 0, sizeof hit);
    hit.entry = 1;
    hit.name = name;
    hit.text = text.d ? text.d : "";
    hit.view = g_kind->view;
    if (stamp && fv_iso_unix(stamp, &when)) {
        hit.time = when;
        hit.has_time = 1;
    }
    if (strcmp(g_kind->model, "Chat") == 0) {
        chat_sub(model_get(m, "source"), sub, sizeof sub);
        hit.main_category = "Chats";
        hit.sub_category = sub;
    }
    fv_emit_hit(mod, rec, attrs, &hit);
    fv_attrs_free(attrs);
    fv_buf_free(&text);
    return 0;
}

/* Collect one model and any nested models. Nested InstantMessage models are emitted by their own module. */
static void party_label(const char *xml, size_t n, size_t i, char *out, size_t outlen)
{
    char ident[256] = "";
    char pname[256] = "";
    int depth = 1;

    out[0] = '\0';
    while (i < n && xml[i] != '>')
        i++;
    if (i < n)
        i++;
    while (i < n && depth > 0) {
        if (xml[i] != '<') {
            i++;
            continue;
        }
        if (i + 1 < n && xml[i + 1] == '/') {
            size_t e = i + 2;
            char close[64];
            size_t c = 0;
            while (e < n && xml[e] != '>' && c + 1 < sizeof close)
                close[c++] = xml[e++];
            close[c] = '\0';
            if (strcmp(local_name(close), "model") == 0)
                depth--;
            i = e < n ? e + 1 : n;
            continue;
        }
        {
            size_t s = i + 1;
            size_t e = s;
            char tag[256];
            char name[64];
            size_t tlen;
            int self = 0;
            while (e < n && xml[e] != '>')
                e++;
            if (e >= n)
                break;
            tlen = e - s;
            if (tlen >= sizeof tag)
                tlen = sizeof tag - 1;
            memcpy(tag, xml + s, tlen);
            tag[tlen] = '\0';
            if (tlen && tag[tlen - 1] == '/') {
                self = 1;
                tag[tlen - 1] = '\0';
            }
            {
                size_t k = 0;
                while (tag[k] && !isspace((unsigned char)tag[k]) && k + 1 < sizeof name) {
                    name[k] = tag[k];
                    k++;
                }
                name[k] = '\0';
            }
            if (!self && (strcmp(local_name(name), "field") == 0 || strcmp(local_name(name), "item") == 0)) {
                char field[64];
                fv_buf val;
                size_t t = e + 1;
                attr_value(tag, "name", field, sizeof field);
                fv_buf_init(&val);
                while (t < n && xml[t] != '<')
                    t++;
                xml_unescape(xml + e + 1, t - (e + 1), &val);
                if (fv_ieq(field, "Name") || fv_ieq(field, "Display Name"))
                    snprintf(pname, sizeof pname, "%s", val.d ? val.d : "");
                else if (fv_ieq(field, "Identifier") || fv_ieq(field, "Phone"))
                    snprintf(ident, sizeof ident, "%s", val.d ? val.d : "");
                fv_buf_free(&val);
            }
            if (!self && strcmp(local_name(name), "model") == 0)
                depth++;
            i = e + 1;
        }
    }
    if (pname[0] && ident[0])
        snprintf(out, outlen, "%s <%s>", pname, ident);
    else if (pname[0])
        snprintf(out, outlen, "%s", pname);
    else
        snprintf(out, outlen, "%s", ident);
}

static size_t parse_model(const char *xml, size_t n, size_t i, const fv_module *mod, const fv_record *rec, int *count,
                          int emit_here)
{
    struct model m;
    char tag[512];
    char name[64];
    char pending_party[64];
    int depth = 1;

    pending_party[0] = '\0';

    memset(&m, 0, sizeof m);
    while (i < n && xml[i] != '>')
        i++;
    if (i < n)
        i++;
    while (i < n && depth > 0) {
        if (xml[i] != '<') {
            i++;
            continue;
        }
        if (i + 1 < n && xml[i + 1] == '/') {
            size_t e = i + 2;
            size_t c = 0;
            char close[64];
            while (e < n && xml[e] != '>' && c + 1 < sizeof close)
                close[c++] = xml[e++];
            close[c] = '\0';
            if (strcmp(local_name(close), "model") == 0)
                depth--;
            i = e < n ? e + 1 : n;
            continue;
        }
        {
            size_t s = i + 1;
            size_t e = s;
            size_t tlen;
            int self = 0;
            while (e < n && xml[e] != '>')
                e++;
            if (e >= n)
                break;
            tlen = e - s;
            if (tlen >= sizeof tag)
                tlen = sizeof tag - 1;
            memcpy(tag, xml + s, tlen);
            tag[tlen] = '\0';
            if (tlen && tag[tlen - 1] == '/') {
                self = 1;
                tag[tlen - 1] = '\0';
            }
            {
                size_t k = 0;
                while (tag[k] && !isspace((unsigned char)tag[k]) && k + 1 < sizeof name) {
                    name[k] = tag[k];
                    k++;
                }
                name[k] = '\0';
            }
            if (strcmp(local_name(name), "model") == 0) {
                char type[64];
                attr_value(tag, "type", type, sizeof type);
                if (strcmp(type, "Party") == 0 && !self) {
                    char label[320];
                    party_label(xml, n, i, label, sizeof label);
                    if (emit_here && pending_party[0] && label[0])
                        model_add(&m, pending_party, label);
                    pending_party[0] = '\0';
                    i = parse_model(xml, n, i, mod, rec, count, 0);
                    continue;
                }
                if (!self && g_kind && strcmp(type, g_kind->model) == 0) {
                    i = parse_model(xml, n, i, mod, rec, count, 1);
                    continue;
                }
                if (!self) {
                    i = parse_model(xml, n, i, mod, rec, count, 0);
                    continue;
                }
            }
            if (!self && (strcmp(local_name(name), "field") == 0 || strcmp(local_name(name), "item") == 0)) {
                char field[128];
                fv_buf val;
                size_t t = e + 1;
                attr_value(tag, "name", field, sizeof field);
                fv_buf_init(&val);
                while (t < n && xml[t] != '<')
                    t++;
                xml_unescape(xml + e + 1, t - (e + 1), &val);
                if (emit_here)
                    model_add(&m, field[0] ? field : "value", val.d ? val.d : "");
                fv_buf_free(&val);
            }
            if (!self && strcmp(local_name(name), "modelField") == 0) {
                char field[128];
                attr_value(tag, "name", field, sizeof field);
                snprintf(pending_party, sizeof pending_party, "%s", field);
            }
            i = e + 1;
        }
    }
    if (emit_here && g_kind) {
        snprintf(m.type, sizeof m.type, "%s", g_kind->model);
        if (emit_model(mod, rec, &m) == 0)
            (*count)++;
    }
    model_free(&m);
    return i;
}

static int parse_report(const char *xml, size_t n, const fv_module *mod, const fv_record *rec)
{
    size_t i = 0;
    int count = 0;

    while (i < n) {
        if (xml[i] != '<' || (i + 1 < n && (xml[i + 1] == '/' || xml[i + 1] == '!' || xml[i + 1] == '?'))) {
            i++;
            continue;
        }
        {
            size_t s = i + 1;
            size_t e = s;
            char tag[512];
            char name[64];
            char type[64];
            size_t tlen;
            int self = 0;
            while (e < n && xml[e] != '>')
                e++;
            if (e >= n)
                break;
            tlen = e - s;
            if (tlen >= sizeof tag)
                tlen = sizeof tag - 1;
            memcpy(tag, xml + s, tlen);
            tag[tlen] = '\0';
            if (tlen && tag[tlen - 1] == '/') {
                self = 1;
                tag[tlen - 1] = '\0';
            }
            {
                size_t k = 0;
                while (tag[k] && !isspace((unsigned char)tag[k]) && k + 1 < sizeof name) {
                    name[k] = tag[k];
                    k++;
                }
                name[k] = '\0';
            }
            if (!self && strcmp(local_name(name), "model") == 0) {
                attr_value(tag, "type", type, sizeof type);
                if (g_kind && strcmp(type, g_kind->model) == 0) {
                    i = parse_model(xml, n, i, mod, rec, &count, 1);
                    continue;
                }
            }
            i = e + 1;
        }
    }
    return count;
}

struct find_report {
    const fv_module *mod;
    int count;
};

static int on_record(const fv_record *rec, void *user)
{
    struct find_report *find = user;
    unsigned char *xml;
    size_t n = 0;

    if (!rec->name || strcmp(rec->name, "report.xml") != 0 || !rec->abs_content)
        return 0;
    xml = fv_slurp(rec->abs_content, 512ull * 1024ull * 1024ull, &n);
    if (!xml)
        return 0;
    find->count += parse_report((const char *)xml, n, find->mod, rec);
    free(xml);
    return 0;
}

static int run(const char *export_root, const fv_module *mod)
{
    struct find_report find;
    memset(&find, 0, sizeof find);
    find.mod = mod;
    if (fv_walk(export_root, on_record, &find) != 0) {
        fprintf(stderr, "%s: %s\n", mod->artefact_type, fv_walk_error());
        return -1;
    }
    return find.count;
}

static const struct kind *kind_from_argv(const char *argv0)
{
    const char *base = argv0 ? strrchr(argv0, '/') : NULL;
    size_t i;
    base = base ? base + 1 : (argv0 ? argv0 : "");
    if (strncmp(base, "fv-mod-", 7) == 0)
        base += 7;
    for (i = 0; KINDS[i].binary; i++) {
        if (strcmp(KINDS[i].binary, base) == 0)
            return &KINDS[i];
    }
    return &KINDS[0];
}

int main(int argc, char **argv)
{
    fv_module mod;
    g_kind = kind_from_argv(argc > 0 ? argv[0] : "");
    memset(&mod, 0, sizeof mod);
    mod.name = g_kind->artefact_type;
    mod.main_category = g_kind->main_category;
    mod.sub_category = g_kind->sub_category;
    mod.artefact_type = g_kind->artefact_type;
    mod.description = g_kind->description;
    mod.version = "1";
    mod.run = run;
    mod.view = g_kind->view;
    return fv_module_main(argc, argv, &mod);
}
