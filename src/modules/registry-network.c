#include "regf.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* A SYSTEMTIME: eight 16-bit fields of local time. The zone is not stored, so it is reported as written. */
static int systemtime_text(const fv_hive *h, uint32_t key, const char *name, char *out, size_t outlen)
{
    fv_reg_value v;
    int ok = 0;

    if (fv_hive_value(h, key, name, &v) != 0)
        return 0;
    if (v.len >= 16 && fv_le16(v.data) >= 1980 && fv_le16(v.data) < 2200) {
        snprintf(out, outlen, "%04u-%02u-%02u %02u:%02u:%02u local time", fv_le16(v.data), fv_le16(v.data + 2),
                 fv_le16(v.data + 6), fv_le16(v.data + 8), fv_le16(v.data + 10), fv_le16(v.data + 12));
        ok = 1;
    }
    fv_reg_value_free(&v);
    return ok;
}

static const char *category_name(uint64_t c)
{
    return c == 0 ? "public" : c == 1 ? "private" : c == 2 ? "domain" : "unknown";
}

static const char *medium_name(uint64_t t)
{
    switch (t) {
    case 6:
        return "wired";
    case 23:
        return "VPN";
    case 71:
        return "wireless";
    case 243:
        return "mobile broadband";
    default:
        return "other";
    }
}

/* The gateway address and first network name are kept apart from the profile, joined by the profile GUID. */
static void signature(const fv_hive *h, uint32_t list, const char *guid, fv_attrs *attrs, fv_buf *text)
{
    static const char *const kinds[] = {"Signatures\\Unmanaged", "Signatures\\Managed"};
    size_t k;

    for (k = 0; k < 2; k++) {
        uint32_t root = fv_hive_find(h, list, kinds[k]);
        size_t count = 0;
        uint32_t *keys = root ? fv_hive_subkeys(h, root, &count) : NULL;
        size_t i;

        for (i = 0; i < count; i++) {
            char *profile = fv_hive_text(h, keys[i], "ProfileGuid");
            if (profile && fv_ieq(profile, guid)) {
                fv_reg_value mac;
                fv_reg_note(h, keys[i], "FirstNetwork", attrs, text, "first_network");
                fv_reg_note(h, keys[i], "DnsSuffix", attrs, text, "dns_suffix");
                fv_reg_note(h, keys[i], "Description", attrs, text, "signature_description");
                if (fv_hive_value(h, keys[i], "DefaultGatewayMac", &mac) == 0) {
                    if (mac.len >= 6) {
                        char addr[24];
                        snprintf(addr, sizeof addr, "%02x:%02x:%02x:%02x:%02x:%02x", mac.data[0], mac.data[1],
                                 mac.data[2], mac.data[3], mac.data[4], mac.data[5]);
                        fv_note(attrs, text, "gateway_mac", addr);
                    }
                    fv_reg_value_free(&mac);
                }
                fv_attrs_bool(attrs, "managed", k == 1);
            }
            free(profile);
        }
        free(keys);
    }
}

static int profiles(const fv_module *mod, const fv_record *rec, const fv_hive *h)
{
    uint32_t list = fv_hive_find(h, fv_hive_root(h), "Microsoft\\Windows NT\\CurrentVersion\\NetworkList");
    uint32_t root = fv_hive_find(h, list, "Profiles");
    size_t count = 0;
    uint32_t *keys;
    size_t i;
    int hits = 0;

    if (!root)
        return 0;
    keys = fv_hive_subkeys(h, root, &count);
    for (i = 0; i < count; i++) {
        fv_attrs *attrs = fv_attrs_new();
        fv_buf text;
        char *guid = fv_hive_key_name(h, keys[i]);
        char *name = fv_hive_text(h, keys[i], "ProfileName");
        char when_text[64];
        uint64_t n = 0;
        long long when;
        int has_when;

        if (!attrs) {
            free(guid);
            free(name);
            continue;
        }
        fv_buf_init(&text);
        fv_note(attrs, &text, "kind", "network profile");
        fv_note(attrs, &text, "network", name);
        fv_reg_note(h, keys[i], "Description", attrs, &text, "description");
        fv_note(attrs, &text, "profile_guid", guid);
        if (fv_hive_u64(h, keys[i], "Category", &n))
            fv_note(attrs, &text, "category", category_name(n));
        if (fv_hive_u64(h, keys[i], "NameType", &n))
            fv_note(attrs, &text, "medium", medium_name(n));
        if (systemtime_text(h, keys[i], "DateCreated", when_text, sizeof when_text))
            fv_note(attrs, &text, "first_connected", when_text);
        if (systemtime_text(h, keys[i], "DateLastConnected", when_text, sizeof when_text))
            fv_note(attrs, &text, "last_connected", when_text);
        if (guid)
            signature(h, list, guid, attrs, &text);
        has_when = fv_hive_key_time(h, keys[i], &when);
        if (has_when) {
            fv_attrs_str(attrs, "event", "network profile written");
            fv_note_time(attrs, &text, "key_written", when);
        }
        fv_emit_entry(mod, rec, attrs, &text, name ? name : guid, has_when ? &when : NULL);
        hits++;
        free(guid);
        free(name);
        fv_buf_free(&text);
        fv_attrs_free(attrs);
    }
    free(keys);
    return hits;
}

static int interfaces(const fv_module *mod, const fv_record *rec, const fv_hive *h)
{
    uint32_t set = fv_hive_control_set(h);
    uint32_t root = fv_hive_find(h, set, "Services\\Tcpip\\Parameters\\Interfaces");
    size_t count = 0;
    uint32_t *keys;
    size_t i;
    int hits = 0;

    if (!root)
        return 0;
    keys = fv_hive_subkeys(h, root, &count);
    for (i = 0; i < count; i++) {
        fv_attrs *attrs = fv_attrs_new();
        fv_buf text;
        char *guid = fv_hive_key_name(h, keys[i]);
        uint64_t lease = 0;
        long long when = 0;
        int has_when = 0;
        int found = 0;

        if (!attrs) {
            free(guid);
            continue;
        }
        fv_buf_init(&text);
        fv_note(attrs, &text, "kind", "network interface");
        fv_note(attrs, &text, "interface_guid", guid);
        found += fv_reg_note(h, keys[i], "IPAddress", attrs, &text, "ip_address");
        found += fv_reg_note(h, keys[i], "DhcpIPAddress", attrs, &text, "dhcp_ip_address");
        fv_reg_note(h, keys[i], "SubnetMask", attrs, &text, "subnet_mask");
        fv_reg_note(h, keys[i], "DhcpSubnetMask", attrs, &text, "dhcp_subnet_mask");
        fv_reg_note(h, keys[i], "DefaultGateway", attrs, &text, "gateway");
        fv_reg_note(h, keys[i], "DhcpDefaultGateway", attrs, &text, "dhcp_gateway");
        found += fv_reg_note(h, keys[i], "DhcpServer", attrs, &text, "dhcp_server");
        fv_reg_note(h, keys[i], "NameServer", attrs, &text, "name_server");
        fv_reg_note(h, keys[i], "DhcpNameServer", attrs, &text, "dhcp_name_server");
        fv_reg_note(h, keys[i], "Domain", attrs, &text, "domain");
        fv_reg_note(h, keys[i], "DhcpDomain", attrs, &text, "dhcp_domain");
        if (fv_hive_u64(h, keys[i], "LeaseObtainedTime", &lease) && lease > 0 && lease < 8000000000ull) {
            when = (long long)lease;
            has_when = 1;
            fv_attrs_str(attrs, "event", "address lease obtained");
            fv_note_time(attrs, &text, "lease_obtained", when);
        }
        if (fv_hive_u64(h, keys[i], "LeaseTerminatesTime", &lease) && lease > 0 && lease < 8000000000ull)
            fv_note_time(attrs, &text, "lease_ends", (long long)lease);
        /* Interfaces that never had an address say nothing worth a hit. */
        if (found) {
            fv_emit_entry(mod, rec, attrs, &text, guid, has_when ? &when : NULL);
            hits++;
        }
        free(guid);
        fv_buf_free(&text);
        fv_attrs_free(attrs);
    }
    free(keys);
    return hits;
}

static int decode(const fv_module *mod, const fv_record *rec, const fv_hive *h)
{
    return profiles(mod, rec, h) + interfaces(mod, rec, h);
}

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "registry-network",
        .main_category = "Operating System",
        .sub_category = "Networks",
        .artefact_type = "registry-network",
        .description = "Network the computer joined (SOFTWARE hive: name, first and last connection, gateway "
                       "address) or an interface with its addresses and DHCP lease (SYSTEM hive).",
        .version = "1",
    };
    return fv_hive_module_main(argc, argv, &mod, decode);
}
