#include "regf.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Windows 8 and later keep install and connect times as properties of the device. */
static int property_time(const fv_hive *h, uint32_t instance, const char *id, long long *out)
{
    char path[160];
    uint32_t key;

    snprintf(path, sizeof path, "Properties\\{83da6326-97a6-4088-9440-9bdc5e4d9ea4}\\%s", id);
    key = fv_hive_find(h, instance, path);
    return key && fv_reg_filetime(h, key, "", out);
}

static int bus(const fv_module *mod, const fv_record *rec, const fv_hive *h, uint32_t set, const char *bus_name)
{
    char path[64];
    uint32_t root;
    size_t device_count = 0;
    uint32_t *devices;
    size_t i;
    int hits = 0;

    snprintf(path, sizeof path, "Enum\\%s", bus_name);
    root = fv_hive_find(h, set, path);
    if (!root)
        return 0;
    devices = fv_hive_subkeys(h, root, &device_count);
    for (i = 0; i < device_count; i++) {
        char *device = fv_hive_key_name(h, devices[i]);
        size_t instance_count = 0;
        uint32_t *instances = fv_hive_subkeys(h, devices[i], &instance_count);
        size_t k;

        for (k = 0; k < instance_count; k++) {
            fv_attrs *attrs = fv_attrs_new();
            fv_buf text;
            char *serial = fv_hive_key_name(h, instances[k]);
            char *friendly = fv_hive_text(h, instances[k], "FriendlyName");
            long long when = 0;
            long long t;
            int has_when = 0;

            if (!attrs) {
                free(serial);
                free(friendly);
                continue;
            }
            fv_buf_init(&text);
            fv_note(attrs, &text, "bus", bus_name);
            fv_note(attrs, &text, "device", device);
            fv_note(attrs, &text, "serial", serial);
            fv_note(attrs, &text, "friendly_name", friendly);
            fv_reg_note(h, instances[k], "DeviceDesc", attrs, &text, "description");
            fv_reg_note(h, instances[k], "Mfg", attrs, &text, "manufacturer");
            fv_reg_note(h, instances[k], "Service", attrs, &text, "driver");
            fv_reg_note(h, instances[k], "ContainerID", attrs, &text, "container_id");
            fv_reg_note(h, instances[k], "ParentIdPrefix", attrs, &text, "parent_id_prefix");
            fv_reg_note(h, instances[k], "LocationInformation", attrs, &text, "location");
            if (property_time(h, instances[k], "0064", &t))
                fv_note_time(attrs, &text, "first_installed", t);
            if (property_time(h, instances[k], "0066", &t)) {
                fv_note_time(attrs, &text, "last_connected", t);
                when = t;
                has_when = 1;
                fv_attrs_str(attrs, "event", "device last connected");
            }
            if (property_time(h, instances[k], "0067", &t))
                fv_note_time(attrs, &text, "last_removed", t);
            if (fv_hive_key_time(h, instances[k], &t)) {
                fv_note_time(attrs, &text, "key_written", t);
                if (!has_when) {
                    when = t;
                    has_when = 1;
                    fv_attrs_str(attrs, "event", "device key written");
                }
            }
            fv_emit_entry(mod, rec, attrs, &text, friendly ? friendly : device, has_when ? &when : NULL);
            hits++;
            free(serial);
            free(friendly);
            fv_buf_free(&text);
            fv_attrs_free(attrs);
        }
        free(instances);
        free(device);
    }
    free(devices);
    return hits;
}

static int decode(const fv_module *mod, const fv_record *rec, const fv_hive *h)
{
    uint32_t set = fv_hive_control_set(h);

    if (!set)
        return 0;
    return bus(mod, rec, h, set, "USBSTOR") + bus(mod, rec, h, set, "USB") + bus(mod, rec, h, set, "SCSI") +
           bus(mod, rec, h, set, "SWD\\WPDBUSENUM");
}

int main(int argc, char **argv)
{
    fv_module mod = {
        .name = "registry-usb-device",
        .main_category = "Operating System",
        .sub_category = "Attached Devices",
        .artefact_type = "registry-usb-device",
        .description = "Storage or USB device that was attached to the computer, from the SYSTEM hive: model, "
                       "serial number and the times it was installed, connected and removed.",
        .version = "1",
    };
    return fv_hive_module_main(argc, argv, &mod, decode);
}
