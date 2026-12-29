#ifndef FV_EVTX_H
#define FV_EVTX_H

#include <stddef.h>
#include <stdint.h>

/*
 * Reader for Windows XML event logs (.evtx). Each record is stored as binary
 * XML with templates shared inside a 64 KiB chunk. The reader turns a record
 * back into XML text, which the callers then search for the fields they show.
 */
typedef struct fv_evtx_record {
    uint64_t id;
    long long written; /* unix seconds from the record header */
    int has_written;
    const char *xml;
} fv_evtx_record;

/* Return non-zero from the callback to stop. */
typedef int (*fv_evtx_cb)(const fv_evtx_record *record, void *user);

int fv_evtx_is(const unsigned char *data, size_t len);
/* Calls cb for every record that decodes. Returns how many it called for. */
long fv_evtx_each(const unsigned char *data, size_t len, fv_evtx_cb cb, void *user);

/* Text of the first <element ...>text</element>, and of one attribute of the first <element>. Caller frees. */
char *fv_xml_text(const char *xml, const char *element);
char *fv_xml_attr(const char *xml, const char *element, const char *attribute);
/* Undo the five XML entities in place. */
void fv_xml_unescape(char *text);

/* What a well-known event id of a provider means, or NULL. */
const char *fv_evtx_meaning(const char *provider, long event_id);

#endif
