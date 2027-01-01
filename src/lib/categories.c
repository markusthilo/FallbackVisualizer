#include "categories.h"

#include <string.h>

struct map {
    const char *type;
    const char *main_category;
    const char *sub_category;
};

/* Names follow IPED CategoriesConfig.json. File-system bookkeeping stays under File System. */
static const struct map MAP[] = {
    {"jpeg-image", "Multimedia", "Images"},
    {"png-image", "Multimedia", "Images"},
    {"gif-image", "Multimedia", "Images"},
    {"webp-image", "Multimedia", "Images"},
    {"bmp-image", "Multimedia", "Images"},
    {"exif", "Multimedia", "Images"},
    {"thumbnail-cache", "Multimedia", "Images"},
    {"image-hash", "Multimedia", "Images"},
    {"gps-location", "Multimedia", "Images"},
    {"video-file", "Multimedia", "Videos"},
    {"video-thumb", "Multimedia", "Video Thumbnails"},
    {"mpeg-audio", "Multimedia", "Audios"},
    {"pdf-document", "Documents", "PDF Documents"},
    {"office-document", "Documents", "Text Documents"},
    {"html-document", "Documents", "HTML Documents"},
    {"text-file", "Plain Texts", "Other Texts"},
    {"strings-file", "Plain Texts", "Other Texts"},
    {"language-file", "Plain Texts", "Other Texts"},
    {"ocr-text", "Plain Texts", "Other Texts"},
    {"email-message", "Emails and Mailboxes", "Emails"},
    {"pst-mailbox", "Emails and Mailboxes", "Mailboxes"},
    {"whatsapp-message", "Instant Messages Artifacts", "Instant Messages"},
    {"telegram-message", "Instant Messages Artifacts", "Instant Messages"},
    {"skype-message", "Instant Messages Artifacts", "Instant Messages"},
    {"skype-transfer", "Instant Messages Artifacts", "Message Attachments"},
    {"android-sms", "SMS Messages", "SMS Messages"},
    {"ios-sms", "SMS Messages", "SMS Messages"},
    {"android-call", "Calls", "Phone Calls"},
    {"ios-call", "Calls", "Phone Calls"},
    {"skype-call", "Calls", "Other Calls"},
    {"android-contact", "Contacts", "Contacts"},
    {"vcard-contact", "Contacts", "Contacts"},
    {"chromium-history", "Browser Artifacts", "Internet History"},
    {"chromium-download", "Browser Artifacts", "Internet History"},
    {"chromium-search", "Browser Artifacts", "Internet History"},
    {"firefox-history", "Browser Artifacts", "Internet History"},
    {"firefox-download", "Browser Artifacts", "Internet History"},
    {"safari-history", "Browser Artifacts", "Internet History"},
    {"chromium-bookmark", "Browser Artifacts", "Web Bookmarks"},
    {"firefox-bookmark", "Browser Artifacts", "Web Bookmarks"},
    {"browser-cookie", "Cookies", "Cookies"},
    {"chromium-login", "Passwords", "Passwords"},
    {"chromium-autofill", "Autofill", "Autofill"},
    {"firefox-form", "Autofill", "Autofill"},
    {"zip-archive", "Compressed Archives", "Compressed Archives"},
    {"sqlite-database", "Databases", "Databases"},
    {"windows-shortcut", "Links", "Link files"},
    {"jump-list", "Windows Artifacts", "Automatic Destinations"},
    {"prefetch", "Windows Artifacts", "Prefetch and Superfetch"},
    {"recycle-bin", "Windows Artifacts", "User Activities"},
    {"windows-activity", "Windows Artifacts", "User Activities"},
    {"registry-hive", "Windows Artifacts", "Windows Registry"},
    {"registry-os-info", "Windows Artifacts", "Windows Registry"},
    {"registry-user-account", "Windows Artifacts", "Windows Registry"},
    {"registry-usb-device", "Windows Artifacts", "Windows Registry"},
    {"registry-autorun", "Windows Artifacts", "Windows Registry"},
    {"registry-service", "Windows Artifacts", "Windows Registry"},
    {"registry-installed-program", "Windows Artifacts", "Windows Registry"},
    {"registry-network", "Windows Artifacts", "Windows Registry"},
    {"registry-userassist", "Windows Artifacts", "Windows Registry"},
    {"registry-recent-document", "Windows Artifacts", "Windows Registry"},
    {"registry-typed-entry", "Windows Artifacts", "Windows Registry"},
    {"registry-mounted-device", "Windows Artifacts", "Windows Registry"},
    {"registry-program-run", "Windows Artifacts", "Windows Registry"},
    {"registry-shellbag", "Windows Artifacts", "Windows Registry"},
    {"registry-shimcache", "Windows Artifacts", "Windows Registry"},
    {"event-log", "Windows Artifacts", "Event Files"},
    {"event-record", "Windows Artifacts", "Event Records"},
    {"usn-journal", "USN Journal", "USN Journal"},
    {"plist-file", "Apple Artifacts", "Apple Configuration Files"},
    {"torrent-file", "Peer-to-peer", "Torrent"},
    {"emule-known", "Peer-to-peer", "E-Mule"},
    {"ares-share", "Peer-to-peer", "Ares Galaxy"},
    {"executable-file", "Programs and Libraries", "Programs and Libraries"},
    {"ntfs-system-file", "Windows Artifacts", "Windows Registry"},
    {"ufdr-chat", "Chats", "Others Chats"},
    {"ufdr-instant-message", "Instant Messages Artifacts", "Instant Messages"},
    {"ufdr-sms", "SMS Messages", "SMS Messages"},
    {"ufdr-mms", "MMS Messages", "MMS Messages"},
    {"ufdr-call", "Calls", "Phone Calls"},
    {"ufdr-contact", "Contacts", "Contacts"},
    {"ufdr-email", "Emails and Mailboxes", "Emails"},
    {"ufdr-location", "Locations", "Locations"},
    {"ufdr-journey", "Journeys", "Journeys"},
    {"ufdr-cookie", "Cookies", "Cookies"},
    {"ufdr-password", "Passwords", "Passwords"},
    {"ufdr-user-account", "User Accounts", "User Accounts"},
    {"ufdr-installed-app", "Programs and Libraries", "Android Applications"},
    {"ufdr-wireless", "Wireless Networks", "Wireless Networks"},
    {"ufdr-calendar", "Calendar", "Calendar"},
    {"ufdr-search", "Searches", "Searches"},
    {"ufdr-notification", "Notifications", "Notifications"},
    {"ufdr-device-info", "Device Information", "Device Information"},
    {"ufdr-note", "Notes", "Notes"},
    {"ufdr-visited-page", "Browser Artifacts", "Internet History Entries"},
    {"ufdr-bookmark", "Browser Artifacts", "Web Bookmarks"},
    {"ufdr-log", "Logs", "Logs"},
    {"ufdr-bluetooth", "Bluetooth Devices", "Bluetooth Devices"},
    {"ufdr-cell-tower", "Cell Towers", "Cell Towers"},
    {"ufdr-app-usage", "Applications Usage", "Applications Usage"},
    {"ufdr-social", "Social Media Activities", "Social Media Activities"},
    {"ufdr-file-upload", "File Uploads", "File Uploads"},
    {"ufdr-file-download", "File Downloads", "File Downloads"},
    {"ufdr-device-event", "Device Events", "Device Events"},
    {"ufdr-device-connectivity", "Device Connectivity", "Device Connectivity"},
    {NULL, NULL, NULL},
};

void fv_iped_categories(const char *artefact_type, const char *fallback_main, const char *fallback_sub,
                        const char **main_category, const char **sub_category)
{
    size_t i;

    *main_category = fallback_main;
    *sub_category = fallback_sub;
    if (!artefact_type)
        return;
    for (i = 0; MAP[i].type; i++) {
        if (strcmp(MAP[i].type, artefact_type) == 0) {
            *main_category = MAP[i].main_category;
            *sub_category = MAP[i].sub_category;
            return;
        }
    }
}
