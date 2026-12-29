#include "fv.h"

#include <ctype.h>
#include <string.h>

/*
 * What the leading bytes say a file is, and the extensions such a file
 * normally has. A strict kind is reported under any other extension. A loose
 * kind is used with so many extensions that it is reported only when the
 * extension claims one of the other kinds in this table.
 */
struct kind {
    const char *name;
    size_t offset;
    const char *sig;
    size_t len;
    const char *exts; /* space separated, with a space at both ends */
    int strict;
};

#define S(text) text, sizeof(text) - 1

static const struct kind kinds[] = {
    {"jpeg", 0, S("\xFF\xD8\xFF"), " jpg jpeg jpe jfif thumb ", 1},
    {"png", 0, S("\x89PNG\r\n\x1a\n"), " png apng ", 1},
    {"gif", 0, S("GIF87a"), " gif ", 1},
    {"gif", 0, S("GIF89a"), " gif ", 1},
    {"webp", 8, S("WEBP"), " webp ", 1},
    {"tiff", 0, S("II*\0"), " tif tiff dng nef cr2 arw orf rw2 pef srw ", 1},
    {"tiff", 0, S("MM\0*"), " tif tiff dng nef cr2 arw orf rw2 pef srw ", 1},
    {"photoshop", 0, S("8BPS"), " psd psb ", 1},
    {"icon", 0, S("\0\0\1\0\1\0"), " ico cur ", 0},
    {"pdf", 0, S("%PDF-"), " pdf ai fdf ", 1},
    {"rich-text", 0, S("{\\rtf"), " rtf doc ", 1},
    {"postscript", 0, S("%!PS-Adobe"), " ps eps ai ", 1},
    {"zip", 0, S("PK\x03\x04"),
     " zip docx docm dotx dotm xlsx xlsm xltx xlsb pptx pptm ppsx potx odt ods odp odg odf ott ots otp jar war ear "
     "apk aab xapk ipa epub xpi crx kmz whl nupkg vsix appx msix oxt sxw sxc sxi cbz 3mf xps oxps vsdx idml pages "
     "numbers key sketch usdz aar egg kra ora mmz maff widget ",
     0},
    {"ole", 0, S("\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"),
     " doc dot xls xlt xla ppt pps pot msg msi msp mst vsd pub mpp db wps wpd one suo automaticdestinations-ms sldprt "
     "max fla jsd ",
     0},
    {"rar", 0, S("Rar!\x1a\x07"), " rar cbr ", 1},
    {"7-zip", 0, S("7z\xBC\xAF\x27\x1C"), " 7z cb7 ", 1},
    {"gzip", 0, S("\x1F\x8B\x08"), " gz tgz svgz emz vgz dz z apk rda rds taz ", 0},
    {"bzip2", 0, S("BZh"), " bz2 tbz tbz2 bz ", 0},
    {"xz", 0, S("\xFD" "7zXZ\0"), " xz txz ", 0},
    {"zstd", 0, S("\x28\xB5\x2F\xFD"), " zst zstd tzst ", 0},
    {"cabinet", 0, S("MSCF"), " cab msu mzz ", 0},
    {"windows-program", 0, S("MZ"),
     " exe dll sys ocx scr cpl drv efi mui tlb com ax pyd node acm ime tsp winmd bin dat rll fon flt olb tmp sfx ",
     0},
    {"elf-program", 0, S("\x7F" "ELF"), " so o ko elf bin out axf prx ", 0},
    {"mach-o-program", 0, S("\xCF\xFA\xED\xFE"), " dylib bundle o ", 0},
    {"java-class", 0, S("\xCA\xFE\xBA\xBE"), " class ", 0},
    {"android-dex", 0, S("dex\n03"), " dex odex ", 0},
    {"windows-shortcut", 0, S("L\0\0\0\x01\x14\x02\0"), " lnk ", 0},
    {"sqlite", 0, S("SQLite format 3\0"), " db sqlite sqlite3 db3 sqlitedb storedata localstorage ", 0},
    {"registry-hive", 0, S("regf"), " dat hiv hve ", 0},
    {"event-log", 0, S("ElfFile\0"), " evtx ", 0},
    {"prefetch", 4, S("SCCA"), " pf ", 0},
    {"flac", 0, S("fLaC"), " flac ", 1},
    {"ogg", 0, S("OggS"), " ogg oga ogv opus spx ogx ", 1},
    {"midi", 0, S("MThd"), " mid midi kar ", 1},
    {"wave", 8, S("WAVE"), " wav ", 1},
    {"avi", 8, S("AVI "), " avi ", 1},
    {"matroska", 0, S("\x1A\x45\xDF\xA3"), " mkv webm mka mks mk3d ", 1},
    {"mp4", 4, S("ftyp"),
     " mp4 m4v m4a m4b m4p m4r mov qt 3gp 3g2 3gpp heic heif avif f4v cr3 mj2 jp2 jpx mqv ismv isma ", 1},
    {"flash-video", 0, S("FLV\x01"), " flv ", 1},
    {"asf", 0, S("\x30\x26\xB2\x75\x8E\x66\xCF\x11"), " asf wmv wma dvr-ms ", 1},
    {"torrent", 0, S("d8:announce"), " torrent ", 0},
    {"pcap", 0, S("\xD4\xC3\xB2\xA1"), " pcap cap dmp ", 0},
    {"pcapng", 0, S("\x0A\x0D\x0D\x0A"), " pcapng ", 0},
    {"virtual-disk", 0, S("KDMV"), " vmdk ", 0},
    {"virtual-disk", 0, S("conectix"), " vhd ", 0},
    {"virtual-disk", 0, S("vhdxfile"), " vhdx ", 0},
    {"virtual-disk", 0, S("QFI\xFB"), " qcow qcow2 img ", 0},
    {"keepass", 0, S("\x03\xD9\xA2\x9A\x67\xFB\x4B\xB5"), " kdbx ", 0},
    {"outlook-store", 0, S("!BDN"), " pst ost pab ", 0},
};

#undef S

static const char *file_ext(const char *name)
{
    const char *dot;
    const char *slash;

    if (!name || !name[0])
        return NULL;
    slash = strrchr(name, '/');
    if (slash)
        name = slash + 1;
    dot = strrchr(name, '.');
    if (!dot || dot == name || !dot[1])
        return NULL;
    return dot + 1;
}

/* Whether " ext " is one of the words of a space separated list. Case does not count. */
static int listed(const char *list, const char *ext)
{
    char word[40];
    size_t n = strlen(ext);
    size_t i;

    if (n + 3 > sizeof word)
        return 0;
    word[0] = ' ';
    for (i = 0; i < n; i++)
        word[i + 1] = (char)tolower((unsigned char)ext[i]);
    word[n + 1] = ' ';
    word[n + 2] = '\0';
    return strstr(list, word) != NULL;
}

static const struct kind *detected(const fv_record *rec)
{
    size_t i;

    for (i = 0; i < sizeof kinds / sizeof kinds[0]; i++) {
        const struct kind *k = &kinds[i];
        if (rec->magic_len >= k->offset + k->len && memcmp(rec->magic + k->offset, k->sig, k->len) == 0) {
            /* "MZ" and "BZh" are short enough to open a text file. */
            if (k->len <= 3 && fv_is_text(rec))
                continue;
            return k;
        }
    }
    if (fv_is_mpeg_audio(rec)) {
        static const struct kind mpeg = {"mpeg-audio", 0, "", 0, " mp3 mp2 mpga mpa ", 1};
        return &mpeg;
    }
    return NULL;
}

/* Whether another kind lists this extension as its own. */
static int claimed_elsewhere(const struct kind *self, const char *ext)
{
    size_t i;

    for (i = 0; i < sizeof kinds / sizeof kinds[0]; i++)
        if (strcmp(kinds[i].name, self->name) != 0 && listed(kinds[i].exts, ext))
            return 1;
    return listed(" mp3 mp2 txt csv log xml html htm json ini cfg bmp svg ", ext);
}

static int accept(const fv_record *rec)
{
    const char *ext;
    const struct kind *kind;

    if (!rec->type || strcmp(rec->type, "file") != 0)
        return 0;
    ext = file_ext(rec->name);
    kind = detected(rec);
    if (!ext || !kind || listed(kind->exts, ext))
        return 0;
    return kind->strict || claimed_elsewhere(kind, ext);
}

static void enrich(const fv_record *rec, fv_attrs *attrs)
{
    const char *ext = file_ext(rec->name);
    const struct kind *kind = detected(rec);

    if (ext)
        fv_attrs_str(attrs, "extension", ext);
    if (kind)
        fv_attrs_str(attrs, "detected", kind->name);
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "extension-mismatch",
        .main_category = "Analysis",
        .sub_category = "Interesting",
        .artefact_type = "extension-mismatch",
        .description = "File whose extension does not fit the format that its leading bytes identify: pictures, "
                       "documents, archives, programs, databases, audio and video.",
        .version = "2",
        .accept = accept,
        .enrich = enrich,
    };
    return fv_module_main(argc, argv, &mod);
}
