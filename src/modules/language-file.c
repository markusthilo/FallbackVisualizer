#include "fv.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct lang {
    const char *code;
    const char *name;
    const char *words[12];
};

static const struct lang langs[] = {
    {"en", "English", {"the", "and", "that", "with", "this", "from", "have", "were", "which", "their", "about", NULL}},
    {"de", "German", {"der", "die", "und", "das", "nicht", "ist", "ein", "eine", "mit", "auf", "für", NULL}},
    {"fr", "French", {"les", "des", "une", "est", "dans", "pour", "que", "qui", "pas", "sur", "avec", NULL}},
    {"es", "Spanish", {"los", "las", "del", "que", "por", "una", "con", "para", "como", "más", "pero", NULL}},
    {"pt", "Portuguese", {"não", "uma", "para", "com", "por", "mais", "como", "dos", "das", "foi", "são", NULL}},
    {"it", "Italian", {"che", "per", "non", "una", "sono", "come", "anche", "della", "questo", "nella", "più", NULL}},
    {"nl", "Dutch", {"het", "een", "van", "voor", "niet", "zijn", "met", "ook", "aan", "bij", "naar", NULL}},
    {"pl", "Polish", {"nie", "się", "jest", "jak", "czy", "dla", "oraz", "przez", "tylko", "tego", "który", NULL}},
    {"ru", "Russian", {"что", "это", "как", "для", "или", "при", "так", "его", "она", "они", "все", NULL}},
    {"tr", "Turkish", {"bir", "için", "ile", "bu", "da", "de", "ve", "gibi", "daha", "çok", "olan", NULL}},
};

struct scan {
    const fv_module *mod;
    int hits;
};

static int word_eq(const char *a, size_t n, const char *b)
{
    size_t i;
    if (strlen(b) != n)
        return 0;
    for (i = 0; i < n; i++) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        if (ca < 128)
            ca = (unsigned char)tolower(ca);
        if (cb < 128)
            cb = (unsigned char)tolower(cb);
        if (ca != cb)
            return 0;
    }
    return 1;
}

static int score_lang(const unsigned char *buf, size_t n, const struct lang *lang)
{
    int score = 0;
    size_t i = 0;
    while (i < n) {
        size_t start;
        while (i < n && !isalpha(buf[i]) && buf[i] < 128)
            i++;
        start = i;
        while (i < n && (isalpha(buf[i]) || buf[i] >= 128))
            i++;
        if (i > start) {
            size_t w;
            for (w = 0; lang->words[w]; w++) {
                if (word_eq((const char *)buf + start, i - start, lang->words[w])) {
                    score++;
                    break;
                }
            }
        }
        if (i == start)
            i++;
    }
    return score;
}

static int on_record(const fv_record *rec, void *user)
{
    struct scan *scan = user;
    unsigned char *buf;
    size_t n = 0;
    int best = 0;
    int second = 0;
    const struct lang *winner = NULL;
    size_t i;
    fv_attrs *attrs;
    fv_hit hit;

    if (!fv_is_file(rec) || !fv_is_text(rec))
        return 0;
    buf = fv_read_content(rec, 64 * 1024, &n);
    if (!buf || n < 40) {
        free(buf);
        return 0;
    }
    for (i = 0; i < sizeof langs / sizeof langs[0]; i++) {
        int score = score_lang(buf, n, &langs[i]);
        if (score > best) {
            second = best;
            best = score;
            winner = &langs[i];
        } else if (score > second) {
            second = score;
        }
    }
    free(buf);
    if (!winner || best < 3 || best < second + 2)
        return 0;
    attrs = fv_attrs_new();
    if (!attrs)
        return -1;
    memset(&hit, 0, sizeof hit);
    fv_enrich_metadata(rec, attrs);
    fv_attrs_str(attrs, "language", winner->code);
    fv_attrs_str(attrs, "language_name", winner->name);
    fv_attrs_i64(attrs, "language_score", best);
    hit.text = winner->name;
    fv_emit_hit(scan->mod, rec, attrs, &hit);
    fv_attrs_free(attrs);
    scan->hits++;
    return 0;
}

static int run(const char *export_root, const fv_module *mod)
{
    struct scan scan = {mod, 0};
    if (fv_walk(export_root, on_record, &scan) != 0)
        return -1;
    return scan.hits;
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "language-file",
        .main_category = "Analysis",
        .sub_category = "Keyword",
        .artefact_type = "language-file",
        .description = "Language of a text file, from the words that language uses most often.",
        .version = "1",
        .run = run,
        .view = "text",
    };
    return fv_module_main(argc, argv, &mod);
}
