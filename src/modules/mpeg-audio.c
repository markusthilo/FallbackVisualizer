#include "fv.h"

static int accept(const fv_record *rec)
{
    return fv_is_mpeg_audio(rec);
}

static void enrich(const fv_record *rec, fv_attrs *attrs)
{
    fv_mp3_fill(rec, attrs);
}

int main(int argc, char **argv)
{
    const fv_module mod = {
        .name = "mpeg-audio",
        .main_category = "Multimedia",
        .sub_category = "Audio",
        .artefact_type = "mpeg-audio",
        .description = "MPEG audio identified by an ID3v2 tag or a frame header, with the text frames that fit.",
        .version = "1",
        .view = "audio",
        .accept = accept,
        .enrich = enrich,
    };
    return fv_module_main(argc, argv, &mod);
}
