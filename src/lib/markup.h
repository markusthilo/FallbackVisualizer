#ifndef FV_MARKUP_H
#define FV_MARKUP_H

#include "util.h"

/*
 * The readable text of XML or HTML: tags dropped, entities decoded, a line
 * break where a paragraph, row or heading ends and a tab between table cells.
 * With html set, the content of script and style elements is dropped too.
 */
void fv_markup_text(const char *s, size_t n, int html, fv_buf *out);

/* Text of the first element with this name, tags inside it dropped. Caller frees. NULL when absent or empty. */
char *fv_markup_element(const char *s, size_t n, const char *element);

#endif
