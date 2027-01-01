#ifndef FV_CATEGORIES_H
#define FV_CATEGORIES_H

/* Map a module's artefact type onto the IPED category names used in the review tree.
 * Unknown types keep the names the module declared. */
void fv_iped_categories(const char *artefact_type, const char *fallback_main, const char *fallback_sub,
                        const char **main_category, const char **sub_category);

#endif
