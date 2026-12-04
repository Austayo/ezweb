/* The documentation's table of contents, shared by the layout, the search page and main.c. */
#ifndef SITE_H
#define SITE_H

#include <ez/ez.h>

typedef enum site_status {
    SITE_NONE = 0,
    SITE_BUILT,    /* exists and is tested */
    SITE_PARTIAL,  /* some of it exists */
    SITE_DESIGN,   /* a plan; nothing built yet */
    SITE_PROPOSED  /* a suggestion waiting for a decision */
} site_status;

typedef struct site_page {
    const char *section;
    const char *path;
    const char *title;
    const char *summary;
    const char *keywords; /* extra words for search */
    site_status status;
} site_page;

extern const site_page site_pages[];
extern const size_t site_npages;

/* The page whose path is path, or -1. */
int site_index(ez_str path);
/* True when every word of q appears in the page's title, summary, section or keywords. */
bool site_matches(const site_page *p, ez_str q);
/* The status banner's CSS class and text, or NULL for SITE_NONE. */
const char *site_status_class(site_status s);
const char *site_status_label(site_status s);
const char *site_status_text(site_status s);

#endif
