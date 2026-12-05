/* The llhttp-based request parser ezweb used before it had its own, kept as a reference for the
 * differential fuzzer (fuzz_diff.c) and the parser benchmark. Test code only: ezweb itself doesn't
 * use llhttp. It collects requests the way ezweb's parser does, so the two can be compared field by
 * field; trailers are dropped, as ezweb drops them. */
#ifndef EZ_REF_LLHTTP_H
#define EZ_REF_LLHTTP_H

#include "ez_internal.h"

#include <llhttp.h>

typedef struct ref_parser {
    llhttp_t p;
    ez_limits limits;
    ez_buf head, body;
    size_t url_off, url_len;
    size_t name_off[EZ_MAX_HEADERS], name_len[EZ_MAX_HEADERS];
    size_t value_off[EZ_MAX_HEADERS], value_len[EZ_MAX_HEADERS];
    size_t nheaders;
    int last;
    bool headers_done, done;
    ez_parse_status fail;
} ref_parser;

void ref_init(ref_parser *rp, const ez_limits *limits);
void ref_free(ref_parser *rp);
ez_parse_status ref_feed(ref_parser *rp, const char *data, size_t len, size_t *consumed);
bool ref_request(ref_parser *rp, ez_req *req);
void ref_next(ref_parser *rp);
bool ref_is_upgrade(const ref_parser *rp);

#endif
