/* Splits a request's head into its parts, in one pass. scan.c includes this once for each kind of SIMD,
 * with HEAD_FN for the function's name, HEAD_ATTR for its attributes, and TOKEN(), TARGET() and VALUE():
 * how many bytes at p are what names, targets and values are made of.
 *
 * Those three don't ask how much is left, as they all stop at a CR, and what's in s ends in "\r\n\r\n".
 * They may read up to EZ_HEAD_PAD bytes from where they start, so there have to be that many after it. */
HEAD_ATTR static size_t HEAD_FN(const unsigned char *s, ez_head *h)
{
    const unsigned char *p = s, *from;
    p += TOKEN(p);
    h->method_len = (uint32_t)(p - s);
    if (p == s || *p != ' ')
        return 0;
    from = ++p;
    p += TARGET(p);
    h->target_off = (uint32_t)(from - s);
    h->target_len = (uint32_t)(p - from);
    if (p == from || *p != ' ')
        return 0;
    if (memcmp(p, " HTTP/1.1\r\n", 11) == 0)
        h->minor = 1;
    else if (memcmp(p, " HTTP/1.0\r\n", 11) == 0)
        h->minor = 0;
    else
        return 0;
    p += 11;

    /* What a name can be made of, and the colon, can be in a value too. So one scan finds where a line ends,
     * and so where the next one starts, without waiting for where its name does: the processor can work on
     * several lines at once. */
    size_t count = 0;
    while (*p != '\r') {
        if (count == h->max_fields)
            return 0;
        from = p;
        p += VALUE(p);
        const size_t name = TOKEN(from);
        if (p[0] != '\r' || p[1] != '\n' || name == 0 || from[name] != ':')
            return 0;
        const unsigned char *value = from + name + 1;
        value += *value == ' ';
        h->fields[count++] = (ez_field){ (uint32_t)(from - s), (uint32_t)name, (uint32_t)(value - s), (uint32_t)(p - value) };
        p += 2;
    }
    h->nfields = count;
    return p[1] == '\n' ? (size_t)(p + 2 - s) : 0;
}
#undef HEAD_FN
#undef HEAD_ATTR
#undef TOKEN
#undef TARGET
#undef VALUE
