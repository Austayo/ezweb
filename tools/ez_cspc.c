/*
 * ez_cspc: compiles .csp pages into C.
 *
 * A .csp file is HTML with C mixed in using '@', in the style of ASP.NET Razor pages. Every file
 * becomes a render function; files with @page also become a route. All files given in one run
 * go into one C file, with a register function that adds the routes to an app.
 *
 *   ez_cspc -o pages.c [--base DIR] [--register NAME] page.csp...
 *
 * The syntax is described in the ezweb documentation (Pages). In short:
 *
 *   @page "/jobs/:id" [GET POST ...]   route for this file (GET, which also answers HEAD, if
 *                                      no methods are given)
 *   @layout name                       render inside the layout file "name"
 *   @include <stdio.h>                 a C #include
 *   @code { ... }                      C at file scope: helper functions, static data
 *   @params(const char *t, int n)      parameters for a partial
 *   @status_page                       use this page for error responses
 *   @{ ... }                           C statements
 *   @if (...) { ... } else { ... }     markup inside the braces; also @for and @while
 *   @name, @a.b->c[i], @f(x)           a value, HTML-escaped (strings, ez_str, numbers)
 *   @(expression)                      the same, for any C expression
 *   @raw(expression)                   a value written without escaping
 *   @partial(name, args...)            render another file in place
 *   @section name { ... }              markup the layout places with @render_section("name")
 *   @render_body()                     (layouts) where the page goes
 *   @* comment *@   @@ (a literal @)
 *
 * Errors are reported as file:line:col, and the generated C carries #line directives, so C
 * compiler errors in page code point at the .csp file too.
 */
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_TEXT_CHUNK 2000 /* bytes per string literal, well under ISO C's 4095 */
#define RESET_MARK     "\001RESET"

/* ---- Growable strings ---- */

typedef struct sbuf {
    char *p;
    size_t len, cap;
} sbuf;

static void *xrealloc(void *p, size_t n)
{
    void *q = realloc(p, n ? n : 1);
    if (!q) {
        fprintf(stderr, "ez_cspc: out of memory\n");
        exit(1);
    }
    return q;
}

static void sb_add(sbuf *b, const char *s, size_t n)
{
    if (b->len + n + 1 > b->cap) {
        size_t cap = b->cap ? b->cap : 256;
        while (cap < b->len + n + 1)
            cap *= 2;
        b->p = xrealloc(b->p, cap);
        b->cap = cap;
    }
    memcpy(b->p + b->len, s, n);
    b->len += n;
    b->p[b->len] = '\0';
}

static void sb_puts(sbuf *b, const char *s)
{
    sb_add(b, s, strlen(s));
}

static void sb_printf(sbuf *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void sb_printf(sbuf *b, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n < 0)
        exit(1);
    char *tmp = xrealloc(NULL, (size_t)n + 1);
    va_start(ap, fmt);
    vsnprintf(tmp, (size_t)n + 1, fmt, ap);
    va_end(ap);
    sb_add(b, tmp, (size_t)n);
    free(tmp);
}

static char *xstrndup(const char *s, size_t n)
{
    char *d = xrealloc(NULL, n + 1);
    memcpy(d, s, n);
    d[n] = '\0';
    return d;
}

/* ---- Characters (no locale) ---- */

static bool is_ident_start(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

static bool is_ident_char(char c)
{
    return is_ident_start(c) || (c >= '0' && c <= '9');
}

static bool is_hspace(char c)
{
    return c == ' ' || c == '\t' || c == '\r';
}

static bool is_space(char c)
{
    return is_hspace(c) || c == '\n';
}

/* ---- Files ---- */

enum { M_GET = 1, M_POST = 2, M_PUT = 4, M_PATCH = 8, M_DELETE = 16 };

typedef struct ref {
    char *name;
    int file;
    size_t pos;
    bool layout;
} ref;

typedef struct csp_file {
    const char *path; /* as given; used in messages and #line */
    char *name;       /* logical name: the path below --base, without ".csp" */
    char *ident;      /* name made into a C identifier */
    char *src;
    size_t len;
    size_t *line_start;
    size_t nlines;

    char *page; /* route pattern */
    unsigned methods;
    bool status_page;
    char *layout;
    size_t layout_pos;
    char *params;
    bool is_layout; /* uses @render_body() */

    sbuf includes, code, body;
    sbuf pending; /* markup not yet written out */
    size_t pos;
    bool line_clean; /* nothing but spaces so far on the current line */
    int depth;       /* nesting of generated blocks, for indentation */
    int marks;       /* section counter */
} csp_file;

static csp_file *files;
static size_t nfiles;
static ref *refs;
static size_t nrefs;

static void line_col(const csp_file *f, size_t pos, size_t *line, size_t *col)
{
    size_t lo = 0, hi = f->nlines;
    while (hi - lo > 1) {
        size_t mid = (lo + hi) / 2;
        if (f->line_start[mid] <= pos)
            lo = mid;
        else
            hi = mid;
    }
    *line = lo + 1;
    *col = pos - f->line_start[lo] + 1;
}

static void fail(const csp_file *f, size_t pos, const char *fmt, ...) __attribute__((format(printf, 3, 4), noreturn));
static void fail(const csp_file *f, size_t pos, const char *fmt, ...)
{
    size_t line, col;
    line_col(f, pos, &line, &col);
    fprintf(stderr, "%s:%zu:%zu: error: ", f->path, line, col);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    exit(1);
}

static void load(csp_file *f)
{
    FILE *fp = fopen(f->path, "rb");
    if (!fp) {
        fprintf(stderr, "ez_cspc: can't open %s: %s\n", f->path, strerror(errno));
        exit(1);
    }
    sbuf b = { 0 };
    char chunk[65536];
    size_t n;
    while ((n = fread(chunk, 1, sizeof chunk, fp)) > 0)
        sb_add(&b, chunk, n);
    if (ferror(fp)) {
        fprintf(stderr, "ez_cspc: can't read %s\n", f->path);
        exit(1);
    }
    fclose(fp);
    sb_add(&b, "", 0);
    f->src = b.p;
    f->len = b.len;
    if (f->len >= 3 && memcmp(f->src, "\xEF\xBB\xBF", 3) == 0)
        f->pos = 3; /* UTF-8 byte order mark */

    f->line_start = xrealloc(NULL, sizeof(size_t));
    f->line_start[0] = 0;
    f->nlines = 1;
    for (size_t i = 0; i < f->len; i++) {
        if (f->src[i] == '\0' || f->src[i] == '\001')
            fail(f, i, "unexpected control character");
        if (f->src[i] == '\n') {
            f->line_start = xrealloc(f->line_start, (f->nlines + 1) * sizeof(size_t));
            f->line_start[f->nlines++] = i + 1;
        }
    }
    f->line_clean = true;
}

/* ---- Output helpers ---- */

static void put_c_path(sbuf *b, const char *path)
{
    sb_puts(b, "\"");
    for (const char *p = path; *p; p++) {
        if (*p == '"' || *p == '\\')
            sb_add(b, "\\", 1);
        sb_add(b, p, 1);
    }
    sb_puts(b, "\"");
}

/* A #line pointing at pos in the .csp file. */
static void line_here(sbuf *b, const csp_file *f, size_t pos)
{
    size_t line, col;
    line_col(f, pos, &line, &col);
    sb_printf(b, "#line %zu ", line);
    put_c_path(b, f->path);
    sb_puts(b, "\n");
}

/* Marks where generated code starts again; replaced by a #line for the output file at the end. */
static void line_reset(sbuf *b)
{
    if (b->len && b->p[b->len - 1] != '\n')
        sb_puts(b, "\n");
    sb_puts(b, RESET_MARK "\n");
}

static void indent(csp_file *f)
{
    for (int i = 0; i < f->depth + 1; i++)
        sb_puts(&f->body, "    ");
}

/* A C string literal for markup. Breaks after newlines so the generated code stays readable. */
static void put_c_string(csp_file *f, const char *s, size_t n)
{
    sbuf *b = &f->body;
    sb_puts(b, "\"");
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
        case '\\': sb_puts(b, "\\\\"); break;
        case '"': sb_puts(b, "\\\""); break;
        case '\t': sb_puts(b, "\\t"); break;
        case '\r': sb_puts(b, "\\r"); break;
        case '\n':
            sb_puts(b, "\\n");
            if (i + 1 < n) {
                sb_puts(b, "\"\n");
                indent(f);
                sb_puts(b, "    \"");
            }
            break;
        case '?':
            /* "??x" could be a trigraph in ISO C modes. */
            sb_puts(b, i > 0 && s[i - 1] == '?' ? "\\?" : "?");
            break;
        default:
            if (c < 0x20 || c == 0x7f)
                sb_printf(b, "\\%03o", c);
            else
                sb_add(b, (const char *)&c, 1);
        }
    }
    sb_puts(b, "\"");
}

static void flush_text(csp_file *f)
{
    for (size_t off = 0; off < f->pending.len;) {
        size_t n = f->pending.len - off;
        if (n > MAX_TEXT_CHUNK)
            n = MAX_TEXT_CHUNK;
        indent(f);
        sb_puts(&f->body, "(void)ez_res_write(res, ");
        put_c_string(f, f->pending.p + off, n);
        sb_printf(&f->body, ", %zu);\n", n);
        off += n;
    }
    f->pending.len = 0;
}

static void add_text(csp_file *f, char c)
{
    sb_add(&f->pending, &c, 1);
    if (c == '\n')
        f->line_clean = true;
    else if (!is_hspace(c))
        f->line_clean = false;
}

/* Statements (code blocks, control flow, comments, directives) that sit on a line of their own
 * leave no blank line behind: the indentation before them and the line break after go. */
static bool stmt_begin(csp_file *f)
{
    bool clean = f->line_clean;
    if (clean)
        while (f->pending.len && is_hspace(f->pending.p[f->pending.len - 1]))
            f->pending.len--;
    flush_text(f);
    return clean;
}

static void stmt_end(csp_file *f, bool clean)
{
    if (!clean)
        return;
    size_t p = f->pos;
    while (p < f->len && is_hspace(f->src[p]))
        p++;
    if (p < f->len && f->src[p] == '\n') {
        f->pos = p + 1;
        f->line_clean = true;
    } else if (p >= f->len) {
        f->pos = p;
    }
}

/* ---- Scanning C ---- */

static size_t skip_literal(const csp_file *f, size_t pos)
{
    size_t start = pos;
    char q = f->src[pos++];
    while (pos < f->len) {
        char c = f->src[pos];
        if (c == '\\') {
            pos += 2;
            continue;
        }
        if (c == q)
            return pos + 1;
        if (c == '\n')
            break;
        pos++;
    }
    fail(f, start, "unterminated %s", q == '"' ? "string" : "character constant");
}

/* pos is at `open`. Returns the position just after the matching `close`, skipping C strings,
 * character constants and comments. */
static size_t scan_balanced(const csp_file *f, size_t pos, char open, char close)
{
    size_t start = pos;
    int depth = 0;
    while (pos < f->len) {
        char c = f->src[pos];
        if (c == '"' || c == '\'') {
            pos = skip_literal(f, pos);
            continue;
        }
        if (c == '/' && pos + 1 < f->len && f->src[pos + 1] == '/') {
            while (pos < f->len && f->src[pos] != '\n')
                pos++;
            continue;
        }
        if (c == '/' && pos + 1 < f->len && f->src[pos + 1] == '*') {
            const char *end = strstr(f->src + pos + 2, "*/");
            if (!end)
                fail(f, pos, "unterminated comment");
            pos = (size_t)(end - f->src) + 2;
            continue;
        }
        if (c == open) {
            depth++;
        } else if (c == close && --depth == 0) {
            return pos + 1;
        }
        pos++;
    }
    fail(f, start, "no '%c' to match this '%c'", close, open);
}

static size_t skip_hspace(const csp_file *f, size_t p)
{
    while (p < f->len && is_hspace(f->src[p]))
        p++;
    return p;
}

static size_t skip_space(const csp_file *f, size_t p)
{
    while (p < f->len && is_space(f->src[p]))
        p++;
    return p;
}

static bool word_at(const csp_file *f, size_t p, const char *w)
{
    size_t n = strlen(w);
    return p + n <= f->len && memcmp(f->src + p, w, n) == 0 &&
           (p + n == f->len || !is_ident_char(f->src[p + n]));
}

static size_t read_ident(const csp_file *f, size_t p)
{
    while (p < f->len && is_ident_char(f->src[p]))
        p++;
    return p;
}

static void expect(const csp_file *f, size_t p, char c, const char *what)
{
    if (p >= f->len || f->src[p] != c)
        fail(f, p < f->len ? p : f->len, "expected '%c' %s", c, what);
}

static bool valid_name(const char *s)
{
    if (!*s)
        return false;
    for (const char *p = s; *p; p++)
        if (!is_ident_char(*p) && *p != '/' && *p != '-')
            return false;
    return true;
}

static void add_ref(const csp_file *f, const char *name, size_t pos, bool layout)
{
    refs = xrealloc(refs, (nrefs + 1) * sizeof *refs);
    refs[nrefs++] = (ref){ xstrndup(name, strlen(name)), (int)(f - files), pos, layout };
}

/* ---- Template constructs ---- */

static void parse_markup(csp_file *f, bool in_block, size_t block_pos);

/* Writes a value: ez_res_out(res, (expr)), or ez_res_raw for raw. */
static void emit_value(csp_file *f, size_t start, size_t end, bool raw)
{
    flush_text(f);
    line_here(&f->body, f, start);
    indent(f);
    sb_puts(&f->body, raw ? "ez_res_raw(res, (" : "ez_res_out(res, (");
    sb_add(&f->body, f->src + start, end - start);
    sb_puts(&f->body, "));");
    line_reset(&f->body);
    f->line_clean = false;
}

/* Copies C statements into the body with #line directives around them. */
static void emit_code(csp_file *f, sbuf *out, size_t start, size_t end)
{
    line_here(out, f, start);
    sb_add(out, f->src + start, end - start);
    line_reset(out);
}

/* Parses "(cond) {" after a keyword; returns the position after '{'. */
static size_t control_header(csp_file *f, size_t p, const char *kw, size_t at)
{
    p = skip_hspace(f, p);
    expect(f, p, '(', "after the condition keyword");
    size_t cond_end = scan_balanced(f, p, '(', ')');
    size_t brace = skip_space(f, cond_end);
    expect(f, brace, '{', "to start the block");
    line_here(&f->body, f, at);
    indent(f);
    sb_printf(&f->body, "%s ", kw);
    sb_add(&f->body, f->src + p, cond_end - p);
    sb_puts(&f->body, " {");
    line_reset(&f->body);
    return brace + 1;
}

/* @if / @for / @while. f->pos is just after the keyword. */
static void parse_control(csp_file *f, const char *kw, size_t at, bool clean)
{
    f->pos = control_header(f, f->pos, kw, at);
    stmt_end(f, clean);
    for (;;) {
        f->depth++;
        parse_markup(f, true, at);
        bool clean_close = stmt_begin(f);
        f->depth--;
        f->pos++; /* the '}' */
        if (strcmp(kw, "if") == 0) {
            size_t p = skip_space(f, f->pos);
            if (word_at(f, p, "else")) {
                size_t else_pos = p;
                p = skip_space(f, p + 4);
                if (word_at(f, p, "if")) {
                    indent(f);
                    sb_puts(&f->body, "} else");
                    sb_puts(&f->body, "\n");
                    f->pos = control_header(f, p + 2, "if", else_pos);
                } else {
                    expect(f, p, '{', "after else");
                    indent(f);
                    sb_puts(&f->body, "} else {\n");
                    f->pos = p + 1;
                }
                stmt_end(f, clean_close);
                continue;
            }
        }
        indent(f);
        sb_puts(&f->body, "}\n");
        stmt_end(f, clean_close);
        return;
    }
}

/* @section name { markup } */
static void parse_section(csp_file *f, size_t at, bool clean)
{
    size_t p = skip_hspace(f, f->pos);
    size_t name_end = read_ident(f, p);
    if (name_end == p)
        fail(f, p, "expected a section name after @section");
    char *name = xstrndup(f->src + p, name_end - p);
    p = skip_space(f, name_end);
    expect(f, p, '{', "to start the section");
    int mark = f->marks++;
    indent(f);
    sb_printf(&f->body, "{\n");
    f->depth++;
    indent(f);
    sb_printf(&f->body, "size_t ez_mark_%d = ez_view_section_begin(res);\n", mark);
    f->pos = p + 1;
    stmt_end(f, clean);
    parse_markup(f, true, at);
    bool clean_close = stmt_begin(f);
    f->pos++;
    indent(f);
    sb_printf(&f->body, "if (ez_view_section_end(res, view, \"%s\", ez_mark_%d) != 0)\n", name, mark);
    indent(f);
    sb_puts(&f->body, "    return -1;\n");
    f->depth--;
    indent(f);
    sb_puts(&f->body, "}\n");
    stmt_end(f, clean_close);
    free(name);
}

/* The rest of the current line, trimmed. */
static char *rest_of_line(csp_file *f, size_t *start)
{
    size_t p = skip_hspace(f, f->pos);
    size_t e = p;
    while (e < f->len && f->src[e] != '\n')
        e++;
    f->pos = e;
    while (e > p && is_hspace(f->src[e - 1]))
        e--;
    *start = p;
    return xstrndup(f->src + p, e - p);
}

static void directive_page(csp_file *f, size_t at)
{
    if (f->page)
        fail(f, at, "a file can only have one @page");
    size_t start;
    char *line = rest_of_line(f, &start);
    if (line[0] != '"')
        fail(f, start, "@page needs a quoted route pattern, e.g. @page \"/jobs/:id\"");
    char *close = strchr(line + 1, '"');
    if (!close)
        fail(f, start, "unterminated route pattern");
    if (strchr(line + 1, '\\') && strchr(line + 1, '\\') < close)
        fail(f, start, "backslashes aren't allowed in a route pattern");
    f->page = xstrndup(line + 1, (size_t)(close - line - 1));
    if (f->page[0] != '/')
        fail(f, start, "a route pattern starts with '/'");
    char *p = close + 1;
    while (*p) {
        while (*p == ' ' || *p == '\t')
            p++;
        if (!*p)
            break;
        char *w = p;
        while (*p && *p != ' ' && *p != '\t')
            p++;
        size_t n = (size_t)(p - w);
        unsigned m = 0;
        if (n == 3 && memcmp(w, "GET", 3) == 0)
            m = M_GET;
        else if (n == 4 && memcmp(w, "POST", 4) == 0)
            m = M_POST;
        else if (n == 3 && memcmp(w, "PUT", 3) == 0)
            m = M_PUT;
        else if (n == 5 && memcmp(w, "PATCH", 5) == 0)
            m = M_PATCH;
        else if (n == 6 && memcmp(w, "DELETE", 6) == 0)
            m = M_DELETE;
        else
            fail(f, start + (size_t)(w - line), "unknown method '%.*s' (use GET, POST, PUT, PATCH or DELETE)", (int)n, w);
        f->methods |= m;
    }
    if (!f->methods)
        f->methods = M_GET;
    free(line);
}

/* Handles everything that starts with '@'. f->pos is at the '@'. */
static void parse_at(csp_file *f, bool top)
{
    size_t at = f->pos;
    size_t p = at + 1;
    char c = p < f->len ? f->src[p] : '\0';

    /* After a letter, digit or underscore, '@' is text (an e-mail address), except for '@(', so a
     * value can follow a word directly: name="q_@(id)". Razor has the same rule. */
    if (at > 0 && is_ident_char(f->src[at - 1]) && c != '(') {
        add_text(f, '@');
        f->pos = p;
        return;
    }
    if (c == '@') {
        add_text(f, '@');
        f->pos = p + 1;
        return;
    }
    if (c == '*') {
        bool clean = stmt_begin(f);
        const char *end = strstr(f->src + p + 1, "*@");
        if (!end)
            fail(f, at, "unterminated @* comment *@");
        f->pos = (size_t)(end - f->src) + 2;
        stmt_end(f, clean);
        return;
    }
    if (c == '{') {
        bool clean = stmt_begin(f);
        size_t end = scan_balanced(f, p, '{', '}');
        emit_code(f, &f->body, p + 1, end - 1);
        f->pos = end;
        stmt_end(f, clean);
        return;
    }
    if (c == '(') {
        size_t end = scan_balanced(f, p, '(', ')');
        emit_value(f, p + 1, end - 1, false);
        f->pos = end;
        return;
    }
    if (!is_ident_start(c))
        fail(f, at, "'@' must be followed by a name, '(', '{', '*' or another '@' (write @@ for a literal @)");

    size_t word_end = read_ident(f, p);
    char word[32];
    size_t wl = word_end - p;
    snprintf(word, sizeof word, "%.*s", (int)(wl < sizeof word ? wl : sizeof word - 1), f->src + p);
    f->pos = word_end;

    if (!strcmp(word, "if") || !strcmp(word, "for") || !strcmp(word, "while")) {
        bool clean = stmt_begin(f);
        parse_control(f, word, at, clean);
        return;
    }
    if (!strcmp(word, "else"))
        fail(f, at, "else without a matching @if (write it right after the @if block's '}')");
    if (!strcmp(word, "switch") || !strcmp(word, "do") || !strcmp(word, "foreach"))
        fail(f, at, "@%s isn't supported; use @for/@while/@if, or C inside @{ }", word);
    if (!strcmp(word, "section")) {
        bool clean = stmt_begin(f);
        parse_section(f, at, clean);
        return;
    }

    static const char *const directives[] = { "page", "layout", "include", "code", "params", "status_page" };
    for (size_t i = 0; i < sizeof directives / sizeof directives[0]; i++) {
        if (strcmp(word, directives[i]) != 0)
            continue;
        if (!top)
            fail(f, at, "@%s can't be used inside a block", word);
        bool clean = stmt_begin(f);
        size_t start;
        if (!strcmp(word, "page")) {
            directive_page(f, at);
        } else if (!strcmp(word, "layout")) {
            if (f->layout)
                fail(f, at, "a file can only have one @layout");
            f->layout = rest_of_line(f, &start);
            f->layout_pos = start;
            if (!valid_name(f->layout))
                fail(f, start, "@layout needs the name of another .csp file, e.g. @layout layout");
            add_ref(f, f->layout, start, true);
        } else if (!strcmp(word, "include")) {
            char *inc = rest_of_line(f, &start);
            size_t n = strlen(inc);
            if (n < 3 || !((inc[0] == '<' && inc[n - 1] == '>') || (inc[0] == '"' && inc[n - 1] == '"')))
                fail(f, start, "@include needs <file.h> or \"file.h\"");
            sb_printf(&f->includes, "#include %s\n", inc);
            free(inc);
        } else if (!strcmp(word, "code")) {
            size_t b = skip_space(f, f->pos);
            expect(f, b, '{', "after @code");
            size_t end = scan_balanced(f, b, '{', '}');
            emit_code(f, &f->code, b + 1, end - 1);
            f->pos = end;
        } else if (!strcmp(word, "params")) {
            if (f->params)
                fail(f, at, "a file can only have one @params");
            size_t b = skip_hspace(f, f->pos);
            expect(f, b, '(', "after @params");
            size_t end = scan_balanced(f, b, '(', ')');
            f->params = xstrndup(f->src + b + 1, end - b - 2);
            for (char *q = f->params; *q; q++)
                if (*q == '\n' || *q == '\r' || *q == '\t')
                    *q = ' ';
            f->pos = end;
        } else {
            f->status_page = true;
        }
        stmt_end(f, clean);
        return;
    }

    if (!strcmp(word, "raw")) {
        expect(f, f->pos, '(', "after @raw");
        size_t end = scan_balanced(f, f->pos, '(', ')');
        emit_value(f, f->pos + 1, end - 1, true);
        f->pos = end;
        return;
    }
    if (!strcmp(word, "render_body")) {
        size_t b = f->pos;
        expect(f, b, '(', "after @render_body");
        size_t e = skip_space(f, b + 1);
        expect(f, e, ')', "to close @render_body(");
        flush_text(f);
        indent(f);
        sb_puts(&f->body, "(void)ez_view_write_body(res, view);\n");
        f->is_layout = true;
        f->line_clean = false;
        f->pos = e + 1;
        return;
    }
    if (!strcmp(word, "render_section")) {
        expect(f, f->pos, '(', "after @render_section");
        size_t end = scan_balanced(f, f->pos, '(', ')');
        flush_text(f);
        line_here(&f->body, f, f->pos + 1);
        indent(f);
        sb_puts(&f->body, "(void)ez_view_write_section(res, view, ");
        sb_add(&f->body, f->src + f->pos + 1, end - f->pos - 2);
        sb_puts(&f->body, ");");
        line_reset(&f->body);
        f->line_clean = false;
        f->pos = end;
        return;
    }
    if (!strcmp(word, "partial")) {
        expect(f, f->pos, '(', "after @partial");
        size_t open = f->pos;
        size_t end = scan_balanced(f, open, '(', ')');
        /* The name runs to the first comma; anything after it is passed as arguments. */
        size_t q = open + 1, comma = end - 1;
        while (q < end - 1) {
            char ch = f->src[q];
            if (ch == ',') {
                comma = q;
                break;
            }
            if (ch == '(' || ch == '"' || ch == '\'')
                fail(f, q, "@partial's first argument is the name of a .csp file, e.g. @partial(nav, title)");
            q++;
        }
        size_t ns = skip_space(f, open + 1), ne = comma;
        while (ne > ns && is_space(f->src[ne - 1]))
            ne--;
        char *name = xstrndup(f->src + ns, ne - ns);
        if (!valid_name(name))
            fail(f, ns, "@partial needs the name of a .csp file, e.g. @partial(nav)");
        add_ref(f, name, ns, false);
        char *ident = xstrndup(name, strlen(name));
        for (char *r = ident; *r; r++)
            if (!is_ident_char(*r))
                *r = '_';
        flush_text(f);
        line_here(&f->body, f, open);
        indent(f);
        sb_printf(&f->body, "if (csp_render_%s(req, res, view", ident);
        if (comma < end - 1) {
            sb_puts(&f->body, ", ");
            sb_add(&f->body, f->src + comma + 1, end - 1 - comma - 1);
        }
        sb_puts(&f->body, ") != 0) return -1;");
        line_reset(&f->body);
        f->line_clean = false;
        f->pos = end;
        free(name);
        free(ident);
        return;
    }

    /* An implicit value: name, then any of .member ->member [index] (call). */
    size_t e = word_end;
    for (;;) {
        if (e + 1 < f->len && f->src[e] == '.' && is_ident_start(f->src[e + 1]))
            e = read_ident(f, e + 1);
        else if (e + 2 < f->len && f->src[e] == '-' && f->src[e + 1] == '>' && is_ident_start(f->src[e + 2]))
            e = read_ident(f, e + 2);
        else if (e < f->len && f->src[e] == '[')
            e = scan_balanced(f, e, '[', ']');
        else if (e < f->len && f->src[e] == '(')
            e = scan_balanced(f, e, '(', ')');
        else
            break;
    }
    emit_value(f, p, e, false);
    f->pos = e;
}

/* Markup up to the end of the file, or (in_block) up to the '}' that closes the block. */
static void parse_markup(csp_file *f, bool in_block, size_t block_pos)
{
    int braces = 0; /* braces in the markup itself, such as CSS */
    while (f->pos < f->len) {
        char c = f->src[f->pos];
        if (c == '@') {
            parse_at(f, !in_block && f->depth == 0);
            continue;
        }
        if (in_block && c == '{')
            braces++;
        if (in_block && c == '}') {
            if (braces == 0)
                return;
            braces--;
        }
        add_text(f, c);
        f->pos++;
    }
    if (in_block)
        fail(f, block_pos, "this block has no closing '}'");
}

/* ---- Output ---- */

static const csp_file *find_file(const char *name)
{
    for (size_t i = 0; i < nfiles; i++)
        if (strcmp(files[i].name, name) == 0)
            return &files[i];
    return NULL;
}

static void signature(sbuf *b, const csp_file *f)
{
    sb_printf(b, "static int csp_render_%s(ez_req *req, ez_res *res, ez_view *view", f->ident);
    if (f->params && *f->params)
        sb_printf(b, ", %s", f->params);
    sb_puts(b, ")");
}

/* The function that renders layout f around a body: f itself, or for a layout with its own
 * @layout, csp_layout_NAME, which renders f and then its layout around the result. */
static void layout_fn(sbuf *b, const csp_file *f)
{
    sb_printf(b, f->layout ? "csp_layout_%s" : "csp_render_%s", f->ident);
}

static void route(sbuf *b, const csp_file *f, unsigned m, const char *method)
{
    if (f->methods & m)
        sb_printf(b, "    if (ez_route(app, %s, \"%s\", csp_page_%s, ctx) != 0)\n        return -1;\n",
                  method, f->page, f->ident);
}

static void generate(sbuf *out, const char *out_path, const char *reg)
{
    sb_printf(out, "/* Generated by ez_cspc from %zu .csp file%s. Do not edit: change the .csp files. */\n",
              nfiles, nfiles == 1 ? "" : "s");
    sb_puts(out, "#include <ez/ez.h>\n#include <stddef.h>\n");
    for (size_t i = 0; i < nfiles; i++)
        sb_add(out, files[i].includes.p ? files[i].includes.p : "", files[i].includes.len);
    sb_puts(out, "\n");
    for (size_t i = 0; i < nfiles; i++) {
        sb_puts(out, "__attribute__((unused)) ");
        signature(out, &files[i]);
        sb_puts(out, ";\n");
        if (files[i].is_layout && files[i].layout)
            sb_printf(out, "__attribute__((unused)) static int csp_layout_%s(ez_req *req, ez_res *res, ez_view *view);\n",
                      files[i].ident);
    }
    for (size_t i = 0; i < nfiles; i++) {
        const csp_file *f = &files[i];
        sb_printf(out, "\n/* ---- %s ---- */\n", f->name);
        if (f->code.len)
            sb_add(out, f->code.p, f->code.len);
        signature(out, f);
        sb_puts(out, "\n{\n    (void)req;\n    (void)res;\n    (void)view;\n");
        if (f->body.len)
            sb_add(out, f->body.p, f->body.len);
        sb_puts(out, "    return 0;\n}\n");
        if (f->is_layout && f->layout) {
            sb_printf(out, "\nstatic int csp_layout_%s(ez_req *req, ez_res *res, ez_view *view)\n{\n"
                           "    return ez_view_render(req, res, view, csp_render_%s, ",
                      f->ident, f->ident);
            layout_fn(out, find_file(f->layout));
            sb_puts(out, ");\n}\n");
        }
        if (f->page || f->status_page) {
            sb_printf(out, "\nstatic int csp_page_%s(ez_req *req, ez_res *res, void *ctx)\n{\n"
                           "    ez_view view;\n    ez_view_init(&view, ctx);\n"
                           "    return ez_view_render(req, res, &view, csp_render_%s, ",
                      f->ident, f->ident);
            if (f->layout)
                layout_fn(out, find_file(f->layout));
            else
                sb_puts(out, "NULL");
            sb_puts(out, ");\n}\n");
        }
    }
    sb_printf(out, "\nint %s(ez_app *app, void *ctx);\nint %s(ez_app *app, void *ctx)\n{\n"
                   "    (void)app;\n    (void)ctx;\n", reg, reg);
    for (size_t i = 0; i < nfiles; i++) {
        const csp_file *f = &files[i];
        if (f->page) {
            route(out, f, M_GET, "EZ_GET");
            route(out, f, M_POST, "EZ_POST");
            route(out, f, M_PUT, "EZ_PUT");
            route(out, f, M_PATCH, "EZ_PATCH");
            route(out, f, M_DELETE, "EZ_DELETE");
        }
        if (f->status_page)
            sb_printf(out, "    if (ez_status_pages(app, csp_page_%s, ctx) != 0)\n        return -1;\n", f->ident);
    }
    sb_puts(out, "    return 0;\n}\n");

    /* Replace the reset marks with #line directives for the output file. */
    sbuf fixed = { 0 };
    size_t line = 1;
    for (size_t i = 0; i < out->len;) {
        const char *nl = memchr(out->p + i, '\n', out->len - i);
        size_t end = nl ? (size_t)(nl - out->p) + 1 : out->len;
        if (end - i == sizeof RESET_MARK && memcmp(out->p + i, RESET_MARK, sizeof RESET_MARK - 1) == 0) {
            sb_printf(&fixed, "#line %zu ", line + 1);
            put_c_path(&fixed, out_path);
            sb_puts(&fixed, "\n");
        } else {
            sb_add(&fixed, out->p + i, end - i);
        }
        line++;
        i = end;
    }
    free(out->p);
    *out = fixed;
}

static void usage(FILE *fp)
{
    fprintf(fp, "Usage: ez_cspc -o OUT.c [--base DIR] [--register NAME] FILE.csp...\n"
                "  -o OUT.c          the C file to write\n"
                "  --base DIR        page names are file paths relative to DIR (default: file names)\n"
                "  --register NAME   name of the generated register function (default ez_pages_register)\n");
}

int main(int argc, char **argv)
{
    const char *out_path = NULL, *base = NULL, *reg = "ez_pages_register";
    int first = argc;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-o") && i + 1 < argc) {
            out_path = argv[++i];
        } else if (!strcmp(argv[i], "--base") && i + 1 < argc) {
            base = argv[++i];
        } else if (!strcmp(argv[i], "--register") && i + 1 < argc) {
            reg = argv[++i];
        } else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
            usage(stdout);
            return 0;
        } else if (argv[i][0] == '-') {
            usage(stderr);
            return 2;
        } else {
            first = i;
            break;
        }
    }
    if (!out_path || first >= argc) {
        usage(stderr);
        return 2;
    }
    bool reg_ok = is_ident_start(reg[0]);
    for (const char *q = reg; *q; q++)
        reg_ok = reg_ok && is_ident_char(*q);
    if (!reg_ok) {
        fprintf(stderr, "ez_cspc: --register needs a C identifier\n");
        return 2;
    }

    nfiles = (size_t)(argc - first);
    files = xrealloc(NULL, nfiles * sizeof *files);
    memset(files, 0, nfiles * sizeof *files);
    for (size_t i = 0; i < nfiles; i++) {
        csp_file *f = &files[i];
        f->path = argv[first + (int)i];
        const char *rel = f->path;
        size_t bl = base ? strlen(base) : 0;
        while (bl > 1 && base[bl - 1] == '/')
            bl--;
        if (base && strncmp(rel, base, bl) == 0 && rel[bl] == '/')
            rel += bl + 1;
        else if (!base && strrchr(rel, '/'))
            rel = strrchr(rel, '/') + 1;
        while (rel[0] == '.' && rel[1] == '/')
            rel += 2;
        size_t n = strlen(rel);
        if (n < 5 || strcmp(rel + n - 4, ".csp") != 0) {
            fprintf(stderr, "ez_cspc: %s: page files must end in .csp\n", f->path);
            return 2;
        }
        f->name = xstrndup(rel, n - 4);
        f->ident = xstrndup(f->name, n - 4);
        for (char *q = f->ident; *q; q++)
            if (!is_ident_char(*q))
                *q = '_';
        for (size_t j = 0; j < i; j++) {
            if (!strcmp(files[j].ident, f->ident)) {
                fprintf(stderr, "ez_cspc: %s and %s would both be called %s; rename one\n",
                        files[j].path, f->path, f->ident);
                return 2;
            }
        }
        load(f);
        parse_markup(f, false, 0);
        flush_text(f);
        if (f->page && f->params)
            fail(f, 0, "a page with @page can't have @params; only partials take parameters");
        if (f->status_page && f->params)
            fail(f, 0, "a @status_page can't have @params");
    }
    for (size_t i = 0; i < nrefs; i++) {
        const csp_file *from = &files[refs[i].file];
        const csp_file *to = find_file(refs[i].name);
        if (!to)
            fail(from, refs[i].pos, "no page file called '%s' (expected %s.csp)", refs[i].name, refs[i].name);
        if (refs[i].layout && to->params)
            fail(from, refs[i].pos, "'%s' takes @params, so it can't be used as a layout", refs[i].name);
        if (refs[i].layout && !to->is_layout)
            fail(from, refs[i].pos, "'%s' never calls @render_body(), so it can't be used as a layout", refs[i].name);
    }
    /* @layout means something for pages, status pages and layouts (which nest); in a partial it
     * would be silently ignored, so it's an error. Layouts that lead back to themselves would
     * recurse forever. */
    for (size_t i = 0; i < nfiles; i++) {
        const csp_file *f = &files[i];
        if (!f->layout)
            continue;
        if (!f->page && !f->status_page && !f->is_layout)
            fail(f, f->layout_pos, "@layout only works in a page, a status page or another layout; a partial is "
                                   "rendered inside whatever calls it");
        const csp_file *at = find_file(f->layout);
        for (size_t steps = 0; at; steps++) {
            if (at == f || steps > nfiles)
                fail(f, f->layout_pos, "layout '%s' leads back to '%s', so it would never finish", f->layout, f->name);
            at = at->layout ? find_file(at->layout) : NULL;
        }
    }

    sbuf out = { 0 };
    generate(&out, out_path, reg);
    sbuf tmp_path = { 0 };
    sb_printf(&tmp_path, "%s.tmp", out_path);
    FILE *fp = fopen(tmp_path.p, "wb");
    if (!fp || fwrite(out.p, 1, out.len, fp) != out.len || fclose(fp) != 0) {
        fprintf(stderr, "ez_cspc: can't write %s: %s\n", tmp_path.p, strerror(errno));
        return 1;
    }
    int rc = 0;
    if (rename(tmp_path.p, out_path) != 0) {
        fprintf(stderr, "ez_cspc: can't rename %s to %s: %s\n", tmp_path.p, out_path, strerror(errno));
        remove(tmp_path.p);
        rc = 1;
    }
    free(out.p);
    free(tmp_path.p);
    return rc;
}
