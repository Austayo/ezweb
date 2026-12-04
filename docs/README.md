# ezweb documentation

The documentation for ezweb: getting started, a guide to each part of the framework, the API
reference, the roadmap and the licence. The site is itself an ezweb app: every page is a `.csp`
file compiled into the server at build time. It uses no JavaScript, and sends a strict content
security policy.

## Build and run

Build in Linux (on Windows, in WSL2), with the same tools as ezweb (see
[../README.md](../README.md)) plus Python 3 for the test:

```sh
cd docs
cmake --preset release && cmake --build --preset release
build/release/ezweb-docs --port 8080
```

Then open <http://localhost:8080/>. Start it from the `docs` directory, or set `DOCS_WWW` to
the path of `www/`, so it finds the stylesheet. Every ezweb option works (`--help`).

## Test

```sh
cmake --preset debug && cmake --build --preset debug && ctest --preset debug
```

The smoke test ([tests/smoke.py](tests/smoke.py)) starts the server, follows every link from
every page, and fails on a broken link or anchor, unbalanced HTML, a page without exactly one
`<h1>`, missing escaping on the search and error pages, a wrong theme cookie, or errors in the
server's log. The debug build runs with AddressSanitizer and UndefinedBehaviorSanitizer.

## Layout

```
pages/layout.csp       the layout every page renders inside: top bar, sidebar, pager
pages/error.csp        the status page for 404, 405 and 500
pages/search.csp       search over titles, summaries and keywords
pages/*.csp            the content pages
src/site.c             the table of contents: order, titles, summaries, keywords, status
src/main.c             middleware (security headers, theme), the theme switcher, static files
www/                   the stylesheet and logo
tests/smoke.py         the smoke test
```

## Adding a page

1. Create `pages/<name>.csp` starting with `@page "/<name>"` and `@layout layout`.
2. Add an entry for it in `src/site.c`, where its position sets its place in the sidebar and in
   the previous / next links. The layout takes the title and summary from there.
3. Write a literal `@` as `@@`. An `@` straight after a letter or digit, as in an email address,
   needs no escaping unless a `(` follows it. Escape `<`, `>` and `&` in code samples.
4. Rebuild and run `ctest`.
