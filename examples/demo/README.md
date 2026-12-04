# ezweb demo: Bluegum Hardware

A small but complete web app built with [ezweb](../..), to show the framework working. Bluegum
Hardware is a made-up hardware shop: a catalogue you can search, filter, sort and page through,
product pages, a quote builder that works out GST, and settings kept in cookies. Its "About this
demo" pages map each framework feature to the file that uses it.

The app is one native program. Its pages are `.csp` files compiled to C at build time, and it
sends no JavaScript and a strict content security policy.

## Build and run

Build in Linux (on Windows, in WSL2) with the same tools as ezweb (see
[../../README.md](../../README.md)), plus Python 3 for the test:

```sh
cd examples/demo
cmake --preset release && cmake --build --preset release
build/release/ezweb-demo --port 8080
```

Then open <http://localhost:8080/>. Start it from the `examples/demo` directory, or set `DEMO_WWW` to the
path of `www/`, so it finds the stylesheet. Every ezweb option works (`--help`).

## Test

```sh
cmake --preset debug && cmake --build --preset debug && ctest --preset debug
```

The debug build runs with AddressSanitizer and UndefinedBehaviorSanitizer. The smoke test
([tests/smoke.py](tests/smoke.py)) starts the server and:

- follows every link from the home page, checking status codes, balanced HTML, one `<h1>` per
  page, the layout, and the security and timing headers;
- checks search, category filters, sorting and paging against the JSON API;
- posts quotes and compares the subtotal, GST and total with its own sums, then tries bad
  quantities (expecting 422 with the rows marked);
- saves and clears settings, checking the 303 redirects, the cookies, the one-time message, and
  that a name like `<script>` comes back escaped;
- checks the 404, 405 and 500 pages, `HEAD`, static files and the health check;
- fails if the server logs an error or a sanitizer reports a problem.

## What's where

| Feature | See it | Source |
|---|---|---|
| Pages with routes and route parameters | `/products/7`, `/hello/world` | `pages/products/show.csp`, `pages/hello.csp` |
| Query strings: search, filter, sort, pages | `/products` | `pages/products/index.csp` |
| Forms, validation, status 422 | `/quote` | `pages/quote.csp` |
| Post, redirect, get, with a one-time message | `/settings` | `pages/settings.csp`, `src/web.c` |
| Cookies | `/settings` | `pages/settings.csp`, `src/web.c` |
| A layout, and a nested layout | every page; `/about/*` | `pages/layout.csp`, `pages/about/layout.csp` |
| Sections | the home page banner; a product page's `<meta>` | `pages/index.csp`, `pages/products/show.csp` |
| Partials with parameters | cards, prices, stock, pager, menu links | `pages/parts/` |
| A status page for errors | `/products/9999`, `/boom` | `pages/error.csp` |
| Middleware and request items | security headers, timing, preferences | `src/web.c`, `src/main.c` |
| Handlers in plain C | `/api/products`, `/health`, `/boom` | `src/main.c` |
| Static files | the stylesheet and logo | `www/` |

```
pages/layout.csp          the site layout: header, menu, flash message, footer
pages/about/layout.csp    a layout inside it, adding the About section's side menu
pages/parts/              partials: product card, price, stock, pager, menu link, flash message
pages/error.csp           the status page for 404, 405 and 500
src/store.c               the catalogue (a table in C), search, sorting, GST and money formatting
src/web.c                 middleware and helpers: security headers, timing, cookies, encoding
src/main.c                the JSON API, health check, a failing route, and setup
www/                      the stylesheet and logo
tests/smoke.py            the smoke test
```

## Notes

- **Money is in whole cents.** Prices are stored excluding GST, and GST (10%) is rounded to the
  nearest cent once, on the quote's subtotal.
- **No database yet.** The catalogue is a table in C and quotes aren't saved. Data storage comes
  in a later ezweb milestone.
- **No sign-in or CSRF tokens yet** (ezweb milestone 4). The settings form only changes the
  visitor's own cookies, and `SameSite=Lax` stops other sites posting it with them, but run the
  demo on your own machine or a trusted network.
- **Each worker counts on its own.** The request counter in the footer lives in one worker
  process's memory, which is the point of the request inspector at `/about/request`.
