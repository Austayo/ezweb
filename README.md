# ezweb

A small, fast web application framework in C for Linux servers, shaped like ASP.NET Core with
Razor Pages: pages are HTML with C in them, compiled to native code when you build. `ezweb` is a
working name.

ezweb is **source-available** under the Apache License 2.0 with the Commons Clause: you may use,
change and share it, but not sell it. See [Licence](#licence).

Status: **milestone 2 of 6**. Milestone 1 was the HTTP server core: processes, connections,
parsing, routing, static files and limits. Milestone 2 added Razor-style pages compiled to C,
layouts, middleware, error pages, forms and cookies. The database layer and security features
are still to come (see the roadmap below).

The full documentation is in [docs/](docs), a site that is itself an ezweb app: build and run
it to read it (see [docs/README.md](docs/README.md)). [examples/demo](examples/demo) is a
complete example app.

## What works now

- **Pages** (`.csp` files): HTML with C in it, in the style of ASP.NET Razor pages, compiled to
  C by `ez_cspc` at build time, so the whole site is one native program.
  - `@page "/jobs/:id" GET POST` makes a file a route; `@{ }`, `@if`, `@for`, `@while` mix in C.
  - `@value`, `@a.b->c[i]`, `@(expression)` are HTML-escaped; only `@raw(...)` isn't.
  - Layouts (which can nest), sections, partials with typed parameters, and a status page for
    errors.
  - Mistakes are build errors with `file:line:column`, and the generated C carries `#line`
    directives, so C compiler errors point at the `.csp` file too.
- **Middleware** (`ez_use`, `ez_call_next`) in the style of ASP.NET Core's `app.Use`. Headers
  set before calling the next step survive error responses, so security headers appear on
  error pages too.
- **Requests and responses**: form fields, cookies, per-request items for passing data from
  middleware to pages, redirects (`ez_res_redirect`), error responses (`ez_res_error`) through
  an app-wide status page, `Set-Cookie` with safe defaults (`HttpOnly`, `SameSite=Lax`), and
  typed writers (`ez_res_out`).

- **Processes**
  - A master process starts one worker per CPU core. All workers share the listening socket, so
    each new connection goes to one free worker.
  - A crashed worker is replaced automatically.
  - `SIGHUP` restarts the workers one generation at a time without dropping requests.
  - `SIGTERM` or `SIGINT` stop the server gracefully: requests already in progress are allowed
    to finish.
- **HTTP/1.1**
  - Keep-alive and pipelining.
  - Bodies with `Content-Length` or chunked encoding, and `Expect: 100-continue`.
  - HEAD requests, and HTTP/1.0 clients.
- **Routing** by method and pattern:
  - `/jobs/:id` captures a parameter, which arrives already percent-decoded.
  - `/files/*rest` captures the rest of the path.
  - Wrong methods get `405` with an `Allow` header.
  - HEAD uses the GET route when there's no HEAD route.
- **Static files**
  - Sent with `sendfile`, with `ETag` and `304 Not Modified`.
  - A directory URL redirects to its trailing-slash form, which then serves `index.html`.
  - Dotfiles, `..` and encoded tricks like `%2e%2e` or `%2f` are refused. Files are opened
    with `openat2(RESOLVE_BENEATH)`, so the kernel also refuses any symlink that leads outside
    the directory.
- **Hard limits on everything**:
  - header size, header count, body size, response size and per-request memory;
  - connections per worker;
  - time allowed for headers, body, idle keep-alive, writes and shutdown.

  A slow client ("slowloris") is cut off after the header timeout, no matter how slowly it
  dribbles bytes.
- **Safe defaults**
  - Response header values containing line breaks are refused, which blocks header injection.
  - Requests with both `Content-Length` and `Transfer-Encoding`, or with two different
    `Content-Length`s, are rejected (request smuggling).
  - Every response carries `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` and
    `Referrer-Policy: same-origin`.
  - `--user` drops root after binding the port.
- **Logging**: one access-log line per request, with control characters stripped so log lines
  can't be forged.

ezweb has no third-party dependencies. Its HTTP parser is its own: it reads RFC 9112 strictly
and refuses anything another server or proxy might read differently, which is how request
smuggling works. It checks the longest parts of each request 16 or 32 bytes at a time, with
SSE2 or AVX2 on x86-64 and NEON on 64-bit Arm, and is fuzzed side by side against
[llhttp](https://github.com/nodejs/llhttp), the parser used by Node.js.

## Building

The framework targets Linux. On Windows, build it in WSL. These instructions were tested on
Debian 13 under WSL2, with GCC 14 and Clang 19.

```sh
sudo apt install build-essential cmake ninja-build clang
git clone https://github.com/Austayo/ezweb.git
cd ezweb
cmake --preset debug && cmake --build --preset debug && ctest --preset debug
```

| Preset    | What it's for                                                                   |
|-----------|---------------------------------------------------------------------------------|
| `debug`   | GCC with AddressSanitizer and UndefinedBehaviorSanitizer. Use while developing. |
| `release` | Optimised build with `_FORTIFY_SOURCE=3`, full RELRO, PIE and stack protection. |
| `clang`   | Clang with the sanitizers, to catch what GCC misses.                            |
| `fuzz`    | The libFuzzer harnesses (Clang only).                                           |

Warnings are errors in every preset. Configure with `-DEZ_WERROR=OFF` to turn that off.
`-DEZ_SIMD=OFF` builds the byte scanning in plain C only, without SSE2, AVX2 or NEON.

The parser comparison fuzzer and the benchmark also need llhttp, which ezweb itself doesn't
use: `sudo apt install pkg-config libllhttp-dev`. Without it, they are skipped.

## Running the example

```sh
cd examples/hello
../../build/release/hello --port 8080
```

Then open <http://localhost:8080/>. Run `hello --help` for every option. The ones you'll use
most:

```
  -b, --bind ADDR             address to listen on (default 0.0.0.0)
  -p, --port PORT             port to listen on (default 8080)
  -w, --workers N             worker processes (default: one per CPU)
  -u, --user NAME             user to switch to after binding (when started as root)
      --max-body-bytes N      request body (default 1m)
      --header-timeout MS     time allowed to send a request's headers (default 10000)
  -q, --quiet                 no access log
```

Sizes take a `k` or `m` suffix.

Restart the workers with `kill -HUP <master pid>` and stop the server with `kill <master pid>`
(or Ctrl+C).

## The demo app

[`examples/demo`](examples/demo) is a fuller example: Bluegum Hardware, a made-up hardware shop that uses
every feature in one small app (search, filters and paging, forms with validation, cookies and a
one-time message, a nested layout, partials, middleware, a JSON handler, error pages). Its smoke
test drives all of it over HTTP. See [examples/demo/README.md](examples/demo/README.md).

## Writing an app

```c
#include <ez/ez.h>

static int hello(ez_req *req, ez_res *res, void *ctx)
{
    ez_str name = EZ_LIT("stranger");
    ez_req_param(req, "name", &name);
    ez_res_header(res, "Content-Type", "text/html; charset=utf-8");
    ez_res_puts(res, "<p>Hello, ");
    ez_res_html(res, name.ptr, name.len);   /* escapes < > & " ' */
    return ez_res_puts(res, "!</p>");
}

static int setup(ez_app *app)
{
    if (ez_route(app, EZ_GET, "/hello/:name", hello, NULL) != 0)
        return -1;
    return ez_static(app, "/static", "www");
}

int main(int argc, char **argv)
{
    return ez_main(argc, argv, setup);
}
```

A handler returns 0 (or any non-negative value) when the response is ready, or a negative value
for an internal error, which sends 500 through the status page.

The same page as a `.csp` file, with a layout:

```
@page "/hello/:name"
@layout layout
@{
    ez_str name = EZ_LIT("stranger");
    ez_req_param(req, "name", &name);
    ez_view_set(view, "title", "Hello");
}
<p>Hello, @name!</p>
```

Pages are compiled by `ez_add_pages()` in CMake (from [cmake/EzPages.cmake](cmake/EzPages.cmake)),
which runs `ez_cspc` and adds the generated C to your program:

```cmake
add_subdirectory(../ezweb ezweb)
add_executable(myapp src/main.c)
target_link_libraries(myapp PRIVATE ez ez_flags)
file(GLOB_RECURSE PAGES CONFIGURE_DEPENDS pages/*.csp)
ez_add_pages(myapp BASE pages REGISTER app_pages_register PAGES ${PAGES})
```

`setup` then calls `app_pages_register(app, NULL)`, which adds a route for every page. When
cross-compiling, build `ez_cspc` for the build machine first and pass `-DEZ_CSPC=/path/to/ez_cspc`.

The whole public API is in [include/ez/ez.h](include/ez/ez.h). How memory works:

- Everything about a request is valid until its handler returns.
- `ez_req_alloc` gives the handler memory that is freed automatically when the request ends.
- `setup` runs once, in the master, before the workers start. The workers are forked from the
  master, so each one starts with its own copy of whatever `setup` created. A change one worker
  makes later is not seen by the others.
- `setup` also runs before `--user` drops root, so it can open files that only root can read.

## Tests

`ctest` runs three suites:

- **Unit tests** ([tests/unit.c](tests/unit.c)) cover:
  - the parser, with every request fed in every possible split, and RFC 9112 read strictly:
    bare CR or LF, folded headers, conflicting or malformed `Content-Length` and
    `Transfer-Encoding`, chunk-size and chunk-extension tricks;
  - the SSE2, AVX2 and NEON scanning, checked against plain C for every byte value at every
    position (each version this processor has);
  - pipelining, bodies and limits;
  - request-smuggling and header-injection attempts;
  - the router, query strings, static path checks, and response building.
- **Page tests** ([tests/pages_test.c](tests/pages_test.c)) compile the pages in
  [tests/pages](tests/pages) with `ez_cspc` and drive requests through the parser, router and
  pipeline. They check:
  - exact output, whitespace included, and escaping;
  - layouts (nested too), sections, partials and the status page;
  - middleware order, and which headers survive an error;
  - forms, redirects, cookies and their validation, and request items;
  - `ez_cspc`'s error messages and positions for broken pages, and its `#line` directives.
- **Integration tests** ([tests/itest.c](tests/itest.c)) start the example app as a real server
  on a random port and talk to it over TCP. They cover:
  - pages, HTML escaping, keep-alive, pipelining, HEAD and HTTP/1.0;
  - static files: ETags, redirects, a 3 MB file, and twelve path-traversal and symlink-escape
    attempts;
  - POST bodies and `100-continue`;
  - the 413, 431 and 400 error paths;
  - slowloris and idle timeouts;
  - killing a worker mid-request;
  - two rolling restarts under constant load from four clients, which must not drop a single
    request;
  - a graceful stop with a request in flight.

  The server's log is left in `build/<preset>/itest-server.log`.

Fuzzing ([fuzz/fuzz_http.c](fuzz/fuzz_http.c)):

```sh
cmake --preset fuzz && cmake --build --preset fuzz
build/fuzz/fuzz_http -max_total_time=600 fuzz/corpus-run fuzz/corpus
```

The harness feeds arbitrary bytes, split into arbitrary reads, through the parser, path
splitting, routing, query, form and cookie reading, static path checks and response headers. It checks invariants along the way,
such as:

- a static path never contains `..` or a dotfile;
- a response never contains a bare CR or LF.

Differential fuzzing ([fuzz/fuzz_diff.c](fuzz/fuzz_diff.c)) runs ezweb's parser and llhttp
on the same bytes. Every request ezweb accepts, llhttp must also accept, ending at the same byte,
with the same method, target, headers and body. ezweb may refuse more than llhttp does, never
less:

```sh
build/fuzz/fuzz_diff -max_total_time=600 fuzz/corpus-diff fuzz/corpus
```

The benchmark ([bench/parser_bench.c](bench/parser_bench.c)) times the parser with each scan
version against llhttp, and HTML escaping: `build/release/ez_bench`. On a Ryzen 7 5800X ezweb
parsed the test requests 1.2 to 4.9 times as fast as llhttp; the figures are on the docs site's
Testing page ([docs/pages/testing.csp](docs/pages/testing.csp)).

## Layout

```
include/ez/ez.h        public API
src/master.c           command line, listening socket, worker supervision, restarts
src/worker.c           event loop: connections, timeouts, writing responses, draining
src/http_parser.c      strict HTTP/1.1 request parser with size limits
src/scan.c             byte scanning with SSE2, AVX2 or NEON, and plain C
src/request.c          request accessors, query strings, path splitting
src/response.c         response building and serialisation
src/router.c           route patterns and matching
src/pipeline.c         middleware, handlers, error responses and the status page
src/view.c             what pages hand their layouts: body, sections, values
src/static.c           static files
src/arena.c, buf.c     per-request memory and bounded buffers
src/util.c             escaping, header validation, logging, clocks
tools/ez_cspc.c        the page compiler (.csp to C)
cmake/EzPages.cmake    ez_add_pages() for CMake
examples/hello/        a small example app without pages
examples/demo/         the demo app (its own CMake project)
docs/                  the documentation site (its own CMake project)
tests/, fuzz/, bench/  tests, fuzzing and the parser benchmark
```

## Roadmap

1. **Server core**: done.
2. **Pages and pipeline**: done. `.csp` pages compiled to C, layouts, sections, partials,
   status pages, middleware, forms, cookies, redirects. Not yet: reloading changed pages
   without a restart during development.
3. **Data**: an async database driver interface. SQLite is built in; external SQL servers plug
   in as drivers. Also typed query code generation and migrations.
4. **Security**: sessions, Argon2id passwords, CSRF protection, rate limiting, TLS with the
   private key held in a separate process, and seccomp/Landlock sandboxing of workers. TLS will
   come from a mature library, not new code, using the processor's AES instructions where it
   has them and ChaCha20-Poly1305 where it doesn't (the Raspberry Pi 4 has none).
5. **Extensibility**: WebSockets, WebAssembly plugins (WAMR), and a reverse proxy so an
   existing web app can run behind ezweb and move across one page at a time.
6. **Postgres driver**, and a benchmark against an equivalent ASP.NET Core app on a Cortex-A72.

## Licence

Copyright 2026 Aidan Heaslip. Licensed under the [Apache License 2.0](LICENSE) with the
[Commons Clause](https://commonsclause.com/) License Condition v1.0.

You may use, copy, change and share ezweb under the Apache License's terms. The Commons Clause
removes the right to sell it: to provide others, for a fee, a product or service whose value
derives entirely or substantially from ezweb's functionality (including hosting, consulting or
support related to it). Because of that condition, ezweb is source-available rather than open
source. The [LICENSE](LICENSE) file has the full terms; the documentation's Licence page explains
them in plain language.

ezweb includes no code from other projects. Its differential fuzzer and benchmark compare it
with [llhttp](https://github.com/nodejs/llhttp) (MIT), using the copy installed on your system.
