# ezweb

A small, fast web application framework in C for Linux servers, shaped like ASP.NET Core with
Razor Pages: pages are HTML with C in them, compiled to native code when you build. `ezweb` is a
working name.

ezweb is **source-available** under the Apache License 2.0 with the Commons Clause: you may use,
change and share it, but not sell it. See [Licence](#licence).

Nearly everything planned is built: pages, databases, sign-in, HTTPS, WebSockets and a reverse proxy
for moving an existing app across one page at a time. Still to come are WebAssembly extensions and a
benchmark against ASP.NET Core (see the [roadmap](#roadmap)). Every change is built and tested on
x86-64 and 64-bit Arm.

The full documentation is in [docs/](docs), a site that is itself an ezweb app: build and run
it to read it (see [docs/README.md](docs/README.md)). [examples/demo](examples/demo) is a
complete example app.

## What it does

For your app:

- **Pages** (`.csp` files): HTML with C in it, in the style of ASP.NET Razor pages, compiled to
  C by `ez_cspc` at build time, so the whole site is one native program.
  - `@page "/jobs/:id" GET POST` makes a file a route; `@{ }`, `@if`, `@for`, `@while` mix in C.
  - `@value`, `@a.b->c[i]`, `@(expression)` are HTML-escaped; only `@raw(...)` isn't.
  - Layouts (which can nest), sections, partials with typed parameters, and a status page for
    errors.
  - Mistakes are build errors with `file:line:column`, and the generated C carries `#line`
    directives, so C compiler errors point at the `.csp` file too.
- **Routing** by method and pattern:
  - `/jobs/:id` captures a parameter, which arrives already percent-decoded.
  - `/files/*rest` captures the rest of the path.
  - Wrong methods get `405` with an `Allow` header.
  - HEAD uses the GET route when there's no HEAD route.
- **Requests and responses**: form fields, cookies, per-request items for passing data from
  middleware to pages, redirects (`ez_res_redirect`), error responses (`ez_res_error`) through
  an app-wide status page, `Set-Cookie` with safe defaults (`HttpOnly`, `SameSite=Lax`), and
  typed writers (`ez_res_out`). Responses too big for memory, or that aren't all there yet, go in
  pieces at the client's pace (`ez_res_stream`).
- **Middleware** (`ez_use`, `ez_call_next`) in the style of ASP.NET Core's `app.Use`. Headers
  set before calling the next step survive error responses, so security headers appear on
  error pages too.
- **Static files**
  - Sent with `sendfile`, with `ETag` and `304 Not Modified`.
  - A directory URL redirects to its trailing-slash form, which then serves `index.html`.
  - Dotfiles, `..` and encoded tricks like `%2e%2e` or `%2f` are refused. Files are opened
    with `openat2(RESOLVE_BENEATH)`, so the kernel also refuses any symlink that leads outside
    the directory.
- **Run modes**: handlers wait inline by default; in coroutine mode
  (`ez_set_run_mode(app, EZ_RUN_COROUTINE, 0)`) the same code pauses only the waiting request,
  with no `async`/`await`. Callback style (`ez_res_defer`, `ez_watch_fd`) works in both.
- **Databases** (`<ez/db.h>`): pools, `$1` parameters, transactions, migrations, a per-query
  timeout, and the same code in every run mode. Drivers are add-on libraries:
  - `ez_sqlite`: SQLite in WAL mode, with each connection on its own thread in coroutine mode;
  - `ez_pg`: PostgreSQL over its wire protocol, with no libpq and no threads; SCRAM logins, and
    `postgres://` addresses;
  - `ez_pg_tls`: TLS for that, with a database on another machine. The server's certificate is
    checked unless you say otherwise, and channel binding ties the login to it.

  `ez_sqlc` turns named queries in `.sql` files into typed C functions, checked against the
  schema at build time.
- **Security** (`<ez/security.h>`): sessions shared by every worker, sign-in and roles,
  `ez_protect` for paths, CSRF tokens and same-site checks, rate limits per client or per key,
  and `--trust-proxy`. The `ez_password` add-on hashes with Argon2id (libsodium) on a thread of
  its own.
- **HTTPS** (the `ez_tls` add-on, OpenSSL 3): TLS 1.2 and 1.3 with AEAD ciphers only. The
  private key stays in a small sandboxed process that signs handshakes for the workers, so a
  bug in a worker can't leak it. AES-GCM comes first on processors with AES instructions,
  ChaCha20-Poly1305 on those without (the Raspberry Pi 4). Session tickets shared by every
  worker, `SIGHUP` reloads of renewed certificates, `--http-port` redirects with ACME
  challenges for certbot, HSTS, `Secure` cookies, and kernel TLS where the module is loaded.
- **WebSockets** (`<ez/websocket.h>`): RFC 6455, with topics that reach clients on every worker
  through shared memory, origin checks, and callbacks that may wait in coroutine mode.
- **Reverse proxy** (`<ez/proxy.h>`): requests ezweb has no route for go to an app behind it, so that
  one can move across a page at a time. Answers of any size go through at the visitor's pace, and so
  do WebSockets; a form is never sent twice; and who's signed in can be passed on in a header.
- **Dev mode** (`--dev`): the server restarts in place when the program is rebuilt, keeping the
  port open, and pages in the browser reload themselves; static file changes reload them
  straight away.

Underneath:

- **Processes**
  - A master process starts one worker per CPU core. All workers share the listening socket, so
    each new connection goes to one free worker.
  - A crashed worker is replaced automatically.
  - `SIGHUP` restarts the workers one generation at a time without dropping requests.
  - `SIGTERM` or `SIGINT` stop the server gracefully: requests already in progress are allowed
    to finish.
- **Sandboxed workers** (`ez_sandbox`): a seccomp filter (no `execve`, no new processes, no
  `ptrace`, mounts or namespaces) and Landlock limiting files to what the app allows.
- **HTTP/1.1**
  - Keep-alive and pipelining.
  - Bodies with `Content-Length` or chunked encoding, and `Expect: 100-continue`.
  - HEAD requests, and HTTP/1.0 clients.
- **Hard limits on everything**:
  - header size, header count, body size, response size and per-request memory;
  - connections per worker;
  - time allowed for headers, body, idle keep-alive, writes and shutdown.

  A slow client ("slowloris") is cut off after the header timeout, no matter how slowly it
  dribbles bytes. One that stops taking what it's being sent is cut off after the write timeout,
  and the kernel checks on quiet connections, in case the other end has lost its network.
- **Safe defaults**
  - Response header values containing line breaks are refused, which blocks header injection.
  - Requests with both `Content-Length` and `Transfer-Encoding`, or more than one of either, are
    refused (request smuggling).
  - Every response of yours carries `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` and
    `Referrer-Policy: same-origin`. Those of an app behind the proxy keep their own headers.
  - `--user` drops root after binding the port.
- **Logging**: one access-log line per request, with control characters stripped so log lines
  can't be forged.

The core has no third-party dependencies. Add-ons that wrap other software (SQLite, libsodium,
OpenSSL) are separate libraries, built only when that software is installed.

Its HTTP parser is its own. It reads RFC 9112 strictly and refuses anything another server or proxy
might read differently, which is how request smuggling works. Requests that arrive whole, as nearly
all do, are split in one pass with AVX2 or SSE2 on x86-64 and NEON on 64-bit Arm. It's fuzzed side by
side against [llhttp](https://github.com/nodejs/llhttp), the parser used by Node.js, and was two to
three times as fast on typical requests on the machine it was measured on
([figures](#fuzzing-and-benchmark)).

## Building

The framework targets Linux. On Windows, build it in WSL. It's tested on Debian 13 with GCC 14 and
Clang 19, and Ubuntu 24.04 with GCC 13 and Clang 18 works too.

```sh
sudo apt install build-essential cmake ninja-build clang
git clone https://github.com/Austayo/ezweb.git
cd ezweb
cmake --preset debug && cmake --build --preset debug && ctest --preset debug
cmake --preset release && cmake --build --preset release
```

The first build, with the sanitizers, is for developing and testing, and the second is the one to run.

| Preset    | What it's for                                                                   |
|-----------|---------------------------------------------------------------------------------|
| `debug`   | GCC with AddressSanitizer and UndefinedBehaviorSanitizer. Use while developing. |
| `release` | Optimised build with `_FORTIFY_SOURCE=3`, full RELRO, PIE and stack protection. |
| `clang`   | Clang with the sanitizers, to catch what GCC misses.                            |
| `fuzz`    | The libFuzzer harnesses (Clang only).                                           |

Warnings are errors in every preset. Configure with `-DEZ_WERROR=OFF` to turn that off.
`-DEZ_SIMD=OFF` builds the byte scanning in plain C only, without SSE2, AVX2 or NEON.

Optional software, each skipped (with a message) when it isn't installed:

| Install                         | Builds                                                    |
|---------------------------------|-----------------------------------------------------------|
| `libsqlite3-dev`                | the `ez_sqlite` add-on, `ez_sqlc`, and their tests        |
| `libsodium-dev`                 | the `ez_password` add-on (Argon2id) and its test          |
| `libssl-dev`                    | the `ez_tls` (HTTPS) and `ez_pg_tls` add-ons, their tests |
| `postgresql`                    | the tests of `ez_pg` and `ez_pg_tls` with a real server   |
| `pkg-config libllhttp-dev`      | the comparisons with llhttp: fuzzing and the benchmark    |

The PostgreSQL add-on itself needs nothing extra.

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
      --request-memory N      memory one request may use, query results included
      --header-timeout MS     time allowed to send a request's headers (default 10000)
      --trust-proxy           behind a reverse proxy on this machine
      --tls-cert FILE         serve HTTPS with this certificate chain (needs the ez_tls add-on)
      --tls-key FILE          the certificate's private key
      --dev                   restart on rebuild, reload pages in the browser
      --no-sandbox            run workers without the sandbox the app asked for
  -q, --quiet                 no access log
```

Sizes take a `k` or `m` suffix.

Restart the workers with `kill -HUP <master pid>` and stop the server with `kill <master pid>`
(or Ctrl+C).

## The demo app

[`examples/demo`](examples/demo) is a fuller example: Bluegum Hardware, a made-up hardware shop, which
shows pages and everything around them in one small app (search, filters and paging, forms with
validation, cookies and a one-time message, a nested layout, partials, middleware, a JSON handler,
error pages). Its smoke test drives all of it over HTTP. See
[examples/demo/README.md](examples/demo/README.md).

## Writing an app

```c
#include <ez/ez.h>

static int hello(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;                              /* the last argument of ez_route(): not used here */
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

### Moving an existing app

To move a web app to ezweb one page at a time, put ezweb in front of it. What has a route is ezweb's,
and everything else still comes from the old app:

```c
#include <ez/proxy.h>

static int setup(ez_app *app)
{
    if (ez_route(app, EZ_GET, "/jobs", jobs_page, NULL) != 0)   /* moved already */
        return -1;
    return ez_proxy(app, "/", "http://127.0.0.1:5000", NULL);   /* the rest */
}
```

The docs' Reverse proxy page ([docs/pages/proxy.csp](docs/pages/proxy.csp)) has what the old app gets to
see, and what to take care of.

### Where things are

The core API is in [include/ez/ez.h](include/ez/ez.h), with databases, security, WebSockets,
the proxy and the sandbox in the other headers in [include/ez](include/ez), and the add-ons' headers
in [addons](addons). How memory works:

- Everything about a request is valid until its handler returns.
- `ez_req_alloc` gives the handler memory that is freed automatically when the request ends.
- `setup` runs once, in the master, before the workers start. The workers are forked from the
  master, so each one starts with its own copy of whatever `setup` created. A change one worker
  makes later is not seen by the others; sessions, rate limits and WebSocket topics are shared
  through memory ezweb sets up for them.
- `setup` also runs before `--user` drops root, so it can open files that only root can read.

## Tests

`ctest` runs twenty suites (fewer when optional software is missing). The first three:

- **Unit tests** ([tests/unit.c](tests/unit.c)) cover:
  - the parser, with requests whole and in every possible split, which have to come to the same, and
    RFC 9112 read strictly:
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

The others, most of which start a real server:

| Suite                     | What it tests                                                                    |
|---------------------------|----------------------------------------------------------------------------------|
| `async`, `stream`         | the run modes; responses in pieces, and clients that stall or vanish             |
| `proxy`, `proxy_ws`       | the reverse proxy, with an app behind it that does all it shouldn't; and the whole `websocket` suite through it |
| `db_unit`, `db`           | the database layer with SQLite                                                   |
| `queries`, `sqlc`         | generated query code, and `ez_sqlc`'s error messages                             |
| `pg`, `pg_real`, `pg_tls` | the PostgreSQL add-on: against a stand-in server; against a real one, which the test starts for itself; and over TLS, with someone in between who listens in or plays the server |
| `security`, `password`    | sessions across workers, sign-in, CSRF, rate limits; password hashing            |
| `websocket`               | a hand-written client: framing, errors, publishing across workers, shutdown      |
| `tls`                     | an OpenSSL client: versions, ciphers, both key types, tickets across workers, reloads, redirects, and the key's absence from every worker's memory |
| `sandbox`                 | what a worker may and may not do                                                 |
| `dev`                     | reloading and restarting                                                         |

### Fuzzing and benchmark

```sh
cmake --preset fuzz && cmake --build --preset fuzz
build/fuzz/fuzz_http -max_total_time=600 fuzz/corpus-run fuzz/corpus
```

- [fuzz_http](fuzz/fuzz_http.c) feeds arbitrary bytes through the parser, path splitting, routing,
  query, form and cookie reading, static path checks and response headers. It checks that a request
  comes to the same whole and in pieces, that a static path never contains `..` or a dotfile, that a
  response never contains a bare CR or LF, and more.
- [fuzz_diff](fuzz/fuzz_diff.c) gives the same bytes to ezweb's parser and llhttp. Every request ezweb
  accepts, llhttp must also accept, ending at the same byte, with the same method, target, headers and
  body. ezweb may refuse more than llhttp does, never less.
- [fuzz_response](fuzz/fuzz_response.c) does both for the parser that reads the answers of an app behind
  the proxy.
- [fuzz_ws](fuzz/fuzz_ws.c) is for the WebSocket frame reader: the frames it sends back, and its UTF-8
  check.

The benchmark, `build/release/ez_bench` ([bench/parser_bench.c](bench/parser_bench.c)), times the parsers
against llhttp with each kind of SIMD, and HTML escaping. In nanoseconds per request, on a 2.3 GHz Xeon:

| Request         | Bytes | llhttp | ezweb, AVX2 |
|-----------------|------:|-------:|------------:|
| curl GET        |    78 |    233 |         101 |
| browser GET     |   770 |    998 |         336 |
| form POST       |   324 |    381 |         164 |
| chunked POST    |   161 |    277 |         155 |
| 4 KB of cookies | 4,220 |  1,730 |         247 |

The rest of the figures, and how they were taken, are on the docs' Testing page
([docs/pages/testing.csp](docs/pages/testing.csp)).

## Layout

```
include/ez/ez.h        core API; db.h, security.h, websocket.h, proxy.h and more beside it
src/master.c           command line, listening socket, worker supervision, restarts
src/worker.c           event loop: connections, timeouts, writing responses, draining
src/http_parser.c      strict HTTP/1.1 request parser with size limits
src/http_response.c    and one for responses, for the proxy
src/proxy.c            the reverse proxy
src/scan.c             byte scanning with SSE2, AVX2 or NEON, and plain C (with scan_head.h)
src/request.c          request accessors, query strings, path splitting
src/response.c         response building and serialisation
src/router.c           route patterns and matching
src/pipeline.c         middleware, handlers, error responses and the status page
src/view.c             what pages hand their layouts: body, sections, values
src/static.c           static files
src/arena.c, buf.c     per-request memory and bounded buffers
src/util.c             escaping, header validation, logging, clocks
src/coro.c             coroutines for the coroutine run mode
src/db.c               database pools, run modes, transactions, migrations
src/security.c         sessions, sign-in, CSRF, rate limits
src/crypto.c           SHA-1, SHA-256, HMAC, PBKDF2, base64, SipHash
src/websocket.c        WebSocket frames, topics, publishing across workers
src/sandbox.c          seccomp filter and Landlock
src/dev.c              --dev: watching files, restarting, the reload script
addons/sqlite/         the SQLite driver
addons/pg/             the PostgreSQL driver, and TLS for it
addons/password/       Argon2id password hashing
addons/tls/            HTTPS with OpenSSL, and the key process
tools/ez_cspc.c        the page compiler (.csp to C)
tools/ez_sqlc.c        named SQL queries to typed C functions
cmake/EzPages.cmake    ez_add_pages() for CMake
cmake/EzQueries.cmake  ez_add_queries() for CMake
examples/hello/        a small example app without pages
examples/demo/         the demo app (its own CMake project)
docs/                  the documentation site (its own CMake project)
tests/, fuzz/, bench/  tests, fuzzing and the parser benchmark
```

## Roadmap

1. **Server core**: done.
2. **Pages and pipeline**: done. `.csp` pages compiled to C, layouts, sections, partials,
   status pages, middleware, forms, cookies, redirects.
3. **Data**: done. Run modes, the database driver interface, the SQLite add-on, typed query
   code generation and migrations.
4. **Security**: done. Sessions, Argon2id passwords, CSRF protection, rate limiting,
   seccomp/Landlock sandboxing of workers, and HTTPS through OpenSSL with the private key held
   in a separate, sandboxed process, using AES-GCM where the processor has AES instructions and
   ChaCha20-Poly1305 where it doesn't (the Raspberry Pi 4).
5. **Live updates and extensions**: WebSockets, dev mode and the reverse proxy are built. Still to
   come: WebAssembly extensions (WAMR).
6. **Postgres and benchmark**: the PostgreSQL add-on is built, with TLS. Still to come: a benchmark
   against an equivalent ASP.NET Core app on a Cortex-A72 (Raspberry Pi 4).

## Licence

Copyright 2026 Aidan Heaslip. Licensed under the [Apache License 2.0](LICENSE) with the
[Commons Clause](https://commonsclause.com/) License Condition v1.0.

You may use, copy, change and share ezweb under the Apache License's terms. The Commons Clause
removes the right to sell it: to provide others, for a fee, a product or service whose value
derives entirely or substantially from ezweb's functionality (including hosting, consulting or
support related to it). Because of that condition, ezweb is source-available rather than open
source.

**You may sell what you build with ezweb.** Selling an app or website built with ezweb, being paid
to build one, or charging to host or support one is not selling ezweb, and the copyright holder
will not treat it as such. What is ruled out is selling ezweb itself, or something whose value is
ezweb, such as a renamed copy or a paid ezweb hosting or support service. The [LICENSE](LICENSE) file
has the full terms; the documentation's Licence page explains them in plain language.

ezweb includes no code from other projects. Its differential fuzzer and benchmark compare it
with [llhttp](https://github.com/nodejs/llhttp) (MIT), using the copy installed on your system.
