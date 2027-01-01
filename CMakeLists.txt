cmake_minimum_required(VERSION 3.25)
project(ezweb VERSION 0.2.0 LANGUAGES C)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(EZ_SANITIZE "Build with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(EZ_FUZZ "Build the libFuzzer targets only (needs clang)" OFF)
option(EZ_WERROR "Treat warnings as errors" ON)
option(EZ_SIMD "Use SSE2/AVX2 or NEON to scan requests and escape HTML (OFF: plain C everywhere)" ON)

include(CheckPIESupported)
check_pie_supported()
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# Cross-compiling, pkg-config has to look for the target's packages, where Debian puts them. Left to
# itself it finds the build machine's OpenSSL. A toolchain that says where to look is left alone.
if(CMAKE_CROSSCOMPILING AND CMAKE_LIBRARY_ARCHITECTURE AND NOT DEFINED ENV{PKG_CONFIG_LIBDIR}
   AND NOT DEFINED ENV{PKG_CONFIG_SYSROOT_DIR})
  set(ENV{PKG_CONFIG_LIBDIR} "/usr/lib/${CMAKE_LIBRARY_ARCHITECTURE}/pkgconfig:/usr/share/pkgconfig")
endif()

# ezweb has no third-party dependencies. llhttp (Node.js's HTTP parser) is used only by the
# differential fuzzer and the parser benchmark, which compare ezweb's parser with it.
find_package(PkgConfig)
if(PkgConfig_FOUND)
  pkg_check_modules(LLHTTP IMPORTED_TARGET libllhttp)
endif()

# Warnings and hardening shared by every target.
add_library(ez_flags INTERFACE)
target_compile_definitions(ez_flags INTERFACE _GNU_SOURCE _FILE_OFFSET_BITS=64)
target_compile_options(ez_flags INTERFACE
  -Wall -Wextra -Wpedantic -Wshadow -Wformat=2 -Wstrict-prototypes -Wmissing-prototypes
  -Wvla -Wimplicit-fallthrough -Wundef -Wpointer-arith -Wwrite-strings
  -fstack-protector-strong -fstack-clash-protection)
if(EZ_WERROR)
  target_compile_options(ez_flags INTERFACE -Werror)
endif()
if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
  target_compile_options(ez_flags INTERFACE -fcf-protection=full)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
  # Pointer authentication / BTI. The Cortex-A72 runs these as no-ops; newer cores enforce them.
  target_compile_options(ez_flags INTERFACE -mbranch-protection=standard)
endif()
# _FORTIFY_SOURCE needs optimisation and fights with the sanitizers, so it's for optimised builds only.
if(NOT CMAKE_BUILD_TYPE STREQUAL "Debug" AND NOT EZ_SANITIZE AND NOT EZ_FUZZ)
  target_compile_options(ez_flags INTERFACE -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3)
endif()
target_link_options(ez_flags INTERFACE -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack)
if(EZ_SANITIZE)
  target_compile_options(ez_flags INTERFACE
    -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
  target_link_options(ez_flags INTERFACE -fsanitize=address,undefined)
endif()
if(EZ_FUZZ)
  target_compile_options(ez_flags INTERFACE
    -fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
  target_link_options(ez_flags INTERFACE -fsanitize=address,undefined)
endif()

add_library(ez STATIC
  src/arena.c
  src/buf.c
  src/util.c
  src/scan.c
  src/http_parser.c
  src/http_response.c
  src/request.c
  src/response.c
  src/router.c
  src/static.c
  src/view.c
  src/pipeline.c
  src/proxy.c
  src/coro.c
  src/crypto.c
  src/db.c
  src/security.c
  src/websocket.c
  src/sandbox.c
  src/dev.c
  src/worker.c
  src/master.c)
target_include_directories(ez PUBLIC include PRIVATE src)
target_link_libraries(ez PRIVATE ez_flags)
# Shared-memory locks use pthreads, which glibc 2.34 and later keep in libc itself.
find_package(Threads)
if(Threads_FOUND)
  target_link_libraries(ez PUBLIC Threads::Threads)
endif()
if(NOT EZ_SIMD)
  target_compile_definitions(ez PRIVATE EZ_NO_SIMD)
endif()

# Add-on libraries: each is built only when what it wraps is installed, and an app links only the
# ones it uses. ezweb itself needs nothing but libc.
find_package(SQLite3 QUIET)
if(SQLite3_FOUND AND Threads_FOUND)
  add_library(ez_sqlite STATIC addons/sqlite/ez_sqlite.c)
  target_include_directories(ez_sqlite PUBLIC addons/sqlite/include)
  target_link_libraries(ez_sqlite PUBLIC ez SQLite::SQLite3 Threads::Threads PRIVATE ez_flags)
else()
  message(STATUS "SQLite not found: skipping ez_sqlite (apt install libsqlite3-dev)")
endif()
# Postgres: the driver speaks the wire protocol itself, so it needs nothing installed.
add_library(ez_pg STATIC addons/pg/ez_pg.c)
target_include_directories(ez_pg PUBLIC addons/pg/include PRIVATE addons/pg)
target_link_libraries(ez_pg PUBLIC ez PRIVATE ez_flags)
# Password hashing (Argon2id) with libsodium.
find_path(SODIUM_INCLUDE_DIR sodium.h)
find_library(SODIUM_LIBRARY sodium)
if(SODIUM_INCLUDE_DIR AND SODIUM_LIBRARY AND Threads_FOUND)
  add_library(ez_password STATIC addons/password/ez_password.c)
  target_include_directories(ez_password PUBLIC addons/password/include PRIVATE ${SODIUM_INCLUDE_DIR})
  target_link_libraries(ez_password PUBLIC ez ${SODIUM_LIBRARY} Threads::Threads PRIVATE ez_flags)
else()
  message(STATUS "libsodium not found: skipping ez_password (apt install libsodium-dev)")
endif()
# HTTPS with OpenSSL 3, the private key in a process of its own.
find_package(OpenSSL 3.0 QUIET)
if(OPENSSL_FOUND)
  add_library(ez_tls STATIC addons/tls/ez_tls.c addons/tls/keyproc.c addons/tls/keyprov.c)
  target_include_directories(ez_tls PUBLIC addons/tls/include PRIVATE addons/tls)
  target_link_libraries(ez_tls PUBLIC ez OpenSSL::SSL OpenSSL::Crypto PRIVATE ez_flags)
  # Postgres over TLS: what ez_pg does without, so that it needs nothing installed.
  add_library(ez_pg_tls STATIC addons/pg/ez_pg_tls.c)
  target_include_directories(ez_pg_tls PRIVATE addons/pg)
  target_link_libraries(ez_pg_tls PUBLIC ez_pg OpenSSL::SSL OpenSSL::Crypto PRIVATE ez_flags)
else()
  message(STATUS "OpenSSL 3 not found: skipping ez_tls and ez_pg_tls (apt install libssl-dev)")
endif()

if(EZ_FUZZ)
  add_executable(fuzz_http fuzz/fuzz_http.c)
  target_include_directories(fuzz_http PRIVATE src)
  target_link_libraries(fuzz_http PRIVATE ez ez_flags)
  target_link_options(fuzz_http PRIVATE -fsanitize=fuzzer)
  add_executable(fuzz_ws fuzz/fuzz_ws.c)
  target_include_directories(fuzz_ws PRIVATE src)
  target_link_libraries(fuzz_ws PRIVATE ez ez_flags)
  target_link_options(fuzz_ws PRIVATE -fsanitize=fuzzer)
  add_executable(fuzz_response fuzz/fuzz_response.c)
  target_include_directories(fuzz_response PRIVATE src)
  target_link_libraries(fuzz_response PRIVATE ez ez_flags)
  target_link_options(fuzz_response PRIVATE -fsanitize=fuzzer)
  if(LLHTTP_FOUND)
    target_link_libraries(fuzz_response PRIVATE PkgConfig::LLHTTP)
    target_compile_definitions(fuzz_response PRIVATE EZ_HAVE_LLHTTP)
    add_executable(fuzz_diff fuzz/fuzz_diff.c fuzz/ref_llhttp.c)
    target_include_directories(fuzz_diff PRIVATE src)
    target_link_libraries(fuzz_diff PRIVATE ez ez_flags PkgConfig::LLHTTP)
    target_link_options(fuzz_diff PRIVATE -fsanitize=fuzzer)
  else()
    message(STATUS "libllhttp not found: skipping fuzz_diff (apt install libllhttp-dev)")
  endif()
  return()
endif()

# The page compiler. It runs at build time, so a cross build needs a native copy (EZ_CSPC).
set(EZ_CSPC "" CACHE FILEPATH "An ez_cspc built for the build machine, for cross-compiling")
if(NOT EZ_CSPC)
  add_executable(ez_cspc tools/ez_cspc.c)
  target_link_libraries(ez_cspc PRIVATE ez_flags)
endif()
include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/EzPages.cmake)

# The typed query generator. It checks queries with SQLite, so it's built when SQLite is installed;
# a cross build needs a native copy (EZ_SQLC).
set(EZ_SQLC "" CACHE FILEPATH "An ez_sqlc built for the build machine, for cross-compiling")
if(NOT EZ_SQLC AND SQLite3_FOUND)
  add_executable(ez_sqlc tools/ez_sqlc.c)
  target_link_libraries(ez_sqlc PRIVATE SQLite::SQLite3 ez_flags)
endif()
include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/EzQueries.cmake)

# Examples and tests are only built when ezweb is the top-level project, not when an app pulls
# it in with add_subdirectory().
option(EZ_BUILD_EXAMPLES "Build the example apps" ${PROJECT_IS_TOP_LEVEL})
if(EZ_BUILD_EXAMPLES)
  add_executable(hello examples/hello/hello.c)
  target_link_libraries(hello PRIVATE ez ez_flags)
endif()

if(PROJECT_IS_TOP_LEVEL)
  include(CTest)
endif()
if(PROJECT_IS_TOP_LEVEL AND BUILD_TESTING AND EZ_BUILD_EXAMPLES)
  add_executable(ez_unit tests/unit.c)
  target_include_directories(ez_unit PRIVATE src)
  target_link_libraries(ez_unit PRIVATE ez ez_flags)
  add_test(NAME unit COMMAND ez_unit)

  set(test_pages tests/pages/layout.csp tests/pages/hello.csp tests/pages/list.csp
                 tests/pages/item.csp tests/pages/error.csp tests/pages/form.csp
                 tests/pages/parts/badge.csp tests/pages/admin.csp tests/pages/admin_home.csp)
  add_executable(ez_pages_test tests/pages_test.c)
  target_include_directories(ez_pages_test PRIVATE src)
  target_link_libraries(ez_pages_test PRIVATE ez ez_flags)
  ez_add_pages(ez_pages_test BASE tests/pages REGISTER test_pages_register PAGES ${test_pages})
  if(EZ_CSPC)
    add_test(NAME pages COMMAND ez_pages_test ${EZ_CSPC})
  else()
    add_test(NAME pages COMMAND ez_pages_test $<TARGET_FILE:ez_cspc>)
  endif()

  # Compares the parser with llhttp; built only where libllhttp-dev is installed. Not a test.
  if(LLHTTP_FOUND)
    add_executable(ez_bench bench/parser_bench.c fuzz/ref_llhttp.c)
    target_include_directories(ez_bench PRIVATE src)
    target_link_libraries(ez_bench PRIVATE ez ez_flags PkgConfig::LLHTTP)
  endif()

  # The run modes: a test app with waiting and deferred handlers, and the test that drives it.
  add_executable(ez_async_app tests/async_app.c)
  target_link_libraries(ez_async_app PRIVATE ez ez_flags)
  add_executable(ez_async_test tests/async_test.c)
  target_link_libraries(ez_async_test PRIVATE ez_flags)
  add_test(NAME async COMMAND ez_async_test $<TARGET_FILE:ez_async_app>)
  set_tests_properties(async PROPERTIES TIMEOUT 120)

  # Responses in pieces: framing, clients that stall or vanish, producers that fail, stopping.
  add_executable(ez_stream_app tests/stream_app.c)
  target_link_libraries(ez_stream_app PRIVATE ez ez_flags)
  add_executable(ez_stream_test tests/stream_test.c)
  target_link_libraries(ez_stream_test PRIVATE ez_flags)
  add_test(NAME stream COMMAND ez_stream_test $<TARGET_FILE:ez_stream_app>)
  set_tests_properties(stream PROPERTIES TIMEOUT 120)

  # The reverse proxy, with an app behind it that does all it shouldn't.
  add_executable(ez_proxy_app tests/proxy_app.c)
  target_link_libraries(ez_proxy_app PRIVATE ez ez_flags)
  add_executable(ez_proxy_test tests/proxy_test.c)
  target_link_libraries(ez_proxy_test PRIVATE ez_flags)
  add_test(NAME proxy COMMAND ez_proxy_test $<TARGET_FILE:ez_proxy_app>)
  set_tests_properties(proxy PROPERTIES TIMEOUT 120)
  add_test(NAME proxy_ws COMMAND ez_ws_test $<TARGET_FILE:ez_ws_app> $<TARGET_FILE:ez_proxy_app>)
  set_tests_properties(proxy_ws PROPERTIES TIMEOUT 120)

  # The database layer, with SQLite: in one process, then through a server in every run mode.
  if(TARGET ez_sqlite)
    add_executable(ez_db_unit tests/db_unit.c)
    target_include_directories(ez_db_unit PRIVATE src)
    target_link_libraries(ez_db_unit PRIVATE ez ez_sqlite ez_flags)
    add_test(NAME db_unit COMMAND ez_db_unit)
    set_tests_properties(db_unit PROPERTIES TIMEOUT 120)
    add_executable(ez_db_app tests/db_app.c)
    target_link_libraries(ez_db_app PRIVATE ez ez_sqlite ez_flags)
    add_executable(ez_db_test tests/db_test.c)
    target_link_libraries(ez_db_test PRIVATE ez_flags)
    add_test(NAME db COMMAND ez_db_test $<TARGET_FILE:ez_db_app>)
    set_tests_properties(db PROPERTIES TIMEOUT 180)

    # Typed queries: the generated code, and the generator's error messages.
    add_executable(ez_queries_test tests/queries_test.c)
    target_include_directories(ez_queries_test PRIVATE src)
    target_link_libraries(ez_queries_test PRIVATE ez ez_sqlite ez_flags)
    target_compile_definitions(ez_queries_test PRIVATE
                               EZ_TEST_SCHEMA="${CMAKE_CURRENT_SOURCE_DIR}/tests/queries/schema")
    ez_add_queries(ez_queries_test SCHEMA tests/queries/schema NAME shop_queries QUERIES tests/queries/shop.sql)
    add_test(NAME queries COMMAND ez_queries_test)
    if(TARGET ez_sqlc)
      add_executable(ez_sqlc_test tests/sqlc_test.c)
      target_link_libraries(ez_sqlc_test PRIVATE ez_flags)
      add_test(NAME sqlc COMMAND ez_sqlc_test $<TARGET_FILE:ez_sqlc>)
    endif()
  endif()

  # Postgres, against a pretend server (tests/pg_fake.c), so it runs where Postgres isn't installed.
  add_executable(ez_pg_fake tests/pg_fake.c)
  target_include_directories(ez_pg_fake PRIVATE addons/pg)
  target_link_libraries(ez_pg_fake PRIVATE ez_pg ez_flags)
  add_executable(ez_pg_app tests/pg_app.c)
  target_link_libraries(ez_pg_app PRIVATE ez_pg ez_flags)
  if(TARGET ez_pg_tls)
    target_link_libraries(ez_pg_app PRIVATE ez_pg_tls)
    target_compile_definitions(ez_pg_app PRIVATE EZ_TEST_PG_TLS)
  endif()
  add_executable(ez_pg_test tests/pg_test.c)
  target_include_directories(ez_pg_test PRIVATE src addons/pg)
  target_link_libraries(ez_pg_test PRIVATE ez_pg ez_flags m)
  add_test(NAME pg COMMAND ez_pg_test $<TARGET_FILE:ez_pg_fake> $<TARGET_FILE:ez_pg_app>)
  set_tests_properties(pg PROPERTIES TIMEOUT 120)

  # And against a real one, which the test starts for itself. Debian keeps the server out of PATH, in
  # a folder for each version: the newest is used.
  file(GLOB pg_dirs /usr/lib/postgresql/*/bin)
  list(SORT pg_dirs COMPARE NATURAL ORDER DESCENDING)
  find_program(EZ_POSTGRES postgres HINTS ${pg_dirs} DOC "PostgreSQL's server, for the pg_real test")
  if(EZ_POSTGRES)
    cmake_path(GET EZ_POSTGRES PARENT_PATH pg_bin)
    add_executable(ez_pg_real_test tests/pg_real_test.c)
    target_include_directories(ez_pg_real_test PRIVATE src)
    target_link_libraries(ez_pg_real_test PRIVATE ez_pg ez_flags m)
    add_test(NAME pg_real COMMAND ez_pg_real_test ${pg_bin} $<TARGET_FILE:ez_pg_app>)
    set_tests_properties(pg_real PROPERTIES TIMEOUT 120)
    if(TARGET ez_pg_tls)
      add_executable(ez_pg_tls_test tests/pg_tls_test.c)
      target_include_directories(ez_pg_tls_test PRIVATE src)
      target_link_libraries(ez_pg_tls_test PRIVATE ez_pg_tls ez_flags)
      add_test(NAME pg_tls COMMAND ez_pg_tls_test ${pg_bin} $<TARGET_FILE:ez_pg_app>)
      set_tests_properties(pg_tls PROPERTIES TIMEOUT 120)
    endif()
  else()
    message(STATUS "PostgreSQL's server not found: skipping the pg_real and pg_tls tests (apt install postgresql)")
  endif()

  # Sessions, signing in, CSRF and rate limits, through a server with several workers.
  add_executable(ez_security_app tests/security_app.c)
  target_link_libraries(ez_security_app PRIVATE ez ez_flags)
  add_executable(ez_security_test tests/security_test.c)
  target_link_libraries(ez_security_test PRIVATE ez_flags)
  add_test(NAME security COMMAND ez_security_test $<TARGET_FILE:ez_security_app>)
  set_tests_properties(security PROPERTIES TIMEOUT 120)

  # WebSockets: framing, closing, publishing across workers, waiting callbacks.
  add_executable(ez_ws_app tests/ws_app.c)
  target_link_libraries(ez_ws_app PRIVATE ez ez_flags)
  add_executable(ez_ws_test tests/ws_test.c)
  target_link_libraries(ez_ws_test PRIVATE ez_flags)
  add_test(NAME websocket COMMAND ez_ws_test $<TARGET_FILE:ez_ws_app>)
  set_tests_properties(websocket PROPERTIES TIMEOUT 120)

  # HTTPS: handshakes, ciphers, the key process, tickets across workers, reloading, redirects.
  if(TARGET ez_tls)
    add_executable(ez_tls_app tests/tls_app.c)
    target_link_libraries(ez_tls_app PRIVATE ez_tls ez ez_flags)
    add_executable(ez_tls_test tests/tls_test.c)
    target_link_libraries(ez_tls_test PRIVATE OpenSSL::SSL OpenSSL::Crypto ez_flags)
    add_test(NAME tls COMMAND ez_tls_test $<TARGET_FILE:ez_tls_app>)
    set_tests_properties(tls PROPERTIES TIMEOUT 180)
  endif()

  # The sandbox: refused system calls, files in and out of the allowed paths, --no-sandbox.
  add_executable(ez_sandbox_app tests/sandbox_app.c)
  target_link_libraries(ez_sandbox_app PRIVATE ez ez_flags)
  if(TARGET ez_sqlite)
    target_link_libraries(ez_sandbox_app PRIVATE ez_sqlite)
    target_compile_definitions(ez_sandbox_app PRIVATE EZ_TEST_SQLITE)
  endif()
  add_executable(ez_sandbox_test tests/sandbox_test.c)
  target_link_libraries(ez_sandbox_test PRIVATE ez_flags)
  add_test(NAME sandbox COMMAND ez_sandbox_test $<TARGET_FILE:ez_sandbox_app>)
  set_tests_properties(sandbox PROPERTIES TIMEOUT 120)

  # --dev: the reload script, reloading on static changes, restarting on a rebuild.
  add_executable(ez_dev_app tests/dev_app.c)
  target_link_libraries(ez_dev_app PRIVATE ez ez_flags)
  add_executable(ez_dev_app2 tests/dev_app.c)
  target_link_libraries(ez_dev_app2 PRIVATE ez ez_flags)
  target_compile_definitions(ez_dev_app2 PRIVATE DEV_VERSION=2)
  add_executable(ez_dev_test tests/dev_test.c)
  target_link_libraries(ez_dev_test PRIVATE ez ez_flags)
  add_test(NAME dev COMMAND ez_dev_test $<TARGET_FILE:ez_dev_app> $<TARGET_FILE:ez_dev_app2>)
  set_tests_properties(dev PROPERTIES TIMEOUT 120)

  if(TARGET ez_password)
    add_executable(ez_password_app tests/password_app.c)
    target_link_libraries(ez_password_app PRIVATE ez_password ez_flags)
    add_executable(ez_password_test tests/password_test.c)
    target_link_libraries(ez_password_test PRIVATE ez_password ez_flags)
    add_test(NAME password COMMAND ez_password_test $<TARGET_FILE:ez_password_app>)
    set_tests_properties(password PROPERTIES TIMEOUT 180)
  endif()

  add_executable(ez_itest tests/itest.c)
  target_link_libraries(ez_itest PRIVATE ez_flags)
  add_test(NAME integration
           COMMAND ez_itest $<TARGET_FILE:hello>)
  set_tests_properties(integration PROPERTIES TIMEOUT 120)
endif()
