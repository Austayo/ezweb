/* The Argon2id add-on: hashing and checking directly, then in a coroutine-mode server, where a slow
 * hash must not hold up the worker's other requests.
 *
 * Usage: ez_password_test path/to/ez_password_app */
#include "testlib.h"

#include <ez/password.h>

static void test_hash_and_verify(void)
{
    char h1[EZ_PASSWORD_HASH_MAX], h2[EZ_PASSWORD_HASH_MAX];
    CHECK(ez_password_hash("correct horse", h1) == 0);
    CHECK(strncmp(h1, "$argon2id$v=19$m=19456,t=2,p=1$", 31) == 0);
    CHECK(ez_password_hash("correct horse", h2) == 0 && strcmp(h1, h2) != 0); /* salted */
    CHECK(ez_password_verify(h1, "correct horse"));
    CHECK(ez_password_verify(h2, "correct horse"));
    CHECK(!ez_password_verify(h1, "correct horsE"));
    CHECK(!ez_password_verify(h1, ""));
    CHECK(!ez_password_verify("$argon2id$garbage", "correct horse"));
    CHECK(ez_password_check(h1, "correct horse") == 1);
    CHECK(ez_password_check(h1, "wrong") == 0 && ez_password_check(NULL, "wrong") == 0);
    CHECK(!ez_password_needs_rehash(h1));

    /* An unknown user takes about as long as a real check, and fails. */
    uint64_t t0 = now_ms();
    CHECK(!ez_password_verify(h1, "wrong"));
    uint64_t real = now_ms() - t0;
    t0 = now_ms();
    CHECK(!ez_password_verify(NULL, "wrong"));
    uint64_t fake = now_ms() - t0;
    printf("     (a check took %llu ms; one for nobody %llu ms)\n", (unsigned long long)real,
           (unsigned long long)fake);
    CHECK(fake * 3 >= real);

    /* Changing the cost marks old hashes for rehashing. */
    CHECK(ez_password_set_cost(0, 1 << 20, 1) == -1);
    CHECK(ez_password_set_cost(1, 1024, 1) == -1);
    CHECK(ez_password_set_cost(1, 1 << 20, 0) == -1);
    CHECK(ez_password_set_cost(1, 1 << 20, 1) == 0);
    CHECK(ez_password_needs_rehash(h1));
    CHECK(ez_password_verify(h1, "correct horse")); /* old hashes still check */
    char h3[EZ_PASSWORD_HASH_MAX];
    CHECK(ez_password_hash("x", h3) == 0 && strstr(h3, "m=1024,t=1") && !ez_password_needs_rehash(h3));
    CHECK(ez_password_needs_rehash("$argon2i$v=19$m=1024,t=1,p=1$c29tZXNhbHQ$aGFzaA"));
    CHECK(ez_password_needs_rehash(NULL));
}

/* Starts a slow /hash, then checks that /fast answers while it runs. */
static void test_server_keeps_serving(void)
{
    client slow;
    CHECK(client_open(&slow));
    CHECK(client_send(&slow, "GET /hash HTTP/1.1\r\nHost: t\r\n\r\n"));
    sleep_ms(30);
    uint64_t t0 = now_ms();
    resp r;
    CHECK(get("/fast", &r) && r.status == 200);
    uint64_t fast = now_ms() - t0;
    resp_free(&r);
    CHECK(client_read(&slow, &r, false) && r.status == 200 && body_has(&r, "match"));
    uint64_t slow_ms = now_ms() - t0;
    resp_free(&r);
    client_close(&slow);
    printf("     (/fast took %llu ms while /hash took %llu ms)\n", (unsigned long long)fast,
           (unsigned long long)slow_ms);
    CHECK(fast * 4 < slow_ms);
}

/* Several at once in one worker, every one with the right password: each waits its turn. */
static void test_several_at_once(void)
{
    enum { N = 6 };
    client c[N];
    for (int i = 0; i < N; i++)
        CHECK(client_open(&c[i]) && client_send(&c[i], "GET /hash HTTP/1.1\r\nHost: t\r\n\r\n"));
    for (int i = 0; i < N; i++) {
        resp r;
        CHECK(client_read(&c[i], &r, false) && r.status == 200 && r.body && strcmp(r.body, "match\n") == 0);
        resp_free(&r);
        client_close(&c[i]);
    }
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s path/to/ez_password_app\n", argv[0]);
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    RUN(test_hash_and_verify);

    port = pick_port();
    char port_s[16];
    snprintf(port_s, sizeof port_s, "%u", port);
    char *const args[] = { argv[1], (char *)"--bind", (char *)"127.0.0.1", (char *)"--port", port_s,
                           (char *)"--workers", (char *)"1", (char *)"--quiet", NULL };
    if (start_server_args(args, "password-server.log")) {
        RUN(test_server_keeps_serving);
        RUN(test_several_at_once);
        CHECK(stop_server(5000) == 0);
    } else {
        CHECK(!"the server didn't start; see password-server.log");
    }
    printf("%d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
