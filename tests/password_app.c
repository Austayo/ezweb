/* A coroutine-mode app whose /hash route hashes and checks a password with a deliberately high
 * cost, while /fast answers at once. Used by password_test.c. */
#include <ez/ez.h>
#include <ez/password.h>

static char stored[EZ_PASSWORD_HASH_MAX];

static int fast_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    (void)ctx;
    return ez_res_puts(res, "fast\n");
}

static int hash_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    (void)ctx;
    return ez_res_puts(res, ez_password_verify(stored, "hunter2") ? "match\n" : "no match\n");
}

static int setup(ez_app *app)
{
    /* Hashed during setup, before the workers start: the add-on works there too. */
    if (ez_password_set_cost(4, 64u * 1024 * 1024, 1) != 0 || ez_password_hash("hunter2", stored) != 0)
        return -1;
    if (ez_set_run_mode(app, EZ_RUN_COROUTINE, 0) != 0 || ez_route(app, EZ_GET, "/fast", fast_page, NULL) != 0 ||
        ez_route(app, EZ_GET, "/hash", hash_page, NULL) != 0)
        return -1;
    return 0;
}

int main(int argc, char **argv)
{
    return ez_main(argc, argv, setup);
}
