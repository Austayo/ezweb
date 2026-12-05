/* Tests the C that ez_sqlc generates from tests/queries/shop.sql, against SQLite. */
#include "ez_internal.h"
#include "testlib.h"

#include <ez/sqlite.h>

#include "shop_queries.h"

typedef struct fake {
    ez_req req;
    ez_arena arena;
} fake;

static fake f;
static ez_db *db;

static void test_one(void)
{
    add_customer_row added;
    CHECK(add_customer(&f.req, db, EZ_LIT("Ann"), NULL, true, &added) == 1 && added.id == 1);
    ez_str phone = EZ_LIT("0400 000 000");
    CHECK(add_customer(&f.req, db, EZ_LIT("Bob"), &phone, false, &added) == 1 && added.id == 2);

    customer_by_id_row c;
    CHECK(customer_by_id(&f.req, db, 1, &c) == 1);
    CHECK(c.id == 1 && ez_str_eq(c.name, "Ann") && c.phone_is_null && c.vip);
    CHECK(customer_by_id(&f.req, db, 2, &c) == 1);
    CHECK(ez_str_eq(c.phone, "0400 000 000") && !c.phone_is_null && !c.vip);
    CHECK(customer_by_id(&f.req, db, 99, &c) == 0);
    /* :one needs a request, for the text to live in. */
    CHECK(customer_by_id(NULL, db, 1, &c) == -1);

    customer_count_row n;
    CHECK(customer_count(&f.req, db, &n) == 1 && n.n == 2);
}

static void test_exec_and_many(void)
{
    double price = 12.5;
    ez_str photo = { "\x89PNG", 4 };
    CHECK(add_job(&f.req, db, 1, EZ_LIT("Hem trousers"), &price, NULL) == 1);
    CHECK(add_job(&f.req, db, 1, EZ_LIT("Zip"), NULL, &photo) == 1);
    CHECK(add_job(&f.req, db, 2, EZ_LIT("Patch"), NULL, NULL) == 1);
    /* :exec works without a request too. */
    CHECK(add_job(NULL, db, 2, EZ_LIT("Button"), NULL, NULL) == 1);
    /* A failure is -1, with the reason. */
    CHECK(add_job(&f.req, db, 999, EZ_LIT("Nobody's"), NULL, NULL) == -1);
    CHECK(strstr(ez_db_error(&f.req), "FOREIGN KEY") != NULL);

    open_jobs_row *jobs;
    CHECK(open_jobs(&f.req, db, 1, &jobs) == 2);
    CHECK(ez_str_eq(jobs[0].title, "Hem trousers") && jobs[0].price == 12.5 && !jobs[0].price_is_null);
    CHECK(jobs[0].photo_is_null && ez_str_eq(jobs[0].customer, "Ann"));
    CHECK(ez_str_eq(jobs[1].title, "Zip") && jobs[1].price_is_null && !jobs[1].photo_is_null);
    CHECK(jobs[1].photo.len == 4 && memcmp(jobs[1].photo.ptr, "\x89PNG", 4) == 0);

    job_totals_row t;
    CHECK(job_totals(&f.req, db, 1, &t) == 1 && t.jobs == 2 && t.total == 12.5 && !t.total_is_null);
    CHECK(job_totals(&f.req, db, 99, &t) == 1 && t.jobs == 0 && t.total_is_null);

    CHECK(finish_jobs(&f.req, db, 1) == 2);
    CHECK(open_jobs(&f.req, db, 1, &jobs) == 0 && jobs == NULL);
    CHECK(open_jobs(&f.req, db, 2, &jobs) == 2);
}

static void test_positional(void)
{
    search_customers_row *found;
    CHECK(search_customers(&f.req, db, EZ_LIT("A%"), &found) == 1 && ez_str_eq(found[0].name, "Ann"));
    CHECK(search_customers(&f.req, db, EZ_LIT("%"), &found) == 2);
    CHECK(search_customers(&f.req, db, EZ_LIT("Z%"), &found) == 0);
}

int main(void)
{
    char dir[] = "/tmp/ez-queries-XXXXXX";
    if (!mkdtemp(dir))
        return 1;
    char path[128];
    snprintf(path, sizeof path, "%s/shop.db", dir);

    static ez_app app;
    db = ez_db_add(&app, ez_sqlite_driver(), path, 2);
    if (!db || ez_db_migrate(db, EZ_TEST_SCHEMA) != 0)
        return 1;
    memset(&f, 0, sizeof f);
    ez_arena_init(&f.arena, 1024 * 1024);
    f.req.arena = &f.arena;

    RUN(test_one);
    RUN(test_exec_and_many);
    RUN(test_positional);

    ez_req_run_on_end(&f.req);
    ez_arena_free(&f.arena);
    ez_db_free_all(&app);
    char p[160];
    const char *files[] = { "shop.db", "shop.db-wal", "shop.db-shm" };
    for (int i = 0; i < 3; i++) {
        snprintf(p, sizeof p, "%s/%s", dir, files[i]);
        unlink(p);
    }
    rmdir(dir);
    printf("%d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
