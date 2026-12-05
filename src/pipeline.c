/* The request pipeline: middleware around the handler, failures turned into 500, and the status
 * page handler writing the body of error responses. */
#include "ez_internal.h"

int ez_use(ez_app *app, ez_middleware fn, void *ctx)
{
    if (!app || !fn || app->nmiddleware >= EZ_MAX_MIDDLEWARE)
        return -1;
    app->middleware[app->nmiddleware].fn = fn;
    app->middleware[app->nmiddleware].ctx = ctx;
    app->nmiddleware++;
    return 0;
}

int ez_status_pages(ez_app *app, ez_handler fn, void *ctx)
{
    if (!app || !fn)
        return -1;
    app->status_page = fn;
    app->status_page_ctx = ctx;
    return 0;
}

static void log_too_big(const ez_req *req)
{
    ez_log(EZ_LOG_WARN, "response for %.*s went over the size limit",
           (int)(req->path.len > 200 ? 200 : req->path.len), req->path.ptr);
}

static void run_handler(ez_pipeline *p)
{
    ez_res *res = p->res;
    switch (p->route) {
    case EZ_ROUTE_NOT_FOUND:
        ez_res_error(res, 404);
        return;
    case EZ_ROUTE_METHOD_NOT_ALLOWED:
        ez_res_error(res, 405);
        (void)ez_res_header(res, "Allow", p->allow);
        return;
    case EZ_ROUTE_FOUND:
        break;
    }
    int rc = p->fn(p->req, res, p->ctx);
    if (p->deferred) {
        if (rc < 0)
            p->defer_failed = true;
        return; /* the response is finished later, by ez_defer_done() */
    }
    if (rc < 0 || res->failed) {
        if (res->failed)
            log_too_big(p->req);
        ez_res_error(res, 500);
    }
}

int ez_call_next(ez_next *next)
{
    if (!next || !next->p)
        return -1;
    ez_pipeline *p = next->p;
    /* Errors from here on keep the headers set so far (see ez_res_error). */
    p->res->nkeep = p->res->nheaders;
    if (next->index < p->app->nmiddleware) {
        ez_next child = { p, next->index + 1 };
        return p->app->middleware[next->index].fn(p->req, p->res, &child,
                                                   p->app->middleware[next->index].ctx);
    }
    if (!p->handler_ran) {
        p->handler_ran = true;
        run_handler(p);
    }
    return 0;
}

/* Turns failures into a 500 and lets the status page handler write the body of error responses. */
static void finish(ez_pipeline *p)
{
    ez_res *res = p->res;
    if (p->rc < 0 || p->defer_failed || res->failed) {
        if (res->failed)
            log_too_big(p->req);
        ez_res_error(res, 500);
    }
    p->done = true;

    if (!res->error_page || !p->app->status_page || !ez_status_has_body(res->status))
        return;
    int status = res->status;
    ez_buf_reset(res->body);
    res->failed = false;
    res->finished = false;
    res->nkeep = res->nheaders; /* if the status page fails, keep what was there (e.g. Allow) */
    int rc = p->app->status_page(p->req, res, p->app->status_page_ctx);
    if (rc < 0 || res->failed || res->status != status || res->file_fd >= 0) {
        ez_log(EZ_LOG_WARN, "status page handler failed for %d; sending the plain page", status);
        ez_res_reset_for_error(res, status);
    }
    res->error_page = false;
}

void ez_pipeline_run(ez_pipeline *p)
{
    p->req->pipeline = p;
    ez_next start = { p, 0 };
    p->rc = ez_call_next(&start);
    p->returned = true;
    if (p->deferred) {
        /* The handler's own result no longer counts, but a failure in middleware still does. */
        if (p->rc < 0)
            p->defer_failed = true;
        p->rc = 0;
        return;
    }
    finish(p);
}

ez_defer *ez_res_defer(ez_req *req)
{
    ez_pipeline *p = req ? req->pipeline : NULL;
    if (!p || p->deferred || p->returned || p->done)
        return NULL;
    p->deferred = true;
    return (ez_defer *)p;
}

void ez_defer_done(ez_defer *defer, int rc)
{
    ez_pipeline *p = (ez_pipeline *)defer;
    if (!p || !p->deferred)
        return;
    p->deferred = false;
    if (rc < 0)
        p->defer_failed = true;
    if (!p->returned)
        return; /* finished before the handler returned: ez_pipeline_run carries on as usual */
    finish(p);
    if (p->on_done)
        p->on_done(p);
}
