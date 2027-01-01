/* Shared by the tests that run a real PostgreSQL: starts one in a temporary folder. Header-only, like
 * testlib.h; include that first.
 *
 * PostgreSQL won't run as root, so as root it's run as the user postgres, or else nobody. */
#ifndef EZ_PG_SERVER_H
#define EZ_PG_SERVER_H

#include <dirent.h>
#include <grp.h>
#include <pwd.h>
#include <sys/prctl.h>

static const char *pg_bin; /* PostgreSQL's bin folder */
static char dir[64];       /* the temporary folder: the cluster is in data, the Unix socket here */
static int pg_port;
static pid_t pg_pid = -1;
static uid_t pg_uid;
static gid_t pg_gid;

/* Starts a program from PostgreSQL's bin folder as the right user, its output going to log. It looks
 * for the rest of PostgreSQL beside args[0], which becomes its full path. */
static pid_t pg_spawn(const char *args[], const char *log)
{
    char exe[512], out[128];
    snprintf(exe, sizeof exe, "%s/%s", pg_bin, args[0]);
    snprintf(out, sizeof out, "%s/%s", dir, log);
    pid_t pid = fork();
    if (pid != 0)
        return pid;
    if (geteuid() == 0 && (setgroups(0, NULL) != 0 || setgid(pg_gid) != 0 || setuid(pg_uid) != 0))
        _exit(126);
    prctl(PR_SET_PDEATHSIG, SIGINT); /* not left running if the test dies */
    int fd = open(out, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd >= 0) {
        dup2(fd, STDOUT_FILENO);
        dup2(fd, STDERR_FILENO);
    }
    if (chdir(dir) != 0)
        _exit(126);
    args[0] = exe;
    execv(exe, (char *const *)args);
    _exit(127);
}

static void pg_show_log(const char *log)
{
    char path[128], line[512];
    snprintf(path, sizeof path, "%s/%s", dir, log);
    FILE *f = fopen(path, "r");
    while (f && fgets(line, sizeof line, f))
        fprintf(stderr, "  %s: %s", log, line);
    if (f)
        fclose(f);
}

/* Makes the folder and the cluster in it, with a superuser named ezadmin and hba as pg_hba.conf. */
static bool pg_make_cluster(const char *bin, const char *hba)
{
    pg_bin = bin;
    snprintf(dir, sizeof dir, "/tmp/ez-pg-real-XXXXXX");
    if (!mkdtemp(dir))
        return false;
    if (geteuid() == 0) {
        struct passwd *pw = getpwnam("postgres");
        if (!pw)
            pw = getpwnam("nobody");
        if (!pw || chown(dir, pw->pw_uid, pw->pw_gid) != 0) {
            fprintf(stderr, "no user to run PostgreSQL as\n");
            return false;
        }
        pg_uid = pw->pw_uid;
        pg_gid = pw->pw_gid;
    }
    char data[96], path[128];
    snprintf(data, sizeof data, "%s/data", dir);
    const char *args[] = { "initdb", "-D", data, "-U", "ezadmin", "-A", "trust", "-E", "UTF8",
                           "--locale=C", "-N", NULL };
    int st = -1;
    pid_t pid = pg_spawn(args, "initdb.log");
    if (pid < 0 || waitpid(pid, &st, 0) != pid || st != 0) {
        pg_show_log("initdb.log");
        return false;
    }
    snprintf(path, sizeof path, "%s/pg_hba.conf", data);
    FILE *f = fopen(path, "w");
    return f && fputs(hba, f) >= 0 && fclose(f) == 0;
}

/* Starts the server, with extra arguments (NULL at the end, or NULL for none), and waits until it
 * takes connections on its Unix socket. */
static bool pg_start_server(const char *const *extra)
{
    char data[96], port_s[16], ready[128];
    if (!pg_port)
        pg_port = pick_port();
    snprintf(data, sizeof data, "%s/data", dir);
    snprintf(port_s, sizeof port_s, "%d", pg_port);
    const char *args[32] = { "postgres", "-D", data, "-k", dir, "-p", port_s, "-c", "listen_addresses=127.0.0.1",
                             "-c", "fsync=off" };
    size_t n = 11;
    while (extra && *extra && n < 31)
        args[n++] = *extra++;
    snprintf(ready, sizeof ready, "%s/data/postmaster.pid", dir);
    pg_pid = pg_spawn(args, "postgres.log");
    for (int i = 0; pg_pid > 0 && i < 300; i++) {
        /* The last line of postmaster.pid says "ready" once it is. */
        char line[256] = "";
        FILE *f = fopen(ready, "r");
        while (f && fgets(line, sizeof line, f)) {
        }
        if (f)
            fclose(f);
        if (strncmp(line, "ready", 5) == 0)
            return true;
        if (waitpid(pg_pid, NULL, WNOHANG) == pg_pid)
            break;
        sleep_ms(50);
    }
    pg_pid = -1;
    pg_show_log("postgres.log");
    return false;
}

static void pg_stop_server(void)
{
    if (pg_pid > 0) {
        kill(pg_pid, SIGINT); /* "fast": ends its connections rather than waiting for them */
        waitpid(pg_pid, NULL, 0);
        pg_pid = -1;
    }
}

static void remove_tree(const char *path)
{
    DIR *d = opendir(path);
    if (!d)
        return;
    struct dirent *e;
    while ((e = readdir(d))) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;
        char p[512];
        snprintf(p, sizeof p, "%s/%s", path, e->d_name);
        if (e->d_type == DT_DIR)
            remove_tree(p);
        else
            unlink(p);
    }
    closedir(d);
    rmdir(path);
}

#endif
