/* The key process: holds the private key and signs handshakes for the workers.
 *
 * The master forks it as the server starts, before switching to --user. It reads the certificate
 * chain and the key (as root, if the server was started as root) and checks that they belong
 * together. Then it:
 *   - switches to --user as well, keeping a single capability, CAP_DAC_READ_SEARCH, so that on
 *     SIGHUP it can read a renewed key that only root may read. Where it doesn't have that
 *     capability to keep (Docker leaves it out of a container's default set), it carries on with
 *     none and says so: reloads then need files that user can read;
 *   - dies with the master (PR_SET_PDEATHSIG);
 *   - sandboxes itself with ez_sandbox_helper(): no writing, no new processes, no network, files
 *     readable only in the certificate's and key's folders, and few system calls;
 *   - sends the master the certificate chain, re-encoded from the parsed certificates so that a
 *     key stored in the same file can't come along.
 * From then on it serves. For each worker the master forks, it hands the key process one end of
 * a socket pair; the worker sends a digest and how to sign it, and gets a signature back. The key
 * itself never leaves this process.
 */
#include "tls_internal.h"

#include <ez/ez.h>
#include <ez/sandbox.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <libgen.h>
#include <limits.h>
#include <linux/capability.h>
#include <pwd.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#define MAX_KEY_FILE (64 * 1024)
#define MAX_CHANNELS 1024

static struct {
    const char *cert_path, *key_path;
    EVP_PKEY *key[2]; /* the current key and the one before it, for workers still draining */
    unsigned gen[2];
    unsigned next_gen;
    unsigned nchannels;
    const char *user_no_cap; /* switched to this user without CAP_DAC_READ_SEARCH */
} K;

static int no_password(char *buf, int size, int rwflag, void *u)
{
    (void)buf;
    (void)size;
    (void)rwflag;
    (void)u;
    return 0; /* a key with a passphrase is refused rather than prompted for */
}

static char *read_file(const char *path, size_t max, size_t *len, char *err, size_t errlen)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOCTTY);
    if (fd < 0) {
        if (errno == EACCES && K.user_no_cap)
            snprintf(err, errlen,
                     "can't open %s: %s (the key process runs as %s without CAP_DAC_READ_SEARCH, so the "
                     "file has to be readable by %s)",
                     path, strerror(errno), K.user_no_cap, K.user_no_cap);
        else
            snprintf(err, errlen, "can't open %s: %s", path, strerror(errno));
        return NULL;
    }
    size_t cap = 8192, n = 0;
    char *buf = malloc(cap + 1);
    while (buf) {
        if (n == cap) {
            if (cap >= max) {
                snprintf(err, errlen, "%s is too big for a PEM file", path);
                goto fail;
            }
            cap *= 2;
            char *bigger = realloc(buf, cap + 1);
            if (!bigger)
                break;
            buf = bigger;
        }
        ssize_t r = read(fd, buf + n, cap - n);
        if (r < 0 && errno == EINTR)
            continue;
        if (r < 0) {
            snprintf(err, errlen, "can't read %s: %s", path, strerror(errno));
            goto fail;
        }
        if (r == 0) {
            close(fd);
            buf[n] = '\0';
            *len = n;
            return buf;
        }
        n += (size_t)r;
    }
    snprintf(err, errlen, "out of memory reading %s", path);
fail:
    if (buf) {
        OPENSSL_cleanse(buf, n);
        free(buf);
    }
    close(fd);
    return NULL;
}

/* Checks the kinds of key browsers accept. */
static bool key_ok(EVP_PKEY *key, char *err, size_t errlen)
{
    if (EVP_PKEY_is_a(key, "RSA")) {
        if (EVP_PKEY_get_bits(key) >= 2048)
            return true;
        snprintf(err, errlen, "the RSA key in %s has %d bits; at least 2048 are needed", K.key_path,
                 EVP_PKEY_get_bits(key));
        return false;
    }
    if (EVP_PKEY_is_a(key, "EC")) {
        char group[64] = "";
        EVP_PKEY_get_group_name(key, group, sizeof group, NULL);
        if (strcmp(group, "prime256v1") == 0 || strcmp(group, "secp384r1") == 0 ||
            strcmp(group, "secp521r1") == 0)
            return true;
        snprintf(err, errlen, "the EC key in %s is on curve %s; use P-256, P-384 or P-521", K.key_path,
                 group[0] ? group : "(unknown)");
        return false;
    }
    snprintf(err, errlen, "the key in %s is a %s key; use RSA or ECDSA", K.key_path,
             EVP_PKEY_get0_type_name(key) ? EVP_PKEY_get0_type_name(key) : "unknown");
    return false;
}

/* Reads and checks the certificate chain and key. On success *key is the key and *pem the
 * certificates, PEM-encoded afresh. */
static int load(EVP_PKEY **key_out, char **pem_out, size_t *pem_len, char *err, size_t errlen)
{
    size_t clen = 0, klen = 0;
    char *certs = read_file(K.cert_path, KP_MAX_PEM, &clen, err, errlen);
    if (!certs)
        return -1;
    char *keypem = read_file(K.key_path, MAX_KEY_FILE, &klen, err, errlen);
    if (!keypem) {
        free(certs);
        return -1;
    }
    int rc = -1;
    EVP_PKEY *key = NULL;
    X509 *x = NULL;
    BIO *kb = BIO_new_mem_buf(keypem, (int)klen);
    BIO *cb = BIO_new_mem_buf(certs, (int)clen);
    BIO *out = BIO_new(BIO_s_mem());
    if (!kb || !cb || !out) {
        snprintf(err, errlen, "out of memory");
        goto done;
    }
    key = PEM_read_bio_PrivateKey(kb, NULL, no_password, NULL);
    if (!key) {
        snprintf(err, errlen, "no private key in %s (it must be PEM, without a passphrase)", K.key_path);
        goto done;
    }
    if (!key_ok(key, err, errlen))
        goto done;
    int n = 0;
    while ((x = PEM_read_bio_X509(cb, NULL, no_password, NULL)) != NULL) {
        if (n == 0 && X509_check_private_key(x, key) != 1) {
            snprintf(err, errlen, "the key in %s doesn't belong to the certificate in %s", K.key_path,
                     K.cert_path);
            goto done;
        }
        if (!PEM_write_bio_X509(out, x)) {
            snprintf(err, errlen, "out of memory");
            goto done;
        }
        X509_free(x);
        x = NULL;
        n++;
    }
    if (n == 0) {
        snprintf(err, errlen, "no certificate in %s (it must be PEM)", K.cert_path);
        goto done;
    }
    char *data;
    long len = BIO_get_mem_data(out, &data);
    char *copy = len > 0 ? malloc((size_t)len) : NULL;
    if (!copy) {
        snprintf(err, errlen, "out of memory");
        goto done;
    }
    memcpy(copy, data, (size_t)len);
    *pem_out = copy;
    *pem_len = (size_t)len;
    *key_out = key;
    key = NULL;
    rc = 0;
done:
    X509_free(x);
    EVP_PKEY_free(key);
    BIO_free(kb);
    BIO_free(cb);
    BIO_free(out);
    OPENSSL_cleanse(keypem, klen);
    free(keypem);
    free(certs);
    ERR_clear_error();
    return rc;
}

/* From root to user, keeping only the right to read any file (for the key, on SIGHUP), or no
 * capabilities at all where that one isn't there to keep. */
static int switch_user(const char *user, char *err, size_t errlen)
{
    struct passwd *pw = getpwnam(user);
    if (!pw) {
        snprintf(err, errlen, "no such user: %s", user);
        return -1;
    }
    struct __user_cap_header_struct hdr = { .version = _LINUX_CAPABILITY_VERSION_3, .pid = 0 };
    struct __user_cap_data_struct data[_LINUX_CAPABILITY_U32S_3];
    memset(data, 0, sizeof data);
    if (syscall(SYS_capget, &hdr, data) != 0) {
        snprintf(err, errlen, "can't read the key process's capabilities: %s", strerror(errno));
        return -1;
    }
    bool keep = data[CAP_TO_INDEX(CAP_DAC_READ_SEARCH)].permitted & CAP_TO_MASK(CAP_DAC_READ_SEARCH);
    if (prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0 || setgroups(0, NULL) != 0 || setgid(pw->pw_gid) != 0 ||
        setuid(pw->pw_uid) != 0) {
        snprintf(err, errlen, "can't switch the key process to %s: %s", user, strerror(errno));
        return -1;
    }
    memset(data, 0, sizeof data);
    if (keep) {
        data[CAP_TO_INDEX(CAP_DAC_READ_SEARCH)].permitted = CAP_TO_MASK(CAP_DAC_READ_SEARCH);
        data[CAP_TO_INDEX(CAP_DAC_READ_SEARCH)].effective = CAP_TO_MASK(CAP_DAC_READ_SEARCH);
    }
    if (syscall(SYS_capset, &hdr, data) != 0) {
        snprintf(err, errlen, "can't set the key process's capabilities: %s", strerror(errno));
        return -1;
    }
    if (!keep) {
        K.user_no_cap = user;
        ez_log(EZ_LOG_WARN,
               "HTTPS: this server doesn't have CAP_DAC_READ_SEARCH (a container's default set leaves it "
               "out), so the key process runs as %s with no capabilities; to reload a renewed key, the "
               "certificate and key files must be readable by %s, or the capability granted "
               "(docker run --cap-add DAC_READ_SEARCH)",
               user, user);
    }
    prctl(PR_SET_KEEPCAPS, 0, 0, 0, 0);
    if (pw->pw_uid != 0 && setuid(0) == 0) {
        snprintf(err, errlen, "the key process could still become root");
        return -1;
    }
    return 0;
}

static void close_from(int lo)
{
#ifdef SYS_close_range
    if (syscall(SYS_close_range, (unsigned)lo, ~0u, 0) == 0)
        return;
#endif
    long max = sysconf(_SC_OPEN_MAX);
    if (max < 0 || max > 65536)
        max = 65536;
    for (int fd = lo; fd < max; fd++)
        close(fd);
}

static int write_all(int fd, const void *p, size_t n)
{
    const char *c = p;
    while (n) {
        ssize_t w = write(fd, c, n);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0)
            return -1;
        c += w;
        n -= (size_t)w;
    }
    return 0;
}

static int send_reply(int ctl, kp_reply *rep, const char *pem, size_t len)
{
    rep->pem_len = (uint32_t)len;
    if (write_all(ctl, rep, sizeof *rep) != 0)
        return -1;
    return len ? write_all(ctl, pem, len) : 0;
}

/* ---- Serving ---- */

static void sign(kp_sign_req *rq, kp_sign_rep *rp)
{
    EVP_PKEY *key = NULL;
    for (int i = 0; i < 2; i++)
        if (K.key[i] && K.gen[i] == rq->gen)
            key = K.key[i];
    if (!key || rq->dlen == 0 || rq->dlen > sizeof rq->digest)
        return;
    rq->md[sizeof rq->md - 1] = '\0';
    rq->mgf1[sizeof rq->mgf1 - 1] = '\0';
    bool rsa = EVP_PKEY_is_a(key, "RSA");
    if (rsa != (rq->kind == KP_RSA_PKCS1 || rq->kind == KP_RSA_PSS) || (!rsa && rq->kind != KP_ECDSA))
        return;
    EVP_MD *md = EVP_MD_fetch(NULL, rq->md, NULL);
    EVP_MD *mgf = NULL;
    EVP_PKEY_CTX *pc = NULL;
    /* Only what TLS 1.2 and 1.3 sign with at security level 2. */
    if (!md || !(EVP_MD_is_a(md, "SHA2-256") || EVP_MD_is_a(md, "SHA2-384") || EVP_MD_is_a(md, "SHA2-512")) ||
        EVP_MD_get_size(md) != (int)rq->dlen)
        goto done;
    pc = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    if (!pc || EVP_PKEY_sign_init(pc) <= 0 || EVP_PKEY_CTX_set_signature_md(pc, md) <= 0)
        goto done;
    if (rsa) {
        int pad = rq->kind == KP_RSA_PSS ? RSA_PKCS1_PSS_PADDING : RSA_PKCS1_PADDING;
        if (EVP_PKEY_CTX_set_rsa_padding(pc, pad) <= 0)
            goto done;
        if (rq->kind == KP_RSA_PSS) {
            mgf = EVP_MD_fetch(NULL, rq->mgf1[0] ? rq->mgf1 : rq->md, NULL);
            if (!mgf || EVP_PKEY_CTX_set_rsa_mgf1_md(pc, mgf) <= 0 ||
                EVP_PKEY_CTX_set_rsa_pss_saltlen(pc, rq->saltlen) <= 0)
                goto done;
        }
    }
    size_t len = sizeof rp->sig;
    if (EVP_PKEY_sign(pc, rp->sig, &len, rq->digest, rq->dlen) > 0) {
        rp->siglen = (uint32_t)len;
        rp->status = 0;
    }
done:
    EVP_PKEY_CTX_free(pc);
    EVP_MD_free(mgf);
    EVP_MD_free(md);
    ERR_clear_error();
}

/* A worker's request. Returns -1 when its socket has closed. */
static int serve_worker(int fd)
{
    kp_sign_req rq = { 0 };
    ssize_t n = recv(fd, &rq, sizeof rq, MSG_DONTWAIT);
    if (n == 0)
        return -1;
    if (n < 0)
        return errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK ? 0 : -1;
    kp_sign_rep rp = { .id = rq.id, .status = -1, .siglen = 0 };
    if (n == (ssize_t)sizeof rq)
        sign(&rq, &rp);
    ssize_t s = send(fd, &rp, offsetof(kp_sign_rep, sig) + rp.siglen, MSG_DONTWAIT | MSG_NOSIGNAL);
    OPENSSL_cleanse(&rq, sizeof rq);
    return s < 0 && errno != EAGAIN && errno != EWOULDBLOCK ? -1 : 0;
}

/* A message from the master. Returns -1 when the master has gone (or is stopping the server). */
static int serve_master(int ep, int ctl)
{
    kp_msg m;
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } u;
    struct iovec iov = { .iov_base = &m, .iov_len = sizeof m };
    struct msghdr mh = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = u.buf, .msg_controllen = sizeof u.buf };
    ssize_t n = recvmsg(ctl, &mh, MSG_CMSG_CLOEXEC | MSG_WAITALL);
    if (n < 0 && errno == EINTR)
        return 0;
    if (n != (ssize_t)sizeof m)
        return -1;
    int fd = -1;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&mh); c; c = CMSG_NXTHDR(&mh, c))
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS && c->cmsg_len == CMSG_LEN(sizeof(int)))
            memcpy(&fd, CMSG_DATA(c), sizeof fd);

    if (m.type == KP_ADD) {
        struct epoll_event e = { .events = EPOLLIN, .data.fd = fd };
        if (fd >= 0 && (K.nchannels >= MAX_CHANNELS || epoll_ctl(ep, EPOLL_CTL_ADD, fd, &e) != 0)) {
            ez_log(EZ_LOG_ERROR, "can't take on another worker");
            close(fd);
        } else if (fd >= 0) {
            K.nchannels++;
        }
        return 0;
    }
    if (fd >= 0)
        close(fd);
    if (m.type == KP_RELOAD) {
        kp_reply rep = { .status = -1 };
        EVP_PKEY *key = NULL;
        char *pem = NULL;
        size_t len = 0;
        if (load(&key, &pem, &len, rep.err, sizeof rep.err) == 0) {
            EVP_PKEY_free(K.key[1]);
            K.key[1] = K.key[0];
            K.gen[1] = K.gen[0];
            K.key[0] = key;
            K.gen[0] = K.next_gen++;
            rep.status = 0;
            rep.gen = K.gen[0];
        }
        int rc = send_reply(ctl, &rep, pem, len);
        free(pem);
        return rc;
    }
    return 0;
}

static _Noreturn void serve(int ctl)
{
    int ep = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event e = { .events = EPOLLIN, .data.fd = ctl };
    if (ep < 0 || epoll_ctl(ep, EPOLL_CTL_ADD, ctl, &e) != 0) {
        ez_log(EZ_LOG_ERROR, "epoll: %s", strerror(errno));
        _exit(1);
    }
    for (;;) {
        struct epoll_event evs[32];
        int n = epoll_wait(ep, evs, 32, -1);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            _exit(1);
        for (int i = 0; i < n; i++) {
            int fd = evs[i].data.fd;
            if (fd == ctl) {
                if (serve_master(ep, ctl) != 0)
                    _exit(0);
            } else if (serve_worker(fd) != 0 || (evs[i].events & (EPOLLHUP | EPOLLERR))) {
                epoll_ctl(ep, EPOLL_CTL_DEL, fd, NULL);
                close(fd);
                K.nchannels--;
            }
        }
    }
}

/* The folders the key process may read after sandboxing itself: where each file is named, and
 * where its symlinks lead (certbot's live/ links point into archive/). */
/* Adds dir to the folders Landlock lets the key process read, if it can open it at all. One it
 * can't open (switched to --user without CAP_DAC_READ_SEARCH, under certbot's root-only live/) is
 * left out: no file in it could be read through that path anyway, and the sandbox would refuse a
 * folder it can't open. */
static void add_dir(const char *dir, char dirs[][PATH_MAX], const char **list, int *n)
{
    int fd = open(dir, O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0)
        return;
    close(fd);
    snprintf(dirs[*n], PATH_MAX, "%s", dir);
    list[*n] = dirs[*n];
    (*n)++;
}

static void add_dirs(const char *path, char dirs[][PATH_MAX], const char **list, int *n)
{
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof tmp, "%s", path);
    add_dir(dirname(tmp), dirs, list, n);
    if (realpath(path, tmp))
        add_dir(dirname(tmp), dirs, list, n);
}

static _Noreturn void key_main(int ctl, const char *user, pid_t master)
{
    ez_log_process_name("key");
    /* The terminal's Ctrl+C and a service manager's SIGTERM are for the master, which stops this
     * process last by closing the control socket. */
    signal(SIGINT, SIG_IGN);
    signal(SIGTERM, SIG_IGN);
    signal(SIGHUP, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);
    signal(SIGCHLD, SIG_DFL);
    sigset_t none;
    sigemptyset(&none);
    sigprocmask(SIG_SETMASK, &none, NULL);
    if (ctl != 3) {
        if (dup2(ctl, 3) < 0)
            _exit(1);
        close(ctl);
        ctl = 3;
    }
    close_from(4);

    kp_reply rep = { .status = -1 };
    EVP_PKEY *key = NULL;
    char *pem = NULL;
    size_t pem_len = 0;
    int rc = load(&key, &pem, &pem_len, rep.err, sizeof rep.err);
    if (rc == 0 && user && geteuid() == 0)
        rc = switch_user(user, rep.err, sizeof rep.err);
    if (rc == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL); /* after switching user, which clears it */
        if (getppid() != master)
            _exit(0);
        char dirs[4][PATH_MAX];
        const char *list[5] = { NULL };
        int n = 0;
        add_dirs(K.cert_path, dirs, list, &n);
        add_dirs(K.key_path, dirs, list, &n);
        if (ez_sandbox_helper(list) != 0) {
            snprintf(rep.err, sizeof rep.err, "can't sandbox the key process");
            rc = -1;
        }
    }
    if (rc != 0) {
        send_reply(ctl, &rep, NULL, 0);
        _exit(1);
    }
    K.key[0] = key;
    K.gen[0] = 1;
    K.next_gen = 2;
    rep.status = 0;
    rep.gen = 1;
    if (send_reply(ctl, &rep, pem, pem_len) != 0)
        _exit(1);
    free(pem);
    serve(ctl);
}

pid_t ezk_spawn(const char *cert, const char *key, const char *user, int *ctl)
{
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
        ez_log(EZ_LOG_ERROR, "socketpair: %s", strerror(errno));
        return -1;
    }
    pid_t master = getpid();
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) {
        ez_log(EZ_LOG_ERROR, "fork: %s", strerror(errno));
        close(sv[0]);
        close(sv[1]);
        return -1;
    }
    if (pid == 0) {
        close(sv[0]);
        K.cert_path = cert;
        K.key_path = key;
        key_main(sv[1], user, master);
    }
    close(sv[1]);
    *ctl = sv[0];
    return pid;
}
