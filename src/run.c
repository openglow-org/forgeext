/*
 * run.c - forgeext run: the daemon that carries the supervisor's policy out
 * Copyright 2026 514 LLC d/b/a OpenGlow
 * Written by Scott Wiederhold
 * SPDX-License-Identifier: MIT
 *
 * One thread, one loop, one second a turn: read what is installed and what
 * the machine says, let the policy decide (super.c), and do what it asks
 * with the cgroup, the network allowlist, and the launcher. A service's
 * output comes back on a pipe and goes to the log, a line at a time, under
 * the package's name. What every service is doing is written to
 * status.json whenever it changes. The storage quota's measurement runs
 * on a thread of its own, and the loop applies its verdicts.
 */
#define _GNU_SOURCE
#include "run.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <jansson.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "caps.h"
#include "cgroup.h"
#include "fflog.h"
#include "sandbox.h"
#include "super.h"

#define LOG_LINES_PER_10S   60

typedef struct {
    char id[64];
    int fd;
    char buf[1024];
    size_t used;
    int lines;                                  /* in this ten-second window */
    double window;                              /* when it began, on CLOCK_MONOTONIC */
    int muted;
} logpipe_t;

/* One running service as the measuring thread takes it: a copy made on
 * the loop, so that the thread reads nothing the loop changes, and the
 * verdict it brings back. */
typedef struct {
    char id[64];
    pid_t pid;                                  /* the start measured: its pid and its time */
    double started;
    char data[420];
    long long may;                              /* its quota, in bytes */
    char cg_parent[256];                        /* where its group is, for the thread to read its processes */
    char group[340];                            /* its group as /proc/<pid>/cgroup names it, or "" for no check */
    pid_t pids[RUN_PIDS];                       /* the thread's: its group's processes, read just before them */
    int npids;
    long long used;                             /* the verdict: what it holds, or -1 with the reason in err */
    char err[300];
} quota_job_t;

typedef enum { QUOTA_IDLE = 0, QUOTA_POSTED, QUOTA_DONE } quota_phase_t;

/* The measuring thread and the loop meet here, under mu, and nowhere
 * else: the loop posts the jobs and takes the verdicts back; the thread
 * copies the jobs out, measures with no lock held, and copies the
 * verdicts in. */
typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    pthread_t thread;
    int started, stop;
    quota_phase_t phase;
    quota_job_t job[SUPER_MAX_SERVICES];
    int n;
} quota_meter_t;

typedef struct {
    const run_cfg_t *cfg;
    logpipe_t logs[SUPER_MAX_SERVICES];
    char *last_status;                          /* what status.json says now, whatever its size (heap) */
    char unreachable[300];                      /* the last word on a root no account can walk to, said once */
    holdkeep_t holds;
    holdkeep_t senders;             /* the claims on the Grbl sender, kept as holds are */
    double quota_at;                            /* when a measurement of the data directories was last posted */
    quota_meter_t meter;
    evfeed_t feed;
    api_t api;
    char dropped[SUPER_MAX_SERVICES][64];       /* the advisory holds dropped at the last turn, each said once */
    int ndropped;
    int window, enabled;                        /* at the last turn: the armed window, and extensions on */
    run_drop_t drop_due[SUPER_MAX_SERVICES];    /* predecessors due to go: booked at a healthy mark, or put off
                                                 * by the root's lock or an armed window */
    int ndrop_due;
    double grace_until;                         /* services stop after this: ext.shutdown's second to be read */
    unsigned long long window_word;             /* the window the host names as paused for (run_window_word) */
    int file_quiet;                             /* status.json says quiet, or what it says is not known */
} run_t;

/* The M-codes a manifest answers, as the service record's bits. */
static unsigned long mcodes_of(const manifest_t *m)
{
    unsigned long bits = 0;
    for (int i = 0; i < m->ncaps; i++)
        if (strncmp(m->caps[i], "mcode:", 6) == 0) {
            int n = atoi(m->caps[i] + 6);
            if (n >= CAPS_MCODE_MIN && n <= CAPS_MCODE_MAX)
                bits |= 1UL << (n - CAPS_MCODE_MIN);
        }
    return bits;
}

/* The host's own events, into the ring every package reads beside the
 * machine's: ext.will_freeze as the armed window opens (a service with
 * job_time.run reads it at once; a frozen one when it thaws), ext.thawed
 * as it closes, and ext.shutdown RUN_SHUTDOWN_GRACE_S before every service is
 * stopped - extensions off, safe mode, or the host stopping. The grace is
 * for the services alone: holds follow the machine's word at once. */
static void host_event(run_t *r, const char *name, const char *reason)
{
    json_t *d = reason ? json_pack("{s:s}", "reason", reason) : json_object();
    char *text = d ? json_dumps(d, JSON_COMPACT) : NULL;
    evfeed_add(&r->feed, name, text ? text : "{}");
    free(text);
    json_decref(d);
}

void run_cfg_defaults(run_cfg_t *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    ext_env_defaults(&cfg->ext);
    machine_cfg_defaults(&cfg->machine);
    cfg->cg_parent = CG_PARENT_DEFAULT;
    cfg->run_dir = RUN_DIR_DEFAULT;
    cfg->holds_dir = HOLDKEEP_DIR_DEFAULT;
    cfg->senders_dir = RUN_SENDERS_DIR_DEFAULT;
    cfg->api_dir = API_DIR_DEFAULT;
    cfg->call_dir = CALL_DIR_DEFAULT;
    cfg->shutdown_grace_s = RUN_SHUTDOWN_GRACE_S;
}

static double mono(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + ts.tv_nsec * 1e-9;
}

/* ---- a service's output ---------------------------------------------------- */

static logpipe_t *log_slot(run_t *r, const char *id)
{
    logpipe_t *empty = NULL;
    for (int i = 0; i < SUPER_MAX_SERVICES; i++) {
        if (r->logs[i].fd > 0 && strcmp(r->logs[i].id, id) == 0)
            return &r->logs[i];
        if (r->logs[i].fd <= 0 && !empty)
            empty = &r->logs[i];
    }
    return empty;
}

/* The window rides CLOCK_MONOTONIC. On the wall clock, a backward step
 * keeps one window from ending, and the service's output past its lines
 * is muted until the clock catches up. */
static void log_line(logpipe_t *l, const char *line)
{
    double now = mono();
    if (now - l->window >= 10) {
        if (l->muted)
            fflog(LOG_WARNING, "ext %s: %d lines of its output were not logged", l->id, l->muted);
        l->window = now;
        l->lines = l->muted = 0;
    }
    if (++l->lines > LOG_LINES_PER_10S) {
        l->muted++;
        return;
    }
    fflog(LOG_INFO, "ext %s: %s", l->id, line);
}

/* A read of 0 is the service closing its last writer (its stdout and
 * stderr both, or its end): what is left of a line and the count of lines
 * muted are said, and the slot is let go, or every poll would wake on the
 * hang-up at once while the service runs on. */
static void log_drain(logpipe_t *l)
{
    for (;;) {
        ssize_t k = read(l->fd, l->buf + l->used, sizeof(l->buf) - 1 - l->used);
        if (k == 0) {
            if (l->used) {
                l->buf[l->used] = '\0';
                for (char *c = l->buf; *c; c++)
                    if ((unsigned char)*c < ' ' && *c != '\t')
                        *c = '?';
                log_line(l, l->buf);
            }
            if (l->muted)
                fflog(LOG_WARNING, "ext %s: %d lines of its output were not logged", l->id, l->muted);
            close(l->fd);
            memset(l, 0, sizeof(*l));
            return;
        }
        if (k < 0)
            return;
        l->used += (size_t)k;
        l->buf[l->used] = '\0';
        char *start = l->buf, *nl;
        while ((nl = strchr(start, '\n')) != NULL) {
            *nl = '\0';
            for (char *c = start; *c; c++)
                if ((unsigned char)*c < ' ' && *c != '\t')
                    *c = '?';
            if (*start)
                log_line(l, start);
            start = nl + 1;
        }
        l->used = strlen(start);
        memmove(l->buf, start, l->used + 1);
        if (l->used >= sizeof(l->buf) - 1) {            /* a line longer than the buffer: what there is of it */
            log_line(l, l->buf);
            l->used = 0;
        }
    }
}

static void log_close(run_t *r, const char *id)
{
    for (int i = 0; i < SUPER_MAX_SERVICES; i++)
        if (r->logs[i].fd > 0 && strcmp(r->logs[i].id, id) == 0) {
            log_drain(&r->logs[i]);                     /* a drain that reads the end lets the slot go itself */
            if (r->logs[i].fd > 0)
                close(r->logs[i].fd);
            memset(&r->logs[i], 0, sizeof(r->logs[i]));
        }
}

/* ---- what the policy asks for ------------------------------------------------ */

static const cg_limits_t LIMITS = { RUN_CPU_PCT, RUN_MEMORY_BYTES, RUN_PIDS };
static const cg_limits_t JOB_LIMITS = { RUN_JOB_CPU_PCT, RUN_MEMORY_BYTES, RUN_PIDS };

static pid_t op_start(void *ctx, svc_t *s, char *err, size_t elen)
{
    run_t *r = ctx;
    const run_cfg_t *cfg = r->cfg;
    static manifest_t m;
    static state_t st;
    static net_dest_t dests[NET_MAX_DESTS];
    char pkg[400], data[340], exec[600], resolv[PATH_MAX];
    uid_t uid = (uid_t)(STATE_POOL_UID + s->slot);
    int ndests = 0, listen_port = 0, dns = 0, pfd[2] = { -1, -1 };

    /* What fails for the machine's reason is SUPER_START_NOT_READY and
     * counts against nobody; what fails for the package's (its account,
     * its files, its manifest, its exec) is -1, a crash; a start whose
     * names are still being looked up is SUPER_START_PENDING, tried again
     * a moment later and never waited for. */
    if (s->slot < 0 || s->slot >= STATE_POOL_SIZE)
        return snprintf(err, elen, "it has no account"), -1;
    if (state_load(cfg->ext.root, &st, err, elen) != 0)
        return SUPER_START_NOT_READY;
    state_pkg_t *p = state_find(&st, s->id);
    if (!p)
        return snprintf(err, elen, "it is not installed"), -1;
    if (ext_manifest_of(&cfg->ext, s->id, &m, err, elen) != 0)
        return -1;
    if (!manifest_has_service(&m))
        return snprintf(err, elen, "it has no service"), -1;
    if (net_base_ok(&cfg->net, err, elen) != 0)
        return SUPER_START_NOT_READY;

    sandbox_cfg_t sb;
    memset(&sb, 0, sizeof(sb));
    /* Where it may connect: its manifest's destinations, then those the
     * operator typed for it, each the same way through. */
    static const char *where[EXT_DESTS_MAX];
    int own = 0, nwhere = ext_reach(&m, p, where, &own);
    for (int i = 0; i < m.ncaps; i++)
        if (strncmp(m.caps[i], "net.listen:", 11) == 0 && state_granted(p, m.caps[i]))
            listen_port = atoi(m.caps[i] + 11);         /* the operator's grant, or no listener */
    for (int i = 0; i < nwhere; i++) {
        if (caps_outbound_parse(where[i], dests[ndests].host, sizeof(dests[ndests].host), &dests[ndests].port) != 0)
            continue;
        /* A name, not an address: it has a letter, and no colon. */
        dns |= dests[ndests].host[strcspn(dests[ndests].host, "abcdefghijklmnopqrstuvwxyz")] != '\0'
               && !strchr(dests[ndests].host, ':');
        dests[ndests].typed = i >= own;
        sb.connect_ports[ndests] = dests[ndests].port;
        ndests++;
    }
    if (dns)
        sb.connect_ports[ndests] = 53;                  /* a lookup that falls back to TCP */
    /* Its names before anything else is spent on the start, the tree's
     * hash included: not answered yet, the start is put off; not answered
     * in their own time, or answered with what is no destination, it is
     * the machine's to put right. */
    int looked = net_lookups(dests, ndests, err, elen);
    if (looked != 0)
        return looked == NET_PENDING ? SUPER_START_PENDING : SUPER_START_NOT_READY;
    if (ext_check(&cfg->ext, p, err, elen) != 0)
        return -1;

    snprintf(pkg, sizeof(pkg), "%.255s/pkg/%.63s/%.32s", cfg->ext.root, s->id, p->version);
    snprintf(data, sizeof(data), "%.255s/data/%.63s", cfg->ext.root, s->id);
    snprintf(exec, sizeof(exec), "%.399s/%.192s", pkg, m.exec);
    if (ext_data_own(data, uid, (gid_t)uid, err, elen) != 0) {
        /* A full or read-only /data is the machine's; a tree the package
         * made that cannot be handed over (a link where tmp is, a depth
         * past the bound) is its own. */
        int e = errno;
        return e == ENOSPC || e == EROFS || e == EIO || e == EDQUOT || e == ENOMEM || e == EMFILE || e == ENFILE
                   ? SUPER_START_NOT_READY : -1;
    }
    if (cg_create(cfg->cg_parent, s->id, &LIMITS, err, elen) != 0)
        return SUPER_START_NOT_READY;
    int allowed = net_allow(&cfg->net, uid, dests, ndests, listen_port, dns, err, elen);
    if (allowed != 0 || pipe2(pfd, O_CLOEXEC) != 0) {
        if (pfd[0] < 0 && !err[0])
            snprintf(err, elen, "cannot make its log pipe: %s", strerror(errno));
        net_revoke(&cfg->net, uid, NULL, 0);
        cg_destroy(cfg->cg_parent, s->id);
        return allowed == NET_PENDING ? SUPER_START_PENDING : SUPER_START_NOT_READY;
    }

    int a = 0;
    if (m.runtime == RUNTIME_SHELL)
        sb.argv[a++] = "/bin/sh";
    if (m.runtime == RUNTIME_PYTHON) {
        sb.argv[a++] = "/usr/bin/python3";
        sb.argv[a++] = "-B";
    }
    sb.argv[a++] = exec;
    for (int i = 0; i < m.nargs && a < SANDBOX_MAX_ARGV - 1; i++)
        sb.argv[a++] = m.args[i];
    /* Its one way to the machine: the socket is there before the service
     * is, and the broker answers from what the operator granted. */
    static api_who_t who;
    static char api_env[420];
    char api_path[400];
    memset(&who, 0, sizeof(who));
    snprintf(who.id, sizeof(who.id), "%s", s->id);
    snprintf(who.version, sizeof(who.version), "%s", p->version);
    who.uid = uid;
    for (int i = 0; i < m.ncaps && who.ncaps < MANIFEST_MAX_CAPS; i++)
        if (!caps_needs_grant(m.caps[i]) || state_granted(p, m.caps[i]))
            snprintf(who.caps[who.ncaps++], sizeof(who.caps[0]), "%s", m.caps[i]);
    for (int i = 0; i < nwhere && who.ndests < API_MAX_DESTS; i++)
        snprintf(who.dests[who.ndests++], sizeof(who.dests[0]), "%s", where[i]);
    if (api_open(&r->api, &who, api_path, sizeof(api_path), err, elen) != 0) {
        close(pfd[0]);
        close(pfd[1]);
        net_revoke(&cfg->net, uid, NULL, 0);
        cg_destroy(cfg->cg_parent, s->id);
        return SUPER_START_NOT_READY;
    }
    snprintf(api_env, sizeof(api_env), "FFX_API=%s", api_path);
    sb.env[0] = api_env;
    /* A package with a page may have its page ask the service, and one
     * that answers an M-code or adds a check to the Setup page is asked
     * the same way: the host binds that socket where only it can put a
     * name, and the service gets the listening end alone. */
    static char call_env[32];
    char call_path[400];
    int call_fd = -1;
    if (manifest_has_cap(&m, "ui") || mcodes_of(&m) || manifest_has_cap(&m, "wizard")) {
        if (call_open(cfg->call_dir, s->id, call_path, sizeof(call_path), &call_fd, err, elen) != 0) {
            api_close(&r->api, s->id);
            close(pfd[0]);
            close(pfd[1]);
            net_revoke(&cfg->net, uid, NULL, 0);
            cg_destroy(cfg->cg_parent, s->id);
            return SUPER_START_NOT_READY;
        }
        snprintf(call_env, sizeof(call_env), "FFX_CALL_FD=%d", CALL_FD);
        sb.env[1] = call_env;
        sb.call_fd = call_fd;
    }
    sb.id = s->id;
    sb.uid = uid;
    sb.gid = (gid_t)uid;
    sb.pkg_dir = pkg;
    sb.data_dir = data;
    sb.bind_port = listen_port;
    sb.log_fd = pfd[1];
    sb.need = SANDBOX_NEED_LANDLOCK_FS | (cfg->landlock_fs_only ? 0 : SANDBOX_NEED_LANDLOCK_NET);
    sb.cg_parent = cfg->cg_parent;
    sb.cg_id = s->id;
    if (dns && realpath("/etc/resolv.conf", resolv) && strncmp(resolv, "/etc/", 5) != 0)
        sb.extra_ro[0] = resolv;                        /* the image keeps it on a tmpfs, behind a link */

    pid_t pid = sandbox_spawn(&sb, err, elen);
    close(pfd[1]);
    if (call_fd >= 0)
        close(call_fd);                                 /* the service holds its end; the host connects by name */
    logpipe_t *l = pid > 0 ? log_slot(r, s->id) : NULL;
    if (pid <= 0 || !l) {
        close(pfd[0]);
        if (pid > 0)
            snprintf(err, elen, "no room for its log");
        call_close(cfg->call_dir, s->id);
        api_close(&r->api, s->id);
        net_revoke(&cfg->net, uid, NULL, 0);
        cg_destroy(cfg->cg_parent, s->id);
        return pid > 0 || pid == SANDBOX_NOT_READY ? SUPER_START_NOT_READY : -1;
    }
    memset(l, 0, sizeof(*l));
    snprintf(l->id, sizeof(l->id), "%s", s->id);
    l->fd = pfd[0];
    fcntl(l->fd, F_SETFL, O_NONBLOCK);
    return pid;
}

static void op_stop(void *ctx, svc_t *s)
{
    run_t *r = ctx;
    char err[200];
    if (cg_destroy(r->cfg->cg_parent, s->id) != 0)
        fflog(LOG_ERR, "%s: its group could not be emptied and removed", s->id);
    if (s->slot >= 0 && net_revoke(&r->cfg->net, (uid_t)(STATE_POOL_UID + s->slot), err, sizeof(err)) != 0)
        fflog(LOG_ERR, "%s: %s", s->id, err);
    api_close(&r->api, s->id);
    call_close(r->cfg->call_dir, s->id);
    /* Killed with its group; an ended one is already reaped. One that has
     * not ended yet (a kill that did not land, a task asleep in the
     * kernel) is reaped by the loop's waitpid(-1) when it does, with
     * nothing left to match it: this turn never waits on it. */
    if (s->pid > 0)
        waitpid(s->pid, NULL, WNOHANG);
    log_close(r, s->id);
}

static int op_freeze(void *ctx, svc_t *s, int on)
{
    run_t *r = ctx;
    return cg_freeze(r->cfg->cg_parent, s->id, on);
}

static int op_job_limits(void *ctx, svc_t *s, int on)
{
    run_t *r = ctx;
    return cg_limits(r->cfg->cg_parent, s->id, on ? &JOB_LIMITS : &LIMITS, NULL, 0);
}

static unsigned long long lifts_digest(const state_pkg_t *p);

/* What the quarantine's write checks under the lock. The first ask
 * checks nothing and keeps the lifts it reads, as those the service was
 * set aside under; asked again, the record's lifts must still be those. */
typedef struct {
    svc_t *s;
    int again;
} aside_t;

static int still_aside(const state_pkg_t *p, void *arg)
{
    aside_t *a = arg;
    if (a->again)
        return lifts_digest(p) == a->s->aside_lifts;
    a->s->aside_lifts = lifts_digest(p);
    return 1;
}

/* A quarantine the state could not take is kept under the run directory
 * (aside/<id>, on tmpfs), so that a host that ends before the write
 * lands, however it ends, holds it still when it starts again: the lifts
 * it was set aside under and the reason, written whole and renamed into
 * place, removed once the state takes the record or the operator lifts
 * it. A reboot forgets it with the rest of /run, and the service then
 * runs until its cause sets it aside again. */
static void aside_path(const run_t *r, const char *id, char *out, size_t olen)
{
    snprintf(out, olen, "%.4000s/aside/%.63s", r->cfg->run_dir, id);
}

static void aside_keep(const run_t *r, const svc_t *s)
{
    char p[PATH_MAX], tmp[PATH_MAX];
    aside_path(r, s->id, p, sizeof(p));
    snprintf(tmp, sizeof(tmp), "%.4000s.new", p);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    FILE *f = fd >= 0 ? fdopen(fd, "w") : NULL;
    int ok = f && fprintf(f, "%llx\n%s\n", s->aside_lifts, s->reason) > 0 && fflush(f) == 0;
    if (f)
        fclose(f);
    else if (fd >= 0)
        close(fd);
    if (!ok || rename(tmp, p) != 0) {
        fflog(LOG_ERR, "%s: its unwritten quarantine could not be kept at %s: %s", s->id, p, strerror(errno));
        unlink(tmp);
    }
}

static void aside_drop(const run_t *r, const char *id)
{
    char p[PATH_MAX];
    aside_path(r, id, p, sizeof(p));
    unlink(p);
}

/* What the last host kept under aside/: each is a service set aside
 * again before anything runs, unwritten, so that the first tick asks for
 * its write, or finds the operator lifted it since. The state is the
 * caller's one read of it: at the start, or at the first turn the sync
 * reads it when the start could not, ahead of that turn's starts, so
 * that nothing is started between a read and a take-up. One for a
 * package the state no longer names is removed, and so is one for a
 * service that is running (super_take_aside): taken up after the fact
 * it would set the service aside without stopping it. */
static void aside_restore(run_t *r, super_t *sv, state_t *st)
{
    char dir[PATH_MAX];
    struct dirent *e;
    snprintf(dir, sizeof(dir), "%.4000s/aside", r->cfg->run_dir);
    DIR *d = opendir(dir);
    if (!d)
        return;
    while ((e = readdir(d)) != NULL) {
        char p[PATH_MAX], line[200] = "";
        unsigned long long lifts;
        if (e->d_name[0] == '.' || !manifest_id_ok(e->d_name))
            continue;
        if (!state_find(st, e->d_name)) {
            aside_drop(r, e->d_name);
            continue;
        }
        aside_path(r, e->d_name, p, sizeof(p));
        FILE *f = fopen(p, "re");
        if (!f)
            continue;
        int ok = fscanf(f, "%llx\n", &lifts) == 1 && fgets(line, sizeof(line), f) != NULL;
        fclose(f);
        line[strcspn(line, "\n")] = '\0';
        int took = ok ? super_take_aside(sv, e->d_name, lifts, line) : -1;
        if (took < 0) {
            fflog(LOG_ERR, "%s: a kept quarantine at %s could not be taken up", e->d_name, p);
            continue;
        }
        if (took > 0) {
            fflog(LOG_ERR, "%s: a kept quarantine at %s names a service that is running, and is not taken up: dropped",
                  e->d_name, p);
            aside_drop(r, e->d_name);
            continue;
        }
        fflog(LOG_WARNING, "%s: set aside before the host last stopped, and not written: it stays aside until it is "
              "written, or until the operator lifts it (%s)", e->d_name, line);
    }
    closedir(d);
}
/* The quarantine is remembered in state.json. A write that fails (a full
 * /data) is the policy's to hold (super.c), and it asks again each turn;
 * the aside is kept under the run directory meanwhile (aside_keep), so
 * that a host that ends first holds it again when it starts. Asked
 * again, the write lands only on the record the service was set aside
 * under, so an install or an enable that came after it is never written
 * over; such a lift, or the write that lands, drops the kept aside. */
static int op_quarantine(void *ctx, svc_t *s, const char *why, int again)
{
    run_t *r = ctx;
    char err[200];
    aside_t a = { s, again };
    (void)why;                                          /* the policy keeps it, in s->reason */
    int rc = ext_quarantine_if(&r->cfg->ext, s->id, still_aside, &a, err, sizeof(err));
    if (rc < 0 && !again) {
        fflog(LOG_ERR, "%s: the quarantine could not be written (%s): it stays in force until it is, or until the "
              "operator lifts it", s->id, err);
        aside_keep(r, s);
    } else if (rc >= 0) {
        aside_drop(r, s->id);
    }
    return rc;
}

void run_drop_due(run_drop_t due[], int *n, int max, const char *id, const char *previous, const char *stamp, int busy)
{
    int at = -1;
    for (int i = 0; i < *n; i++)
        if (strcmp(due[i].id, id) == 0)
            at = i;
    if (busy && at < 0 && *n < max)
        at = (*n)++;
    if (busy && at >= 0) {
        /* One put off per package: the latest predecessor, the one the
         * record names now. */
        snprintf(due[at].id, sizeof(due[at].id), "%s", id);
        snprintf(due[at].previous, sizeof(due[at].previous), "%s", previous);
        snprintf(due[at].stamp, sizeof(due[at].stamp), "%s", stamp);
    }
    if (!busy && at >= 0)
        memmove(&due[at], &due[at + 1], sizeof(due[0]) * (size_t)(--*n - at));
}

/* Its predecessor goes once it has run healthy: the one the record named
 * then, and only while the record is still that install's (its stamp) and
 * still names it. The root's lock held by a command (an install's fwup can
 * take minutes) puts the removal off to a later turn rather than holding
 * this one, and an install that lands meanwhile has a predecessor of its
 * own, the same version or another, which stays until its own successor
 * has run healthy. */
static void drop_previous(run_t *r, const char *id, const char *previous, const char *stamp)
{
    char err[200];
    int busy = 0;
    if (ext_drop_previous(&r->cfg->ext, id, previous, stamp, err, sizeof(err)) < 0) {
        busy = errno == EWOULDBLOCK;
        if (!busy)
            fflog(LOG_WARNING, "%s: its previous version could not be removed: %s", id, err);
    }
    run_drop_due(r->drop_due, &r->ndrop_due, SUPER_MAX_SERVICES, id, previous, stamp, busy);
}

const state_pkg_t *run_healthy_record(state_t *st, const char *id, unsigned long long started)
{
    const state_pkg_t *p = state_find(st, id);
    return p && p->previous[0] && run_conf_digest(p) == started ? p : NULL;
}

/* The healthy mark books the removal; the turn's loop takes it up after
 * the judgment (run_drops_now), so no tree is walked in a turn that reads
 * a window open or unknown. One under way when a window opens makes that
 * window's freeze late, never its first fire: the cooling engine
 * acknowledges the window only once the host has paused its services. */
static void op_healthy(void *ctx, svc_t *s)
{
    run_t *r = ctx;
    static state_t st;
    char err[300];
    const state_pkg_t *p = state_load(r->cfg->ext.root, &st, err, sizeof(err)) == 0
                                   ? run_healthy_record(&st, s->id, s->conf_started) : NULL;
    if (p)
        run_drop_due(r->drop_due, &r->ndrop_due, SUPER_MAX_SERVICES, s->id, p->previous, p->stamp, 1);
}

int run_drops_now(int enabled, int armed, int stopping)
{
    return enabled && armed == 0 && !stopping;
}

unsigned long long run_window_word(unsigned long long word, int judged, int enabled, int armed,
                                   unsigned long long window)
{
    if (!judged || !enabled || armed == 0)
        return 0;
    return armed == 1 ? window : word;
}

int run_quiet(int running, int waiting, int enabled)
{
    return !running && (!waiting || !enabled);
}

int run_may_start(int may_start, int file_quiet)
{
    return may_start && !file_quiet;
}

static void op_log(void *ctx, int prio, const char *text)
{
    (void)ctx;
    fflog(prio, "%s", text);
}

static const super_ops_t OPS = { op_start, op_stop, op_freeze, op_job_limits, op_quarantine, op_healthy, op_log };

/* ---- the storage quota --------------------------------------------------------- */

/* The service still runs what state.json says is installed. The
 * operator's removal writes the state first and then deletes the files,
 * and so does a wipe: a package whose manifest or data directory goes
 * from under the measurement that way is no longer installed, or is
 * installed anew, and the next sync stops it. A state that cannot be read
 * says nothing of the kind, and the service is taken as still installed. */
static int still_installed(const run_t *r, const svc_t *s)
{
    static state_t st;
    char err[300];
    if (state_load(r->cfg->ext.root, &st, err, sizeof(err)) != 0)
        return 1;
    const state_pkg_t *p = state_find(&st, s->id);
    return p && run_conf_digest(p) == s->conf_wanted;
}

/* A service's group as /proc/<pid>/cgroup names it: its path under the
 * cgroup v2 mount. A parent outside that mount names nothing to check
 * against (""), and its processes are taken as the group's. */
static void run_group_name(const char *cg_parent, const char *id, char *out, size_t olen)
{
    static const char mount[] = "/sys/fs/cgroup";
    size_t ml = sizeof(mount) - 1;
    out[0] = '\0';
    if (strncmp(cg_parent, mount, ml) == 0 && cg_parent[ml] == '/')
        snprintf(out, olen, "%.200s/%.63s", cg_parent + ml, id);
}

/* One service's measurement, on the measuring thread: its data
 * directory's tree, then what its processes hold open or mapped there
 * unlinked (a file with no name still holds its blocks). The group's
 * processes are read after the walk, just before their files, and each
 * is read only while it is still in the group: a pid the group gave up
 * and another process took is not counted as the group's. The verdict
 * goes into j->used, -1 with the reason when the tree, the group's
 * processes, or their open files and mappings cannot be read or are past
 * their bounds. */
static void quota_measure(quota_job_t *j)
{
    long long held;
    j->err[0] = '\0';
    j->used = quota_dir_bytes(j->data, j->may / QUOTA_ENTRY_BYTES, j->err, sizeof(j->err));
    if (j->used < 0)
        return;
    j->npids = cg_procs(j->cg_parent, j->id, j->pids, RUN_PIDS);
    if (j->npids < 0) {
        snprintf(j->err, sizeof(j->err), "cannot read the processes of its group");
        j->used = -1;
        return;
    }
    held = quota_open_bytes(j->data, j->pids, j->npids, j->group[0] ? j->group : NULL, j->err, sizeof(j->err));
    j->used = held < 0 ? -1 : j->used + held;
}

/* The measuring thread: it takes each posted measurement whole, measures
 * with no lock held, and hands the verdicts back. Its own copy of the
 * jobs is its alone. */
static void *quota_thread(void *arg)
{
    quota_meter_t *q = arg;
    static quota_job_t mine[SUPER_MAX_SERVICES];
    for (;;) {
        pthread_mutex_lock(&q->mu);
        while (!q->stop && q->phase != QUOTA_POSTED)
            pthread_cond_wait(&q->cv, &q->mu);
        if (q->stop) {
            pthread_mutex_unlock(&q->mu);
            return NULL;
        }
        int n = q->n;
        memcpy(mine, q->job, sizeof(mine[0]) * (size_t)n);
        pthread_mutex_unlock(&q->mu);
        for (int i = 0; i < n; i++)
            quota_measure(&mine[i]);
        pthread_mutex_lock(&q->mu);
        memcpy(q->job, mine, sizeof(mine[0]) * (size_t)n);
        q->phase = QUOTA_DONE;
        pthread_mutex_unlock(&q->mu);
    }
}

static int quota_meter_start(quota_meter_t *q, char *err, size_t elen)
{
    pthread_attr_t ta;
    memset(q, 0, sizeof(*q));
    pthread_mutex_init(&q->mu, NULL);
    pthread_cond_init(&q->cv, NULL);
    pthread_attr_init(&ta);
    pthread_attr_setstacksize(&ta, 256 * 1024);
    q->started = pthread_create(&q->thread, &ta, quota_thread, q) == 0;
    pthread_attr_destroy(&ta);
    if (!q->started)
        snprintf(err, elen, "cannot start the thread that measures the data directories");
    return q->started ? 0 : -1;
}

/* After every service has stopped: a measurement under way reads
 * processes that are gone and a tree inside its bounds, and ends. */
static void quota_meter_stop(quota_meter_t *q)
{
    if (!q->started)
        return;
    pthread_mutex_lock(&q->mu);
    q->stop = 1;
    pthread_cond_signal(&q->cv);
    pthread_mutex_unlock(&q->mu);
    pthread_join(q->thread, NULL);
    q->started = 0;
}

/* Sets one service aside for its storage, in words that say why and the
 * way out. The reason is built here and not in s->reason: the supervisor
 * stops the service first, which writes its own words there, and a reason
 * that pointed at that buffer would be gone by the time it was copied
 * back. */
static void quota_aside(super_t *sv, const svc_t *s, const char *why, const char *remedy)
{
    char aside[160];
    fflog(LOG_WARNING, "%s: %s: set aside", s->id, why);
    snprintf(aside, sizeof(aside), "%.99s: %s", why, remedy);
    super_quarantine(sv, s->id, aside);
}

/* One verdict back from the thread, applied only to the start it
 * measured: a service that ended and was started again since, or that
 * is no longer running, is not judged by what its last start held. */
static void quota_apply(run_t *r, super_t *sv, const quota_job_t *j)
{
    char why[200];
    svc_t *s = NULL;
    for (int i = 0; i < sv->n && !s; i++)
        if (strcmp(sv->svc[i].id, j->id) == 0)
            s = &sv->svc[i];
    if (j->used >= 0 && j->used <= j->may)
        return;
    if (!super_same_start(s, j->pid, j->started)) {
        fflog(LOG_INFO, "%s: measured as a start that has ended: its verdict is dropped", j->id);
        return;
    }
    if (j->used < 0) {
        if (!still_installed(r, s))
            return;
        snprintf(why, sizeof(why), "its data directory could not be measured (%.150s)", j->err);
    } else {
        snprintf(why, sizeof(why), "its data directory holds %lld MiB and it may hold %lld", j->used >> 20,
                 j->may >> 20);
    }
    quota_aside(sv, s, why, "remove the package, or clear its data and enable it again");
}

/* Each running service's data directory, measured on its own slow
 * cadence, with what its processes hold open there unlinked. A service
 * over what its manifest asked for, in bytes or in files and directories
 * (one per QUOTA_ENTRY_BYTES of its quota), is quarantined: stopped,
 * remembered, and shown with the reason. So is one whose manifest cannot
 * be read, at once, or whose data directory cannot be measured: what
 * cannot be read is never taken for nothing, and one measurement is the
 * bound, since every part of it has a bound of its own (the entries, the
 * depth, the mappings) and no slow case to wait out.
 *
 * The measurement runs on the measuring thread, from copies the turn
 * takes (each running service's id, its start, its group, its data
 * directory and its quota; the thread reads the group's processes itself,
 * just before their files), so that a package that makes it long holds up
 * nothing of the loop: the freeze for an armed window and the hold files
 * go on meanwhile. The verdicts come back to a later turn, up to one turn
 * after the measurement ends, and the next measurement is posted only
 * once they have.
 *
 * The host does not delete a package's data: that is the operator's to
 * do, by removing the package or by clearing the directory and enabling
 * it again. A manifest that cannot be read is not in the data, and the
 * way out of that is to remove the package and install it again. */
static void quota_turn(run_t *r, super_t *sv, double now)
{
    quota_meter_t *q = &r->meter;
    static quota_job_t jobs[SUPER_MAX_SERVICES];
    int n = -1, idle;

    pthread_mutex_lock(&q->mu);
    if (q->phase == QUOTA_DONE) {
        n = q->n;
        memcpy(jobs, q->job, sizeof(jobs[0]) * (size_t)n);
        q->phase = QUOTA_IDLE;
    }
    idle = q->phase == QUOTA_IDLE;
    pthread_mutex_unlock(&q->mu);
    for (int i = 0; i < n; i++)
        quota_apply(r, sv, &jobs[i]);

    if (!idle || now - r->quota_at < QUOTA_EVERY_S)
        return;
    r->quota_at = now;
    n = 0;
    for (int i = 0; i < sv->n; i++) {
        svc_t *s = &sv->svc[i];
        manifest_t m;
        char err[300], why[200];
        if (s->state != SVC_RUNNING)
            continue;
        if (ext_manifest_of(&r->cfg->ext, s->id, &m, err, sizeof(err)) != 0) {
            snprintf(why, sizeof(why), "its manifest could not be read (%.150s)", err);
            if (still_installed(r, s))
                quota_aside(sv, s, why, "remove the package and install it again");
            continue;
        }
        quota_job_t *j = &jobs[n++];
        memset(j, 0, sizeof(*j));
        snprintf(j->id, sizeof(j->id), "%s", s->id);
        j->pid = s->pid;
        j->started = s->started;
        snprintf(j->data, sizeof(j->data), "%.255s/data/%.63s", r->cfg->ext.root, s->id);
        j->may = quota_of(&m);
        snprintf(j->cg_parent, sizeof(j->cg_parent), "%s", r->cfg->cg_parent);
        run_group_name(r->cfg->cg_parent, s->id, j->group, sizeof(j->group));
    }
    if (n == 0)
        return;
    pthread_mutex_lock(&q->mu);
    memcpy(q->job, jobs, sizeof(jobs[0]) * (size_t)n);
    q->n = n;
    q->phase = QUOTA_POSTED;
    pthread_cond_signal(&q->cv);
    pthread_mutex_unlock(&q->mu);
}

/* ---- motion ------------------------------------------------------------------- */

/* One JSON answer into the broker's buffer: the status, or 500 when it
 * does not fit. */
static int say_json(char *out, size_t olen, int status, json_t *j)
{
    char *text = j ? json_dumps(j, JSON_COMPACT) : NULL;
    json_decref(j);
    if (!text || strlen(text) >= olen) {
        free(text);
        snprintf(out, olen, "{\"error\":\"the answer did not fit\"}");
        return 500;
    }
    snprintf(out, olen, "%s", text);
    free(text);
    return status;
}

/* One motion request on a package's behalf, with the host's own
 * credential. The machine judges it again - its bounds, its mode, its
 * lease, and the sender at the controller port who always wins - and
 * whatever it says is what the package is told. */
static int motion_call(void *ctx, const char *path, char *out, size_t olen)
{
    const run_cfg_t *cfg = ctx;
    char answer[2048] = "";
    int rc = machine_post(&cfg->machine, path, answer, sizeof(answer));
    if (rc == 0) {
        snprintf(out, olen, "%s", answer[0] ? answer : "{\"ok\":true}");
        return 200;
    }
    int status = rc < -1 ? -rc : 502;
    json_t *j = answer[0] ? json_loads(answer, 0, NULL) : NULL;
    const char *why = j ? json_string_value(json_object_get(j, "error")) : NULL;
    if (!why)
        why = j ? json_string_value(json_object_get(j, "message")) : NULL;
    char words[240];
    snprintf(words, sizeof(words), "%s", why ? why : (answer[0] ? answer : "the machine did not answer"));
    for (char *p = words; *p; p++)
        if ((unsigned char)*p < 0x20 || (unsigned char)*p == 0x7f)
            *p = ' ';
    json_decref(j);
    return say_json(out, olen, status, json_pack("{s:s}", "error", words));
}

/* A package's program: the file it named, which must be a file of its
 * own data directory and nothing else.
 *
 * The name carries no directory, so the file is opened through a
 * descriptor for that directory and with O_NOFOLLOW, and that descriptor
 * is what is read. Nothing here resolves a path and then opens it by
 * name a moment later: the directory is the package's own to write, so
 * between the two it could put something else where the checked name
 * was, and what was read would not be what was checked. */
static int job_call(void *ctx, const char *id, const char *program, const char *fields,
                    char *out, size_t olen)
{
    const run_cfg_t *cfg = ctx;
    char data[420];
    char answer[2048] = "";
    int rc;

    if (!program) {
        /* In the package's name: the machine ends its own job and no one
         * else's. */
        char abort_path[120];
        snprintf(abort_path, sizeof(abort_path), "/job/abort?id=%.63s", id);
        rc = machine_post(&cfg->machine, abort_path, answer, sizeof(answer));
    } else {
        if (strchr(program, '/') || strstr(program, "..") || !program[0])
            return say_json(out, olen, 400,
                            json_pack("{s:s}", "error", "program is a file name in this package's data, "
                                                        "with no directory in it"));
        snprintf(data, sizeof(data), "%.255s/data/%.63s", cfg->ext.root, id);
        int dirfd = open(data, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        /* O_NONBLOCK: a FIFO the package made under that name would hold
         * the open until a writer came, and the package is the only one
         * that could be the writer. A regular file ignores the flag. The
         * descriptor must be a regular file before anything reads it. */
        int prog_fd = dirfd < 0 ? -1 : openat(dirfd, program, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        struct stat psb;
        if (prog_fd >= 0 && (fstat(prog_fd, &psb) != 0 || !S_ISREG(psb.st_mode))) {
            close(prog_fd);
            prog_fd = -1;
        }
        if (dirfd >= 0)
            close(dirfd);
        if (prog_fd < 0)
            return say_json(out, olen, 400,
                            json_pack("{s:s}", "error", "that program is not a file of this package's data"));
        fflog(LOG_NOTICE, "%s: it asked to run %s", id, program);
        char with_name[240];
        snprintf(with_name, sizeof(with_name), "%s&name=%.63s", fields ? fields : "", id);
        rc = machine_post_program(&cfg->machine, "/job", prog_fd, with_name, answer, sizeof(answer));
        close(prog_fd);
    }
    if (rc == 0) {
        snprintf(out, olen, "%s", answer[0] ? answer : "{\"ok\":true}");
        return 200;
    }
    int status = rc < -1 ? -rc : 502;
    char words[240];
    snprintf(words, sizeof(words), "%s", answer[0] ? answer : "the machine did not answer");
    for (char *q = words; *q; q++)
        if ((unsigned char)*q < 0x20 || (unsigned char)*q == 0x7f)
            *q = ' ';
    return say_json(out, olen, status, json_pack("{s:s}", "error", words));
}

/* A package's claim on the Grbl sender, carried to forgectrl with the
 * host's own credential and in the package's name; what the machine says
 * is what the package is told. */
static int sender_call(void *ctx, const char *id, int out, char *body, size_t olen)
{
    const run_cfg_t *cfg = ctx;
    char path[200], answer[1024] = "";
    if (out < 0)
        snprintf(path, sizeof(path), "/motion/sender?id=%.63s", id);
    else
        snprintf(path, sizeof(path), "/motion/sender?id=%.63s&out=%d", id, out ? 1 : 0);
    int rc = machine_request(&cfg->machine, out < 0 ? "GET" : "POST", path, answer, sizeof(answer));
    if (rc == 0) {
        snprintf(body, olen, "%s", answer[0] ? answer : "{}");
        return 200;
    }
    int status = rc < -1 ? -rc : 502;
    char words[240];
    snprintf(words, sizeof(words), "%s", answer[0] ? answer : "the machine did not answer");
    for (char *q = words; *q; q++)
        if ((unsigned char)*q < 0x20 || (unsigned char)*q == 0x7f)
            *q = ' ';
    return say_json(body, olen, status, json_pack("{s:s}", "error", words));
}

/* The claims the machine granted, kept fresh for forgectrl while each
 * service runs and still keeps the sender out: one that stops, is turned
 * off, or whose host goes lets it go stale, and forgectrl lets the sender
 * back in. The files are the holds' own form (raised is the claim). */
static void senders_turn(run_t *r, const super_t *sv, const super_inputs_t *in)
{
    static hold_entry_t e[HOLDKEEP_MAX];
    int n = 0;
    for (int i = 0; in->enabled && i < sv->n && n < HOLDKEEP_MAX; i++) {
        const svc_t *s = &sv->svc[i];
        if (!s->present || !s->pkg_enabled || s->state != SVC_RUNNING)
            continue;
        api_hold_t said;
        api_hold_said(&r->api, s->id, &said);
        if (!said.sender_out)
            continue;
        memset(&e[n], 0, sizeof(e[n]));
        snprintf(e[n].id, sizeof(e[n].id), "%s", s->id);
        e[n].raised = 1;
        snprintf(e[n].reason, sizeof(e[n].reason), "keeps the Grbl sender out");
        n++;
    }
    holdkeep_set(&r->senders, e, n);
}

/* ---- the cameras --------------------------------------------------------------- */

/* One frame for a package, from forgectrl's own camera route. It is
 * always asked for as a background capture: a package is never the
 * person standing at the machine, so the machine refuses it while a job
 * is armed. Runs on the broker's camera thread. */
static int camera_call(void *ctx, const char *cam, int full, int quality, int lamp, int measure,
                       unsigned char **jpeg, size_t *len, char *ctype, size_t clen,
                       char *out, size_t olen)
{
    const run_cfg_t *cfg = ctx;
    char path[160];
    int n = snprintf(path, sizeof(path), "/cam/snapshot?cam=%.8s&res=%s&background=1",
                     cam, full ? "full" : "half");
    if (quality > 0 && n > 0 && (size_t)n < sizeof(path))
        n += snprintf(path + n, sizeof(path) - (size_t)n, "&q=%d", quality);
    if (lamp >= 0 && n > 0 && (size_t)n < sizeof(path))
        n += snprintf(path + n, sizeof(path) - (size_t)n, "&lamp=%d", lamp);
    if (measure && n > 0 && (size_t)n < sizeof(path))
        snprintf(path + n, sizeof(path) - (size_t)n, "&measure=1");

    int rc = machine_get_blob(&cfg->machine, path, jpeg, len, ctype, clen);
    if (rc == 0 && *len > 2 && (*jpeg)[0] == 0xff && (*jpeg)[1] == 0xd8)
        return 200;
    if (rc == 0) {
        /* A 200 that is not a JPEG is not passed on as one. */
        free(*jpeg);
        *jpeg = NULL;
        *len = 0;
        snprintf(out, olen, "{\"error\":\"the machine's answer was not a frame\"}");
        return 502;
    }
    /* The machine's own refusal, in its own words: the lid is open, a
     * job is armed, or the measuring laser is not free. It answers a refusal as plain text on this
     * route and as JSON on others, so both are read and whichever it
     * sent is what the package is told. */
    int status = rc < -1 ? -rc : 502;
    char words[200] = "";
    json_t *j = *jpeg && *len ? json_loadb((const char *)*jpeg, *len, 0, NULL) : NULL;
    const char *why = j ? json_string_value(json_object_get(j, "error")) : NULL;
    if (!why)
        why = j ? json_string_value(json_object_get(j, "message")) : NULL;
    if (why) {
        snprintf(words, sizeof(words), "%s", why);
    } else if (*jpeg && *len) {
        /* Plain text, as far as it is printable: what the machine said
         * goes on, and nothing that is not text does. */
        size_t n = *len < sizeof(words) - 1 ? *len : sizeof(words) - 1;
        size_t k = 0;
        for (size_t i = 0; i < n; i++) {
            unsigned char ch = (*jpeg)[i];
            if (ch >= 0x20 && ch < 0x7f)
                words[k++] = (char)ch;
            else if (ch == '\n' || ch == '\t')
                words[k++] = ' ';
        }
        words[k] = '\0';
    }
    say_json(out, olen, status, json_pack("{s:s}", "error",
                                          words[0] ? words : "the machine did not answer the camera"));
    json_decref(j);
    free(*jpeg);
    *jpeg = NULL;
    *len = 0;
    return status;
}

/* ---- a package's own settings ------------------------------------------------- */

/* The broker's way to a package's own settings. The schema is the
 * package's installed manifest, read afresh each time: an update that
 * changes the schema changes what its settings are from that moment, and
 * the host never holds a schema the package no longer ships. */
static int settings_call(void *ctx, const char *id, const char *patch, size_t plen, char *out, size_t olen)
{
    const run_cfg_t *cfg = ctx;
    manifest_t m;
    char err[300];

    if (ext_manifest_of(&cfg->ext, id, &m, err, sizeof(err)) != 0)
        return say_json(out, olen, 502, json_pack("{s:s}", "error", err));
    if (m.nsettings == 0)
        return say_json(out, olen, 404, json_pack("{s:s}", "error", "this package declares no settings"));
    if (patch) {
        json_error_t je;
        json_t *body = json_loadb(patch, plen, JSON_REJECT_DUPLICATES, &je);
        int rc = body ? settings_write(cfg->ext.root, id, &m, body, err, sizeof(err))
                      : (snprintf(err, sizeof(err), "the body is a JSON object of settings"), -1);
        json_decref(body);
        if (rc != 0)
            return say_json(out, olen, 400, json_pack("{s:s}", "error", err));
        fflog(LOG_NOTICE, "%s: it changed its own settings", id);
    }
    return say_json(out, olen, 200,
                        json_pack("{s:o, s:o}", "settings", settings_read(cfg->ext.root, id, &m),
                                  "schema", settings_schema_json(&m)));
}

/* ---- one turn ---------------------------------------------------------------- */

/* A service has ended: a required hold of its stands in the host's words
 * now, before the stop's waits and the next turn. */
static void raise_ended(run_t *r, const super_t *sv, pid_t pid)
{
    for (int i = 0; i < sv->n; i++)
        if (pid > 0 && sv->svc[i].pid == pid && sv->svc[i].hold_required)
            holdkeep_raise(&r->holds, sv->svc[i].id, "the extension is not running");
}

/* The broker's word for a package that has just changed it, on the
 * broker's thread, before the package is answered: a hold raised is on
 * disk at once (holdkeep_raise(): an entry the turn already keeps, only
 * toward raised), and so is a claim on the sender the machine granted.
 * A clear, and a claim let go, wait for the turn. */
static void broker_said(void *ctx, const char *id, int raised, const char *reason, int sender_out)
{
    run_t *r = ctx;
    if (raised)
        holdkeep_raise(&r->holds, id, reason);
    if (sender_out)
        holdkeep_claim(&r->senders, id, "keeps the Grbl sender out");
}

/* The holds, as they stand after this turn's policy. A package that is
 * enabled and runs in this controller mode has a file while extensions are
 * on; every other case has none, and that is the operator's exit. The
 * package's own word arrives over its API socket (POST /v0/hold) and
 * starts clear with every start of its service. */
static void holds_turn(run_t *r, const super_t *sv, const super_inputs_t *in)
{
    static hold_entry_t e[HOLDKEEP_MAX];
    char now_dropped[SUPER_MAX_SERVICES][64];
    int n = 0, nd = 0;
    for (int i = 0; in->enabled && i < sv->n && n < HOLDKEEP_MAX; i++) {
        const svc_t *s = &sv->svc[i];
        /* A required hold of a package whose modes are not known (its
         * manifest has not read since this host started) is raised in the
         * host's words, whatever the mode: the host cannot say it does not
         * apply. */
        int known = s->mode_grbl || s->mode_cloud;
        int mode_ok = !known ? s->hold_required : in->mode_cloud < 0 ? 1 : in->mode_cloud ? s->mode_cloud : s->mode_grbl;
        if (!s->present || !s->hold || !s->pkg_enabled || !mode_ok)
            continue;
        api_hold_t said;
        api_hold_said(&r->api, s->id, &said);
        if (hold_decide(s->id, s->hold_required, s->state == SVC_RUNNING, s->healthy, said.raised, said.reason, &e[n]))
            snprintf(now_dropped[nd++], sizeof(now_dropped[0]), "%s", s->id);
        n++;
    }
    holdkeep_set(&r->holds, e, n);
    for (int i = 0; i < nd; i++) {
        int said = 0;
        for (int k = 0; k < r->ndropped; k++)
            said |= strcmp(r->dropped[k], now_dropped[i]) == 0;
        if (!said)
            fflog(LOG_WARNING, "%s: its advisory hold is dropped while it is not running", now_dropped[i]);
    }
    memcpy(r->dropped, now_dropped, sizeof(now_dropped[0]) * (size_t)nd);
    r->ndropped = nd;
}

_Static_assert(EXT_DESTS_MAX <= NET_MAX_DESTS && EXT_DESTS_MAX <= SANDBOX_MAX_PORTS - 1 && API_MAX_DESTS >= NET_MAX_DESTS,
               "a service's destinations fit the rule table, the sandbox's ports (the resolver's besides), and its answer");

/* FNV-1a over the parts in order. */
static unsigned long long digest(const char *const *parts, int n)
{
    unsigned long long h = 1469598103934665603ULL;
    for (int i = 0; i < n; i++)
        for (const unsigned char *c = (const unsigned char *)parts[i];; c++) {
            h = (h ^ *c) * 1099511628211ULL;            /* the NUL too: it keeps "ab","c" from "a","bc" */
            if (!*c)
                break;
        }
    return h;
}

/* What a service runs with, as the supervisor compares it: its install
 * (the version, and the stamp every install writes anew, so a package
 * removed and installed again between two turns is not taken for the one
 * still running) and the operator's destinations, in order. */
unsigned long long run_conf_digest(const state_pkg_t *p)
{
    const char *parts[2 + STATE_MAX_DESTS];
    int n = 0;
    parts[n++] = p->version;
    parts[n++] = p->stamp;
    for (int i = 0; i < p->ndests; i++)
        parts[n++] = p->dests[i];
    return digest(parts, n);
}

/* The operator's lifts of a quarantine, as the supervisor compares them:
 * the install, and the count of the operator's enables. A destination the
 * operator names lifts nothing. */
static unsigned long long lifts_digest(const state_pkg_t *p)
{
    char enables[16];
    snprintf(enables, sizeof(enables), "%u", p->enables);
    const char *const parts[] = { p->version, p->stamp, enables };
    return digest(parts, 3);
}

/* What is installed, into the policy's table. */
/* The table from the state, read into st for the turn: 0, or -1 when the
 * state cannot be read, and nothing is changed. A service that is not
 * running takes what it runs in and what it answers from its manifest,
 * read afresh; one whose manifest cannot be read (a tree the operator's
 * hand took, or a damaged /data) is held out with that reason, said
 * once, since nothing is known of it: the way out is to remove the
 * package and install it again. */
static int sync_installed(run_t *r, super_t *sv, state_t *st)
{
    static manifest_t m;
    char err[300];
    if (state_load(r->cfg->ext.root, st, err, sizeof(err)) != 0) {
        fflog(LOG_ERR, "%s: nothing is changed until it reads", err);
        return -1;
    }
    super_sync_begin(sv);
    for (int i = 0; i < st->n; i++) {
        const state_pkg_t *p = &st->pkgs[i];
        if (p->slot < 0)
            continue;                                   /* nothing of it runs on the machine */
        svc_t *s = super_service(sv, p->id);
        if (!s)
            continue;
        s->present = 1;
        s->slot = p->slot;
        s->job_time = state_granted(p, "job_time.run");
        s->hold = state_granted(p, "hold");
        s->hold_required = s->hold && p->hold_required;
        s->pkg_enabled = p->enabled;
        s->conf_wanted = run_conf_digest(p);
        s->lifts = lifts_digest(p);
        if (s->state != SVC_RUNNING) {
            if (ext_manifest_of(&r->cfg->ext, p->id, &m, err, sizeof(err)) == 0) {
                s->mode_grbl = m.mode_grbl;
                s->mode_cloud = m.mode_cloud;
                s->mcodes = mcodes_of(&m);
                s->held_out[0] = '\0';
            } else {
                char why[sizeof(s->held_out)];
                snprintf(why, sizeof(why), "its manifest could not be read (%.80s): remove the package and install "
                         "it again", err);
                if (strcmp(why, s->held_out) != 0)
                    fflog(LOG_WARNING, "%s: %s", p->id, why);
                snprintf(s->held_out, sizeof(s->held_out), "%s", why);
            }
        }
        s->wanted = p->enabled && !p->quarantined && !s->held_out[0];
        if (p->quarantined && s->state != SVC_RUNNING && s->state != SVC_QUARANTINED) {
            s->state = SVC_QUARANTINED;
            if (!s->reason[0])
                snprintf(s->reason, sizeof(s->reason), "quarantined");
        }
    }
    super_sync_end(sv);
    if (ext_required_holds_sync(&r->cfg->ext, st) != 0)
        fflog(LOG_WARNING, "the required holds under %s could not be made to match the state", r->cfg->ext.root);
    return 0;
}

/* quiet: run_quiet's answer for the turn. r->file_quiet follows what the
 * file says once this returns: quiet when the file says so, kept as it was
 * when a write fails. */
static void write_status(run_t *r, const super_t *sv, const machine_t *mc, int quiet)
{
    json_t *top = json_object(), *list = json_array();
    /* The file is written when it changes and outlives a host that was
     * killed: the pid says whose word it is. */
    json_object_set_new(top, "pid", json_integer(getpid()));
    json_object_set_new(top, "enabled", json_boolean(mc->enabled));
    json_object_set_new(top, "off_reason", json_string(mc->off_reason));
    json_object_set_new(top, "armed", mc->armed < 0 ? json_null() : json_boolean(mc->armed));
    json_object_set_new(top, "window", json_integer((json_int_t)r->window_word));
    json_object_set_new(top, "quiet", json_boolean(quiet));
    json_object_set_new(top, "not_ready", json_string(mc->not_ready));
    json_object_set_new(top, "events", json_pack("{s:b, s:i}", "connected", evfeed_connected(&r->feed),
                                                 "wanted", api_events_wanted(&r->api)));
    /* Who answers which M-code now: a running service that may run while
     * a job is armed. forgectrl tells the GRBL controller these numbers. */
    json_t *mcodes = json_array();
    for (int i = 0; i < sv->n; i++) {
        const svc_t *s = &sv->svc[i];
        for (int k = 0; super_answers_mcodes(s) && k <= CAPS_MCODE_MAX - CAPS_MCODE_MIN; k++)
            if (s->mcodes & (1UL << k))
                json_array_append_new(mcodes, json_pack("{s:i, s:s}", "code", CAPS_MCODE_MIN + k, "id", s->id));
    }
    json_object_set_new(top, "mcodes", mcodes);
    for (int i = 0; i < sv->n; i++) {
        const svc_t *s = &sv->svc[i];
        json_t *j = json_object();
        json_object_set_new(j, "id", json_string(s->id));
        json_object_set_new(j, "state", json_string(super_state_name(s->state)));
        json_object_set_new(j, "account", json_sprintf("ffx%d", s->slot));
        json_object_set_new(j, "pid", json_integer(s->state == SVC_RUNNING ? s->pid : 0));
        json_object_set_new(j, "frozen", json_boolean(s->frozen));
        json_object_set_new(j, "job_limited", json_boolean(s->job_limited));
        json_object_set_new(j, "healthy", json_boolean(s->healthy));
        if (s->hold)
            json_object_set_new(j, "hold", json_string(s->hold_required ? "required" : "advisory"));
        json_object_set_new(j, "reason", json_string(s->reason));
        json_array_append_new(list, j);
    }
    json_object_set_new(top, "services", list);
    char *text = json_dumps(top, JSON_INDENT(1) | JSON_SORT_KEYS);
    json_decref(top);
    if (!text)
        return;
    if (r->last_status && strcmp(text, r->last_status) == 0) {
        r->file_quiet = quiet;                          /* the file says it already */
    } else if (run_status_file(r->cfg->run_dir, text) == 0) {
        free(r->last_status);
        r->last_status = text;                          /* kept: it is what the file says now */
        r->file_quiet = quiet;
        text = NULL;
    }
    free(text);
}

int run_status_file(const char *run_dir, const char *text)
{
    char path[400], tmp[420];
    snprintf(path, sizeof(path), "%.380s/status.json", run_dir);
    snprintf(tmp, sizeof(tmp), "%.380s/status.json.new", run_dir);
    FILE *f = fopen(tmp, "we");
    if (!f)
        return -1;
    fputs(text, f);
    fputc('\n', f);
    if (fclose(f) != 0 || rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

/* Every environment variable this program reads, in one place: the
 * host's start notice names the ones that are set (names only), and
 * run_test.py holds this list to the sources. They exist for the host
 * tests and the harnesses; nothing on a machine sets one. */
static const char *const ENV_OVERRIDES[] = {
    "FFLOG_CONF", "FFLOG_LEVEL", "FFLOG_SOCK", "FFLOG_STDERR", "FORGEEXT_HOST_TOKEN_FILE",
};

static void say_env_overrides(void)
{
    char line[256];
    size_t off = 0;
    for (size_t i = 0; i < sizeof(ENV_OVERRIDES) / sizeof(*ENV_OVERRIDES); i++) {
        if (!getenv(ENV_OVERRIDES[i]))
            continue;
        int n = snprintf(line + off, sizeof(line) - off, "%s%s", off ? " " : "", ENV_OVERRIDES[i]);
        if (n < 0 || (size_t)n >= sizeof(line) - off)
            break;
        off += (size_t)n;
    }
    if (off)
        fflog(LOG_NOTICE, "environment overrides in force: %s", line);
}

int run_daemon(const run_cfg_t *cfg)
{
    static run_t r;
    static super_t sv;
    static state_t st;
    char err[300];
    sigset_t mask;

    memset(&r, 0, sizeof(r));
    r.cfg = cfg;
    r.file_quiet = 1;                                   /* what the last host's file says is not known */
    if (geteuid() != 0) {
        fprintf(stderr, "forgeext run: needs root\n");
        return 2;
    }
    if (ext_root_prepare(&cfg->ext, err, sizeof(err)) != 0 || cg_ready(cfg->cg_parent, err, sizeof(err)) != 0) {
        fflog(LOG_ERR, "not starting: %s", err);
        fprintf(stderr, "forgeext run: %s\n", err);
        return 1;
    }
    char aside_dir[PATH_MAX];
    snprintf(aside_dir, sizeof(aside_dir), "%.4000s/aside", cfg->run_dir);
    if ((mkdir(cfg->run_dir, 0755) != 0 && errno != EEXIST) || (mkdir(aside_dir, 0700) != 0 && errno != EEXIST)) {
        fflog(LOG_ERR, "not starting: cannot make %s: %s", cfg->run_dir, strerror(errno));
        return 1;
    }
    /* One daemon: a second one would sweep the first one's services. The
     * lock is held until the process ends, however it ends. */
    char lockpath[PATH_MAX];
    snprintf(lockpath, sizeof(lockpath), "%.4000s/daemon.lock", cfg->run_dir);
    int lfd = open(lockpath, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (lfd < 0 || flock(lfd, LOCK_EX | LOCK_NB) != 0) {
        fflog(LOG_ERR, "not starting: another extension host holds %s", lockpath);
        fprintf(stderr, "forgeext run: another extension host is running\n");
        if (lfd >= 0)
            close(lfd);
        return 1;
    }
    /* A daemon that was killed left its services running, thawed, with
     * their ways out open, and nobody to freeze them when a job arms.
     * Nothing this one did not start runs under it. */
    int groups = cg_sweep(cfg->cg_parent);
    int chains = net_sweep(&cfg->net, err, sizeof(err));
    if (groups < 0) {
        fflog(LOG_ERR, "not starting: a group under %s could not be emptied and removed", cfg->cg_parent);
        close(lfd);
        return 1;
    }
    if (groups > 0 || chains > 0)
        fflog(LOG_WARNING, "a previous extension host left %d group(s) and %d allowlist chain(s): removed", groups,
              chains > 0 ? chains : 0);
    if (chains < 0)
        fflog(LOG_WARNING, "the allowlist could not be swept (%s): a start replaces its own account's chain", err);
    sigemptyset(&mask);
    sigaddset(&mask, SIGCHLD);
    sigaddset(&mask, SIGTERM);
    sigaddset(&mask, SIGINT);
    sigprocmask(SIG_BLOCK, &mask, NULL);
    int sfd = signalfd(-1, &mask, SFD_CLOEXEC | SFD_NONBLOCK);
    if (sfd < 0)
        return 1;
    if (holdkeep_start(&r.holds, cfg->holds_dir, HOLDKEEP_MAIN_S, err, sizeof(err)) != 0) {
        fflog(LOG_ERR, "not starting: %s", err);
        close(lfd);
        return 1;
    }
    /* The claims sit beside the holds: a host whose holds were put
     * elsewhere (a test's) puts its claims there too. */
    char senders_dir[300];
    snprintf(senders_dir, sizeof(senders_dir), "%s", cfg->senders_dir);
    if (!strcmp(cfg->senders_dir, RUN_SENDERS_DIR_DEFAULT) && strcmp(cfg->holds_dir, HOLDKEEP_DIR_DEFAULT)) {
        const char *slash = strrchr(cfg->holds_dir, '/');
        if (slash && slash > cfg->holds_dir)
            snprintf(senders_dir, sizeof(senders_dir), "%.*s/sender-out", (int)(slash - cfg->holds_dir), cfg->holds_dir);
    }
    if (holdkeep_start(&r.senders, senders_dir, HOLDKEEP_MAIN_S, err, sizeof(err)) != 0) {
        fflog(LOG_ERR, "not starting: %s", err);
        holdkeep_stop(&r.holds);
        close(lfd);
        return 1;
    }
    if (evfeed_start(&r.feed, &cfg->machine, err, sizeof(err)) != 0) {
        fflog(LOG_ERR, "not starting: %s", err);
        holdkeep_stop(&r.holds);
        holdkeep_stop(&r.senders);
        close(lfd);
        return 1;
    }
    if (api_start(&r.api, cfg->api_dir, &cfg->machine, &r.feed, settings_call, (void *)cfg,
                  camera_call, (void *)cfg, motion_call, (void *)cfg,
                  job_call, (void *)cfg, sender_call, (void *)cfg, err, sizeof(err)) != 0) {
        fflog(LOG_ERR, "not starting: %s", err);
        evfeed_stop(&r.feed);
        holdkeep_stop(&r.holds);
        holdkeep_stop(&r.senders);
        close(lfd);
        return 1;
    }
    api_set_said(&r.api, broker_said, &r);
    if (quota_meter_start(&r.meter, err, sizeof(err)) != 0) {
        fflog(LOG_ERR, "not starting: %s", err);
        api_stop(&r.api);
        evfeed_stop(&r.feed);
        holdkeep_stop(&r.holds);
        holdkeep_stop(&r.senders);
        close(lfd);
        return 1;
    }
    super_init(&sv, &OPS, &r);
    /* What the last host kept is taken up before anything runs, from
     * the state as it reads now; one that does not read now is left for
     * the first turn whose sync reads it. */
    int restored = state_load(cfg->ext.root, &st, err, sizeof(err)) == 0;
    if (restored)
        aside_restore(&r, &sv, &st);
    fflog(LOG_NOTICE, "started: extension root %s, groups under %s", cfg->ext.root, cfg->cg_parent);
    say_env_overrides();

    int stopping = 0, turns = 0;
    double next = mono();
    while (!stopping) {
        struct pollfd fds[SUPER_MAX_SERVICES + 1];
        logpipe_t *who[SUPER_MAX_SERVICES + 1];
        int n = 0;
        fds[n].fd = sfd;
        fds[n++].events = POLLIN;
        for (int i = 0; i < SUPER_MAX_SERVICES; i++)
            if (r.logs[i].fd > 0) {
                who[n] = &r.logs[i];
                fds[n].fd = r.logs[i].fd;
                fds[n++].events = POLLIN;
            }
        double left = next - mono();
        poll(fds, (nfds_t)n, left > 0 ? (int)(left * 1000) + 1 : 0);
        for (int i = 1; i < n; i++)
            if (fds[i].revents & (POLLIN | POLLHUP))
                log_drain(who[i]);
        struct signalfd_siginfo si;
        while (read(sfd, &si, sizeof(si)) == (ssize_t)sizeof(si)) {
            if (si.ssi_signo == SIGTERM || si.ssi_signo == SIGINT)
                stopping = 1;
        }
        int status;
        pid_t pid;
        while ((pid = waitpid(-1, &status, WNOHANG)) > 0) {
            raise_ended(&r, &sv, pid);
            super_child_exited(&sv, pid, status, mono());
        }
        if (mono() < next && !stopping)
            continue;
        next = mono() + 1.0;

        machine_t mc;
        int waiting = 0;
        /* A state unreadable as the host started and readable now: what
         * the last host kept is taken up here, from the state this sync
         * read, before this turn starts anything, as it would have been
         * at the start. */
        if (sync_installed(&r, &sv, &st) == 0 && !restored) {
            aside_restore(&r, &sv, &st);
            restored = 1;
        }
        for (int i = 0; i < sv.n; i++)
            waiting |= sv.svc[i].wanted && sv.svc[i].state != SVC_RUNNING;
        machine_read(&cfg->machine, &mc, waiting);
        /* A service whose account cannot walk to its package would end at
         * once, five times, and be quarantined for a fault that is the
         * machine's: it is the machine that is not ready. So is a machine
         * whose root mount is not shared, where a service would hold on to
         * the machine's mounts. */
        if (mc.may_start) {
            if (ext_root_reachable(&cfg->ext, err, sizeof(err)) != 0 || sandbox_root_shared(err, sizeof(err)) != 0) {
                mc.may_start = 0;
                snprintf(mc.not_ready, sizeof(mc.not_ready), "%.95s", err);
                if (strcmp(err, r.unreachable) != 0)
                    fflog(LOG_ERR, "no service can start: %s", err);
                snprintf(r.unreachable, sizeof(r.unreachable), "%s", err);
            } else {
                r.unreachable[0] = '\0';
            }
        }
        super_inputs_t in = { mc.enabled, mc.may_start, mc.armed, mc.mode_cloud, mc.off_reason };
        int window = mc.enabled && mc.armed != 0;       /* one that cannot be read is open, as the supervisor has it */
        if (r.enabled && !mc.enabled && !stopping) {
            host_event(&r, "ext.shutdown", mc.off_reason[0] ? mc.off_reason : "extensions are off");
            r.grace_until = mono() + cfg->shutdown_grace_s;
        }
        if (window && !r.window && !stopping)
            host_event(&r, "ext.will_freeze", NULL);
        /* Inside the grace the running services are left running - nothing
         * starts and nothing is stopped yet; an armed window still freezes
         * them, as it would any other turn. */
        super_inputs_t tick = in;
        unsigned long long tick_window = mc.window;
        if (!mc.enabled && mono() < r.grace_until) {
            tick.enabled = 1;
            tick.may_start = 0;
            /* machine_read() asks nothing with extensions off, so the
             * window is asked for here: a service is frozen inside the
             * grace for a window that is open or cannot be read, and
             * never for want of the question. */
            tick.armed = machine_armed(&cfg->machine, &tick_window);
        }
        /* A start waits for a status file that does not say quiet: the
         * cooling engine takes quiet as a host that will start nothing. */
        tick.may_start = run_may_start(tick.may_start, r.file_quiet);
        if (!stopping)
            super_tick(&sv, &tick, mono());
        r.window_word = run_window_word(r.window_word, !stopping, tick.enabled, tick.armed, tick_window);
        for (int i = r.ndrop_due - 1; i >= 0 && run_drops_now(tick.enabled, tick.armed, stopping); i--) {
            run_drop_t due = r.drop_due[i];
            drop_previous(&r, due.id, due.previous, due.stamp);
        }
        if (!window && r.window && mc.enabled && !stopping)
            host_event(&r, "ext.thawed", NULL);
        r.window = window;
        r.enabled = mc.enabled;
        quota_turn(&r, &sv, mono());
        holds_turn(&r, &sv, &in);
        senders_turn(&r, &sv, &in);
        /* The machine's stream is held while somebody reads it and let go
         * when nobody does: forgectrl samples its own state only while a
         * stream is open. */
        evfeed_want(&r.feed, mc.enabled ? api_events_wanted(&r.api) : 0);
        waiting = 0;
        for (int i = 0; i < sv.n; i++)
            waiting |= sv.svc[i].wanted && sv.svc[i].state != SVC_RUNNING;
        write_status(&r, &sv, &mc, run_quiet(super_running(&sv) > 0, waiting, tick.enabled));
        if (cfg->ticks && ++turns >= cfg->ticks)
            stopping = 1;
    }
    if (super_running(&sv)) {
        host_event(&r, "ext.shutdown", "the extension host is stopping");
        /* The machine's second, whatever --shutdown-grace says: no turn runs
         * here, so nothing would be frozen for a window opening meanwhile. */
        struct timespec grace = { (time_t)RUN_SHUTDOWN_GRACE_S, 0 };
        nanosleep(&grace, NULL);                        /* the broker's thread answers the polls meanwhile */
    }
    /* Every required hold stands in the host's words before its package
     * is stopped, and is left to go stale raised (holdkeep_stop()). */
    for (int i = 0; i < sv.n; i++)
        if (sv.svc[i].hold_required)
            holdkeep_raise(&r.holds, sv.svc[i].id, "the extension host is stopping");
    super_stop_all(&sv, "the extension host is stopping");
    quota_meter_stop(&r.meter);
    holdkeep_stop(&r.holds);
    holdkeep_stop(&r.senders);
    api_stop(&r.api);
    evfeed_stop(&r.feed);
    machine_t off;
    memset(&off, 0, sizeof(off));
    snprintf(off.off_reason, sizeof(off.off_reason), "the extension host is not running");
    off.armed = -1;
    r.window_word = 0;
    write_status(&r, &sv, &off, 1);                     /* every service stopped: quiet */
    free(r.last_status);
    r.last_status = NULL;
    fflog(LOG_NOTICE, "stopped");
    close(sfd);
    close(lfd);
    return 0;
}
