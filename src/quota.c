/*
 * quota.c - how much of the machine's storage a package's data may take
 * Copyright 2026 514 LLC d/b/a OpenGlow
 * Written by Scott Wiederhold
 * SPDX-License-Identifier: MIT
 *
 * See quota.h.
 */
#define _GNU_SOURCE
#include "quota.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static long long fail(char *err, size_t elen, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));

static long long fail(char *err, size_t elen, const char *fmt, ...)
{
    if (err && elen) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(err, elen, fmt, ap);
        va_end(ap);
    }
    return -1;
}

long long quota_of(const manifest_t *m)
{
    for (int i = 0; i < m->ncaps; i++)
        if (strncmp(m->caps[i], "storage:", 8) == 0) {
            long long mib = atoll(m->caps[i] + 8);
            if (mib > 0)
                return mib << 20;
        }
    return (long long)QUOTA_DEFAULT_MIB << 20;
}

/* The tree under the directory fd is open on, or -1 with the reason;
 * the walk owns fd and closes it. Every entry is examined and opened
 * relative to the descriptor of the directory it was read from, by its
 * name and with O_NOFOLLOW: nothing here resolves a path and then opens
 * it by name a moment later, so a directory the package replaces with a
 * link while it is measured is not followed, and no path is built that
 * could fail to fit. What the walk cannot measure is not counted as
 * nothing: the measurement fails, and the caller sets the service aside
 * with the reason. The entries are counted in *entries across the whole
 * tree, and the walk fails past max_entries: what is over the bound is
 * not walked, so the bound is on the walk's time as well. */
static long long walk(int fd, int depth, long long max_entries, long long *entries, char *err, size_t elen)
{
    DIR *d;
    struct dirent *e;
    long long total = 0;

    d = fdopendir(fd);
    if (!d) {
        int saved = errno;
        close(fd);
        return fail(err, elen, "cannot read a directory: %s", strerror(saved));
    }
    while ((errno = 0, e = readdir(d)) != NULL) {
        struct stat st;
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;
        if (fstatat(fd, e->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            if (errno == ENOENT)
                continue;                           /* gone between readdir and stat: it holds nothing now */
            total = fail(err, elen, "cannot examine %s: %s", e->d_name, strerror(errno));
            break;
        }
        if (++*entries > max_entries) {
            total = fail(err, elen, "holds more than %lld files and directories", max_entries);
            break;
        }
        /* The blocks, not the size: a sparse file has taken what it has
         * taken, and a small file has taken a whole block. */
        total += (long long)st.st_blocks * 512;
        if (!S_ISDIR(st.st_mode))
            continue;
        if (depth + 1 > QUOTA_MAX_DEPTH) {
            total = fail(err, elen, "%s is deeper than the %d directories the host measures", e->d_name,
                         QUOTA_MAX_DEPTH);
            break;
        }
        int sub = openat(fd, e->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (sub < 0) {
            if (errno == ENOENT)
                continue;                           /* gone between its stat and its open: it holds nothing now */
            total = errno == ELOOP || errno == ENOTDIR
                    ? fail(err, elen, "%s changed while it was measured", e->d_name)
                    : fail(err, elen, "cannot read %s: %s", e->d_name, strerror(errno));
            break;
        }
        long long under = walk(sub, depth + 1, max_entries, entries, err, elen);
        if (under < 0) {
            total = -1;
            break;
        }
        total += under;
    }
    /* readdir returns NULL at the end of a listing and when the listing
     * fails, and only errno tells the two apart. A listing that fails part
     * way is a directory that cannot be read, never one that holds only
     * what came before the fault. */
    if (!e && errno != 0)
        total = fail(err, elen, "cannot read a directory: %s", strerror(errno));
    closedir(d);
    return total;
}

long long quota_dir_bytes(const char *path, long long max_entries, char *err, size_t elen)
{
    long long entries = 0;
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return fail(err, elen, "cannot read %s: %s", path, strerror(errno));
    return walk(fd, 0, max_entries, &entries, err, elen);
}

/* One open file, by device and inode, for counting a file open more
 * than once as the one file it is. */
typedef struct {
    dev_t dev;
    ino_t ino;
} open_file_t;

static int seen_before(open_file_t *seen, int *nseen, const struct stat *st)
{
    for (int i = 0; i < *nseen; i++)
        if (seen[i].dev == st->st_dev && seen[i].ino == st->st_ino)
            return 1;
    if (*nseen < QUOTA_OPEN_MAX) {
        seen[*nseen].dev = st->st_dev;
        seen[*nseen].ino = st->st_ino;
        (*nseen)++;
    }
    return 0;
}

/* A name the kernel gives an open or mapped file, matched as the file
 * the count is after: under the data directory (real, of rlen bytes, as
 * the kernel names it), and unlinked. A file with a name is the walk's
 * to count. */
static int unlinked_under(const char *name, size_t len, const char *real, size_t rlen)
{
    static const char gone[] = " (deleted)";
    return len >= rlen + 1 + sizeof(gone) - 1 && strncmp(name, real, rlen) == 0 && name[rlen] == '/'
           && strcmp(name + len - (sizeof(gone) - 1), gone) == 0;
}

/* A look under /proc/<pid> that failed because the process is gone: its
 * directory names nothing, or names a process that has ended. */
static int ended(int e)
{
    return e == ENOENT || e == ESRCH;
}

/* Whether the process pdir is open on is in the group named, as its
 * /proc/<pid>/cgroup names it (cgroup v2: the one line "0::<path>"): 1,
 * 0 when it is in another, or when it has ended (it holds nothing for the
 * group then), -1 with errno when the file cannot be read. */
static int in_group(int pdir, const char *group)
{
    char line[PATH_MAX + 8];
    int fd = openat(pdir, "cgroup", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return ended(errno) ? 0 : -1;
    ssize_t k = read(fd, line, sizeof(line) - 1);
    int saved = errno;
    close(fd);
    if (k < 0) {
        errno = saved;
        return ended(saved) ? 0 : -1;
    }
    line[k] = '\0';
    line[strcspn(line, "\n")] = '\0';
    return strncmp(line, "0::", 3) == 0 && strcmp(line + 3, group) == 0;
}

/* What one measurement has spent on the mappings, across its processes:
 * the lines and bytes read, and the looks taken. */
typedef struct {
    long long lines, bytes;
    int examined;
} maps_spent_t;

/* The bytes of the unlinked regular files under the data directory that
 * one process keeps mapped, by its blocks, or -1 with the reason. A
 * mapping holds its file with no descriptor: /proc/<pid>/maps names each
 * one, a line per mapping with the file's name last, and the file itself
 * is examined through /proc/<pid>/map_files/<range>, which the kernel
 * lets a privileged reader follow to the file. A line too long to read
 * whole, or a look the kernel refuses, is a measurement that did not
 * complete. So is one that would read more than QUOTA_MAPS_MAX lines or
 * QUOTA_MAPS_BYTES bytes: every line is counted in *spent as it is read,
 * before anything looks at what it names, since the reading is what the
 * package's count of mappings costs. And so is one that would take more
 * than QUOTA_OPEN_MAX looks: the mappings of unlinked files under the
 * data directory each cost a look and a search of the seen table. The
 * descriptors have their bound by construction (RLIMIT_NOFILE); the
 * mappings do not, since a process may hold tens of thousands of them
 * inside its memory limit. */
static long long mapped_bytes(int pdir, pid_t pid, const char *real, size_t rlen, open_file_t *seen, int *nseen,
                              maps_spent_t *spent, char *err, size_t elen)
{
    char line[PATH_MAX + 128];
    long long total = 0;

    int mfd = openat(pdir, "maps", O_RDONLY | O_CLOEXEC);
    FILE *f = mfd >= 0 ? fdopen(mfd, "r") : NULL;
    if (!f) {
        int saved = errno;
        if (mfd >= 0)
            close(mfd);
        if (ended(saved))
            return 0;                                   /* the process ended: it holds nothing now */
        return fail(err, elen, "cannot read the mappings of process %ld: %s", (long)pid, strerror(saved));
    }
    int dfd = openat(pdir, "map_files", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) {
        int saved = errno;
        fclose(f);
        return ended(saved) ? 0 : fail(err, elen, "cannot read the mappings of process %ld: %s", (long)pid,
                                       strerror(saved));
    }
    while (fgets(line, sizeof(line), f)) {
        struct stat st;
        size_t len = strlen(line);
        spent->bytes += (long long)len;
        if (++spent->lines > QUOTA_MAPS_MAX) {
            total = fail(err, elen, "holds more than %d mappings", QUOTA_MAPS_MAX);
            break;
        }
        if (spent->bytes > QUOTA_MAPS_BYTES) {
            total = fail(err, elen, "its mappings take more than %lld MiB to list", QUOTA_MAPS_BYTES >> 20);
            break;
        }
        if (len == 0 || line[len - 1] != '\n') {
            total = fail(err, elen, "a mapping of process %ld has a name too long to examine", (long)pid);
            break;
        }
        line[--len] = '\0';
        /* The range, then the permissions, the offset, the device and the
         * inode, then the name, after the padding that aligns it. */
        char *name = strchr(line, ' ');
        if (!name)
            continue;
        *name++ = '\0';
        for (int k = 0; k < 4 && name; k++)
            if ((name = strchr(name, ' ')) != NULL)
                name++;
        if (!name)
            continue;
        while (*name == ' ')
            name++;
        if (!unlinked_under(name, strlen(name), real, rlen))
            continue;
        if (++spent->examined > QUOTA_OPEN_MAX) {
            total = fail(err, elen, "holds more than %d mappings of files it unlinked", QUOTA_OPEN_MAX);
            break;
        }
        if (fstatat(dfd, line, &st, 0) != 0) {         /* through the link, to the mapped file itself */
            if (errno == ENOENT)
                continue;                               /* unmapped between the listing and the look */
            total = fail(err, elen, "cannot examine a mapped file of process %ld: %s", (long)pid, strerror(errno));
            break;
        }
        if (!S_ISREG(st.st_mode) || seen_before(seen, nseen, &st))
            continue;
        total += (long long)st.st_blocks * 512;
    }
    if (total >= 0 && ferror(f))
        total = fail(err, elen, "cannot read the mappings of process %ld: %s", (long)pid, strerror(errno));
    fclose(f);
    close(dfd);
    return total;
}

long long quota_open_bytes(const char *data, const pid_t *pids, int n, const char *group, char *err, size_t elen)
{
    static open_file_t seen[QUOTA_OPEN_MAX];
    char real[PATH_MAX];
    int nseen = 0;
    maps_spent_t spent = { 0, 0, 0 };
    long long total = 0;

    /* The kernel names what a descriptor is open on by its path from
     * the root: the directory is matched as the kernel would name it. */
    if (!realpath(data, real))
        return fail(err, elen, "cannot read %s: %s", data, strerror(errno));
    size_t rlen = strlen(real);
    for (int i = 0; i < n; i++) {
        char dir[64];
        struct dirent *e;
        /* The process, once: everything below is read through this
         * directory, which names this process and no later one with its
         * pid. */
        snprintf(dir, sizeof(dir), "/proc/%ld", (long)pids[i]);
        int pdir = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (pdir < 0) {
            if (ended(errno))
                continue;                               /* the process ended: it holds nothing now */
            return fail(err, elen, "cannot read process %ld: %s", (long)pids[i], strerror(errno));
        }
        int member = group ? in_group(pdir, group) : 1;
        if (member <= 0) {
            int saved = errno;
            close(pdir);
            if (member == 0)
                continue;                               /* another group's, or ended: it holds nothing for this one */
            return fail(err, elen, "cannot read the group of process %ld: %s", (long)pids[i], strerror(saved));
        }
        int fd = openat(pdir, "fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (fd < 0) {
            int saved = errno;
            close(pdir);
            if (ended(saved))
                continue;                               /* the process ended: it holds nothing now */
            return fail(err, elen, "cannot read the open files of process %ld: %s", (long)pids[i], strerror(saved));
        }
        DIR *d = fdopendir(fd);
        if (!d) {
            int saved = errno;
            close(fd);
            close(pdir);
            return fail(err, elen, "cannot read the open files of process %ld: %s", (long)pids[i], strerror(saved));
        }
        while ((errno = 0, e = readdir(d)) != NULL) {
            char target[PATH_MAX + 16];
            struct stat st;
            if (e->d_name[0] == '.')
                continue;
            ssize_t len = readlinkat(fd, e->d_name, target, sizeof(target) - 1);
            if (len < 0) {
                if (errno == ENOENT)
                    continue;                           /* closed between the listing and the look */
                total = fail(err, elen, "cannot examine an open file of process %ld: %s", (long)pids[i],
                             strerror(errno));
                break;
            }
            target[len] = '\0';
            if (!unlinked_under(target, (size_t)len, real, rlen))
                continue;
            if (fstatat(fd, e->d_name, &st, 0) != 0) {     /* through the link, to the open file itself */
                if (errno == ENOENT)
                    continue;
                total = fail(err, elen, "cannot examine an open file of process %ld: %s", (long)pids[i],
                             strerror(errno));
                break;
            }
            if (!S_ISREG(st.st_mode) || seen_before(seen, &nseen, &st))
                continue;
            total += (long long)st.st_blocks * 512;
        }
        if (total >= 0 && !e && errno != 0)
            total = fail(err, elen, "cannot read the open files of process %ld: %s", (long)pids[i], strerror(errno));
        closedir(d);
        if (total < 0) {
            close(pdir);
            return -1;
        }
        /* Then what it keeps mapped with no descriptor, the files its
         * descriptors hold counted once. */
        long long mapped = mapped_bytes(pdir, pids[i], real, rlen, seen, &nseen, &spent, err, elen);
        close(pdir);
        if (mapped < 0)
            return -1;
        total += mapped;
    }
    return total;
}
