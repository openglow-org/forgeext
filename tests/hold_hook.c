/*
 * hold_hook.c - a preloaded hook that holds the host's storage measurement, for run_test
 * Copyright 2026 514 LLC d/b/a OpenGlow
 * Written by Scott Wiederhold
 * SPDX-License-Identifier: MIT
 *
 * Loaded into `forgeext run` with LD_PRELOAD. While the file HOLD_MAPS
 * names exists, the open of a process's mappings ("maps", opened under
 * its /proc/<pid> directory) waits for it to go: for the pid the file
 * holds, or for any pid when it holds none. HOLD_MAPS.held is there while
 * an open waits, so that the test knows a measurement is under way and
 * held. With no such file every open goes straight through, and nothing
 * else is touched.
 */
#define _GNU_SOURCE
/* openat and openat64 are each defined below under their own name. A
 * build that asks for 64-bit offsets and time (a 32-bit target) would
 * otherwise rename openat to openat64 and define one symbol twice. */
#undef _TIME_BITS
#undef _FILE_OFFSET_BITS
#include <dlfcn.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

typedef int (*openat_fn)(int, const char *, int, ...);

static void hold(int dirfd, const char *name, openat_fn real)
{
    const char *marker = getenv("HOLD_MAPS");
    char self[64], dir[PATH_MAX], held[PATH_MAX], text[32];
    long pid = 0, want = 0;
    if (!marker || strcmp(name, "maps") != 0)
        return;
    snprintf(self, sizeof(self), "/proc/self/fd/%d", dirfd);
    ssize_t n = readlink(self, dir, sizeof(dir) - 1);
    if (n <= 0)
        return;
    dir[n] = '\0';
    if (sscanf(dir, "/proc/%ld", &pid) != 1)
        return;
    int mfd = real(AT_FDCWD, marker, O_RDONLY | O_CLOEXEC);
    if (mfd < 0)
        return;
    ssize_t k = read(mfd, text, sizeof(text) - 1);
    close(mfd);
    text[k > 0 ? k : 0] = '\0';
    if (sscanf(text, "%ld", &want) != 1)
        want = 0;
    if (want && want != pid)
        return;
    snprintf(held, sizeof(held), "%s.held", marker);
    int fd = real(AT_FDCWD, held, O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
    if (fd >= 0)
        close(fd);
    while (access(marker, F_OK) == 0) {
        struct timespec nap = { 0, 20 * 1000000L };
        nanosleep(&nap, NULL);
    }
    unlink(held);
}

static int through(const char *which, int dirfd, const char *name, int flags, va_list ap)
{
    openat_fn real = (openat_fn)dlsym(RTLD_NEXT, which);
    mode_t mode = (flags & (O_CREAT | O_TMPFILE)) ? (mode_t)va_arg(ap, int) : 0;
    hold(dirfd, name, real);
    return real(dirfd, name, flags, mode);
}

int openat(int dirfd, const char *name, int flags, ...)
{
    va_list ap;
    va_start(ap, flags);
    int rc = through("openat", dirfd, name, flags, ap);
    va_end(ap);
    return rc;
}

int openat64(int dirfd, const char *name, int flags, ...)
{
    va_list ap;
    va_start(ap, flags);
    int rc = through("openat64", dirfd, name, flags, ap);
    va_end(ap);
    return rc;
}
