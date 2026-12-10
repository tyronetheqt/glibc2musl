/*
 * libutempter.so.0 companion shim.
 *
 * Records terminal logins/logouts in the system utmp and wtmp databases using
 * musl's <utmpx.h> APIs.  The real libutempter is normally installed setgid
 * "utmp"; an unprivileged process cannot update those files, so failures are
 * returned to the caller instead of being reported as success.
 *
 * Not thread-safe: the bookkeeping for remove_added_record() is per process.
 *
 * Copyright (c) 2026 glibc2musl contributors
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>
#include <utmp.h>
#include <utmpx.h>

#define G2M_UTMP_PATH "/run/utmp"
#define G2M_WTMP_PATH "/var/log/wtmp"
#define G2M_MAX_ADDED 64

static int added_fds[G2M_MAX_ADDED];
static size_t added_count;

static int added_find(int fd)
{
	size_t i;

	for (i = 0; i < added_count; i++)
		if (added_fds[i] == fd)
			return 1;
	return 0;
}

static int added_insert(int fd)
{
	if (added_find(fd))
		return 0;
	if (added_count == G2M_MAX_ADDED) {
		errno = ENOSPC;
		return -1;
	}
	added_fds[added_count++] = fd;
	return 0;
}

static void added_delete(int fd)
{
	size_t i;

	for (i = 0; i < added_count; i++) {
		if (added_fds[i] != fd)
			continue;
		added_fds[i] = added_fds[--added_count];
		return;
	}
}

/* Copy SRC into the fixed-size utmpx field DST, always NUL-terminating. */
static void copy_field(char *dst, size_t dstsize, const char *src)
{
	size_t n = strlen(src);

	if (n >= dstsize)
		n = dstsize - 1;
	memcpy(dst, src, n);
	dst[n] = '\0';
}

static int line_for_fd(int fd, char *line, size_t size)
{
	char *name = ttyname(fd);

	if (!name)
		return -1;
	if (!strncmp(name, "/dev/", 5))
		name += 5;
	if (strlen(name) >= size) {
		errno = ENAMETOOLONG;
		return -1;
	}
	strcpy(line, name);
	return 0;
}

static void set_id(struct utmpx *u, const char *line)
{
	size_t len = strlen(line);
	const char *tail = len > sizeof u->ut_id ? line + len - sizeof u->ut_id : line;

	memset(u->ut_id, 0, sizeof u->ut_id);
	memcpy(u->ut_id, tail, strlen(tail) > sizeof u->ut_id
	       ? sizeof u->ut_id : strlen(tail));
}

static void fill_record(struct utmpx *u, const char *line, const char *user,
			const char *host, short type)
{
	memset(u, 0, sizeof *u);
	u->ut_type = type;
	u->ut_pid = getpid();
	copy_field(u->ut_line, sizeof u->ut_line, line);
	set_id(u, line);
	strncpy(u->ut_user, user, sizeof u->ut_user - 1);
	if (host)
		strncpy(u->ut_host, host, sizeof u->ut_host - 1);
	gettimeofday(&u->ut_tv, NULL);
}

static const char *current_user(void)
{
	struct passwd *pw = getpwuid(getuid());

	if (pw && pw->pw_name)
		return pw->pw_name;
	return getenv("USER");
}

/* updwtmpx() returns void, so check writability before changing utmp. */
static int wtmp_writable(void)
{
	int fd = open(G2M_WTMP_PATH, O_WRONLY | O_APPEND);

	if (fd < 0)
		return -1;
	close(fd);
	return 0;
}

G2M_EXPORT int utempter_add_record(int fd, const char *host)
{
	struct utmpx u;
	char line[sizeof u.ut_line];
	const char *user;

	if (line_for_fd(fd, line, sizeof line) < 0)
		return -1;
	user = current_user();
	if (!user) {
		errno = ENOENT;
		return -1;
	}
	if (!added_find(fd) && added_count == G2M_MAX_ADDED) {
		errno = ENOSPC;
		return -1;
	}
	if (wtmp_writable() < 0)
		return -1;
	fill_record(&u, line, user, host, USER_PROCESS);

	if (utmpxname(G2M_UTMP_PATH) < 0)
		return -1;
	setutxent();
	if (!pututxline(&u)) {
		int saved = errno;

		endutxent();
		errno = saved;
		return -1;
	}
	endutxent();
	updwtmpx(G2M_WTMP_PATH, &u);
	if (added_insert(fd) < 0)
		return -1;
	return 0;
}

static int remove_record(int fd, int only_added)
{
	struct utmpx key, *found, dead;
	char line[sizeof key.ut_line];

	if (only_added && !added_find(fd))
		return 0;
	if (line_for_fd(fd, line, sizeof line) < 0)
		return -1;
	if (wtmp_writable() < 0)
		return -1;

	memset(&key, 0, sizeof key);
	key.ut_type = USER_PROCESS;
	copy_field(key.ut_line, sizeof key.ut_line, line);
	set_id(&key, line);

	if (utmpxname(G2M_UTMP_PATH) < 0)
		return -1;
	setutxent();
	found = getutxline(&key);
	if (!found) {
		endutxent();
		errno = ENOENT;
		return -1;
	}
	dead = *found;
	endutxent();
	dead.ut_type = DEAD_PROCESS;
	gettimeofday(&dead.ut_tv, NULL);

	setutxent();
	if (!pututxline(&dead)) {
		int saved = errno;

		endutxent();
		errno = saved;
		return -1;
	}
	endutxent();
	updwtmpx(G2M_WTMP_PATH, &dead);
	added_delete(fd);
	return 0;
}

G2M_EXPORT int utempter_remove_record(int fd)
{
	return remove_record(fd, 0);
}

G2M_EXPORT int utempter_remove_added_record(int fd)
{
	return remove_record(fd, 1);
}
