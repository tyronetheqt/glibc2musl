/*
 * Additional glibc ABI entry points: multibyte length, locale strftime and
 * the arc4random family.
 *
 * musl already provides the underlying functionality for the first two
 * (mbrlen and the weak strftime_l), but glibc binaries may reference the
 * internal names __mbrlen and __strftime_l directly.  arc4random is not in
 * musl 1.2.6 at all, so it is implemented here on top of getrandom(2) with a
 * /dev/urandom fallback for kernels without the syscall.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <errno.h>
#include <fcntl.h>
#include <locale.h>
#include <stdint.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include <wchar.h>
#include <sys/random.h>


G2M_EXPORT size_t __mbrlen(const char *s, size_t n, mbstate_t *ps)
{
	/* musl's mbrlen keeps the same static state when ps is NULL. */
	return mbrlen(s, n, ps);
}


/* FORMAT is the caller's strftime format: a passthrough that -Wformat
 * cannot check.  */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-nonliteral"
G2M_EXPORT size_t __strftime_l(char *s, size_t maxsize, const char *format,
			       const struct tm *tp, locale_t loc)
{
	if (!loc)
		return strftime(s, maxsize, format, tp);
	return strftime_l(s, maxsize, format, tp, loc);
}
#pragma GCC diagnostic pop


static void entropy_fatal(void)
{
	static const char msg[] =
		"glibc2musl: cannot get entropy for arc4random\n";

	(void)write(STDERR_FILENO, msg, sizeof msg - 1);
	abort();
}

static void urandom_buf(void *buf, size_t n)
{
	unsigned char *p = buf;
	int fd;

	do {
		fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
	} while (fd < 0 && errno == EINTR);
	if (fd < 0)
		entropy_fatal();

	while (n) {
		ssize_t r = read(fd, p, n);

		if (r < 0) {
			if (errno == EINTR)
				continue;
			close(fd);
			entropy_fatal();
		}
		if (r == 0) {
			close(fd);
			entropy_fatal();
		}
		p += (size_t)r;
		n -= (size_t)r;
	}
	if (close(fd) != 0)
		entropy_fatal();
}

G2M_EXPORT void arc4random_buf(void *buf, size_t n)
{
	unsigned char *p = buf;

	while (n) {
		ssize_t r = getrandom(p, n, 0);

		if (r > 0) {
			p += (size_t)r;
			n -= (size_t)r;
			continue;
		}
		if (r < 0 && errno == EINTR)
			continue;
		if (r < 0 && errno == ENOSYS) {
			/* Old kernel: use the device, but never a
			 * predictable in-process fallback. */
			urandom_buf(p, n);
			return;
		}
		entropy_fatal();
	}
}

G2M_EXPORT uint32_t arc4random(void)
{
	uint32_t r;

	arc4random_buf(&r, sizeof r);
	return r;
}

G2M_EXPORT uint32_t arc4random_uniform(uint32_t upper_bound)
{
	uint32_t min;

	if (upper_bound < 2)
		return 0;

	/*
	 * Reject the first 2^32 mod upper_bound values so that the
	 * remaining range is an exact multiple of upper_bound.  This keeps
	 * every result equally likely without relying on modulo bias.
	 */
	min = (uint32_t)-upper_bound % upper_bound;
	for (;;) {
		uint32_t r = arc4random();

		if (r >= min)
			return r % upper_bound;
	}
}
