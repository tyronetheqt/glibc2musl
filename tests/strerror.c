/* SPDX-License-Identifier: LGPL-3.0-or-later */

#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>

extern int __xpg_strerror_r(int, char *, size_t);

int main(void)
{
	char buf[128];
	char *s = strerror_r(ENOENT, buf, sizeof buf);

	/* GNU ABI: the return type is char *. */
	if (!s) return 1;
	if (strcmp(s, strerror(ENOENT)) != 0) return 2;
	if (buf[0] && strcmp(buf, strerror(ENOENT)) != 0) return 3;

	/* POSIX ABI is exported separately as __xpg_strerror_r. */
	if (__xpg_strerror_r(EINVAL, buf, sizeof buf) != 0) return 4;
	if (strcmp(buf, strerror(EINVAL)) != 0) return 5;
	if (__xpg_strerror_r(EINVAL, buf, 3) != ERANGE) return 6;

	puts("strerror OK");
	return 0;
}
