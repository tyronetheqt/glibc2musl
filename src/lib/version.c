/*
 * glibc version reporting.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include <stdlib.h>
#include <string.h>
#include "g2m.h"

G2M_EXPORT const char *gnu_get_libc_version(void)
{
	const char *v = getenv("G2M_GLIBC_VERSION");
	return (v && *v) ? v : G2M_GLIBC_VERSION;
}

G2M_EXPORT const char *gnu_get_libc_release(void)
{
	return "stable";
}

/* Some software looks these up directly. */
G2M_EXPORT const char *__gnu_get_libc_version(void)
{
	return gnu_get_libc_version();
}
