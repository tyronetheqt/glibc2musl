/*
 * Placeholder body for extra library-name shims.  The real content is the
 * NEEDED entry on libglibc2musl.so.1 and libc, added by the link command.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include <stdlib.h>
#include <string.h>
#include "g2m.h"

G2M_EXPORT const char *g2m_extra_shim_marker(void)
{
	return "glibc2musl extra shim";
}
