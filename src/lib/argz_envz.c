/*
 * Internal argz aliases musl does not provide.  glibc exports the
 * __argz_* spellings declared by <argz.h> (the public API lives in
 * gnu_util.c), and some applications reference them directly.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

G2M_EXPORT size_t __argz_count(const char *argz, size_t len)
{
	size_t count = 0;

	while (len > 0) {
		/* strnlen: a malformed vector without a terminator must
		   not be read past LEN.  */
		size_t part = strnlen(argz, len);

		if (part + 1 > len)
			break;
		argz += part + 1;
		len -= part + 1;
		count++;
	}
	return count;
}

G2M_EXPORT char *__argz_next(const char *argz, size_t argz_len,
			     const char *entry)
{
	if (entry) {
		if (entry < argz + argz_len) {
			/* Bounded equivalent of strchr(entry, '\0') + 1:
			   an unterminated vector ends at ARGZ + ARGZ_LEN
			   instead of being scanned past its length.  */
			const char *nul = memchr(entry, '\0',
				(size_t)(argz + argz_len - entry));

			entry = nul ? nul + 1 : argz + argz_len;
		}
		/* The argz ABI takes const input but returns char *: the
		 * vector is caller-owned and writable.  */
		return entry >= argz + argz_len ? NULL
						: (char *)(uintptr_t)entry;
	}
	/* Same ABI concession for the first entry.  */
	return argz_len > 0 ? (char *)(uintptr_t)argz : NULL;
}

G2M_EXPORT void __argz_stringify(char *argz, size_t len, int sep)
{
	if (len > 0) {
		while (1) {
			size_t part = strnlen(argz, len);

			argz += part;
			len -= part;
			if (len-- <= 1)
				break;
			*argz++ = (char)sep;
		}
	}
}
