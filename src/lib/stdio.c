/*
 * glibc stdio internals compatibility.
 *
 * musl's FILE is opaque and lives in libc, so these wrappers always treat
 * the FILE * as musl's object.  Programs that poke at glibc's _IO_FILE
 * fields directly cannot be supported without replacing stdio wholesale.
 *
 * The stdio_ext helpers (__fsetlocking, __freadahead, __freadptr,
 * __freadptrinc, __fseterr) are not interposed: musl implements them, and
 * shadowing them with stubs would break programs that rely on them.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

G2M_EXPORT int _IO_stdin_used = 0x20001;

/* musl's stdio_ext read-buffer introspection (stdio_ext.h is not installed
 * in the musl sysroot; the ABI is the one musl exports). */
extern const char *__freadptr(FILE *, size_t *);

/* The next character without consuming it, when the read buffer already
 * holds one; getc/ungetc only when the buffer must be filled or is EOF. */
static int g2m_peekc(FILE *fp)
{
	size_t n = 0;
	const char *p = __freadptr(fp, &n);

	if (p && n)
		return (unsigned char)*p;
	{
		int c = getc(fp);

		if (c != EOF)
			ungetc(c, fp);
		return c;
	}
}

G2M_EXPORT void _IO_flockfile(FILE *fp) { flockfile(fp); }
G2M_EXPORT void _IO_funlockfile(FILE *fp) { funlockfile(fp); }
G2M_EXPORT int _IO_ftrylockfile(FILE *fp) { return ftrylockfile(fp); }
G2M_EXPORT int _IO_puts(const char *s) { return puts(s); }
G2M_EXPORT int _IO_feof(FILE *fp) { return feof(fp); }
G2M_EXPORT int _IO_ferror(FILE *fp) { return ferror(fp); }

G2M_EXPORT int _IO_peekc_locked(FILE *fp)
{
	int c;

	flockfile(fp);
	c = g2m_peekc(fp);
	funlockfile(fp);
	return c;
}

G2M_EXPORT int __uflow(FILE *fp)
{
	return getc(fp);
}

G2M_EXPORT int __overflow(FILE *fp, int c)
{
	if (c == EOF)
		return fflush(fp);
	return putc(c, fp);
}

G2M_EXPORT int __underflow(FILE *fp)
{
	return g2m_peekc(fp);
}
