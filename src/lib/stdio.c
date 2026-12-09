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
 */
#include "g2m.h"

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

G2M_EXPORT int _IO_stdin_used = 0x20001;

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
	c = getc(fp);
	if (c != EOF) ungetc(c, fp);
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
	int c = getc(fp);
	if (c != EOF) ungetc(c, fp);
	return c;
}
