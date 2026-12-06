/*
 * glibc stdio internals / stdio_ext compatibility.
 *
 * musl's FILE is opaque and lives in libc, so these wrappers always treat
 * the FILE * as musl's object.  Programs that poke at glibc's _IO_FILE
 * fields directly cannot be supported without replacing stdio wholesale.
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
	int c = getc(fp);
	if (c != EOF) ungetc(c, fp);
	return c;
}

G2M_EXPORT int __uflow(FILE *fp)
{
	return getc(fp);
}

G2M_EXPORT int __overflow(FILE *fp, int c)
{
	return putc(c, fp);
}

G2M_EXPORT int __underflow(FILE *fp)
{
	int c = getc(fp);
	if (c != EOF) ungetc(c, fp);
	return c;
}

/* stdio_ext.h */

G2M_EXPORT int __fsetlocking(FILE *fp, int type)
{
	(void)fp;
	(void)type;
	return 0;
}

G2M_EXPORT size_t __freadahead(FILE *fp)
{
	(void)fp;
	return 0;
}

G2M_EXPORT const char *__freadptr(FILE *fp, size_t *sizep)
{
	(void)fp;
	if (sizep) *sizep = 0;
	return NULL;
}

G2M_EXPORT void __freadptrinc(FILE *fp, size_t increment)
{
	(void)fp;
	(void)increment;
}

G2M_EXPORT void __fseterr(FILE *fp)
{
	(void)fp;
}
