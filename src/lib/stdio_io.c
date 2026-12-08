/*
 * glibc stdio internals (_IO_*) implemented on top of musl's stdio.
 *
 * musl's FILE is opaque and lives in libc, so every function here treats
 * the FILE * as musl's object and only implements the call-level contract.
 * glibc's _IO_FILE layout, vtables and object symbols are deliberately not
 * emulated.
 */
#include "g2m.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <wchar.h>

/* Opaque glibc stream type used by the list-management entry points. */
struct _IO_FILE_plus;

/* ------------------------------------------------------------------ */
/* Basic stream operations.                                            */

G2M_EXPORT int _IO_fclose(FILE *fp)
{
	return fclose(fp);
}

G2M_EXPORT int _IO_fflush(FILE *fp)
{
	return fflush(fp);
}

G2M_EXPORT FILE *_IO_fopen(const char *filename, const char *mode)
{
	return fopen(filename, mode);
}

G2M_EXPORT int _IO_fgetpos(FILE *fp, fpos_t *pos)
{
	return fgetpos(fp, pos);
}

G2M_EXPORT int _IO_fsetpos(FILE *fp, const fpos_t *pos)
{
	return fsetpos(fp, pos);
}

G2M_EXPORT long int _IO_ftell(FILE *fp)
{
	return ftell(fp);
}

G2M_EXPORT char *_IO_fgets(char *buf, int n, FILE *fp)
{
	return fgets(buf, n, fp);
}

G2M_EXPORT int _IO_fputs(const char *str, FILE *fp)
{
	int result = fputs(str, fp);

	/* glibc's libio returns exactly 1 on success. */
	return result < 0 ? EOF : 1;
}

G2M_EXPORT size_t _IO_fread(void *buf, size_t size, size_t count, FILE *fp)
{
	return fread(buf, size, count, fp);
}

G2M_EXPORT size_t _IO_fwrite(const void *buf, size_t size, size_t count, FILE *fp)
{
	return fwrite(buf, size, count, fp);
}

G2M_EXPORT int _IO_fprintf(FILE *fp, const char *format, ...)
{
	va_list ap;
	int result;

	va_start(ap, format);
	result = vfprintf(fp, format, ap);
	va_end(ap);
	return result;
}

G2M_EXPORT int _IO_printf(const char *format, ...)
{
	va_list ap;
	int result;

	va_start(ap, format);
	result = vprintf(format, ap);
	va_end(ap);
	return result;
}

G2M_EXPORT int _IO_sprintf(char *s, const char *format, ...)
{
	va_list ap;
	int result;

	va_start(ap, format);
	result = vsprintf(s, format, ap);
	va_end(ap);
	return result;
}

G2M_EXPORT int _IO_vfprintf(FILE *fp, const char *format, va_list ap)
{
	return vfprintf(fp, format, ap);
}

G2M_EXPORT int _IO_vsprintf(char *s, const char *format, va_list ap)
{
	return vsprintf(s, format, ap);
}

G2M_EXPORT int _IO_sscanf(const char *s, const char *format, ...)
{
	va_list ap;
	int result;

	va_start(ap, format);
	result = vsscanf(s, format, ap);
	va_end(ap);
	return result;
}

G2M_EXPORT int _IO_vfscanf(FILE *fp, const char *format, va_list ap, int *errp)
{
	int result = vfscanf(fp, format, ap);

	/* glibc reports whether the scan failed, not the errno value. */
	if (errp)
		*errp = (result == -1);
	return result;
}

G2M_EXPORT int __vfscanf(FILE *fp, const char *format, va_list ap)
{
	return vfscanf(fp, format, ap);
}

G2M_EXPORT int __vsscanf(const char *s, const char *format, va_list ap)
{
	return vsscanf(s, format, ap);
}

G2M_EXPORT int __vsnprintf(char *s, size_t maxlen, const char *format,
			   va_list ap)
{
	return vsnprintf(s, maxlen, format, ap);
}

G2M_EXPORT int __asprintf(char **strp, const char *format, ...)
{
	va_list ap;
	int result;

	va_start(ap, format);
	result = vasprintf(strp, format, ap);
	va_end(ap);
	return result;
}

/* ------------------------------------------------------------------ */
/* Buffering.                                                          */

G2M_EXPORT void _IO_setbuffer(FILE *fp, char *buf, size_t size)
{
	if (buf == NULL)
		size = 0;
	setbuffer(fp, buf, size);
}

G2M_EXPORT int _IO_setvbuf(FILE *fp, char *buf, int mode, size_t size)
{
	return setvbuf(fp, buf, mode, size);
}

/* Direct write of n bytes to the stream's underlying file.  musl does not
 * expose the unbuffered write path, so route it through fwrite; the
 * observable effect (bytes written, 0/EOF result) is the same. */
G2M_EXPORT int _IO_do_write(FILE *fp, const char *data, size_t n)
{
	return fwrite(data, 1, n, fp) == n ? 0 : EOF;
}

/* ------------------------------------------------------------------ */
/* Line/block reads.                                                   */

G2M_EXPORT size_t _IO_sgetn(FILE *fp, void *data, size_t n)
{
	return fread(data, 1, n, fp);
}

/*
 * Read at most n characters, stopping at delim.
 * extract_delim > 0: store the delimiter and stop.
 * extract_delim == 0: consume the delimiter without storing it.
 * extract_delim < 0: leave the delimiter in the stream.
 * Returns the number of characters stored (never includes a pushed-back
 * delimiter).  Does not NUL-terminate.
 */
G2M_EXPORT size_t _IO_getline_info(FILE *fp, char *buf, size_t n, int delim,
				  int extract_delim, int *eof)
{
	size_t count = 0;

	if (eof)
		*eof = 0;

	while (count < n) {
		int c = getc(fp);

		if (c == EOF) {
			if (eof)
				*eof = EOF;
			break;
		}
		if (c == delim) {
			if (extract_delim > 0)
				buf[count++] = (char)c;
			else if (extract_delim < 0)
				ungetc(c, fp);
			break;
		}
		buf[count++] = (char)c;
	}
	return count;
}

G2M_EXPORT size_t _IO_getline(FILE *fp, char *buf, size_t n, int delim,
			     int extract_delim)
{
	return _IO_getline_info(fp, buf, n, delim, extract_delim, NULL);
}

/* gets()-style read from stdin: newline is discarded, no bound. */
G2M_EXPORT char *_IO_gets(char *buf)
{
	int c;
	size_t count = 0;

	c = getc(stdin);
	if (c == EOF)
		return NULL;
	while (c != EOF && c != '\n') {
		buf[count++] = (char)c;
		c = getc(stdin);
	}
	if (ferror(stdin))
		return NULL;
	buf[count] = '\0';
	return buf;
}

/* Write count copies of pad.  Returns the number actually written. */
G2M_EXPORT ssize_t _IO_padn(FILE *fp, int pad, ssize_t count)
{
	char chunk[16];
	ssize_t written = 0;

	memset(chunk, pad, sizeof chunk);
	while (count > 0) {
		size_t want = count < (ssize_t)sizeof chunk
			? (size_t)count : sizeof chunk;
		size_t got = fwrite(chunk, 1, want, fp);

		written += (ssize_t)got;
		if (got != want)
			break;
		count -= (ssize_t)want;
	}
	return written;
}

/* ------------------------------------------------------------------ */
/* Character pushback.                                                 */

G2M_EXPORT int _IO_ungetc(int c, FILE *fp)
{
	return ungetc(c, fp);
}

G2M_EXPORT int _IO_sputbackc(FILE *fp, int c)
{
	if (c == EOF)
		return EOF;
	return ungetc((unsigned char)c, fp);
}

/*
 * Push back the last character read.  musl gives no access to the read
 * buffer, so recover the character by seeking one byte back and re-reading
 * it.  This only works on seekable streams; on anything else it reports
 * EOF rather than guessing.
 */
G2M_EXPORT int _IO_sungetc(FILE *fp)
{
	off_t pos = ftello(fp);
	int c;

	if (pos <= 0)
		return EOF;
	if (fseeko(fp, pos - 1, SEEK_SET) != 0)
		return EOF;
	c = getc(fp);
	if (c == EOF)
		return EOF;
	if (fseeko(fp, pos - 1, SEEK_SET) != 0)
		return EOF;
	return c;
}

G2M_EXPORT wint_t _IO_sputbackwc(FILE *fp, wint_t c)
{
	return ungetwc(c, fp);
}

/*
 * Push back the last wide character read.  There is no portable way to
 * discover that character (or its byte length) from musl's FILE, so this
 * reports WEOF instead of returning a wrong value.
 */
G2M_EXPORT wint_t _IO_sungetwc(FILE *fp)
{
	(void)fp;
	return WEOF;
}

/* ------------------------------------------------------------------ */
/* Wide-character slow paths.                                          */

G2M_EXPORT wint_t __woverflow(FILE *fp, wint_t wch)
{
	/* WEOF is glibc's "flush this stream" request, not a character. */
	if (wch == WEOF) {
		fflush(fp);
		return WEOF;
	}
	return fputwc((wchar_t)wch, fp);
}

G2M_EXPORT wint_t __wuflow(FILE *fp)
{
	return fgetwc(fp);
}

G2M_EXPORT wint_t __wunderflow(FILE *fp)
{
	wint_t c = fgetwc(fp);

	if (c != WEOF)
		ungetwc(c, fp);
	return c;
}

/* ------------------------------------------------------------------ */
/* Subprocess streams.                                                 */

G2M_EXPORT FILE *_IO_popen(const char *command, const char *mode)
{
	return popen(command, mode);
}

G2M_EXPORT int _IO_proc_close(FILE *fp)
{
	return pclose(fp);
}

/*
 * _IO_proc_open attaches a child process to an already allocated FILE.
 * With musl's opaque FILE there is no honest way to rewire an existing
 * stream to a pipe, so report failure instead of faking success.
 */
G2M_EXPORT FILE *_IO_proc_open(FILE *fp, const char *command,
			      const char *mode)
{
	(void)fp;
	(void)command;
	(void)mode;
	errno = ENOSYS;
	return NULL;
}

/* ------------------------------------------------------------------ */
/* Global stream list.                                                 */

/*
 * musl keeps its stream list private.  The iterator therefore yields an
 * empty range: _IO_iter_begin() == _IO_iter_end().  Callers that only use
 * the documented iteration idiom see no streams, which is a truthful
 * description of what can be enumerated.
 */
G2M_EXPORT FILE *_IO_iter_begin(void)
{
	return NULL;
}

G2M_EXPORT FILE *_IO_iter_end(void)
{
	return NULL;
}

G2M_EXPORT FILE *_IO_iter_next(FILE *iter)
{
	(void)iter;
	return NULL;
}

G2M_EXPORT FILE *_IO_iter_file(FILE *iter)
{
	return iter;
}

/*
 * The list lock protects glibc's stream list, which does not exist here.
 * There is nothing to protect, so these are documented no-ops rather than
 * locks around unrelated objects.
 */
G2M_EXPORT void _IO_list_lock(void)
{
}

G2M_EXPORT void _IO_list_unlock(void)
{
}

G2M_EXPORT void _IO_list_resetlock(void)
{
}

/*
 * Streams are registered with musl at creation time and cannot be added to
 * or removed from a glibc-style list; these are no-ops.
 */
G2M_EXPORT void _IO_link_in(struct _IO_FILE_plus *fp)
{
	(void)fp;
}

G2M_EXPORT void _IO_un_link(struct _IO_FILE_plus *fp)
{
	(void)fp;
}

/* musl always locks streams; there is no global lock policy to enable. */
G2M_EXPORT void _IO_enable_locks(void)
{
}

/* ------------------------------------------------------------------ */
/* Flushing.                                                           */

G2M_EXPORT int _IO_flush_all(void)
{
	return fflush(NULL) == 0 ? 0 : EOF;
}

/*
 * musl cannot distinguish line-buffered streams from the outside, so this
 * flushes every stream.  That is a superset of the glibc contract and is
 * safe (it is what _IO_flush_all does).
 */
G2M_EXPORT void _IO_flush_all_linebuffered(void)
{
	fflush(NULL);
}
