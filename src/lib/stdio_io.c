/*
 * glibc stdio internals (_IO_*) implemented on top of musl's stdio.
 *
 * musl's FILE is opaque and lives in libc, so every function here treats
 * the FILE * as musl's object and only implements the call-level contract.
 * glibc's _IO_FILE layout, vtables and object symbols are deliberately not
 * emulated.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <wchar.h>

/* Opaque glibc stream type used by the list-management entry points. */
struct _IO_FILE_plus;

/*
 * i386: glibc's off_t is 32-bit while musl's is 64-bit, so the _IO_ seek
 * entry points keep the caller's width and use musl's real functions
 * through helpers from stdio.c.  On x86-64 both are off_t and the macros
 * below are the plain calls.
 */
#if G2M_WORDSIZE == 32
typedef int32_t g2m_caller_off_t;
extern off_t g2m_ftello64_native(FILE *)
	__attribute__((visibility("hidden")));
extern int g2m_fseeko64_native(FILE *, off_t, int)
	__attribute__((visibility("hidden")));
extern int g2m_stat_to_caller(const struct stat *, void *)
	__attribute__((visibility("hidden")));
extern int g2m_fgetpos_native(FILE *, void *)
	__attribute__((visibility("hidden")));
extern int g2m_fsetpos_native(FILE *, const void *)
	__attribute__((visibility("hidden")));
extern int g2m_fpos_to_caller(const void *, void *)
	__attribute__((visibility("hidden")));
extern void g2m_fpos_from_caller(const void *, void *)
	__attribute__((visibility("hidden")));
#define G2M_FTELL(fp) g2m_ftello64_native(fp)
#define G2M_FSEEK(fp, off, dir) g2m_fseeko64_native(fp, (off), (dir))
#else
typedef off_t g2m_caller_off_t;
#define G2M_FTELL(fp) ftello(fp)
#define G2M_FSEEK(fp, off, dir) fseeko(fp, (off), (dir))
#endif

static g2m_caller_off_t g2m_off_to_caller(off_t v)
{
#if G2M_WORDSIZE == 32
	if (v > INT32_MAX || v < INT32_MIN) {
		errno = EOVERFLOW;
		return (g2m_caller_off_t)-1;
	}
#endif
	return (g2m_caller_off_t)v;
}

/*
 * musl's stdio_ext read-buffer introspection (stdio_ext.h is not installed
 * in the musl sysroot; the ABI is the one musl exports).
 */
extern const char *__freadptr(FILE *, size_t *);
extern void __freadptrinc(FILE *, size_t);

/* The next character without consuming it, when the read buffer already
 * holds one.  Falls back to getc/ungetc only when the buffer must be filled
 * or is at EOF. */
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
#if G2M_WORDSIZE == 32
	/* The caller's fpos_t is glibc's 12-byte object; the native one is
	   16 bytes and must be converted, not written through. */
	fpos_t native;
	int r = g2m_fgetpos_native(fp, &native);

	if (r != 0)
		return r;
	r = g2m_fpos_to_caller(&native, pos);
	if (r != 0) {
		errno = r;
		return -1;
	}
	return 0;
#else
	return fgetpos(fp, pos);
#endif
}

G2M_EXPORT int _IO_fsetpos(FILE *fp, const fpos_t *pos)
{
#if G2M_WORDSIZE == 32
	fpos_t native;

	g2m_fpos_from_caller(pos, &native);
	return g2m_fsetpos_native(fp, &native);
#else
	return fsetpos(fp, pos);
#endif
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
 *
 * The stream is not locked here: like glibc's _IO_getline_info this is an
 * internal primitive whose caller owns the stream lock.  Buffered data is
 * scanned with memchr and copied in bulk instead of one getc() per
 * character; getc is used only when the read buffer is empty (refill or
 * EOF).
 */
G2M_EXPORT size_t _IO_getline_info(FILE *fp, char *buf, size_t n, int delim,
				  int extract_delim, int *eof)
{
	size_t count = 0;

	if (eof)
		*eof = 0;
	while (count < n) {
		size_t avail = 0;
		const char *p = __freadptr(fp, &avail);

		if (p && avail) {
			size_t want = n - count;
			const char *d;

			if (want > avail)
				want = avail;
			/* getc() yields an unsigned char or EOF; a delimiter
			 * outside that range can never match. */
			d = (delim >= 0 && delim <= UCHAR_MAX)
				? memchr(p, delim, want) : NULL;
			if (!d) {
				memcpy(buf + count, p, want);
				count += want;
				__freadptrinc(fp, want);
				continue;
			}
			{
				size_t take = (size_t)(d - p);

				memcpy(buf + count, p, take);
				count += take;
				if (extract_delim > 0) {
					buf[count++] = (char)delim;
					take++;
				} else if (extract_delim < 0) {
					/* Leave the delimiter for the next
					 * read. */
				} else {
					take++;
				}
				__freadptrinc(fp, take);
			}
			break;
		}
		{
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
	char chunk[256];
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
	off_t pos = G2M_FTELL(fp);
	int c;

	if (pos <= 0)
		return EOF;
	if (G2M_FSEEK(fp, pos - 1, SEEK_SET) != 0)
		return EOF;
	c = getc(fp);
	if (c == EOF)
		return EOF;
	if (G2M_FSEEK(fp, pos - 1, SEEK_SET) != 0)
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

/*
 * Pure helpers from glibc's genops.c: when the text contains a newline the
 * column restarts after the last one, otherwise it advances by count.
 */
G2M_EXPORT unsigned _IO_adjust_column(unsigned start, const char *line,
				      int count)
{
	const char *ptr = line + count;

	while (ptr > line)
		if (*--ptr == '\n')
			return (unsigned)(line + count - ptr - 1);
	return start + (unsigned)count;
}

G2M_EXPORT unsigned _IO_adjust_wcolumn(unsigned start, const wchar_t *line,
				      int count)
{
	const wchar_t *ptr = line + count;

	while (ptr > line)
		if (*--ptr == L'\n')
			return (unsigned)(line + count - ptr - 1);
	return start + (unsigned)count;
}

G2M_EXPORT FILE *_IO_fdopen(int fd, const char *mode)
{
	return fdopen(fd, mode);
}

/* Rewiring an already created musl FILE is impossible: its descriptor is
 * private.  Report failure instead of pretending the attach happened. */
G2M_EXPORT FILE *_IO_file_attach(FILE *fp, int fd)
{
	(void)fp;
	(void)fd;
	errno = ENOTSUP;
	return NULL;
}

/*
 * Open filename and wrap the descriptor in a fresh stream.  glibc fills in a
 * caller-provided FILE; musl's FILE is opaque, so fp must be NULL here and a
 * new stream is returned.  The fdopen mode is derived from posix_mode
 * because the file has already been created/truncated by open().
 */
G2M_EXPORT FILE *_IO_file_open(FILE *fp, const char *filename, int posix_mode,
			       int prot, int read_write, int is32not64)
{
	const char *mode;
	int fd;
	FILE *stream;

	(void)read_write;
	(void)is32not64;
	if (fp != NULL) {
		errno = ENOTSUP;
		return NULL;
	}
	fd = open(filename, posix_mode, prot);
	if (fd < 0)
		return NULL;
	switch (posix_mode & O_ACCMODE) {
	case O_RDONLY:
		mode = "r";
		break;
	case O_WRONLY:
		mode = (posix_mode & O_APPEND) ? "a" : "w";
		break;
	default:
		mode = (posix_mode & O_APPEND) ? "a+" : "r+";
		break;
	}
	stream = fdopen(fd, mode);
	if (stream == NULL) {
		int saved = errno;

		close(fd);
		errno = saved;
	}
	return stream;
}

G2M_EXPORT FILE *_IO_file_fopen(FILE *fp, const char *filename,
				const char *mode, int is32not64)
{
	(void)is32not64;
	if (fp == NULL)
		return fopen(filename, mode);
	return freopen(filename, mode, fp);
}

/* glibc initialises a caller-provided FILE; musl's FILE cannot be filled in
 * from outside, so this is a documented no-op. */
G2M_EXPORT int _IO_file_init(FILE *fp)
{
	(void)fp;
	return 0;
}

/* Same limitation as _IO_file_init: nothing honest to do. */
G2M_EXPORT void _IO_init(FILE *fp, int flags)
{
	(void)fp;
	(void)flags;
}

G2M_EXPORT int _IO_file_close(FILE *fp)
{
	return fclose(fp);
}

G2M_EXPORT int _IO_file_close_it(FILE *fp)
{
	return fclose(fp);
}

G2M_EXPORT void _IO_file_finish(FILE *fp, int dummy)
{
	(void)dummy;
	fflush(fp);
}

G2M_EXPORT void _IO_default_finish(FILE *fp, int dummy)
{
	(void)dummy;
	fflush(fp);
}

/*
 * musl allocates the stream buffer on demand and does not expose it; there
 * is no buffer to install.  Return success (glibc's 1) and describe the
 * stream as already allocated.
 */
G2M_EXPORT int _IO_file_doallocate(FILE *fp)
{
	return fflush(fp) == 0 ? 1 : EOF;
}

G2M_EXPORT int _IO_default_doallocate(FILE *fp)
{
	(void)fp;
	return 1;
}

G2M_EXPORT void _IO_doallocbuf(FILE *fp)
{
	/* musl's stream already owns a buffer; nothing to allocate. */
	(void)fp;
}

G2M_EXPORT FILE *_IO_file_setbuf(FILE *fp, char *buf, ssize_t len)
{
	int mode = (buf == NULL || len <= 0) ? _IONBF : _IOFBF;
	size_t size = len <= 0 ? 0 : (size_t)len;

	if (setvbuf(fp, buf, mode, size) != 0)
		return NULL;
	return fp;
}

G2M_EXPORT ssize_t _IO_file_read(FILE *fp, void *buf, ssize_t n)
{
	size_t got;

	if (n < 0) {
		errno = EINVAL;
		return -1;
	}
	got = fread(buf, 1, (size_t)n, fp);
	if (got == 0 && ferror(fp))
		return -1;
	return (ssize_t)got;
}

G2M_EXPORT ssize_t _IO_file_write(FILE *fp, const void *buf, ssize_t n)
{
	size_t wrote;

	if (n < 0) {
		errno = EINVAL;
		return -1;
	}
	wrote = fwrite(buf, 1, (size_t)n, fp);
	if (wrote == 0 && ferror(fp))
		return -1;
	return (ssize_t)wrote;
}

G2M_EXPORT int _IO_file_stat(FILE *fp, void *st)
{
#if G2M_WORDSIZE == 32
	struct stat native;

	if (fstat(fileno(fp), &native) != 0)
		return -1;
	return g2m_stat_to_caller(&native, st);
#else
	return fstat(fileno(fp), (struct stat *)st);
#endif
}

G2M_EXPORT int _IO_file_sync(FILE *fp)
{
	return fflush(fp);
}

G2M_EXPORT int _IO_file_overflow(FILE *fp, int ch)
{
	if (ch == EOF)
		return fflush(fp);
	return fputc(ch, fp);
}

/*
 * glibc's underflow fills the buffer and returns the next character without
 * consuming it.  fgetc/ungetc reproduces that observable behaviour.
 */
G2M_EXPORT int _IO_file_underflow(FILE *fp)
{
	return g2m_peekc(fp);
}

G2M_EXPORT size_t _IO_file_xsputn(FILE *fp, const void *data, size_t n)
{
	return fwrite(data, 1, n, fp);
}

G2M_EXPORT size_t _IO_file_xsgetn(FILE *fp, void *data, size_t n)
{
	return fread(data, 1, n, fp);
}

G2M_EXPORT int _IO_default_uflow(FILE *fp)
{
	return fgetc(fp);
}

G2M_EXPORT int _IO_default_pbackfail(FILE *fp, int c)
{
	return ungetc(c, fp);
}

G2M_EXPORT size_t _IO_default_xsputn(FILE *fp, const void *data, size_t n)
{
	return fwrite(data, 1, n, fp);
}

G2M_EXPORT size_t _IO_default_xsgetn(FILE *fp, void *data, size_t n)
{
	return fread(data, 1, n, fp);
}

/* Flush is the only part of switching modes musl exposes. */
G2M_EXPORT int _IO_switch_to_get_mode(FILE *fp)
{
	return fflush(fp) == 0 ? 0 : EOF;
}

G2M_EXPORT int _IO_switch_to_wget_mode(FILE *fp)
{
	return fflush(fp) == 0 ? 0 : EOF;
}

G2M_EXPORT void _IO_switch_to_main_wget_area(FILE *fp)
{
	/* No wide backup area is visible through musl's FILE. */
	(void)fp;
}

G2M_EXPORT void _IO_switch_to_wbackup_area(FILE *fp)
{
	(void)fp;
}

G2M_EXPORT void _IO_free_backup_area(FILE *fp)
{
	(void)fp;
}

G2M_EXPORT void _IO_free_wbackup_area(FILE *fp)
{
	(void)fp;
}

/*
 * Installing a caller buffer would require writing into musl's FILE, which
 * is opaque.  Report ENOTSUP and leave the stream untouched.
 */
G2M_EXPORT void _IO_setb(FILE *fp, char *b, char *eb, int a)
{
	(void)fp;
	(void)b;
	(void)eb;
	(void)a;
	errno = ENOTSUP;
}

G2M_EXPORT void _IO_wsetb(FILE *fp, wchar_t *b, wchar_t *eb, int a)
{
	(void)fp;
	(void)b;
	(void)eb;
	(void)a;
	errno = ENOTSUP;
}

G2M_EXPORT g2m_caller_off_t _IO_file_seek(FILE *fp, g2m_caller_off_t offset, int dir)
{
	if (G2M_FSEEK(fp, offset, dir) != 0)
		return (g2m_caller_off_t)-1;
	return g2m_off_to_caller(G2M_FTELL(fp));
}

G2M_EXPORT g2m_caller_off_t _IO_file_seekoff(FILE *fp, g2m_caller_off_t offset, int dir, int mode)
{
	if (mode == 0)
		return g2m_off_to_caller(G2M_FTELL(fp));
	if (G2M_FSEEK(fp, offset, dir) != 0)
		return (g2m_caller_off_t)-1;
	return g2m_off_to_caller(G2M_FTELL(fp));
}

G2M_EXPORT g2m_caller_off_t _IO_seekoff(FILE *fp, g2m_caller_off_t offset, int dir, int mode)
{
	if (mode == 0)
		return g2m_off_to_caller(G2M_FTELL(fp));
	if (G2M_FSEEK(fp, offset, dir) != 0)
		return (g2m_caller_off_t)-1;
	return g2m_off_to_caller(G2M_FTELL(fp));
}

G2M_EXPORT g2m_caller_off_t _IO_seekpos(FILE *fp, g2m_caller_off_t pos, int mode)
{
	if (mode == 0)
		return g2m_off_to_caller(G2M_FTELL(fp));
	if (G2M_FSEEK(fp, pos, SEEK_SET) != 0)
		return (g2m_caller_off_t)-1;
	return g2m_off_to_caller(G2M_FTELL(fp));
}

G2M_EXPORT g2m_caller_off_t _IO_wfile_seekoff(FILE *fp, g2m_caller_off_t offset, int dir, int mode)
{
	if (mode == 0)
		return g2m_off_to_caller(G2M_FTELL(fp));
	if (G2M_FSEEK(fp, offset, dir) != 0)
		return (g2m_caller_off_t)-1;
	return g2m_off_to_caller(G2M_FTELL(fp));
}

struct _IO_marker;

/*
 * musl has no marker stack, so markers are tracked in a private registry
 * keyed by (FILE *, struct _IO_marker *).  A marker records the absolute
 * stream position at init; deltas and seeks are computed against ftello.
 * This is not glibc's internal buffer-relative list, but the observable
 * behaviour on seekable streams is the same.  The registry is a fixed-size
 * table and is not internally locked.
 */
#define MARKER_SLOTS 128

struct marker_slot {
	struct _IO_marker *marker;
	FILE *fp;
	off_t pos;
	int used;
};

static struct marker_slot marker_slots[MARKER_SLOTS];

static struct marker_slot *marker_find(struct _IO_marker *marker)
{
	int i;

	for (i = 0; i < MARKER_SLOTS; i++)
		if (marker_slots[i].used && marker_slots[i].marker == marker)
			return &marker_slots[i];
	return NULL;
}

static struct marker_slot *marker_alloc(struct _IO_marker *marker, FILE *fp)
{
	struct marker_slot *slot = marker_find(marker);
	int i;

	if (slot == NULL) {
		for (i = 0; i < MARKER_SLOTS; i++)
			if (!marker_slots[i].used) {
				slot = &marker_slots[i];
				break;
			}
	}
	if (slot == NULL)
		return NULL;
	slot->used = 1;
	slot->marker = marker;
	slot->fp = fp;
	slot->pos = G2M_FTELL(fp);
	return slot;
}

static void marker_drop_stream(FILE *fp)
{
	int i;

	for (i = 0; i < MARKER_SLOTS; i++)
		if (marker_slots[i].used && marker_slots[i].fp == fp)
			marker_slots[i].used = 0;
}

static int clamp_int(off_t value)
{
	if (value > INT_MAX)
		return INT_MAX;
	if (value < INT_MIN)
		return INT_MIN;
	return (int)value;
}

G2M_EXPORT void _IO_init_marker(struct _IO_marker *marker, FILE *fp)
{
	marker_alloc(marker, fp);
}

G2M_EXPORT void _IO_init_wmarker(struct _IO_marker *marker, FILE *fp)
{
	marker_alloc(marker, fp);
}

G2M_EXPORT void _IO_remove_marker(struct _IO_marker *marker)
{
	struct marker_slot *slot = marker_find(marker);

	if (slot != NULL)
		slot->used = 0;
}

G2M_EXPORT int _IO_marker_delta(struct _IO_marker *mark)
{
	struct marker_slot *slot = marker_find(mark);
	off_t cur;

	if (slot == NULL || slot->pos < 0)
		return EOF;
	cur = G2M_FTELL(slot->fp);
	if (cur < 0)
		return EOF;
	return clamp_int(slot->pos - cur);
}

G2M_EXPORT int _IO_wmarker_delta(struct _IO_marker *mark)
{
	return _IO_marker_delta(mark);
}

G2M_EXPORT int _IO_marker_difference(struct _IO_marker *mark1,
				     struct _IO_marker *mark2)
{
	struct marker_slot *a = marker_find(mark1);
	struct marker_slot *b = marker_find(mark2);

	if (a == NULL || b == NULL || a->pos < 0 || b->pos < 0)
		return 0;
	return clamp_int(a->pos - b->pos);
}

G2M_EXPORT int _IO_seekmark(FILE *fp, struct _IO_marker *mark, int delta)
{
	struct marker_slot *slot = marker_find(mark);

	(void)delta;			/* glibc ignores delta here too */
	if (slot == NULL || slot->fp != fp || slot->pos < 0)
		return EOF;
	return G2M_FSEEK(fp, slot->pos, SEEK_SET) == 0 ? 0 : EOF;
}

G2M_EXPORT int _IO_seekwmark(FILE *fp, struct _IO_marker *mark, int delta)
{
	return _IO_seekmark(fp, mark, delta);
}

/*
 * glibc reports an offset relative to the wide read buffer base.  musl does
 * not expose that base, so no meaningful value can be produced.
 */
G2M_EXPORT ssize_t _IO_least_wmarker(FILE *fp, wchar_t *end_p)
{
	(void)fp;
	(void)end_p;
	return 0;
}

G2M_EXPORT void _IO_unsave_markers(FILE *fp)
{
	marker_drop_stream(fp);
}

G2M_EXPORT void _IO_unsave_wmarkers(FILE *fp)
{
	marker_drop_stream(fp);
}

struct _IO_strfile;

/*
 * glibc's string-stream helpers write glibc's _IO_FILE fields.  musl's FILE
 * is opaque, so initialising a caller-provided string file is impossible;
 * report ENOTSUP without touching memory.
 */
G2M_EXPORT void _IO_str_init_static(struct _IO_strfile *sf, char *ptr,
				   int size, char *pstart)
{
	(void)sf;
	(void)ptr;
	(void)size;
	(void)pstart;
	errno = ENOTSUP;
}

G2M_EXPORT void _IO_str_init_readonly(struct _IO_strfile *sf, const char *ptr,
				     int size)
{
	(void)sf;
	(void)ptr;
	(void)size;
	errno = ENOTSUP;
}

/* These operate on a real musl FILE (for example one from fmemopen or
 * open_memstream); the public stdio calls give the same observable result. */
G2M_EXPORT int _IO_str_overflow(FILE *fp, int c)
{
	if (c == EOF)
		return fflush(fp) == 0 ? 0 : EOF;
	return fputc(c, fp);
}

G2M_EXPORT int _IO_str_underflow(FILE *fp)
{
	return g2m_peekc(fp);
}

G2M_EXPORT int _IO_str_pbackfail(FILE *fp, int c)
{
	return ungetc(c, fp);
}

G2M_EXPORT g2m_caller_off_t _IO_str_seekoff(FILE *fp, g2m_caller_off_t offset, int dir, int mode)
{
	if (mode == 0)
		return g2m_off_to_caller(G2M_FTELL(fp));
	if (G2M_FSEEK(fp, offset, dir) != 0)
		return (g2m_caller_off_t)-1;
	return g2m_off_to_caller(G2M_FTELL(fp));
}

G2M_EXPORT wint_t _IO_wdefault_uflow(FILE *fp)
{
	return fgetwc(fp);
}

G2M_EXPORT wint_t _IO_wdefault_pbackfail(FILE *fp, wint_t c)
{
	return ungetwc(c, fp);
}

G2M_EXPORT size_t _IO_wdefault_xsputn(FILE *fp, const void *data, size_t n)
{
	const wchar_t *s = data;
	size_t i;

	for (i = 0; i < n; i++)
		if (fputwc(s[i], fp) == WEOF)
			break;
	return i;
}

G2M_EXPORT size_t _IO_wdefault_xsgetn(FILE *fp, void *data, size_t n)
{
	wchar_t *s = data;
	size_t i;

	for (i = 0; i < n; i++) {
		wint_t c = fgetwc(fp);

		if (c == WEOF)
			break;
		s[i] = (wchar_t)c;
	}
	return i;
}

G2M_EXPORT void _IO_wdefault_finish(FILE *fp, int dummy)
{
	(void)dummy;
	fflush(fp);
}

G2M_EXPORT int _IO_wdefault_doallocate(FILE *fp)
{
	(void)fp;
	return 1;
}

G2M_EXPORT void _IO_wdoallocbuf(FILE *fp)
{
	(void)fp;
}

G2M_EXPORT int _IO_wdo_write(FILE *fp, const wchar_t *data, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		if (fputwc(data[i], fp) == WEOF)
			return EOF;
	return 0;
}

G2M_EXPORT wint_t _IO_wfile_overflow(FILE *fp, wint_t wch)
{
	if (wch == WEOF) {
		fflush(fp);
		return WEOF;
	}
	return fputwc((wchar_t)wch, fp);
}

G2M_EXPORT wint_t _IO_wfile_sync(FILE *fp)
{
	return fflush(fp) == 0 ? 0 : WEOF;
}

G2M_EXPORT wint_t _IO_wfile_underflow(FILE *fp)
{
	wint_t c = fgetwc(fp);

	if (c != WEOF)
		ungetwc(c, fp);
	return c;
}

G2M_EXPORT size_t _IO_wfile_xsputn(FILE *fp, const void *data, size_t n)
{
	return _IO_wdefault_xsputn(fp, data, n);
}
