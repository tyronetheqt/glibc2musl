/*
 * glibc-linked checks for src/lib/stdio_io.c.
 *
 * The shim wraps a real musl FILE; it does not reproduce glibc's _IO_FILE
 * layout.  These checks cover the function-level _IO_* surface: stream
 * operations, line/block reads, pushback, wide slow paths, the global list
 * stubs, and the __asprintf/__vsnprintf/__vfscanf/__vsscanf aliases.
 *
 * Expectation values are glibc-compatible; the same binary can be run
 * against the real glibc loader as a reference.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <wchar.h>

struct _IO_FILE_plus;
struct _IO_strfile;

/* glibc's internal marker record; the shim treats it as an opaque key but
 * the same binary can be run against glibc as a reference, so keep the
 * real layout. */
struct _IO_marker {
	struct _IO_marker *_next;
	FILE *_sbuf;
	int _pos;
};

/* glibc's public headers do not declare the internal _IO_* entry points. */
extern int _IO_fclose(FILE *);
extern int _IO_fflush(FILE *);
extern FILE *_IO_fopen(const char *, const char *);
extern int _IO_fgetpos(FILE *, fpos_t *);
extern int _IO_fsetpos(FILE *, const fpos_t *);
extern long int _IO_ftell(FILE *);
extern char *_IO_fgets(char *, int, FILE *);
extern int _IO_fputs(const char *, FILE *);
extern size_t _IO_fread(void *, size_t, size_t, FILE *);
extern size_t _IO_fwrite(const void *, size_t, size_t, FILE *);
extern int _IO_fprintf(FILE *, const char *, ...);
extern int _IO_sprintf(char *, const char *, ...);
extern int _IO_vfprintf(FILE *, const char *, va_list);
extern int _IO_vsprintf(char *, const char *, va_list);
extern int _IO_sscanf(const char *, const char *, ...);
extern size_t _IO_sgetn(FILE *, void *, size_t);
extern size_t _IO_getline(FILE *, char *, size_t, int, int);
extern size_t _IO_getline_info(FILE *, char *, size_t, int, int, int *);
extern char *_IO_gets(char *);
extern ssize_t _IO_padn(FILE *, int, ssize_t);
extern int _IO_ungetc(int, FILE *);
extern int _IO_sputbackc(FILE *, int);
extern int _IO_sungetc(FILE *);
extern wint_t _IO_sputbackwc(FILE *, wint_t);
extern FILE *_IO_popen(const char *, const char *);
extern int _IO_proc_close(FILE *);
extern void _IO_setbuffer(FILE *, char *, size_t);
extern int _IO_setvbuf(FILE *, char *, int, size_t);
extern int _IO_do_write(FILE *, const char *, size_t);
extern int _IO_flush_all(void);
extern void _IO_flush_all_linebuffered(void);
extern FILE *_IO_iter_begin(void);
extern FILE *_IO_iter_end(void);
extern FILE *_IO_iter_next(FILE *);
extern FILE *_IO_iter_file(FILE *);
extern void _IO_list_lock(void);
extern void _IO_list_unlock(void);
extern void _IO_list_resetlock(void);
extern void _IO_link_in(struct _IO_FILE_plus *);
extern void _IO_un_link(struct _IO_FILE_plus *);
extern void _IO_enable_locks(void);
extern int __vsnprintf(char *, size_t, const char *, va_list);
extern int __vfscanf(FILE *, const char *, va_list);
extern int __vsscanf(const char *, const char *, va_list);
extern wint_t __woverflow(FILE *, wint_t);
extern wint_t __wuflow(FILE *);
extern wint_t __wunderflow(FILE *);

/* Function-level _IO_* entry points added by the shim. */
extern FILE *_IO_fdopen(int, const char *);
extern unsigned _IO_adjust_column(unsigned, const char *, int);
extern unsigned _IO_adjust_wcolumn(unsigned, const wchar_t *, int);
extern FILE *_IO_file_attach(FILE *, int);
extern FILE *_IO_file_open(FILE *, const char *, int, int, int, int);
extern FILE *_IO_file_fopen(FILE *, const char *, const char *, int);
extern int _IO_file_init(FILE *);
extern void _IO_init(FILE *, int);
extern int _IO_file_close(FILE *);
extern int _IO_file_close_it(FILE *);
extern void _IO_file_finish(FILE *, int);
extern void _IO_default_finish(FILE *, int);
extern int _IO_file_doallocate(FILE *);
extern int _IO_default_doallocate(FILE *);
extern void _IO_doallocbuf(FILE *);
extern FILE *_IO_file_setbuf(FILE *, char *, ssize_t);
extern ssize_t _IO_file_read(FILE *, void *, ssize_t);
extern ssize_t _IO_file_write(FILE *, const void *, ssize_t);
extern int _IO_file_stat(FILE *, void *);
extern int _IO_file_sync(FILE *);
extern int _IO_file_overflow(FILE *, int);
extern int _IO_file_underflow(FILE *);
extern size_t _IO_file_xsputn(FILE *, const void *, size_t);
extern int _IO_default_uflow(FILE *);
extern int _IO_default_pbackfail(FILE *, int);
extern size_t _IO_default_xsputn(FILE *, const void *, size_t);
extern size_t _IO_default_xsgetn(FILE *, void *, size_t);
extern int _IO_switch_to_get_mode(FILE *);
extern int _IO_switch_to_wget_mode(FILE *);
extern void _IO_switch_to_main_wget_area(FILE *);
extern void _IO_switch_to_wbackup_area(FILE *);
extern void _IO_free_backup_area(FILE *);
extern void _IO_free_wbackup_area(FILE *);
extern void _IO_setb(FILE *, char *, char *, int);
extern void _IO_wsetb(FILE *, wchar_t *, wchar_t *, int);
extern off_t _IO_file_seek(FILE *, off_t, int);
extern off_t _IO_file_seekoff(FILE *, off_t, int, int);
extern off_t _IO_seekoff(FILE *, off_t, int, int);
extern off_t _IO_seekpos(FILE *, off_t, int);
extern off_t _IO_wfile_seekoff(FILE *, off_t, int, int);
extern void _IO_init_marker(struct _IO_marker *, FILE *);
extern void _IO_init_wmarker(struct _IO_marker *, FILE *);
extern void _IO_remove_marker(struct _IO_marker *);
extern int _IO_marker_delta(struct _IO_marker *);
extern int _IO_wmarker_delta(struct _IO_marker *);
extern int _IO_marker_difference(struct _IO_marker *, struct _IO_marker *);
extern int _IO_seekmark(FILE *, struct _IO_marker *, int);
extern int _IO_seekwmark(FILE *, struct _IO_marker *, int);
extern ssize_t _IO_least_wmarker(FILE *, wchar_t *);
extern void _IO_unsave_markers(FILE *);
extern void _IO_unsave_wmarkers(FILE *);
extern void _IO_str_init_static(struct _IO_strfile *, char *, int, char *);
extern void _IO_str_init_readonly(struct _IO_strfile *, const char *, int);
extern int _IO_str_overflow(FILE *, int);
extern int _IO_str_underflow(FILE *);
extern int _IO_str_pbackfail(FILE *, int);
extern off_t _IO_str_seekoff(FILE *, off_t, int, int);
extern wint_t _IO_wdefault_uflow(FILE *);
extern wint_t _IO_wdefault_pbackfail(FILE *, wint_t);
extern size_t _IO_wdefault_xsputn(FILE *, const void *, size_t);
extern size_t _IO_wdefault_xsgetn(FILE *, void *, size_t);
extern void _IO_wdefault_finish(FILE *, int);
extern int _IO_wdefault_doallocate(FILE *);
extern void _IO_wdoallocbuf(FILE *);
extern int _IO_wdo_write(FILE *, const wchar_t *, size_t);
extern wint_t _IO_wfile_overflow(FILE *, wint_t);
extern wint_t _IO_wfile_sync(FILE *);
extern wint_t _IO_wfile_underflow(FILE *);
extern size_t _IO_wfile_xsputn(FILE *, const void *, size_t);

#ifdef __i386__
/* glibc's i386 fpos_t is {32-bit off_t, mbstate_t} = 12 bytes; musl's is 16. */
_Static_assert(sizeof(fpos_t) == 12, "glibc i386 fpos_t");
#endif

static int failures;

#define CHECK(cond) \
	do { \
		if (!(cond)) { \
			fprintf(stderr, "FAIL %s:%d: %s\n", \
				__FILE__, __LINE__, #cond); \
			failures++; \
		} \
	} while (0)

static FILE *open_tmp(void)
{
	FILE *fp = tmpfile();

	if (!fp) {
		fprintf(stderr, "FAIL tmpfile: %s\n", strerror(errno));
		failures++;
	}
	return fp;
}

static int call_vfprintf(FILE *fp, const char *fmt, ...)
{
	va_list ap;
	int result;

	va_start(ap, fmt);
	result = _IO_vfprintf(fp, fmt, ap);
	va_end(ap);
	return result;
}

static int call_vsprintf(char *buf, const char *fmt, ...)
{
	va_list ap;
	int result;

	va_start(ap, fmt);
	result = _IO_vsprintf(buf, fmt, ap);
	va_end(ap);
	return result;
}

static int call_vsnprintf(char *buf, size_t n, const char *fmt, ...)
{
	va_list ap;
	int result;

	va_start(ap, fmt);
	result = __vsnprintf(buf, n, fmt, ap);
	va_end(ap);
	return result;
}

static int call_vsscanf(const char *s, const char *fmt, ...)
{
	va_list ap;
	int result;

	va_start(ap, fmt);
	result = __vsscanf(s, fmt, ap);
	va_end(ap);
	return result;
}

static int call_vfscanf(FILE *fp, const char *fmt, ...)
{
	va_list ap;
	int result;

	va_start(ap, fmt);
	result = __vfscanf(fp, fmt, ap);
	va_end(ap);
	return result;
}

/* Write a byte stream, then read it back through the read-side entry
 * points. */
static void test_stream_io(void)
{
	FILE *fp = open_tmp();
	char buf[64];
	int eof = -1;

	if (!fp)
		return;

	CHECK(_IO_fputs("abc", fp) == 1);
	CHECK(_IO_fprintf(fp, "|%d\n", 42) == 4);
	CHECK(_IO_fwrite("XYZ", 1, 3, fp) == 3);
	CHECK(_IO_padn(fp, '.', 5) == 5);
	CHECK(_IO_fflush(fp) == 0);
	CHECK(_IO_ftell(fp) == 15);
	CHECK(_IO_flush_all() == 0);
	_IO_flush_all_linebuffered();

	CHECK(fseek(fp, 0, SEEK_SET) == 0);

	/* fgets keeps the newline and NUL-terminates. */
	CHECK(_IO_fgets(buf, 8, fp) != NULL);
	CHECK(strcmp(buf, "abc|42\n") == 0);

	/* getline_info, delimiter not extracted: no newline left, so it
	 * reads the requested count. */
	memset(buf, 0, sizeof buf);
	CHECK(_IO_getline_info(fp, buf, 5, '\n', 0, &eof) == 5);
	CHECK(memcmp(buf, "XYZ..", 5) == 0);
	CHECK(eof == 0);

	/* No further newline: read the rest, hit EOF. */
	CHECK(_IO_getline_info(fp, buf, 10, '\n', 1, &eof) == 3);
	CHECK(memcmp(buf, "...", 3) == 0);
	CHECK(eof == EOF);

	/* At EOF the count is zero and eof is reported again. */
	eof = 0;
	CHECK(_IO_getline_info(fp, buf, 4, '\n', 1, &eof) == 0);
	CHECK(eof == EOF);

	/* _IO_getline leaves a delimiter in the stream when asked. */
	CHECK(fseek(fp, 0, SEEK_SET) == 0);
	CHECK(_IO_getline(fp, buf, 5, '|', -1) == 3);
	CHECK(memcmp(buf, "abc", 3) == 0);
	CHECK(getc(fp) == '|');

	CHECK(fseek(fp, 0, SEEK_SET) == 0);
	CHECK(_IO_sgetn(fp, buf, 5) == 5);
	CHECK(memcmp(buf, "abc|4", 5) == 0);

	/* Pushback of the most recent byte. */
	CHECK(_IO_sputbackc(fp, '4') == '4');
	CHECK(getc(fp) == '4');
	CHECK(_IO_ungetc('Q', fp) == 'Q');
	CHECK(getc(fp) == 'Q');

	/* _IO_sungetc recovers the last byte on a seekable stream. */
	CHECK(fseek(fp, 0, SEEK_SET) == 0);
	CHECK(getc(fp) == 'a');
	CHECK(_IO_sungetc(fp) == 'a');
	CHECK(getc(fp) == 'a');

	CHECK(fseek(fp, 5, SEEK_SET) == 0);
	{
		fpos_t pos;

		CHECK(_IO_fgetpos(fp, &pos) == 0);
		CHECK(_IO_ftell(fp) == 5);
		(void)getc(fp);
		(void)getc(fp);
		CHECK(_IO_fsetpos(fp, &pos) == 0);
		CHECK(_IO_ftell(fp) == 5);
	}

	CHECK(fseek(fp, 0, SEEK_SET) == 0);
	memset(buf, 0, sizeof buf);
	CHECK(_IO_fread(buf, 1, 5, fp) == 5);
	CHECK(memcmp(buf, "abc|4", 5) == 0);

	/* _IO_do_write on a fresh stream. */
	{
		FILE *dw = open_tmp();

		if (dw) {
			char tmp[8] = { 0 };

			CHECK(_IO_do_write(dw, "QQ", 2) == 0);
			CHECK(_IO_fflush(dw) == 0);
			CHECK(fseek(dw, 0, SEEK_SET) == 0);
			CHECK(_IO_fread(tmp, 1, 2, dw) == 2);
			CHECK(memcmp(tmp, "QQ", 2) == 0);
			CHECK(_IO_fclose(dw) == 0);
		}
	}

	CHECK(_IO_fclose(fp) == 0);
}

static void test_formatted(void)
{
	FILE *fp = open_tmp();
	char buf[32];
	char vbuf[8];
	char *heap = NULL;
	int a = 0;
	char word[8] = { 0 };
	double d = 0;
	char ch = 0;
	int x = 0;
	char w2[8] = { 0 };

	CHECK(__asprintf(&heap, "%s-%d", "n", 9) == 3);
	CHECK(heap != NULL && strcmp(heap, "n-9") == 0);
	free(heap);

	CHECK(call_vsnprintf(vbuf, sizeof vbuf, "%s", "abcdef") == 6);
	CHECK(strcmp(vbuf, "abcdef") == 0);
	CHECK(call_vsnprintf(vbuf, 4, "%s", "abcdef") == 6);
	CHECK(strcmp(vbuf, "abc") == 0);

	CHECK(_IO_sprintf(buf, "%d:%s", 12, "ok") == 5);
	CHECK(strcmp(buf, "12:ok") == 0);
	CHECK(call_vsprintf(buf, "%03d", 7) == 3);
	CHECK(strcmp(buf, "007") == 0);

	CHECK(_IO_sscanf("17 hello", "%d %7s", &a, word) == 2);
	CHECK(a == 17);
	CHECK(strcmp(word, "hello") == 0);

	CHECK(call_vsscanf("3.5 x", "%lf %c", &d, &ch) == 2);
	CHECK(d == 3.5);
	CHECK(ch == 'x');

	if (!fp)
		return;

	CHECK(call_vfprintf(fp, "%s=%d", "k", 3) == 3);
	CHECK(_IO_fflush(fp) == 0);
	CHECK(fseek(fp, 0, SEEK_SET) == 0);
	memset(buf, 0, sizeof buf);
	CHECK(_IO_fread(buf, 1, 3, fp) == 3);
	CHECK(memcmp(buf, "k=3", 3) == 0);

	CHECK(fseek(fp, 0, SEEK_SET) == 0);
	CHECK(fputs("123 abc\n", fp) >= 0);
	CHECK(_IO_fflush(fp) == 0);
	CHECK(fseek(fp, 0, SEEK_SET) == 0);
	CHECK(call_vfscanf(fp, "%d %3s", &x, w2) == 2);
	CHECK(x == 123);
	CHECK(strcmp(w2, "abc") == 0);

	CHECK(_IO_fclose(fp) == 0);
}

static void test_buffering(void)
{
	FILE *fp = open_tmp();
	FILE *fp2 = open_tmp();

	if (fp) {
		CHECK(_IO_setvbuf(fp, NULL, _IONBF, 0) == 0);
		CHECK(_IO_fputs("u", fp) == 1);
		CHECK(_IO_fclose(fp) == 0);
	}
	if (fp2) {
		_IO_setbuffer(fp2, NULL, 0);
		CHECK(_IO_fputs("v", fp2) == 1);
		CHECK(_IO_fclose(fp2) == 0);
	}
}

static void test_wide(void)
{
	FILE *fp = open_tmp();

	if (!fp)
		return;

	CHECK(fwide(fp, 1) > 0);
	CHECK(__woverflow(fp, L'Z') == L'Z');
	CHECK(_IO_fflush(fp) == 0);
	CHECK(fseeko(fp, 0, SEEK_SET) == 0);

	/* Peek, then consume, then push back and consume again. */
	CHECK(__wunderflow(fp) == L'Z');
	CHECK(__wuflow(fp) == L'Z');
	CHECK(_IO_sputbackwc(fp, L'Z') == L'Z');
	CHECK(__wuflow(fp) == L'Z');
	CHECK(__wuflow(fp) == WEOF);

	CHECK(_IO_fclose(fp) == 0);
}

static void test_subprocess(void)
{
	FILE *fp = _IO_popen("printf wide", "r");
	char buf[8] = { 0 };

	CHECK(fp != NULL);
	if (fp) {
		CHECK(_IO_fread(buf, 1, 4, fp) == 4);
		CHECK(memcmp(buf, "wide", 4) == 0);
		CHECK(_IO_proc_close(fp) == 0);
	}
}

static void test_list_stubs(void)
{
	FILE *it;
	FILE *end = _IO_iter_end();
	int count = 0;

	/* Whatever the list holds, the documented iteration must terminate. */
	for (it = _IO_iter_begin(); it != end; it = _IO_iter_next(it)) {
		CHECK(_IO_iter_file(it) != NULL);
		if (++count > 10000) {
			CHECK(0);
			break;
		}
	}

	_IO_list_lock();
	_IO_list_unlock();
	_IO_list_resetlock();
	_IO_enable_locks();

	/* Linking an already registered stream is a no-op; unlinking is
	 * allowed to be one too.  Do it on a throwaway stream. */
	{
		FILE *fp = open_tmp();

		if (fp) {
			_IO_link_in((struct _IO_FILE_plus *)fp);
			_IO_un_link((struct _IO_FILE_plus *)fp);
			CHECK(_IO_fclose(fp) == 0);
		}
	}
}

static void test_named_fopen(void)
{
	char path[] = "/tmp/g2m_stdio_io_XXXXXX";
	int fd = mkstemp(path);
	FILE *fp;
	char buf[8] = { 0 };

	if (fd < 0) {
		fprintf(stderr, "FAIL mkstemp: %s\n", strerror(errno));
		failures++;
		return;
	}
	close(fd);

	fp = _IO_fopen(path, "w+");
	CHECK(fp != NULL);
	if (fp) {
		CHECK(_IO_fwrite("hey", 1, 3, fp) == 3);
		CHECK(_IO_fflush(fp) == 0);
		CHECK(fseek(fp, 0, SEEK_SET) == 0);
		CHECK(_IO_fread(buf, 1, 3, fp) == 3);
		CHECK(memcmp(buf, "hey", 3) == 0);
		CHECK(_IO_fclose(fp) == 0);
	}
	unlink(path);
}

/* Read stdin through _IO_gets; redirect stdin from a temp file. */
static void test_gets(void)
{
	char path[] = "/tmp/g2m_stdio_gets_XXXXXX";
	char buf[32];
	int fd = mkstemp(path);
	FILE *w;

	if (fd < 0) {
		fprintf(stderr, "FAIL mkstemp: %s\n", strerror(errno));
		failures++;
		return;
	}
	w = fdopen(fd, "w");
	if (!w) {
		close(fd);
		unlink(path);
		failures++;
		return;
	}
	fputs("hello\nworld\n", w);
	fclose(w);

	if (!freopen(path, "r", stdin)) {
		fprintf(stderr, "FAIL freopen stdin: %s\n", strerror(errno));
		failures++;
		unlink(path);
		return;
	}

	CHECK(_IO_gets(buf) != NULL);
	CHECK(strcmp(buf, "hello") == 0);
	CHECK(_IO_gets(buf) != NULL);
	CHECK(strcmp(buf, "world") == 0);
	CHECK(_IO_gets(buf) == NULL);

	unlink(path);
}

/* _IO_adjust_column/_IO_adjust_wcolumn are pure: the column restarts after
 * the last newline, otherwise it advances by count. */
static void test_columns(void)
{
	const wchar_t w1[] = L"ab\ncd";
	const wchar_t w2[] = L"abc";
	const wchar_t w3[] = L"ab\n";

	CHECK(_IO_adjust_column(10, "abc", 3) == 13);
	CHECK(_IO_adjust_column(10, "ab\ncd", 5) == 2);
	CHECK(_IO_adjust_column(10, "ab\n", 3) == 0);
	CHECK(_IO_adjust_column(10, "\n", 1) == 0);
	CHECK(_IO_adjust_column(10, "", 0) == 10);
	CHECK(_IO_adjust_column(0, "a\nb\nc", 5) == 1);

	CHECK(_IO_adjust_wcolumn(10, w1, 5) == 2);
	CHECK(_IO_adjust_wcolumn(10, w2, 3) == 13);
	CHECK(_IO_adjust_wcolumn(10, w3, 3) == 0);
	CHECK(_IO_adjust_wcolumn(10, L"", 0) == 10);
}

static void test_fdopen(void)
{
	char path[] = "/tmp/g2m_stdio_fdopen_XXXXXX";
	char buf[8] = { 0 };
	int fd = mkstemp(path);
	FILE *fp;
	int rfd;

	if (fd < 0) {
		fprintf(stderr, "FAIL mkstemp: %s\n", strerror(errno));
		failures++;
		return;
	}
	fp = _IO_fdopen(fd, "w+");
	CHECK(fp != NULL);
	if (!fp) {
		close(fd);
		unlink(path);
		return;
	}
	CHECK(_IO_fwrite("abc", 1, 3, fp) == 3);
	CHECK(_IO_fflush(fp) == 0);
	CHECK(_IO_fclose(fp) == 0);

	rfd = open(path, O_RDONLY);
	CHECK(rfd >= 0);
	if (rfd >= 0) {
		CHECK(read(rfd, buf, sizeof buf) == 3);
		CHECK(memcmp(buf, "abc", 3) == 0);
		close(rfd);
	}
	unlink(path);
}

static void test_file_io(void)
{
	FILE *fp = open_tmp();
	char buf[16];

	if (!fp)
		return;
	CHECK(_IO_file_write(fp, "hello", 5) == 5);
	CHECK(_IO_file_seek(fp, 0, SEEK_SET) == 0);
	CHECK(_IO_file_read(fp, buf, 5) == 5);
	CHECK(memcmp(buf, "hello", 5) == 0);
	CHECK(_IO_fclose(fp) == 0);
}

static void test_file_buffered(void)
{
	FILE *fp = open_tmp();
	char buf[16];
	struct stat a, b;

	if (!fp)
		return;
	CHECK(_IO_file_doallocate(fp) == 1);
	CHECK(_IO_file_xsputn(fp, "hello", 5) == 5);
	CHECK(_IO_file_sync(fp) == 0);
	CHECK(_IO_file_stat(fp, &b) == 0);
	CHECK(fstat(fileno(fp), &a) == 0);
	CHECK(a.st_ino == b.st_ino);
	CHECK(a.st_size == b.st_size);
	CHECK(a.st_mode == b.st_mode);
	CHECK(_IO_file_seekoff(fp, 0, SEEK_SET, 3) == 0);
	/* underflow peeks, uflow consumes */
	CHECK(_IO_file_underflow(fp) == 'h');
	CHECK(_IO_file_underflow(fp) == 'h');
	CHECK(_IO_default_uflow(fp) == 'h');
	CHECK(_IO_default_xsgetn(fp, buf, 4) == 4);
	CHECK(memcmp(buf, "ello", 4) == 0);
	CHECK(_IO_fclose(fp) == 0);
}

static void test_seeking(void)
{
	FILE *fp = open_tmp();
	char buf[8];

	if (!fp)
		return;
	CHECK(_IO_file_xsputn(fp, "abcdef", 6) == 6);
	CHECK(_IO_seekoff(fp, 0, SEEK_SET, 3) == 0);
	CHECK(_IO_seekpos(fp, 2, 3) == 2);
	CHECK(_IO_file_seekoff(fp, 1, SEEK_CUR, 3) == 3);
	CHECK(_IO_ftell(fp) == 3);
	CHECK(_IO_wfile_seekoff(fp, 0, SEEK_END, 3) == 6);
	CHECK(_IO_fclose(fp) == 0);

	fp = open_tmp();
	if (!fp)
		return;
	CHECK(_IO_file_write(fp, "xyz", 3) == 3);
	CHECK(_IO_file_seek(fp, 1, SEEK_SET) == 1);
	CHECK(_IO_file_read(fp, buf, 2) == 2);
	CHECK(memcmp(buf, "yz", 2) == 0);
	CHECK(_IO_fclose(fp) == 0);
}

static void test_overflow_setbuf(void)
{
	FILE *fp = open_tmp();
	FILE *rp;

	if (!fp)
		return;
	CHECK(_IO_file_setbuf(fp, NULL, 0) == fp);
	CHECK(_IO_file_overflow(fp, 'a') == 'a');
	CHECK(_IO_file_sync(fp) == 0);
	CHECK(_IO_file_overflow(fp, EOF) == 0);
	CHECK(_IO_fclose(fp) == 0);

	rp = open_tmp();
	if (!rp)
		return;
	CHECK(_IO_file_write(rp, "abc", 3) == 3);
	CHECK(_IO_file_seek(rp, 0, SEEK_SET) == 0);
	CHECK(_IO_default_uflow(rp) == 'a');
	CHECK(_IO_default_pbackfail(rp, 'a') == 'a');
	CHECK(getc(rp) == 'a');
	CHECK(_IO_fclose(rp) == 0);
}

static void test_close_variants(void)
{
	FILE *a = open_tmp();
	FILE *b = open_tmp();

	if (a)
		CHECK(_IO_file_close(a) == 0);
	if (b)
		CHECK(_IO_file_close_it(b) == 0);

	/* _IO_file_finish only flushes in the shim; closing afterwards is
	 * safe there but not for glibc (which closes the descriptor). */
	if (getenv("G2M_LIBDIR")) {
		FILE *c = open_tmp();

		if (c) {
			CHECK(_IO_fputs("x", c) == 1);
			_IO_file_finish(c, 0);
			CHECK(_IO_ftell(c) == 1);
			CHECK(_IO_fclose(c) == 0);
		}
		c = open_tmp();
		if (c) {
			_IO_default_finish(c, 0);
			CHECK(_IO_fclose(c) == 0);
		}
	}
}

static void test_file_fopen(void)
{
	char path[] = "/tmp/g2m_stdio_fopen_XXXXXX";
	char buf[8] = { 0 };
	int fd = mkstemp(path);
	FILE *fp;

	if (fd < 0) {
		fprintf(stderr, "FAIL mkstemp: %s\n", strerror(errno));
		failures++;
		return;
	}
	close(fd);

	if (getenv("G2M_LIBDIR")) {
		fp = _IO_file_fopen(NULL, path, "w+", 0);
		CHECK(fp != NULL);
		if (fp) {
			CHECK(_IO_fwrite("hey", 1, 3, fp) == 3);
			CHECK(_IO_file_fopen(fp, path, "w+", 0) == fp);
			CHECK(_IO_fwrite("yo", 1, 2, fp) == 2);
			CHECK(_IO_fflush(fp) == 0);
			CHECK(_IO_fclose(fp) == 0);
		}
		fp = fopen(path, "r");
		if (fp) {
			CHECK(fread(buf, 1, 2, fp) == 2);
			CHECK(memcmp(buf, "yo", 2) == 0);
			fclose(fp);
		}
	}
	unlink(path);
}

/* Calls that are honest failures because musl's FILE is opaque.  Only run
 * against the shim: glibc would happily write into the structures. */
static void test_documented_failures(void)
{
	struct {
		char pad[4096];
	} strfile;
	FILE *fp;

	if (!getenv("G2M_LIBDIR"))
		return;

	fp = open_tmp();
	if (fp) {
		errno = 0;
		CHECK(_IO_file_attach(fp, fileno(fp)) == NULL);
		CHECK(errno == ENOTSUP);
		errno = 0;
		CHECK(_IO_file_open(fp, "/dev/null", O_RDONLY, 0, 0, 0)
		      == NULL);
		CHECK(errno == ENOTSUP);
		errno = 0;
		_IO_setb(fp, NULL, NULL, 0);
		CHECK(errno == ENOTSUP);
		/* the stream is untouched */
		CHECK(_IO_fputs("ok", fp) == 1);
		CHECK(_IO_fclose(fp) == 0);
	}

	memset(&strfile, 0, sizeof strfile);
	errno = 0;
	_IO_str_init_static((struct _IO_strfile *)&strfile, (char *)"abc", 3,
			    NULL);
	CHECK(errno == ENOTSUP);
	errno = 0;
	_IO_str_init_readonly((struct _IO_strfile *)&strfile, "abc", 3);
	CHECK(errno == ENOTSUP);
}

static void test_markers(void)
{
	FILE *fp = open_tmp();
	struct _IO_marker m1, m2;

	if (!fp)
		return;
	CHECK(_IO_file_xsputn(fp, "abcdef", 6) == 6);
	CHECK(_IO_file_sync(fp) == 0);
	CHECK(_IO_seekoff(fp, 0, SEEK_SET, 3) == 0);

	memset(&m1, 0, sizeof m1);
	memset(&m2, 0, sizeof m2);
	_IO_init_marker(&m1, fp);
	CHECK(_IO_marker_delta(&m1) == 0);
	CHECK(_IO_default_uflow(fp) == 'a');
	CHECK(_IO_default_uflow(fp) == 'b');
	CHECK(_IO_marker_delta(&m1) == -2);
	_IO_init_marker(&m2, fp);
	CHECK(_IO_marker_difference(&m1, &m2) == -2);

	CHECK(_IO_seekmark(fp, &m1, 0) == 0);
	CHECK(_IO_ftell(fp) == 0);
	CHECK(_IO_default_uflow(fp) == 'a');
	CHECK(_IO_seekmark(fp, &m2, 0) == 0);
	CHECK(_IO_default_uflow(fp) == 'c');

	_IO_remove_marker(&m2);
	if (getenv("G2M_LIBDIR"))
		CHECK(_IO_marker_delta(&m2) == EOF);
	_IO_unsave_markers(fp);
	CHECK(_IO_marker_delta(&m1) == EOF);
	CHECK(_IO_fclose(fp) == 0);
}

static void test_str_ops(void)
{
	FILE *fp = open_tmp();
	char *mem = NULL;
	size_t len = 0;
	FILE *ms;

	if (fp) {
		CHECK(_IO_file_write(fp, "ab", 2) == 2);
		CHECK(_IO_file_seek(fp, 0, SEEK_SET) == 0);
		CHECK(_IO_str_underflow(fp) == 'a');
		CHECK(_IO_str_underflow(fp) == 'a');
		CHECK(_IO_str_pbackfail(fp, 'z') == 'z');
		CHECK(getc(fp) == 'z');
		CHECK(_IO_fclose(fp) == 0);
	}

	ms = open_memstream(&mem, &len);
	CHECK(ms != NULL);
	if (ms) {
		CHECK(_IO_str_overflow(ms, 'a') == 'a');
		CHECK(_IO_str_overflow(ms, 'b') == 'b');
		CHECK(_IO_str_overflow(ms, EOF) == 0);
		CHECK(_IO_str_seekoff(ms, 0, SEEK_SET, 3) == 0);
		CHECK(fclose(ms) == 0);
		CHECK(len == 2);
		CHECK(mem != NULL && memcmp(mem, "ab", 2) == 0);
		free(mem);
	}
}

static void test_wide_ops(void)
{
	FILE *fp = open_tmp();
	wchar_t wbuf[4];
	struct _IO_marker wm;
	wchar_t end[1];

	if (!fp)
		return;
	CHECK(fwide(fp, 1) > 0);
	CHECK(_IO_wdefault_doallocate(fp) == 1);
	_IO_wdoallocbuf(fp);
	CHECK(_IO_wdefault_xsputn(fp, L"hi", 2) == 2);
	CHECK(_IO_wfile_sync(fp) == 0);
	CHECK(_IO_wfile_seekoff(fp, 0, SEEK_SET, 3) == 0);
	CHECK(_IO_wfile_underflow(fp) == L'h');
	CHECK(_IO_wfile_underflow(fp) == L'h');
	CHECK(_IO_wdefault_uflow(fp) == L'h');
	CHECK(_IO_wdefault_xsgetn(fp, wbuf, 2) == 1);
	CHECK(wbuf[0] == L'i');
	CHECK(_IO_wdefault_pbackfail(fp, L'i') == L'i');
	CHECK(_IO_wdefault_uflow(fp) == L'i');
	CHECK(_IO_wfile_seekoff(fp, 0, SEEK_END, 3) == 2);
	CHECK(_IO_wdo_write(fp, L"z", 1) == 0);
	CHECK(_IO_wfile_xsputn(fp, L"y", 1) == 1);
	CHECK(_IO_wfile_overflow(fp, WEOF) == WEOF);
	CHECK(_IO_wfile_sync(fp) == 0);
	_IO_switch_to_main_wget_area(fp);
	_IO_switch_to_wbackup_area(fp);
	CHECK(_IO_switch_to_wget_mode(fp) == 0);
	_IO_free_wbackup_area(fp);
	_IO_free_backup_area(fp);
	CHECK(_IO_switch_to_get_mode(fp) == 0);

	memset(&wm, 0, sizeof wm);
	_IO_init_wmarker(&wm, fp);
	CHECK(_IO_wmarker_delta(&wm) == 0);
	CHECK(_IO_seekwmark(fp, &wm, 0) == 0);
	_IO_unsave_wmarkers(fp);
	CHECK(_IO_least_wmarker(fp, end) == 0);

	if (getenv("G2M_LIBDIR")) {
		errno = 0;
		_IO_wsetb(fp, NULL, NULL, 0);
		CHECK(errno == ENOTSUP);
	}
	CHECK(_IO_fclose(fp) == 0);
}

/* _IO_file_xsgetn is hidden in glibc but exported by the shim, so resolve it
 * dynamically and skip the round trip when it is unavailable. */
static void test_file_xsgetn(void)
{
	size_t (*xsgetn)(FILE *, void *, size_t);
	FILE *fp = open_tmp();
	char buf[8] = { 0 };

	if (!fp)
		return;
	xsgetn = (size_t (*)(FILE *, void *, size_t))
		dlsym(RTLD_DEFAULT, "_IO_file_xsgetn");
	CHECK(_IO_file_xsputn(fp, "roundtrip", 9) == 9);
	CHECK(_IO_file_sync(fp) == 0);
	CHECK(_IO_file_seekoff(fp, 0, SEEK_SET, 3) == 0);
	if (xsgetn) {
		CHECK(xsgetn(fp, buf, 4) == 4);
		CHECK(memcmp(buf, "roun", 4) == 0);
		CHECK(xsgetn(fp, buf, 5) == 5);
		CHECK(memcmp(buf, "dtrip", 5) == 0);
	}
	CHECK(_IO_fclose(fp) == 0);
}

int main(void)
{
	test_stream_io();
	test_formatted();
	test_buffering();
	test_wide();
	test_subprocess();
	test_list_stubs();
	test_named_fopen();
	test_gets();
	test_columns();
	test_fdopen();
	test_file_io();
	test_file_buffered();
	test_seeking();
	test_overflow_setbuf();
	test_close_variants();
	test_file_fopen();
	test_documented_failures();
	test_markers();
	test_str_ops();
	test_wide_ops();
	test_file_xsgetn();

	if (failures) {
		fprintf(stderr, "%d failure(s)\n", failures);
		return 1;
	}
	return 0;
}
