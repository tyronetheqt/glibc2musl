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
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <wchar.h>

struct _IO_FILE_plus;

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

	/* Block read. */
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

	/* Position save/restore. */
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

	/* Buffered read. */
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

	if (failures) {
		fprintf(stderr, "%d failure(s)\n", failures);
		return 1;
	}
	return 0;
}
