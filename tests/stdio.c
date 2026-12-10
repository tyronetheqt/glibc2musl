/*
 * glibc-linked checks for src/lib/stdio.c.
 *
 * The shim wraps a real musl FILE; it does not reproduce glibc's _IO_FILE
 * layout.  These checks therefore cover the function-level surface only:
 * stdio locking, _IO_peekc_locked, the __uflow/__overflow/__underflow slow
 * paths, and the stdio_ext helpers (__fsetlocking, __freadahead,
 * __freadptr, __freadptrinc, __fseterr).
 *
 * scripts/build-glibc-test.sh links against glibc's libc.so.6.
 * __fsetlocking is exported by glibc and is called directly.  The four
 * helpers __freadahead, __freadptr, __freadptrinc and __fseterr are not
 * exported by glibc, so they are reached through dlsym(RTLD_DEFAULT):
 * during shim runs the program executes on musl, which provides them.
 * The dlsym lookup of _IO_stdin_used is for the shim's exported copy; the
 * executable's own reference is satisfied by glibc's crt1.o copy.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdio_ext.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* glibc's public headers no longer declare all of these. */
extern int _IO_stdin_used;
extern void _IO_flockfile(FILE *fp);
extern void _IO_funlockfile(FILE *fp);
extern int _IO_ftrylockfile(FILE *fp);
extern int _IO_peekc_locked(FILE *fp);
extern int __underflow(FILE *fp);

static int failures;

#define CHECK(cond) \
	do { \
		if (!(cond)) { \
			fprintf(stderr, "FAIL %s:%d: %s\n", \
				__FILE__, __LINE__, #cond); \
			failures++; \
		} \
	} while (0)

static void *resolve(const char *name)
{
	void *p = dlsym(RTLD_DEFAULT, name);

	if (!p)
		fprintf(stderr, "FAIL dlsym(%s): %s\n", name, dlerror());
	return p;
}

static FILE *open_tmp(void)
{
	FILE *fp = tmpfile();

	if (!fp) {
		fprintf(stderr, "FAIL tmpfile: %s\n", strerror(errno));
		failures++;
	}
	return fp;
}

/* _IO_stdin_used is 0x20001 in glibc's crt1.o (which defines the copy the
 * executable sees) and in the shim's exported copy. */
static void test_stdin_used(void)
{
	int *shim = resolve("_IO_stdin_used");

	CHECK(_IO_stdin_used == 0x20001);
	CHECK(shim != NULL);
	if (shim)
		CHECK(*shim == 0x20001);
}

static void test_locking(void)
{
	FILE *fp = open_tmp();

	if (!fp)
		return;
	_IO_flockfile(fp);
	_IO_funlockfile(fp);

	/* An unlocked stream can be try-locked and released. */
	CHECK(_IO_ftrylockfile(fp) == 0);
	_IO_funlockfile(fp);
	fclose(fp);
}

struct lock_probe {
	FILE *fp;
	int result;
};

static void *probe_trylock(void *arg)
{
	struct lock_probe *p = arg;

	p->result = _IO_ftrylockfile(p->fp);
	if (p->result == 0)
		_IO_funlockfile(p->fp);
	return NULL;
}

static void test_cross_thread_trylock(void)
{
	FILE *fp = open_tmp();
	pthread_t thread;
	struct lock_probe probe;

	if (!fp)
		return;
	memset(&probe, 0, sizeof probe);
	probe.fp = fp;
	probe.result = -1;

	_IO_flockfile(fp);
	if (pthread_create(&thread, NULL, probe_trylock, &probe) != 0) {
		fprintf(stderr, "FAIL pthread_create\n");
		failures++;
		_IO_funlockfile(fp);
		fclose(fp);
		return;
	}
	pthread_join(thread, NULL);
	/* The lock is held by the main thread, so the probe must fail. */
	CHECK(probe.result != 0);
	_IO_funlockfile(fp);
	fclose(fp);
}

static void test_peekc(void)
{
	char buf[4] = "AB";
	FILE *fp = fmemopen(buf, 2, "r");

	if (!fp) {
		fprintf(stderr, "FAIL fmemopen: %s\n", strerror(errno));
		failures++;
		return;
	}
	_IO_flockfile(fp);
	CHECK(_IO_peekc_locked(fp) == 'A');
	/* Peeking twice must not consume the character. */
	CHECK(_IO_peekc_locked(fp) == 'A');
	_IO_funlockfile(fp);

	CHECK(getc(fp) == 'A');
	CHECK(_IO_peekc_locked(fp) == 'B');
	CHECK(getc(fp) == 'B');
	CHECK(_IO_peekc_locked(fp) == EOF);
	fclose(fp);
}

static void test_read_slow_paths(void)
{
	char buf[4] = "abc";
	FILE *fp = fmemopen(buf, 3, "r");

	if (!fp) {
		fprintf(stderr, "FAIL fmemopen: %s\n", strerror(errno));
		failures++;
		return;
	}
	/* __underflow returns the next character without consuming it. */
	CHECK(__underflow(fp) == 'a');
	CHECK(getc(fp) == 'a');
	/* __uflow consumes and returns the next character. */
	CHECK(__uflow(fp) == 'b');
	CHECK(getc(fp) == 'c');
	CHECK(__uflow(fp) == EOF);
	CHECK(__underflow(fp) == EOF);
	fclose(fp);
}

static void test_overflow(void)
{
	FILE *fp = open_tmp();
	char buf[4];
	int fd;

	if (!fp)
		return;
	fd = fileno(fp);
	CHECK(fd >= 0);
	CHECK(__overflow(fp, 'X') == 'X');
	CHECK(__overflow(fp, 'Y') == 'Y');
	/* EOF asks the stream to flush; it is not written as a byte.  Read
	 * the file directly so a later fflush/rewind cannot hide an extra
	 * byte in the buffer. */
	CHECK(__overflow(fp, EOF) == 0);
	CHECK(pread(fd, buf, sizeof buf, 0) == 2);
	CHECK(memcmp(buf, "XY", 2) == 0);

	/* A literal 0xff and the public putc(EOF) still write a byte. */
	CHECK(__overflow(fp, 0xff) == 0xff);
	CHECK(putc(EOF, fp) == 0xff);
	CHECK(fflush(fp) == 0);
	CHECK(pread(fd, buf, sizeof buf, 0) == 4);
	CHECK(memcmp(buf, "XY\xff\xff", 4) == 0);
	fclose(fp);
}

static void test_fsetlocking(void)
{
	FILE *fp = open_tmp();
	int r;

	if (!fp)
		return;
	/* glibc returns the previous locking mode.  musl's implementation
	 * always returns 0 and does not track modes, so only the range and
	 * stream usability are asserted. */
	r = __fsetlocking(fp, FSETLOCKING_QUERY);
	CHECK(r >= FSETLOCKING_QUERY && r <= FSETLOCKING_BYCALLER);
	r = __fsetlocking(fp, FSETLOCKING_BYCALLER);
	CHECK(r >= FSETLOCKING_QUERY && r <= FSETLOCKING_BYCALLER);
	r = __fsetlocking(fp, FSETLOCKING_INTERNAL);
	CHECK(r >= FSETLOCKING_QUERY && r <= FSETLOCKING_BYCALLER);

	CHECK(fputc('z', fp) == 'z');
	CHECK(fflush(fp) == 0);
	rewind(fp);
	CHECK(getc(fp) == 'z');
	fclose(fp);
}

static void test_stdio_ext(void)
{
	char buf[8] = "abcdef";
	FILE *fp = fmemopen(buf, 6, "r");
	size_t (*freadahead)(FILE *);
	const char *(*freadptr)(FILE *, size_t *);
	void (*freadptrinc)(FILE *, size_t);
	void (*fseterr)(FILE *);
	size_t ahead, size = (size_t)-1;
	const char *ptr;

	if (!fp) {
		fprintf(stderr, "FAIL fmemopen: %s\n", strerror(errno));
		failures++;
		return;
	}
	freadahead = (size_t (*)(FILE *))resolve("__freadahead");
	freadptr = (const char *(*)(FILE *, size_t *))resolve("__freadptr");
	freadptrinc = (void (*)(FILE *, size_t))resolve("__freadptrinc");
	fseterr = (void (*)(FILE *))resolve("__fseterr");
	CHECK(freadahead != NULL);
	CHECK(freadptr != NULL);
	CHECK(freadptrinc != NULL);
	CHECK(fseterr != NULL);
	if (!freadahead || !freadptr || !freadptrinc || !fseterr) {
		fclose(fp);
		return;
	}

	CHECK(getc(fp) == 'a');
	ahead = freadahead(fp);
	/* Reading one byte must have left the rest of the input buffered. */
	CHECK(ahead > 0);
	CHECK(ahead <= 5);

	ptr = freadptr(fp, &size);
	CHECK(ptr != NULL);
	if (ptr != NULL) {
		/* The pointer covers exactly the unread buffered bytes. */
		CHECK(size == ahead);
		CHECK(size >= 2);
		CHECK(size <= 5);
		if (size == ahead && size >= 2 && size <= 5) {
			CHECK(memcmp(ptr, "bcdef", size) == 0);

			/* Skip buffered data without reading it; subsequent
			 * reads must continue from the new position. */
			freadptrinc(fp, 2);
			CHECK(freadahead(fp) == ahead - 2);
			CHECK(getc(fp) == 'd');
		}
	}

	/* __fseterr sets the error indicator; clearerr resets it and the
	 * stream data is unaffected. */
	fseterr(fp);
	CHECK(ferror(fp) != 0);
	clearerr(fp);
	CHECK(ferror(fp) == 0);
	CHECK(getc(fp) == 'e');
	CHECK(getc(fp) == 'f');
	CHECK(getc(fp) == EOF);

	/* No data is buffered at end of input.  On a NULL result musl's
	 * __freadptr does not promise to update sizep. */
	CHECK(freadahead(fp) == 0);
	CHECK(freadptr(fp, &size) == NULL);
	fclose(fp);
}

int main(void)
{
	test_stdin_used();
	test_locking();
	test_cross_thread_trylock();
	test_peekc();
	test_read_slow_paths();
	test_overflow();
	test_fsetlocking();
	test_stdio_ext();

	if (failures) {
		printf("stdio: %d failure(s)\n", failures);
		return 1;
	}
	puts("stdio OK");
	return 0;
}
