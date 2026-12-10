/*
 * Self-test for src/lib/execinfo.c.
 *
 * Build with -rdynamic so dladdr() can resolve the test's symbols, and
 * with -lgcc_s to exercise the _Unwind_Backtrace path (build without it
 * to exercise the frame-pointer fallback).
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern int backtrace(void **buffer, int size);
extern char **backtrace_symbols(void *const *buffer, int size);
extern void backtrace_symbols_fd(void *const *buffer, int size, int fd);

static int failures;

/* Prevent tail calls so every level really gets a stack frame. */
static int keep(int value)
{
	__asm__ volatile("" : "+r"(value));
	return value;
}

#define CHECK(cond) do {						\
	if (!(cond)) {							\
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);	\
		failures++;						\
	}								\
} while (0)

__attribute__((noinline)) int level3(void **frames, int size)
{
	return keep(backtrace(frames, size));
}

__attribute__((noinline)) int level2(void **frames, int size)
{
	return keep(level3(frames, size));
}

__attribute__((noinline)) int level1(void **frames, int size)
{
	return keep(level2(frames, size));
}

static int contains(char **strings, int n, const char *needle)
{
	int i;

	for (i = 0; i < n; i++)
		if (strings[i] && strstr(strings[i], needle))
			return 1;
	return 0;
}

__attribute__((noinline)) static int recurse(void **frames, int size, int depth)
{
	if (depth == 0)
		return keep(backtrace(frames, size));
	return keep(recurse(frames, size, depth - 1));
}

int main(void)
{
	void *frames[64];
	void *deep[64];
	void *fake[2];
	char **symbols;
	char **fake_symbols;
	char **empty;
	char path[] = "/tmp/execinfo_selftest_XXXXXX";
	char buf[8192];
	char expected[8192];
	int n, dn, fd, i, len;
	ssize_t got;

	n = level1(frames, 64);
	printf("backtrace from level1: %d frame(s)\n", n);
	CHECK(n >= 4);
	CHECK(frames[0] != NULL);

	symbols = backtrace_symbols(frames, n);
	CHECK(symbols != NULL);
	for (i = 0; i < n; i++) {
		printf("  [%d] %s\n", i, symbols[i]);
		CHECK(symbols[i] != NULL && symbols[i][0] != '\0');
	}

	/* The first frame is the caller of backtrace(), not backtrace(). */
	CHECK(contains(symbols, n, "level3"));
	CHECK(contains(symbols, n, "level2"));
	CHECK(contains(symbols, n, "level1"));
	CHECK(contains(symbols, n, "main"));
	CHECK(symbols[0] && strstr(symbols[0], "level3") != NULL);

	dn = recurse(deep, 64, 12);
	printf("backtrace from recursion depth 12: %d frame(s)\n", dn);
	CHECK(dn >= 13);

	/* backtrace_symbols_fd() must produce exactly the same lines. */
	fd = mkstemp(path);
	CHECK(fd >= 0);
	if (fd >= 0) {
		backtrace_symbols_fd(frames, n, fd);
		lseek(fd, 0, SEEK_SET);
		got = read(fd, buf, sizeof buf - 1);
		close(fd);
		unlink(path);
		CHECK(got > 0);
		if (got > 0) {
			buf[got] = '\0';
			expected[0] = '\0';
			for (i = 0; i < n; i++) {
				strncat(expected, symbols[i],
					sizeof expected
					- strlen(expected) - 2);
				strcat(expected, "\n");
			}
			if (strcmp(buf, expected) != 0) {
				printf("FAIL: fd output differs\n--- symbols ---\n%s"
				       "--- fd ---\n%s", expected, buf);
				failures++;
			} else {
				printf("backtrace_symbols_fd matches "
				       "backtrace_symbols\n");
			}
		}
	}

	/* Addresses outside any module are printed bare. */
	fake[0] = (void *)(uintptr_t)0x1234;
	fake[1] = (void *)(uintptr_t)0xdeadbeef;
	fake_symbols = backtrace_symbols(fake, 2);
	CHECK(fake_symbols != NULL);
	if (fake_symbols) {
		printf("  unknown: %s\n", fake_symbols[0]);
		CHECK(strcmp(fake_symbols[0], "[0x1234]") == 0);
		CHECK(strcmp(fake_symbols[1], "[0xdeadbeef]") == 0);
		free(fake_symbols);
	}

	/* Edge cases must not crash. */
	CHECK(backtrace(frames, 0) == 0);
	CHECK(backtrace(frames, -3) == 0);
	empty = backtrace_symbols(frames, 0);
	free(empty);
	backtrace_symbols_fd(frames, 0, STDOUT_FILENO);
	backtrace_symbols_fd(NULL, 0, STDOUT_FILENO);

	len = snprintf(NULL, 0, "%d", n);
	CHECK(len > 0);

	free(symbols);

	if (failures) {
		printf("execinfo selftest: %d FAILURE(S)\n", failures);
		return 1;
	}
	printf("execinfo selftest: all checks passed\n");
	return 0;
}
