/*
 * Direct tests for the _FORTIFY_SOURCE entry points implemented in
 * src/lib/fortify.c (memory, string, wide-string, formatted output and
 * stream I/O families).
 *
 * The compiler's fortify macros are deliberately not relied upon: every
 * call goes through a volatile function pointer naming the __*_chk symbol,
 * so it cannot be folded into a builtin or into the unchecked function.
 * Valid calls are compared against the unchecked libc function.  Every
 * overflow case runs in a forked child and must die from SIGABRT: a
 * different signal or a normal exit is a failure, never "some crash".
 *
 * Wide-character _chk functions follow glibc's ABI: the object-size
 * argument is in wchar_t elements, not bytes (glibc's <wchar.h> divides
 * __bos by sizeof (wchar_t) before calling them).
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <wchar.h>

/* Declared directly: the tests must not depend on fortify macros. */
extern void *__memcpy_chk(void *, const void *, size_t, size_t);
extern void *__memmove_chk(void *, const void *, size_t, size_t);
extern void *__mempcpy_chk(void *, const void *, size_t, size_t);
extern void *__memset_chk(void *, int, size_t, size_t);
extern char *__strcpy_chk(char *, const char *, size_t);
extern char *__stpcpy_chk(char *, const char *, size_t);
extern char *__strncpy_chk(char *, const char *, size_t, size_t);
extern char *__stpncpy_chk(char *, const char *, size_t, size_t);
extern char *__strcat_chk(char *, const char *, size_t);
extern char *__strncat_chk(char *, const char *, size_t, size_t);
extern wchar_t *__wcscpy_chk(wchar_t *, const wchar_t *, size_t);
extern wchar_t *__wcpcpy_chk(wchar_t *, const wchar_t *, size_t);
extern wchar_t *__wcsncpy_chk(wchar_t *, const wchar_t *, size_t, size_t);
extern wchar_t *__wcpncpy_chk(wchar_t *, const wchar_t *, size_t, size_t);
extern wchar_t *__wcscat_chk(wchar_t *, const wchar_t *, size_t);
extern wchar_t *__wcsncat_chk(wchar_t *, const wchar_t *, size_t, size_t);
extern wchar_t *__wmemcpy_chk(wchar_t *, const wchar_t *, size_t, size_t);
extern wchar_t *__wmemmove_chk(wchar_t *, const wchar_t *, size_t, size_t);
extern wchar_t *__wmempcpy_chk(wchar_t *, const wchar_t *, size_t, size_t);
extern wchar_t *__wmemset_chk(wchar_t *, wchar_t, size_t, size_t);
extern int __printf_chk(int, const char *, ...);
extern int __vprintf_chk(int, const char *, va_list);
extern int __fprintf_chk(FILE *, int, const char *, ...);
extern int __vfprintf_chk(FILE *, int, const char *, va_list);
extern int __dprintf_chk(int, int, const char *, ...);
extern int __vdprintf_chk(int, int, const char *, va_list);
extern int __sprintf_chk(char *, int, size_t, const char *, ...);
extern int __vsprintf_chk(char *, int, size_t, const char *, va_list);
extern int __snprintf_chk(char *, size_t, int, size_t, const char *, ...);
extern int __vsnprintf_chk(char *, size_t, int, size_t, const char *,
			   va_list);
extern int __asprintf_chk(char **, int, const char *, ...);
extern int __vasprintf_chk(char **, int, const char *, va_list);
extern int __swprintf_chk(wchar_t *, size_t, int, size_t, const wchar_t *,
			  ...);
extern int __vswprintf_chk(wchar_t *, size_t, int, size_t, const wchar_t *,
			   va_list);
extern int __wprintf_chk(int, const wchar_t *, ...);
extern int __vwprintf_chk(int, const wchar_t *, va_list);
extern int __fwprintf_chk(FILE *, int, const wchar_t *, ...);
extern int __vfwprintf_chk(FILE *, int, const wchar_t *, va_list);
extern char *__fgets_chk(char *, size_t, int, FILE *);
extern char *__fgets_unlocked_chk(char *, size_t, int, FILE *);
extern size_t __fread_chk(void *, size_t, size_t, size_t, FILE *);
extern size_t __fread_unlocked_chk(void *, size_t, size_t, size_t, FILE *);

/* Volatile pointers keep the compiler from "knowing" these _chk calls. */
static char *(*volatile p_fgets_chk)(char *, size_t, int, FILE *) =
	__fgets_chk;
static char *(*volatile p_fgets_unlocked_chk)(char *, size_t, int, FILE *) =
	__fgets_unlocked_chk;
static size_t (*volatile p_fread_chk)(void *, size_t, size_t, size_t, FILE *) =
	__fread_chk;
static size_t (*volatile p_fread_unlocked_chk)(void *, size_t, size_t,
					       size_t, FILE *) =
	__fread_unlocked_chk;

static int failures;

#define CHECK(cond) do {						\
	if (!(cond)) {							\
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);	\
		failures++;						\
	}								\
} while (0)

#define N(a) (sizeof (a) / sizeof ((a)[0]))

/* Run FN in a child and report whether it died with SIGABRT. */
static int expect_abort(void (*fn)(void))
{
	pid_t pid = fork();
	int status = 0;

	if (pid == 0) {
		struct rlimit no_core = { 0, 0 };
		int devnull = open("/dev/null", O_WRONLY);

		setrlimit(RLIMIT_CORE, &no_core);
		if (devnull >= 0) {
			dup2(devnull, STDERR_FILENO);
			dup2(devnull, STDOUT_FILENO);
		}
		fn();
		_exit(0);
	}
	if (pid < 0)
		return 0;
	if (waitpid(pid, &status, 0) < 0)
		return 0;
	return WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT;
}

static void fill_bytes(char *p, size_t n, unsigned seed)
{
	size_t i;

	for (i = 0; i < n; i++)
		p[i] = (char)('a' + (i + seed) % 26);
}

static void fill_wide(wchar_t *p, size_t n, unsigned seed)
{
	size_t i;

	for (i = 0; i < n; i++)
		p[i] = (wchar_t)(L'a' + (i + seed) % 26);
}


/* ---------------------------------------------------------------- memory */

struct mem_case {
	const char *name;
	void *(*volatile chk)(void *, const void *, size_t, size_t);
	void *(*volatile base)(void *, const void *, size_t);
};

static const struct mem_case mem_cases[] = {
	{ "memcpy", __memcpy_chk, memcpy },
	{ "memmove", __memmove_chk, memmove },
	{ "mempcpy", __mempcpy_chk, mempcpy },
};

static const struct mem_case *cur_mem;

static void abort_mem(void)
{
	char dst[8];
	char src[16];

	memset(src, 'x', sizeof src);
	cur_mem->chk(dst, src, sizeof src, sizeof dst);
}

static void test_mem(void)
{
	size_t i;

	for (i = 0; i < N(mem_cases); i++) {
		const struct mem_case *op = &mem_cases[i];
		char src[24], a[32], b[32];
		void *ra, *rb;

		fill_bytes(src, sizeof src, (unsigned)i);
		memset(a, 0x5a, sizeof a);
		memset(b, 0x5a, sizeof b);
		ra = op->base(a, src, sizeof src);
		rb = op->chk(b, src, sizeof src, sizeof b);
		CHECK((char *)ra - a == (char *)rb - b);
		CHECK(memcmp(a, b, sizeof a) == 0);

		/* Exact object boundary is valid. */
		memset(a, 0, sizeof a);
		memset(b, 0, sizeof b);
		ra = op->base(a, src, 16);
		rb = op->chk(b, src, 16, 16);
		CHECK((char *)ra - a == (char *)rb - b);
		CHECK(memcmp(a, b, 16) == 0);

		cur_mem = op;
		CHECK(expect_abort(abort_mem));
	}
}

struct set_case {
	const char *name;
	void *(*volatile chk)(void *, int, size_t, size_t);
	void *(*volatile base)(void *, int, size_t);
};

static const struct set_case set_cases[] = {
	{ "memset", __memset_chk, memset },
};

static const struct set_case *cur_set;

static void abort_set(void)
{
	char dst[8];

	cur_set->chk(dst, 'x', sizeof dst + 1, sizeof dst);
}

static void test_set(void)
{
	size_t i;

	for (i = 0; i < N(set_cases); i++) {
		const struct set_case *op = &set_cases[i];
		char a[32], b[32];
		void *ra, *rb;

		memset(a, 0, sizeof a);
		memset(b, 0, sizeof b);
		ra = op->base(a, 'q', 16);
		rb = op->chk(b, 'q', 16, sizeof b);
		CHECK(ra == a);
		CHECK(rb == b);
		CHECK(memcmp(a, b, sizeof a) == 0);

		ra = op->base(a, 'z', 32);
		rb = op->chk(b, 'z', 32, 32);
		CHECK(ra == a);
		CHECK(rb == b);
		CHECK(memcmp(a, b, sizeof a) == 0);

		cur_set = op;
		CHECK(expect_abort(abort_set));
	}
}


/* ------------------------------------------------------- narrow strings */

struct scopy_case {
	const char *name;
	char *(*volatile chk)(char *, const char *, size_t);
	char *(*volatile base)(char *, const char *);
};

static const struct scopy_case scopy_cases[] = {
	{ "strcpy", __strcpy_chk, strcpy },
	{ "stpcpy", __stpcpy_chk, stpcpy },
};

static const struct scopy_case *cur_scopy;

static void abort_scopy(void)
{
	char dst[8];

	cur_scopy->chk(dst, "0123456789abcdef", sizeof dst);
}

static void test_scopy(void)
{
	size_t i;

	for (i = 0; i < N(scopy_cases); i++) {
		const struct scopy_case *op = &scopy_cases[i];
		char a[32], b[32];
		char *ra, *rb;

		memset(a, 0x5a, sizeof a);
		memset(b, 0x5a, sizeof b);
		ra = op->base(a, "hello");
		rb = op->chk(b, "hello", sizeof b);
		CHECK(ra - a == rb - b);
		CHECK(strcmp(a, b) == 0);

		/* Exact object boundary: "hello" plus terminator is 6. */
		memset(a, 0x5a, sizeof a);
		memset(b, 0x5a, sizeof b);
		ra = op->base(a, "hello");
		rb = op->chk(b, "hello", 6);
		CHECK(ra - a == rb - b);
		CHECK(strcmp(a, b) == 0);

		cur_scopy = op;
		CHECK(expect_abort(abort_scopy));
	}
}

struct sncpy_case {
	const char *name;
	char *(*volatile chk)(char *, const char *, size_t, size_t);
	char *(*volatile base)(char *, const char *, size_t);
};

static const struct sncpy_case sncpy_cases[] = {
	{ "strncpy", __strncpy_chk, strncpy },
	{ "stpncpy", __stpncpy_chk, stpncpy },
};

static const struct sncpy_case *cur_sncpy;

static void abort_sncpy(void)
{
	char dst[8];

	cur_sncpy->chk(dst, "abc", sizeof dst + 1, sizeof dst);
}

static void test_sncpy(void)
{
	size_t i;

	for (i = 0; i < N(sncpy_cases); i++) {
		const struct sncpy_case *op = &sncpy_cases[i];
		char a[32], b[32];
		char *ra, *rb;

		/* Short source: both must zero-fill up to n. */
		memset(a, 0x5a, sizeof a);
		memset(b, 0x5a, sizeof b);
		ra = op->base(a, "hi", 5);
		rb = op->chk(b, "hi", 5, sizeof b);
		CHECK(ra - a == rb - b);
		CHECK(memcmp(a, b, 5) == 0);

		/* Exact object boundary. */
		memset(a, 0x5a, sizeof a);
		memset(b, 0x5a, sizeof b);
		ra = op->base(a, "abcdefg", 8);
		rb = op->chk(b, "abcdefg", 8, 8);
		CHECK(ra - a == rb - b);
		CHECK(memcmp(a, b, 8) == 0);

		cur_sncpy = op;
		CHECK(expect_abort(abort_sncpy));
	}
}

struct cat_case {
	const char *name;
	char *(*volatile chk)(char *, const char *, size_t);
	char *(*volatile base)(char *, const char *);
};

static const struct cat_case cat_cases[] = {
	{ "strcat", __strcat_chk, strcat },
};

static const struct cat_case *cur_cat;

static void abort_cat(void)
{
	char dst[8];

	strcpy(dst, "abcdefg");
	cur_cat->chk(dst, "x", sizeof dst);
}

static void test_cat(void)
{
	size_t i;

	for (i = 0; i < N(cat_cases); i++) {
		const struct cat_case *op = &cat_cases[i];
		char a[32], b[32];
		char *ra, *rb;

		strcpy(a, "ab");
		strcpy(b, "ab");
		ra = op->base(a, "cde");
		rb = op->chk(b, "cde", sizeof b);
		CHECK(ra == a);
		CHECK(rb == b);
		CHECK(strcmp(a, b) == 0);

		/* Exact object boundary: 2 + 3 + 1 == 6. */
		strcpy(a, "ab");
		strcpy(b, "ab");
		ra = op->base(a, "cde");
		rb = op->chk(b, "cde", 6);
		CHECK(ra == a);
		CHECK(rb == b);
		CHECK(strcmp(a, b) == 0);

		cur_cat = op;
		CHECK(expect_abort(abort_cat));
	}
}

struct ncat_case {
	const char *name;
	char *(*volatile chk)(char *, const char *, size_t, size_t);
	char *(*volatile base)(char *, const char *, size_t);
};

static const struct ncat_case ncat_cases[] = {
	{ "strncat", __strncat_chk, strncat },
};

static const struct ncat_case *cur_ncat;

static void abort_ncat(void)
{
	char dst[8];

	strcpy(dst, "abc");
	cur_ncat->chk(dst, "defgh", 5, sizeof dst);
}

static void test_ncat(void)
{
	size_t i;

	for (i = 0; i < N(ncat_cases); i++) {
		const struct ncat_case *op = &ncat_cases[i];
		char a[32], b[32];
		char *ra, *rb;

		strcpy(a, "ab");
		strcpy(b, "ab");
		ra = op->base(a, "cdef", 2);
		rb = op->chk(b, "cdef", 2, sizeof b);
		CHECK(ra == a);
		CHECK(rb == b);
		CHECK(strcmp(a, b) == 0);

		/* Exact boundary: 2 + 3 + 1 == 6. */
		strcpy(a, "ab");
		strcpy(b, "ab");
		ra = op->base(a, "cde", 3);
		rb = op->chk(b, "cde", 3, 6);
		CHECK(ra == a);
		CHECK(rb == b);
		CHECK(strcmp(a, b) == 0);

		/* N >= strlen (src) must not make the check pessimistic. */
		strcpy(a, "ab");
		strcpy(b, "ab");
		ra = op->base(a, "cd", 100);
		rb = op->chk(b, "cd", 100, 5);
		CHECK(ra == a);
		CHECK(rb == b);
		CHECK(strcmp(a, b) == 0);

		cur_ncat = op;
		CHECK(expect_abort(abort_ncat));
	}
}


/* --------------------------------------------------------- wide strings */

struct wmem_case {
	const char *name;
	wchar_t *(*volatile chk)(wchar_t *, const wchar_t *, size_t, size_t);
	wchar_t *(*volatile base)(wchar_t *, const wchar_t *, size_t);
};

static const struct wmem_case wmem_cases[] = {
	{ "wmemcpy", __wmemcpy_chk, wmemcpy },
	{ "wmemmove", __wmemmove_chk, wmemmove },
	{ "wmempcpy", __wmempcpy_chk, wmempcpy },
};

static const struct wmem_case *cur_wmem;

static void abort_wmem(void)
{
	wchar_t dst[8];
	wchar_t src[16];

	wmemset(src, L'x', N(src));
	cur_wmem->chk(dst, src, N(src), N(dst));
}

static void test_wmem(void)
{
	size_t i;

	for (i = 0; i < N(wmem_cases); i++) {
		const struct wmem_case *op = &wmem_cases[i];
		wchar_t src[24], a[32], b[32];
		wchar_t *ra, *rb;

		fill_wide(src, N(src), (unsigned)i);
		wmemset(a, L'Q', N(a));
		wmemset(b, L'Q', N(b));
		ra = op->base(a, src, N(src));
		rb = op->chk(b, src, N(src), N(b));
		CHECK(ra - a == rb - b);
		CHECK(wmemcmp(a, b, N(a)) == 0);

		wmemset(a, L'Q', N(a));
		wmemset(b, L'Q', N(b));
		ra = op->base(a, src, 16);
		rb = op->chk(b, src, 16, 16);
		CHECK(ra - a == rb - b);
		CHECK(wmemcmp(a, b, 16) == 0);

		cur_wmem = op;
		CHECK(expect_abort(abort_wmem));
	}
}

struct wset_case {
	const char *name;
	wchar_t *(*volatile chk)(wchar_t *, wchar_t, size_t, size_t);
	wchar_t *(*volatile base)(wchar_t *, wchar_t, size_t);
};

static const struct wset_case wset_cases[] = {
	{ "wmemset", __wmemset_chk, wmemset },
};

static const struct wset_case *cur_wset;

static void abort_wset(void)
{
	wchar_t dst[8];

	cur_wset->chk(dst, L'x', N(dst) + 1, N(dst));
}

static void test_wset(void)
{
	size_t i;

	for (i = 0; i < N(wset_cases); i++) {
		const struct wset_case *op = &wset_cases[i];
		wchar_t a[32], b[32];
		wchar_t *ra, *rb;

		wmemset(a, 0, N(a));
		wmemset(b, 0, N(b));
		ra = op->base(a, L'q', 16);
		rb = op->chk(b, L'q', 16, N(b));
		CHECK(ra == a);
		CHECK(rb == b);
		CHECK(wmemcmp(a, b, N(a)) == 0);

		ra = op->base(a, L'z', 32);
		rb = op->chk(b, L'z', 32, 32);
		CHECK(ra == a);
		CHECK(rb == b);
		CHECK(wmemcmp(a, b, N(a)) == 0);

		cur_wset = op;
		CHECK(expect_abort(abort_wset));
	}
}

struct wscopy_case {
	const char *name;
	wchar_t *(*volatile chk)(wchar_t *, const wchar_t *, size_t);
	wchar_t *(*volatile base)(wchar_t *, const wchar_t *);
};

static const struct wscopy_case wscopy_cases[] = {
	{ "wcscpy", __wcscpy_chk, wcscpy },
	{ "wcpcpy", __wcpcpy_chk, wcpcpy },
};

static const struct wscopy_case *cur_wscopy;

static void abort_wscopy(void)
{
	wchar_t dst[8];

	cur_wscopy->chk(dst, L"0123456789abcdef", N(dst));
}

static void test_wscopy(void)
{
	size_t i;

	for (i = 0; i < N(wscopy_cases); i++) {
		const struct wscopy_case *op = &wscopy_cases[i];
		wchar_t a[32], b[32];
		wchar_t *ra, *rb;

		wmemset(a, L'Q', N(a));
		wmemset(b, L'Q', N(b));
		ra = op->base(a, L"hello");
		rb = op->chk(b, L"hello", N(b));
		CHECK(ra - a == rb - b);
		CHECK(wcscmp(a, b) == 0);

		/* Exact object boundary: "hello" plus terminator is 6. */
		wmemset(a, L'Q', N(a));
		wmemset(b, L'Q', N(b));
		ra = op->base(a, L"hello");
		rb = op->chk(b, L"hello", 6);
		CHECK(ra - a == rb - b);
		CHECK(wcscmp(a, b) == 0);

		cur_wscopy = op;
		CHECK(expect_abort(abort_wscopy));
	}
}

struct wsncpy_case {
	const char *name;
	wchar_t *(*volatile chk)(wchar_t *, const wchar_t *, size_t, size_t);
	wchar_t *(*volatile base)(wchar_t *, const wchar_t *, size_t);
};

static const struct wsncpy_case wsncpy_cases[] = {
	{ "wcsncpy", __wcsncpy_chk, wcsncpy },
	{ "wcpncpy", __wcpncpy_chk, wcpncpy },
};

static const struct wsncpy_case *cur_wsncpy;

static void abort_wsncpy(void)
{
	wchar_t dst[8];

	cur_wsncpy->chk(dst, L"abc", N(dst) + 1, N(dst));
}

static void test_wsncpy(void)
{
	size_t i;

	for (i = 0; i < N(wsncpy_cases); i++) {
		const struct wsncpy_case *op = &wsncpy_cases[i];
		wchar_t a[32], b[32];
		wchar_t *ra, *rb;

		wmemset(a, L'Q', N(a));
		wmemset(b, L'Q', N(b));
		ra = op->base(a, L"hi", 5);
		rb = op->chk(b, L"hi", 5, N(b));
		CHECK(ra - a == rb - b);
		CHECK(wmemcmp(a, b, 5) == 0);

		wmemset(a, L'Q', N(a));
		wmemset(b, L'Q', N(b));
		ra = op->base(a, L"abcdefg", 8);
		rb = op->chk(b, L"abcdefg", 8, 8);
		CHECK(ra - a == rb - b);
		CHECK(wmemcmp(a, b, 8) == 0);

		cur_wsncpy = op;
		CHECK(expect_abort(abort_wsncpy));
	}
}

struct wcat_case {
	const char *name;
	wchar_t *(*volatile chk)(wchar_t *, const wchar_t *, size_t);
	wchar_t *(*volatile base)(wchar_t *, const wchar_t *);
};

static const struct wcat_case wcat_cases[] = {
	{ "wcscat", __wcscat_chk, wcscat },
};

static const struct wcat_case *cur_wcat;

static void abort_wcat(void)
{
	wchar_t dst[8];

	wcscpy(dst, L"abcdefg");
	cur_wcat->chk(dst, L"x", N(dst));
}

static void test_wcat(void)
{
	size_t i;

	for (i = 0; i < N(wcat_cases); i++) {
		const struct wcat_case *op = &wcat_cases[i];
		wchar_t a[32], b[32];
		wchar_t *ra, *rb;

		wcscpy(a, L"ab");
		wcscpy(b, L"ab");
		ra = op->base(a, L"cde");
		rb = op->chk(b, L"cde", N(b));
		CHECK(ra == a);
		CHECK(rb == b);
		CHECK(wcscmp(a, b) == 0);

		wcscpy(a, L"ab");
		wcscpy(b, L"ab");
		ra = op->base(a, L"cde");
		rb = op->chk(b, L"cde", 6);
		CHECK(ra == a);
		CHECK(rb == b);
		CHECK(wcscmp(a, b) == 0);

		cur_wcat = op;
		CHECK(expect_abort(abort_wcat));
	}
}

struct wncat_case {
	const char *name;
	wchar_t *(*volatile chk)(wchar_t *, const wchar_t *, size_t, size_t);
	wchar_t *(*volatile base)(wchar_t *, const wchar_t *, size_t);
};

static const struct wncat_case wncat_cases[] = {
	{ "wcsncat", __wcsncat_chk, wcsncat },
};

static const struct wncat_case *cur_wncat;

static void abort_wncat(void)
{
	wchar_t dst[8];

	wcscpy(dst, L"abc");
	cur_wncat->chk(dst, L"defgh", 5, N(dst));
}

static void test_wncat(void)
{
	size_t i;

	for (i = 0; i < N(wncat_cases); i++) {
		const struct wncat_case *op = &wncat_cases[i];
		wchar_t a[32], b[32];
		wchar_t *ra, *rb;

		wcscpy(a, L"ab");
		wcscpy(b, L"ab");
		ra = op->base(a, L"cdef", 2);
		rb = op->chk(b, L"cdef", 2, N(b));
		CHECK(ra == a);
		CHECK(rb == b);
		CHECK(wcscmp(a, b) == 0);

		wcscpy(a, L"ab");
		wcscpy(b, L"ab");
		ra = op->base(a, L"cde", 3);
		rb = op->chk(b, L"cde", 3, 6);
		CHECK(ra == a);
		CHECK(rb == b);
		CHECK(wcscmp(a, b) == 0);

		cur_wncat = op;
		CHECK(expect_abort(abort_wncat));
	}
}


/* ----------------------------------------------------- formatted output */

static int (*volatile p_printf)(const char *, ...) = printf;
static int (*volatile p_printf_chk)(int, const char *, ...) = __printf_chk;
static int (*volatile p_vprintf)(const char *, va_list) = vprintf;
static int (*volatile p_vprintf_chk)(int, const char *, va_list) =
	__vprintf_chk;
static int (*volatile p_fprintf)(FILE *, const char *, ...) = fprintf;
static int (*volatile p_fprintf_chk)(FILE *, int, const char *, ...) =
	__fprintf_chk;
static int (*volatile p_vfprintf)(FILE *, const char *, va_list) = vfprintf;
static int (*volatile p_vfprintf_chk)(FILE *, int, const char *, va_list) =
	__vfprintf_chk;
static int (*volatile p_dprintf)(int, const char *, ...) = dprintf;
static int (*volatile p_dprintf_chk)(int, int, const char *, ...) =
	__dprintf_chk;
static int (*volatile p_vdprintf)(int, const char *, va_list) = vdprintf;
static int (*volatile p_vdprintf_chk)(int, int, const char *, va_list) =
	__vdprintf_chk;
static int (*volatile p_sprintf)(char *, const char *, ...) = sprintf;
static int (*volatile p_sprintf_chk)(char *, int, size_t, const char *, ...) =
	__sprintf_chk;
static int (*volatile p_vsprintf)(char *, const char *, va_list) = vsprintf;
static int (*volatile p_vsprintf_chk)(char *, int, size_t, const char *,
				     va_list) = __vsprintf_chk;
static int (*volatile p_snprintf)(char *, size_t, const char *, ...) =
	snprintf;
static int (*volatile p_snprintf_chk)(char *, size_t, int, size_t,
				     const char *, ...) = __snprintf_chk;
static int (*volatile p_vsnprintf)(char *, size_t, const char *, va_list) =
	vsnprintf;
static int (*volatile p_vsnprintf_chk)(char *, size_t, int, size_t,
				      const char *, va_list) =
	__vsnprintf_chk;
static int (*volatile p_asprintf)(char **, const char *, ...) = asprintf;
static int (*volatile p_asprintf_chk)(char **, int, const char *, ...) =
	__asprintf_chk;
static int (*volatile p_vasprintf)(char **, const char *, va_list) =
	vasprintf;
static int (*volatile p_vasprintf_chk)(char **, int, const char *, va_list) =
	__vasprintf_chk;
static int (*volatile p_swprintf)(wchar_t *, size_t, const wchar_t *, ...) =
	swprintf;
static int (*volatile p_swprintf_chk)(wchar_t *, size_t, int, size_t,
				     const wchar_t *, ...) = __swprintf_chk;
static int (*volatile p_vswprintf)(wchar_t *, size_t, const wchar_t *,
				  va_list) = vswprintf;
static int (*volatile p_vswprintf_chk)(wchar_t *, size_t, int, size_t,
				      const wchar_t *, va_list) =
	__vswprintf_chk;
static int (*volatile p_wprintf)(const wchar_t *, ...) = wprintf;
static int (*volatile p_wprintf_chk)(int, const wchar_t *, ...) =
	__wprintf_chk;
static int (*volatile p_vwprintf)(const wchar_t *, va_list) = vwprintf;
static int (*volatile p_vwprintf_chk)(int, const wchar_t *, va_list) =
	__vwprintf_chk;
static int (*volatile p_fwprintf)(FILE *, const wchar_t *, ...) = fwprintf;
static int (*volatile p_fwprintf_chk)(FILE *, int, const wchar_t *, ...) =
	__fwprintf_chk;
static int (*volatile p_vfwprintf)(FILE *, const wchar_t *, va_list) =
	vfwprintf;
static int (*volatile p_vfwprintf_chk)(FILE *, int, const wchar_t *,
				      va_list) = __vfwprintf_chk;

/* Capture what FN writes to stdout (byte-oriented output). */
static int capture_stdout(int (*fn)(void), char *out, size_t outlen)
{
	FILE *tmp = tmpfile();
	int saved, ret;
	size_t n;

	if (!tmp)
		return -1;
	fflush(stdout);
	saved = dup(STDOUT_FILENO);
	if (saved < 0) {
		fclose(tmp);
		return -1;
	}
	if (dup2(fileno(tmp), STDOUT_FILENO) < 0) {
		close(saved);
		fclose(tmp);
		return -1;
	}
	ret = fn();
	fflush(stdout);
	dup2(saved, STDOUT_FILENO);
	close(saved);
	rewind(tmp);
	n = fread(out, 1, outlen - 1, tmp);
	out[n] = '\0';
	fclose(tmp);
	return ret;
}

/* Compare the first bytes of two temporary streams. */
static void check_streams(FILE *a, FILE *b, const char *what)
{
	char ba[256], bb[256];
	size_t na, nb;

	(void)what;
	fflush(a);
	fflush(b);
	rewind(a);
	rewind(b);
	na = fread(ba, 1, sizeof ba - 1, a);
	ba[na] = '\0';
	nb = fread(bb, 1, sizeof bb - 1, b);
	bb[nb] = '\0';
	CHECK(na == nb);
	CHECK(strcmp(ba, bb) == 0);
}

static int call_printf(void)
{
	return p_printf("%s-%d", "abc", 7);
}

static int call_printf_chk(void)
{
	return p_printf_chk(1, "%s-%d", "abc", 7);
}

static int call_vprintf(const char *fmt, ...)
{
	va_list ap;
	int r;

	va_start(ap, fmt);
	r = p_vprintf(fmt, ap);
	va_end(ap);
	return r;
}

static int call_vprintf_chk(const char *fmt, ...)
{
	va_list ap;
	int r;

	va_start(ap, fmt);
	r = p_vprintf_chk(1, fmt, ap);
	va_end(ap);
	return r;
}

static int call_vprintf_base(void)
{
	return call_vprintf("%s-%d", "abc", 7);
}

static int call_vprintf_chk_wrap(void)
{
	return call_vprintf_chk("%s-%d", "abc", 7);
}

static int call_fprintf(FILE *f)
{
	return p_fprintf(f, "%s-%d", "abc", 7);
}

static int call_fprintf_chk(FILE *f)
{
	return p_fprintf_chk(f, 1, "%s-%d", "abc", 7);
}

static int call_vfprintf(FILE *f, const char *fmt, ...)
{
	va_list ap;
	int r;

	va_start(ap, fmt);
	r = p_vfprintf(f, fmt, ap);
	va_end(ap);
	return r;
}

static int call_vfprintf_chk(FILE *f, const char *fmt, ...)
{
	va_list ap;
	int r;

	va_start(ap, fmt);
	r = p_vfprintf_chk(f, 1, fmt, ap);
	va_end(ap);
	return r;
}

static int call_dprintf(int fd)
{
	return p_dprintf(fd, "%s-%d", "abc", 7);
}

static int call_dprintf_chk(int fd)
{
	return p_dprintf_chk(fd, 1, "%s-%d", "abc", 7);
}

static int call_vdprintf(int fd, const char *fmt, ...)
{
	va_list ap;
	int r;

	va_start(ap, fmt);
	r = p_vdprintf(fd, fmt, ap);
	va_end(ap);
	return r;
}

static int call_vdprintf_chk(int fd, const char *fmt, ...)
{
	va_list ap;
	int r;

	va_start(ap, fmt);
	r = p_vdprintf_chk(fd, 1, fmt, ap);
	va_end(ap);
	return r;
}

static int call_vsprintf(char *s, const char *fmt, ...)
{
	va_list ap;
	int r;

	va_start(ap, fmt);
	r = p_vsprintf(s, fmt, ap);
	va_end(ap);
	return r;
}

static int call_vsprintf_chk(char *s, size_t slen, const char *fmt, ...)
{
	va_list ap;
	int r;

	va_start(ap, fmt);
	r = p_vsprintf_chk(s, 1, slen, fmt, ap);
	va_end(ap);
	return r;
}

static int call_vsnprintf(char *s, size_t n, const char *fmt, ...)
{
	va_list ap;
	int r;

	va_start(ap, fmt);
	r = p_vsnprintf(s, n, fmt, ap);
	va_end(ap);
	return r;
}

static int call_vsnprintf_chk(char *s, size_t n, size_t slen,
			      const char *fmt, ...)
{
	va_list ap;
	int r;

	va_start(ap, fmt);
	r = p_vsnprintf_chk(s, n, 1, slen, fmt, ap);
	va_end(ap);
	return r;
}

static int call_vasprintf(char **sp, const char *fmt, ...)
{
	va_list ap;
	int r;

	va_start(ap, fmt);
	r = p_vasprintf(sp, fmt, ap);
	va_end(ap);
	return r;
}

static int call_vasprintf_chk(char **sp, const char *fmt, ...)
{
	va_list ap;
	int r;

	va_start(ap, fmt);
	r = p_vasprintf_chk(sp, 1, fmt, ap);
	va_end(ap);
	return r;
}

static int call_vswprintf(wchar_t *s, size_t n, const wchar_t *fmt, ...)
{
	va_list ap;
	int r;

	va_start(ap, fmt);
	r = p_vswprintf(s, n, fmt, ap);
	va_end(ap);
	return r;
}

static int call_vswprintf_chk(wchar_t *s, size_t n, size_t slen,
			      const wchar_t *fmt, ...)
{
	va_list ap;
	int r;

	va_start(ap, fmt);
	r = p_vswprintf_chk(s, n, 1, slen, fmt, ap);
	va_end(ap);
	return r;
}

static int call_vfwprintf(FILE *f, const wchar_t *fmt, ...)
{
	va_list ap;
	int r;

	va_start(ap, fmt);
	r = p_vfwprintf(f, fmt, ap);
	va_end(ap);
	return r;
}

static int call_vfwprintf_chk(FILE *f, const wchar_t *fmt, ...)
{
	va_list ap;
	int r;

	va_start(ap, fmt);
	r = p_vfwprintf_chk(f, 1, fmt, ap);
	va_end(ap);
	return r;
}

static int call_vwprintf(const wchar_t *fmt, ...)
{
	va_list ap;
	int r;

	va_start(ap, fmt);
	r = p_vwprintf(fmt, ap);
	va_end(ap);
	return r;
}

static int call_vwprintf_chk(const wchar_t *fmt, ...)
{
	va_list ap;
	int r;

	va_start(ap, fmt);
	r = p_vwprintf_chk(1, fmt, ap);
	va_end(ap);
	return r;
}

/* stdout is byte-oriented in this process, so wide stdout calls run in a
 * child with a freshly opened stream.  The return value is the check. */
static int run_child_stdout(int (*fn)(void))
{
	pid_t pid = fork();
	int status = 0;

	if (pid == 0) {
		if (!freopen("/dev/null", "w", stdout))
			_exit(2);
		exit(fn());
	}
	if (pid < 0 || waitpid(pid, &status, 0) < 0)
		return -1;
	return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static int child_wprintf(void)
{
	return p_wprintf(L"%ls-%d", L"abc", 7) == 5 ? 0 : 1;
}

static int child_wprintf_chk(void)
{
	return p_wprintf_chk(1, L"%ls-%d", L"abc", 7) == 5 ? 0 : 1;
}

static int child_vwprintf(void)
{
	return call_vwprintf(L"%ls-%d", L"abc", 7) == 5 ? 0 : 1;
}

static int child_vwprintf_chk(void)
{
	return call_vwprintf_chk(L"%ls-%d", L"abc", 7) == 5 ? 0 : 1;
}

static void test_printf(void)
{
	char oa[64], ob[64];
	int ra, rb;

	ra = capture_stdout(call_printf, oa, sizeof oa);
	rb = capture_stdout(call_printf_chk, ob, sizeof ob);
	CHECK(ra == rb);
	CHECK(strcmp(oa, ob) == 0);

	ra = capture_stdout(call_vprintf_base, oa, sizeof oa);
	rb = capture_stdout(call_vprintf_chk_wrap, ob, sizeof ob);
	CHECK(ra == rb);
	CHECK(strcmp(oa, ob) == 0);
}

static void test_fprintf(void)
{
	FILE *a = tmpfile(), *b = tmpfile();
	int ra, rb;

	CHECK(a && b);
	if (a && b) {
		ra = call_fprintf(a);
		rb = call_fprintf_chk(b);
		CHECK(ra == rb);
		check_streams(a, b, "fprintf");

		ra = call_vfprintf(a, "%s-%d", "xyz", 9);
		rb = call_vfprintf_chk(b, "%s-%d", "xyz", 9);
		CHECK(ra == rb);
		check_streams(a, b, "vfprintf");
	}
	if (a)
		fclose(a);
	if (b)
		fclose(b);
}

static void test_dprintf(void)
{
	FILE *a = tmpfile(), *b = tmpfile();
	int ra, rb;

	CHECK(a && b);
	if (a && b) {
		ra = call_dprintf(fileno(a));
		rb = call_dprintf_chk(fileno(b));
		CHECK(ra == rb);
		check_streams(a, b, "dprintf");

		ra = call_vdprintf(fileno(a), "%s-%d", "xyz", 9);
		rb = call_vdprintf_chk(fileno(b), "%s-%d", "xyz", 9);
		CHECK(ra == rb);
		check_streams(a, b, "vdprintf");
	}
	if (a)
		fclose(a);
	if (b)
		fclose(b);
}

static void abort_sprintf(void)
{
	char dst[8];

	p_sprintf_chk(dst, 1, sizeof dst, "%s", "0123456789");
}

static void abort_vsprintf(void)
{
	char dst[8];

	call_vsprintf_chk(dst, sizeof dst, "%s", "0123456789");
}

static void test_sprintf(void)
{
	char a[64], b[64];
	int ra, rb;

	ra = p_sprintf(a, "%s-%d", "abc", 7);
	rb = p_sprintf_chk(b, 1, sizeof b, "%s-%d", "abc", 7);
	CHECK(ra == rb);
	CHECK(strcmp(a, b) == 0);

	ra = call_vsprintf(a, "%s-%d", "abc", 7);
	rb = call_vsprintf_chk(b, sizeof b, "%s-%d", "abc", 7);
	CHECK(ra == rb);
	CHECK(strcmp(a, b) == 0);

	CHECK(expect_abort(abort_sprintf));
	CHECK(expect_abort(abort_vsprintf));
}

static void abort_snprintf(void)
{
	char dst[8];

	p_snprintf_chk(dst, sizeof dst + 1, 1, sizeof dst, "%s", "x");
}

static void abort_vsnprintf(void)
{
	char dst[8];

	call_vsnprintf_chk(dst, sizeof dst + 1, sizeof dst, "%s", "x");
}

static void test_snprintf(void)
{
	char a[64], b[64];
	int ra, rb;

	ra = p_snprintf(a, sizeof a, "%s-%d", "abc", 7);
	rb = p_snprintf_chk(b, sizeof b, 1, sizeof b, "%s-%d", "abc", 7);
	CHECK(ra == rb);
	CHECK(strcmp(a, b) == 0);

	/* Truncating case: both return the wanted length. */
	ra = p_snprintf(a, 5, "%s-%d", "abc", 7);
	rb = p_snprintf_chk(b, 5, 1, sizeof b, "%s-%d", "abc", 7);
	CHECK(ra == rb);
	CHECK(strcmp(a, b) == 0);

	ra = call_vsnprintf(a, sizeof a, "%s-%d", "abc", 7);
	rb = call_vsnprintf_chk(b, sizeof b, sizeof b, "%s-%d", "abc", 7);
	CHECK(ra == rb);
	CHECK(strcmp(a, b) == 0);

	CHECK(expect_abort(abort_snprintf));
	CHECK(expect_abort(abort_vsnprintf));
}

static void test_asprintf(void)
{
	char *a = NULL, *b = NULL;
	int ra, rb;

	ra = p_asprintf(&a, "%s-%d", "abc", 7);
	rb = p_asprintf_chk(&b, 1, "%s-%d", "abc", 7);
	CHECK(ra == rb);
	CHECK(a && b && strcmp(a, b) == 0);
	free(a);
	free(b);

	a = b = NULL;
	ra = call_vasprintf(&a, "%s-%d", "xyz", 9);
	rb = call_vasprintf_chk(&b, "%s-%d", "xyz", 9);
	CHECK(ra == rb);
	CHECK(a && b && strcmp(a, b) == 0);
	free(a);
	free(b);
}

static void abort_swprintf(void)
{
	wchar_t dst[8];

	p_swprintf_chk(dst, N(dst) + 1, 1, N(dst), L"%ls", L"x");
}

static void abort_vswprintf(void)
{
	wchar_t dst[8];

	call_vswprintf_chk(dst, N(dst) + 1, N(dst), L"%ls", L"x");
}

static void test_swprintf(void)
{
	wchar_t a[32], b[32];
	int ra, rb;

	wmemset(a, L'Q', N(a));
	wmemset(b, L'Q', N(b));
	ra = p_swprintf(a, N(a), L"%ls-%d", L"abc", 7);
	rb = p_swprintf_chk(b, N(b), 1, N(b), L"%ls-%d", L"abc", 7);
	CHECK(ra == rb);
	CHECK(wmemcmp(a, b, N(a)) == 0);

	/* Truncation: both report -1 and leave identical buffers. */
	wmemset(a, L'Q', N(a));
	wmemset(b, L'Q', N(b));
	ra = p_swprintf(a, 8, L"%ls-%d", L"abcdef", 7);
	rb = p_swprintf_chk(b, 8, 1, N(b), L"%ls-%d", L"abcdef", 7);
	CHECK(ra == rb);
	CHECK(wmemcmp(a, b, 8) == 0);

	wmemset(a, L'Q', N(a));
	wmemset(b, L'Q', N(b));
	ra = call_vswprintf(a, N(a), L"%ls-%d", L"abc", 7);
	rb = call_vswprintf_chk(b, N(b), N(b), L"%ls-%d", L"abc", 7);
	CHECK(ra == rb);
	CHECK(wmemcmp(a, b, N(a)) == 0);

	CHECK(expect_abort(abort_swprintf));
	CHECK(expect_abort(abort_vswprintf));
}

static void test_fwprintf(void)
{
	wchar_t *wa = NULL, *wb = NULL;
	size_t la = 0, lb = 0;
	FILE *fa = open_wmemstream(&wa, &la);
	FILE *fb = open_wmemstream(&wb, &lb);
	int ra, rb;

	CHECK(fa && fb);
	if (fa && fb) {
		ra = p_fwprintf(fa, L"%ls-%d", L"abc", 7);
		rb = p_fwprintf_chk(fb, 1, L"%ls-%d", L"abc", 7);
		CHECK(ra == rb);
		fclose(fa);
		fclose(fb);
		fa = fb = NULL;
		CHECK(la == lb);
		CHECK(la == 0 || wmemcmp(wa, wb, la) == 0);

		fa = open_wmemstream(&wa, &la);
		fb = open_wmemstream(&wb, &lb);
		CHECK(fa && fb);
		if (fa && fb) {
			ra = call_vfwprintf(fa, L"%ls-%d", L"xyz", 9);
			rb = call_vfwprintf_chk(fb, L"%ls-%d", L"xyz", 9);
			CHECK(ra == rb);
			fclose(fa);
			fclose(fb);
			fa = fb = NULL;
			CHECK(la == lb);
			CHECK(la == 0 || wmemcmp(wa, wb, la) == 0);
		}
	}
	if (fa)
		fclose(fa);
	if (fb)
		fclose(fb);
	free(wa);
	free(wb);
}

static void test_wprintf(void)
{
	CHECK(run_child_stdout(child_wprintf) == 0);
	CHECK(run_child_stdout(child_wprintf_chk) == 0);
	CHECK(run_child_stdout(child_vwprintf) == 0);
	CHECK(run_child_stdout(child_vwprintf_chk) == 0);
}


/* ------------------------------------------------------------ stream IO */

static FILE *text_file(const char *text)
{
	FILE *f = tmpfile();

	if (!f)
		return NULL;
	if (fputs(text, f) == EOF) {
		fclose(f);
		return NULL;
	}
	rewind(f);
	return f;
}

static void abort_fgets(void)
{
	FILE *f = text_file("0123456789abcdef");
	char buf[8];

	if (!f)
		_exit(2);
	(void)p_fgets_chk(buf, sizeof buf, 64, f);
	_exit(0);
}

static void abort_fgets_unlocked(void)
{
	FILE *f = text_file("0123456789abcdef");
	char buf[8];

	if (!f)
		_exit(2);
	(void)p_fgets_unlocked_chk(buf, sizeof buf, 64, f);
	_exit(0);
}

static void test_fgets(void)
{
	char a[16], b[16];
	FILE *fa, *fb;

	/* Ordinary n <= object size call. */
	fa = text_file("hello\nworld\n");
	fb = text_file("hello\nworld\n");
	CHECK(fa && fb);
	if (fa && fb) {
		CHECK(fgets(a, sizeof a, fa) != NULL);
		CHECK(p_fgets_chk(b, sizeof b, sizeof b, fb) != NULL);
		CHECK(strcmp(a, b) == 0);
		CHECK(p_fgets_chk(b, sizeof b, 4, fb) != NULL);
		CHECK(strcmp(b, "wor") == 0);
	}
	if (fa)
		fclose(fa);
	if (fb)
		fclose(fb);

	/* n > object size but a short line: no abort, line is complete. */
	fa = text_file("hi\n");
	CHECK(fa != NULL);
	if (fa) {
		CHECK(p_fgets_chk(a, 8, 64, fa) == a);
		CHECK(strcmp(a, "hi\n") == 0);
		fclose(fa);
	}

	/* Newline exactly at the object boundary is a complete line. */
	fa = text_file("ab\n");
	fb = text_file("ab\n");
	CHECK(fa && fb);
	if (fa && fb) {
		CHECK(fgets(a, 4, fa) != NULL);
		CHECK(p_fgets_chk(b, 4, 64, fb) != NULL);
		CHECK(strcmp(a, b) == 0);
	}
	if (fa)
		fclose(fa);
	if (fb)
		fclose(fb);

	/* A short read at EOF that fills the object is accepted: glibc
	 * aborts only when the read filled the object (count >= size), not
	 * when it stopped one byte earlier at EOF. */
	fa = text_file("abc");
	fb = text_file("abc");
	CHECK(fa && fb);
	if (fa && fb) {
		CHECK(fgets(a, 4, fa) != NULL);
		CHECK(p_fgets_chk(b, 4, 64, fb) == b);
		CHECK(strcmp(a, b) == 0);
	}
	if (fa)
		fclose(fa);
	if (fb)
		fclose(fb);

	/* The unlocked entry point accepts the same ordinary calls. */
	fa = text_file("hello\nworld\n");
	CHECK(fa != NULL);
	if (fa) {
		CHECK(p_fgets_unlocked_chk(a, sizeof a, sizeof a, fa) == a);
		CHECK(strcmp(a, "hello\n") == 0);
		CHECK(p_fgets_unlocked_chk(a, sizeof a, 4, fa) == a);
		CHECK(strcmp(a, "wor") == 0);
		CHECK(p_fgets_unlocked_chk(a, sizeof a, 0, fa) == NULL);
		fclose(fa);
	}

	/* n > object size, unlocked, short line: no abort. */
	fa = text_file("hi\n");
	CHECK(fa != NULL);
	if (fa) {
		CHECK(p_fgets_unlocked_chk(a, 8, 64, fa) == a);
		CHECK(strcmp(a, "hi\n") == 0);
		fclose(fa);
	}

	/* n <= 0 and a NULL stream are rejected without reading. */
	fa = text_file("x");
	CHECK(fa != NULL);
	if (fa) {
		CHECK(p_fgets_chk(a, sizeof a, 0, fa) == NULL);
		CHECK(p_fgets_chk(a, sizeof a, sizeof a, NULL) == NULL);
		fclose(fa);
	}

	/* A read that fills the object with input pending must abort. */
	CHECK(expect_abort(abort_fgets));
	CHECK(expect_abort(abort_fgets_unlocked));
}

static FILE *abort_read_file;

static void abort_fread(void)
{
	char buf[16];

	if (!abort_read_file)
		_exit(2);
	(void)p_fread_chk(buf, sizeof buf, 4, 5, abort_read_file);
	_exit(0);
}

static void abort_fread_unlocked(void)
{
	char buf[16];

	if (!abort_read_file)
		_exit(2);
	(void)p_fread_unlocked_chk(buf, sizeof buf, 4, 5, abort_read_file);
	_exit(0);
}

static void test_fread(void)
{
	char a[32], b[32];
	FILE *fa, *fb;
	size_t ra, rb;

	fa = text_file("0123456789abcdefghij");
	fb = text_file("0123456789abcdefghij");
	CHECK(fa && fb);
	if (fa && fb) {
		ra = fread(a, 1, 10, fa);
		rb = p_fread_chk(b, sizeof b, 1, 10, fb);
		CHECK(ra == rb);
		CHECK(memcmp(a, b, ra) == 0);
	}
	if (fa)
		fclose(fa);
	if (fb)
		fclose(fb);

	fa = text_file("0123456789abcdefghij");
	fb = text_file("0123456789abcdefghij");
	CHECK(fa && fb);
	if (fa && fb) {
		ra = fread_unlocked(a, 1, 10, fa);
		rb = p_fread_unlocked_chk(b, sizeof b, 1, 10, fb);
		CHECK(ra == rb);
		CHECK(memcmp(a, b, ra) == 0);
	}
	if (fa)
		fclose(fa);
	if (fb)
		fclose(fb);

	/* size == 0 can never overflow. */
	abort_read_file = text_file("x");
	CHECK(abort_read_file != NULL);
	if (abort_read_file) {
		CHECK(p_fread_chk(a, 0, 0, 100, abort_read_file) == 0);
		fclose(abort_read_file);
	}

	abort_read_file = text_file("0123456789abcdefghij");
	CHECK(abort_read_file != NULL);
	if (abort_read_file) {
		CHECK(expect_abort(abort_fread));
		CHECK(expect_abort(abort_fread_unlocked));
		fclose(abort_read_file);
		abort_read_file = NULL;
	}
}

int main(void)
{
	test_mem();
	test_set();
	test_scopy();
	test_sncpy();
	test_cat();
	test_ncat();
	test_wmem();
	test_wset();
	test_wscopy();
	test_wsncpy();
	test_wcat();
	test_wncat();
	test_printf();
	test_fprintf();
	test_dprintf();
	test_sprintf();
	test_snprintf();
	test_asprintf();
	test_swprintf();
	test_fwprintf();
	test_wprintf();
	test_fgets();
	test_fread();

	if (failures) {
		printf("%d fortify check(s) failed\n", failures);
		return 1;
	}
	puts("fortify OK");
	return 0;
}
