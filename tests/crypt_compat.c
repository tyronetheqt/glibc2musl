/*
 * libcrypt.so.1 companion shim test.
 *
 * The test dlopen()s libcrypt.so.1 (the shim under test, or a real libcrypt
 * if one is installed) so that it can run as a glibc-linked shim test
 * without adding a link-time -lcrypt dependency.  It then checks that the
 * classic crypt(3) entry points behave consistently and that the extended
 * libxcrypt API is forwarded when the loaded library provides it.
 *
 * <crypt.h> is deliberately not included: the glibc test fixture does not
 * ship one, and the only type the ABI needs is struct crypt_data.  Its
 * layout below is libxcrypt's public (x86-64) definition; a library with a
 * smaller private struct, like musl's, is still safe to pass it to.
 *
 * It prints SKIP and succeeds when no libcrypt can be loaded or when there
 * is no real host implementation behind it, so it is useful on hosts that
 * do not ship one.  Mismatches are printed as FAIL lines and make the test
 * exit nonzero.
 *
 * Copyright (c) 2026 glibc2musl contributors
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CRYPT_OUTPUT_SIZE 384

struct crypt_data {
	char output[CRYPT_OUTPUT_SIZE];
	char setting[CRYPT_OUTPUT_SIZE];
	char input[512];
	char reserved[767];
	char initialized;
	char internal[30720];
};

_Static_assert(sizeof(struct crypt_data) == 32768,
	       "struct crypt_data must match the libxcrypt ABI");

static int failures;

#define CHECK(cond) do {						\
	if (!(cond)) {							\
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);	\
		failures++;						\
	}								\
} while (0)

typedef char *(*crypt_fn)(const char *, const char *);
typedef char *(*crypt_r_fn)(const char *, const char *, struct crypt_data *);
typedef char *(*crypt_rn_fn)(const char *, const char *, void *, int);
typedef char *(*crypt_ra_fn)(const char *, const char *, void **, int *);
typedef char *(*crypt_gensalt_fn)(const char *, unsigned long,
				 const char *, int);
typedef int (*crypt_checksalt_fn)(const char *);
typedef const char *(*crypt_preferred_fn)(void);
typedef void (*encrypt_fn)(char *, int);
typedef void (*setkey_fn)(const char *);

#define LOAD(handle, name, fn) do {					\
	void *sym_ = dlsym((handle), (name));				\
	if (sym_)							\
		(fn) = (__typeof__(fn))sym_;				\
} while (0)

int main(void)
{
	void *h;
	crypt_fn crypt_p = NULL;
	crypt_r_fn crypt_r_p = NULL;
	crypt_rn_fn crypt_rn_p = NULL;
	crypt_ra_fn crypt_ra_p = NULL;
	crypt_gensalt_fn crypt_gensalt_p = NULL;
	crypt_checksalt_fn crypt_checksalt_p = NULL;
	crypt_preferred_fn crypt_preferred_p = NULL;
	encrypt_fn encrypt_p = NULL;
	setkey_fn setkey_p = NULL;
	char first[CRYPT_OUTPUT_SIZE];
	char *p, *q;
	struct crypt_data data;

	h = dlopen("libcrypt.so.1", RTLD_NOW | RTLD_LOCAL);
	if (!h) {
		printf("SKIP: libcrypt.so.1 is not loadable: %s\n", dlerror());
		return 0;
	}
	LOAD(h, "crypt", crypt_p);
	LOAD(h, "crypt_r", crypt_r_p);
	LOAD(h, "crypt_rn", crypt_rn_p);
	LOAD(h, "crypt_ra", crypt_ra_p);
	LOAD(h, "crypt_gensalt", crypt_gensalt_p);
	LOAD(h, "crypt_checksalt", crypt_checksalt_p);
	LOAD(h, "crypt_preferred_method", crypt_preferred_p);
	LOAD(h, "encrypt", encrypt_p);
	LOAD(h, "setkey", setkey_p);

	if (!crypt_p) {
		printf("SKIP: libcrypt.so.1 has no crypt()\n");
		return 0;
	}

	p = crypt_p("password", "$1$........");
	if (!p) {
		printf("SKIP: no host crypt implementation (crypt returned NULL)\n");
		return 0;
	}
	CHECK(strncmp(p, "$1$", 3) == 0);
	snprintf(first, sizeof first, "%s", p);

	/* Same salt must hash the same, a different salt must not. */
	p = crypt_p("password", "$1$........");
	CHECK(p != NULL);
	if (p)
		CHECK(strcmp(p, first) == 0);
	q = crypt_p("password", "$1$zzzzzzzz");
	CHECK(q != NULL);
	if (q)
		CHECK(strcmp(q, first) != 0);
	p = crypt_p("different", "$1$........");
	CHECK(p != NULL);
	if (p)
		CHECK(strcmp(p, first) != 0);

	/* crypt_r into a zeroed struct must agree with crypt. */
	memset(&data, 0, sizeof data);
	if (crypt_r_p) {
		p = crypt_r_p("password", "$1$........", &data);
		CHECK(p != NULL);
		if (p) {
			CHECK(strcmp(p, first) == 0);
			CHECK(p == data.output);
		}
	} else {
		printf("FAIL: crypt_r is not exported\n");
		failures++;
	}

	/* crypt_rn/crypt_ra are the thread-safe extended variants. */
	if (crypt_rn_p) {
		char buf[sizeof(struct crypt_data)];

		memset(buf, 0, sizeof buf);
		p = crypt_rn_p("password", "$1$........", buf, (int)sizeof buf);
		CHECK(p != NULL);
		if (p)
			CHECK(strcmp(p, first) == 0);
	}
	if (crypt_ra_p) {
		void *ra_data = NULL;
		int ra_size = 0;

		p = crypt_ra_p("password", "$1$........", &ra_data, &ra_size);
		CHECK(p != NULL);
		if (p)
			CHECK(strcmp(p, first) == 0);
		free(ra_data);
	}

	/* An unsupported setting must fail without crashing. */
	p = crypt_p("password", "$9$nosuchmethod$");
	CHECK(p == NULL || p[0] == '*');

	/*
	 * The DES entry points either work or fail cleanly; never crash.
	 * setkey() consumes a 64-byte key array and encrypt() a 64-byte
	 * block, so both buffers are exactly that size.
	 */
	if (setkey_p && encrypt_p) {
		char block[64];
		char key[64];

		memset(block, 0, sizeof block);
		memcpy(block, "01234567", 8);
		memset(key, 0, sizeof key);
		memcpy(key, "0123456789abcdef", 16);
		errno = 0;
		setkey_p(key);
		encrypt_p(block, 0);
		/*
		 * When an implementation is forwarded to, the block must be
		 * transformed; a shim that silently resolved its own symbol
		 * would leave errno at ENOSYS.
		 */
		if (errno != ENOSYS)
			CHECK(memcmp(block, "01234567", 8) != 0);
	}

	if (crypt_gensalt_p) {
		p = crypt_gensalt_p("$1$", 0, NULL, 0);
		CHECK(p == NULL || strncmp(p, "$1$", 3) == 0);
	}
	if (crypt_checksalt_p)
		CHECK(crypt_checksalt_p("$1$........") >= 0);
	if (crypt_preferred_p) {
		const char *method = crypt_preferred_p();

		CHECK(method == NULL || method[0] == '$');
	}

	if (failures)
		printf("crypt_compat: %d failure(s)\n", failures);
	else
		printf("crypt_compat OK\n");
	return failures ? 1 : 0;
}
