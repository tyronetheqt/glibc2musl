/*
 * glibc-linked checks for src/lib/dns_nss.c.
 *
 * The NSS dns backend entry points are GLIBC_PRIVATE in glibc's libc, so the
 * prototypes are declared here (matching nss/nss.h).  The test is built and
 * run against the glibc fixture like the other shim tests; under the shim the
 * same names come from libglibc2musl.so.
 *
 * No test performs a DNS query: "localhost" comes from /etc/hosts and
 * "nonexistent.invalid" is a reserved, never-resolvable name.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <errno.h>
#include <netdb.h>
#include <nss.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

extern enum nss_status _nss_dns_getcanonname_r(const char *, char *, size_t,
					       char **, int *, int *);
extern enum nss_status _nss_dns_getnetbyname_r(const char *, struct netent *,
					       char *, size_t, int *);
extern enum nss_status _nss_dns_getnetbyaddr_r(uint32_t, int,
					       struct netent *, char *,
					       size_t, int *);

static int failures;

static void
fail(const char *what, const char *detail)
{
	printf("FAIL %s: %s\n", what, detail);
	failures++;
}

static void
check_int(const char *what, long long got, long long want)
{
	if (got != want) {
		printf("FAIL %s: got %lld, want %lld\n", what, got, want);
		failures++;
	}
}

static void
check_status(const char *what, enum nss_status got, enum nss_status want)
{
	if (got != want) {
		printf("FAIL %s: got %d, want %d\n", what, (int)got,
		       (int)want);
		failures++;
	}
}

static void
check_canary(const char *what, const unsigned char *canary, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		if (canary[i] != 0xa5) {
			printf("FAIL %s: canary byte %zu changed to 0x%02x\n",
			       what, i, canary[i]);
			failures++;
			return;
		}
	}
}

/* Buffer followed by a canary, to detect writes past BUFLEN. */
struct guarded {
	char buf[8];
	unsigned char canary[16];
};

static void
guard_init(struct guarded *g)
{
	memset(g, 0xa5, sizeof *g);
}

static void
test_getcanonname(int *resolved)
{
	char buf[256];
	char *result = (char *)0x1;
	int err = -1, herr = -1;
	enum nss_status st;

	st = _nss_dns_getcanonname_r("localhost", buf, sizeof buf, &result,
				     &err, &herr);
	if (st == NSS_STATUS_SUCCESS) {
		*resolved = 1;
		if (result == NULL)
			fail("getcanonname(localhost)", "NULL result");
		else if (result != buf)
			fail("getcanonname(localhost)",
			     "result is not the caller buffer");
		else if (buf[0] == '\0')
			fail("getcanonname(localhost)", "empty canonical name");
		check_int("getcanonname(localhost) errno", err, 0);
		check_int("getcanonname(localhost) h_errno", herr, 0);
	} else if (st == NSS_STATUS_NOTFOUND) {
		printf("NOTE getcanonname(localhost): no /etc/hosts entry\n");
		if (result != NULL)
			fail("getcanonname(localhost)",
			     "NOTFOUND but result was set");
		check_int("getcanonname(localhost) errno", err, 0);
		if (herr != HOST_NOT_FOUND && herr != NO_RECOVERY)
			fail("getcanonname(localhost)",
			     "unexpected h_errno on NOTFOUND");
	} else {
		printf("FAIL getcanonname(localhost): status %d errno %d "
		       "h_errno %d\n", (int)st, err, herr);
		failures++;
	}
}

static void
test_getcanonname_tiny(int resolved)
{
	struct guarded g;
	char *result = (char *)0x1;
	int err = 0, herr = 0;
	enum nss_status st;

	guard_init(&g);
	st = _nss_dns_getcanonname_r("localhost", g.buf, 4, &result, &err,
				     &herr);
	if (resolved) {
		check_status("getcanonname(tiny)", st, NSS_STATUS_TRYAGAIN);
		check_int("getcanonname(tiny) errno", err, ERANGE);
	} else {
		/* No entry: the lookup stops before the size check. */
		check_status("getcanonname(tiny)", st, NSS_STATUS_NOTFOUND);
	}
	if (result != NULL)
		fail("getcanonname(tiny)", "result set on non-success");
	check_canary("getcanonname(tiny)", g.canary, sizeof g.canary);
}

static void
test_getcanonname_missing(void)
{
	char buf[256];
	char *result = (char *)0x1;
	int err = -1, herr = -1;
	enum nss_status st;

	st = _nss_dns_getcanonname_r("nonexistent.invalid", buf, sizeof buf,
				     &result, &err, &herr);
	if (st != NSS_STATUS_NOTFOUND && st != NSS_STATUS_UNAVAIL) {
		printf("FAIL getcanonname(missing): status %d errno %d "
		       "h_errno %d\n", (int)st, err, herr);
		failures++;
	}
	if (result != NULL)
		fail("getcanonname(missing)", "result set on failure");
	if (st == NSS_STATUS_NOTFOUND) {
		check_int("getcanonname(missing) errno", err, 0);
		if (herr != HOST_NOT_FOUND && herr != NO_RECOVERY)
			fail("getcanonname(missing)",
			     "unexpected h_errno on NOTFOUND");
	} else if (st == NSS_STATUS_UNAVAIL) {
		check_int("getcanonname(missing) h_errno", herr,
			  NETDB_INTERNAL);
	}
}

static void
test_getnetbyname(void)
{
	struct guarded g;
	struct netent ne;
	int err = -1;
	enum nss_status st;

	guard_init(&g);
	memset(&ne, 0x5a, sizeof ne);
	st = _nss_dns_getnetbyname_r("loopback", &ne, g.buf, sizeof g.buf,
				     &err);
	check_status("getnetbyname", st, NSS_STATUS_NOTFOUND);
	check_int("getnetbyname errno", err, 0);
	check_canary("getnetbyname", g.canary, sizeof g.canary);
}

static void
test_getnetbyaddr(void)
{
	struct guarded g;
	struct netent ne;
	int err = -1;
	enum nss_status st;

	guard_init(&g);
	memset(&ne, 0x5a, sizeof ne);
	st = _nss_dns_getnetbyaddr_r(0x7f000000U, AF_INET, &ne, g.buf,
				     sizeof g.buf, &err);
	check_status("getnetbyaddr", st, NSS_STATUS_NOTFOUND);
	check_int("getnetbyaddr errno", err, 0);
	check_canary("getnetbyaddr", g.canary, sizeof g.canary);
}

int
main(void)
{
	int resolved = 0;

	test_getcanonname(&resolved);
	test_getcanonname_tiny(resolved);
	test_getcanonname_missing();
	test_getnetbyname();
	test_getnetbyaddr();

	if (failures != 0) {
		printf("%d dns NSS check(s) failed\n", failures);
		return 1;
	}
	printf("dns NSS checks passed\n");
	return 0;
}
