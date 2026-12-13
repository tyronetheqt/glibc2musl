/*
 * glibc-linked checks for src/lib/nss_backend.c.
 *
 * The NSS module entry points are GLIBC_PRIVATE in glibc's libc, so the
 * prototypes are declared here (matching nss/nss.h).  The test is built and
 * run against the glibc fixture like the other shim tests; under the shim
 * the same names come from libglibc2musl.so.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <grp.h>
#include <netdb.h>
#include <netinet/in.h>
#include <nss.h>
#include <pwd.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

extern enum nss_status _nss_files_getpwnam_r(const char *, struct passwd *,
					     char *, size_t, int *);
extern enum nss_status _nss_files_getpwuid_r(uid_t, struct passwd *, char *,
					     size_t, int *);
extern enum nss_status _nss_files_getpwent_r(struct passwd *, char *,
					     size_t, int *);
extern enum nss_status _nss_files_setpwent(int);
extern enum nss_status _nss_files_endpwent(void);
extern enum nss_status _nss_files_getgrnam_r(const char *, struct group *,
					     char *, size_t, int *);
extern enum nss_status _nss_files_getgrgid_r(gid_t, struct group *, char *,
					     size_t, int *);
extern enum nss_status _nss_files_getgrent_r(struct group *, char *, size_t,
					     int *);
extern enum nss_status _nss_files_setgrent(int);
extern enum nss_status _nss_files_endgrent(void);
extern enum nss_status _nss_files_gethostbyname_r(const char *,
						 struct hostent *, char *,
						 size_t, int *, int *);
extern enum nss_status _nss_files_gethostbyname2_r(const char *, int,
						   struct hostent *, char *,
						   size_t, int *, int *);
extern enum nss_status _nss_files_gethostbyname4_r(const char *,
						   struct gaih_addrtuple **,
						   char *, size_t, int *, int *,
						   int32_t *);
extern enum nss_status _nss_files_gethostbyaddr_r(const void *, socklen_t,
						  int, struct hostent *,
						  char *, size_t, int *, int *);
extern enum nss_status _nss_files_sethostent(int);
extern enum nss_status _nss_files_endhostent(void);
extern enum nss_status _nss_files_initgroups_dyn(const char *, gid_t,
						 long int *, long int *,
						 gid_t **, long int, int *);

static int failures;

static void
check_int(const char *what, long long got, long long want)
{
	if (got != want) {
		printf("FAIL %s: got %lld, want %lld\n", what, got, want);
		failures++;
	}
}

static void
check_str(const char *what, const char *got, const char *want)
{
	if ((got == NULL) != (want == NULL)
	    || (got != NULL && strcmp(got, want) != 0)) {
		printf("FAIL %s: got %s, want %s\n", what,
		       got ? got : "(null)", want ? want : "(null)");
		failures++;
	}
}

static void
check_nonnull(const char *what, const void *got)
{
	if (got == NULL) {
		printf("FAIL %s: unexpected NULL\n", what);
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


static int root_user_present;

static void
test_passwd(void)
{
	char buf[1024];
	struct passwd pw;
	enum nss_status st;
	int err = 0;

	memset(&pw, 0, sizeof pw);
	st = _nss_files_getpwnam_r("root", &pw, buf, sizeof buf, &err);
	if (st == NSS_STATUS_SUCCESS) {
		root_user_present = 1;
		check_int("getpwnam(root) uid", pw.pw_uid, 0);
		check_str("getpwnam(root) name", pw.pw_name, "root");
		check_nonnull("getpwnam(root) dir", pw.pw_dir);
	} else if (st == NSS_STATUS_NOTFOUND) {
		printf("NOTE getpwnam(root): no root entry in /etc/passwd\n");
	} else {
		printf("FAIL getpwnam(root): status %d errno %d\n", (int)st,
		       err);
		failures++;
	}

	err = 0;
	st = _nss_files_getpwnam_r("g2m-no-such-user-8f3a", &pw, buf,
				  sizeof buf, &err);
	check_status("getpwnam(missing)", st, NSS_STATUS_NOTFOUND);

	if (root_user_present) {
		err = 0;
		st = _nss_files_getpwnam_r("root", &pw, buf, 10, &err);
		check_status("getpwnam(root) short buffer", st,
			     NSS_STATUS_TRYAGAIN);
		check_int("getpwnam(root) short buffer errno", err, ERANGE);
	}

	err = 0;
	st = _nss_files_getpwuid_r(0, &pw, buf, sizeof buf, &err);
	if (st == NSS_STATUS_SUCCESS) {
		check_int("getpwuid(0) uid", pw.pw_uid, 0);
	} else {
		check_status("getpwuid(0)", st, NSS_STATUS_NOTFOUND);
	}

	check_status("setpwent", _nss_files_setpwent(0),
		     NSS_STATUS_SUCCESS);
	check_status("endpwent", _nss_files_endpwent(),
		     NSS_STATUS_SUCCESS);
}

static void
test_group(void)
{
	char buf[1024];
	struct group gr;
	enum nss_status st;
	int err = 0;

	memset(&gr, 0, sizeof gr);
	st = _nss_files_getgrgid_r(0, &gr, buf, sizeof buf, &err);
	if (st == NSS_STATUS_SUCCESS) {
		check_int("getgrgid(0) gid", gr.gr_gid, 0);
		check_nonnull("getgrgid(0) name", gr.gr_name);
	} else {
		check_status("getgrgid(0)", st, NSS_STATUS_NOTFOUND);
	}

	err = 0;
	st = _nss_files_getgrnam_r("g2m-no-such-group-8f3a", &gr, buf,
				  sizeof buf, &err);
	check_status("getgrnam(missing)", st, NSS_STATUS_NOTFOUND);

	check_status("setgrent", _nss_files_setgrent(0),
		     NSS_STATUS_SUCCESS);
	check_status("endgrent", _nss_files_endgrent(),
		     NSS_STATUS_SUCCESS);
}


static void
check_hostent(const char *what, const struct hostent *he)
{
	check_nonnull(what, he->h_name);
	check_nonnull(what, he->h_addr_list);
	check_nonnull(what, he->h_addr_list ? he->h_addr_list[0] : NULL);
	if (he->h_addrtype == AF_INET)
		check_int(what, he->h_length, 4);
	else if (he->h_addrtype == AF_INET6)
		check_int(what, he->h_length, 16);
	else
		check_int(what, he->h_addrtype, AF_INET);
}

static void
test_hosts(void)
{
	char buf[1024];
	struct hostent he;
	enum nss_status st;
	int err = 0, herr = 0;

	memset(&he, 0, sizeof he);
	st = _nss_files_gethostbyname_r("localhost", &he, buf, sizeof buf,
				       &err, &herr);
	if (st == NSS_STATUS_SUCCESS) {
		check_hostent("gethostbyname(localhost)", &he);
	} else {
		check_status("gethostbyname(localhost)", st,
			     NSS_STATUS_NOTFOUND);
		if (st == NSS_STATUS_NOTFOUND)
			check_int("gethostbyname(localhost) h_errno set",
				  herr != 0, 1);
	}

	err = 0;
	herr = 0;
	st = _nss_files_gethostbyname_r("g2m-no-such-host.invalid", &he, buf,
				       sizeof buf, &err, &herr);
	check_status("gethostbyname(missing)", st, NSS_STATUS_NOTFOUND);
	check_int("gethostbyname(missing) h_errno set", herr != 0, 1);

	check_status("sethostent", _nss_files_sethostent(0),
		     NSS_STATUS_SUCCESS);
	check_status("endhostent", _nss_files_endhostent(),
		     NSS_STATUS_SUCCESS);
}

static void
test_hosts4(void)
{
	/*
	 * BUFFER is twice BUFLEN so a canary after the advertised length
	 * catches writes past the caller's buffer.
	 */
	unsigned char storage[512];
	struct gaih_addrtuple *pat;
	enum nss_status st;
	int err = 0, herr = 0;
	size_t i;
	int bad = 0;

	memset(storage, 0xCC, sizeof storage);
	pat = NULL;
	st = _nss_files_gethostbyname4_r("localhost", &pat,
					(char *)storage, 256,
					&err, &herr, NULL);
	for (i = 256; i < sizeof storage; i++)
		if (storage[i] != 0xCC)
			bad = 1;
	check_int("gethostbyname4 canary after buffer", bad, 0);

	if (st == NSS_STATUS_SUCCESS) {
		check_nonnull("gethostbyname4 result", pat);
		if (pat) {
			check_int("gethostbyname4 family valid",
				  pat->family == AF_INET
					  || pat->family == AF_INET6,
				  1);
			check_int("gethostbyname4 name in buffer",
				  pat->name == NULL
					  || ((char *)pat->name
					      >= (char *)storage
					      && (char *)pat->name
						 < (char *)storage + 256),
				  1);
			if (pat->family == AF_INET) {
				uint32_t a = pat->addr[0];
				check_int("gethostbyname4 IPv4 address set",
					  a != 0, 1);
			} else if (pat->family == AF_INET6) {
				int nonzero = 0;
				for (i = 0; i < 4; i++)
					if (pat->addr[i] != 0)
						nonzero = 1;
				check_int("gethostbyname4 IPv6 address set",
					  nonzero, 1);
				check_int("gethostbyname4 scopeid",
					  pat->scopeid == 0
						  || pat->scopeid != (uint32_t)-1,
					  1);
			}
		}
	} else {
		/* A documented failure must not look like success data. */
		check_int("gethostbyname4 failure status",
			  st == NSS_STATUS_NOTFOUND
				  || st == NSS_STATUS_TRYAGAIN
				  || st == NSS_STATUS_UNAVAIL,
			  1);
		printf("NOTE gethostbyname4(localhost): status %d errno %d h_errno %d\n",
		       (int)st, err, herr);
	}

	/* A one-byte buffer must fail with ERANGE and write nothing. */
	memset(storage, 0xCC, sizeof storage);
	pat = NULL;
	err = 0;
	herr = 0;
	st = _nss_files_gethostbyname4_r("localhost", &pat,
					(char *)storage, 1,
					&err, &herr, NULL);
	check_status("gethostbyname4 short buffer", st,
		     NSS_STATUS_TRYAGAIN);
	check_int("gethostbyname4 short buffer errno", err, ERANGE);
	bad = 0;
	for (i = 0; i < sizeof storage; i++)
		if (storage[i] != 0xCC)
			bad = 1;
	check_int("gethostbyname4 short buffer untouched", bad, 0);
}

static void
test_initgroups(void)
{
	gid_t storage[16];
	gid_t *groups = &storage[4];
	long int start = -1, size = 8;
	int err = 0, i, bad = 0;
	enum nss_status st;
	gid_t canary = (gid_t)0x5a5a5a5a;

	/* A negative index would be used to write before the caller's
	 * array; it must be rejected before any group is appended. */
	for (i = 0; i < 4; i++)
		storage[i] = canary;
	st = _nss_files_initgroups_dyn("root", 0, &start, &size, &groups,
				      0, &err);
	check_status("initgroups negative start", st, NSS_STATUS_UNAVAIL);
	check_int("initgroups negative start errno", err, EINVAL);
	check_int("initgroups negative start size", size, 8);
	for (i = 0; i < 4; i++)
		if (storage[i] != canary)
			bad = 1;
	check_int("initgroups negative start canary", bad, 0);

	/* A zero-sized array must grow instead of overflowing. */
	if (root_user_present) {
		gid_t *gp = malloc(1);
		long int s = 0, sz = 0;

		check_nonnull("initgroups grow buffer", gp);
		if (gp != NULL) {
			err = 0;
			st = _nss_files_initgroups_dyn("root", (gid_t)-1,
						      &s, &sz, &gp, 0, &err);
			check_status("initgroups grow", st, NSS_STATUS_SUCCESS);
			check_int("initgroups grow count", s > 0, 1);
			check_int("initgroups grow size", sz >= s, 1);
			free(gp);
		}
	}
}

int
main(void)
{
	test_passwd();
	test_group();
	test_hosts();
	test_hosts4();
	test_initgroups();

	if (failures != 0) {
		printf("nss_backend: %d failure(s)\n", failures);
		return 1;
	}
	printf("nss_backend: all checks passed\n");
	return 0;
}
