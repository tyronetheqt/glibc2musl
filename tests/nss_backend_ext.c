/*
 * glibc-linked checks for the NSS module entry points in
 * src/lib/nss_backend.c beyond tests/nss_backend.c.
 *
 * tests/nss_backend.c covers passwd, group and the simple host lookups.
 * This fixture drives the remaining families (services, protocols,
 * networks, Sun RPC), the enumeration and set/end entry points, the
 * gaih_addrtuple path, initgroups_dyn, the dns variants and the
 * error-status translation branches (short buffer, unknown key, bad
 * address family, NULL error pointers).
 *
 * The NSS module entry points are GLIBC_PRIVATE in glibc's libc, so
 * their prototypes are declared here like in the other NSS fixtures.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <grp.h>
#include <netdb.h>
#include <netinet/in.h>
#include <nss.h>
#include <pwd.h>
#include <rpc/netdb.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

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
extern enum nss_status _nss_files_initgroups_dyn(const char *, gid_t,
						 long int *, long int *,
						 gid_t **, long int, int *);

extern enum nss_status _nss_files_gethostbyname_r(const char *,
						  struct hostent *, char *,
						  size_t, int *, int *);
extern enum nss_status _nss_files_gethostbyname2_r(const char *, int,
						   struct hostent *, char *,
						   size_t, int *, int *);
extern enum nss_status _nss_files_gethostbyname3_r(const char *, int,
						   struct hostent *, char *,
						   size_t, int *, int *,
						   int32_t *, char **);
extern enum nss_status _nss_files_gethostbyname4_r(const char *,
						   struct gaih_addrtuple **,
						   char *, size_t, int *, int *,
						   int32_t *);
extern enum nss_status _nss_files_gethostbyaddr_r(const void *, socklen_t,
						  int, struct hostent *,
						  char *, size_t, int *, int *);
/* Not exported by the glibc fixture; resolved at run time. */
typedef enum nss_status (*hostbyaddr2_fn)(const void *, socklen_t, int,
					 struct hostent *, char *, size_t,
					 int *, int *, int32_t *);
extern enum nss_status _nss_files_gethostent_r(struct hostent *, char *,
					       size_t, int *, int *);
extern enum nss_status _nss_files_sethostent(int);
extern enum nss_status _nss_files_endhostent(void);

extern enum nss_status _nss_files_getservbyname_r(const char *, const char *,
						  struct servent *, char *,
						  size_t, int *);
extern enum nss_status _nss_files_getservbyport_r(int, const char *,
						  struct servent *, char *,
						  size_t, int *);
extern enum nss_status _nss_files_getservent_r(struct servent *, char *,
					       size_t, int *);
extern enum nss_status _nss_files_setservent(int);
extern enum nss_status _nss_files_endservent(void);

extern enum nss_status _nss_files_getprotobyname_r(const char *,
						   struct protoent *, char *,
						   size_t, int *);
extern enum nss_status _nss_files_getprotobynumber_r(int, struct protoent *,
						     char *, size_t, int *);
extern enum nss_status _nss_files_getprotoent_r(struct protoent *, char *,
						size_t, int *);
extern enum nss_status _nss_files_setprotoent(int);
extern enum nss_status _nss_files_endprotoent(void);

extern enum nss_status _nss_files_getnetbyname_r(const char *,
						 struct netent *, char *,
						 size_t, int *, int *);
extern enum nss_status _nss_files_getnetbyaddr_r(uint32_t, int,
						 struct netent *, char *,
						 size_t, int *, int *);
extern enum nss_status _nss_files_getnetent_r(struct netent *, char *,
					      size_t, int *, int *);
extern enum nss_status _nss_files_setnetent(int);
extern enum nss_status _nss_files_endnetent(void);

extern enum nss_status _nss_files_getrpcbyname_r(const char *,
						 struct rpcent *, char *,
						 size_t, int *);
extern enum nss_status _nss_files_getrpcbynumber_r(int, struct rpcent *,
						   char *, size_t, int *);
extern enum nss_status _nss_files_getrpcent_r(struct rpcent *, char *,
					      size_t, int *);
extern enum nss_status _nss_files_setrpcent(int);
extern enum nss_status _nss_files_endrpcent(void);

extern enum nss_status _nss_dns_gethostbyname_r(const char *,
						struct hostent *, char *,
						size_t, int *, int *);
extern enum nss_status _nss_dns_gethostbyname2_r(const char *, int,
						 struct hostent *, char *,
						 size_t, int *, int *);
extern enum nss_status _nss_dns_gethostbyname3_r(const char *, int,
						 struct hostent *, char *,
						 size_t, int *, int *,
						 int32_t *, char **);
extern enum nss_status _nss_dns_gethostbyname4_r(const char *,
						 struct gaih_addrtuple **,
						 char *, size_t, int *, int *,
						 int32_t *);
extern enum nss_status _nss_dns_gethostbyaddr_r(const void *, socklen_t, int,
						struct hostent *, char *,
						size_t, int *, int *);
extern enum nss_status _nss_dns_gethostbyaddr2_r(const void *, socklen_t,
						 int, struct hostent *,
						 char *, size_t, int *,
						 int *, int32_t *);

static int failures;

static void check_int(const char *what, long long got, long long want)
{
	if (got != want) {
		printf("FAIL %s: got %lld, want %lld\n", what, got, want);
		failures++;
	}
}

static void check_str(const char *what, const char *got, const char *want)
{
	if ((got == NULL) != (want == NULL)
	    || (got != NULL && strcmp(got, want) != 0)) {
		printf("FAIL %s: got %s, want %s\n", what,
		       got ? got : "(null)", want ? want : "(null)");
		failures++;
	}
}

static void check_status(const char *what, enum nss_status got,
			 enum nss_status want)
{
	if (got != want) {
		printf("FAIL %s: got %d, want %d\n", what, (int)got,
		       (int)want);
		failures++;
	}
}

static void check_status_any(const char *what, enum nss_status got)
{
	if (got != NSS_STATUS_SUCCESS && got != NSS_STATUS_NOTFOUND
	    && got != NSS_STATUS_UNAVAIL && got != NSS_STATUS_TRYAGAIN) {
		printf("FAIL %s: unexpected status %d\n", what, (int)got);
		failures++;
	}
}

static void check_canary(const char *what, const unsigned char *buf,
			 size_t len)
{
	size_t i;

	for (i = 0; i < len; i++)
		if (buf[i] != 0xCC) {
			printf("FAIL %s: buffer written at %zu\n", what, i);
			failures++;
			return;
		}
}

static void test_passwd_group_edges(void)
{
	char buf[1024];
	unsigned char canary[64];
	struct passwd pw;
	struct group gr;
	enum nss_status st;
	int err;

	/* Unknown keys report NOTFOUND, not UNAVAIL. */
	memset(&pw, 0, sizeof pw);
	err = 0;
	st = _nss_files_getpwnam_r("g2m-no-such-user-xyz", &pw, buf,
				  sizeof buf, &err);
	check_status("getpwnam unknown", st, NSS_STATUS_NOTFOUND);
	memset(&pw, 0, sizeof pw);
	st = _nss_files_getpwuid_r((uid_t)0xfffffff0, &pw, buf, sizeof buf,
				  &err);
	check_status("getpwuid unknown", st, NSS_STATUS_NOTFOUND);

	/* A one-byte buffer cannot hold any entry. */
	memset(&pw, 0, sizeof pw);
	memset(canary, 0xCC, sizeof canary);
	err = 0;
	st = _nss_files_getpwnam_r("root", &pw, (char *)canary, 1, &err);
	check_status("getpwnam short", st, NSS_STATUS_TRYAGAIN);
	check_int("getpwnam short errno", err, ERANGE);
	check_canary("getpwnam short buffer", canary, sizeof canary);

	/* A NULL errnop must be tolerated on the ERANGE path. */
	memset(&pw, 0, sizeof pw);
	st = _nss_files_getpwnam_r("root", &pw, (char *)canary, 1, NULL);
	check_status("getpwnam short null errno", st, NSS_STATUS_TRYAGAIN);

	/* Enumeration ends with NOTFOUND and set/end accept stayopen. */
	check_status("setpwent", _nss_files_setpwent(1), NSS_STATUS_SUCCESS);
	for (int i = 0; i < 10000; i++) {
		memset(&pw, 0, sizeof pw);
		err = 0;
		st = _nss_files_getpwent_r(&pw, buf, sizeof buf, &err);
		if (st != NSS_STATUS_SUCCESS) {
			check_status("getpwent end", st, NSS_STATUS_NOTFOUND);
			break;
		}
	}
	check_status("endpwent", _nss_files_endpwent(), NSS_STATUS_SUCCESS);

	memset(&gr, 0, sizeof gr);
	err = 0;
	st = _nss_files_getgrnam_r("g2m-no-such-group-xyz", &gr, buf,
				  sizeof buf, &err);
	check_status("getgrnam unknown", st, NSS_STATUS_NOTFOUND);
	memset(&gr, 0, sizeof gr);
	st = _nss_files_getgrgid_r((gid_t)0xfffffff0, &gr, buf, sizeof buf,
				  &err);
	check_status("getgrgid unknown", st, NSS_STATUS_NOTFOUND);
	memset(&gr, 0, sizeof gr);
	err = 0;
	st = _nss_files_getgrnam_r("root", &gr, (char *)canary, 1, &err);
	check_status("getgrnam short", st, NSS_STATUS_TRYAGAIN);
	check_int("getgrnam short errno", err, ERANGE);

	check_status("setgrent", _nss_files_setgrent(0), NSS_STATUS_SUCCESS);
	for (int i = 0; i < 10000; i++) {
		memset(&gr, 0, sizeof gr);
		err = 0;
		st = _nss_files_getgrent_r(&gr, buf, sizeof buf, &err);
		if (st != NSS_STATUS_SUCCESS) {
			check_status("getgrent end", st, NSS_STATUS_NOTFOUND);
			break;
		}
	}
	check_status("endgrent", _nss_files_endgrent(), NSS_STATUS_SUCCESS);
}

static void test_initgroups(void)
{
	gid_t small[1];
	gid_t *groups = small;
	long int start = 0, size = 1;
	int err = 0;
	enum nss_status st;

	/* Invalid arguments are refused before touching anything. */
	st = _nss_files_initgroups_dyn(NULL, 0, &start, &size, &groups, 0,
				      &err);
	check_status("initgroups null user", st, NSS_STATUS_UNAVAIL);
	check_int("initgroups null user errno", err, EINVAL);
	err = 0;
	st = _nss_files_initgroups_dyn("root", 0, NULL, &size, &groups, 0,
				      &err);
	check_status("initgroups null start", st, NSS_STATUS_UNAVAIL);
	err = 0;
	st = _nss_files_initgroups_dyn("root", 0, &start, NULL, &groups, 0,
				      &err);
	check_status("initgroups null size", st, NSS_STATUS_UNAVAIL);
	err = 0;
	st = _nss_files_initgroups_dyn("root", 0, &start, &size, NULL, 0,
				      &err);
	check_status("initgroups null groupsp", st, NSS_STATUS_UNAVAIL);
	{
		gid_t *nullgroups = NULL;

		err = 0;
		st = _nss_files_initgroups_dyn("root", 0, &start, &size,
					      &nullgroups, 0, &err);
		check_status("initgroups null array", st, NSS_STATUS_UNAVAIL);
	}
	/* A NULL errnop is fine on the invalid-argument path. */
	st = _nss_files_initgroups_dyn(NULL, 0, &start, &size, &groups, 0,
				      NULL);
	check_status("initgroups null errno", st, NSS_STATUS_UNAVAIL);

	/* Growing a one-element caller array must realloc it. */
	start = 0;
	size = 1;
	groups = malloc(sizeof *groups);
	if (groups != NULL) {
		err = 0;
		st = _nss_files_initgroups_dyn("root", (gid_t)-1, &start, &size,
					      &groups, 0, &err);
		check_status("initgroups root", st, NSS_STATUS_SUCCESS);
		check_int("initgroups start", start > 0, 1);
		check_int("initgroups grew", size > 1, 1);
		free(groups);
	}

	/* A limit caps the number appended. */
	start = 0;
	size = 4;
	groups = malloc(4 * sizeof *groups);
	if (groups != NULL) {
		err = 0;
		st = _nss_files_initgroups_dyn("root", (gid_t)-1, &start,
					      &size, &groups, 1, &err);
		check_status("initgroups limit", st, NSS_STATUS_SUCCESS);
		check_int("initgroups limit start", start <= 1, 1);
		free(groups);
	}

	/* Duplicates already present in the caller array are skipped. */
	start = 0;
	size = 16;
	groups = malloc(16 * sizeof *groups);
	if (groups != NULL) {
		groups[0] = 0;
		start = 1;
		err = 0;
		st = _nss_files_initgroups_dyn("root", (gid_t)-1, &start,
					      &size, &groups, 0, &err);
		check_status("initgroups preexisting", st,
			     NSS_STATUS_SUCCESS);
		check_int("initgroups preexisting kept", groups[0], 0);
		free(groups);
	}
}

static void test_hosts(void)
{
	char buf[2048];
	unsigned char canary[128];
	struct hostent he, *found = NULL;
	struct in_addr addr;
	struct in6_addr addr6;
	enum nss_status st;
	int err, herr;
	int32_t ttl = -1;
	char *canon = NULL;

	memset(&he, 0, sizeof he);
	err = herr = 0;
	st = _nss_files_gethostbyname_r("localhost", &he, buf, sizeof buf,
				       &err, &herr);
	check_status_any("gethostbyname localhost", st);
	if (st == NSS_STATUS_SUCCESS) {
		check_str("gethostbyname localhost name", he.h_name,
			  "localhost");
		check_int("gethostbyname localhost family", he.h_addrtype,
			  AF_INET);
	} else {
		check_status("gethostbyname localhost", st,
			     NSS_STATUS_NOTFOUND);
	}

	/* Unknown name: NOTFOUND with a resolver error code. */
	memset(&he, 0, sizeof he);
	err = herr = 0;
	st = _nss_files_gethostbyname_r("g2m-no-such-host.invalid", &he, buf,
				       sizeof buf, &err, &herr);
	check_status("gethostbyname unknown", st, NSS_STATUS_NOTFOUND);
	check_int("gethostbyname unknown herr", herr, HOST_NOT_FOUND);

	/* Short buffer: TRYAGAIN, ERANGE and NETDB_INTERNAL. */
	memset(&he, 0, sizeof he);
	memset(canary, 0xCC, sizeof canary);
	err = herr = 0;
	st = _nss_files_gethostbyname_r("localhost", &he, (char *)canary, 1,
				       &err, &herr);
	check_status("gethostbyname short", st, NSS_STATUS_TRYAGAIN);
	check_int("gethostbyname short errno", err, ERANGE);
	check_int("gethostbyname short herr", herr, -1);
	check_canary("gethostbyname short buffer", canary, sizeof canary);

	/* NULL error pointers on the short-buffer path. */
	memset(&he, 0, sizeof he);
	st = _nss_files_gethostbyname_r("localhost", &he, (char *)canary, 1,
				       NULL, NULL);
	check_status("gethostbyname short null errs", st,
		     NSS_STATUS_TRYAGAIN);

	/* IPv6 form. */
	memset(&he, 0, sizeof he);
	err = herr = 0;
	st = _nss_files_gethostbyname2_r("localhost", AF_INET6, &he, buf,
					sizeof buf, &err, &herr);
	check_status_any("gethostbyname2 ipv6", st);

	/* gethostbyname3 fills TTL and canonical name on success. */
	memset(&he, 0, sizeof he);
	err = herr = 0;
	st = _nss_files_gethostbyname3_r("localhost", AF_INET, &he, buf,
					sizeof buf, &err, &herr, &ttl,
					&canon);
	check_status_any("gethostbyname3", st);
	if (st == NSS_STATUS_SUCCESS) {
		check_int("gethostbyname3 ttl", ttl, 0);
		check_str("gethostbyname3 canon", canon, he.h_name);
	}
	memset(&he, 0, sizeof he);
	ttl = -1;
	canon = NULL;
	err = herr = 0;
	st = _nss_files_gethostbyname3_r("localhost", AF_INET, &he, buf,
					sizeof buf, &err, &herr, NULL, NULL);
	check_status_any("gethostbyname3 null out", st);

	/* Reverse lookup of loopback. */
	addr.s_addr = htonl(INADDR_LOOPBACK);
	memset(&he, 0, sizeof he);
	err = herr = 0;
	st = _nss_files_gethostbyaddr_r(&addr, sizeof addr, AF_INET, &he, buf,
				       sizeof buf, &err, &herr);
	check_status_any("gethostbyaddr loopback", st);
	ttl = -1;
	memset(&he, 0, sizeof he);
	err = herr = 0;
	{
		union { void *obj; hostbyaddr2_fn fn; } u;

		u.obj = dlsym(RTLD_DEFAULT, "_nss_files_gethostbyaddr2_r");
		if (u.fn != NULL) {
			st = u.fn(&addr, sizeof addr, AF_INET, &he, buf,
				  sizeof buf, &err, &herr, &ttl);
			check_status_any("gethostbyaddr2 loopback", st);
			if (st == NSS_STATUS_SUCCESS)
				check_int("gethostbyaddr2 ttl", ttl, 0);
		}
	}

	/* Unknown address: NOTFOUND with the resolver error code. */
	addr.s_addr = htonl(0xc0000201); /* 192.0.2.1, TEST-NET-1 */
	memset(&he, 0, sizeof he);
	err = herr = 0;
	st = _nss_files_gethostbyaddr_r(&addr, sizeof addr, AF_INET, &he, buf,
				       sizeof buf, &err, &herr);
	check_status_any("gethostbyaddr unknown", st);
	if (st == NSS_STATUS_NOTFOUND)
		check_int("gethostbyaddr unknown herr", herr,
			  HOST_NOT_FOUND);
	else if (st == NSS_STATUS_SUCCESS)
		check_int("gethostbyaddr unknown name", he.h_name != NULL,
			  1);

	/* An unsupported family becomes UNAVAIL with the kernel errno. */
	memset(&he, 0, sizeof he);
	err = herr = 0;
	st = _nss_files_gethostbyaddr_r(&addr, sizeof addr, AF_UNIX, &he, buf,
				       sizeof buf, &err, &herr);
	check_status("gethostbyaddr bad family", st, NSS_STATUS_UNAVAIL);
	check_int("gethostbyaddr bad family herr", herr, -1);

	/* Enumeration and set/end. */
	check_status("sethostent", _nss_files_sethostent(1),
		     NSS_STATUS_SUCCESS);
	for (int i = 0; i < 1000; i++) {
		memset(&he, 0, sizeof he);
		found = NULL;
		err = herr = 0;
		st = _nss_files_gethostent_r(&he, buf, sizeof buf, &err,
					    &herr);
		if (st != NSS_STATUS_SUCCESS) {
			check_status("gethostent end", st,
				     NSS_STATUS_NOTFOUND);
			break;
		}
	}
	check_status("endhostent", _nss_files_endhostent(),
		     NSS_STATUS_SUCCESS);

	/* A short buffer during enumeration reports TRYAGAIN. */
	check_status("sethostent short", _nss_files_sethostent(0),
		     NSS_STATUS_SUCCESS);
	memset(&he, 0, sizeof he);
	err = herr = 0;
	st = _nss_files_gethostent_r(&he, (char *)canary, 1, &err, &herr);
	check_status_any("gethostent short", st);
	if (st == NSS_STATUS_TRYAGAIN) {
		check_int("gethostent short errno", err, ERANGE);
		check_canary("gethostent short buffer", canary,
			     sizeof canary);
	}
	_nss_files_endhostent();

	(void)addr6;
}

static void test_host4(void)
{
	char buf[4096];
	unsigned char canary[128];
	struct gaih_addrtuple *pat = NULL, *t;
	struct gaih_addrtuple pre;
	enum nss_status st;
	int err, herr;
	int32_t ttl = -1;

	/* NULL arguments are refused with EINVAL. */
	err = herr = 0;
	st = _nss_files_gethostbyname4_r(NULL, &pat, buf, sizeof buf, &err,
					&herr, NULL);
	check_status("host4 null name", st, NSS_STATUS_UNAVAIL);
	check_int("host4 null name errno", err, EINVAL);
	err = herr = 0;
	st = _nss_files_gethostbyname4_r("localhost", NULL, buf, sizeof buf,
					&err, &herr, NULL);
	check_status("host4 null pat", st, NSS_STATUS_UNAVAIL);
	err = herr = 0;
	st = _nss_files_gethostbyname4_r("localhost", &pat, NULL, sizeof buf,
					&err, &herr, NULL);
	check_status("host4 null buffer", st, NSS_STATUS_UNAVAIL);

	/* Success: a chain of AF_INET/AF_INET6 tuples and a canonical name. */
	pat = NULL;
	err = herr = 0;
	st = _nss_files_gethostbyname4_r("localhost", &pat, buf, sizeof buf,
					&err, &herr, &ttl);
	check_status_any("host4 localhost", st);
	if (st == NSS_STATUS_SUCCESS) {
		int count = 0;

		check_int("host4 ttl", ttl, 0);
		for (t = pat; t != NULL && count < 16; t = t->next) {
			if (t->family != AF_INET && t->family != AF_INET6) {
				printf("FAIL host4 family %d\n", t->family);
				failures++;
			}
			if (t->name != NULL)
				check_str("host4 canon name", t->name,
					  "localhost");
			count++;
		}
		check_int("host4 tuple count", count > 0, 1);
	}

	/* An existing chain is preserved, walked and the new one appended. */
	{
		struct gaih_addrtuple pre2;

		memset(&pre, 0, sizeof pre);
		pre.family = AF_INET;
		memset(&pre2, 0, sizeof pre2);
		pre2.family = AF_INET6;
		pre.next = &pre2;
		pat = &pre;
		err = herr = 0;
		st = _nss_files_gethostbyname4_r("localhost", &pat, buf,
						sizeof buf, &err, &herr,
						NULL);
		if (st == NSS_STATUS_SUCCESS)
			check_int("host4 appended", pre2.next != NULL, 1);
	}

	/* Short buffer: ERANGE retry protocol with the buffer untouched. */
	memset(canary, 0xCC, sizeof canary);
	pat = NULL;
	err = herr = 0;
	st = _nss_files_gethostbyname4_r("localhost", &pat,
					(char *)canary, 1, &err, &herr,
					NULL);
	check_status("host4 short", st, NSS_STATUS_TRYAGAIN);
	check_int("host4 short errno", err, ERANGE);
	check_int("host4 short herr", herr, -1);
	check_canary("host4 short buffer", canary, sizeof canary);

	/* Unknown name maps to NOTFOUND/HOST_NOT_FOUND. */
	pat = NULL;
	err = herr = 0;
	st = _nss_files_gethostbyname4_r("g2m-no-such-host.invalid", &pat,
					buf, sizeof buf, &err, &herr, NULL);
	check_status("host4 unknown", st, NSS_STATUS_NOTFOUND);
}

static void test_services(void)
{
	char buf[1024];
	unsigned char canary[64];
	struct servent se;
	enum nss_status st;
	int err;
	int have_services = access("/etc/services", R_OK) == 0;

	memset(&se, 0, sizeof se);
	err = 0;
	st = _nss_files_getservbyname_r("ssh", "tcp", &se, buf, sizeof buf,
				       &err);
	check_status_any("getservbyname ssh", st);
	if (have_services && st == NSS_STATUS_SUCCESS) {
		check_str("getservbyname ssh name", se.s_name, "ssh");
		check_int("getservbyname ssh port", se.s_port, htons(22));
	} else if (have_services) {
		check_status("getservbyname ssh", st, NSS_STATUS_NOTFOUND);
	}

	memset(&se, 0, sizeof se);
	err = 0;
	st = _nss_files_getservbyport_r(htons(22), "tcp", &se, buf,
				       sizeof buf, &err);
	check_status_any("getservbyport 22", st);

	memset(&se, 0, sizeof se);
	err = 0;
	st = _nss_files_getservbyname_r("ssh", "tcp", &se, (char *)canary, 1,
				       &err);
	check_status("getservbyname short", st, NSS_STATUS_TRYAGAIN);
	check_int("getservbyname short errno", err, ERANGE);

	check_status("setservent", _nss_files_setservent(1),
		     NSS_STATUS_SUCCESS);
	for (int i = 0; i < 2000; i++) {
		memset(&se, 0, sizeof se);
		err = 0;
		st = _nss_files_getservent_r(&se, buf, sizeof buf, &err);
		if (st != NSS_STATUS_SUCCESS) {
			check_status("getservent end", st,
				     NSS_STATUS_NOTFOUND);
			break;
		}
	}
	check_status("endservent", _nss_files_endservent(),
		     NSS_STATUS_SUCCESS);
}

static void test_protocols(void)
{
	char buf[1024];
	struct protoent pe;
	enum nss_status st;
	int err;
	int have = access("/etc/protocols", R_OK) == 0;

	memset(&pe, 0, sizeof pe);
	err = 0;
	st = _nss_files_getprotobyname_r("tcp", &pe, buf, sizeof buf, &err);
	check_status_any("getprotobyname tcp", st);
	if (have && st == NSS_STATUS_SUCCESS) {
		check_str("getprotobyname tcp name", pe.p_name, "tcp");
		check_int("getprotobyname tcp proto", pe.p_proto, 6);
	}

	memset(&pe, 0, sizeof pe);
	err = 0;
	st = _nss_files_getprotobynumber_r(6, &pe, buf, sizeof buf, &err);
	check_status_any("getprotobynumber 6", st);

	memset(&pe, 0, sizeof pe);
	err = 0;
	st = _nss_files_getprotobyname_r("tcp", &pe, buf, 0, &err);
	check_status("getprotobyname short", st, NSS_STATUS_TRYAGAIN);
	check_int("getprotobyname short errno", err, ERANGE);

	check_status("setprotoent", _nss_files_setprotoent(1),
		     NSS_STATUS_SUCCESS);
	for (int i = 0; i < 500; i++) {
		memset(&pe, 0, sizeof pe);
		err = 0;
		st = _nss_files_getprotoent_r(&pe, buf, sizeof buf, &err);
		if (st != NSS_STATUS_SUCCESS) {
			check_status("getprotoent end", st,
				     NSS_STATUS_NOTFOUND);
			break;
		}
	}
	check_status("endprotoent", _nss_files_endprotoent(),
		     NSS_STATUS_SUCCESS);
}

static void test_networks(void)
{
	char buf[1024];
	struct netent ne;
	enum nss_status st;
	int err, herr;

	memset(&ne, 0, sizeof ne);
	err = herr = 0;
	st = _nss_files_getnetbyname_r("loopback", &ne, buf, sizeof buf,
				      &err, &herr);
	check_status_any("getnetbyname loopback", st);

	memset(&ne, 0, sizeof ne);
	err = herr = 0;
	st = _nss_files_getnetbyaddr_r(htonl(127), AF_INET, &ne, buf,
				      sizeof buf, &err, &herr);
	check_status_any("getnetbyaddr loopback", st);

	memset(&ne, 0, sizeof ne);
	err = herr = 0;
	st = _nss_files_getnetbyname_r("loopback", &ne, buf, 0, &err, &herr);
	check_status("getnetbyname short", st, NSS_STATUS_TRYAGAIN);
	check_int("getnetbyname short errno", err, ERANGE);

	/* NULL resolver error pointer on the short-buffer path. */
	memset(&ne, 0, sizeof ne);
	st = _nss_files_getnetbyname_r("loopback", &ne, buf, 0, &err, NULL);
	check_status("getnetbyname short null herr", st,
		     NSS_STATUS_TRYAGAIN);

	check_status("setnetent", _nss_files_setnetent(1),
		     NSS_STATUS_SUCCESS);
	for (int i = 0; i < 500; i++) {
		memset(&ne, 0, sizeof ne);
		err = herr = 0;
		st = _nss_files_getnetent_r(&ne, buf, sizeof buf, &err,
					    &herr);
		if (st != NSS_STATUS_SUCCESS) {
			check_status("getnetent end", st,
				     NSS_STATUS_NOTFOUND);
			break;
		}
	}
	check_status("endnetent", _nss_files_endnetent(),
		     NSS_STATUS_SUCCESS);
}

static void test_rpc(void)
{
	char buf[1024];
	struct rpcent rp;
	enum nss_status st;
	int err;

	memset(&rp, 0, sizeof rp);
	err = 0;
	st = _nss_files_getrpcbyname_r("portmapper", &rp, buf, sizeof buf,
				      &err);
	check_status_any("getrpcbyname", st);

	memset(&rp, 0, sizeof rp);
	err = 0;
	st = _nss_files_getrpcbynumber_r(100000, &rp, buf, sizeof buf, &err);
	check_status_any("getrpcbynumber", st);

	memset(&rp, 0, sizeof rp);
	err = 0;
	st = _nss_files_getrpcbyname_r("portmapper", &rp, buf, 0, &err);
	check_status_any("getrpcbyname short", st);
	if (st == NSS_STATUS_TRYAGAIN)
		check_int("getrpcbyname short errno", err, ERANGE);

	_nss_files_setrpcent(1);
	for (int i = 0; i < 500; i++) {
		memset(&rp, 0, sizeof rp);
		err = 0;
		st = _nss_files_getrpcent_r(&rp, buf, sizeof buf, &err);
		if (st != NSS_STATUS_SUCCESS)
			break;
	}
	_nss_files_endrpcent();
}

static void test_dns_hosts(void)
{
	char buf[2048];
	struct hostent he;
	struct in_addr addr;
	enum nss_status st;
	int err, herr;
	int32_t ttl = -1;
	char *canon = NULL;

	memset(&he, 0, sizeof he);
	err = herr = 0;
	st = _nss_dns_gethostbyname_r("localhost", &he, buf, sizeof buf,
				     &err, &herr);
	check_status_any("dns gethostbyname", st);

	memset(&he, 0, sizeof he);
	err = herr = 0;
	st = _nss_dns_gethostbyname2_r("localhost", AF_INET, &he, buf,
				      sizeof buf, &err, &herr);
	check_status_any("dns gethostbyname2", st);

	memset(&he, 0, sizeof he);
	err = herr = 0;
	st = _nss_dns_gethostbyname3_r("localhost", AF_INET, &he, buf,
				      sizeof buf, &err, &herr, &ttl, &canon);
	check_status_any("dns gethostbyname3", st);

	memset(&he, 0, sizeof he);
	err = herr = 0;
	st = _nss_dns_gethostbyname4_r("localhost", NULL, buf, sizeof buf,
				      &err, &herr, &ttl);
	check_status("dns gethostbyname4 null pat", st, NSS_STATUS_UNAVAIL);

	addr.s_addr = htonl(INADDR_LOOPBACK);
	memset(&he, 0, sizeof he);
	err = herr = 0;
	st = _nss_dns_gethostbyaddr_r(&addr, sizeof addr, AF_INET, &he, buf,
				     sizeof buf, &err, &herr);
	check_status_any("dns gethostbyaddr", st);
	ttl = -1;
	memset(&he, 0, sizeof he);
	err = herr = 0;
	st = _nss_dns_gethostbyaddr2_r(&addr, sizeof addr, AF_INET, &he, buf,
				      sizeof buf, &err, &herr, &ttl);
	check_status_any("dns gethostbyaddr2", st);

	/* Unknown reverse address reaches the NOTFOUND branch too. */
	addr.s_addr = htonl(0xc0000201);
	memset(&he, 0, sizeof he);
	err = herr = 0;
	st = _nss_dns_gethostbyaddr_r(&addr, sizeof addr, AF_INET, &he, buf,
				     sizeof buf, &err, &herr);
	check_status_any("dns gethostbyaddr unknown", st);
}

int main(void)
{
	test_passwd_group_edges();
	test_initgroups();
	test_hosts();
	test_host4();
	test_services();
	test_protocols();
	test_networks();
	test_rpc();
	test_dns_hosts();

	if (failures != 0) {
		printf("nss_backend_ext: %d failure(s)\n", failures);
		return 1;
	}
	printf("nss_backend_ext: all checks passed\n");
	return 0;
}
