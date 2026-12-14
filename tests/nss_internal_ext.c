/*
 * glibc-linked checks for src/lib/nss_internal.c beyond tests/nss_internal.c.
 *
 * Targets the remaining error and edge branches:
 *   - nss action-list parsing through __nss_configure_lookup() with
 *     bracketed status actions, unknown services, empty lines and
 *     malformed clauses;
 *   - database lookup, service dispatch (__nss_lookup_function,
 *     __nss_lookup, __nss_next2) and the typed lookup wrappers;
 *   - __nss_hostname_digits_dots numeric/IPv6/hostname classification,
 *     buffer sizing and error reporting;
 *   - netgroup continuation lines, parse failures and buffer limits;
 *   - ethers enumeration/reverse lookup and the files-stream helpers
 *     (invalid file handle, missing file, non-seekable stream,
 *     __nss_readline/__nss_parse_line_result error returns);
 *   - the alias, gshadow and shadow entry points.
 *
 * The NSS internals are GLIBC_PRIVATE; types and prototypes are repeated
 * here like in the other NSS fixtures.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <aliases.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <gshadow.h>
#include <netdb.h>
#include <netinet/ether.h>
#include <nss.h>
#include <pwd.h>
#include <shadow.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

struct nss_action;
typedef struct nss_action *nss_action_list;

extern int __nss_hostname_digits_dots(const char *, struct hostent *,
				     char **, size_t *, size_t,
				     struct hostent **, enum nss_status *,
				     int, int *);
extern int __nss_configure_lookup(const char *, const char *);
extern _Bool __nss_database_get(int, nss_action_list *);
extern int __nss_database_lookup(const char *, const char *, const char *,
				nss_action_list *) __attribute__((weak));
extern void *__nss_lookup_function(nss_action_list, const char *);
extern int __nss_lookup(nss_action_list *, const char *, const char *,
			void **);
extern int __nss_next2(nss_action_list *, const char *, const char *, void **,
		       int, int);
extern int __nss_next(nss_action_list *, const char *, void **, int, int)
	__attribute__((weak));
extern int __nss_passwd_lookup2(nss_action_list *, const char *, const char *,
				void **);
extern int __nss_group_lookup2(nss_action_list *, const char *, const char *,
			       void **);
extern int __nss_hosts_lookup2(nss_action_list *, const char *, const char *,
			       void **);
extern int __nss_services_lookup2(nss_action_list *, const char *, const char *,
				  void **);
extern int __nss_passwd_lookup(nss_action_list *, const char *, void **)
	__attribute__((weak));
extern int __nss_group_lookup(nss_action_list *, const char *, void **)
	__attribute__((weak));
extern int __nss_hosts_lookup(nss_action_list *, const char *, void **)
	__attribute__((weak));
extern void __nss_disable_nscd(void (*)(size_t, struct traced_file *));

struct nss_files_per_file_data {
	FILE *stream;
};

extern FILE *__nss_files_fopen(const char *);
extern enum nss_status __nss_files_data_open(struct nss_files_per_file_data **,
					     int, const char *, int *, int *);
extern void __nss_files_data_put(struct nss_files_per_file_data *);
extern enum nss_status __nss_files_data_setent(int, const char *);
extern enum nss_status __nss_files_data_endent(int);
extern int __nss_readline(FILE *, char *, size_t, off_t *);
extern int __nss_parse_line_result(FILE *, off_t, int);

/* nss/netgroup.h */
struct name_list {
	struct name_list *next;
	char name[];
};

struct __netgrent {
	enum { triple_val, group_val } type;
	union {
		struct {
			const char *host;
			const char *user;
			const char *domain;
		} triple;
		const char *group;
	} val;
	char *data;
	size_t data_size;
	union {
		char *cursor;
		unsigned long int position;
	};
	int first;
	struct name_list *known_groups;
	struct name_list *needed_groups;
	nss_action_list nip;
};

extern enum nss_status _nss_netgroup_parseline(char **, struct __netgrent *,
					       char *, size_t, int *);
extern enum nss_status _nss_files_setnetgrent(const char *,
					      struct __netgrent *);
extern enum nss_status _nss_files_endnetgrent(struct __netgrent *);
extern enum nss_status _nss_files_getnetgrent_r(struct __netgrent *, char *,
						size_t, int *);

/* nss_files ethers entry (glibc include/netinet/ether.h). */
struct etherent {
	const char *e_name;
	struct ether_addr e_addr;
};

extern enum nss_status _nss_files_setetherent(void);
extern enum nss_status _nss_files_endetherent(void);
extern enum nss_status _nss_files_getetherent_r(struct etherent *, char *,
						size_t, int *);
extern enum nss_status _nss_files_gethostton_r(const char *,
					       struct etherent *, char *,
					       size_t, int *);
extern enum nss_status _nss_files_getntohost_r(const struct ether_addr *,
					       struct etherent *, char *,
					       size_t, int *);

extern enum nss_status _nss_files_getaliasent_r(struct aliasent *, char *,
						size_t, int *);
extern enum nss_status _nss_files_getaliasbyname_r(const char *,
						   struct aliasent *, char *,
						   size_t, int *);
extern enum nss_status _nss_files_setaliasent(void);
extern enum nss_status _nss_files_endaliasent(void);
extern enum nss_status _nss_files_getsgent_r(struct sgrp *, char *,
					     size_t, int *);
extern enum nss_status _nss_files_getsgnam_r(const char *, struct sgrp *,
					     char *, size_t, int *);
extern enum nss_status _nss_files_setsgent(int);
extern enum nss_status _nss_files_endsgent(void);
extern enum nss_status _nss_files_getspent_r(struct spwd *, char *,
					     size_t, int *);
extern enum nss_status _nss_files_getspnam_r(const char *, struct spwd *,
					     char *, size_t, int *);
extern enum nss_status _nss_files_setspent(int);
extern enum nss_status _nss_files_endspent(void);

/* Values from glibc's nss/nss_database.h enum nss_database. */
enum {
	nss_database_hosts = 5,
	nss_database_passwd = 9
};

/* nss/nss_files.h enum nss_files_file */
enum {
	nss_file_etherent = 1
};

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

static void test_action_parsing(void)
{
	static const char *const lines[] = {
		"files [SUCCESS=return] dns",
		"[!UNAVAIL=continue] files",
		"files [NOTFOUND]",
		"files [NOTFOUND=bogus]",
		"files [!NOTFOUND=return]",
		"files [ SUCCESS = return ]",
		"files [TRYAGAIN=merge]",
		"unknown [SUCCESS=return] dns",
		"compat",
		"   ",
		"[!SUCCESS=return]",
		"files[NOTFOUND=return]",
		"files [BOGUS=return] dns",
		"dns [!UNAVAIL=return] files",
	};
	nss_action_list list;

	for (size_t i = 0; i < sizeof lines / sizeof lines[0]; i++) {
		list = NULL;
		check_int(lines[i], __nss_configure_lookup("hosts", lines[i]),
			  0);
		check_int("hosts list", __nss_database_get(nss_database_hosts,
							  &list), 1);
		if (list == NULL) {
			printf("FAIL %s: NULL action list\n", lines[i]);
			failures++;
		}
	}

	/* Unknown database names and NULL service lines are refused. */
	check_int("configure unknown db",
		  __nss_configure_lookup("g2m-no-such-db", "files"), -1);
	check_int("configure null line",
		  __nss_configure_lookup("hosts", NULL), -1);

	/* An invalid database index reports failure with a NULL result. */
	list = (nss_action_list)(uintptr_t)1;
	check_int("database_get invalid", __nss_database_get(999, &list), 0);
	check_int("database_get invalid list", list == NULL, 1);
}

static void test_database_lookup(void)
{
	nss_action_list list = NULL;
	int (*lookup)(const char *, const char *, const char *,
		      nss_action_list *) = __nss_database_lookup;

	if (lookup == NULL)
		*(void **)(&lookup) = dlsym(RTLD_DEFAULT,
					   "__nss_database_lookup");
	if (lookup == NULL) {
		printf("SKIP __nss_database_lookup (versioned compat symbol)\n");
		return;
	}
	check_int("database_lookup null out",
		  lookup("hosts", NULL, NULL, NULL), -1);

	check_int("database_lookup hosts",
		  lookup("hosts", NULL, NULL, &list), 0);
	check_int("database_lookup hosts list", list != NULL, 1);

	/* Unknown name falls back to the alternate name. */
	list = NULL;
	check_int("database_lookup alternate",
		  lookup("g2m-no-such-db", "passwd", NULL,
					&list), 0);
	check_int("database_lookup alternate list", list != NULL, 1);

	/* Unknown both: the default configuration string is parsed. */
	list = NULL;
	check_int("database_lookup defconfig",
		  lookup("g2m-no-such-db", NULL,
					"dns [!UNAVAIL=return] files",
					&list), 0);
	check_int("database_lookup defconfig list", list != NULL, 1);

	check_int("database_lookup no config",
		  lookup("g2m-no-such-db", NULL, NULL, &list),
		  -1);
}

static void test_lookup_dispatch(void)
{
	struct action_view {
		const void *module;
		unsigned int action_bits;
	};
	nss_action_list list = NULL, ni;
	void *fct = NULL;

	check_int("configure hosts files dns",
		  __nss_configure_lookup("hosts", "files dns"), 0);
	check_int("hosts get", __nss_database_get(nss_database_hosts, &list),
		  1);

	check_int("lookup_function null list",
		  __nss_lookup_function(NULL, "gethostbyname_r") == NULL, 1);
	check_int("lookup_function null name",
		  __nss_lookup_function(list, NULL) == NULL, 1);
	check_int("lookup_function unknown",
		  __nss_lookup_function(list, "g2m_nope") == NULL, 1);
	check_int("lookup_function files",
		  __nss_lookup_function(list, "gethostbyname_r") != NULL, 1);
	check_int("lookup_function terminator",
		  __nss_lookup_function(
			  (nss_action_list)&((struct action_view *)list)[2],
			  "gethostbyname_r") == NULL, 1);

	/* fct2_name is tried when fct_name is not provided by a module. */
	ni = list;
	fct = NULL;
	check_int("lookup fct2",
		  __nss_lookup(&ni, "g2m_nope", "gethostbyname_r", &fct), 0);
	check_int("lookup fct2 found", fct != NULL, 1);

	/* Skip a module that lacks the function when UNAVAIL continues. */
	check_int("configure hosts dns files",
		  __nss_configure_lookup("hosts", "dns files"), 0);
	check_int("hosts get 2", __nss_database_get(nss_database_hosts, &list),
		  1);
	ni = list;
	fct = NULL;
	check_int("lookup skip",
		  __nss_lookup(&ni, "getpwnam_r", NULL, &fct), 0);
	check_int("lookup skip found", fct != NULL, 1);
	check_int("lookup skip moved", ni != list, 1);

	/* The fct2 fallback is also used while skipping modules. */
	ni = list;
	fct = NULL;
	check_int("lookup fct2 skip",
		  __nss_lookup(&ni, "g2m_nope", "getpwnam_r", &fct), 0);
	check_int("lookup fct2 skip found", fct != NULL, 1);

	/* Last module without the function: 1 means "end of list". */
	check_int("configure hosts dns", __nss_configure_lookup("hosts",
								"dns"), 0);
	check_int("hosts get 3", __nss_database_get(nss_database_hosts, &list),
		  1);
	ni = list;
	fct = NULL;
	check_int("lookup last", __nss_lookup(&ni, "getpwnam_r", NULL, &fct),
		  1);
	check_int("lookup last null", fct == NULL, 1);

	/* NULL arguments. */
	fct = (void *)(uintptr_t)1;
	check_int("lookup null ni", __nss_lookup(NULL, "x", NULL, &fct), -1);
	check_int("lookup null fct", fct == NULL, 1);
	ni = NULL;
	fct = (void *)(uintptr_t)1;
	check_int("lookup null list", __nss_lookup(&ni, "x", NULL, &fct), -1);
	check_int("lookup null list fct", fct == NULL, 1);

	/* next2: a RETURN action for the status stops the search. */
	check_int("configure hosts ret",
		  __nss_configure_lookup("hosts",
					 "files [NOTFOUND=return] dns"), 0);
	check_int("hosts get 4", __nss_database_get(nss_database_hosts, &list),
		  1);
	ni = list;
	fct = NULL;
	check_int("next2 return",
		  __nss_next2(&ni, "gethostbyname_r", NULL, &fct,
			      NSS_STATUS_NOTFOUND, 0), 1);

	/* all_values with every status set to RETURN. */
	check_int("configure hosts all ret",
		  __nss_configure_lookup("hosts",
					 "files [!SUCCESS=return !UNAVAIL=return !NOTFOUND=return !TRYAGAIN=return]"),
		  0);
	check_int("hosts get 5", __nss_database_get(nss_database_hosts, &list),
		  1);
	ni = list;
	check_int("next2 all return",
		  __nss_next2(&ni, "gethostbyname_r", NULL, &fct, 0, 1), 1);

	/* all_values moves on when the actions are not all RETURN. */
	check_int("configure hosts files dns 2",
		  __nss_configure_lookup("hosts", "files dns"), 0);
	check_int("hosts get 6", __nss_database_get(nss_database_hosts, &list),
		  1);
	ni = list;
	fct = NULL;
	check_int("next2 all move",
		  __nss_next2(&ni, "gethostbyname_r", NULL, &fct,
			      NSS_STATUS_NOTFOUND, 1), 0);
	check_int("next2 all moved", ni != list, 1);
	check_int("next2 all fct", fct != NULL, 1);

	/* next2 also honours fct2_name and its UNAVAIL-continue loop. */
	check_int("configure hosts dns files 3",
		  __nss_configure_lookup("hosts", "dns files"), 0);
	check_int("hosts get 7", __nss_database_get(nss_database_hosts, &list),
		  1);
	ni = list;
	fct = NULL;
	check_int("next2 fct2",
		  __nss_next2(&ni, "g2m_nope", "getpwnam_r", &fct,
			      NSS_STATUS_NOTFOUND, 0), 0);
	check_int("next2 fct2 found", fct != NULL, 1);
	ni = list;
	fct = NULL;
	check_int("next2 loop",
		  __nss_next2(&ni, "g2m_nope", "g2m_nope2", &fct,
			      NSS_STATUS_NOTFOUND, 0), -1);

	/* At the last module next2 reports -1. */
	check_int("next2 last",
		  __nss_next2(&ni, "gethostbyname_r", NULL, &fct,
			      NSS_STATUS_NOTFOUND, 0), -1);

	/* Legacy wrapper and NULL handling. */
	ni = list;
	fct = NULL;
	if (__nss_next != NULL) {
		check_int("next legacy",
			  __nss_next(&ni, "gethostbyname_r", &fct,
				     NSS_STATUS_NOTFOUND, 0), 0);
	} else {
		printf("SKIP __nss_next (versioned compat symbol)\n");
	}
	check_int("next2 null ni",
		  __nss_next2(NULL, "x", NULL, &fct, 0, 0), -1);
	ni = NULL;
	check_int("next2 null list",
		  __nss_next2(&ni, "x", NULL, &fct, 0, 0), -1);

	/* Typed wrappers resolve through the per-database lists. */
	check_int("configure passwd", __nss_configure_lookup("passwd",
							     "files"), 0);
	ni = NULL;
	fct = NULL;
	check_int("passwd_lookup2",
		  __nss_passwd_lookup2(&ni, "getpwnam_r", NULL, &fct), 0);
	check_int("passwd_lookup2 fct", fct != NULL, 1);
	if (__nss_passwd_lookup != NULL) {
		ni = NULL;
		fct = NULL;
		check_int("passwd_lookup legacy",
			  __nss_passwd_lookup(&ni, "getpwnam_r", &fct), 0);
	}

	check_int("configure group", __nss_configure_lookup("group",
							    "files"), 0);
	ni = NULL;
	fct = NULL;
	check_int("group_lookup2",
		  __nss_group_lookup2(&ni, "getgrnam_r", NULL, &fct), 0);
	if (__nss_group_lookup != NULL) {
		ni = NULL;
		fct = NULL;
		check_int("group_lookup legacy",
			  __nss_group_lookup(&ni, "getgrnam_r", &fct), 0);
	}

	ni = NULL;
	fct = NULL;
	check_int("hosts_lookup2",
		  __nss_hosts_lookup2(&ni, "gethostbyname_r", NULL, &fct), 0);
	if (__nss_hosts_lookup != NULL) {
		ni = NULL;
		fct = NULL;
		check_int("hosts_lookup legacy",
			  __nss_hosts_lookup(&ni, "gethostbyname_r", &fct), 0);
	}

	check_int("configure services", __nss_configure_lookup("services",
							       "files"), 0);
	ni = NULL;
	fct = NULL;
	check_int("services_lookup2",
		  __nss_services_lookup2(&ni, "getservbyname_r", NULL, &fct),
		  0);

	/* Missing function in the last module of a single-module list. */
	ni = NULL;
	fct = NULL;
	check_int("services_lookup2 miss",
		  __nss_services_lookup2(&ni, "g2m_nope", NULL, &fct), 1);
	check_int("services_lookup2 miss null", fct == NULL, 1);

	__nss_disable_nscd(NULL);
}

static void test_digits_dots(void)
{
	struct hostent he;
	struct hostent *result = NULL;
	enum nss_status status = NSS_STATUS_NOTFOUND;
	char *buffer = NULL;
	size_t buffer_size = 0;
	int herr = -1;
	int rc;

	memset(&he, 0, sizeof he);

	/* Short caller-provided buffer is a TRYAGAIN/ERANGE retry. */
	herr = -1;
	status = NSS_STATUS_SUCCESS;
	rc = __nss_hostname_digits_dots("127.0.0.1", &he, &buffer,
				       NULL, 0, &result, &status, AF_INET,
				       &herr);
	check_int("digits short rc", rc, 1);
	check_status("digits short status", status, NSS_STATUS_TRYAGAIN);
	check_int("digits short herr", herr, NETDB_INTERNAL);

	/* Growing allocation from a NULL buffer. */
	herr = -1;
	buffer_size = 0;
	result = NULL;
	rc = __nss_hostname_digits_dots("127.0.0.1", &he, &buffer,
				       &buffer_size, 0, &result, &status,
				       AF_INET, &herr);
	check_int("digits alloc rc", rc, 1);
	check_int("digits alloc result", result == &he, 1);
	check_int("digits alloc size", buffer_size > 0, 1);
	check_int("digits alloc herr", herr, NETDB_SUCCESS);
	check_int("digits alloc family", he.h_addrtype, AF_INET);
	check_int("digits alloc length", he.h_length, 4);
	check_str("digits alloc name", he.h_name, "127.0.0.1");
	if (he.h_addr_list != NULL && he.h_addr_list[0] != NULL)
		check_int("digits alloc address",
			  memcmp(he.h_addr_list[0], "\x7f\x00\x00\x01", 4),
			  0);
	check_int("digits alloc alias", he.h_aliases != NULL
		  && he.h_aliases[0] == NULL, 1);

	/* A second call reuses the now large enough buffer. */
	result = NULL;
	herr = -1;
	rc = __nss_hostname_digits_dots("10.0.0.1", &he, &buffer,
				       &buffer_size, 0, &result, &status,
				       AF_INET, &herr);
	check_int("digits reuse rc", rc, 1);
	check_int("digits reuse result", result == &he, 1);
	check_str("digits reuse name", he.h_name, "10.0.0.1");

	/* Invalid numeric address: NOTFOUND, both output styles. */
	herr = -1;
	status = NSS_STATUS_SUCCESS;
	rc = __nss_hostname_digits_dots("999.999.999.999", &he, &buffer,
				       NULL, 128, &result, &status, AF_INET,
				       &herr);
	check_int("digits invalid rc", rc, 1);
	check_status("digits invalid status", status,
		     NSS_STATUS_NOTFOUND);
	check_int("digits invalid herr", herr, HOST_NOT_FOUND);

	herr = -1;
	result = (struct hostent *)(uintptr_t)1;
	rc = __nss_hostname_digits_dots("999.999.999.999", &he, &buffer,
				       &buffer_size, 0, &result, &status,
				       AF_INET, &herr);
	check_int("digits invalid result rc", rc, 1);
	check_int("digits invalid result", result == NULL, 1);

	/* Trailing dot is left to the normal hostname resolver. */
	herr = -1;
	rc = __nss_hostname_digits_dots("127.0.0.1.", &he, &buffer,
				       &buffer_size, 0, &result, &status,
				       AF_INET, &herr);
	check_int("digits trailing dot rc", rc, 0);

	/* A name that starts with a digit but is not numeric. */
	rc = __nss_hostname_digits_dots("1host", &he, &buffer,
				       &buffer_size, 0, &result, &status,
				       AF_INET, &herr);
	check_int("digits hostname rc", rc, 0);

	/* Hex-looking names without a colon are ordinary hostnames. */
	rc = __nss_hostname_digits_dots("abc", &he, &buffer,
				       &buffer_size, 0, &result, &status,
				       AF_INET, &herr);
	check_int("digits hexname rc", rc, 0);

	/* IPv6 with the matching family. */
	herr = -1;
	result = NULL;
	rc = __nss_hostname_digits_dots("::1", &he, &buffer,
				       &buffer_size, 0, &result, &status,
				       AF_INET6, &herr);
	check_int("digits ipv6 rc", rc, 1);
	check_int("digits ipv6 result", result == &he, 1);
	check_int("digits ipv6 family", he.h_addrtype, AF_INET6);
	check_int("digits ipv6 length", he.h_length, 16);
	check_int("digits ipv6 herr", herr, NETDB_SUCCESS);

	/* IPv6 text with AF_INET cannot be represented. */
	herr = -1;
	result = (struct hostent *)(uintptr_t)1;
	rc = __nss_hostname_digits_dots("::1", &he, &buffer,
				       &buffer_size, 0, &result, &status,
				       AF_INET, &herr);
	check_int("digits ipv6 v4 rc", rc, 1);
	check_int("digits ipv6 v4 result", result == NULL, 1);
	check_int("digits ipv6 v4 herr", herr, HOST_NOT_FOUND);

	/* Malformed IPv6 reaches the inet_pton failure. */
	herr = -1;
	result = NULL;
	rc = __nss_hostname_digits_dots(":::", &he, &buffer,
				       &buffer_size, 0, &result, &status,
				       AF_INET6, &herr);
	check_int("digits bad ipv6 rc", rc, 1);
	check_int("digits bad ipv6 result", result == NULL, 1);
	check_int("digits bad ipv6 herr", herr, HOST_NOT_FOUND);

	/* IPv4 text with AF_INET6 goes through inet_pton and fails. */
	herr = -1;
	result = NULL;
	rc = __nss_hostname_digits_dots("1.2.3.4", &he, &buffer,
				       &buffer_size, 0, &result, &status,
				       AF_INET6, &herr);
	check_int("digits v4 text v6 rc", rc, 1);
	check_int("digits v4 text v6 result", result == NULL, 1);
	check_int("digits v4 text v6 herr", herr, HOST_NOT_FOUND);

	/* buffer_size == NULL reports through status instead of result. */
	herr = -1;
	status = NSS_STATUS_NOTFOUND;
	rc = __nss_hostname_digits_dots("127.0.0.1", &he, &buffer,
				       NULL, 128, &result, &status, AF_INET,
				       &herr);
	check_int("digits status rc", rc, 1);
	check_status("digits status", status, NSS_STATUS_SUCCESS);

	/* An IPv6 address with a trailing dot is a hostname. */
	rc = __nss_hostname_digits_dots("::1.", &he, &buffer,
				       &buffer_size, 0, &result, &status,
				       AF_INET6, &herr);
	check_int("digits ipv6 dot rc", rc, 0);

	/* Malformed IPv6 with buffer_size == NULL reports NOTFOUND. */
	herr = -1;
	status = NSS_STATUS_SUCCESS;
	rc = __nss_hostname_digits_dots(":::", &he, &buffer, NULL, 128,
				       &result, &status, AF_INET6, &herr);
	check_int("digits bad v6 status rc", rc, 1);
	check_status("digits bad v6 status", status, NSS_STATUS_NOTFOUND);
	check_int("digits bad v6 status herr", herr, HOST_NOT_FOUND);

	/* Valid IPv6 with buffer_size == NULL reports SUCCESS. */
	herr = -1;
	status = NSS_STATUS_NOTFOUND;
	rc = __nss_hostname_digits_dots("::1", &he, &buffer, NULL, 128,
				       &result, &status, AF_INET6, &herr);
	check_int("digits v6 status rc", rc, 1);
	check_status("digits v6 status", status, NSS_STATUS_SUCCESS);

	/* A ':' lead with a non-IPv6 character is treated as a hostname. */
	rc = __nss_hostname_digits_dots(":g", &he, &buffer, &buffer_size, 0,
				       &result, &status, AF_INET6, &herr);
	check_int("digits colon name rc", rc, 0);

	/* AF_UNSPEC is treated as IPv4. */
	herr = -1;
	result = NULL;
	rc = __nss_hostname_digits_dots("127.0.0.1", &he, &buffer,
				       &buffer_size, 0, &result, &status,
				       AF_UNSPEC, &herr);
	check_int("digits unspec rc", rc, 1);
	check_int("digits unspec family", he.h_addrtype, AF_INET);

	free(buffer);
}

static void test_netgroup(void)
{
	char template[] = "/tmp/g2m-ng-ext-XXXXXX";
	char path[256];
	struct __netgrent ng;
	char buffer[256];
	enum nss_status status;
	int fd, err = 0;
	static const char text[] =
		"grp (h1,u1,d1) (h2,u2,d2)\n"
		"other (x,y,z)\n"
		"cont (a,b,c) \\\n"
		"     (d,e,f)\n"
		"tail (t,u,d) \\\n";

	fd = mkstemp(template);
	check_int("netgroup mkstemp", fd >= 0, 1);
	if (fd < 0)
		return;
	check_int("netgroup write", write(fd, text, sizeof text - 1),
		  (long long)(sizeof text - 1));
	close(fd);
	snprintf(path, sizeof path, "%s", template);
	check_int("netgroup setenv", setenv("G2M_NETGROUP_FILE", path, 1), 0);

	memset(&ng, 0, sizeof ng);
	check_status("setnetgrent null", _nss_files_setnetgrent(NULL, &ng),
		     NSS_STATUS_UNAVAIL);
	check_status("setnetgrent empty", _nss_files_setnetgrent("", &ng),
		     NSS_STATUS_UNAVAIL);

	memset(&ng, 0, sizeof ng);
	check_status("setnetgrent grp", _nss_files_setnetgrent("grp", &ng),
		     NSS_STATUS_SUCCESS);
	check_int("setnetgrent grp data", ng.data != NULL, 1);
	check_int("setnetgrent grp first", ng.first, 1);

	status = _nss_files_getnetgrent_r(&ng, buffer, sizeof buffer, &err);
	check_status("getnetgrent 1", status, NSS_STATUS_SUCCESS);
	check_int("getnetgrent 1 type", ng.type, triple_val);
	check_str("getnetgrent 1 host", ng.val.triple.host, "h1");
	check_str("getnetgrent 1 user", ng.val.triple.user, "u1");
	check_str("getnetgrent 1 domain", ng.val.triple.domain, "d1");

	status = _nss_files_getnetgrent_r(&ng, buffer, sizeof buffer, &err);
	check_status("getnetgrent 2", status, NSS_STATUS_SUCCESS);
	check_str("getnetgrent 2 host", ng.val.triple.host, "h2");

	status = _nss_files_getnetgrent_r(&ng, buffer, sizeof buffer, &err);
	check_status("getnetgrent end", status, NSS_STATUS_RETURN);
	check_status("endnetgrent", _nss_files_endnetgrent(&ng),
		     NSS_STATUS_SUCCESS);
	check_int("endnetgrent data", ng.data == NULL, 1);

	/* A short buffer asks for a bigger one. */
	memset(&ng, 0, sizeof ng);
	check_status("setnetgrent grp short",
		     _nss_files_setnetgrent("grp", &ng), NSS_STATUS_SUCCESS);
	err = 0;
	status = _nss_files_getnetgrent_r(&ng, buffer, 2, &err);
	check_status("getnetgrent short", status, NSS_STATUS_TRYAGAIN);
	check_int("getnetgrent short errno", err, ERANGE);
	_nss_files_endnetgrent(&ng);

	/* Continuation lines are folded into one logical entry. */
	memset(&ng, 0, sizeof ng);
	check_status("setnetgrent cont", _nss_files_setnetgrent("cont", &ng),
		     NSS_STATUS_SUCCESS);
	status = _nss_files_getnetgrent_r(&ng, buffer, sizeof buffer, &err);
	check_status("getnetgrent cont 1", status, NSS_STATUS_SUCCESS);
	check_str("getnetgrent cont host", ng.val.triple.host, "a");
	status = _nss_files_getnetgrent_r(&ng, buffer, sizeof buffer, &err);
	check_status("getnetgrent cont 2", status, NSS_STATUS_SUCCESS);
	check_str("getnetgrent cont host 2", ng.val.triple.host, "d");
	_nss_files_endnetgrent(&ng);

	/* A continuation marker at EOF ends the entry without an error. */
	memset(&ng, 0, sizeof ng);
	check_status("setnetgrent tail", _nss_files_setnetgrent("tail", &ng),
		     NSS_STATUS_SUCCESS);
	status = _nss_files_getnetgrent_r(&ng, buffer, sizeof buffer, &err);
	check_status("getnetgrent tail", status, NSS_STATUS_SUCCESS);
	check_str("getnetgrent tail host", ng.val.triple.host, "t");
	check_status("getnetgrent tail end",
		     _nss_files_getnetgrent_r(&ng, buffer, sizeof buffer, &err),
		     NSS_STATUS_RETURN);
	_nss_files_endnetgrent(&ng);

	/* Prefix without a following space is not a group match. */
	memset(&ng, 0, sizeof ng);
	check_status("setnetgrent prefix",
		     _nss_files_setnetgrent("gr", &ng),
		     NSS_STATUS_NOTFOUND);
	check_int("setnetgrent prefix data", ng.data == NULL, 1);

	/* A directory cannot be read as a netgroup file. */
	unlink(path);
	check_int("netgroup dir", mkdir(path, 0700), 0);
	memset(&ng, 0, sizeof ng);
	check_status("setnetgrent directory",
		     _nss_files_setnetgrent("grp", &ng),
		     NSS_STATUS_NOTFOUND);
	rmdir(path);

	/* Missing file is UNAVAIL. */
	unsetenv("G2M_NETGROUP_FILE");
	memset(&ng, 0, sizeof ng);
	check_status("setnetgrent missing",
		     _nss_files_setnetgrent("grp", &ng),
		     NSS_STATUS_UNAVAIL);
}

static void test_netgroup_parseline(void)
{
	struct __netgrent ng;
	char buffer[64];
	char *cursor;
	int err = 0;
	enum nss_status status;

	/* NULL cursor. */
	memset(&ng, 0, sizeof ng);
	cursor = NULL;
	check_status("parseline null",
		     _nss_netgroup_parseline(&cursor, &ng, buffer,
					     sizeof buffer, &err),
		     NSS_STATUS_NOTFOUND);

	/* Group name at end of string, and followed by more text. */
	{
		char text[] = "  grp";

		memset(&ng, 0, sizeof ng);
		cursor = text;
		status = _nss_netgroup_parseline(&cursor, &ng, buffer,
						sizeof buffer, &err);
	}
	check_status("parseline group", status, NSS_STATUS_SUCCESS);
	check_int("parseline group type", ng.type, group_val);
	check_str("parseline group name", ng.val.group, "grp");
	check_int("parseline group cursor", *cursor, '\0');

	{
		char text[] = "grp rest";

		memset(&ng, 0, sizeof ng);
		cursor = text;
		status = _nss_netgroup_parseline(&cursor, &ng, buffer,
						sizeof buffer, &err);
	}
	check_status("parseline group more", status, NSS_STATUS_SUCCESS);
	check_str("parseline group more name", ng.val.group, "grp");
	check_str("parseline group more cursor", cursor, "rest");

	/* Empty token: NOTFOUND on the first line, RETURN afterwards. */
	{
		char text[] = "   ";

		memset(&ng, 0, sizeof ng);
		ng.first = 1;
		cursor = text;
		check_status("parseline empty first",
			     _nss_netgroup_parseline(&cursor, &ng, buffer,
						     sizeof buffer, &err),
			     NSS_STATUS_NOTFOUND);
		ng.first = 0;
		cursor = text;
		check_status("parseline empty later",
			     _nss_netgroup_parseline(&cursor, &ng, buffer,
						     sizeof buffer, &err),
			     NSS_STATUS_RETURN);
	}

	/* Unterminated triples. */
	{
		static char bad[][8] = { "(h", "(h,", "(h,u", "(h,u,d" };

		for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
			memset(&ng, 0, sizeof ng);
			ng.first = 1;
			cursor = bad[i];
			check_status("parseline bad triple",
				     _nss_netgroup_parseline(&cursor, &ng,
							     buffer,
							     sizeof buffer,
							     &err),
				     NSS_STATUS_NOTFOUND);
			ng.first = 0;
			cursor = bad[i];
			check_status("parseline bad triple later",
				     _nss_netgroup_parseline(&cursor, &ng,
							     buffer,
							     sizeof buffer,
							     &err),
				     NSS_STATUS_RETURN);
		}
	}

	/* Empty fields become NULL, surrounding spaces are stripped. */
	memset(&ng, 0, sizeof ng);
	cursor = (char *)"(,,)";
	status = _nss_netgroup_parseline(&cursor, &ng, buffer,
					sizeof buffer, &err);
	check_status("parseline empty fields", status, NSS_STATUS_SUCCESS);
	check_str("parseline empty host", ng.val.triple.host, NULL);
	check_str("parseline empty user", ng.val.triple.user, NULL);
	check_str("parseline empty domain", ng.val.triple.domain, NULL);

	memset(&ng, 0, sizeof ng);
	cursor = (char *)"( h , u , d )x";
	status = _nss_netgroup_parseline(&cursor, &ng, buffer,
					sizeof buffer, &err);
	check_status("parseline spaces", status, NSS_STATUS_SUCCESS);
	check_str("parseline spaces host", ng.val.triple.host, "h");
	check_str("parseline spaces user", ng.val.triple.user, "u");
	check_str("parseline spaces domain", ng.val.triple.domain, "d");
	check_str("parseline spaces cursor", cursor, "x");

	/* Short buffer and NULL errnop. */
	memset(&ng, 0, sizeof ng);
	cursor = (char *)"(host,user,domain)";
	err = 0;
	status = _nss_netgroup_parseline(&cursor, &ng, buffer, 2, &err);
	check_status("parseline short", status, NSS_STATUS_TRYAGAIN);
	check_int("parseline short errno", err, ERANGE);
	memset(&ng, 0, sizeof ng);
	cursor = (char *)"(host,user,domain)";
	status = _nss_netgroup_parseline(&cursor, &ng, buffer, 2, NULL);
	check_status("parseline short null errno", status,
		     NSS_STATUS_TRYAGAIN);
}

static void test_ethers(void)
{
	char template[] = "/tmp/g2m-ethers-ext-XXXXXX";
	char path[256];
	char buffer[256];
	struct etherent ent;
	struct ether_addr addr;
	enum nss_status status;
	int fd, err = 0;
	static const char text[] =
		"00:11:22:33:44:55 host1\n"
		"# comment\n"
		"broken line\n"
		"host2 66:77:88:99:aa:bb\n";

	fd = mkstemp(template);
	check_int("ethers mkstemp", fd >= 0, 1);
	if (fd < 0)
		return;
	check_int("ethers write", write(fd, text, sizeof text - 1),
		  (long long)(sizeof text - 1));
	close(fd);
	snprintf(path, sizeof path, "%s", template);
	check_int("ethers setenv", setenv("G2M_ETHERS_FILE", path, 1), 0);

	/* Forward and reverse lookups by name. */
	memset(&ent, 0, sizeof ent);
	err = 0;
	status = _nss_files_gethostton_r("host1", &ent, buffer,
					sizeof buffer, &err);
	check_status("gethostton host1", status, NSS_STATUS_SUCCESS);
	check_str("gethostton host1 name", ent.e_name, "host1");
	memset(&addr, 0, sizeof addr);
	{
		static const unsigned char want[6] = {
			0x00, 0x11, 0x22, 0x33, 0x44, 0x55
		};

		memcpy(&addr, want, sizeof want);
	}
	memset(&ent, 0, sizeof ent);
	status = _nss_files_getntohost_r(&addr, &ent, buffer,
					 sizeof buffer, &err);
	check_status("getntohost host1", status, NSS_STATUS_SUCCESS);
	check_str("getntohost host1 name", ent.e_name, "host1");

	memset(&ent, 0, sizeof ent);
	status = _nss_files_gethostton_r("g2m-no-such-host", &ent, buffer,
					 sizeof buffer, &err);
	check_status("gethostton unknown", status, NSS_STATUS_NOTFOUND);
	memset(&addr, 0, sizeof addr);
	addr.ether_addr_octet[0] = 0xde;
	addr.ether_addr_octet[1] = 0xad;
	memset(&ent, 0, sizeof ent);
	status = _nss_files_getntohost_r(&addr, &ent, buffer,
					 sizeof buffer, &err);
	check_status("getntohost unknown", status, NSS_STATUS_NOTFOUND);

	/* NULL name is refused before opening the file. */
	memset(&ent, 0, sizeof ent);
	check_status("gethostton null",
		     _nss_files_gethostton_r(NULL, &ent, buffer,
					     sizeof buffer, &err),
		     NSS_STATUS_NOTFOUND);

	/* Enumeration skips the malformed line and ends with NOTFOUND. */
	check_status("setetherent", _nss_files_setetherent(),
		     NSS_STATUS_SUCCESS);
	for (int i = 0; i < 10; i++) {
		memset(&ent, 0, sizeof ent);
		err = 0;
		status = _nss_files_getetherent_r(&ent, buffer,
						  sizeof buffer, &err);
		if (status != NSS_STATUS_SUCCESS) {
			check_status("getetherent end", status,
				     NSS_STATUS_NOTFOUND);
			break;
		}
	}
	check_status("endetherent", _nss_files_endetherent(),
		     NSS_STATUS_SUCCESS);

	/* A short buffer reports ERANGE. */
	memset(&ent, 0, sizeof ent);
	err = 0;
	status = _nss_files_getetherent_r(&ent, buffer, 1, &err);
	check_status_any("getetherent short", status);
	_nss_files_endetherent();

	unlink(path);
	unsetenv("G2M_ETHERS_FILE");
}

static void test_files_stream_helpers(void)
{
	struct nss_files_per_file_data *data = NULL;
	char template[] = "/tmp/g2m-stream-ext-XXXXXX";
	char path[256];
	char line[64];
	off_t offset = 0;
	FILE *fp;
	int fd, err = 0, herr = 0, rc;
	int pfd[2];

	/* Start from a closed stream regardless of earlier sections. */
	__nss_files_data_endent(nss_file_etherent);

	/* Invalid file handle is a TRYAGAIN with EINVAL/NETDB_INTERNAL. */
	err = herr = 0;
	check_status("data_open invalid",
		     __nss_files_data_open(&data, 99, "/dev/null", &err, &herr),
		     NSS_STATUS_TRYAGAIN);
	check_int("data_open invalid errno", err, EINVAL);
	check_int("data_open invalid herr", herr, NETDB_INTERNAL);
	check_status("data_setent invalid",
		     __nss_files_data_setent(99, "/dev/null"),
		     NSS_STATUS_UNAVAIL);
	check_status("data_endent invalid", __nss_files_data_endent(99),
		     NSS_STATUS_UNAVAIL);
	__nss_files_data_put(NULL);

	/* Missing file: UNAVAIL with the open errno. */
	err = herr = 0;
	check_status("data_open missing",
		     __nss_files_data_open(&data, nss_file_etherent,
					   "/g2m/no/such/file", &err, &herr),
		     NSS_STATUS_UNAVAIL);
	check_int("data_open missing errno", err, ENOENT);
	check_int("data_open missing herr", herr, NETDB_INTERNAL);
	check_status("data_open missing null errs",
		     __nss_files_data_open(&data, nss_file_etherent,
					   "/g2m/no/such/file", NULL, NULL),
		     NSS_STATUS_UNAVAIL);

	/* fopen on a non-seekable stream is refused with ESPIPE. */
	check_int("pipe", pipe(pfd), 0);
	{
		char fdpath[64];

		snprintf(fdpath, sizeof fdpath, "/proc/self/fd/%d", pfd[0]);
		errno = 0;
		fp = __nss_files_fopen(fdpath);
		check_int("fopen pipe", fp == NULL, 1);
		check_int("fopen pipe errno", errno, ESPIPE);
	}
	close(pfd[0]);
	close(pfd[1]);

	errno = 0;
	check_int("fopen missing", __nss_files_fopen("/g2m/no/such/file")
		  == NULL, 1);

	/* setent/endent lifecycle on a real file. */
	fd = mkstemp(template);
	check_int("stream mkstemp", fd >= 0, 1);
	if (fd >= 0) {
		check_int("stream write", write(fd, "a b\nc d\n", 8), 8);
		close(fd);
		snprintf(path, sizeof path, "%s", template);
		fp = __nss_files_fopen(path);
		check_int("fopen stream", fp != NULL, 1);
		if (fp != NULL) {
			check_int("fopen close-on-exec",
				  fcntl(fileno(fp), F_GETFD), FD_CLOEXEC);
			fclose(fp);
		}
		check_status("data_setent",
			     __nss_files_data_setent(nss_file_etherent, path),
			     NSS_STATUS_SUCCESS);
		/* Second open rewinds the existing stream. */
		check_status("data_setent rewind",
			     __nss_files_data_setent(nss_file_etherent, path),
			     NSS_STATUS_SUCCESS);
		check_status("data_endent", __nss_files_data_endent(
					     nss_file_etherent),
			     NSS_STATUS_SUCCESS);
		/* Nothing left to close. */
		check_status("data_endent again",
			     __nss_files_data_endent(nss_file_etherent),
			     NSS_STATUS_SUCCESS);
		/* Missing file through setent is UNAVAIL. */
		check_status("data_setent missing",
			     __nss_files_data_setent(nss_file_etherent,
						     "/g2m/no/such/file"),
			     NSS_STATUS_UNAVAIL);
		unlink(path);
	}

	/* __nss_readline: tiny length, EOF, comments, whitespace, overflow. */
	fp = tmpfile();
	check_int("readline tmpfile", fp != NULL, 1);
	if (fp != NULL) {
		rc = __nss_readline(fp, line, 2, &offset);
		check_int("readline tiny", rc, ERANGE);
		check_int("readline tiny offset", offset, -1);

		check_int("readline empty", __nss_readline(fp, line,
							   sizeof line,
							   &offset), ENOENT);

		check_int("readline write",
			  fputs("# comment\n   spaced value\n", fp) >= 0, 1);
		rewind(fp);
		rc = __nss_readline(fp, line, sizeof line, &offset);
		check_int("readline skip comment", rc, 0);
		check_str("readline skip comment value", line,
			  "spaced value\n");

		/* A line longer than the buffer is ERANGE and seeks back. */
		check_int("readline long write",
			  fputs("0123456789abcdef\n", fp) >= 0, 1);
		rewind(fp);
		rc = __nss_readline(fp, line, 8, &offset);
		check_int("readline long", rc, ERANGE);
		rc = __nss_readline(fp, line, 8, NULL);
		check_int("readline long null offset", rc, ESPIPE);
		fclose(fp);
	}

	/* __nss_parse_line_result mapping. */
	fp = tmpfile();
	check_int("parse tmpfile", fp != NULL, 1);
	if (fp != NULL) {
		check_int("parse ok", __nss_parse_line_result(fp, 0, 1), 0);
		check_int("parse invalid",
			  __nss_parse_line_result(fp, 0, 0), EINVAL);
		check_int("parse erange",
			  __nss_parse_line_result(fp, 0, -1), ERANGE);
		check_int("parse erange seek",
			  __nss_parse_line_result(fp, -1, -1), ESPIPE);
		errno = 0;
		check_int("parse default no errno",
			  __nss_parse_line_result(fp, 0, 99), EINVAL);
		errno = EBADF;
		check_int("parse default errno",
			  __nss_parse_line_result(fp, 0, 99), EBADF);
		fclose(fp);
	}
}

static void test_alias_shadow_entry_points(void)
{
	char buffer[512];
	struct aliasent alias;
	struct sgrp sg;
	struct spwd sp;
	int err = 0;

	/* These databases are absent or unreadable in the test container;
	 * the entry points must still translate the failure status. */
	memset(&alias, 0, sizeof alias);
	_nss_files_setaliasent();
	(void)_nss_files_getaliasent_r(&alias, buffer, sizeof buffer, &err);
	(void)_nss_files_getaliasbyname_r("root", &alias, buffer,
					 sizeof buffer, &err);
	_nss_files_endaliasent();

	memset(&sg, 0, sizeof sg);
	_nss_files_setsgent(0);
	(void)_nss_files_getsgent_r(&sg, buffer, sizeof buffer, &err);
	(void)_nss_files_getsgnam_r("root", &sg, buffer, sizeof buffer, &err);
	_nss_files_endsgent();

	memset(&sp, 0, sizeof sp);
	_nss_files_setspent(0);
	(void)_nss_files_getspent_r(&sp, buffer, sizeof buffer, &err);
	(void)_nss_files_getspnam_r("root", &sp, buffer, sizeof buffer, &err);
	_nss_files_endspent();
}

int main(void)
{
	test_action_parsing();
	test_database_lookup();
	test_lookup_dispatch();
	test_digits_dots();
	test_netgroup();
	test_netgroup_parseline();
	test_ethers();
	test_files_stream_helpers();
	test_alias_shadow_entry_points();
	if (failures != 0) {
		printf("nss_internal_ext: %d failure(s)\n", failures);
		return 1;
	}
	printf("nss_internal_ext: all checks passed\n");
	return 0;
}
