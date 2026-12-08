/*
 * glibc-linked checks for src/lib/nss_internal.c.
 *
 * The NSS internals are GLIBC_PRIVATE, so their types and prototypes are
 * repeated here.  The layout-sensitive structures match glibc 2.41 on
 * x86-64; the test is built and run against the glibc fixture like the
 * other shim tests.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/ether.h>
#include <nss.h>
#include <pwd.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

/* ------------------------------------------------------------------ */
/* Declarations for the internal interfaces under test                 */
/* ------------------------------------------------------------------ */

struct nss_action;
typedef struct nss_action *nss_action_list;

extern uint32_t __nss_hash(const void *, size_t);
extern int __nss_hostname_digits_dots(const char *, struct hostent *,
				     char **, size_t *, size_t,
				     struct hostent **, enum nss_status *,
				     int, int *);

extern int __nss_database_lookup(const char *, const char *, const char *,
				nss_action_list *)
	__attribute__((weak));
extern int __nss_configure_lookup(const char *, const char *);
extern _Bool __nss_database_get(int, nss_action_list *);
extern void *__nss_lookup_function(nss_action_list, const char *);
extern int __nss_lookup(nss_action_list *, const char *, const char *,
			void **);
extern int __nss_next(nss_action_list *, const char *, void **, int, int)
	__attribute__((weak));
extern int __nss_next2(nss_action_list *, const char *, const char *, void **,
		       int, int);

/* include/nss_files.h: only the leading stream member is inspected. */
struct nss_files_per_file_data {
	FILE *stream;
};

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

/* Values from glibc's nss/nss_database.h enum nss_database. */
enum {
	nss_database_hosts = 5,
	nss_database_passwd = 9
};

/* nss/nss_files.h enum nss_files_file */
enum {
	nss_file_pwent = 6
};

/* ------------------------------------------------------------------ */
/* Checks                                                             */
/* ------------------------------------------------------------------ */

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
check_uint(const char *what, unsigned long long got, unsigned long long want)
{
	if (got != want) {
		printf("FAIL %s: got %llu, want %llu\n", what, got, want);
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

/* ------------------------------------------------------------------ */
/* Numeric host name recognition                                      */
/* ------------------------------------------------------------------ */

static void
test_digits_dots(void)
{
	struct hostent he;
	struct hostent *result = NULL;
	enum nss_status status = NSS_STATUS_NOTFOUND;
	char *buffer = NULL;
	size_t buffer_size = 0;
	int herr = 0;
	int rc;

	memset(&he, 0, sizeof(he));
	rc = __nss_hostname_digits_dots("127.0.0.1", &he, &buffer,
				       &buffer_size, 0, &result, &status,
				       AF_INET, &herr);
	check_int("digits_dots rc", rc, 1);
	check_int("digits_dots result", result == &he, 1);
	check_int("digits_dots family", he.h_addrtype, AF_INET);
	check_int("digits_dots length", he.h_length, 4);
	if (he.h_addr_list != NULL && he.h_addr_list[0] != NULL)
		check_int("digits_dots address",
			  memcmp(he.h_addr_list[0], "\x7f\x00\x00\x01", 4), 0);
	else {
		printf("FAIL digits_dots address: NULL\n");
		failures++;
	}
	free(buffer);
}

/* ------------------------------------------------------------------ */
/* Hash                                                               */
/* ------------------------------------------------------------------ */

static void
test_hash(void)
{
	/* sdbm hash values, computed independently from glibc's source. */
	check_uint("hash empty", __nss_hash("", 0), 0x0);
	check_uint("hash a", __nss_hash("a", 1), 0x61);
	check_uint("hash abc", __nss_hash("abc", 3), 0x3025f862);
	check_uint("hash passwd", __nss_hash("passwd", 6), 0x8fa2655e);
	check_uint("hash files", __nss_hash("files", 5), 0x5b0d1c77);
	check_uint("hash prefix", __nss_hash("hostsX", 5), 0xfd902f2b);
}

/* ------------------------------------------------------------------ */
/* Database dispatch                                                  */
/* ------------------------------------------------------------------ */

static void
test_database(void)
{
	nss_action_list list = NULL;
	nss_action_list ni;
	void *fct = NULL;
	int rc;

	if (__nss_database_lookup != NULL) {
		check_int("database_lookup passwd rc",
			  __nss_database_lookup("passwd", NULL, NULL, &list),
			  0);
		check_nonnull("database_lookup passwd list", list);

		list = NULL;
		check_int("database_lookup hosts rc",
			  __nss_database_lookup("hosts", NULL, NULL, &list),
			  0);
		check_nonnull("database_lookup hosts list", list);
	} else {
		/*
		 * The glibc fixture only has the GLIBC_2.2.5 compatibility
		 * version, which an unversioned reference cannot bind to.
		 * Under the shim the symbol is unversioned, so dlsym can
		 * reach it.
		 */
		int (*fn)(const char *, const char *, const char *,
			  nss_action_list *);

		*(void **)(&fn) = dlsym(RTLD_DEFAULT, "__nss_database_lookup");
		if (fn != NULL) {
			check_int("database_lookup passwd rc (dlsym)",
				  fn("passwd", NULL, NULL, &list), 0);
			check_nonnull("database_lookup passwd list (dlsym)",
				      list);
			list = NULL;
			check_int("database_lookup hosts rc (dlsym)",
				  fn("hosts", NULL, NULL, &list), 0);
			check_nonnull("database_lookup hosts list (dlsym)",
				      list);
		} else {
			printf("SKIP __nss_database_lookup (legacy versioned symbol)\n");
		}
	}

	/* Override and confirm that the new list is used. */
	check_int("configure passwd files",
		  __nss_configure_lookup("passwd", "files"), 0);
	check_int("database_get passwd", __nss_database_get(nss_database_passwd,
							    &list), 1);
	check_nonnull("passwd list", list);
	check_nonnull("lookup files getpwnam_r",
		      __nss_lookup_function(list, "getpwnam_r"));

	check_int("configure passwd dns",
		  __nss_configure_lookup("passwd", "dns"), 0);
	check_int("database_get passwd 2",
		  __nss_database_get(nss_database_passwd, &list), 1);
	ni = list;
	fct = NULL;
	rc = __nss_lookup(&ni, "getpwnam_r", NULL, &fct);
	check_int("lookup dns getpwnam_r rc", rc, 1);
	check_int("lookup dns getpwnam_r null", fct == NULL, 1);

	/* Restore the normal configuration for later tests. */
	check_int("configure passwd restore",
		  __nss_configure_lookup("passwd", "files"), 0);
}

static void
test_next(void)
{
	nss_action_list list = NULL;
	nss_action_list ni;
	void *fct = NULL;

	check_int("configure hosts files dns",
		  __nss_configure_lookup("hosts", "files dns"), 0);
	check_int("database_get hosts",
		  __nss_database_get(nss_database_hosts, &list), 1);
	check_nonnull("hosts list", list);

	ni = list;
	check_int("lookup gethostbyname2_r",
		  __nss_lookup(&ni, "gethostbyname2_r", NULL, &fct), 0);
	check_nonnull("gethostbyname2_r function", fct);

	/* SUCCESS defaults to RETURN: the lookup stops at the first service. */
	check_int("next2 success",
		  __nss_next2(&ni, "gethostbyname2_r", NULL, &fct,
			      NSS_STATUS_SUCCESS, 0), 1);

	/* NOTFOUND defaults to CONTINUE: move on to dns. */
	fct = NULL;
	check_int("next2 notfound move",
		  __nss_next2(&ni, "gethostbyname2_r", NULL, &fct,
			      NSS_STATUS_NOTFOUND, 0), 0);
	check_nonnull("dns gethostbyname2_r", fct);

	/* Past the last service there is nowhere to go. */
	check_int("next2 notfound end",
		  __nss_next2(&ni, "gethostbyname2_r", NULL, &fct,
			      NSS_STATUS_NOTFOUND, 0), -1);

	/* The legacy three-argument form behaves the same way. */
	ni = list;
	fct = NULL;
	check_int("lookup legacy",
		  __nss_lookup(&ni, "gethostbyname2_r", NULL, &fct), 0);
	if (__nss_next != NULL) {
		fct = NULL;
		check_int("next legacy",
			  __nss_next(&ni, "gethostbyname2_r", &fct,
				     NSS_STATUS_NOTFOUND, 0), 0);
		check_nonnull("next legacy function", fct);
	} else {
		int (*fn)(nss_action_list *, const char *, void **, int, int);

		*(void **)(&fn) = dlsym(RTLD_DEFAULT, "__nss_next");
		if (fn != NULL) {
			fct = NULL;
			check_int("next legacy (dlsym)",
				  fn(&ni, "gethostbyname2_r", &fct,
				     NSS_STATUS_NOTFOUND, 0), 0);
			check_nonnull("next legacy function (dlsym)", fct);
		} else {
			printf("SKIP __nss_next (legacy versioned symbol)\n");
		}
	}
}

/* ------------------------------------------------------------------ */
/* nss_files plumbing                                                 */
/* ------------------------------------------------------------------ */

static void
test_data_plumbing(void)
{
	struct nss_files_per_file_data *data = NULL;
	int err = 0, herr = 0;
	char line[256];

	check_status("data_open passwd",
		     __nss_files_data_open(&data, nss_file_pwent, "/etc/passwd",
					   &err, &herr),
		     NSS_STATUS_SUCCESS);
	check_nonnull("data_open stream", data);
	if (data != NULL) {
		check_nonnull("data stream", data->stream);
		if (data->stream != NULL) {
			check_nonnull("fgets stream",
				      fgets(line, sizeof(line), data->stream));
		}
		__nss_files_data_put(data);
	}

	check_status("data_setent passwd",
		     __nss_files_data_setent(nss_file_pwent, "/etc/passwd"),
		     NSS_STATUS_SUCCESS);
	check_status("data_endent passwd",
		     __nss_files_data_endent(nss_file_pwent),
		     NSS_STATUS_SUCCESS);
}

static void
test_readline(void)
{
	FILE *fp = tmpfile();
	char buf[64];
	off_t offset = 0;
	int rc;

	check_nonnull("tmpfile", fp);
	if (fp == NULL)
		return;
	fputs("   hello\n# comment\n\nworld\n", fp);
	rewind(fp);

	rc = __nss_readline(fp, buf, sizeof(buf), &offset);
	check_int("readline first rc", rc, 0);
	check_str("readline first", buf, "hello\n");

	rc = __nss_readline(fp, buf, sizeof(buf), &offset);
	check_int("readline second rc", rc, 0);
	check_str("readline second", buf, "world\n");

	rc = __nss_readline(fp, buf, sizeof(buf), &offset);
	check_int("readline eof", rc, ENOENT);

	/* Short buffer: the line must be re-readable after ERANGE. */
	rewind(fp);
	rc = __nss_readline(fp, buf, 5, &offset);
	check_int("readline range", rc, ERANGE);
	rc = __nss_readline(fp, buf, sizeof(buf), &offset);
	check_int("readline range retry", rc, 0);
	check_str("readline range retry value", buf, "hello\n");

	/* Parser result translation. */
	check_int("parse result success",
		  __nss_parse_line_result(fp, 0, 1), 0);
	check_int("parse result invalid",
		  __nss_parse_line_result(fp, 0, 0), EINVAL);
	rewind(fp);
	check_int("parse result range",
		  __nss_parse_line_result(fp, 0, -1), ERANGE);
	check_int("parse result range errno", errno, ERANGE);

	fclose(fp);
}

/* ------------------------------------------------------------------ */
/* Netgroup line parser                                               */
/* ------------------------------------------------------------------ */

static void
test_netgroup_parse(void)
{
	char text[] = "grp (host,user,domain) (h2, u2 , d2)";
	struct __netgrent ng;
	char buffer[128];
	int err = 0;
	enum nss_status status;

	memset(&ng, 0, sizeof(ng));
	ng.cursor = text;
	ng.first = 1;

	status = _nss_netgroup_parseline(&ng.cursor, &ng, buffer,
					sizeof(buffer), &err);
	check_status("netgroup group status", status, NSS_STATUS_SUCCESS);
	check_int("netgroup group type", ng.type, group_val);
	if (status == NSS_STATUS_SUCCESS)
		check_str("netgroup group name", ng.val.group, "grp");

	status = _nss_netgroup_parseline(&ng.cursor, &ng, buffer,
					sizeof(buffer), &err);
	check_status("netgroup triple status", status, NSS_STATUS_SUCCESS);
	check_int("netgroup triple type", ng.type, triple_val);
	if (status == NSS_STATUS_SUCCESS) {
		check_str("netgroup triple host", ng.val.triple.host, "host");
		check_str("netgroup triple user", ng.val.triple.user, "user");
		check_str("netgroup triple domain", ng.val.triple.domain,
			  "domain");
	}

	status = _nss_netgroup_parseline(&ng.cursor, &ng, buffer,
					sizeof(buffer), &err);
	check_status("netgroup triple2 status", status, NSS_STATUS_SUCCESS);
	if (status == NSS_STATUS_SUCCESS) {
		check_str("netgroup triple2 host", ng.val.triple.host, "h2");
		check_str("netgroup triple2 user", ng.val.triple.user, "u2");
		check_str("netgroup triple2 domain", ng.val.triple.domain,
			  "d2");
	}

	status = _nss_netgroup_parseline(&ng.cursor, &ng, buffer,
					sizeof(buffer), &err);
	check_status("netgroup end status", status, NSS_STATUS_RETURN);
}

/* ------------------------------------------------------------------ */
/* Ethers forwarding                                                  */
/* ------------------------------------------------------------------ */

static void
test_ethers(void)
{
	char path[] = "/tmp/g2m-ethers-XXXXXX";
	const char *contents = "0:1:2:3:4:5 testhost\n";
	struct etherent ent;
	char buffer[256];
	int err = 0;
	int fd;
	ssize_t n;

	fd = mkstemp(path);
	check_int("mkstemp ok", fd >= 0, 1);
	if (fd < 0)
		return;
	n = write(fd, contents, strlen(contents));
	close(fd);
	check_int("write ethers", n, (long long)strlen(contents));
	setenv("G2M_ETHERS_FILE", path, 1);

	memset(&ent, 0, sizeof(ent));
	check_status("ethers setent", _nss_files_setetherent(),
		     NSS_STATUS_SUCCESS);
	check_status("ethers getent",
		     _nss_files_getetherent_r(&ent, buffer, sizeof(buffer),
					      &err),
		     NSS_STATUS_SUCCESS);
	check_str("ethers name", ent.e_name, "testhost");
	check_uint("ethers octet 0", ent.e_addr.ether_addr_octet[0], 0);
	check_uint("ethers octet 5", ent.e_addr.ether_addr_octet[5], 5);
	check_status("ethers endent", _nss_files_endetherent(),
		     NSS_STATUS_SUCCESS);

	memset(&ent, 0, sizeof(ent));
	check_status("ethers hostton",
		     _nss_files_gethostton_r("testhost", &ent, buffer,
					     sizeof(buffer), &err),
		     NSS_STATUS_SUCCESS);
	check_str("ethers hostton name", ent.e_name, "testhost");

	unsetenv("G2M_ETHERS_FILE");
	unlink(path);
}

int
main(void)
{
	test_hash();
	test_digits_dots();
	test_database();
	test_next();
	test_data_plumbing();
	test_readline();
	test_netgroup_parse();
	test_ethers();

	if (failures != 0) {
		printf("%d FAIL line(s)\n", failures);
		return 1;
	}
	printf("nss_internal: all checks passed\n");
	return 0;
}
