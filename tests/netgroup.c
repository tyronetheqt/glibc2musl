/*
 * glibc-linked checks for src/lib/netgroup.c.
 *
 * The netgroup database is redirected with G2M_NETGROUP_FILE so the test
 * never touches /etc/netgroup.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <pwd.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef MAXNETNAMELEN
#define MAXNETNAMELEN 255
#endif

/*
 * The netname entry points are not exported at their default symbol
 * version by the glibc test fixture, so resolve them dynamically.  At
 * runtime the shim's unversioned exports are what we normally get.
 */
typedef int (*host2netname_fn)(char *, const char *, const char *);
typedef int (*user2netname_fn)(char *, const unsigned int, const char *);
typedef int (*netname2host_fn)(const char *, char *, const int);
typedef int (*netname2user_fn)(const char *, unsigned int *, unsigned int *,
			       int *, unsigned int *);
typedef int (*getnetname_fn)(char *);

static void *netname_sym(const char *name)
{
	void *p = dlsym(RTLD_DEFAULT, name);

	if (!p)
		p = dlvsym(RTLD_DEFAULT, name, "GLIBC_2.2.5");
	return p;
}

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
	if ((!got || !want) ? got != want : strcmp(got, want) != 0) {
		printf("FAIL %s: got %s, want %s\n", what,
		       got ? got : "(null)", want ? want : "(null)");
		failures++;
	}
}

static void check_flag(const char *what, int cond)
{
	if (!cond) {
		printf("FAIL %s\n", what);
		failures++;
	}
}


static int write_file(const char *path, const char *data)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	size_t len = strlen(data);

	if (fd < 0)
		return -1;
	if (write(fd, data, len) != (ssize_t)len) {
		close(fd);
		return -1;
	}
	close(fd);
	return 0;
}

static int make_temp(char *path, size_t size, const char *name)
{
	const char *dir = getenv("TMPDIR");
	int fd;

	if (!dir || !*dir)
		dir = "/tmp";
	if ((size_t)snprintf(path, size, "%s/%s-XXXXXX", dir, name) >= size)
		return -1;
	fd = mkstemp(path);
	return fd;
}

struct triple {
	const char *host;
	const char *user;
	const char *domain;
};

static const struct triple grp_expected[] = {
	{ "h1", "u1", "d1" },
	{ "h2", "-", "d2" },
	{ "h3", NULL, "d3" },
	{ "h4", "u4", "d4" },
};

static void check_triple(const char *what, int idx, const char *h,
			 const char *u, const char *d)
{
	const struct triple *e = &grp_expected[idx];

	check_str(what, h, e->host);
	check_str(what, u, e->user);
	check_str(what, d, e->domain);
}

static void test_iteration(const char *path)
{
	char *h = NULL, *u = NULL, *d = NULL;
	int i, r;

	setenv("G2M_NETGROUP_FILE", path, 1);

	check_int("setnetgrent grp1", setnetgrent("grp1"), 1);
	for (i = 0; i < (int)(sizeof(grp_expected) / sizeof(grp_expected[0]));
	     i++) {
		r = getnetgrent(&h, &u, &d);
		check_int("getnetgrent returns entry", r, 1);
		if (r)
			check_triple("getnetgrent triple", i, h, u, d);
	}
	check_int("getnetgrent ends", getnetgrent(&h, &u, &d), 0);

	/* Reentrant form with a too-small buffer must report ERANGE and
	 * not consume the entry. */
	check_int("setnetgrent again", setnetgrent("grp1"), 1);
	{
		char tiny[1];
		char big[1024];

		errno = 0;
		r = getnetgrent_r(&h, &u, &d, tiny, sizeof(tiny));
		check_int("getnetgrent_r tiny returns 0", r, 0);
		check_int("getnetgrent_r tiny errno", errno, ERANGE);
		r = getnetgrent_r(&h, &u, &d, big, sizeof(big));
		check_int("getnetgrent_r retry", r, 1);
		if (r)
			check_triple("getnetgrent_r retry triple", 0, h, u, d);
	}

	endnetgrent();
	check_int("endnetgrent stops", getnetgrent(&h, &u, &d), 0);
	check_int("endnetgrent stops (r)", getnetgrent_r(&h, &u, &d,
							  (char[64]){ 0 }, 64),
		  0);
}

static void test_cycle(const char *path)
{
	char *h = NULL, *u = NULL, *d = NULL;
	int count = 0;

	check_int("write cycle", write_file(path,
					    "loop (ch,cu,cd) loop\n"), 0);
	setenv("G2M_NETGROUP_FILE", path, 1);
	check_int("setnetgrent cycle", setnetgrent("loop"), 1);
	while (getnetgrent(&h, &u, &d))
		count++;
	check_int("cycle expands to one triple", count, 1);
	check_int("cycle terminates", count < 100, 1);
	endnetgrent();
}

static void test_depth(const char *path)
{
	char data[8192];
	size_t off = 0;
	char *h = NULL, *u = NULL, *d = NULL;
	int i, count = 0;

	for (i = 0; i < 40; i++) {
		char line[64];
		int n;

		if (i < 39)
			n = snprintf(line, sizeof(line),
				     "d%d (h%d,u%d,d%d) d%d\n", i, i, i, i,
				     i + 1);
		else
			n = snprintf(line, sizeof(line),
				     "d%d (h%d,u%d,d%d)\n", i, i, i, i);
		if (n < 0 || (size_t)n >= sizeof(line)
		    || off + (size_t)n >= sizeof(data))
			break;
		memcpy(data + off, line, (size_t)n);
		off += (size_t)n;
	}
	data[off] = '\0';
	check_int("write depth", write_file(path, data), 0);
	setenv("G2M_NETGROUP_FILE", path, 1);
	errno = 0;
	check_int("setnetgrent depth", setnetgrent("d0"), 1);
	check_int("depth limit reports ELOOP", errno, ELOOP);
	while (getnetgrent(&h, &u, &d))
		count++;
	check_flag("depth expansion is bounded", count > 0 && count < 40);
	endnetgrent();
}

static void test_malformed(const char *path)
{
	char *h = NULL, *u = NULL, *d = NULL;
	char group[8];
	int i, count;

	/* Each line exercises a different failure point in the triple
	 * parser: wrong separator, missing ')', truncation after a field. */
	check_int("write malformed", write_file(path,
		"m0 (h1 u1,d1)\n"
		"m1 (h2,u2,d2\n"
		"m2 (h3,u3 d3)\n"
		"m3 (h4,\n"
		"m4 (h5,u5,\n"
		"m5 (\n"
		"m6 (h6,,d6) (ok,ok,ok)\n"), 0);
	setenv("G2M_NETGROUP_FILE", path, 1);

	for (i = 0; i < 6; i++) {
		snprintf(group, sizeof(group), "m%d", i);
		count = 0;
		check_int("setnetgrent malformed", setnetgrent(group), 1);
		while (getnetgrent(&h, &u, &d))
			count++;
		check_int("malformed line yields no triples", count, 0);
		endnetgrent();
	}

	count = 0;
	check_int("setnetgrent after malformed", setnetgrent("m6"), 1);
	while (getnetgrent(&h, &u, &d))
		count++;
	check_int("valid triples after malformed", count, 2);
	endnetgrent();
}

static void test_netnames(void)
{
	host2netname_fn host2netname =
		(host2netname_fn)netname_sym("host2netname");
	user2netname_fn user2netname =
		(user2netname_fn)netname_sym("user2netname");
	netname2host_fn netname2host =
		(netname2host_fn)netname_sym("netname2host");
	netname2user_fn netname2user =
		(netname2user_fn)netname_sym("netname2user");
	getnetname_fn getnetname =
		(getnetname_fn)netname_sym("getnetname");
	char nn[MAXNETNAMELEN + 1], host[256];
	unsigned int uid = 0, gid = 0, glist[8] = { 0 };
	int glen = -1;

	if (!host2netname || !user2netname || !netname2host
	    || !netname2user || !getnetname) {
		puts("SKIP netname (symbols not resolvable)");
		return;
	}

	check_int("host2netname", host2netname(nn, "somehost.example.com",
					      NULL), 1);
	check_flag("host2netname nonempty", nn[0] != '\0');
	check_flag("host2netname prefix",
		   strncmp(nn, "unix.somehost@", 14) == 0);
	check_int("netname2host", netname2host(nn, host,
					       (int)sizeof(host) - 1), 1);
	check_str("netname host round trip", host, "somehost");

	check_int("host2netname explicit domain",
		  host2netname(nn, "plainhost", "example.org"), 1);
	check_str("host2netname explicit domain value", nn,
		  "unix.plainhost@example.org");
	check_int("netname2host explicit domain",
		  netname2host(nn, host, (int)sizeof(host) - 1), 1);
	check_str("netname2host explicit domain value", host, "plainhost");

	check_int("user2netname", user2netname(nn, (unsigned int)getuid(),
					      "example.com"), 1);
	check_flag("user2netname nonempty", nn[0] != '\0');

	/* Boundary of the length check: with the "unix" opsys prefix a
	   domain of 236 bytes fits, 237 does not.  The value must be the
	   exact snprintf result, not a truncated one. */
	{
		char domain[MAXNETNAMELEN + 2];
		char want[MAXNETNAMELEN + 1];
		char bn[MAXNETNAMELEN + 1];
		int n;

		memset(domain, 'd', sizeof domain - 1);
		domain[sizeof domain - 1] = '\0';
		bn[0] = '\0';
		check_int("user2netname 237-byte domain",
			  user2netname(bn, 12345, domain), 0);

		domain[236] = '\0';
		n = snprintf(want, sizeof want, "unix.%d@%s", 12345, domain);
		check_int("user2netname 236-byte domain",
			  user2netname(bn, 12345, domain), 1);
		check_flag("user2netname boundary fits",
			   n > 0 && n <= MAXNETNAMELEN);
		check_str("user2netname boundary value", bn, want);
	}

	check_int("netname2user", netname2user(nn, &uid, &gid, &glen, glist),
		  1);
	check_int("netname2user uid", uid, (unsigned int)getuid());
	check_int("netname2user gidlen", glen, 1);
	check_int("netname2user gid", glist[0], gid);

	nn[0] = '\0';
	check_int("getnetname", getnetname(nn), 1);
	check_flag("getnetname nonempty", nn[0] != '\0');
}

static void test_ruserok(void)
{
	char dir[] = "/tmp/g2m-rhosts-XXXXXX";
	char rhosts[256];
	char *oldhome;

	if (!mkdtemp(dir)) {
		puts("FAIL mkdtemp rhosts");
		failures++;
		return;
	}
	oldhome = getenv("HOME") ? strdup(getenv("HOME")) : NULL;
	setenv("HOME", dir, 1);
	snprintf(rhosts, sizeof(rhosts), "%s/.rhosts", dir);

	check_int("write .rhosts",
		  write_file(rhosts, "g2m-peer.example g2m-remote\n"), 0);
	check_int("ruserok matching user",
		  ruserok("g2m-peer.example", 0, "g2m-remote", "g2m-local"),
		  0);
	check_int("ruserok wrong remote user",
		  ruserok("g2m-peer.example", 0, "someone-else",
			  "g2m-local"), -1);
	check_int("ruserok wrong host",
		  ruserok("other.invalid", 0, "g2m-remote", "g2m-local"),
		  -1);

	check_int("write .rhosts bare host",
		  write_file(rhosts, "g2m-peer.example\n"), 0);
	check_int("ruserok bare host same user",
		  ruserok("g2m-peer.example", 0, "same", "same"), 0);
	check_int("ruserok bare host other user",
		  ruserok("g2m-peer.example", 0, "other", "same"), -1);

	unlink(rhosts);
	rmdir(dir);
	if (oldhome) {
		setenv("HOME", oldhome, 1);
		free(oldhome);
	} else {
		unsetenv("HOME");
	}
}

int main(void)
{
	char path[256];
	int fd;

	fd = make_temp(path, sizeof(path), "g2m-netgroup");
	if (fd < 0) {
		puts("FAIL mkstemp netgroup");
		return 1;
	}
	close(fd);

	/* Nested group, a '-' wildcard and an empty wildcard field. */
	if (write_file(path,
		       "# comment\n"
		       "grp1 (h1,u1,d1) (h2,-,d2) (h3, ,d3) nested\n"
		       "nested (h4,u4,d4)\n") != 0) {
		puts("FAIL write netgroup");
		unlink(path);
		return 1;
	}
	test_iteration(path);
	test_cycle(path);
	test_depth(path);
	test_malformed(path);
	unlink(path);

	test_netnames();
	test_ruserok();

	if (failures)
		printf("%d failure(s)\n", failures);
	else
		puts("netgroup OK");
	return failures != 0;
}
