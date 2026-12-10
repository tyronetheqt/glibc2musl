/*
 * glibc-linked checks for the remote-command compatibility layer in
 * src/lib/rcmd_compat.c beyond tests/rcmd_compat.c.
 *
 * Covers:
 *   - rcmd_af argument validation, name-resolution failures and the
 *     reserved-port failure path (the full remote rcmd path needs
 *     CAP_NET_BIND_SERVICE and is exercised by tests/rcmd_compat.c when
 *     the environment permits it);
 *   - a fake local exec daemon driving rexec's success and failure
 *     paths (status byte, error message, early close, missing reply,
 *     stderr-channel request);
 *   - ruserpass parsing of .netrc: quoted/escaped tokens, default and
 *     machine entries, login mismatch, insecure permissions, ignored
 *     keywords, EOF inside a token and a read-error stream;
 *   - rtime's argument and connection-error paths.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

extern int rcmd_af(char **, unsigned short, const char *, const char *,
		   const char *, int *, sa_family_t);
extern int rexec_af(char **, int, const char *, const char *, const char *,
		   int *, sa_family_t);
extern int ruserpass(const char *, char **, char **);

typedef int (*rtime_fn)(struct sockaddr_in *, struct timeval *,
			struct timeval *);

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

static void check_flag(const char *what, int cond)
{
	if (!cond) {
		printf("FAIL %s\n", what);
		failures++;
	}
}

/* ---- fake exec daemon ------------------------------------------------ */

struct rexec_srv {
	int listen_fd;
	int mode;		/* 0 ok, 1 error status, 2 close at once, 3 no reply */
	char user[64], pass[64], cmd[64];
	int initial_seen;
	int accepted;
	pthread_t thread;
};

static int read_exact(int fd, void *buf, size_t len)
{
	char *p = buf;
	size_t done = 0;

	while (done < len) {
		ssize_t n = read(fd, p + done, len - done);

		if (n <= 0)
			return -1;
		done += (size_t)n;
	}
	return 0;
}

static int read_cstr(int fd, char *buf, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++) {
		ssize_t n = read(fd, &buf[i], 1);

		if (n != 1)
			return -1;
		if (buf[i] == '\0')
			return 0;
	}
	return -1;
}

static void *rexec_server(void *arg)
{
	struct rexec_srv *srv = arg;
	int c;
	char one;

	c = accept(srv->listen_fd, NULL, NULL);
	if (c < 0)
		return NULL;
	srv->accepted = 1;
	if (srv->mode == 2) {
		close(c);
		return NULL;
	}
	if (srv->mode != 4) {
		/* fd2p == NULL clients announce themselves with one byte. */
		if (read(c, &one, 1) == 1)
			srv->initial_seen = 1;
		if (read_cstr(c, srv->user, sizeof srv->user) < 0
		    || read_cstr(c, srv->pass, sizeof srv->pass) < 0
		    || read_cstr(c, srv->cmd, sizeof srv->cmd) < 0) {
			close(c);
			return NULL;
		}
	}
	if (srv->mode == 0)
		(void)write(c, "", 1);
	else if (srv->mode == 1)
		(void)write(c, "\1denied\n", 8);
	close(c);
	return NULL;
}

static int server_start(struct rexec_srv *srv, int mode)
{
	struct sockaddr_in sin;
	socklen_t slen = sizeof(sin);

	memset(srv, 0, sizeof *srv);
	srv->mode = mode;
	srv->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
	if (srv->listen_fd < 0)
		return -1;
	memset(&sin, 0, sizeof sin);
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (bind(srv->listen_fd, (struct sockaddr *)&sin, sizeof sin) < 0
	    || listen(srv->listen_fd, 1) < 0
	    || getsockname(srv->listen_fd, (struct sockaddr *)&sin, &slen) < 0) {
		close(srv->listen_fd);
		return -1;
	}
	if (pthread_create(&srv->thread, NULL, rexec_server, srv) != 0) {
		close(srv->listen_fd);
		return -1;
	}
	return ntohs(sin.sin_port);
}

static void server_finish(struct rexec_srv *srv)
{
	pthread_join(srv->thread, NULL);
	close(srv->listen_fd);
}

static char netrc_home[64];
static char *saved_netrc_home;
static int netrc_home_made;

static void netrc_home_push(const char *text)
{
	char path[128];
	int fd;

	if (!netrc_home_made) {
		strcpy(netrc_home, "/tmp/g2m-rexec-netrc-XXXXXX");
		if (mkdtemp(netrc_home) == NULL)
			return;
		netrc_home_made = 1;
	}
	saved_netrc_home = getenv("HOME") ? strdup(getenv("HOME")) : NULL;
	setenv("HOME", netrc_home, 1);
	snprintf(path, sizeof path, "%s/.netrc", netrc_home);
	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd >= 0) {
		(void)write(fd, text, strlen(text));
		close(fd);
	}
}

static void netrc_home_pop(void)
{
	if (saved_netrc_home != NULL)
		setenv("HOME", saved_netrc_home, 1);
	else
		unsetenv("HOME");
	free(saved_netrc_home);
	saved_netrc_home = NULL;
}

static void test_rexec(void)
{
	struct rexec_srv srv;
	char hostbuf[64];
	char *host;
	int port, fd, fd2;

	/* Successful exchange, explicit credentials. */
	port = server_start(&srv, 0);
	check_flag("rexec server start", port > 0);
	if (port > 0) {
		snprintf(hostbuf, sizeof hostbuf, "127.0.0.1");
		host = hostbuf;
		fd = rexec_af(&host, htons((unsigned short)port), "tester",
			     "secret", "true", NULL, AF_INET);
		check_flag("rexec success fd", fd >= 0);
		if (fd >= 0)
			close(fd);
		server_finish(&srv);
		check_int("rexec server accepted", srv.accepted, 1);
		check_int("rexec initial byte", srv.initial_seen, 1);
		check_str("rexec user", srv.user, "tester");
		check_str("rexec pass", srv.pass, "secret");
		check_str("rexec cmd", srv.cmd, "true");
	}

	/* NULL credentials are sent as empty strings. */
	port = server_start(&srv, 0);
	if (port > 0) {
		snprintf(hostbuf, sizeof hostbuf, "127.0.0.1");
		host = hostbuf;
		fd = rexec(&host, htons((unsigned short)port), NULL, NULL,
			   NULL, NULL);
		check_flag("rexec null creds fd", fd >= 0);
		if (fd >= 0)
			close(fd);
		server_finish(&srv);
		check_str("rexec null user", srv.user, "");
		check_str("rexec null pass", srv.pass, "");
		check_str("rexec null cmd", srv.cmd, "");
	}

	/* Credentials filled from ~/.netrc are freed after a success. */
	netrc_home_push("machine localhost login netuser password netpass\n"
			"machine 127.0.0.1 login netuser password netpass\n");
	port = server_start(&srv, 0);
	if (port > 0) {
		snprintf(hostbuf, sizeof hostbuf, "localhost");
		host = hostbuf;
		fd = rexec(&host, htons((unsigned short)port), NULL, NULL,
			   "cmd", NULL);
		check_flag("rexec netrc fd", fd >= 0);
		if (fd >= 0)
			close(fd);
		server_finish(&srv);
		check_str("rexec netrc user", srv.user, "netuser");
		check_str("rexec netrc pass", srv.pass, "netpass");
	}

	/* A failed connection also frees the netrc credentials. */
	snprintf(hostbuf, sizeof hostbuf, "localhost");
	host = hostbuf;
	errno = 0;
	fd = rexec(&host, htons(1), NULL, NULL, "cmd", NULL);
	check_int("rexec netrc refused", fd, -1);
	netrc_home_pop();

	/* The server rejects the command with a status byte and message. */
	port = server_start(&srv, 1);
	if (port > 0) {
		snprintf(hostbuf, sizeof hostbuf, "127.0.0.1");
		host = hostbuf;
		fd = rexec(&host, htons((unsigned short)port), "u", "p", "c",
			   NULL);
		check_int("rexec rejected", fd, -1);
		server_finish(&srv);
	}

	/* The server closes before reading: the write fails. */
	netrc_home_push("machine localhost login nu password np\n"
			"machine 127.0.0.1 login nu password np\n");
	port = server_start(&srv, 2);
	if (port > 0) {
		snprintf(hostbuf, sizeof hostbuf, "127.0.0.1");
		host = hostbuf;
		fd = rexec(&host, htons((unsigned short)port), NULL, NULL,
			   "c", NULL);
		check_int("rexec early close", fd, -1);
		server_finish(&srv);
	}
	netrc_home_pop();

	/* The server never sends the status byte: EOF is an error. */
	port = server_start(&srv, 3);
	if (port > 0) {
		snprintf(hostbuf, sizeof hostbuf, "127.0.0.1");
		host = hostbuf;
		fd = rexec(&host, htons((unsigned short)port), "u", "p", "c",
			   NULL);
		check_int("rexec no status", fd, -1);
		server_finish(&srv);
	}

	/*
	 * Requesting the stderr channel binds a reserved port.  Without
	 * CAP_NET_BIND_SERVICE that fails after the main connection; with
	 * it the fake server's mode 4 path is enough to see the attempt.
	 */
	port = server_start(&srv, 4);
	if (port > 0) {
		snprintf(hostbuf, sizeof hostbuf, "127.0.0.1");
		host = hostbuf;
		fd2 = -1;
		errno = 0;
		fd = rexec(&host, htons((unsigned short)port), "u", "p", "c",
			   &fd2);
		if (fd < 0) {
			check_flag("rexec fd2p failure errno",
				   errno == EACCES || errno == EPERM);
			check_int("rexec fd2p untouched", fd2, -1);
		} else {
			close(fd);
			if (fd2 >= 0)
				close(fd2);
		}
		server_finish(&srv);
	}

	/* Family mismatch and unresolvable names fail in getaddrinfo. */
	snprintf(hostbuf, sizeof hostbuf, "127.0.0.1");
	host = hostbuf;
	errno = 0;
	fd = rexec_af(&host, htons(1), "u", "p", "c", NULL, AF_INET6);
	check_int("rexec family mismatch", fd, -1);
	check_flag("rexec family mismatch errno",
		   errno == EHOSTUNREACH || errno == EINVAL);

	host = (char *)"256.256.256.256";
	errno = 0;
	fd = rexec(&host, htons(1), "u", "p", "c", NULL);
	check_int("rexec bad host", fd, -1);
	check_int("rexec bad host errno", errno, EINVAL);
}

/* ---- rcmd argument and failure paths --------------------------------- */

static void test_rcmd_errors(void)
{
	char hostbuf[64];
	char *host;
	char *nullhost = NULL;
	int fd2;

	errno = 0;
	check_int("rcmd_af bad family",
		  rcmd_af(&nullhost, 0, "u", "r", "c", NULL, AF_UNIX), -1);
	check_int("rcmd_af bad family errno", errno, EAFNOSUPPORT);

	errno = 0;
	check_int("rcmd_af null ahost",
		  rcmd_af(NULL, 0, "u", "r", "c", NULL, AF_INET), -1);
	check_int("rcmd_af null ahost errno", errno, EINVAL);

	errno = 0;
	check_int("rcmd_af null host",
		  rcmd_af(&nullhost, 0, "u", "r", "c", NULL, AF_INET), -1);
	check_int("rcmd_af null host errno", errno, EINVAL);

	host = (char *)"256.256.256.256";
	errno = 0;
	check_int("rcmd_af bad host",
		  rcmd_af(&host, 0, "u", "r", "c", NULL, AF_INET), -1);
	check_int("rcmd_af bad host errno", errno, EINVAL);

	/* A resolvable host reaches the reserved-port bind, which an
	 * unprivileged process cannot satisfy; a privileged one gets a
	 * connection refusal on the unreachable port instead. */
	snprintf(hostbuf, sizeof hostbuf, "127.0.0.1");
	host = hostbuf;
	errno = 0;
	fd2 = -1;
	check_int("rcmd_af reserved port",
		  rcmd_af(&host, htons(1), "u", "r", "c", &fd2, AF_INET),
		  -1);
	check_flag("rcmd_af reserved port errno",
		   errno == EACCES || errno == EPERM || errno == EAGAIN
		   || errno == ECONNREFUSED);
	check_int("rcmd_af fd2p untouched", fd2, -1);

	/* Local '!' commands: fd2p is always -1 and the host is updated. */
	{
		char localbuf[] = "!echo g2m-rcmd-ext";
		char *local = localbuf;

		fd2 = 1234;
		check_flag("rcmd local fd",
			   rcmd(&local, 0, "u", "r", "echo g2m-rcmd-ext",
				&fd2) >= 0);
		check_int("rcmd local fd2p", fd2, -1);
		check_str("rcmd local host updated", local,
			  "echo g2m-rcmd-ext");
	}

	/* '!' with an empty remainder falls back to the command argument. */
	{
		char localbuf[] = "!";
		char *local = localbuf;
		char out[64];
		ssize_t n;
		int fd = rcmd(&local, 0, NULL, NULL, "echo g2m-fallback", NULL);

		check_flag("rcmd local fallback fd", fd >= 0);
		if (fd >= 0) {
			n = read(fd, out, sizeof out - 1);
			if (n > 0)
				out[n] = '\0';
			else
				out[0] = '\0';
			check_flag("rcmd local fallback output",
				   strstr(out, "g2m-fallback") != NULL);
			close(fd);
		}
	}
}

/* ---- ruserpass ------------------------------------------------------- */

static char *home_dir;

static int write_netrc(const char *text, mode_t mode)
{
	char path[512];
	int fd;

	snprintf(path, sizeof path, "%s/.netrc", home_dir);
	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
	if (fd < 0)
		return -1;
	if (write(fd, text, strlen(text)) != (ssize_t)strlen(text)) {
		close(fd);
		return -1;
	}
	close(fd);
	chmod(path, mode);
	return 0;
}

static void netrc_case(const char *what, const char *text, mode_t mode,
		       const char *host, int want_rc, const char *want_login,
		       const char *want_pass)
{
	char *login = NULL, *pass = NULL;
	int rc;

	if (write_netrc(text, mode) < 0) {
		printf("FAIL %s: cannot write .netrc\n", what);
		failures++;
		return;
	}
	rc = ruserpass(host, &login, &pass);
	check_int(what, rc, want_rc);
	if (want_rc == 0) {
		check_str(what, login, want_login);
		check_str(what, pass, want_pass);
	}
	free(login);
	free(pass);
}

static void test_ruserpass(void)
{
	char template[] = "/tmp/g2m-netrc-ext-XXXXXX";
	char path[512];
	char *saved_home = getenv("HOME") ? strdup(getenv("HOME")) : NULL;
	char hostname[256], *domain;
	char fullhost[512];

	home_dir = mkdtemp(template);
	check_flag("netrc mkdtemp", home_dir != NULL);
	if (home_dir == NULL)
		return;
	check_int("netrc HOME", setenv("HOME", home_dir, 1), 0);

	/* Missing HOME is an error. */
	unsetenv("HOME");
	{
		char *l = NULL, *p = NULL;

		check_int("ruserpass no HOME", ruserpass("h", &l, &p), -1);
	}
	check_int("netrc HOME restore", setenv("HOME", home_dir, 1), 0);

	/* Missing file succeeds and leaves the outputs alone. */
	{
		char *l = NULL, *p = NULL;

		check_int("ruserpass no .netrc", ruserpass("h", &l, &p), 0);
		check_str("ruserpass no .netrc login", l, NULL);
		check_str("ruserpass no .netrc pass", p, NULL);
	}

	netrc_case("netrc plain", "machine h login bob password secret\n",
		   0600, "h", 0, "bob", "secret");
	netrc_case("netrc case-insensitive", "machine HoSt login bob\n",
		   0600, "host", 0, "bob", NULL);
	/*
	 * A "default" entry applies when no machine entry matches.  This
	 * regressed once because the shim's "default" token was 0, the same
	 * value the tokenizer returns at EOF, so the entry was never seen.
	 */
	netrc_case("netrc default",
		   "default login duser password dpass\n",
		   0600, "anything", 0, "duser", "dpass");
	/* An unmatched machine entry first does not hide the default one. */
	netrc_case("netrc default after unmatched machine",
		   "machine otherhost login x password y\n"
		   "default login duser password dpass\n",
		   0600, "anything", 0, "duser", "dpass");
	netrc_case("netrc quoted and escaped",
		   "machine h login \"bo\\b\" password \"s\\ecret\"\n",
		   0600, "h", 0, "bob", "secret");
	netrc_case("netrc quoted escape at EOF",
		   "machine h login \"abc\\", 0600, "h", 0, "abc", NULL);
	netrc_case("netrc bare escape at EOF",
		   "machine h login abc\\", 0600, "h", 0, "abc", NULL);
	netrc_case("netrc comma separators",
		   "machine,h,login,bob,password,secret\n",
		   0600, "h", 0, "bob", "secret");
	netrc_case("netrc empty password",
		   "machine h login bob password \"\"\n",
		   0600, "h", 0, "bob", NULL);
	netrc_case("netrc login mismatch same machine",
		   "machine h login alice login bob\n",
		   0600, "h", 0, "alice", NULL);
	netrc_case("netrc empty quoted login",
		   "machine h login \"\" password p\n",
		   0600, "h", 0, NULL, "p");
	netrc_case("netrc machine without name",
		   "machine\n", 0600, "h", 0, NULL, NULL);
	netrc_case("netrc login mismatch",
		   "machine h login alice\nmachine h login bob\n",
		   0600, "h", 0, "alice", NULL);
	netrc_case("netrc unknown keyword",
		   "machine h frobnicate x login bob\n",
		   0600, "h", 0, "bob", NULL);
	netrc_case("netrc account and macdef",
		   "machine h account acct macdef m login bob password p\n",
		   0600, "h", 0, "bob", "p");

	/* Insecure permissions block a password for a non-anonymous login. */
	netrc_case("netrc insecure password",
		   "machine h login bob password secret\n",
		   0644, "h", -1, NULL, NULL);
	/* ... but anonymous logins are exempt. */
	{
		char *l = NULL, *p = NULL;

		check_int("netrc insecure write",
			   write_netrc("machine h login anonymous password x\n",
				       0644), 0);
		check_int("netrc anonymous", ruserpass("h", &l, &p), 0);
		check_str("netrc anonymous login", l, "anonymous");
		check_str("netrc anonymous pass", p, "x");
		free(l);
		free(p);
	}

	/* A directory named .netrc makes the stream report a read error. */
	{
		char *l = NULL, *p = NULL;

		snprintf(path, sizeof path, "%s/.netrc", home_dir);
		unlink(path);
		check_int("netrc mkdir", mkdir(path, 0700), 0);
		check_int("ruserpass directory .netrc",
			  ruserpass("h", &l, &p), 0);
		rmdir(path);
	}

	/* The domain-matching branch: host FOO.<local domain> matches
	 * "machine foo". */
	if (gethostname(hostname, sizeof hostname) == 0) {
		hostname[sizeof hostname - 1] = '\0';
		domain = strchr(hostname, '.');
		if (domain != NULL && domain[1] != '\0') {
			snprintf(fullhost, sizeof fullhost, "foo%s", domain);
			netrc_case("netrc domain match",
				   "machine foo login domuser password dompass\n",
				   0600, fullhost, 0, "domuser", "dompass");
		}
	}

	if (saved_home != NULL)
		setenv("HOME", saved_home, 1);
	else
		unsetenv("HOME");
	free(saved_home);
	rmdir(home_dir);
}

/* ---- rtime ----------------------------------------------------------- */

static void test_rtime(void)
{
	struct sockaddr_in sin;
	struct timeval tv, timeout;
	union { void *obj; rtime_fn fn; } u;

	u.obj = dlsym(RTLD_DEFAULT, "rtime");
	if (u.fn == NULL) {
		printf("SKIP rtime not exported\n");
		return;
	}
	memset(&sin, 0, sizeof sin);
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	errno = 0;
	check_int("rtime null addr", u.fn(NULL, &tv, NULL), -1);
	check_int("rtime null addr errno", errno, EINVAL);
	errno = 0;
	check_int("rtime null time", u.fn(&sin, NULL, NULL), -1);
	check_int("rtime null time errno", errno, EINVAL);

	/* TCP to a closed port: connect fails. */
	errno = 0;
	check_int("rtime tcp refused", u.fn(&sin, &tv, NULL), -1);
	check_flag("rtime tcp refused errno",
		   errno == ECONNREFUSED || errno == ETIMEDOUT
		   || errno == EHOSTUNREACH);

	/* UDP with a zero timeout: poll expires immediately. */
	memset(&timeout, 0, sizeof timeout);
	errno = 0;
	check_int("rtime udp timeout", u.fn(&sin, &tv, &timeout), -1);
	check_int("rtime udp timeout errno", errno, ETIMEDOUT);
	check_int("rtime sets service port", ntohs(sin.sin_port), 37);
}

int main(void)
{
	signal(SIGPIPE, SIG_IGN);

	test_rexec();
	test_rcmd_errors();
	test_ruserpass();
	test_rtime();

	if (failures != 0) {
		printf("rcmd_ext: %d failure(s)\n", failures);
		return 1;
	}
	printf("rcmd_ext: all checks passed\n");
	return 0;
}
