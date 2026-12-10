/*
 * glibc-linked checks for src/lib/rcmd_compat.c.
 *
 * Everything runs against loopback only.  rtime is pointed at
 * 127.0.0.1:37 and must either reach a local time server or fail
 * promptly; the elapsed time is checked so a stuck connect/poll is a
 * test failure rather than a hang.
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
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* Not declared by the public glibc headers. */
extern int ruserpass(const char *host, char **aname, char **apass);
extern int rexecoptions;

/*
 * glibc exports rtime only as rtime@GLIBC_2.2.5 (no default version), so
 * an ordinary reference does not link.  Resolve it at run time instead;
 * the shim's unversioned export is what RTLD_DEFAULT finds under test.
 */
typedef int (*rtime_fn)(struct sockaddr_in *addrp, struct timeval *timep,
			struct timeval *timeout);

static rtime_fn get_rtime(void)
{
	void *p = dlsym(RTLD_DEFAULT, "rtime");
	rtime_fn fn = NULL;

	if (p == NULL)
		p = dlvsym(RTLD_DEFAULT, "rtime", "GLIBC_2.2.5");
	if (p != NULL)
		memcpy(&fn, &p, sizeof(fn));
	return fn;
}

static int failures;

static void check_flag(const char *what, int cond)
{
	if (!cond) {
		printf("FAIL %s\n", what);
		failures++;
	}
}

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

static double monotime(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}


static void test_rcmd_local(void)
{
	char hostbuf[] = "!true";
	char *host = hostbuf;
	char buf[32];
	int fd2 = -2;
	int fd;
	ssize_t n;

	errno = 0;
	fd = rcmd(&host, 0, NULL, NULL, "true", &fd2);
	if (fd < 0) {
		printf("FAIL rcmd local command: fd=%d errno=%d (%s)\n",
		       fd, errno, strerror(errno));
		failures++;
		return;
	}
	check_flag("rcmd local returns valid fd", fd >= 0);
	check_int("rcmd local fd2p", fd2, -1);
	n = read(fd, buf, sizeof(buf));
	check_flag("rcmd local output reaches EOF", n == 0);
	close(fd);
}

static void test_rcmd_badhost(void)
{
	/*
	 * "::1" is a valid IPv6 literal but cannot be resolved for
	 * AF_INET, so getaddrinfo fails without touching the network.
	 */
	char hostbuf[] = "::1";
	char *host = hostbuf;
	int fd2 = -1;
	int fd;

	errno = 0;
	fd = rcmd(&host, htons(514), "nobody", "nobody", "true", &fd2);
	check_int("rcmd unresolvable host fd", fd, -1);
	check_flag("rcmd unresolvable host errno",
		   errno == EINVAL || errno == EHOSTUNREACH);
}

static void test_rtime(void)
{
	struct sockaddr_in addr;
	struct timeval tv, timeout;
	double t0, dt;
	rtime_fn fn = get_rtime();
	int r;

	check_flag("rtime symbol available", fn != NULL);
	if (fn == NULL)
		return;

	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	/* timeout == NULL selects TCP. */
	memset(&tv, 0x5a, sizeof(tv));
	t0 = monotime();
	errno = 0;
	r = fn(&addr, &tv, NULL);
	dt = monotime() - t0;
	if (r == 0) {
		check_flag("rtime tcp plausible time",
			   tv.tv_sec > 1600000000);
		check_int("rtime tcp usec", tv.tv_usec, 0);
	} else {
		check_flag("rtime tcp errno",
			   errno == ECONNREFUSED || errno == ETIMEDOUT ||
			   errno == EHOSTUNREACH);
	}
	check_flag("rtime tcp does not hang", dt < 5.0);

	/* A non-NULL timeout selects UDP. */
	timeout.tv_sec = 1;
	timeout.tv_usec = 0;
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	memset(&tv, 0x5a, sizeof(tv));
	t0 = monotime();
	errno = 0;
	r = fn(&addr, &tv, &timeout);
	dt = monotime() - t0;
	if (r == 0) {
		check_flag("rtime udp plausible time",
			   tv.tv_sec > 1600000000);
		check_int("rtime udp usec", tv.tv_usec, 0);
	} else {
		check_flag("rtime udp errno",
			   errno == ECONNREFUSED || errno == ETIMEDOUT ||
			   errno == EIO || errno == EHOSTUNREACH);
	}
	check_flag("rtime udp does not hang", dt < 5.0);
}

static void test_ruserpass(void)
{
	char template[] = "/tmp/rcmd-netrc-XXXXXX";
	char path[sizeof(template) + 16];
	char netrc[] = "machine testhost login bob password secret\n"
		       "machine otherhost login alice password wonder\n";
	char *dir, *saved_home, *login, *pass;
	int fd, r;

	dir = mkdtemp(template);
	check_flag("ruserpass mkdtemp", dir != NULL);
	if (dir == NULL)
		return;

	(void)snprintf(path, sizeof(path), "%s/.netrc", dir);
	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	check_flag("ruserpass create .netrc", fd >= 0);
	if (fd < 0) {
		rmdir(dir);
		return;
	}
	check_flag("ruserpass write .netrc",
		   write(fd, netrc, sizeof(netrc) - 1) ==
		   (ssize_t)(sizeof(netrc) - 1));
	close(fd);

	saved_home = getenv("HOME");
	saved_home = saved_home ? strdup(saved_home) : NULL;
	setenv("HOME", dir, 1);

	login = NULL;
	pass = NULL;
	errno = 0;
	r = ruserpass("testhost", &login, &pass);
	check_int("ruserpass return", r, 0);
	check_str("ruserpass login", login, "bob");
	check_str("ruserpass password", pass, "secret");
	free(login);
	free(pass);

	/* A host with no machine entry leaves the outputs untouched. */
	login = NULL;
	pass = NULL;
	r = ruserpass("unknownhost", &login, &pass);
	check_int("ruserpass unmatched return", r, 0);
	check_flag("ruserpass unmatched login", login == NULL);
	check_flag("ruserpass unmatched password", pass == NULL);

	/*
	 * A "default" entry is used when no machine matches, as in glibc.
	 * (The shim once stopped at it because its token value was 0, the
	 * same value the tokenizer returns for EOF.)
	 */
	fd = open(path, O_WRONLY | O_TRUNC);
	check_flag("ruserpass rewrite .netrc", fd >= 0);
	if (fd >= 0) {
		static const char defnetrc[] =
			"default login duser password dpass\n";

		check_flag("ruserpass write default .netrc",
			   write(fd, defnetrc, sizeof(defnetrc) - 1) ==
			   (ssize_t)(sizeof(defnetrc) - 1));
		close(fd);
	}
	login = NULL;
	pass = NULL;
	r = ruserpass("unknownhost", &login, &pass);
	check_int("ruserpass default return", r, 0);
	check_str("ruserpass default login", login, "duser");
	check_str("ruserpass default password", pass, "dpass");
	free(login);
	free(pass);

	if (saved_home != NULL)
		setenv("HOME", saved_home, 1);
	else
		unsetenv("HOME");
	free(saved_home);
	unlink(path);
	rmdir(dir);
}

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

/*
 * rexec's stderr channel must listen on a reserved port (512-1023), as
 * glibc's rcmd does.  A forked fake rexec server checks the port the shim
 * announces and connects to it, which also proves the socket is listening.
 * Binding reserved ports needs CAP_NET_BIND_SERVICE, so an unprivileged run
 * reports SKIP; the full check runs as root or in a user+network namespace
 * (unshare -rn, with loopback up).
 */
static void test_rexec_resvport(void)
{
	struct sockaddr_in sin;
	socklen_t slen = sizeof(sin);
	char hostbuf[] = "127.0.0.1";
	char pnum[32], user[32], pass[32], cmd[32];
	int srv, conn, status[2];
	int port = 0, cerr = 0, wstatus = 0;
	pid_t pid;
	ssize_t n;

	srv = socket(AF_INET, SOCK_STREAM, 0);
	check_flag("rexec resvport server socket", srv >= 0);
	if (srv < 0)
		return;
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (bind(srv, (struct sockaddr *)&sin, sizeof(sin)) < 0 ||
	    listen(srv, 1) < 0 ||
	    getsockname(srv, (struct sockaddr *)&sin, &slen) < 0) {
		printf("FAIL rexec resvport server: %s\n", strerror(errno));
		failures++;
		close(srv);
		return;
	}
	if (pipe(status) < 0) {
		printf("FAIL rexec resvport pipe: %s\n", strerror(errno));
		failures++;
		close(srv);
		return;
	}

	alarm(20);
	pid = fork();
	if (pid < 0) {
		printf("FAIL rexec resvport fork: %s\n", strerror(errno));
		failures++;
		close(status[0]);
		close(status[1]);
		close(srv);
		alarm(0);
		return;
	}
	if (pid == 0) {
		char *host = hostbuf;
		int fd, fd2 = -1, e;

		close(status[0]);
		close(srv);
		fd = rexec(&host, sin.sin_port, "tester", "secret", "true",
			   &fd2);
		e = fd < 0 ? errno : 0;
		(void)write(status[1], &e, sizeof(e));
		if (fd >= 0) {
			close(fd);
			if (fd2 >= 0)
				close(fd2);
		}
		_exit(fd >= 0 && fd2 >= 0 ? 0 : 1);
	}

	close(status[1]);
	conn = accept(srv, NULL, NULL);
	close(srv);
	if (conn < 0) {
		printf("FAIL rexec resvport accept: %s\n", strerror(errno));
		failures++;
	} else {
		int connected = 0;

		if (read_cstr(conn, pnum, sizeof(pnum)) == 0) {
			int c, cr;
			struct sockaddr_in peer;

			port = atoi(pnum);
			check_flag("rexec reserved port range",
				   port >= 512 && port <= 1023);
			memset(&peer, 0, sizeof(peer));
			peer.sin_family = AF_INET;
			peer.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
			peer.sin_port = htons((unsigned short)port);
			c = socket(AF_INET, SOCK_STREAM, 0);
			cr = c < 0 ? -1 :
			     connect(c, (struct sockaddr *)&peer,
				     sizeof(peer));
			check_int("rexec stderr channel connect", cr, 0);
			if (c >= 0)
				close(c);
			if (cr < 0)
				kill(pid, SIGKILL);
			else
				connected = 1;
		}
		if (connected) {
			if (read_cstr(conn, user, sizeof(user)) < 0 ||
			    read_cstr(conn, pass, sizeof(pass)) < 0 ||
			    read_cstr(conn, cmd, sizeof(cmd)) < 0) {
				printf("FAIL rexec resvport credentials\n");
				failures++;
			} else {
				check_str("rexec resvport user", user,
					  "tester");
				check_str("rexec resvport pass", pass,
					  "secret");
				check_str("rexec resvport cmd", cmd, "true");
			}
			n = send(conn, "", 1, MSG_NOSIGNAL);
			check_int("rexec resvport status write", n, 1);
		}
		close(conn);
	}

	if (read_exact(status[0], &cerr, sizeof(cerr)) < 0)
		cerr = -1;
	close(status[0]);
	check_flag("rexec resvport child reaped",
		   waitpid(pid, &wstatus, 0) == pid);

	if (port == 0) {
		if (cerr == EACCES || cerr == EPERM) {
			printf("SKIP: rexec reserved port not permitted "
			       "(errno=%d)\n", cerr);
		} else {
			printf("FAIL rexec reserved port: errno=%d (%s)\n",
			       cerr, strerror(cerr));
			failures++;
		}
	} else {
		check_int("rexec resvport child exit",
			  WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) : -1, 0);
	}
	alarm(0);
}

static void test_rexec_refused(void)
{
	char hostbuf[] = "127.0.0.1";
	char *host = hostbuf;
	int fd2 = -1;
	int fd;

	errno = 0;
	fd = rexec(&host, htons(1), "nobody", "x", "true", &fd2);
	if (fd >= 0) {
		printf("FAIL rexec refused: unexpectedly connected\n");
		failures++;
		close(fd);
	} else {
		check_int("rexec refused errno", errno, ECONNREFUSED);
	}
}

static void test_rexecoptions(void)
{
	check_int("rexecoptions default", rexecoptions, 0);
	rexecoptions = 42;
	check_int("rexecoptions writable", rexecoptions, 42);
	rexecoptions = 0;
}

int main(void)
{
	test_rcmd_local();
	test_rcmd_badhost();
	test_rtime();
	test_ruserpass();
	test_rexec_resvport();
	test_rexec_refused();
	test_rexecoptions();

	if (failures != 0) {
		printf("%d check(s) failed\n", failures);
		return 1;
	}
	printf("all rcmd_compat checks passed\n");
	return 0;
}
