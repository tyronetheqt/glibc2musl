/*
 * glibc-linked checks for src/lib/rcmd_compat.c.
 *
 * Everything runs against loopback only.  rtime is pointed at
 * 127.0.0.1:37 and must either reach a local time server or fail
 * promptly; the elapsed time is checked so a stuck connect/poll is a
 * test failure rather than a hang.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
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

/* ------------------------------------------------------------------ */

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

	if (saved_home != NULL)
		setenv("HOME", saved_home, 1);
	else
		unsetenv("HOME");
	free(saved_home);
	unlink(path);
	rmdir(dir);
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
	test_rexec_refused();
	test_rexecoptions();

	if (failures != 0) {
		printf("%d check(s) failed\n", failures);
		return 1;
	}
	printf("all rcmd_compat checks passed\n");
	return 0;
}
