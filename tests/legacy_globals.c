/*
 * glibc-linked checks for src/lib/legacy_globals.c.
 *
 * The shim exports several objects whose names have no default symbol
 * version in glibc, so they are looked up with dlsym instead of creating
 * link-time references (this also avoids copy relocations in the test).
 * Functions that modern headers no longer declare are fetched the same
 * way.
 */
#define _GNU_SOURCE
#include <aio.h>
#include <dlfcn.h>
#include <errno.h>
#include <netdb.h>
#include <pwd.h>
#include <search.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <wchar.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>

static int failures;

static void check(int ok, const char *what)
{
	if (!ok) {
		printf("FAIL %s\n", what);
		failures++;
	}
}

static void *must_sym(const char *name)
{
	void *p = dlsym(RTLD_DEFAULT, name);

	if (p == NULL) {
		printf("FAIL dlsym(%s): %s\n", name, dlerror());
		failures++;
	}
	return p;
}

/* ---- global objects -------------------------------------------------- */

static void test_errlist(void)
{
	const char *const *list =
		(const char *const *)must_sym("sys_errlist");
	const int *nerr = (const int *)must_sym("sys_nerr");
	const char *const *old_list =
		(const char *const *)must_sym("_sys_errlist");
	const int *old_nerr = (const int *)must_sym("_sys_nerr");

	if (list == NULL || nerr == NULL)
		return;
	check(list[EINVAL] != NULL &&
	      strcmp(list[EINVAL], strerror(EINVAL)) == 0,
	      "sys_errlist[EINVAL] matches strerror(EINVAL)");
	check(*nerr > EINVAL, "sys_nerr covers EINVAL");
	check(old_list == list, "_sys_errlist aliases sys_errlist");
	check(old_nerr == nerr, "_sys_nerr aliases sys_nerr");
	check(list[0] != NULL, "sys_errlist[0] is readable");
	for (int i = 0; i < *nerr; i++)
		if (list[i] == NULL) {
			printf("FAIL sys_errlist[%d] is NULL\n", i);
			failures++;
		}
}

static void test_siglist(void)
{
	const char *const *list =
		(const char *const *)must_sym("sys_siglist");
	const char *const *old_list =
		(const char *const *)must_sym("_sys_siglist");
	const char *const *abbrev =
		(const char *const *)must_sym("sys_sigabbrev");

	if (list == NULL || abbrev == NULL)
		return;
	check(list[SIGSEGV] != NULL && list[SIGSEGV][0] != '\0',
	      "sys_siglist[SIGSEGV] is non-NULL");
	check(abbrev[SIGSEGV] != NULL && abbrev[SIGSEGV][0] != '\0',
	      "sys_sigabbrev[SIGSEGV] is non-NULL");
	check(old_list == list, "_sys_siglist aliases sys_siglist");
	check(list[SIGINT] != NULL, "sys_siglist[SIGINT] is non-NULL");
}

static void test_herrlist(void)
{
	const char *const *list =
		(const char *const *)must_sym("h_errlist");
	const int *nerr = (const int *)must_sym("h_nerr");

	if (list == NULL || nerr == NULL)
		return;
	check(*nerr >= 0, "h_nerr is non-negative");
	for (int i = 0; i < *nerr; i++)
		check(list[i] != NULL, "h_errlist entry is non-NULL");
}

/* ---- BSD signal interfaces ------------------------------------------- */

typedef int (*sigblock_fn)(int);
typedef int (*sigsetmask_fn)(int);
typedef int (*siggetmask_fn)(void);
typedef int (*sigreturn_fn)(void);

struct sigvec {
	void (*sv_handler)(int);
	int sv_mask;
	int sv_flags;
};

typedef int (*sigvec_fn)(int, const struct sigvec *, struct sigvec *);
typedef int (*sigstack_fn)(struct sigstack *, struct sigstack *);
typedef void (*sighandler_fn)(int);
typedef sighandler_fn (*ssignal_fn)(int, sighandler_fn);

static volatile sig_atomic_t vec_fired;

static void vec_handler(int sig)
{
	(void)sig;
	vec_fired = 1;
}

static void test_sigmask(void)
{
	sigblock_fn block = (sigblock_fn)must_sym("sigblock");
	sigsetmask_fn setmask = (sigsetmask_fn)must_sym("sigsetmask");
	siggetmask_fn getmask = (siggetmask_fn)must_sym("siggetmask");
	unsigned int bit = 1u << (SIGUSR1 - 1);
	int old, prev, prev2;

	if (block == NULL || setmask == NULL || getmask == NULL)
		return;
	old = getmask();
	prev = block((int)bit);
	check(prev == old, "sigblock returns previous mask");
	check((getmask() & (int)bit) != 0, "sigblock blocks SIGUSR1");
	prev2 = setmask(old);
	check((prev2 & (int)bit) != 0, "sigsetmask returns previous mask");
	check(getmask() == old, "sigsetmask restores the mask");
}

static void test_sigvec(void)
{
	sigvec_fn sigvec_p = (sigvec_fn)must_sym("sigvec");
	pid_t pid;
	int status;

	if (sigvec_p == NULL)
		return;
	fflush(NULL);
	pid = fork();
	if (pid == 0) {
		struct sigvec sv = { vec_handler, 0, 0 };
		struct sigvec ov;

		if (sigvec_p(SIGUSR1, &sv, &ov) != 0)
			_exit(2);
		if (raise(SIGUSR1) != 0)
			_exit(3);
		_exit(vec_fired ? 0 : 4);
	}
	check(pid > 0, "fork for sigvec");
	if (pid <= 0)
		return;
	check(waitpid(pid, &status, 0) == pid, "waitpid for sigvec");
	check(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	      "sigvec handler fired on raise in child");
}

static volatile sig_atomic_t ss_fired;

static void ss_handler(int sig)
{
	(void)sig;
	ss_fired = 1;
}

static void test_ssignal_gsignal(void)
{
	ssignal_fn ssignal_p = (ssignal_fn)must_sym("ssignal");
	int (*gsignal_p)(int) = (int (*)(int))must_sym("gsignal");
	sighandler_fn prev;

	if (ssignal_p == NULL || gsignal_p == NULL)
		return;
	prev = ssignal_p(SIGUSR2, ss_handler);
	check(prev != SIG_ERR, "ssignal installs a handler");
	ss_fired = 0;
	check(gsignal_p(SIGUSR2) == 0, "gsignal raises the signal");
	check(ss_fired == 1, "ssignal handler fired");
	(void)ssignal_p(SIGUSR2, prev);
}

static void test_sigstack(void)
{
	sigstack_fn sigstack_p = (sigstack_fn)must_sym("sigstack");
	sigreturn_fn sigreturn_p = (sigreturn_fn)must_sym("sigreturn");
	static char altstack[32768] __attribute__((aligned(16)));
	struct sigstack ss, oss;
	stack_t current, disable;

	if (sigstack_p == NULL || sigreturn_p == NULL)
		return;
	memset(&ss, 0, sizeof ss);
	memset(&oss, 0, sizeof oss);
	ss.ss_sp = altstack;
	ss.ss_onstack = 0;
	check(sigstack_p(&ss, &oss) == 0, "sigstack installs a stack");
	check(sigaltstack(NULL, &current) == 0, "read back sigaltstack");
	check(current.ss_sp == altstack && !(current.ss_flags & SS_DISABLE),
	      "sigstack set the alternate stack");
	memset(&disable, 0, sizeof disable);
	disable.ss_flags = SS_DISABLE;
	(void)sigaltstack(&disable, NULL);

	errno = 0;
	check(sigreturn_p() == -1 && errno == ENOSYS,
	      "sigreturn reports ENOSYS");
}

/* ---- twalk_r --------------------------------------------------------- */

struct walk_counter {
	const void *seen[128];
	int calls;
	int leaves;
};

static void walk_action(const void *nodep, VISIT which, void *closure)
{
	struct walk_counter *c = closure;

	if (c->calls < (int)(sizeof c->seen / sizeof c->seen[0]))
		c->seen[c->calls] = nodep;
	c->calls++;
	if (which == leaf)
		c->leaves++;
}

static int int_cmp(const void *a, const void *b)
{
	int x = *(const int *)a;
	int y = *(const int *)b;

	return (x > y) - (x < y);
}

static void test_twalk_r(void)
{
	int keys[] = { 5, 3, 8, 1, 4, 7, 9, 6 };
	void *root = NULL;
	struct walk_counter c;
	void (*twalk_r_p)(const void *, void (*)(const void *, VISIT, void *),
			  void *);

	twalk_r_p = (void (*)(const void *,
			      void (*)(const void *, VISIT, void *),
			      void *))must_sym("twalk_r");
	if (twalk_r_p == NULL)
		return;
	for (size_t i = 0; i < sizeof keys / sizeof keys[0]; i++)
		tsearch(&keys[i], &root, int_cmp);
	check(root != NULL, "tsearch built a tree");

	memset(&c, 0, sizeof c);
	twalk_r_p(root, walk_action, &c);
	int unique = 0;
	for (int i = 0; i < c.calls &&
	     i < (int)(sizeof c.seen / sizeof c.seen[0]); i++) {
		int first = 1;
		for (int j = 0; j < i; j++)
			if (c.seen[j] == c.seen[i]) {
				first = 0;
				break;
			}
		unique += first;
	}
	check(unique == (int)(sizeof keys / sizeof keys[0]),
	      "twalk_r visits every node");
	check(c.leaves > 0, "twalk_r reports leaf visits");
}

/* ---- other legacy interfaces ----------------------------------------- */

static void test_wcstoq(void)
{
	long long (*wcstoq_p)(const wchar_t *, wchar_t **, int) =
		(long long (*)(const wchar_t *, wchar_t **, int))must_sym("wcstoq");
	unsigned long long (*wcstouq_p)(const wchar_t *, wchar_t **, int) =
		(unsigned long long (*)(const wchar_t *, wchar_t **, int))
		must_sym("wcstouq");
	wchar_t *end;

	if (wcstoq_p == NULL || wcstouq_p == NULL)
		return;
	check(wcstoq_p(L" -12345xyz", &end, 10) == -12345 &&
	      wcscmp(end, L"xyz") == 0, "wcstoq parses a signed value");
	check(wcstouq_p(L"0xff", &end, 0) == 255 && *end == L'\0',
	      "wcstouq parses an unsigned value");
}

static void test_timelocal(void)
{
	time_t (*timelocal_p)(struct tm *) =
		(time_t (*)(struct tm *))must_sym("timelocal");
	struct tm a, b;
	time_t ta, tb;

	if (timelocal_p == NULL)
		return;
	memset(&a, 0, sizeof a);
	a.tm_year = 2020 - 1900;
	a.tm_mon = 1;
	a.tm_mday = 29;
	a.tm_hour = 12;
	a.tm_min = 34;
	a.tm_sec = 56;
	a.tm_isdst = -1;
	b = a;
	ta = timelocal_p(&a);
	tb = mktime(&b);
	check(ta != (time_t)-1 && ta == tb, "timelocal matches mktime");
}

static void test_getpw(void)
{
	struct passwd *pw = getpwuid(getuid());
	char buf[1024];
	char prefix[256];

	check(getpw(getuid(), buf) == 0, "getpw succeeds for the current uid");
	if (pw != NULL) {
		snprintf(prefix, sizeof prefix, "%s:", pw->pw_name);
		check(strncmp(buf, prefix, strlen(prefix)) == 0,
		      "getpw buffer starts with the user name");
	}
	check(getpw((uid_t)-1, buf) == -1, "getpw fails for a missing uid");
}

static void test_isfdtype(void)
{
	char path[] = "/tmp/g2m-isfdtype-XXXXXX";
	int fd = mkstemp(path);
	int pipefd[2];

	check(fd >= 0, "mkstemp for isfdtype");
	if (fd >= 0) {
		check(isfdtype(fd, S_IFREG) == 1, "isfdtype sees a regular file");
		check(isfdtype(fd, S_IFIFO) == 0, "isfdtype rejects wrong type");
		close(fd);
		unlink(path);
	}
	check(pipe(pipefd) == 0, "pipe for isfdtype");
	check(isfdtype(pipefd[0], S_IFIFO) == 1, "isfdtype sees a pipe");
	check(isfdtype(pipefd[0], S_IFREG) == 0, "isfdtype rejects regular");
	close(pipefd[0]);
	close(pipefd[1]);
}

static void test_aio_init(void)
{
	struct aioinit ai;

	memset(&ai, 0, sizeof ai);
	aio_init(&ai); /* the shim only has to accept the call */
}

int main(void)
{
	test_errlist();
	test_siglist();
	test_herrlist();
	test_sigmask();
	test_sigvec();
	test_ssignal_gsignal();
	test_sigstack();
	test_twalk_r();
	test_wcstoq();
	test_timelocal();
	test_getpw();
	test_isfdtype();
	test_aio_init();

	if (failures == 0)
		printf("PASS legacy_globals\n");
	return failures != 0;
}
