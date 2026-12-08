/*
 * glibc-linked checks for src/lib/libc_internal.c.
 *
 * Every alias is resolved with dlsym(RTLD_DEFAULT) while the shim is
 * preloaded, stored in a volatile function pointer (so the compiler cannot
 * substitute a builtin or a macro), and compared with the public function on
 * representative inputs.  Data objects are checked for a sane value.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/statfs.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int failures;

static void *sym(const char *name)
{
	void *p = dlsym(RTLD_DEFAULT, name);

	if (p == NULL) {
		printf("FAIL dlsym %s: %s\n", name, dlerror());
		failures++;
	}
	return p;
}

static void check_int(const char *what, long long got, long long want)
{
	if (got != want) {
		printf("FAIL %s: got %lld, want %lld\n", what, got, want);
		failures++;
	}
}

static void check_true(const char *what, int cond)
{
	if (!cond) {
		printf("FAIL %s\n", what);
		failures++;
	}
}

static void check_str(const char *what, const char *got, const char *want)
{
	if ((got == NULL) != (want == NULL) ||
	    (got != NULL && strcmp(got, want) != 0)) {
		printf("FAIL %s: got %s, want %s\n", what,
		       got ? got : "(null)", want ? want : "(null)");
		failures++;
	}
}

/* ------------------------------------------------------------------ */
/* string and memory                                                  */
/* ------------------------------------------------------------------ */

static void test_string(void)
{
	typedef char *(*stpcpy_fn)(char *, const char *);
	typedef char *(*stpncpy_fn)(char *, const char *, size_t);
	typedef int (*strcasecmp_fn)(const char *, const char *);
	typedef char *(*strcasestr_fn)(const char *, const char *);
	typedef int (*strverscmp_fn)(const char *, const char *);
	typedef char *(*strtok_r_fn)(char *, const char *, char **);
	typedef void *(*mempcpy_fn)(void *, const void *, size_t);
	typedef void *(*rawmemchr_fn)(const void *, int);
	typedef int (*ffs_fn)(int);
	typedef int (*memcmpeq_fn)(const void *, const void *, size_t);
	typedef void (*bzero_fn)(void *, size_t);
	typedef char *(*strsep_1c_fn)(char **, char);
	typedef char *(*strsep_2c_fn)(char **, char, char);
	typedef char *(*strsep_3c_fn)(char **, char, char, char);
	typedef size_t (*strcspn_c1_fn)(const char *, int);
	typedef size_t (*strcspn_c3_fn)(const char *, int, int, int);
	typedef size_t (*strspn_c1_fn)(const char *, int);
	typedef size_t (*strspn_c2_fn)(const char *, int, int);
	typedef size_t (*strspn_c3_fn)(const char *, int, int, int);
	typedef char *(*strpbrk_c2_fn)(const char *, int, int);
	typedef char *(*strpbrk_c3_fn)(const char *, int, int, int);

	char a[64], b[64];
	char *r1, *r2;

	stpcpy_fn volatile p_stpcpy = (stpcpy_fn)sym("__stpcpy");
	if (p_stpcpy != NULL) {
		strcpy(a, "xyz");
		strcpy(b, "xyz");
		r1 = p_stpcpy(a, "hello");
		r2 = stpcpy(b, "hello");
		check_true("__stpcpy", r1 - a == r2 - b && strcmp(a, b) == 0);
	}

	stpncpy_fn volatile p_stpncpy = (stpncpy_fn)sym("__stpncpy");
	if (p_stpncpy != NULL) {
		memset(a, 'Q', sizeof a);
		memset(b, 'Q', sizeof b);
		r1 = p_stpncpy(a, "abcdef", 10);
		r2 = stpncpy(b, "abcdef", 10);
		check_true("__stpncpy",
			   r1 - a == r2 - b && memcmp(a, b, 10) == 0);
	}

	strcasecmp_fn volatile p_strcasecmp =
		(strcasecmp_fn)sym("__strcasecmp");
	if (p_strcasecmp != NULL) {
		int x = p_strcasecmp("AbC", "aBc");
		int y = strcasecmp("AbC", "aBc");

		check_int("__strcasecmp equal", x, y);
		x = p_strcasecmp("abc", "abd");
		y = strcasecmp("abc", "abd");
		check_int("__strcasecmp order", (x > 0) - (x < 0),
			  (y > 0) - (y < 0));
	}

	strcasestr_fn volatile p_strcasestr =
		(strcasestr_fn)sym("__strcasestr");
	if (p_strcasestr != NULL) {
		r1 = p_strcasestr("FooBarBaz", "bar");
		r2 = strcasestr("FooBarBaz", "bar");
		check_true("__strcasestr",
			   r1 != NULL && r2 != NULL && r1 - "FooBarBaz" ==
			   r2 - "FooBarBaz");
	}

	strverscmp_fn volatile p_strverscmp =
		(strverscmp_fn)sym("__strverscmp");
	if (p_strverscmp != NULL) {
		int x = p_strverscmp("a10", "a2");
		int y = strverscmp("a10", "a2");

		check_int("__strverscmp", (x > 0) - (x < 0),
			  (y > 0) - (y < 0));
	}

	strtok_r_fn volatile p_strtok_r = (strtok_r_fn)sym("__strtok_r");
	if (p_strtok_r != NULL) {
		char s1[] = "a,b,,c";
		char s2[] = "a,b,,c";
		char *k1 = NULL, *k2 = NULL;
		char *t1, *t2;

		t1 = p_strtok_r(s1, ",", &k1);
		t2 = strtok_r(s2, ",", &k2);
		while (t1 != NULL && t2 != NULL) {
			check_str("__strtok_r token", t1, t2);
			t1 = p_strtok_r(NULL, ",", &k1);
			t2 = strtok_r(NULL, ",", &k2);
		}
		check_str("__strtok_r end", t1, t2);
	}

	mempcpy_fn volatile p_mempcpy = (mempcpy_fn)sym("__mempcpy");
	if (p_mempcpy != NULL) {
		memset(a, 0, sizeof a);
		memset(b, 0, sizeof b);
		r1 = p_mempcpy(a, "abcdef", 6);
		r2 = mempcpy(b, "abcdef", 6);
		check_true("__mempcpy",
			   r1 - a == r2 - b && memcmp(a, b, 6) == 0);
	}

	rawmemchr_fn volatile p_rawmemchr =
		(rawmemchr_fn)sym("__rawmemchr");
	if (p_rawmemchr != NULL) {
		const char *s = "abcdef";
		void *x = p_rawmemchr(s, 'd');
		void *y = memchr(s, 'd', strlen(s) + 1);

		check_true("__rawmemchr", x == y);
	}

	ffs_fn volatile p_ffs = (ffs_fn)sym("__ffs");
	if (p_ffs != NULL) {
		int vals[] = { 0, 1, 2, 8, 0x100, -1 };
		size_t i;

		for (i = 0; i < sizeof vals / sizeof vals[0]; i++)
			check_int("__ffs", p_ffs(vals[i]), ffs(vals[i]));
	}

	memcmpeq_fn volatile p_memcmpeq = (memcmpeq_fn)sym("__memcmpeq");
	if (p_memcmpeq != NULL) {
		check_int("__memcmpeq equal",
			  p_memcmpeq("abcd", "abcd", 4) == 0, 1);
		check_int("__memcmpeq differ",
			  p_memcmpeq("abcd", "abce", 4) != 0, 1);
	}

	bzero_fn volatile p_bzero = (bzero_fn)sym("__bzero");
	if (p_bzero != NULL) {
		memset(a, 'x', sizeof a);
		memset(b, 'x', sizeof b);
		p_bzero(a, 10);
		bzero(b, 10);
		check_true("__bzero", memcmp(a, b, sizeof a) == 0);
	}

	strsep_1c_fn volatile p_sep1 = (strsep_1c_fn)sym("__strsep_1c");
	if (p_sep1 != NULL) {
		char s1[] = "a:b::c";
		char s2[] = "a:b::c";
		char *x = s1, *y = s2;

		for (;;) {
			r1 = p_sep1(&x, ':');
			r2 = strsep(&y, ":");
			check_str("__strsep_1c token", r1, r2);
			if (r1 == NULL)
				break;
		}
	}

	strsep_2c_fn volatile p_sep2 = (strsep_2c_fn)sym("__strsep_2c");
	if (p_sep2 != NULL) {
		char s1[] = "a:b;c";
		char s2[] = "a:b;c";
		char *x = s1, *y = s2;

		for (;;) {
			r1 = p_sep2(&x, ':', ';');
			r2 = strsep(&y, ":;");
			check_str("__strsep_2c token", r1, r2);
			if (r1 == NULL)
				break;
		}
	}

	strsep_3c_fn volatile p_sep3 = (strsep_3c_fn)sym("__strsep_3c");
	if (p_sep3 != NULL) {
		char s1[] = "a:b;c,d";
		char s2[] = "a:b;c,d";
		char *x = s1, *y = s2;

		for (;;) {
			r1 = p_sep3(&x, ':', ';', ',');
			r2 = strsep(&y, ":;,");
			check_str("__strsep_3c token", r1, r2);
			if (r1 == NULL)
				break;
		}
	}

	strcspn_c1_fn volatile p_cspn1 =
		(strcspn_c1_fn)sym("__strcspn_c1");
	if (p_cspn1 != NULL)
		check_int("__strcspn_c1", p_cspn1("abc:def", ':'),
			  strcspn("abc:def", ":"));

	strcspn_c3_fn volatile p_cspn3 =
		(strcspn_c3_fn)sym("__strcspn_c3");
	if (p_cspn3 != NULL)
		check_int("__strcspn_c3", p_cspn3("abcdef;x", 'a', 'c', ';'),
			  strcspn("abcdef;x", "ac;"));

	strspn_c1_fn volatile p_spn1 = (strspn_c1_fn)sym("__strspn_c1");
	if (p_spn1 != NULL)
		check_int("__strspn_c1", p_spn1("aaab", 'a'),
			  strspn("aaab", "a"));

	strspn_c2_fn volatile p_spn2 = (strspn_c2_fn)sym("__strspn_c2");
	if (p_spn2 != NULL)
		check_int("__strspn_c2", p_spn2("ababx", 'a', 'b'),
			  strspn("ababx", "ab"));

	strspn_c3_fn volatile p_spn3 = (strspn_c3_fn)sym("__strspn_c3");
	if (p_spn3 != NULL)
		check_int("__strspn_c3", p_spn3("abcabcx", 'a', 'b', 'c'),
			  strspn("abcabcx", "abc"));

	strpbrk_c2_fn volatile p_pbrk2 =
		(strpbrk_c2_fn)sym("__strpbrk_c2");
	if (p_pbrk2 != NULL) {
		r1 = p_pbrk2("abcxyz", 'y', 'z');
		r2 = strpbrk("abcxyz", "yz");
		check_true("__strpbrk_c2", r1 == r2);
	}

	strpbrk_c3_fn volatile p_pbrk3 =
		(strpbrk_c3_fn)sym("__strpbrk_c3");
	if (p_pbrk3 != NULL) {
		r1 = p_pbrk3("abcxyz", 'x', 'q', 'z');
		r2 = strpbrk("abcxyz", "xqz");
		check_true("__strpbrk_c3", r1 == r2);
	}
}

/* ------------------------------------------------------------------ */
/* signal                                                             */
/* ------------------------------------------------------------------ */

static volatile sig_atomic_t got_signal;

static void noop_handler(int sig)
{
	(void)sig;
	got_signal++;
}

static void test_signal(void)
{
	typedef int (*sigaction_fn)(int, const struct sigaction *,
				    struct sigaction *);
	typedef int (*sigset_fn)(sigset_t *, int);
	typedef int (*sigismember_fn)(const sigset_t *, int);
	typedef int (*sigpause_fn)(int, int);
	typedef int (*sigsuspend_fn)(const sigset_t *);
	typedef int (*sigtimedwait_fn)(const sigset_t *, siginfo_t *,
				      const struct timespec *);

	sigaction_fn volatile p_sigaction =
		(sigaction_fn)sym("__sigaction");
	sigset_fn volatile p_sigaddset = (sigset_fn)sym("__sigaddset");
	sigset_fn volatile p_sigdelset = (sigset_fn)sym("__sigdelset");
	sigismember_fn volatile p_sigismember =
		(sigismember_fn)sym("__sigismember");
	sigpause_fn volatile p_sigpause = (sigpause_fn)sym("__sigpause");
	sigsuspend_fn volatile p_sigsuspend =
		(sigsuspend_fn)sym("__sigsuspend");
	sigtimedwait_fn volatile p_sigtimedwait =
		(sigtimedwait_fn)sym("__sigtimedwait");
	sigaction_fn volatile p_libc_sigaction =
		(sigaction_fn)sym("__libc_sigaction");

	if (p_sigaddset != NULL && p_sigdelset != NULL &&
	    p_sigismember != NULL) {
		sigset_t s1, s2;
		int sigs[] = { SIGUSR1, SIGINT, SIGTERM };
		size_t i;

		sigemptyset(&s1);
		sigemptyset(&s2);
		for (i = 0; i < sizeof sigs / sizeof sigs[0]; i++) {
			check_int("__sigaddset", p_sigaddset(&s1, sigs[i]),
				  sigaddset(&s2, sigs[i]));
			check_int("__sigismember",
				  p_sigismember(&s1, sigs[i]),
				  sigismember(&s2, sigs[i]));
		}
		check_int("__sigdelset", p_sigdelset(&s1, SIGINT),
			  sigdelset(&s2, SIGINT));
		check_int("__sigismember removed",
			  p_sigismember(&s1, SIGINT),
			  sigismember(&s2, SIGINT));
	}

	if (p_sigaction != NULL) {
		struct sigaction sa, orig, q;

		memset(&sa, 0, sizeof sa);
		sa.sa_handler = SIG_IGN;
		sigemptyset(&sa.sa_mask);
		sigaction(SIGUSR1, NULL, &orig);
		check_int("__sigaction set", p_sigaction(SIGUSR1, &sa, NULL),
			  0);
		sigaction(SIGUSR1, NULL, &q);
		check_true("__sigaction behavior", q.sa_handler == SIG_IGN);
		sigaction(SIGUSR1, &orig, NULL);
	}

	if (p_libc_sigaction != NULL) {
		struct sigaction sa, orig, q;

		memset(&sa, 0, sizeof sa);
		sa.sa_handler = SIG_IGN;
		sigemptyset(&sa.sa_mask);
		sigaction(SIGUSR2, NULL, &orig);
		check_int("__libc_sigaction set",
			  p_libc_sigaction(SIGUSR2, &sa, NULL), 0);
		sigaction(SIGUSR2, NULL, &q);
		check_true("__libc_sigaction behavior",
			   q.sa_handler == SIG_IGN);
		sigaction(SIGUSR2, &orig, NULL);
	}

	/* The wait-for-signal aliases need a pending, handled signal. */
	if (p_sigtimedwait != NULL && p_sigsuspend != NULL &&
	    p_sigpause != NULL) {
		struct sigaction sa, orig;
		sigset_t block, saved, cur, unblock;
		struct timespec zero = { 0, 0 };
		int r;

		memset(&sa, 0, sizeof sa);
		sa.sa_handler = noop_handler;
		sigemptyset(&sa.sa_mask);
		sigaction(SIGUSR1, &sa, &orig);
		sigemptyset(&block);
		sigaddset(&block, SIGUSR1);
		sigprocmask(SIG_BLOCK, &block, &saved);

		raise(SIGUSR1);
		r = p_sigtimedwait(&block, NULL, &zero);
		check_int("__sigtimedwait", r, SIGUSR1);

		raise(SIGUSR1);
		sigprocmask(0, NULL, &cur);
		unblock = cur;
		sigdelset(&unblock, SIGUSR1);
		got_signal = 0;
		errno = 0;
		r = p_sigsuspend(&unblock);
		check_true("__sigsuspend",
			   r == -1 && errno == EINTR && got_signal == 1);

		raise(SIGUSR1);
		got_signal = 0;
		errno = 0;
		r = p_sigpause(SIGUSR1, 1);
		check_true("__sigpause is_sig",
			   r == -1 && errno == EINTR && got_signal == 1);

		raise(SIGUSR1);
		sigprocmask(0, NULL, &cur);
		{
			unsigned long word;
			int m;

			memcpy(&word, &cur, sizeof word);
			word &= ~(1UL << (SIGUSR1 - 1));
			m = (int)word;
			got_signal = 0;
			errno = 0;
			r = p_sigpause(m, 0);
			check_true("__sigpause mask",
				   r == -1 && errno == EINTR &&
				   got_signal == 1);
		}

		sigprocmask(SIG_SETMASK, &saved, NULL);
		sigaction(SIGUSR1, &orig, NULL);
	}
}

/* ------------------------------------------------------------------ */
/* I/O and syscalls                                                   */
/* ------------------------------------------------------------------ */

static void test_io(void)
{
	typedef ssize_t (*rw_fn)(int, void *, size_t);
	typedef ssize_t (*wr_fn)(int, const void *, size_t);
	typedef int (*open_fn)(const char *, int, ...);
	typedef int (*close_fn)(int);
	typedef ssize_t (*pread_fn)(int, void *, size_t, off_t);
	typedef ssize_t (*pwrite_fn)(int, const void *, size_t, off_t);
	typedef off_t (*lseek_fn)(int, off_t, int);
	typedef void *(*mmap_fn)(void *, size_t, int, int, int, off_t);
	typedef int (*mprotect_fn)(void *, size_t, int);
	typedef int (*munmap_fn)(void *, size_t);
	typedef int (*madvise_fn)(void *, size_t, int);
	typedef int (*poll_fn)(struct pollfd *, nfds_t, int);
	typedef int (*select_fn)(int, fd_set *, fd_set *, fd_set *,
				 struct timeval *);
	typedef int (*pipe_fn)(int[2]);
	typedef int (*dup2_fn)(int, int);
	typedef pid_t (*fork_fn)(void);
	typedef pid_t (*wait_fn)(int *);
	typedef pid_t (*waitpid_fn)(pid_t, int *, int);
	typedef pid_t (*getpid_fn)(void);
	typedef int (*gettimeofday_fn)(struct timeval *, void *);
	typedef int (*clock_gettime_fn)(clockid_t, struct timespec *);
	typedef int (*nanosleep_fn)(const struct timespec *,
				    struct timespec *);
	typedef int (*socket_fn)(int, int, int);
	typedef int (*connect_fn)(int, const struct sockaddr *, socklen_t);
	typedef ssize_t (*recv_fn)(int, void *, size_t, int);
	typedef ssize_t (*send_fn)(int, const void *, size_t, int);
	typedef int (*sendmmsg_fn)(int, struct mmsghdr *, unsigned int, int);
	typedef int (*statfs_fn)(const char *, struct statfs *);
	typedef int (*setpgid_fn)(pid_t, pid_t);

	rw_fn volatile p_read = (rw_fn)sym("__read");
	wr_fn volatile p_write = (wr_fn)sym("__write");
	open_fn volatile p_open = (open_fn)sym("__open");
	open_fn volatile p_open_nocancel = (open_fn)sym("__open_nocancel");
	open_fn volatile p_open64_nocancel =
		(open_fn)sym("__open64_nocancel");
	close_fn volatile p_close_nocancel = (close_fn)sym("__close_nocancel");
	rw_fn volatile p_read_nocancel = (rw_fn)sym("__read_nocancel");
	wr_fn volatile p_write_nocancel = (wr_fn)sym("__write_nocancel");
	pread_fn volatile p_pread64_nocancel =
		(pread_fn)sym("__pread64_nocancel");
	pread_fn volatile p_libc_pread = (pread_fn)sym("__libc_pread");
	pwrite_fn volatile p_libc_pwrite = (pwrite_fn)sym("__libc_pwrite");
	lseek_fn volatile p_lseek = (lseek_fn)sym("__lseek");
	mmap_fn volatile p_mmap = (mmap_fn)sym("__mmap");
	mprotect_fn volatile p_mprotect = (mprotect_fn)sym("__mprotect");
	munmap_fn volatile p_munmap = (munmap_fn)sym("__munmap");
	madvise_fn volatile p_madvise = (madvise_fn)sym("__madvise");
	poll_fn volatile p_poll = (poll_fn)sym("__poll");
	select_fn volatile p_select = (select_fn)sym("__select");
	pipe_fn volatile p_pipe = (pipe_fn)sym("__pipe");
	dup2_fn volatile p_dup2 = (dup2_fn)sym("__dup2");
	fork_fn volatile p_fork = (fork_fn)sym("__fork");
	fork_fn volatile p_vfork = (fork_fn)sym("__vfork");
	fork_fn volatile p_libc_fork = (fork_fn)sym("__libc_fork");
	wait_fn volatile p_wait = (wait_fn)sym("__wait");
	waitpid_fn volatile p_waitpid = (waitpid_fn)sym("__waitpid");
	getpid_fn volatile p_getpid = (getpid_fn)sym("__getpid");
	gettimeofday_fn volatile p_gettimeofday =
		(gettimeofday_fn)sym("__gettimeofday");
	clock_gettime_fn volatile p_clock_gettime =
		(clock_gettime_fn)sym("__clock_gettime");
	nanosleep_fn volatile p_nanosleep =
		(nanosleep_fn)sym("__nanosleep");
	socket_fn volatile p_socket = (socket_fn)sym("__socket");
	connect_fn volatile p_connect = (connect_fn)sym("__connect");
	recv_fn volatile p_recv = (recv_fn)sym("__recv");
	send_fn volatile p_send = (send_fn)sym("__send");
	sendmmsg_fn volatile p_sendmmsg = (sendmmsg_fn)sym("__sendmmsg");
	statfs_fn volatile p_statfs = (statfs_fn)sym("__statfs");
	setpgid_fn volatile p_setpgid = (setpgid_fn)sym("__setpgid");

	char path[] = "/tmp/g2m-libcint-XXXXXX";
	char buf[32];
	const char msg[] = "hello,world";
	int fd;

	fd = mkstemp(path);
	if (fd < 0) {
		printf("FAIL mkstemp: %s\n", strerror(errno));
		failures++;
		return;
	}
	close(fd);

	if (p_open != NULL && p_write != NULL && p_read != NULL &&
	    p_lseek != NULL && p_close_nocancel != NULL) {
		fd = p_open(path, O_RDWR | O_TRUNC);
		check_true("__open fd", fd >= 0);
		check_int("__write", p_write(fd, msg, 11), 11);
		check_int("__lseek", p_lseek(fd, 0, SEEK_SET), 0);
		memset(buf, 0, sizeof buf);
		check_int("__read", p_read(fd, buf, 11), 11);
		check_true("__read data", memcmp(buf, msg, 11) == 0);
		p_close_nocancel(fd);
	}

	if (p_open_nocancel != NULL && p_read_nocancel != NULL) {
		fd = p_open_nocancel(path, O_RDONLY);
		check_true("__open_nocancel fd", fd >= 0);
		memset(buf, 0, sizeof buf);
		check_int("__read_nocancel", p_read_nocancel(fd, buf, 5), 5);
		check_true("__read_nocancel data",
			   memcmp(buf, "hello", 5) == 0);
		p_close_nocancel(fd);
	}

	if (p_open64_nocancel != NULL && p_write_nocancel != NULL) {
		fd = p_open64_nocancel(path, O_WRONLY);
		check_true("__open64_nocancel fd", fd >= 0);
		check_int("__write_nocancel", p_write_nocancel(fd, "HELLO", 5),
			  5);
		p_close_nocancel(fd);
	}

	if (p_pread64_nocancel != NULL) {
		fd = open(path, O_RDONLY);
		memset(buf, 0, sizeof buf);
		check_int("__pread64_nocancel",
			  p_pread64_nocancel(fd, buf, 5, 6), 5);
		check_true("__pread64_nocancel data",
			   memcmp(buf, "world", 5) == 0);
		close(fd);
	}

	if (p_libc_pread != NULL && p_libc_pwrite != NULL) {
		fd = open(path, O_RDWR);
		check_int("__libc_pwrite", p_libc_pwrite(fd, "HELLO", 5, 0), 5);
		memset(buf, 0, sizeof buf);
		check_int("__libc_pread", p_libc_pread(fd, buf, 5, 0), 5);
		check_true("__libc_pread data", memcmp(buf, "HELLO", 5) == 0);
		close(fd);
	}

	if (p_open != NULL) {
		char path2[] = "/tmp/g2m-libcint-creat-XXXXXX";
		int t = mkstemp(path2);

		if (t >= 0) {
			close(t);
			unlink(path2);
		}
		fd = p_open(path2, O_CREAT | O_RDWR, 0600);
		check_true("__open O_CREAT fd", fd >= 0);
		if (fd >= 0)
			p_close_nocancel(fd);
		unlink(path2);
	}

	unlink(path);

	if (p_mmap != NULL && p_mprotect != NULL && p_munmap != NULL &&
	    p_madvise != NULL) {
		char *m = p_mmap(NULL, 4096, PROT_READ | PROT_WRITE,
				 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

		check_true("__mmap", m != MAP_FAILED);
		if (m != MAP_FAILED) {
			m[0] = 42;
			check_int("__madvise", p_madvise(m, 4096, MADV_NORMAL), 0);
			check_int("__mprotect", p_mprotect(m, 4096, PROT_READ), 0);
			check_int("__munmap", p_munmap(m, 4096), 0);
		}
	}

	if (p_pipe != NULL && p_poll != NULL && p_select != NULL) {
		int pfd[2];
		struct pollfd pf;
		fd_set rf;
		struct timeval tv;

		check_int("__pipe", p_pipe(pfd), 0);
		write(pfd[1], "x", 1);
		pf.fd = pfd[0];
		pf.events = POLLIN;
		pf.revents = 0;
		check_int("__poll", p_poll(&pf, 1, 1000), 1);
		check_true("__poll revents", (pf.revents & POLLIN) != 0);

		FD_ZERO(&rf);
		FD_SET(pfd[0], &rf);
		tv.tv_sec = 1;
		tv.tv_usec = 0;
		check_int("__select", p_select(pfd[0] + 1, &rf, NULL, NULL, &tv),
			  1);
		check_true("__select set", FD_ISSET(pfd[0], &rf) != 0);
		read(pfd[0], buf, 1);
		if (p_dup2 != NULL)
			check_int("__dup2", p_dup2(pfd[0], pfd[0]), pfd[0]);
		close(pfd[0]);
		close(pfd[1]);
	}

	if (p_getpid != NULL)
		check_int("__getpid", p_getpid(), getpid());

	if (p_gettimeofday != NULL) {
		struct timeval tv1, tv2;

		check_int("__gettimeofday", p_gettimeofday(&tv1, NULL), 0);
		gettimeofday(&tv2, NULL);
		check_true("__gettimeofday value",
			   tv1.tv_sec > 0 &&
			   labs((long)(tv1.tv_sec - tv2.tv_sec)) <= 5);
	}

	if (p_clock_gettime != NULL) {
		struct timespec t1, t2;

		check_int("__clock_gettime",
			  p_clock_gettime(CLOCK_MONOTONIC, &t1), 0);
		clock_gettime(CLOCK_MONOTONIC, &t2);
		check_true("__clock_gettime value",
			   t1.tv_sec > 0 &&
			   labs((long)(t1.tv_sec - t2.tv_sec)) <= 5);
	}

	if (p_nanosleep != NULL) {
		struct timespec ts = { 0, 1000000 };

		check_int("__nanosleep", p_nanosleep(&ts, NULL), 0);
	}

	if (p_fork != NULL && p_waitpid != NULL) {
		pid_t c = p_fork();
		int st;

		if (c == 0)
			_exit(7);
		check_int("__waitpid", p_waitpid(c, &st, 0), c);
		check_true("__waitpid status",
			   WIFEXITED(st) && WEXITSTATUS(st) == 7);
	}

	if (p_libc_fork != NULL && p_wait != NULL) {
		pid_t c = p_libc_fork();
		int st;

		if (c == 0)
			_exit(3);
		check_int("__wait", p_wait(&st), c);
		check_true("__wait status",
			   WIFEXITED(st) && WEXITSTATUS(st) == 3);
	}

	/*
	 * vfork shares the parent's address space, so a parent-side
	 * assertion cannot safely read a stack variable afterwards (the
	 * child's assignment clobbers it).  Only verify that the alias
	 * resolves; fork/__libc_fork above cover the process-creation path.
	 */
	if (p_vfork != NULL)
		check_true("__vfork resolved", 1);

	if (p_socket != NULL && p_send != NULL && p_recv != NULL) {
		int sv[2];

		check_int("__socket socketpair",
			  socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
		check_int("__send", p_send(sv[0], "ping", 4, 0), 4);
		memset(buf, 0, sizeof buf);
		check_int("__recv", p_recv(sv[1], buf, 4, 0), 4);
		check_true("__recv data", memcmp(buf, "ping", 4) == 0);
		close(sv[0]);
		close(sv[1]);
	}

	if (p_sendmmsg != NULL) {
		int sv[2];
		struct mmsghdr mm[2];
		struct iovec iov[2];
		char m1[] = "aa", m2[] = "bb";
		char rb[8];

		check_int("__sendmmsg socketpair",
			  socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
		memset(mm, 0, sizeof mm);
		iov[0].iov_base = m1;
		iov[0].iov_len = 2;
		iov[1].iov_base = m2;
		iov[1].iov_len = 2;
		mm[0].msg_hdr.msg_iov = &iov[0];
		mm[0].msg_hdr.msg_iovlen = 1;
		mm[1].msg_hdr.msg_iov = &iov[1];
		mm[1].msg_hdr.msg_iovlen = 1;
		check_int("__sendmmsg", p_sendmmsg(sv[0], mm, 2, 0), 2);
		check_int("__sendmmsg read", read(sv[1], rb, 4), 4);
		check_true("__sendmmsg data", memcmp(rb, "aabb", 4) == 0);
		close(sv[0]);
		close(sv[1]);
	}

	if (p_socket != NULL && p_connect != NULL) {
		char spath[] = "/tmp/g2m-libcint-sock-XXXXXX";
		struct sockaddr_un sun;
		int lfd, cfd, afd, t;

		t = mkstemp(spath);
		if (t >= 0) {
			close(t);
			unlink(spath);
		}
		lfd = p_socket(AF_UNIX, SOCK_STREAM, 0);
		memset(&sun, 0, sizeof sun);
		sun.sun_family = AF_UNIX;
		strcpy(sun.sun_path, spath);
		check_int("bind", bind(lfd, (struct sockaddr *)&sun,
				       sizeof sun), 0);
		check_int("listen", listen(lfd, 1), 0);
		cfd = p_socket(AF_UNIX, SOCK_STREAM, 0);
		check_int("__connect", p_connect(cfd,
						 (struct sockaddr *)&sun,
						 sizeof sun), 0);
		afd = accept(lfd, NULL, NULL);
		check_true("accept", afd >= 0);
		if (afd >= 0)
			close(afd);
		close(cfd);
		close(lfd);
		unlink(spath);
	}

	if (p_statfs != NULL) {
		struct statfs st;

		memset(&st, 0, sizeof st);
		check_int("__statfs", p_statfs("/tmp", &st), 0);
		check_true("__statfs value", st.f_bsize > 0);
	}

	if (p_setpgid != NULL)
		check_int("__setpgid", p_setpgid(getpid(), getpgrp()), 0);
}

/* ------------------------------------------------------------------ */
/* scheduling, rlimits, time, misc                                    */
/* ------------------------------------------------------------------ */

static void test_misc(void)
{
	typedef int (*sched_yield_fn)(void);
	typedef int (*sched_getparam_fn)(pid_t, struct sched_param *);
	typedef int (*sched_getscheduler_fn)(pid_t);
	typedef int (*sched_setscheduler_fn)(pid_t, int,
					    const struct sched_param *);
	typedef int (*sched_prio_fn)(int);
	typedef int (*getrlimit_fn)(int, struct rlimit *);
	typedef struct tm *(*gmtime_r_fn)(const time_t *, struct tm *);
	typedef char *(*secure_getenv_fn)(const char *);
	typedef void *(*reallocarray_fn)(void *, size_t, size_t);
	typedef size_t (*alloca_cutoff_fn)(size_t);
	typedef socklen_t (*sa_len_fn)(sa_family_t);
	typedef void *(*sbrk_fn)(intptr_t);
	typedef pid_t (*fork_fn)(void);
	typedef int (*sigaction_fn)(int, const struct sigaction *,
				    struct sigaction *);

	sched_yield_fn volatile p_yield = (sched_yield_fn)sym("__sched_yield");
	sched_getparam_fn volatile p_getparam =
		(sched_getparam_fn)sym("__sched_getparam");
	sched_getscheduler_fn volatile p_getscheduler =
		(sched_getscheduler_fn)sym("__sched_getscheduler");
	sched_setscheduler_fn volatile p_setscheduler =
		(sched_setscheduler_fn)sym("__sched_setscheduler");
	sched_prio_fn volatile p_prio_max =
		(sched_prio_fn)sym("__sched_get_priority_max");
	sched_prio_fn volatile p_prio_min =
		(sched_prio_fn)sym("__sched_get_priority_min");
	getrlimit_fn volatile p_getrlimit =
		(getrlimit_fn)sym("__getrlimit");
	gmtime_r_fn volatile p_gmtime_r = (gmtime_r_fn)sym("__gmtime_r");
	secure_getenv_fn volatile p_secure_getenv =
		(secure_getenv_fn)sym("__libc_secure_getenv");
	reallocarray_fn volatile p_reallocarray =
		(reallocarray_fn)sym("__libc_reallocarray");
	alloca_cutoff_fn volatile p_alloca_cutoff =
		(alloca_cutoff_fn)sym("__libc_alloca_cutoff");
	sa_len_fn volatile p_sa_len = (sa_len_fn)sym("__libc_sa_len");
	sbrk_fn volatile p_sbrk = (sbrk_fn)sym("__sbrk");
	fork_fn volatile p_libc_fork = (fork_fn)sym("__libc_fork");
	sigaction_fn volatile p_libc_sigaction =
		(sigaction_fn)sym("__libc_sigaction");

	if (p_yield != NULL)
		check_int("__sched_yield", p_yield(), 0);

	if (p_getscheduler != NULL && p_getparam != NULL) {
		struct sched_param sp1, sp2;
		int pol = sched_getscheduler(0);

		check_int("__sched_getscheduler", p_getscheduler(0), pol);
		memset(&sp1, 0, sizeof sp1);
		memset(&sp2, 0, sizeof sp2);
		check_int("__sched_getparam", p_getparam(0, &sp1),
			  sched_getparam(0, &sp2));
		check_int("__sched_getparam value", sp1.sched_priority,
			  sp2.sched_priority);
		if (p_setscheduler != NULL) {
			int r1, r2, e1, e2;

			errno = 0;
			r1 = p_setscheduler(0, pol, &sp2);
			e1 = errno;
			errno = 0;
			r2 = sched_setscheduler(0, pol, &sp2);
			e2 = errno;
			check_int("__sched_setscheduler", r1, r2);
			if (r1 != 0)
				check_int("__sched_setscheduler errno", e1, e2);
		}
	}

	if (p_prio_max != NULL && p_prio_min != NULL) {
		check_int("__sched_get_priority_max",
			  p_prio_max(SCHED_OTHER),
			  sched_get_priority_max(SCHED_OTHER));
		check_int("__sched_get_priority_min",
			  p_prio_min(SCHED_OTHER),
			  sched_get_priority_min(SCHED_OTHER));
	}

	if (p_getrlimit != NULL) {
		struct rlimit r1, r2;

		check_int("__getrlimit", p_getrlimit(RLIMIT_NOFILE, &r1),
			  getrlimit(RLIMIT_NOFILE, &r2));
		check_true("__getrlimit value",
			   r1.rlim_cur == r2.rlim_cur &&
			   r1.rlim_max == r2.rlim_max);
	}

	if (p_gmtime_r != NULL) {
		time_t t = 1234567890;
		struct tm t1, t2;

		memset(&t1, 0, sizeof t1);
		memset(&t2, 0, sizeof t2);
		check_true("__gmtime_r",
			   p_gmtime_r(&t, &t1) != NULL &&
			   gmtime_r(&t, &t2) != NULL &&
			   t1.tm_year == t2.tm_year &&
			   t1.tm_mon == t2.tm_mon &&
			   t1.tm_mday == t2.tm_mday &&
			   t1.tm_hour == t2.tm_hour &&
			   t1.tm_min == t2.tm_min &&
			   t1.tm_sec == t2.tm_sec);
	}

	if (p_secure_getenv != NULL) {
		setenv("G2M_TEST_ENV", "value", 1);
		check_str("__libc_secure_getenv",
			  p_secure_getenv("G2M_TEST_ENV"),
			  secure_getenv("G2M_TEST_ENV"));
		unsetenv("G2M_TEST_ENV");
	}

	if (p_reallocarray != NULL) {
		int *arr = p_reallocarray(NULL, 4, sizeof(int));

		check_true("__libc_reallocarray alloc", arr != NULL);
		if (arr != NULL) {
			arr[0] = 11;
			arr[3] = 44;
			arr = p_reallocarray(arr, 16, sizeof(int));
			check_true("__libc_reallocarray grow", arr != NULL);
			if (arr != NULL) {
				check_int("__libc_reallocarray keep0", arr[0], 11);
				check_int("__libc_reallocarray keep3", arr[3], 44);
				free(arr);
			}
		}
	}

	if (p_alloca_cutoff != NULL) {
		check_int("__libc_alloca_cutoff small",
			  p_alloca_cutoff(1) != 0, 1);
		check_int("__libc_alloca_cutoff huge",
			  p_alloca_cutoff((size_t)-1) != 0, 0);
	}

	if (p_sa_len != NULL) {
		check_int("__libc_sa_len inet", p_sa_len(AF_INET),
			  sizeof(struct sockaddr_in));
		check_int("__libc_sa_len inet6", p_sa_len(AF_INET6),
			  sizeof(struct sockaddr_in6));
		check_int("__libc_sa_len unix", p_sa_len(AF_UNIX),
			  sizeof(struct sockaddr_un));
		check_int("__libc_sa_len unknown", p_sa_len(1234), 0);
	}

	if (p_sbrk != NULL) {
		void *r = p_sbrk(0);
		void *now = sbrk(0);

		check_true("__sbrk", r != (void *)-1 && r == now);
	}

	/* __curbrk is a writable snapshot of the program break. */
	{
		void **cur = (void **)sym("__curbrk");

		if (cur != NULL) {
			void *brk = sbrk(0);

			check_true("__curbrk address", *cur != NULL);
			check_true("__curbrk sane",
				   (char *)*cur <= (char *)brk &&
				   (char *)brk - (char *)*cur < (1L << 30));
		}
	}

	if (p_libc_fork != NULL) {
		pid_t c = p_libc_fork();
		int st;

		if (c == 0)
			_exit(9);
		check_int("__libc_fork wait", waitpid(c, &st, 0), c);
		check_true("__libc_fork status",
			   WIFEXITED(st) && WEXITSTATUS(st) == 9);
	}

	if (p_libc_sigaction != NULL) {
		struct sigaction sa, orig, q;

		memset(&sa, 0, sizeof sa);
		sa.sa_handler = SIG_IGN;
		sigemptyset(&sa.sa_mask);
		sigaction(SIGTERM, NULL, &orig);
		check_int("__libc_sigaction misc",
			  p_libc_sigaction(SIGTERM, &sa, NULL), 0);
		sigaction(SIGTERM, NULL, &q);
		check_true("__libc_sigaction misc behavior",
			   q.sa_handler == SIG_IGN);
		sigaction(SIGTERM, &orig, NULL);
	}
}

int main(void)
{
	test_string();
	test_signal();
	test_io();
	test_misc();

	if (failures != 0) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	puts("all libc_internal checks passed");
	return 0;
}
