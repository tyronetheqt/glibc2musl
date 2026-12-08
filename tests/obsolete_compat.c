/*
 * glibc-linked checks for src/lib/obsolete_compat.c.
 *
 * The legacy interfaces are exercised through their real glibc ABI:
 * STREAMS functions must fail with ENOSYS, llseek must behave like lseek,
 * getdirentries must decode a directory, tgkill must accept signal 0,
 * pidfd helpers round-trip in a child, System V signal handlers must be
 * reset after delivery, DES key helpers must produce odd parity, the NTP
 * wrappers must fill sane structures, chflags must report a documented
 * errno, and the string parsers must decode their line formats.
 *
 * The task's "sgetsgent" example line, "user:hash:123:0:99999:7:0:0:0",
 * is a shadow(5) line: glibc's sgetsgent parses gshadow lines into
 * struct sgrp, while the 9-field shadow form belongs to sgetspent.  Both
 * are checked below.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <gshadow.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <shadow.h>
#include <sys/pidfd.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/timex.h>
#include <sys/wait.h>
#include <unistd.h>

/* <stropts.h> is gone from the glibc fixture; the ABI type is stable. */
struct strbuf {
	int maxlen;
	int len;
	char *buf;
};

extern int getmsg(int, struct strbuf *, struct strbuf *, int *);
extern int putmsg(int, const struct strbuf *, const struct strbuf *, int);
extern int llseek(int, off_t, int);
extern void des_setparity(char *);
extern void passwd2des(char *, char *);
extern int chflags(const char *, unsigned long);

/*
 * These are glibc compatibility symbols with only a non-default version
 * (no @@), so an unversioned reference does not link.  Bind explicitly;
 * the shim's unversioned definitions satisfy the versioned reference at
 * run time, and the real glibc fixture satisfies it without the shim.
 */
__asm__(".symver getmsg,getmsg@GLIBC_2.2.5");
__asm__(".symver putmsg,putmsg@GLIBC_2.2.5");
__asm__(".symver llseek,llseek@GLIBC_2.2.5");
__asm__(".symver des_setparity,des_setparity@GLIBC_2.2.5");
__asm__(".symver passwd2des,passwd2des@GLIBC_2.2.5");

extern char **environ;

static int failures;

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
	if ((got == NULL) != (want == NULL)
	    || (got != NULL && strcmp(got, want) != 0)) {
		printf("FAIL %s: got %s, want %s\n", what,
		       got ? got : "(null)", want ? want : "(null)");
		failures++;
	}
}

static int popcount8(unsigned char v)
{
	int n = 0;

	while (v != 0) {
		n += v & 1;
		v >>= 1;
	}
	return n;
}

/* ------------------------------------------------------------------ */
/* STREAMS                                                            */
/* ------------------------------------------------------------------ */

static void test_streams(void)
{
	struct strbuf ctl = { 0, 0, NULL };
	struct strbuf data = { 0, 0, NULL };
	int flags = 0;

	errno = 0;
	check_int("getmsg return", getmsg(-1, &ctl, &data, &flags), -1);
	check_int("getmsg errno", errno, ENOSYS);

	errno = 0;
	check_int("putmsg return", putmsg(-1, &ctl, &data, 0), -1);
	check_int("putmsg errno", errno, ENOSYS);
}

/* ------------------------------------------------------------------ */
/* llseek                                                             */
/* ------------------------------------------------------------------ */

static void test_llseek(void)
{
	char path[] = "/tmp/g2m-llseek-XXXXXX";
	char buf[8];
	int fd = mkstemp(path);

	check_true("llseek mkstemp", fd >= 0);
	if (fd < 0)
		return;
	check_int("llseek write", write(fd, "hello", 5), 5);
	check_int("llseek SEEK_SET", llseek(fd, 0, SEEK_SET), 0);
	check_int("llseek read", read(fd, buf, 5), 5);
	check_int("llseek data", memcmp(buf, "hello", 5), 0);
	check_int("llseek SEEK_END", llseek(fd, 0, SEEK_END), 5);
	check_int("llseek SEEK_CUR", llseek(fd, -2, SEEK_CUR), 3);
	check_int("llseek read char", read(fd, buf, 1), 1);
	check_int("llseek char", buf[0], 'l');
	close(fd);
	unlink(path);
}

/* ------------------------------------------------------------------ */
/* getdirentries                                                      */
/* ------------------------------------------------------------------ */

static void test_getdirentries(void)
{
	char dir[] = "/tmp/g2m-direntries-XXXXXX";
	char file[256];
	char buf[4096];
	struct dirent *de;
	off_t base = -1;
	ssize_t n, off = 0;
	int fd, found = 0;

	check_true("getdirentries mkdtemp", mkdtemp(dir) != NULL);
	snprintf(file, sizeof file, "%s/entry", dir);
	fd = open(file, O_CREAT | O_WRONLY, 0600);
	check_true("getdirentries create", fd >= 0);
	if (fd >= 0)
		close(fd);

	fd = open(dir, O_RDONLY | O_DIRECTORY);
	check_true("getdirentries opendir", fd >= 0);
	if (fd < 0) {
		unlink(file);
		rmdir(dir);
		return;
	}
	n = getdirentries(fd, buf, sizeof buf, &base);
	check_true("getdirentries returned data", n > 0);
	check_int("getdirentries basep start", base, 0);
	while (off < n) {
		de = (struct dirent *)(buf + off);
		if (de->d_reclen == 0)
			break;
		if (strcmp(de->d_name, "entry") == 0)
			found = 1;
		off += de->d_reclen;
	}
	check_true("getdirentries found entry", found);

	{
		off_t before = lseek(fd, 0, SEEK_CUR);
		off_t base2 = -1;
		ssize_t n2 = getdirentries(fd, buf, sizeof buf, &base2);

		check_int("getdirentries second basep", base2, before);
		check_true("getdirentries second read", n2 >= 0);
	}

	close(fd);
	unlink(file);
	rmdir(dir);
}

/* ------------------------------------------------------------------ */
/* tgkill                                                             */
/* ------------------------------------------------------------------ */

static void test_tgkill(void)
{
	pid_t tid = (pid_t)syscall(SYS_gettid);

	check_int("tgkill signal 0", tgkill(getpid(), tid, 0), 0);
}

/* ------------------------------------------------------------------ */
/* pidfd helpers, in children                                         */
/* ------------------------------------------------------------------ */

static int wait_child(const char *what, pid_t pid)
{
	int status = 0;

	if (waitpid(pid, &status, 0) < 0) {
		printf("FAIL %s: waitpid: %s\n", what, strerror(errno));
		failures++;
		return -1;
	}
	if (WIFEXITED(status) && WEXITSTATUS(status) == 77) {
		printf("SKIP %s (not supported by this kernel)\n", what);
		return 0;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		printf("FAIL %s: child status 0x%x\n", what, status);
		failures++;
		return -1;
	}
	return 0;
}

static void test_pidfd_getpid(void)
{
	pid_t pid = fork();

	if (pid < 0) {
		printf("FAIL pidfd_getpid fork: %s\n", strerror(errno));
		failures++;
		return;
	}
	if (pid == 0) {
		int fd = pidfd_open(getpid(), 0);
		pid_t got;

		if (fd < 0)
			_exit(errno == ENOSYS ? 77 : 1);
		got = pidfd_getpid(fd);
		close(fd);
		_exit(got == getpid() ? 0 : 1);
	}
	wait_child("pidfd_getpid round trip", pid);
}

static void test_pidfd_spawn(void)
{
	pid_t pid = fork();

	if (pid < 0) {
		printf("FAIL pidfd_spawn fork: %s\n", strerror(errno));
		failures++;
		return;
	}
	if (pid == 0) {
		char *argv[] = { (char *)"/bin/true", NULL };
		int fd = -1;
		int rc = pidfd_spawn(&fd, "/bin/true", NULL, NULL, argv, environ);
		pid_t child;
		int status = 0;

		if (rc == ENOSYS)
			_exit(77);
		if (rc != 0)
			_exit(1);
		child = pidfd_getpid(fd);
		if (child <= 0)
			_exit(1);
		if (waitpid(child, &status, 0) != child)
			_exit(1);
		close(fd);
		_exit(WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : 1);
	}
	wait_child("pidfd_spawn /bin/true", pid);
}

/* ------------------------------------------------------------------ */
/* System V signal semantics                                          */
/* ------------------------------------------------------------------ */

static void sysv_handler(int sig)
{
	(void)sig;
}

static void test_sysv_signal(void)
{
	pid_t pid = fork();

	if (pid < 0) {
		printf("FAIL sysv_signal fork: %s\n", strerror(errno));
		failures++;
		return;
	}
	if (pid == 0) {
		struct sigaction sa;

		if (sysv_signal(SIGUSR1, sysv_handler) == SIG_ERR)
			_exit(2);
		raise(SIGUSR1);
		/* SA_RESETHAND: the handler must be gone after delivery. */
		if (sigaction(SIGUSR1, NULL, &sa) != 0
		    || sa.sa_handler != SIG_DFL)
			_exit(3);
		/* Second delivery now takes the default action. */
		raise(SIGUSR1);
		_exit(0);
	}
	{
		int status = 0;

		if (waitpid(pid, &status, 0) < 0) {
			printf("FAIL sysv_signal waitpid\n");
			failures++;
			return;
		}
		check_true("sysv_signal second raise terminates",
			   WIFSIGNALED(status)
			   && WTERMSIG(status) == SIGUSR1);
	}
}

/* ------------------------------------------------------------------ */
/* DES helpers                                                        */
/* ------------------------------------------------------------------ */

static void expected_passwd2des(const char *pw, char out[8])
{
	int i;

	memset(out, 0, 8);
	for (i = 0; pw[i] != '\0' && i < 8; ++i)
		out[i] = (char)((unsigned char)pw[i] << 1);
	for (i = 0; i < 8; ++i) {
		unsigned char c = (unsigned char)out[i] & 0x7f;

		/* DES carries parity in bit 0; glibc's partab[] does too. */
		if ((popcount8(c >> 1) & 1) == 0)
			c |= 1;
		else
			c &= (unsigned char)~1;
		out[i] = (char)c;
	}
}

static void test_des(void)
{
	char key[8] = { 0x00, 0x01, 0x02, 0x7f, (char)0x80, (char)0xff,
			0x55, (char)0xaa };
	char pw_key[8], pw_key2[8], want[8];
	int i, ok = 1;

	des_setparity(key);
	for (i = 0; i < 8; ++i)
		if ((popcount8((unsigned char)key[i]) & 1) != 1)
			ok = 0;
	check_true("des_setparity odd parity", ok);

	/* Every possible byte value must come out with odd parity. */
	for (i = 0; i < 256; ++i) {
		char all[8];
		int j;

		memset(all, i, sizeof all);
		des_setparity(all);
		for (j = 0; j < 8; ++j)
			if ((popcount8((unsigned char)all[j]) & 1) != 1) {
				printf("FAIL des_setparity byte 0x%02x\n", i);
				failures++;
				break;
			}
	}

	passwd2des((char *)"password", pw_key);
	passwd2des((char *)"password", pw_key2);
	expected_passwd2des("password", want);
	check_int("passwd2des deterministic", memcmp(pw_key, pw_key2, 8), 0);
	check_int("passwd2des algorithm", memcmp(pw_key, want, 8), 0);
	ok = 1;
	for (i = 0; i < 8; ++i)
		if ((popcount8((unsigned char)pw_key[i]) & 1) != 1)
			ok = 0;
	check_true("passwd2des odd parity", ok);
}

/* ------------------------------------------------------------------ */
/* NTP wrappers                                                       */
/* ------------------------------------------------------------------ */

static void test_ntp(void)
{
	struct ntptimeval ntv;
	struct timex tx;
	struct timeval now;
	int r;

	memset(&ntv, 0, sizeof ntv);
	r = ntp_gettimex(&ntv);
	check_true("ntp_gettimex succeeds", r != -1);
	check_true("ntp_gettimex time set", ntv.time.tv_sec > 0);
	check_true("ntp_gettimex usec range",
		   ntv.time.tv_usec >= 0 && ntv.time.tv_usec < 1000000);
	check_true("ntp_gettimex maxerror", ntv.maxerror >= 0);
	gettimeofday(&now, NULL);
	check_true("ntp_gettimex time sane",
		   labs((long)(ntv.time.tv_sec - now.tv_sec)) < 60);

	memset(&ntv, 0, sizeof ntv);
	r = ntp_gettime(&ntv);
	check_true("ntp_gettime succeeds", r != -1);
	check_true("ntp_gettime time set", ntv.time.tv_sec > 0);

	memset(&tx, 0, sizeof tx);
	tx.modes = 0;
	r = ntp_adjtime(&tx);
	check_true("ntp_adjtime read succeeds", r != -1);
	check_true("ntp_adjtime time set", tx.time.tv_sec > 0);
}

/* ------------------------------------------------------------------ */
/* chflags                                                            */
/* ------------------------------------------------------------------ */

static void test_chflags(void)
{
	int r;

	errno = 0;
	r = chflags("/tmp", 0);
	check_int("chflags return", r, -1);
	/* The shim documents ENOTSUP; a bare glibc reports ENOSYS. */
	check_true("chflags documented errno",
		   errno == ENOTSUP || errno == ENOSYS);
}

/* ------------------------------------------------------------------ */
/* gshadow / shadow string parsers                                    */
/* ------------------------------------------------------------------ */

static void test_sgent(void)
{
	char gline[] = "grp:hash:admin1,admin2:mem1,mem2";
	struct sgrp *g = sgetsgent(gline);

	check_true("sgetsgent result", g != NULL);
	if (g != NULL) {
		check_str("sgetsgent name", g->sg_namp, "grp");
		check_str("sgetsgent passwd", g->sg_passwd, "hash");
		check_true("sgetsgent admin1",
			   g->sg_adm && g->sg_adm[0]
			   && strcmp(g->sg_adm[0], "admin1") == 0);
		check_true("sgetsgent admin2",
			   g->sg_adm && g->sg_adm[0] && g->sg_adm[1]
			   && strcmp(g->sg_adm[1], "admin2") == 0);
		check_true("sgetsgent admin end",
			   g->sg_adm && g->sg_adm[2] == NULL);
		check_true("sgetsgent member1",
			   g->sg_mem && g->sg_mem[0]
			   && strcmp(g->sg_mem[0], "mem1") == 0);
		check_true("sgetsgent member2",
			   g->sg_mem && g->sg_mem[0] && g->sg_mem[1]
			   && strcmp(g->sg_mem[1], "mem2") == 0);
		check_true("sgetsgent member end",
			   g->sg_mem && g->sg_mem[2] == NULL);
	}

	/* The 9-field line from the task is a shadow entry. */
	{
		char sline[] = "user:hash:123:0:99999:7:0:0:0";
		struct spwd *sp = sgetspent(sline);

		check_true("sgetspent(result) non-null", sp != NULL);
		if (sp != NULL) {
			check_str("sgetspent name", sp->sp_namp, "user");
			check_str("sgetspent passwd", sp->sp_pwdp, "hash");
			check_int("sgetspent lstchg", sp->sp_lstchg, 123);
			check_int("sgetspent min", sp->sp_min, 0);
			check_int("sgetspent max", sp->sp_max, 99999);
			check_int("sgetspent warn", sp->sp_warn, 7);
			check_int("sgetspent inact", sp->sp_inact, 0);
			check_int("sgetspent expire", sp->sp_expire, 0);
			check_int("sgetspent flag", (long long)sp->sp_flag, 0);
		}
	}
}

int main(void)
{
	test_streams();
	test_llseek();
	test_getdirentries();
	test_tgkill();
	test_pidfd_getpid();
	test_pidfd_spawn();
	test_sysv_signal();
	test_des();
	test_ntp();
	test_chflags();
	test_sgent();

	if (failures != 0) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	return 0;
}
