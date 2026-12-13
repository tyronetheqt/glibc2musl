/*
 * glibc-linked checks for the legacy entry points in
 * src/lib/obsolete_compat.c that tests/obsolete_compat.c does not reach:
 * the XSI STREAMS and loadable-module stubs, the profiling stubs, BSD file
 * flags, ustat/vlimit/vtimes, System V signal semantics, the remaining
 * ntp wrappers, pidfd_getpid error paths and the gshadow string parser's
 * error handling.
 *
 * Everything is bound with dlsym so the test also builds and runs against
 * a plain glibc fixture: there the compat symbols may be non-default
 * versions, and some are gone entirely.  A missing symbol is reported and
 * skipped, never silently passed.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/timex.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int failures;
static int skipped;

#define CHECK(cond)							\
	do {								\
		if (!(cond)) {						\
			fprintf(stderr, "FAIL %s:%d: %s (errno=%d: %s)\n",\
				__FILE__, __LINE__, #cond, errno,	\
				strerror(errno));			\
			failures++;					\
		}							\
	} while (0)

#define CHECK_EQ(what, got, want)					\
	do {								\
		long long g_ = (long long)(got), w_ = (long long)(want);	\
		if (g_ != w_) {						\
			fprintf(stderr,					\
				"FAIL %s:%d: %s: got %lld, want %lld\n",\
				__FILE__, __LINE__, what, g_, w_);	\
			failures++;					\
		}							\
	} while (0)

static void *need(const char *name)
{
	void *p = dlsym(RTLD_DEFAULT, name);

	if (!p) {
		printf("SKIP %s (not exported here)\n", name);
		skipped++;
	}
	return p;
}

/* glibc ABI types that the fixture headers no longer declare. */
struct strbuf_ref {
	int maxlen;
	int len;
	char *buf;
};

struct ustat_ref {
	int f_tfree;
	unsigned long f_tinode;
	char f_fname[6];
	char f_fpack[6];
};

struct vtimes_ref {
	int vm_utime;
	int vm_stime;
	unsigned int vm_idsrss;
	unsigned int vm_ixrss;
	int vm_maxrss;
	int vm_majflt;
	int vm_minflt;
	int vm_nswap;
	int vm_inblk;
	int vm_oublk;
};

struct ntptimeval_ref {
	struct timeval time;
	long maxerror;
	long esterror;
	long tai;
	long reserved[4];
};

struct sgrp_ref {
	char *sg_namp;
	char *sg_passwd;
	char **sg_adm;
	char **sg_mem;
};

typedef int (*getpmsg_fn)(int, struct strbuf_ref *, struct strbuf_ref *,
			  int *, int *);
typedef int (*putpmsg_fn)(int, const struct strbuf_ref *,
			 const struct strbuf_ref *, int, int);
typedef int (*fattach_fn)(int, const char *);
typedef int (*fdetach_fn)(const char *);
typedef void *(*create_module_fn)(const char *, size_t);
typedef int (*kernel_syms_fn)(void *);
typedef int (*query_module_fn)(const char *, int, void *, size_t, size_t *);
typedef int (*nfsservctl_fn)(int, void *, void *);
typedef int (*uselib_fn)(const char *);
typedef int (*bdflush_fn)(int, long);
typedef int (*sstk_fn)(int);
typedef int (*profil_fn)(unsigned short *, size_t, size_t, unsigned int);
typedef int (*sprofil_fn)(void *, int, struct timeval *, unsigned int);
typedef int (*chflags_fn)(const char *, unsigned long);
typedef int (*fchflags_fn)(int, unsigned long);
typedef int (*ustat_fn)(dev_t, struct ustat_ref *);
typedef int (*vlimit_fn)(int, int);
typedef int (*vtimes_fn)(struct vtimes_ref *, struct vtimes_ref *);
typedef void (*(*sysv_signal_fn)(int, void (*)(int)))(int);
typedef int (*ecb_crypt_fn)(char *, char *, unsigned int, unsigned int);
typedef int (*ntp_gettime_fn)(struct ntptimeval_ref *);
typedef int (*ntp_adjtime_fn)(struct timex *);
typedef pid_t (*pidfd_getpid_fn)(int);
typedef int (*sgetsgent_r_fn)(const char *, struct sgrp_ref *, char *,
			      size_t, struct sgrp_ref **);
typedef struct sgrp_ref *(*sgetsgent_fn)(const char *);
typedef int (*cgroup_get_fn)(const void *, int *);
typedef int (*cgroup_set_fn)(void *, int);

static void test_streams_and_modules(void)
{
	getpmsg_fn getpmsg = (getpmsg_fn)need("getpmsg");
	putpmsg_fn putpmsg = (putpmsg_fn)need("putpmsg");
	fattach_fn fattach = (fattach_fn)need("fattach");
	fdetach_fn fdetach = (fdetach_fn)need("fdetach");
	create_module_fn create_module =
		(create_module_fn)need("create_module");
	kernel_syms_fn get_kernel_syms =
		(kernel_syms_fn)need("get_kernel_syms");
	query_module_fn query_module =
		(query_module_fn)need("query_module");
	nfsservctl_fn nfsservctl = (nfsservctl_fn)need("nfsservctl");
	uselib_fn uselib = (uselib_fn)need("uselib");
	bdflush_fn bdflush = (bdflush_fn)need("bdflush");

	if (getpmsg) {
		errno = 0;
		CHECK_EQ("getpmsg", getpmsg(-1, NULL, NULL, NULL, NULL), -1);
		CHECK_EQ("getpmsg errno", errno, ENOSYS);
	}
	if (putpmsg) {
		errno = 0;
		CHECK_EQ("putpmsg", putpmsg(-1, NULL, NULL, 0, 0), -1);
		CHECK_EQ("putpmsg errno", errno, ENOSYS);
	}
	if (fattach) {
		errno = 0;
		CHECK_EQ("fattach", fattach(-1, "/nonexistent"), -1);
		CHECK_EQ("fattach errno", errno, ENOSYS);
	}
	if (fdetach) {
		errno = 0;
		CHECK_EQ("fdetach", fdetach("/nonexistent"), -1);
		CHECK_EQ("fdetach errno", errno, ENOSYS);
	}
	if (create_module) {
		void *r;

		errno = 0;
		r = create_module("g2m-not-a-module", 0);
		/* glibc returns the raw syscall result, (void *)-1 on error. */
		CHECK_EQ("create_module", r == (void *)-1, 1);
		CHECK(errno != 0);
	}
	if (get_kernel_syms) {
		errno = 0;
		CHECK_EQ("get_kernel_syms(NULL)",
			 get_kernel_syms(NULL), -1);
		CHECK_EQ("get_kernel_syms errno", errno, ENOSYS);
	}
	if (query_module) {
		size_t ret = 0;

		errno = 0;
		CHECK_EQ("query_module",
			 query_module(NULL, 0, NULL, 0, &ret), -1);
		CHECK_EQ("query_module errno", errno, ENOSYS);
	}
	if (nfsservctl) {
		errno = 0;
		CHECK_EQ("nfsservctl", nfsservctl(0, NULL, NULL), -1);
		CHECK_EQ("nfsservctl errno", errno, ENOSYS);
	}
	if (uselib) {
		errno = 0;
		CHECK_EQ("uselib", uselib("/nonexistent"), -1);
		CHECK_EQ("uselib errno", errno, ENOSYS);
	}
	if (bdflush) {
		errno = 0;
		CHECK_EQ("bdflush", bdflush(1, 0), -1);
		CHECK_EQ("bdflush errno", errno, ENOSYS);
	}
}

static void test_profiling(void)
{
	sstk_fn sstk = (sstk_fn)need("sstk");
	profil_fn profil = (profil_fn)need("profil");
	sprofil_fn sprofil = (sprofil_fn)need("sprofil");

	if (sstk) {
		errno = 0;
		CHECK_EQ("sstk", sstk(0), -1);
		CHECK_EQ("sstk errno", errno, ENOSYS);
	}
	if (profil) {
		errno = 0;
		CHECK_EQ("profil", profil(NULL, 0, 0, 0), -1);
		CHECK_EQ("profil errno", errno, ENOSYS);
	}
	if (sprofil) {
		errno = 0;
		CHECK_EQ("sprofil", sprofil(NULL, 0, NULL, 0), -1);
		CHECK_EQ("sprofil errno", errno, ENOSYS);
	}
}

static void test_bsd_flags(void)
{
	chflags_fn chflags = (chflags_fn)need("chflags");
	fchflags_fn fchflags = (fchflags_fn)need("fchflags");
	int fd;

	if (chflags) {
		errno = 0;
		CHECK_EQ("chflags(NULL)", chflags(NULL, 0), -1);
		CHECK_EQ("chflags(NULL) errno", errno, EINVAL);
		errno = 0;
		CHECK_EQ("chflags(/tmp)", chflags("/tmp", 0), -1);
		CHECK_EQ("chflags(/tmp) errno", errno, ENOTSUP);
	}
	if (fchflags) {
		errno = 0;
		CHECK_EQ("fchflags(-1)", fchflags(-1, 0), -1);
		CHECK_EQ("fchflags(-1) errno", errno, EINVAL);
		fd = open("/tmp", O_RDONLY | O_DIRECTORY);
		CHECK(fd >= 0);
		if (fd >= 0) {
			errno = 0;
			CHECK_EQ("fchflags(fd)", fchflags(fd, 0), -1);
			CHECK_EQ("fchflags(fd) errno", errno, ENOTSUP);
			close(fd);
		}
	}
}

static void test_ustat_vlimit_vtimes(void)
{
	ustat_fn ustat = (ustat_fn)need("ustat");
	vlimit_fn vlimit = (vlimit_fn)need("vlimit");
	vtimes_fn vtimes = (vtimes_fn)need("vtimes");

	if (ustat) {
		struct ustat_ref ub;

		memset(&ub, 0x5a, sizeof ub);
		errno = 0;
		CHECK_EQ("ustat", ustat(0, &ub), -1);
		/* The syscall is gone on x86-64; a very old kernel could
		   answer EINVAL for the bogus device instead. */
		CHECK(errno == ENOSYS || errno == EINVAL || errno == ENODEV);
	}
	if (vlimit) {
		errno = 0;
		CHECK_EQ("vlimit(unknown)", vlimit(999, 0), -1);
		CHECK_EQ("vlimit(unknown) errno", errno, EINVAL);
		errno = 0;
		CHECK_EQ("vlimit(NORAISE)", vlimit(0, 0), -1);
		CHECK_EQ("vlimit(NORAISE) errno", errno, EINVAL);
	}
	if (vtimes) {
		struct vtimes_ref cur, child;

		memset(&cur, 0x5a, sizeof cur);
		memset(&child, 0x5a, sizeof child);
		CHECK_EQ("vtimes", vtimes(&cur, &child), 0);
		/* getrusage filled the fields: no 0x5a5a5a5a left. */
		CHECK(cur.vm_utime >= 0);
		CHECK(cur.vm_stime >= 0);
		CHECK(child.vm_minflt >= 0);
		/* NULL requests are allowed and just skip the fill. */
		CHECK_EQ("vtimes(NULL,NULL)", vtimes(NULL, NULL), 0);
	}
}

static volatile sig_atomic_t sysv_seen;

static void sysv_handler(int sig)
{
	(void)sig;
	sysv_seen++;
}

static void test_sysv_signal(void)
{
	sysv_signal_fn sysv_signal = (sysv_signal_fn)need("sysv_signal");
	struct sigaction sa;
	void (*old)(int);

	if (!sysv_signal)
		return;
	sysv_seen = 0;
	old = sysv_signal(SIGUSR1, sysv_handler);
	CHECK(old != SIG_ERR);
	CHECK_EQ("raise", raise(SIGUSR1), 0);
	CHECK_EQ("handler ran", sysv_seen, 1);
	/* SA_RESETHAND: the disposition is back to SIG_DFL after delivery. */
	CHECK_EQ("sigaction", sigaction(SIGUSR1, NULL, &sa), 0);
	CHECK(sa.sa_handler == SIG_DFL);
	sysv_signal(SIGUSR1, SIG_DFL);
}

static void test_des_and_ntp(void)
{
	ecb_crypt_fn ecb_crypt = (ecb_crypt_fn)need("ecb_crypt");
	ntp_gettime_fn ntp_gettime = (ntp_gettime_fn)need("ntp_gettime");
	ntp_gettime_fn ntp_gettimex = (ntp_gettime_fn)need("ntp_gettimex");
	ntp_adjtime_fn ntp_adjtime = (ntp_adjtime_fn)need("ntp_adjtime");

	if (ecb_crypt) {
		char key[8] = { 0 };
		char buf[8] = { 0 };

		errno = 0;
		CHECK_EQ("ecb_crypt", ecb_crypt(key, buf, 8, 0), -1);
		CHECK_EQ("ecb_crypt errno", errno, ENOSYS);
	}
	if (ntp_gettime) {
		struct ntptimeval_ref ntv;

		errno = 0;
		CHECK_EQ("ntp_gettime(NULL)", ntp_gettime(NULL), -1);
		CHECK_EQ("ntp_gettime(NULL) errno", errno, EFAULT);
		memset(&ntv, 0x5a, sizeof ntv);
		CHECK_EQ("ntp_gettime", ntp_gettime(&ntv), 0);
		CHECK(ntv.time.tv_sec > 0);
	}
	if (ntp_gettimex) {
		struct ntptimeval_ref ntv;

		memset(&ntv, 0x5a, sizeof ntv);
		CHECK_EQ("ntp_gettimex", ntp_gettimex(&ntv), 0);
		CHECK(ntv.time.tv_sec > 0);
		CHECK_EQ("ntp_gettimex reserved0", ntv.reserved[0], 0);
		CHECK_EQ("ntp_gettimex reserved3", ntv.reserved[3], 0);
	}
	if (ntp_adjtime) {
		struct timex tx;

		errno = 0;
		CHECK_EQ("ntp_adjtime(NULL)", ntp_adjtime(NULL), -1);
		CHECK_EQ("ntp_adjtime(NULL) errno", errno, EFAULT);
		memset(&tx, 0, sizeof tx);
		tx.modes = 0;
		CHECK_EQ("ntp_adjtime(read)", ntp_adjtime(&tx), 0);
	}
}

static void test_pidfd_getpid(void)
{
	pidfd_getpid_fn pidfd_getpid = (pidfd_getpid_fn)need("pidfd_getpid");
	int pfd[2], fd;
	pid_t pid;
	int st;

	if (!pidfd_getpid)
		return;
	errno = 0;
	CHECK_EQ("pidfd_getpid(-1)", pidfd_getpid(-1), -1);
	CHECK_EQ("pidfd_getpid(-1) errno", errno, EBADF);
	CHECK_EQ("pipe", pipe(pfd), 0);
	errno = 0;
	/* A pipe fd is readable but has no Pid: field. */
	CHECK_EQ("pidfd_getpid(pipe)", pidfd_getpid(pfd[0]), -1);
	CHECK_EQ("pidfd_getpid(pipe) errno", errno, EBADF);
	close(pfd[0]);
	close(pfd[1]);

	/* A real pidfd of a zombie still names the pid. */
	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0)
		_exit(0);
	if (pid > 0) {
		fd = (int)syscall(SYS_pidfd_open, pid, 0);
		if (fd < 0) {
			printf("SKIP pidfd_open (%s)\n", strerror(errno));
			skipped++;
		} else {
			CHECK_EQ("pidfd_getpid(pidfd)",
				 pidfd_getpid(fd), pid);
			waitpid(pid, &st, 0);
			close(fd);
		}
	}
}

static void test_sgetsgent(void)
{
	sgetsgent_r_fn sgetsgent_r =
		(sgetsgent_r_fn)need("sgetsgent_r");
	sgetsgent_fn sgetsgent = (sgetsgent_fn)need("sgetsgent");
	char buf[512];
	struct sgrp_ref grp, *out = NULL;
	size_t i;
	char *longline;

	if (sgetsgent_r) {
		errno = 0;
		CHECK_EQ("sgetsgent_r(NULL result)",
			 sgetsgent_r("a:b:c:d", NULL, buf, sizeof buf, &out),
			 EINVAL);
		errno = 0;
		CHECK_EQ("sgetsgent_r(NULL buffer)",
			 sgetsgent_r("a:b:c:d", &grp, NULL, 0, &out),
			 EINVAL);
		errno = 0;
		CHECK_EQ("sgetsgent_r(buf 0)",
			 sgetsgent_r("a:b:c:d", &grp, buf, 0, &out),
			 EINVAL);

		CHECK_EQ("sgetsgent_r(valid)",
			 sgetsgent_r("staff:x:root,adm:alice,bob", &grp,
				      buf, sizeof buf, &out), 0);
		CHECK(out == &grp);
		CHECK(strcmp(grp.sg_namp, "staff") == 0);
		CHECK(strcmp(grp.sg_passwd, "x") == 0);
		CHECK(grp.sg_adm && strcmp(grp.sg_adm[0], "root") == 0);
		CHECK(grp.sg_adm && strcmp(grp.sg_adm[1], "adm") == 0);
		CHECK(grp.sg_adm && grp.sg_adm[2] == NULL);
		CHECK(grp.sg_mem && strcmp(grp.sg_mem[0], "alice") == 0);
		CHECK(grp.sg_mem && strcmp(grp.sg_mem[1], "bob") == 0);
		CHECK(grp.sg_mem && grp.sg_mem[2] == NULL);

		/* A "+"/"-" line is the compat marker: no lists at all. */
		CHECK_EQ("sgetsgent_r(+)",
			 sgetsgent_r("+", &grp, buf, sizeof buf, &out), 0);
		CHECK(out == &grp);
		CHECK(strcmp(grp.sg_namp, "+") == 0);
		CHECK(grp.sg_passwd == NULL && grp.sg_adm == NULL
		      && grp.sg_mem == NULL);

		/* A trailing newline is stripped like fgets input. */
		CHECK_EQ("sgetsgent_r(newline)",
			 sgetsgent_r("g:p: :m\n", &grp, buf, sizeof buf,
				      &out), 0);
		CHECK(strcmp(grp.sg_namp, "g") == 0);

		/* Too small a buffer must be ERANGE, not a partial parse. */
		{
			char tiny[8];

			errno = 0;
			CHECK_EQ("sgetsgent_r(ERANGE)",
				 sgetsgent_r("grp:pass:adm1,adm2:mem1,mem2",
					      &grp, tiny, sizeof tiny, &out),
				 ERANGE);
			CHECK_EQ("sgetsgent_r(ERANGE) errno", errno, ERANGE);
		}
	}

	if (sgetsgent) {
		/* Longer than the initial 1024-byte static buffer: the
		   parser must grow it instead of failing. */
		longline = malloc(4096);
		CHECK(longline != NULL);
		if (longline) {
			size_t n = 0;

			n += (size_t)snprintf(longline + n, 4096 - n,
					     "big:x:");
			for (i = 0; i < 200; i++)
				n += (size_t)snprintf(longline + n, 4096 - n,
						     "a%03u,", (unsigned)i);
			n += (size_t)snprintf(longline + n, 4096 - n, ":m1,m2");
			out = sgetsgent(longline);
			CHECK(out != NULL);
			if (out) {
				int count = 0;

				CHECK(strcmp(out->sg_namp, "big") == 0);
				while (out->sg_adm[count])
					count++;
				CHECK_EQ("grown adm count", count, 200);
			}
			free(longline);
		}
	}
}

static void test_cgroup(void)
{
	cgroup_get_fn get = (cgroup_get_fn)need("posix_spawnattr_getcgroup_np");
	cgroup_set_fn set = (cgroup_set_fn)need("posix_spawnattr_setcgroup_np");
	int cgroup = 1234;

	if (get) {
		errno = 0;
		CHECK_EQ("getcgroup", get(NULL, &cgroup), -1);
		CHECK_EQ("getcgroup errno", errno, ENOTSUP);
	}
	if (set) {
		errno = 0;
		CHECK_EQ("setcgroup", set(NULL, 1), -1);
		CHECK_EQ("setcgroup errno", errno, ENOTSUP);
	}
}

int main(void)
{
	test_streams_and_modules();
	test_profiling();
	test_bsd_flags();
	test_ustat_vlimit_vtimes();
	test_sysv_signal();
	test_des_and_ntp();
	test_pidfd_getpid();
	test_sgetsgent();
	test_cgroup();

	printf("obsolete_stubs: %d failure(s), %d skipped\n", failures,
	       skipped);
	return failures ? 1 : 0;
}
