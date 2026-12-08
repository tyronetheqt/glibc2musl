/*
 * obsolete_compat.c - legacy, obsolete and BSD compatibility entry points.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 *
 * glibc still exports a large tail of interfaces whose kernel or System V
 * backing has disappeared.  The rule here is to provide the real behaviour
 * where a modern equivalent exists and an honest, documented failure where
 * it does not - never a fabricated success.
 *
 *   real implementation
 *     llseek              lseek(2); on x86-64 off_t is already 64-bit and
 *                         glibc's llseek is a compat alias of lseek64.
 *     getdirentries       getdents64(2), with glibc's *basep update.
 *     tgkill              syscall(SYS_tgkill).
 *     pidfd_getpid        "Pid:" field of /proc/self/fdinfo/<fd>.
 *     pidfd_spawn[p]      posix_spawn[p] + pidfd_open(child).
 *     sysv_signal         sigaction with SA_RESETHAND|SA_NODEFER.
 *     sgetsgent[_r]       local gshadow line parser (struct sgrp).
 *     des_setparity       odd parity for an 8-byte DES key.
 *     passwd2des          fold password bytes into a DES key.
 *     ntp_gettime[x]      clock_adjtime(CLOCK_REALTIME, modes = 0).
 *     ntp_adjtime         clock_adjtime(CLOCK_REALTIME).
 *     vlimit              setrlimit(2) (the classic V_* values map 1:1 to
 *                         RLIMIT_* minus one, as in glibc).
 *     vtimes              getrusage(2) for self/children.
 *     ustat               syscall(SYS_ustat), or ENOSYS where absent.
 *     bdflush, create_module, get_kernel_syms, query_module,
 *     nfsservctl, uselib  raw syscall(2); modern kernels answer ENOSYS.
 *
 *   documented failure
 *     getmsg, putmsg, getpmsg, putpmsg, fattach, fdetach
 *                         Linux has no STREAMS implementation; glibc itself
 *                         returns ENOSYS for these.
 *     sstk                obsolete stack-growth request; ENOSYS.
 *     profil, sprofil     x86-64 Linux has no profile-buffer syscall (the
 *                         gmon shim samples with SIGPROF instead); ENOSYS.
 *     ecb_crypt, cbc_crypt
 *                         musl has no DES implementation; ENOSYS.
 *     chflags, fchflags   Linux has no BSD file flags; ENOTSUP.  Immutable
 *                         and append-only bits exist behind FS_IOC_SETFLAGS
 *                         but that is a different, privileged interface and
 *                         silently mapping the BSD flag word would lie.
 *     posix_spawnattr_getcgroup_np / setcgroup_np
 *                         musl's posix_spawnattr_t has no cgroup field;
 *                         -1 / ENOTSUP.
 */
#include "g2m.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <shadow.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stropts.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/timex.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#if defined(__GNUC__)
# define G2M_UNUSED __attribute__((unused))
#else
# define G2M_UNUSED
#endif

/* ------------------------------------------------------------------ */
/* XSI STREAMS (removed from Linux)                                    */
/* ------------------------------------------------------------------ */

G2M_EXPORT int getmsg(int fd, struct strbuf *ctlptr, struct strbuf *dataptr,
		      int *flagsp)
{
	(void)fd; (void)ctlptr; (void)dataptr; (void)flagsp;
	errno = ENOSYS;
	return -1;
}

G2M_EXPORT int putmsg(int fd, const struct strbuf *ctlptr,
		      const struct strbuf *dataptr, int flags)
{
	(void)fd; (void)ctlptr; (void)dataptr; (void)flags;
	errno = ENOSYS;
	return -1;
}

G2M_EXPORT int getpmsg(int fd, struct strbuf *ctlptr, struct strbuf *dataptr,
		       int *bandp, int *flagsp)
{
	(void)fd; (void)ctlptr; (void)dataptr; (void)bandp; (void)flagsp;
	errno = ENOSYS;
	return -1;
}

G2M_EXPORT int putpmsg(int fd, const struct strbuf *ctlptr,
		       const struct strbuf *dataptr, int band, int flags)
{
	(void)fd; (void)ctlptr; (void)dataptr; (void)band; (void)flags;
	errno = ENOSYS;
	return -1;
}

G2M_EXPORT int fattach(int fildes, const char *path)
{
	(void)fildes; (void)path;
	errno = ENOSYS;
	return -1;
}

G2M_EXPORT int fdetach(const char *path)
{
	(void)path;
	errno = ENOSYS;
	return -1;
}

/* ------------------------------------------------------------------ */
/* Obsolete loadable-module and misc syscalls                          */
/* ------------------------------------------------------------------ */

G2M_EXPORT void *create_module(const char *name, size_t size)
{
#ifdef SYS_create_module
	return (void *)syscall(SYS_create_module, name, size);
#else
	(void)name; (void)size;
	errno = ENOSYS;
	return (void *)-1;
#endif
}

struct kernel_sym;

G2M_EXPORT int get_kernel_syms(struct kernel_sym *table)
{
#ifdef SYS_get_kernel_syms
	return (int)syscall(SYS_get_kernel_syms, table);
#else
	(void)table;
	errno = ENOSYS;
	return -1;
#endif
}

G2M_EXPORT int query_module(const char *name, int which, void *buf,
			    size_t bufsize, size_t *ret)
{
#ifdef SYS_query_module
	return (int)syscall(SYS_query_module, name, which, buf, bufsize, ret);
#else
	(void)name; (void)which; (void)buf; (void)bufsize; (void)ret;
	errno = ENOSYS;
	return -1;
#endif
}

G2M_EXPORT int nfsservctl(int cmd, void *argp, void *resp)
{
#ifdef SYS_nfsservctl
	return (int)syscall(SYS_nfsservctl, cmd, argp, resp);
#else
	(void)cmd; (void)argp; (void)resp;
	errno = ENOSYS;
	return -1;
#endif
}

G2M_EXPORT int uselib(const char *library)
{
#ifdef SYS_uselib
	return (int)syscall(SYS_uselib, library);
#else
	(void)library;
	errno = ENOSYS;
	return -1;
#endif
}

G2M_EXPORT int bdflush(int func, long data)
{
#ifdef SYS_bdflush
	return (int)syscall(SYS_bdflush, func, data);
#else
	(void)func; (void)data;
	errno = ENOSYS;
	return -1;
#endif
}

G2M_EXPORT int sstk(int incr)
{
	(void)incr;
	errno = ENOSYS;
	return -1;
}

/* ------------------------------------------------------------------ */
/* Profiling                                                          */
/* ------------------------------------------------------------------ */

G2M_EXPORT int profil(unsigned short *sample_buffer, size_t size,
		      size_t offset, unsigned int scale)
{
	(void)sample_buffer; (void)size; (void)offset; (void)scale;
	errno = ENOSYS;
	return -1;
}

struct prof {
	void *pr_base;
	size_t pr_size;
	size_t pr_off;
	unsigned long pr_scale;
};

G2M_EXPORT int sprofil(struct prof *profp, int profcnt, struct timeval *tvp,
		       unsigned int flags)
{
	(void)profp; (void)profcnt; (void)tvp; (void)flags;
	errno = ENOSYS;
	return -1;
}

/* ------------------------------------------------------------------
 * BSD file flags: Linux has no equivalent flag word.
 * ------------------------------------------------------------------ */

G2M_EXPORT int chflags(const char *file, unsigned long flags)
{
	if (file == NULL) {
		errno = EINVAL;
		return -1;
	}
	(void)flags;
	errno = ENOTSUP;
	return -1;
}

G2M_EXPORT int fchflags(int fd, unsigned long flags)
{
	if (fd < 0) {
		errno = EINVAL;
		return -1;
	}
	(void)flags;
	errno = ENOTSUP;
	return -1;
}

/* ------------------------------------------------------------------ */
/* lseek / directory legacy                                           */
/* ------------------------------------------------------------------ */

/*
 * glibc's llseek on x86-64 is a compatibility alias for lseek64: off_t is
 * already 64-bit, so lseek(2) is the whole implementation.
 */
G2M_EXPORT off_t llseek(int fd, off_t offset, int whence)
{
	return lseek(fd, offset, whence);
}

/*
 * getdirentries reads at the file descriptor's current offset and reports
 * the offset the read started from, exactly like glibc's getdirentries64.
 */
G2M_EXPORT ssize_t getdirentries(int fd, char *buf, size_t nbytes,
				off_t *basep)
{
	off_t base = lseek(fd, 0, SEEK_CUR);
	ssize_t result = (ssize_t)syscall(SYS_getdents64, fd, buf, nbytes);

	if (result != -1 && basep != NULL)
		*basep = base;
	return result;
}

/* ------------------------------------------------------------------ */
/* Threads and pidfds                                                 */
/* ------------------------------------------------------------------ */

G2M_EXPORT int tgkill(pid_t tgid, pid_t tid, int sig)
{
#ifdef SYS_tgkill
	return (int)syscall(SYS_tgkill, (long)tgid, (long)tid, (long)sig);
#else
	(void)tgid; (void)tid; (void)sig;
	errno = ENOSYS;
	return -1;
#endif
}

G2M_EXPORT pid_t pidfd_getpid(int fd)
{
	char path[64];
	char buf[4096];
	ssize_t n;
	int file;
	char *p;
	long pid = 0;
	int found = 0;

	if (fd < 0) {
		errno = EBADF;
		return -1;
	}
	snprintf(path, sizeof path, "/proc/self/fdinfo/%d", fd);
	file = open(path, O_RDONLY | O_CLOEXEC);
	if (file < 0) {
		errno = EBADF;
		return -1;
	}
	n = read(file, buf, sizeof buf - 1);
	close(file);
	if (n <= 0) {
		errno = EBADF;
		return -1;
	}
	buf[n] = '\0';

	for (p = buf; p != NULL && *p != '\0';) {
		char *eol = strchr(p, '\n');
		char *q;

		if (eol != NULL)
			*eol = '\0';
		if (strncmp(p, "Pid:", 4) == 0) {
			int neg = 0;

			q = p + 4;
			while (*q == ' ' || *q == '\t')
				++q;
			if (*q == '-') {
				neg = 1;
				++q;
			} else if (*q == '+') {
				break;	/* invalid, like glibc */
			}
			if (*q == '\0')
				break;
			pid = 0;
			found = 1;
			for (; *q != '\0'; ++q) {
				if (*q < '0' || *q > '9') {
					found = 0;
					break;
				}
				pid = pid * 10 + (*q - '0');
				if (pid > INT32_MAX) {
					found = 0;
					break;
				}
			}
			/* glibc only accepts "-1" as a dead-process marker. */
			if (found && neg) {
				if (pid != 1)
					found = 0;
				else
					pid = -1;
			}
			break;
		}
		p = eol != NULL ? eol + 1 : NULL;
	}

	if (!found) {
		errno = EBADF;
		return -1;
	}
	if (pid == 0) {
		/* pidfd from another pid namespace: cannot be resolved. */
		errno = EREMOTE;
		return -1;
	}
	if (pid < 0) {
		errno = ESRCH;
		return -1;
	}
	return (pid_t)pid;
}

static int g2m_pidfd_open(pid_t pid)
{
#ifdef SYS_pidfd_open
	return (int)syscall(SYS_pidfd_open, (long)pid, 0L);
#else
	(void)pid;
	errno = ENOSYS;
	return -1;
#endif
}

static int g2m_pidfd_spawn(int *pidfd, const char *path,
			  const posix_spawn_file_actions_t *file_actions,
			  const posix_spawnattr_t *attrp, char *const argv[],
			  char *const envp[], int use_path)
{
	pid_t pid;
	int status;
	int fd;

	status = use_path
		? posix_spawnp(&pid, path, file_actions, attrp, argv, envp)
		: posix_spawn(&pid, path, file_actions, attrp, argv, envp);
	if (status != 0)
		return status;
	if (pidfd == NULL)
		return 0;

	fd = g2m_pidfd_open(pid);
	if (fd < 0)
		return errno;	/* child is already running; report why */
	*pidfd = fd;
	return 0;
}

G2M_EXPORT int pidfd_spawn(int *pidfd, const char *path,
			  const posix_spawn_file_actions_t *file_actions,
			  const posix_spawnattr_t *attrp, char *const argv[],
			  char *const envp[])
{
	return g2m_pidfd_spawn(pidfd, path, file_actions, attrp, argv, envp, 0);
}

G2M_EXPORT int pidfd_spawnp(int *pidfd, const char *file,
			   const posix_spawn_file_actions_t *file_actions,
			   const posix_spawnattr_t *attrp, char *const argv[],
			   char *const envp[])
{
	return g2m_pidfd_spawn(pidfd, file, file_actions, attrp, argv, envp, 1);
}

G2M_EXPORT int posix_spawnattr_getcgroup_np(const posix_spawnattr_t *attr,
					   int *cgroup)
{
	(void)attr;
	if (cgroup != NULL)
		*cgroup = 0;
	errno = ENOTSUP;
	return -1;
}

G2M_EXPORT int posix_spawnattr_setcgroup_np(posix_spawnattr_t *attr,
					   int cgroup)
{
	(void)attr; (void)cgroup;
	errno = ENOTSUP;
	return -1;
}

/* ------------------------------------------------------------------ */
/* System V signal semantics                                          */
/* ------------------------------------------------------------------ */

G2M_EXPORT void (*__sysv_signal(int sig, void (*handler)(int)))(int)
{
	struct sigaction act, oact;

	if (handler == SIG_ERR || sig < 1 || sig >= NSIG) {
		errno = EINVAL;
		return SIG_ERR;
	}
	memset(&act, 0, sizeof act);
	act.sa_handler = handler;
	sigemptyset(&act.sa_mask);
	act.sa_flags = SA_RESETHAND | SA_NODEFER;
	act.sa_flags &= ~SA_RESTART;
	if (sigaction(sig, &act, &oact) < 0)
		return SIG_ERR;
	return oact.sa_handler;
}

G2M_EXPORT void (*sysv_signal(int sig, void (*handler)(int)))(int)
{
	return __sysv_signal(sig, handler);
}

/* ------------------------------------------------------------------ */
/* DES helpers (no DES cipher in musl)                                */
/* ------------------------------------------------------------------ */

/*
 * Historical DES parity is carried in the least significant bit of each
 * key byte (the bit DES's PC-1 permutation discards), and the high bit is
 * cleared.  This mirrors glibc's partab[] exactly: keep bits 1..6 and set
 * bit 0 so the byte has odd parity.
 */
static unsigned char g2m_odd_parity(unsigned char c)
{
	unsigned char v = c & 0x7f;
	unsigned char t = v >> 1;
	int ones = 0;

	while (t != 0) {
		ones += t & 1;
		t >>= 1;
	}
	if ((ones & 1) == 0)
		v |= 1;
	else
		v &= (unsigned char)~1;
	return v;
}

G2M_EXPORT void des_setparity(char *key)
{
	int i;

	for (i = 0; i < 8; ++i)
		key[i] = (char)g2m_odd_parity((unsigned char)key[i]);
}

G2M_EXPORT void passwd2des(char *pw, char *key)
{
	int i;

	memset(key, 0, 8);
	for (i = 0; *pw != '\0' && i < 8; ++i)
		key[i] ^= (char)((unsigned char)*pw++ << 1);
	des_setparity(key);
}

G2M_EXPORT int ecb_crypt(char *key, char *buf, unsigned int len,
			unsigned int mode)
{
	(void)key; (void)buf; (void)len; (void)mode;
	errno = ENOSYS;
	return -1;
}

G2M_EXPORT int cbc_crypt(char *key, char *buf, unsigned int len,
			unsigned int mode, char *ivec)
{
	(void)key; (void)buf; (void)len; (void)mode; (void)ivec;
	errno = ENOSYS;
	return -1;
}

/* ------------------------------------------------------------------ */
/* NTP wrappers                                                       */
/* ------------------------------------------------------------------ */

/*
 * glibc's struct ntptimeval on x86-64: timeval, maxerror, esterror, tai
 * and four reserved longs.  musl's is only the first three fields, so the
 * glibc layout is spelled out here for the ABI.
 */
struct g2m_ntptimeval {
	struct timeval time;
	long maxerror;
	long esterror;
	long tai;
	long reserved[4];
};

G2M_EXPORT int ntp_gettimex(struct g2m_ntptimeval *ntv)
{
	struct timex tntx;
	int result;

	if (ntv == NULL) {
		errno = EFAULT;
		return -1;
	}
	memset(&tntx, 0, sizeof tntx);
	tntx.modes = 0;
	result = clock_adjtime(CLOCK_REALTIME, &tntx);
	ntv->time = tntx.time;
	ntv->maxerror = tntx.maxerror;
	ntv->esterror = tntx.esterror;
	ntv->tai = tntx.tai;
	ntv->reserved[0] = 0;
	ntv->reserved[1] = 0;
	ntv->reserved[2] = 0;
	ntv->reserved[3] = 0;
	return result;
}

G2M_EXPORT int ntp_gettime(struct g2m_ntptimeval *ntv)
{
	struct timex tntx;
	int result;

	if (ntv == NULL) {
		errno = EFAULT;
		return -1;
	}
	memset(&tntx, 0, sizeof tntx);
	tntx.modes = 0;
	result = clock_adjtime(CLOCK_REALTIME, &tntx);
	/* The historical ABI only promises these three fields. */
	ntv->time = tntx.time;
	ntv->maxerror = tntx.maxerror;
	ntv->esterror = tntx.esterror;
	return result;
}

G2M_EXPORT int ntp_adjtime(struct timex *tntx)
{
	if (tntx == NULL) {
		errno = EFAULT;
		return -1;
	}
	return clock_adjtime(CLOCK_REALTIME, tntx);
}

/* ------------------------------------------------------------------ */
/* ustat / vlimit / vtimes                                            */
/* ------------------------------------------------------------------ */

struct g2m_ustat {
	int f_tfree;
	unsigned long f_tinode;
	char f_fname[6];
	char f_fpack[6];
};

G2M_EXPORT int ustat(dev_t dev, struct g2m_ustat *ubuf)
{
#ifdef SYS_ustat
	unsigned long long kdev = (unsigned long long)dev;

	if ((kdev & 0xffffffffULL) != kdev) {
		errno = EINVAL;
		return -1;
	}
	return (int)syscall(SYS_ustat, (unsigned int)kdev, ubuf);
#else
	(void)dev; (void)ubuf;
	errno = ENOSYS;
	return -1;
#endif
}

/* Classic <sys/vlimit.h> resource numbers. */
enum g2m_vlimit_resource {
	G2M_LIM_NORAISE,
	G2M_LIM_CPU,
	G2M_LIM_FSIZE,
	G2M_LIM_DATA,
	G2M_LIM_STACK,
	G2M_LIM_CORE,
	G2M_LIM_MAXRSS
};

G2M_EXPORT int vlimit(int resource, int value)
{
	if (resource >= G2M_LIM_CPU && resource <= G2M_LIM_MAXRSS) {
		int rlimit_res = resource - 1;
		struct rlimit lims;

		if (getrlimit(rlimit_res, &lims) < 0)
			return -1;
		lims.rlim_cur = (rlim_t)value;
		return setrlimit(rlimit_res, &lims);
	}
	errno = EINVAL;
	return -1;
}

/* glibc's struct vtimes layout (<sys/vtimes.h>). */
struct g2m_vtimes {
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

#define G2M_VTIMES_UNITS_PER_SECOND 60
#define G2M_TIMEVAL_TO_VTIMES(tv) \
	((tv).tv_sec * G2M_VTIMES_UNITS_PER_SECOND \
	 + (tv).tv_usec * G2M_VTIMES_UNITS_PER_SECOND / 1000000)

static int g2m_vtimes_one(struct g2m_vtimes *vt, int who)
{
	if (vt != NULL) {
		struct rusage usage;

		if (getrusage(who, &usage) < 0)
			return -1;
		vt->vm_utime = G2M_TIMEVAL_TO_VTIMES(usage.ru_utime);
		vt->vm_stime = G2M_TIMEVAL_TO_VTIMES(usage.ru_stime);
		vt->vm_idsrss = (unsigned int)(usage.ru_idrss
					       + usage.ru_isrss);
		vt->vm_majflt = (int)usage.ru_majflt;
		vt->vm_minflt = (int)usage.ru_minflt;
		vt->vm_nswap = (int)usage.ru_nswap;
		vt->vm_inblk = (int)usage.ru_inblock;
		vt->vm_oublk = (int)usage.ru_oublock;
	}
	return 0;
}

G2M_EXPORT int vtimes(struct g2m_vtimes *current, struct g2m_vtimes *child)
{
	if (g2m_vtimes_one(current, RUSAGE_SELF) < 0
	    || g2m_vtimes_one(child, RUSAGE_CHILDREN) < 0)
		return -1;
	return 0;
}

/* ------------------------------------------------------------------ */
/* gshadow string parser (struct sgrp, glibc ABI)                     */
/* ------------------------------------------------------------------ */

struct g2m_sgrp {
	char *sg_namp;
	char *sg_passwd;
	char **sg_adm;
	char **sg_mem;
};

_Static_assert(sizeof(struct g2m_sgrp) == 32, "glibc x86-64 sgrp layout");

static int g2m_comma(int c)
{
	return c == ',';
}

/*
 * Store the comma-separated tail of *LINEP in the caller buffer as a
 * NUL-terminated vector.  EOL is the first usable byte, BUF_END the end of
 * the buffer.  The vector is written upward from EOL, like nss_files.c.
 */
static char **g2m_parse_list(char **linep, char *eol, char *buf_end,
			     int terminator_c, int (*sep)(int), int *errnop)
{
	char *line = *linep;
	char **list, **p;

	eol += _Alignof(char *) - 1;
	eol -= ((uintptr_t)eol) % _Alignof(char *);
	list = (char **)eol;
	p = list;
	for (;;) {
		char *elt;
		char endc;

		if ((char *)(p + 2) > buf_end) {
			if (errnop != NULL)
				*errnop = ERANGE;
			return NULL;
		}
		if (*line == '\0')
			break;
		if (*line == terminator_c) {
			++line;
			break;
		}
		while (isspace((unsigned char)*line))
			++line;
		elt = line;
		for (;;) {
			if (*line == '\0' || *line == terminator_c
			    || sep((unsigned char)*line)) {
				if (line > elt)
					*p++ = elt;
				if (*line != '\0') {
					endc = *line;
					*line++ = '\0';
					if (endc == terminator_c)
						goto out;
				}
				break;
			}
			++line;
		}
	}
out:
	*p = NULL;
	*linep = line;
	return list;
}

G2M_EXPORT int sgetsgent_r(const char *string, struct g2m_sgrp *result,
			   char *buffer, size_t buflen,
			   struct g2m_sgrp **resultp)
{
	char *buf_end = buffer + buflen;
	char *buf_start, *line, *nl;

	if (result == NULL || resultp == NULL || buffer == NULL || buflen == 0)
		return EINVAL;

	if ((uintptr_t)string < (uintptr_t)buffer
	    || (uintptr_t)string >= (uintptr_t)buf_end) {
		buffer[buflen - 1] = '\0';
		line = strncpy(buffer, string, buflen);
		if (buffer[buflen - 1] != '\0') {
			errno = ERANGE;
			return ERANGE;
		}
	} else {
		line = (char *)string;
	}

	buf_start = buffer;
	if ((uintptr_t)line >= (uintptr_t)buffer
	    && (uintptr_t)line < (uintptr_t)buf_end)
		buf_start = strchr(line, '\0') + 1;

	nl = strpbrk(line, "\n");
	if (nl != NULL)
		*nl = '\0';

	result->sg_namp = line;
	while (*line != '\0' && *line != ':')
		++line;
	if (*line != '\0')
		*line++ = '\0';

	if (*line == '\0'
	    && (result->sg_namp[0] == '+' || result->sg_namp[0] == '-')) {
		result->sg_passwd = NULL;
		result->sg_adm = NULL;
		result->sg_mem = NULL;
	} else {
		int err = 0;
		char **adm, **mem;

		result->sg_passwd = line;
		while (*line != '\0' && *line != ':')
			++line;
		if (*line != '\0')
			*line++ = '\0';

		adm = g2m_parse_list(&line, buf_start, buf_end, ':',
				     g2m_comma, &err);
		if (adm == NULL) {
			errno = err;
			*resultp = NULL;
			return err;
		}
		result->sg_adm = adm;
		while (*adm != NULL)
			++adm;
		buf_start = (char *)(adm + 1);

		mem = g2m_parse_list(&line, buf_start, buf_end, '\0',
				     g2m_comma, &err);
		if (mem == NULL) {
			errno = err;
			*resultp = NULL;
			return err;
		}
		result->sg_mem = mem;
	}

	*resultp = result;
	return 0;
}

G2M_EXPORT struct g2m_sgrp *sgetsgent(const char *string)
{
	static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
	static char *buffer;
	static size_t buffer_size;
	static struct g2m_sgrp resbuf;
	struct g2m_sgrp *result = NULL;
	int save;
	int ret = 0;

	pthread_mutex_lock(&lock);
	if (buffer == NULL) {
		buffer_size = 1024;
		buffer = malloc(buffer_size);
	}
	while (buffer != NULL
	       && (ret = sgetsgent_r(string, &resbuf, buffer, buffer_size,
				     &result)) != 0
	       && ret == ERANGE) {
		char *new_buf;

		buffer_size += 1024;
		new_buf = realloc(buffer, buffer_size);
		if (new_buf == NULL) {
			save = errno;
			free(buffer);
			errno = save;
		}
		buffer = new_buf;
	}
	if (buffer == NULL)
		result = NULL;
	save = errno;
	pthread_mutex_unlock(&lock);
	errno = save;
	return result;
}
