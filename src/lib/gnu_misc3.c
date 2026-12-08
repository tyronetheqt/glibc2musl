/*
 * Miscellaneous GNU C Library interfaces, third batch: signal and errno
 * descriptions, legacy stream/tty entry points, getdate_r, the Linux
 * syscall wrappers musl does not have, wide/UTF-8 string helpers and a few
 * odd corners (glob_pattern_p, getwd, on_exit, sethostid, timespec_getres).
 *
 * Fresh implementation written from the documented public interfaces, the
 * kernel UAPI and observable glibc behaviour; no GNU C Library source was
 * copied.
 *
 * Deliberately not provided here:
 *   - gethostid: musl already exports it, so it is left alone.
 *   - getutmp/getutmpx: owned by another shim module.
 *   - gmon/profiling entry points: owned by src/lib/gmon.c.
 *
 * Honest limitations are documented at each affected function.
 */
#include "g2m.h"

#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>
#include <utmp.h>
#include <wchar.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

/* ------------------------------------------------------------------ */
/* Signal and errno descriptions                                      */
/* ------------------------------------------------------------------ */

G2M_EXPORT const char *sigabbrev_np(int sig)
{
	switch (sig) {
	case SIGHUP: return "HUP";
	case SIGINT: return "INT";
	case SIGQUIT: return "QUIT";
	case SIGILL: return "ILL";
	case SIGTRAP: return "TRAP";
	case SIGABRT: return "ABRT";
	case SIGBUS: return "BUS";
	case SIGFPE: return "FPE";
	case SIGKILL: return "KILL";
	case SIGUSR1: return "USR1";
	case SIGSEGV: return "SEGV";
	case SIGUSR2: return "USR2";
	case SIGPIPE: return "PIPE";
	case SIGALRM: return "ALRM";
	case SIGTERM: return "TERM";
	case SIGSTKFLT: return "STKFLT";
	case SIGCHLD: return "CHLD";
	case SIGCONT: return "CONT";
	case SIGSTOP: return "STOP";
	case SIGTSTP: return "TSTP";
	case SIGTTIN: return "TTIN";
	case SIGTTOU: return "TTOU";
	case SIGURG: return "URG";
	case SIGXCPU: return "XCPU";
	case SIGXFSZ: return "XFSZ";
	case SIGVTALRM: return "VTALRM";
	case SIGPROF: return "PROF";
	case SIGWINCH: return "WINCH";
	case SIGIO: return "POLL";
	case SIGPWR: return "PWR";
	case SIGSYS: return "SYS";
	default: return NULL;
	}
}

G2M_EXPORT const char *sigdescr_np(int sig)
{
	switch (sig) {
	case SIGHUP: return "Hangup";
	case SIGINT: return "Interrupt";
	case SIGQUIT: return "Quit";
	case SIGILL: return "Illegal instruction";
	case SIGTRAP: return "Trace/breakpoint trap";
	case SIGABRT: return "Aborted";
	case SIGBUS: return "Bus error";
	case SIGFPE: return "Floating point exception";
	case SIGKILL: return "Killed";
	case SIGUSR1: return "User defined signal 1";
	case SIGSEGV: return "Segmentation fault";
	case SIGUSR2: return "User defined signal 2";
	case SIGPIPE: return "Broken pipe";
	case SIGALRM: return "Alarm clock";
	case SIGTERM: return "Terminated";
	case SIGSTKFLT: return "Stack fault";
	case SIGCHLD: return "Child exited";
	case SIGCONT: return "Continued";
	case SIGSTOP: return "Stopped (signal)";
	case SIGTSTP: return "Stopped";
	case SIGTTIN: return "Stopped (tty input)";
	case SIGTTOU: return "Stopped (tty output)";
	case SIGURG: return "Urgent I/O condition";
	case SIGXCPU: return "CPU time limit exceeded";
	case SIGXFSZ: return "File size limit exceeded";
	case SIGVTALRM: return "Virtual timer expired";
	case SIGPROF: return "Profiling timer expired";
	case SIGWINCH: return "Window changed";
	case SIGIO: return "I/O possible";
	case SIGPWR: return "Power failure";
	case SIGSYS: return "Bad system call";
	default: return NULL;
	}
}

/*
 * English descriptions for Linux errno values.  A linear table rather than a
 * switch keeps aliases (EAGAIN/EWOULDBLOCK, ...) from being duplicate cases.
 * Unknown numbers return NULL, as glibc does; the result never depends on the
 * locale.
 */
struct g2m_errdesc {
	int num;
	const char *desc;
};

static const struct g2m_errdesc g2m_errdescs[] = {
	{ 0, "Success" },
	{ EPERM, "Operation not permitted" },
	{ ENOENT, "No such file or directory" },
	{ ESRCH, "No such process" },
	{ EINTR, "Interrupted system call" },
	{ EIO, "Input/output error" },
	{ ENXIO, "No such device or address" },
	{ E2BIG, "Argument list too long" },
	{ ENOEXEC, "Exec format error" },
	{ EBADF, "Bad file descriptor" },
	{ ECHILD, "No child processes" },
	{ EAGAIN, "Resource temporarily unavailable" },
	{ ENOMEM, "Cannot allocate memory" },
	{ EACCES, "Permission denied" },
	{ EFAULT, "Bad address" },
	{ ENOTBLK, "Block device required" },
	{ EBUSY, "Device or resource busy" },
	{ EEXIST, "File exists" },
	{ EXDEV, "Invalid cross-device link" },
	{ ENODEV, "No such device" },
	{ ENOTDIR, "Not a directory" },
	{ EISDIR, "Is a directory" },
	{ EINVAL, "Invalid argument" },
	{ ENFILE, "Too many open files in system" },
	{ EMFILE, "Too many open files" },
	{ ENOTTY, "Inappropriate ioctl for device" },
	{ ETXTBSY, "Text file busy" },
	{ EFBIG, "File too large" },
	{ ENOSPC, "No space left on device" },
	{ ESPIPE, "Illegal seek" },
	{ EROFS, "Read-only file system" },
	{ EMLINK, "Too many links" },
	{ EPIPE, "Broken pipe" },
	{ EDOM, "Numerical argument out of domain" },
	{ ERANGE, "Numerical result out of range" },
	{ EDEADLK, "Resource deadlock avoided" },
	{ ENAMETOOLONG, "File name too long" },
	{ ENOLCK, "No locks available" },
	{ ENOSYS, "Function not implemented" },
	{ ENOTEMPTY, "Directory not empty" },
	{ ELOOP, "Too many levels of symbolic links" },
	{ ENOMSG, "No message of desired type" },
	{ EIDRM, "Identifier removed" },
	{ ECHRNG, "Channel number out of range" },
	{ EL2NSYNC, "Level 2 not synchronized" },
	{ EL3HLT, "Level 3 halted" },
	{ EL3RST, "Level 3 reset" },
	{ ELNRNG, "Link number out of range" },
	{ EUNATCH, "Protocol driver not attached" },
	{ ENOCSI, "No CSI structure available" },
	{ EL2HLT, "Level 2 halted" },
	{ EBADE, "Invalid exchange" },
	{ EBADR, "Invalid request descriptor" },
	{ EXFULL, "Exchange full" },
	{ ENOANO, "No anode" },
	{ EBADRQC, "Invalid request code" },
	{ EBADSLT, "Invalid slot" },
	{ EBFONT, "Bad font file format" },
	{ ENOSTR, "Device not a stream" },
	{ ENODATA, "No data available" },
	{ ETIME, "Timer expired" },
	{ ENOSR, "Out of streams resources" },
	{ ENONET, "Machine is not on the network" },
	{ ENOPKG, "Package not installed" },
	{ EREMOTE, "Object is remote" },
	{ ENOLINK, "Link has been severed" },
	{ EADV, "Advertise error" },
	{ ESRMNT, "Srmount error" },
	{ ECOMM, "Communication error on send" },
	{ EPROTO, "Protocol error" },
	{ EMULTIHOP, "Multihop attempted" },
	{ EDOTDOT, "RFS specific error" },
	{ EBADMSG, "Bad message" },
	{ EOVERFLOW, "Value too large for defined data type" },
	{ ENOTUNIQ, "Name not unique on network" },
	{ EBADFD, "File descriptor in bad state" },
	{ EREMCHG, "Remote address changed" },
	{ ELIBACC, "Can not access a needed shared library" },
	{ ELIBBAD, "Accessing a corrupted shared library" },
	{ ELIBSCN, ".lib section in a.out corrupted" },
	{ ELIBMAX, "Attempting to link in too many shared libraries" },
	{ ELIBEXEC, "Cannot exec a shared library directly" },
	{ EILSEQ, "Invalid or incomplete multibyte or wide character" },
	{ ERESTART, "Interrupted system call should be restarted" },
	{ ESTRPIPE, "Streams pipe error" },
	{ EUSERS, "Too many users" },
	{ ENOTSOCK, "Socket operation on non-socket" },
	{ EDESTADDRREQ, "Destination address required" },
	{ EMSGSIZE, "Message too long" },
	{ EPROTOTYPE, "Protocol wrong type for socket" },
	{ ENOPROTOOPT, "Protocol not available" },
	{ EPROTONOSUPPORT, "Protocol not supported" },
	{ ESOCKTNOSUPPORT, "Socket type not supported" },
	{ EOPNOTSUPP, "Operation not supported" },
	{ EPFNOSUPPORT, "Protocol family not supported" },
	{ EAFNOSUPPORT, "Address family not supported by protocol" },
	{ EADDRINUSE, "Address already in use" },
	{ EADDRNOTAVAIL, "Cannot assign requested address" },
	{ ENETDOWN, "Network is down" },
	{ ENETUNREACH, "Network is unreachable" },
	{ ENETRESET, "Network dropped connection on reset" },
	{ ECONNABORTED, "Software caused connection abort" },
	{ ECONNRESET, "Connection reset by peer" },
	{ ENOBUFS, "No buffer space available" },
	{ EISCONN, "Transport endpoint is already connected" },
	{ ENOTCONN, "Transport endpoint is not connected" },
	{ ESHUTDOWN, "Cannot send after transport endpoint shutdown" },
	{ ETOOMANYREFS, "Too many references: cannot splice" },
	{ ETIMEDOUT, "Connection timed out" },
	{ ECONNREFUSED, "Connection refused" },
	{ EHOSTDOWN, "Host is down" },
	{ EHOSTUNREACH, "No route to host" },
	{ EALREADY, "Operation already in progress" },
	{ EINPROGRESS, "Operation now in progress" },
	{ ESTALE, "Stale file handle" },
	{ EUCLEAN, "Structure needs cleaning" },
	{ ENOTNAM, "Not a XENIX named type file" },
	{ ENAVAIL, "No XENIX semaphores available" },
	{ EISNAM, "Is a named type file" },
	{ EREMOTEIO, "Remote I/O error" },
	{ EDQUOT, "Disk quota exceeded" },
	{ ENOMEDIUM, "No medium found" },
	{ EMEDIUMTYPE, "Wrong medium type" },
	{ ECANCELED, "Operation canceled" },
	{ ENOKEY, "Required key not available" },
	{ EKEYEXPIRED, "Key has expired" },
	{ EKEYREVOKED, "Key has been revoked" },
	{ EKEYREJECTED, "Key was rejected by service" },
	{ EOWNERDEAD, "Owner died" },
	{ ENOTRECOVERABLE, "State not recoverable" },
	{ ERFKILL, "Operation not possible due to RF-kill" },
	{ EHWPOISON, "Memory page has hardware error" },
};

G2M_EXPORT const char *strerrordesc_np(int err)
{
	size_t i;

	for (i = 0; i < sizeof g2m_errdescs / sizeof g2m_errdescs[0]; i++)
		if (g2m_errdescs[i].num == err)
			return g2m_errdescs[i].desc;
	return NULL;
}

/* ------------------------------------------------------------------ */
/* fcloseall                                                          */
/* ------------------------------------------------------------------ */

/*
 * musl keeps its list of open streams in a hidden libc variable, so a shim
 * cannot walk it.  Instead the stdio constructors are interposed: every
 * stream returned by fopen/fdopen/freopen/tmpfile is recorded here, fclose
 * removes it again, and fcloseall closes the remaining ones.  Standard
 * streams are never recorded (glibc's fcloseall leaves them open too).
 *
 * Streams created through entry points not interposed here (popen,
 * fmemopen, open_memstream, fopencookie, ...) are not seen by fcloseall.
 * That is the honest limit of this approach; everything opened through the
 * ordinary file-stream API is handled.
 */
struct g2m_stream {
	FILE *fp;
	struct g2m_stream *next;
};

static pthread_mutex_t g2m_stream_lock = PTHREAD_MUTEX_INITIALIZER;
static struct g2m_stream *g2m_streams;

static FILE *(*g2m_real_fopen)(const char *, const char *);
static FILE *(*g2m_real_fdopen)(int, const char *);
static FILE *(*g2m_real_freopen)(const char *, const char *, FILE *);
static FILE *(*g2m_real_tmpfile)(void);
static int (*g2m_real_fclose)(FILE *);

static void g2m_stream_track(FILE *fp)
{
	struct g2m_stream *node;

	if (!fp || fp == stdin || fp == stdout || fp == stderr)
		return;
	node = malloc(sizeof *node);
	if (!node)
		return;
	node->fp = fp;
	pthread_mutex_lock(&g2m_stream_lock);
	node->next = g2m_streams;
	g2m_streams = node;
	pthread_mutex_unlock(&g2m_stream_lock);
}

static void g2m_stream_untrack(FILE *fp)
{
	struct g2m_stream **link;

	pthread_mutex_lock(&g2m_stream_lock);
	for (link = &g2m_streams; *link; link = &(*link)->next) {
		if ((*link)->fp == fp) {
			struct g2m_stream *node = *link;

			*link = node->next;
			free(node);
			break;
		}
	}
	pthread_mutex_unlock(&g2m_stream_lock);
}

G2M_EXPORT FILE *fopen(const char *path, const char *mode)
{
	FILE *fp;

	if (!g2m_real_fopen)
		g2m_real_fopen = dlsym(RTLD_NEXT, "fopen");
	if (!g2m_real_fopen) {
		errno = ENOSYS;
		return NULL;
	}
	fp = g2m_real_fopen(path, mode);
	g2m_stream_track(fp);
	return fp;
}

G2M_EXPORT FILE *fdopen(int fd, const char *mode)
{
	FILE *fp;

	if (!g2m_real_fdopen)
		g2m_real_fdopen = dlsym(RTLD_NEXT, "fdopen");
	if (!g2m_real_fdopen) {
		errno = ENOSYS;
		return NULL;
	}
	fp = g2m_real_fdopen(fd, mode);
	g2m_stream_track(fp);
	return fp;
}

G2M_EXPORT FILE *freopen(const char *path, const char *mode, FILE *stream)
{
	FILE *fp;

	g2m_stream_untrack(stream);
	if (!g2m_real_freopen)
		g2m_real_freopen = dlsym(RTLD_NEXT, "freopen");
	if (!g2m_real_freopen) {
		errno = ENOSYS;
		return NULL;
	}
	fp = g2m_real_freopen(path, mode, stream);
	g2m_stream_track(fp);
	return fp;
}

G2M_EXPORT FILE *tmpfile(void)
{
	FILE *fp;

	if (!g2m_real_tmpfile)
		g2m_real_tmpfile = dlsym(RTLD_NEXT, "tmpfile");
	if (!g2m_real_tmpfile) {
		errno = ENOSYS;
		return NULL;
	}
	fp = g2m_real_tmpfile();
	g2m_stream_track(fp);
	return fp;
}

G2M_EXPORT int fclose(FILE *fp)
{
	g2m_stream_untrack(fp);
	if (!g2m_real_fclose)
		g2m_real_fclose = dlsym(RTLD_NEXT, "fclose");
	if (!g2m_real_fclose) {
		errno = ENOSYS;
		return EOF;
	}
	return g2m_real_fclose(fp);
}

G2M_EXPORT int fcloseall(void)
{
	struct g2m_stream *list, *node, *next;
	int ret = 0;

	if (!g2m_real_fclose)
		g2m_real_fclose = dlsym(RTLD_NEXT, "fclose");
	if (!g2m_real_fclose) {
		errno = ENOSYS;
		return EOF;
	}
	pthread_mutex_lock(&g2m_stream_lock);
	list = g2m_streams;
	g2m_streams = NULL;
	pthread_mutex_unlock(&g2m_stream_lock);

	for (node = list; node; node = next) {
		next = node->next;
		if (g2m_real_fclose(node->fp) != 0)
			ret = EOF;
		free(node);
	}
	return ret;
}

/* ------------------------------------------------------------------ */
/* Legacy stream/tty entry points                                     */
/* ------------------------------------------------------------------ */

G2M_EXPORT int getpt(void)
{
	return open("/dev/ptmx", O_RDWR | O_NOCTTY);
}

G2M_EXPORT int ttyslot(void)
{
	const char *name = NULL;
	struct utmp *u;
	int fd, slot = 0;

	for (fd = 0; fd <= 2 && !name; fd++)
		if (isatty(fd))
			name = ttyname(fd);
	if (!name)
		return 0;
	if (strncmp(name, "/dev/", 5) == 0)
		name += 5;

	setutent();
	while ((u = getutent()) != NULL) {
		if (u->ut_line[0] && strcmp(u->ut_line, name) == 0) {
			endutent();
			return slot;
		}
		slot++;
	}
	endutent();
	return 0;
}

/*
 * The sgtty interface has no usable Linux kernel backing (the TIOCGETP /
 * TIOCSETP ioctls and struct sgttyb are a BSD-ism that musl does not even
 * define).  Return ENOSYS rather than pretend to set terminal parameters.
 */
struct sgttyb;

G2M_EXPORT int gtty(int fd, struct sgttyb *params)
{
	(void)fd;
	(void)params;
	errno = ENOSYS;
	return -1;
}

G2M_EXPORT int stty(int fd, const struct sgttyb *params)
{
	(void)fd;
	(void)params;
	errno = ENOSYS;
	return -1;
}

G2M_EXPORT int revoke(const char *file)
{
	(void)file;
	errno = ENOSYS;
	return -1;
}

G2M_EXPORT int setlogin(const char *name)
{
	(void)name;
	errno = ENOSYS;
	return -1;
}

/* ------------------------------------------------------------------ */
/* getdate_r                                                          */
/* ------------------------------------------------------------------ */

/*
 * Parse STRING with the first matching line of $DATEMSK.  This uses musl's
 * strptime rather than reimplementing glibc's template engine, so the
 * directives musl understands (%Y %m %d %H %M %S %B %b %a %A %p %Z %z ...)
 * are supported and glibc extensions outside strptime are not.  Fields the
 * template does not mention keep their current local-time value, and blank
 * template lines are ignored.
 *
 * Return values follow glibc: 0 on success, 1 for an unset DATEMSK, 2 when
 * the file cannot be opened, 3 when it cannot be stat'ed, 4 when it is not a
 * regular file, 5 on a read error, 6 on allocation failure, 7 when no line
 * matches, and 8 for a matching but invalid date.
 */
G2M_EXPORT int getdate_r(const char *string, struct tm *resbufp)
{
	const char *datemsk;
	struct stat st;
	FILE *fp;
	char *line = NULL;
	size_t linecap = 0;
	ssize_t len;
	int ret = 7;
	time_t now;
	struct tm tm;

	datemsk = getenv("DATEMSK");
	if (!datemsk || !*datemsk)
		return 1;
	if (stat(datemsk, &st) != 0)
		return 3;
	if (!S_ISREG(st.st_mode))
		return 4;
	fp = fopen(datemsk, "r");
	if (!fp)
		return 2;

	now = time(NULL);
	if (localtime_r(&now, &tm) == NULL) {
		fclose(fp);
		return 8;
	}

	while ((len = getline(&line, &linecap, fp)) >= 0) {
		char *p;
		int year, mon, mday, hour, min, sec;
		time_t t;

		while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r'))
			line[--len] = '\0';
		p = line;
		while (isspace((unsigned char)*p))
			p++;
		if (*p == '\0')
			continue;

		/* Every template starts from the current local time. */
		if (localtime_r(&now, &tm) == NULL)
			continue;
		tm.tm_isdst = -1;
		p = strptime(string, line, &tm);
		if (!p)
			continue;
		while (isspace((unsigned char)*p))
			p++;
		if (*p != '\0')
			continue;

		year = tm.tm_year;
		mon = tm.tm_mon;
		mday = tm.tm_mday;
		hour = tm.tm_hour;
		min = tm.tm_min;
		sec = tm.tm_sec;
		/* Out-of-range fields mean the line did not really match. */
		if (mon < 0 || mon > 11 || mday < 1 || mday > 31 ||
		    hour < 0 || hour > 23 || min < 0 || min > 59 ||
		    sec < 0 || sec > 60)
			continue;
		t = mktime(&tm);
		if (t == (time_t)-1 ||
		    tm.tm_year != year || tm.tm_mon != mon ||
		    tm.tm_mday != mday || tm.tm_hour != hour ||
		    tm.tm_min != min || tm.tm_sec != sec) {
			ret = 8;
			continue;
		}
		*resbufp = tm;
		ret = 0;
		break;
	}

	if (ret == 7 && ferror(fp))
		ret = errno == ENOMEM ? 6 : 5;
	free(line);
	fclose(fp);
	return ret;
}

/* ------------------------------------------------------------------ */
/* Linux syscall wrappers                                             */
/* ------------------------------------------------------------------ */

G2M_EXPORT int getcpu(unsigned int *cpu, unsigned int *node)
{
#ifdef SYS_getcpu
	return (int)syscall(SYS_getcpu, cpu, node, NULL);
#else
	(void)cpu;
	(void)node;
	errno = ENOSYS;
	return -1;
#endif
}

G2M_EXPORT int pidfd_open(pid_t pid, unsigned int flags)
{
#ifdef SYS_pidfd_open
	return (int)syscall(SYS_pidfd_open, (long)pid, (long)flags);
#else
	(void)pid;
	(void)flags;
	errno = ENOSYS;
	return -1;
#endif
}

G2M_EXPORT int pidfd_getfd(int pidfd, int targetfd, unsigned int flags)
{
#ifdef SYS_pidfd_getfd
	return (int)syscall(SYS_pidfd_getfd, (long)pidfd, (long)targetfd,
			    (long)flags);
#else
	(void)pidfd;
	(void)targetfd;
	(void)flags;
	errno = ENOSYS;
	return -1;
#endif
}

G2M_EXPORT int pidfd_send_signal(int pidfd, int sig, siginfo_t *info,
				unsigned int flags)
{
#ifdef SYS_pidfd_send_signal
	return (int)syscall(SYS_pidfd_send_signal, (long)pidfd, (long)sig,
			    info, (long)flags);
#else
	(void)pidfd;
	(void)sig;
	(void)info;
	(void)flags;
	errno = ENOSYS;
	return -1;
#endif
}

G2M_EXPORT int pkey_alloc(unsigned int flags, unsigned int access)
{
#ifdef SYS_pkey_alloc
	return (int)syscall(SYS_pkey_alloc, (long)flags, (long)access);
#else
	(void)flags;
	(void)access;
	errno = ENOSYS;
	return -1;
#endif
}

G2M_EXPORT int pkey_free(int key)
{
#ifdef SYS_pkey_free
	return (int)syscall(SYS_pkey_free, (long)key);
#else
	(void)key;
	errno = ENOSYS;
	return -1;
#endif
}

G2M_EXPORT int pkey_mprotect(void *addr, size_t len, int prot, int key)
{
#ifdef SYS_pkey_mprotect
	return (int)syscall(SYS_pkey_mprotect, addr, len, (long)prot,
			    (long)key);
#else
	(void)addr;
	(void)len;
	(void)prot;
	(void)key;
	errno = ENOSYS;
	return -1;
#endif
}

/*
 * PKRU access.  The arch_prctl(ARCH_GET/SET_PKRU) interface is not available
 * on every kernel even when protection keys work, so use the RDPKRU/WRPKRU
 * instructions directly after checking CPUID for CPU and OS support (the
 * same check glibc makes).
 */
static int g2m_pku_available(void)
{
	unsigned int eax = 7, ebx, ecx = 0, edx;

	__asm__ volatile("cpuid"
			 : "+a"(eax), "=b"(ebx), "+c"(ecx), "=d"(edx));
	/* ECX bit 3: PKU, bit 4: OSPKE. */
	return (ecx & (1u << 3)) && (ecx & (1u << 4));
}

static unsigned int g2m_rdpkru(void)
{
	unsigned int eax, edx, ecx = 0;

	__asm__ volatile(".byte 0x0f, 0x01, 0xee"
			 : "=a"(eax), "=d"(edx)
			 : "c"(ecx));
	return eax;
}

static void g2m_wrpkru(unsigned int val)
{
	unsigned int eax = val, edx = 0, ecx = 0;

	__asm__ volatile(".byte 0x0f, 0x01, 0xef"
			 :
			 : "a"(eax), "c"(ecx), "d"(edx));
}

G2M_EXPORT int pkey_set(int key, unsigned int access)
{
	unsigned int pkru;

	if (key < 0 || key > 15 || access > 3) {
		errno = EINVAL;
		return -1;
	}
	if (!g2m_pku_available()) {
		errno = EINVAL;
		return -1;
	}
	pkru = g2m_rdpkru();
	pkru &= ~(3u << (key * 2));
	pkru |= access << (key * 2);
	g2m_wrpkru(pkru);
	return 0;
}

G2M_EXPORT int pkey_get(int key)
{
	if (key < 0 || key > 15) {
		errno = EINVAL;
		return -1;
	}
	if (!g2m_pku_available()) {
		errno = EINVAL;
		return -1;
	}
	return (int)((g2m_rdpkru() >> (key * 2)) & 3);
}

/* Same layout as glibc's and the kernel's struct sched_attr. */
struct sched_attr {
	uint32_t size;
	uint32_t sched_policy;
	uint64_t sched_flags;
	int32_t sched_nice;
	uint32_t sched_priority;
	uint64_t sched_runtime;
	uint64_t sched_deadline;
	uint64_t sched_period;
	uint32_t sched_util_min;
	uint32_t sched_util_max;
};

G2M_EXPORT int sched_getattr(pid_t tid, struct sched_attr *attr,
			     unsigned int size, unsigned int flags)
{
#ifdef SYS_sched_getattr
	return (int)syscall(SYS_sched_getattr, (long)tid, attr, (long)size,
			    (long)flags);
#else
	(void)tid;
	(void)attr;
	(void)size;
	(void)flags;
	errno = ENOSYS;
	return -1;
#endif
}

G2M_EXPORT int sched_setattr(pid_t tid, struct sched_attr *attr,
			     unsigned int flags)
{
#ifdef SYS_sched_setattr
	return (int)syscall(SYS_sched_setattr, (long)tid, attr, (long)flags);
#else
	(void)tid;
	(void)attr;
	(void)flags;
	errno = ENOSYS;
	return -1;
#endif
}

G2M_EXPORT ssize_t process_madvise(int pid_fd, const struct iovec *iov,
				  size_t count, int advice,
				  unsigned int flags)
{
#ifdef SYS_process_madvise
	return (ssize_t)syscall(SYS_process_madvise, (long)pid_fd, iov, count,
			       (long)advice, (long)flags);
#else
	(void)pid_fd;
	(void)iov;
	(void)count;
	(void)advice;
	(void)flags;
	errno = ENOSYS;
	return -1;
#endif
}

G2M_EXPORT int process_mrelease(int pidfd, unsigned int flags)
{
#ifdef SYS_process_mrelease
	return (int)syscall(SYS_process_mrelease, (long)pidfd, (long)flags);
#else
	(void)pidfd;
	(void)flags;
	errno = ENOSYS;
	return -1;
#endif
}

G2M_EXPORT int fsopen(const char *fs_name, unsigned int flags)
{
#ifdef SYS_fsopen
	return (int)syscall(SYS_fsopen, fs_name, (long)flags);
#else
	(void)fs_name;
	(void)flags;
	errno = ENOSYS;
	return -1;
#endif
}

G2M_EXPORT int fsconfig(int fd, unsigned int cmd, const char *key,
			const void *value, int aux)
{
#ifdef SYS_fsconfig
	return (int)syscall(SYS_fsconfig, (long)fd, (long)cmd, key, value,
			    (long)aux);
#else
	(void)fd;
	(void)cmd;
	(void)key;
	(void)value;
	(void)aux;
	errno = ENOSYS;
	return -1;
#endif
}

G2M_EXPORT int fsmount(int fd, unsigned int flags, unsigned int ms_flags)
{
#ifdef SYS_fsmount
	return (int)syscall(SYS_fsmount, (long)fd, (long)flags,
			    (long)ms_flags);
#else
	(void)fd;
	(void)flags;
	(void)ms_flags;
	errno = ENOSYS;
	return -1;
#endif
}

G2M_EXPORT int fspick(int dfd, const char *path, unsigned int flags)
{
#ifdef SYS_fspick
	return (int)syscall(SYS_fspick, (long)dfd, path, (long)flags);
#else
	(void)dfd;
	(void)path;
	(void)flags;
	errno = ENOSYS;
	return -1;
#endif
}

/* ------------------------------------------------------------------ */
/* Wide and UTF-8 string helpers                                      */
/* ------------------------------------------------------------------ */

G2M_EXPORT wchar_t *wcschrnul(const wchar_t *s, wchar_t wc)
{
	while (*s && *s != wc)
		s++;
	return (wchar_t *)s;
}

G2M_EXPORT size_t wcslcpy(wchar_t *dest, const wchar_t *src, size_t size)
{
	size_t len = wcslen(src);

	if (size > 0) {
		size_t n = len < size - 1 ? len : size - 1;

		wmemcpy(dest, src, n);
		dest[n] = L'\0';
	}
	return len;
}

G2M_EXPORT size_t wcslcat(wchar_t *dest, const wchar_t *src, size_t size)
{
	size_t dlen = wcslen(dest);
	size_t slen = wcslen(src);

	if (dlen < size) {
		size_t room = size - dlen - 1;
		size_t n = slen < room ? slen : room;

		wmemcpy(dest + dlen, src, n);
		dest[dlen + n] = L'\0';
	}
	return dlen + slen;
}

G2M_EXPORT wchar_t *wmempcpy(wchar_t *dest, const wchar_t *src, size_t n)
{
	wmemcpy(dest, src, n);
	return dest + n;
}

/*
 * C23 mbrtoc8/c8rtomb.  musl's only multibyte encoding is UTF-8, so the
 * conversion is UTF-8 in and UTF-8 out.  mbrtoc8 decodes one complete
 * multibyte character with mbrtowc, re-encodes it as UTF-8 and hands out one
 * code unit per call: the first call returns the bytes consumed by mbrtowc,
 * later calls return (size_t)-3 for the remaining code units.  c8rtomb
 * accumulates UTF-8 code units, validates the completed sequence with
 * mbrtowc and stores it with wcrtomb.
 *
 * The pending code units are kept inside the caller's mbstate_t (8 bytes on
 * x86-64), tagged so they cannot be mistaken for the UTF-8 decoder's own
 * partial state.  This is the one piece of layout knowledge the code relies
 * on: sizeof(mbstate_t) >= 8 on this ABI.
 */
_Static_assert(sizeof(mbstate_t) >= 8,
	       "mbrtoc8/c8rtomb need eight bytes of mbstate_t");

#define G2M_PEND_M0 'G'
#define G2M_PEND_M1 '2'
#define G2M_PEND_M2 'M'
#define G2M_C8_M2 '8'

static int g2m_utf8_encode(wchar_t wc, unsigned char out[4])
{
	uint32_t c = (uint32_t)wc;

	if (c < 0x80) {
		out[0] = (unsigned char)c;
		return 1;
	}
	if (c < 0x800) {
		out[0] = 0xC0 | (c >> 6);
		out[1] = 0x80 | (c & 0x3F);
		return 2;
	}
	if (c < 0x10000) {
		out[0] = 0xE0 | (c >> 12);
		out[1] = 0x80 | ((c >> 6) & 0x3F);
		out[2] = 0x80 | (c & 0x3F);
		return 3;
	}
	out[0] = 0xF0 | (c >> 18);
	out[1] = 0x80 | ((c >> 12) & 0x3F);
	out[2] = 0x80 | ((c >> 6) & 0x3F);
	out[3] = 0x80 | (c & 0x3F);
	return 4;
}

static int g2m_pending_take(mbstate_t *ps, unsigned char *out)
{
	unsigned char *p = (unsigned char *)ps;
	unsigned int count;

	if (p[0] != G2M_PEND_M0 || p[1] != G2M_PEND_M1 ||
	    p[2] != G2M_PEND_M2)
		return 0;
	count = p[3];
	if (count < 1 || count > 3)
		return 0;
	if (out)
		*out = p[4];
	if (--count == 0)
		memset(ps, 0, sizeof *ps);
	else {
		p[3] = (unsigned char)count;
		memmove(p + 4, p + 5, count);
	}
	return 1;
}

static void g2m_pending_put(mbstate_t *ps, const unsigned char *bytes, int n)
{
	unsigned char *p = (unsigned char *)ps;

	memset(ps, 0, sizeof *ps);
	p[0] = G2M_PEND_M0;
	p[1] = G2M_PEND_M1;
	p[2] = G2M_PEND_M2;
	p[3] = (unsigned char)n;
	memcpy(p + 4, bytes, (size_t)n);
}

G2M_EXPORT size_t mbrtoc8(unsigned char *pc8, const char *s, size_t n,
			 mbstate_t *ps)
{
	static mbstate_t internal;
	wchar_t wc;
	unsigned char buf[4];
	size_t r;
	int len;

	if (!ps)
		ps = &internal;
	if (g2m_pending_take(ps, pc8))
		return (size_t)-3;
	if (s == NULL) {
		memset(ps, 0, sizeof *ps);
		if (pc8)
			*pc8 = 0;
		return 0;
	}
	r = mbrtowc(&wc, s, n, ps);
	if (r == (size_t)-1 || r == (size_t)-2)
		return r;
	len = g2m_utf8_encode(wc, buf);
	if (pc8)
		*pc8 = buf[0];
	if (len > 1)
		g2m_pending_put(ps, buf + 1, len - 1);
	return r;
}

G2M_EXPORT size_t c8rtomb(char *s, unsigned char c8, mbstate_t *ps)
{
	static mbstate_t internal;
	unsigned char *p;
	unsigned char seq[4];
	unsigned int count, need, i;
	wchar_t wc;
	mbstate_t tmp;
	size_t r;

	if (!ps)
		ps = &internal;
	p = (unsigned char *)ps;
	if (c8 == 0) {
		memset(ps, 0, sizeof *ps);
		if (s)
			*s = '\0';
		return 1;
	}
	if (c8 < 0x80) {
		if (p[0] == G2M_PEND_M0 && p[1] == '8' && p[2] == G2M_C8_M2) {
			errno = EILSEQ;
			return (size_t)-1;
		}
		if (s)
			*s = (char)c8;
		return 1;
	}
	if (c8 >= 0xC2 && c8 <= 0xDF)
		need = 2;
	else if (c8 >= 0xE0 && c8 <= 0xEF)
		need = 3;
	else if (c8 >= 0xF0 && c8 <= 0xF4)
		need = 4;
	else if (c8 >= 0x80 && c8 <= 0xBF) {
		if (p[0] != G2M_PEND_M0 || p[1] != '8' || p[2] != G2M_C8_M2) {
			errno = EILSEQ;
			return (size_t)-1;
		}
		count = p[3];
		seq[0] = p[4];
		for (i = 1; i < count; i++)
			seq[i] = p[4 + i];
		seq[count++] = c8;
		if (count < (seq[0] >= 0xF0 ? 4 :
			     seq[0] >= 0xE0 ? 3 :
			     seq[0] >= 0xC0 ? 2 : 1)) {
			p[3] = (unsigned char)count;
			for (i = 0; i < count; i++)
				p[4 + i] = seq[i];
			return 0;
		}
		memset(&tmp, 0, sizeof tmp);
		r = mbrtowc(&wc, (const char *)seq, count, &tmp);
		if (r != count) {
			memset(ps, 0, sizeof *ps);
			errno = EILSEQ;
			return (size_t)-1;
		}
		memset(ps, 0, sizeof *ps);
		memset(&tmp, 0, sizeof tmp);
		r = wcrtomb(s, wc, &tmp);
		return r;
	} else {
		errno = EILSEQ;
		return (size_t)-1;
	}

	/* Leading byte: start a new sequence. */
	if (p[0] == G2M_PEND_M0 && p[1] == '8' && p[2] == G2M_C8_M2) {
		errno = EILSEQ;
		return (size_t)-1;
	}
	memset(ps, 0, sizeof *ps);
	p[0] = G2M_PEND_M0;
	p[1] = '8';
	p[2] = G2M_C8_M2;
	p[3] = 1;
	p[4] = c8;
	(void)need;
	return 0;
}

/* ------------------------------------------------------------------ */
/* Miscellaneous                                                      */
/* ------------------------------------------------------------------ */

G2M_EXPORT int glob_pattern_p(const char *pattern, int quote)
{
	int open = 0;
	const char *p;

	for (p = pattern; *p; p++) {
		switch (*p) {
		case '?':
		case '*':
			return 1;
		case '\\':
			if (quote && p[1] != '\0')
				p++;
			break;
		case '[':
			open = 1;
			break;
		case ']':
			if (open)
				return 1;
			break;
		}
	}
	return 0;
}

G2M_EXPORT char *getwd(char *buf)
{
	return getcwd(buf, PATH_MAX);
}

/*
 * on_exit is emulated with atexit.  Callbacks run LIFO within the group,
 * but the whole group runs at the position of the first on_exit call in the
 * atexit order, and atexit gives no exit status, so callbacks receive 0.
 */
struct g2m_onexit {
	void (*fn)(int, void *);
	void *arg;
	struct g2m_onexit *next;
};

static struct g2m_onexit *g2m_onexit_list;
static int g2m_onexit_registered;

static void g2m_onexit_run(void)
{
	struct g2m_onexit *node;

	while ((node = g2m_onexit_list) != NULL) {
		g2m_onexit_list = node->next;
		node->fn(0, node->arg);
		free(node);
	}
}

G2M_EXPORT int on_exit(void (*fn)(int, void *), void *arg)
{
	struct g2m_onexit *node = malloc(sizeof *node);

	if (!node)
		return -1;
	node->fn = fn;
	node->arg = arg;
	node->next = g2m_onexit_list;
	g2m_onexit_list = node;
	if (!g2m_onexit_registered) {
		if (atexit(g2m_onexit_run) != 0) {
			g2m_onexit_list = node->next;
			free(node);
			return -1;
		}
		g2m_onexit_registered = 1;
	}
	return 0;
}

G2M_EXPORT int sethostid(long id)
{
	int fd;
	uint32_t v = (uint32_t)id;
	ssize_t n;

	if (geteuid() != 0) {
		errno = EPERM;
		return -1;
	}
	fd = open("/etc/hostid", O_WRONLY | O_CREAT, 0644);
	if (fd < 0)
		return -1;
	n = write(fd, &v, sizeof v);
	close(fd);
	if (n != (ssize_t)sizeof v) {
		if (n >= 0)
			errno = EIO;
		return -1;
	}
	return 0;
}

G2M_EXPORT int timespec_getres(struct timespec *ts, int base)
{
	if (base != TIME_UTC)
		return 0;
	if (clock_getres(CLOCK_REALTIME, ts) != 0)
		return 0;
	return TIME_UTC;
}
