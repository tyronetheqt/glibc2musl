/*
 * Legacy glibc global objects and obsolete BSD interfaces.
 *
 * Old binaries read sys_errlist/sys_nerr, sys_siglist/sys_sigabbrev and
 * h_errlist/h_nerr directly.  The message text is produced by the musl
 * libc underneath, so the exported arrays are statically initialised to
 * point at persistent buffers and the buffers are filled by an early
 * constructor.  Keeping the pointer values themselves static matters:
 * a non-PIE executable gets a copy relocation for these objects, and the
 * dynamic linker copies only the initial contents, before constructors
 * run.  The copied pointers still refer to this shim's buffers, which the
 * constructor then fills, so both the shim's array and the executable's
 * copy end up valid.
 *
 * sys_errlist covers errno values 0..G2M_ERRLIST_MAX-1 (135 entries,
 * matching glibc 2.41's sys_nerr).  Entries musl has no message for use
 * musl's own fallback text.  sys_siglist/sys_sigabbrev cover 0..64.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <errno.h>
#include <netdb.h>
#include <pwd.h>
#include <search.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <wchar.h>
#include <sys/stat.h>
#include <sys/types.h>

/* ---- errno message table ---------------------------------------------- */

#define G2M_ERRLIST_MAX 135

static char g2m_errmsg[G2M_ERRLIST_MAX][128];

#define E(i) [i] = g2m_errmsg[i],
G2M_EXPORT const char *const sys_errlist[G2M_ERRLIST_MAX] = {
	E(0) E(1) E(2) E(3) E(4) E(5) E(6) E(7) E(8) E(9)
	E(10) E(11) E(12) E(13) E(14) E(15) E(16) E(17) E(18) E(19)
	E(20) E(21) E(22) E(23) E(24) E(25) E(26) E(27) E(28) E(29)
	E(30) E(31) E(32) E(33) E(34) E(35) E(36) E(37) E(38) E(39)
	E(40) E(41) E(42) E(43) E(44) E(45) E(46) E(47) E(48) E(49)
	E(50) E(51) E(52) E(53) E(54) E(55) E(56) E(57) E(58) E(59)
	E(60) E(61) E(62) E(63) E(64) E(65) E(66) E(67) E(68) E(69)
	E(70) E(71) E(72) E(73) E(74) E(75) E(76) E(77) E(78) E(79)
	E(80) E(81) E(82) E(83) E(84) E(85) E(86) E(87) E(88) E(89)
	E(90) E(91) E(92) E(93) E(94) E(95) E(96) E(97) E(98) E(99)
	E(100) E(101) E(102) E(103) E(104) E(105) E(106) E(107) E(108) E(109)
	E(110) E(111) E(112) E(113) E(114) E(115) E(116) E(117) E(118) E(119)
	E(120) E(121) E(122) E(123) E(124) E(125) E(126) E(127) E(128) E(129)
	E(130) E(131) E(132) E(133) E(134)
};
#undef E

G2M_EXPORT const int sys_nerr = G2M_ERRLIST_MAX;
G2M_EXPORT extern const char *const _sys_errlist[G2M_ERRLIST_MAX]
	__attribute__((alias("sys_errlist")));
G2M_EXPORT extern const int _sys_nerr __attribute__((alias("sys_nerr")));

/* ---- signal description/abbreviation tables --------------------------- */

#define G2M_SIGLIST_MAX 65

static char g2m_sigmsg[G2M_SIGLIST_MAX][128];
static char g2m_sigabbr[G2M_SIGLIST_MAX][32];

#define S(i) [i] = g2m_sigmsg[i],
G2M_EXPORT const char *const sys_siglist[G2M_SIGLIST_MAX] = {
	S(0) S(1) S(2) S(3) S(4) S(5) S(6) S(7) S(8) S(9)
	S(10) S(11) S(12) S(13) S(14) S(15) S(16) S(17) S(18) S(19)
	S(20) S(21) S(22) S(23) S(24) S(25) S(26) S(27) S(28) S(29)
	S(30) S(31) S(32) S(33) S(34) S(35) S(36) S(37) S(38) S(39)
	S(40) S(41) S(42) S(43) S(44) S(45) S(46) S(47) S(48) S(49)
	S(50) S(51) S(52) S(53) S(54) S(55) S(56) S(57) S(58) S(59)
	S(60) S(61) S(62) S(63) S(64)
};
#undef S

G2M_EXPORT extern const char *const _sys_siglist[G2M_SIGLIST_MAX]
	__attribute__((alias("sys_siglist")));

#define A(i) [i] = g2m_sigabbr[i],
G2M_EXPORT const char *const sys_sigabbrev[G2M_SIGLIST_MAX] = {
	A(0) A(1) A(2) A(3) A(4) A(5) A(6) A(7) A(8) A(9)
	A(10) A(11) A(12) A(13) A(14) A(15) A(16) A(17) A(18) A(19)
	A(20) A(21) A(22) A(23) A(24) A(25) A(26) A(27) A(28) A(29)
	A(30) A(31) A(32) A(33) A(34) A(35) A(36) A(37) A(38) A(39)
	A(40) A(41) A(42) A(43) A(44) A(45) A(46) A(47) A(48) A(49)
	A(50) A(51) A(52) A(53) A(54) A(55) A(56) A(57) A(58) A(59)
	A(60) A(61) A(62) A(63) A(64)
};
#undef A

/* ---- host error table ------------------------------------------------ */

G2M_EXPORT const char *const h_errlist[] = {
	"Resolver Error 0 (no error)",
	"Unknown host",
	"Host name lookup failure",
	"Unknown server error",
	"No address associated with name",
};
G2M_EXPORT const int h_nerr = (int)(sizeof h_errlist / sizeof h_errlist[0]);

/* ---- constructor ----------------------------------------------------- */

static void copy_text(char *dst, size_t size, const char *src, const char *fallback)
{
	size_t len;

	if (src == NULL)
		src = fallback;
	len = strlen(src);
	if (len >= size)
		len = size - 1;
	memcpy(dst, src, len);
	dst[len] = '\0';
}

static void make_rt_abbrev(char *dst, size_t size, int sig)
{
	int n;

	copy_text(dst, size, sig == 64 ? "RTMAX" : "RTMIN", "RTMIN");
	if (sig <= 34 || sig >= 64)
		return;
	n = sig - 34;
	if (strlen(dst) + 4 < size) {
		size_t len = strlen(dst);
		dst[len++] = '+';
		if (n >= 10)
			dst[len++] = (char)('0' + n / 10);
		dst[len++] = (char)('0' + n % 10);
		dst[len] = '\0';
	}
}

static const char *const g2m_sigabbrev_fixed[32] = {
	[0] = "UNKNOWN",
	[1] = "HUP", [2] = "INT", [3] = "QUIT", [4] = "ILL",
	[5] = "TRAP", [6] = "ABRT", [7] = "BUS", [8] = "FPE",
	[9] = "KILL", [10] = "USR1", [11] = "SEGV", [12] = "USR2",
	[13] = "PIPE", [14] = "ALRM", [15] = "TERM", [16] = "STKFLT",
	[17] = "CHLD", [18] = "CONT", [19] = "STOP", [20] = "TSTP",
	[21] = "TTIN", [22] = "TTOU", [23] = "URG", [24] = "XCPU",
	[25] = "XFSZ", [26] = "VTALRM", [27] = "PROF", [28] = "WINCH",
	[29] = "IO", [30] = "PWR", [31] = "SYS",
};

static void g2m_legacy_init(void) __attribute__((constructor(101)));

static void g2m_legacy_init(void)
{
	int i;

	for (i = 0; i < G2M_ERRLIST_MAX; i++)
		copy_text(g2m_errmsg[i], sizeof g2m_errmsg[i], strerror(i),
			  "Unknown error");

	for (i = 0; i < G2M_SIGLIST_MAX; i++) {
		const char *desc = i == 0 ? NULL : strsignal(i);

		copy_text(g2m_sigmsg[i], sizeof g2m_sigmsg[i], desc,
			  "Unknown signal");
		if (i < 32)
			copy_text(g2m_sigabbr[i], sizeof g2m_sigabbr[i],
				  g2m_sigabbrev_fixed[i], "UNKNOWN");
		else if (i == 32)
			copy_text(g2m_sigabbr[i], sizeof g2m_sigabbr[i],
				  "CANCEL", "CANCEL");
		else if (i == 33)
			copy_text(g2m_sigabbr[i], sizeof g2m_sigabbr[i],
				  "SETXID", "SETXID");
		else
			make_rt_abbrev(g2m_sigabbr[i], sizeof g2m_sigabbr[i], i);
	}
}

/* ---- BSD signal interfaces ------------------------------------------- */

struct g2m_sigvec {
	void (*sv_handler)(int);
	int sv_mask;
	int sv_flags;
};

struct g2m_sigstack {
	void *ss_sp;
	int ss_onstack;
};

#define G2M_SV_ONSTACK	 (1 << 0)
#define G2M_SV_INTERRUPT (1 << 1)
#define G2M_SV_RESETHAND (1 << 2)

static void mask_from_int(sigset_t *set, unsigned int mask)
{
	int sig;

	sigemptyset(set);
	for (sig = 1; sig <= 32; sig++)
		if (mask & (1u << (sig - 1)))
			sigaddset(set, sig);
}

static unsigned int mask_to_int(const sigset_t *set)
{
	unsigned int mask = 0;
	int sig;

	for (sig = 1; sig <= 32; sig++)
		if (sigismember(set, sig) == 1)
			mask |= 1u << (sig - 1);
	return mask;
}

G2M_EXPORT int sigvec(int sig, const struct g2m_sigvec *vec,
		      struct g2m_sigvec *ovec)
{
	struct sigaction new, old;
	struct sigaction *np = NULL;

	if (vec != NULL) {
		memset(&new, 0, sizeof new);
		new.sa_handler = vec->sv_handler;
		mask_from_int(&new.sa_mask, (unsigned int)vec->sv_mask);
		new.sa_flags = 0;
		if (vec->sv_flags & G2M_SV_ONSTACK)
			new.sa_flags |= SA_ONSTACK;
		if (!(vec->sv_flags & G2M_SV_INTERRUPT))
			new.sa_flags |= SA_RESTART;
		if (vec->sv_flags & G2M_SV_RESETHAND)
			new.sa_flags |= SA_RESETHAND;
		np = &new;
	}

	if (sigaction(sig, np, ovec != NULL ? &old : NULL) < 0)
		return -1;

	if (ovec != NULL) {
		ovec->sv_handler = old.sa_handler;
		ovec->sv_mask = (int)mask_to_int(&old.sa_mask);
		ovec->sv_flags = 0;
		if (old.sa_flags & SA_ONSTACK)
			ovec->sv_flags |= G2M_SV_ONSTACK;
		if (!(old.sa_flags & SA_RESTART))
			ovec->sv_flags |= G2M_SV_INTERRUPT;
		if (old.sa_flags & SA_RESETHAND)
			ovec->sv_flags |= G2M_SV_RESETHAND;
	}
	return 0;
}

G2M_EXPORT int sigblock(int mask)
{
	sigset_t new, old;

	mask_from_int(&new, (unsigned int)mask);
	if (sigprocmask(SIG_BLOCK, &new, &old) < 0)
		return -1;
	return (int)mask_to_int(&old);
}

G2M_EXPORT int sigsetmask(int mask)
{
	sigset_t new, old;

	mask_from_int(&new, (unsigned int)mask);
	if (sigprocmask(SIG_SETMASK, &new, &old) < 0)
		return -1;
	return (int)mask_to_int(&old);
}

G2M_EXPORT int siggetmask(void)
{
	sigset_t old;

	if (sigprocmask(SIG_BLOCK, NULL, &old) < 0)
		return -1;
	return (int)mask_to_int(&old);
}

G2M_EXPORT int sigstack(struct g2m_sigstack *ss, struct g2m_sigstack *oss)
{
	stack_t new, old;
	int ret;

	if (ss != NULL) {
		new.ss_sp = ss->ss_sp;
		new.ss_size = SIGSTKSZ;
		new.ss_flags = ss->ss_onstack ? SS_ONSTACK : 0;
	}
	ret = sigaltstack(ss != NULL ? &new : NULL, oss != NULL ? &old : NULL);
	if (ret == 0 && oss != NULL) {
		oss->ss_sp = old.ss_sp;
		oss->ss_onstack = (old.ss_flags & SS_ONSTACK) != 0;
	}
	return ret;
}

/* glibc's prototype takes the saved context; it is a stub either way.
 * Declared here so the build does not depend on <signal.h> exposing it. */
struct sigcontext;
G2M_EXPORT int sigreturn(struct sigcontext *scp)
{
	(void)scp;
	errno = ENOSYS;
	return -1;
}

G2M_EXPORT int gsignal(int sig)
{
	return raise(sig);
}

G2M_EXPORT void (*ssignal(int sig, void (*func)(int)))(int)
{
	struct sigaction new, old;
	void (*previous)(int);

	memset(&new, 0, sizeof new);
	new.sa_handler = func;
	sigemptyset(&new.sa_mask);
	new.sa_flags = SA_RESTART;
	if (sigaction(sig, &new, &old) < 0)
		return SIG_ERR;
	previous = old.sa_handler;
	return previous;
}

/* ---- other legacy interfaces ----------------------------------------- */

struct g2m_node {
	const void *key;
	struct g2m_node *a[2];
	int h;
};

static void trecurse_r(const struct g2m_node *node,
		       void (*action)(const void *, VISIT, void *),
		       void *closure)
{
	if (node->a[0] == NULL && node->a[1] == NULL) {
		action(node, leaf, closure);
		return;
	}
	action(node, preorder, closure);
	if (node->a[0] != NULL)
		trecurse_r(node->a[0], action, closure);
	action(node, postorder, closure);
	if (node->a[1] != NULL)
		trecurse_r(node->a[1], action, closure);
	action(node, endorder, closure);
}

/*
 * twalk_r walks a tree built by musl's tsearch/tfind.  This shim does not
 * replace those functions, so the node layout is musl's
 * { key, child[2], height } rather than glibc's { key, left, right, balance }.
 */
G2M_EXPORT void twalk_r(const void *root,
			void (*action)(const void *, VISIT, void *),
			void *closure)
{
	if (root != NULL && action != NULL)
		trecurse_r(root, action, closure);
}

G2M_EXPORT long long wcstoq(const wchar_t *nptr, wchar_t **endptr, int base)
{
	return wcstoll(nptr, endptr, base);
}

G2M_EXPORT unsigned long long wcstouq(const wchar_t *nptr, wchar_t **endptr,
				     int base)
{
	return wcstoull(nptr, endptr, base);
}

G2M_EXPORT time_t timelocal(struct tm *tp)
{
	return mktime(tp);
}

G2M_EXPORT int getpw(uid_t uid, char *buf)
{
	struct passwd pw, *res = NULL;
	char tmp[1024];

	if (buf == NULL) {
		errno = EINVAL;
		return -1;
	}
	if (getpwuid_r(uid, &pw, tmp, sizeof tmp, &res) != 0 || res == NULL)
		return -1;
	sprintf(buf, "%s:%s:%lu:%lu:%s:%s:%s", pw.pw_name, pw.pw_passwd,
		(unsigned long)pw.pw_uid, (unsigned long)pw.pw_gid,
		pw.pw_gecos, pw.pw_dir, pw.pw_shell);
	return 0;
}

G2M_EXPORT int isfdtype(int fd, int fdtype)
{
	struct stat st;

	if (fstat(fd, &st) < 0)
		return -1;
	return (st.st_mode & S_IFMT) == (mode_t)fdtype;
}

struct aioinit;

G2M_EXPORT void aio_init(const struct aioinit *init)
{
	(void)init;
}
