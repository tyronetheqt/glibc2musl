/*
 * More glibc-internal aliases: search trees, mount tables, misc entry
 * points and compatibility data objects.
 *
 * Every function here is either an exact alias of a public musl entry
 * point or a small wrapper around the same kernel/libc primitive glibc
 * uses.  The data objects mirror glibc's exported type and size (verified
 * against glibc 2.41 and the fixture libc.so.6 symbol table) because non-PIE
 * executables can take copy relocations for them: they must be real,
 * writable objects, not aliases into read-only or dynamically generated
 * storage.
 *
 * Deliberately not provided:
 *   - __x86_get_cpuid_feature_leaf: glibc returns a pointer into its own
 *     filtered cpu_features array (active bits account for XCR0, CET state
 *     and tunables), not raw CPUID.  Reimplementing only CPUID would
 *     misreport OS-enabled features, so it is not safe to fake.
 *   - __h_errno, __libc_dlerror_result, __call_tls_dtors, __shm_get_name,
 *     __merge_grp, __copy_grp: these need glibc loader, TLS or NSS state
 *     that musl does not expose.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <errno.h>
#include <fcntl.h>
#include <mntent.h>
#include <sched.h>
#include <search.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/timex.h>
#include <sys/types.h>
#include <unistd.h>
#include <wchar.h>
#include <wctype.h>

/* Raw clone trampoline shared with clone_compat.c/clone_compat.S. */
extern long g2m_clone_raw(unsigned long flags, void *stack,
			  int *parent_tid, int *child_tid, void *tls,
			  int (*fn)(void *), void *arg);

/* ------------------------------------------------------------------ */
/* search trees                                                       */
/* ------------------------------------------------------------------ */

G2M_EXPORT void *__tsearch(const void *key, void **rootp,
			  int (*compar)(const void *, const void *))
{
	return tsearch(key, rootp, compar);
}

G2M_EXPORT void *__tfind(const void *key, void *const *rootp,
			int (*compar)(const void *, const void *))
{
	return tfind(key, rootp, compar);
}

G2M_EXPORT void *__tdelete(const void *key, void **rootp,
			  int (*compar)(const void *, const void *))
{
	return tdelete(key, rootp, compar);
}

G2M_EXPORT void __twalk(const void *root,
		       void (*action)(const void *, VISIT, int))
{
	twalk(root, action);
}

/*
 * musl has no twalk_r, so run its twalk and carry the closure in
 * thread-local state.  A linked context keeps nested twalk_r calls (from
 * inside the callback) working; _Thread_local keeps separate threads
 * independent.
 */
struct g2m_twalk_r_ctx {
	void (*action)(const void *, VISIT, void *);
	void *closure;
	struct g2m_twalk_r_ctx *prev;
};

static _Thread_local struct g2m_twalk_r_ctx *g2m_twalk_r_current;

static void g2m_twalk_r_trampoline(const void *node, VISIT which, int depth)
{
	struct g2m_twalk_r_ctx *ctx = g2m_twalk_r_current;

	(void)depth;
	if (ctx != NULL)
		ctx->action(node, which, ctx->closure);
}

G2M_EXPORT void __twalk_r(const void *root,
			 void (*action)(const void *, VISIT, void *),
			 void *closure)
{
	struct g2m_twalk_r_ctx ctx;

	if (action == NULL)
		return;
	ctx.action = action;
	ctx.closure = closure;
	ctx.prev = g2m_twalk_r_current;
	g2m_twalk_r_current = &ctx;
	twalk(root, g2m_twalk_r_trampoline);
	g2m_twalk_r_current = ctx.prev;
}

/* ------------------------------------------------------------------ */
/* mount tables                                                       */
/* ------------------------------------------------------------------ */

G2M_EXPORT FILE *__setmntent(const char *filename, const char *mode)
{
	return setmntent(filename, mode);
}

G2M_EXPORT int __endmntent(FILE *stream)
{
	return endmntent(stream);
}

G2M_EXPORT struct mntent *__getmntent_r(FILE *stream, struct mntent *result,
				      char *buffer, int bufsize)
{
	return getmntent_r(stream, result, buffer, bufsize);
}

/* ------------------------------------------------------------------ */
/* process, file and syscall helpers                                  */
/* ------------------------------------------------------------------ */

/*
 * glibc's __strerror_r is the GNU-shaped variant: it returns char *, not
 * the XSI int of strerror_r.  Known errno values return the static message
 * (buf is untouched); unknown ones are formatted into buf.
 */
G2M_EXPORT char *__strerror_r(int errnum, char *buf, size_t buflen)
{
	const char *msg;

	if (errnum == 0)
		return strerror(0);
	/*
	 * musl maps unknown codes (and 0) to the same catch-all string, so a
	 * differing text means the code is known.  Negative values are not
	 * safely indexable by musl's strerror.
	 */
	if (errnum > 0) {
		char known[256];

		msg = strerror(errnum);
		if (msg != NULL) {
			/* strerror may reuse one buffer across calls. */
			snprintf(known, sizeof known, "%s", msg);
			if (strcmp(known, strerror(0)) != 0)
				return strerror(errnum);
		}
	}
	if (buf != NULL && buflen > 0)
		snprintf(buf, buflen, "Unknown error %d", errnum);
	return buf;
}

/*
 * glibc reads the third argument unconditionally as a void * and passes it
 * to the fcntl syscall; commands that take no argument simply ignore it.
 * Mirror that so pointer and integer commands both work.
 */
G2M_EXPORT int __fcntl(int fd, int cmd, ...)
{
	va_list ap;
	void *arg;

	va_start(ap, cmd);
	arg = va_arg(ap, void *);
	va_end(ap);
	return fcntl(fd, cmd, arg);
}

/* The shim's fcntl64 lives in largefile.c. */
extern int fcntl64(int fd, int cmd, ...);

/*
 * _TIME_BITS=64 redirects.  fcntl's payload can embed a struct flock
 * (and prctl's is opaque), so glibc routes both through time64 names
 * even though no time_t appears in the prototype.  glibc defines
 * __fcntl_time64 as an alias of __libc_fcntl64, so forward to the
 * shim's fcntl64, which performs the i386 flock conversion.  prctl's
 * wrapper in glibc reads all four optional words unconditionally and
 * issues the syscall; musl's prctl does the same.
 */
G2M_EXPORT int __fcntl_time64(int fd, int cmd, ...)
{
	va_list ap;
	void *arg;

	va_start(ap, cmd);
	arg = va_arg(ap, void *);
	va_end(ap);
	return fcntl64(fd, cmd, arg);
}

G2M_EXPORT int __prctl_time64(int option, ...)
{
	va_list ap;
	unsigned long a2, a3, a4, a5;

	va_start(ap, option);
	a2 = va_arg(ap, unsigned long);
	a3 = va_arg(ap, unsigned long);
	a4 = va_arg(ap, unsigned long);
	a5 = va_arg(ap, unsigned long);
	va_end(ap);
	return prctl(option, a2, a3, a4, a5);
}

/*
 * glibc's __clone has the positional variadic order
 * (parent_tid, tls, child_tid) after arg.  The raw trampoline performs the
 * actual kernel clone with the caller's stack and TLS, exactly like
 * glibc's clone.S.
 */
G2M_EXPORT int __clone(int (*fn)(void *), void *child_stack, int flags,
		       void *arg, ...)
{
	va_list ap;
	int *parent_tid = NULL, *child_tid = NULL;
	void *tls = NULL;
	long r;

	va_start(ap, arg);
	if (flags & (CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID)) {
		parent_tid = va_arg(ap, int *);
		tls = va_arg(ap, void *);
		child_tid = va_arg(ap, int *);
	} else if (flags & CLONE_SETTLS) {
		parent_tid = va_arg(ap, int *);
		tls = va_arg(ap, void *);
	} else if (flags & (CLONE_PARENT_SETTID | CLONE_PIDFD)) {
		parent_tid = va_arg(ap, int *);
	}
	va_end(ap);

	if (fn == NULL || child_stack == NULL) {
		errno = EINVAL;
		return -1;
	}
	r = g2m_clone_raw((unsigned long)flags, child_stack, parent_tid,
			  child_tid, tls, fn, arg);
	if (r < 0) {
		errno = (int)-r;
		return -1;
	}
	return (int)r;
}

G2M_EXPORT int __arch_prctl(int code, unsigned long addr)
{
#ifdef SYS_arch_prctl
	return (int)syscall(SYS_arch_prctl, code, addr);
#else
	/* arch_prctl is syscall 158 on x86-64. */
	return (int)syscall(158, code, addr);
#endif
}

G2M_EXPORT int __adjtimex(struct timex *tx)
{
	return adjtimex(tx);
}

/*
 * glibc-internal alias for the deprecated mktemp(3) interface.  The
 * static-analyzer "insecure API" warning is inherent to implementing this
 * ABI; callers are expected to use mkstemp instead.
 */
G2M_EXPORT char *__mktemp(char *tmpl)
{
	return mktemp(tmpl);
}

G2M_EXPORT int __profile_frequency(void)
{
	long ticks = sysconf(_SC_CLK_TCK);

	return ticks > 0 ? (int)ticks : 100;
}

G2M_EXPORT pid_t __bsd_getpgrp(pid_t pid)
{
	return getpgid(pid);
}

G2M_EXPORT int __isascii_l(int c)
{
	return c >= 0 && c <= 0x7f;
}

G2M_EXPORT int __toascii_l(int c)
{
	return c & 0x7f;
}

G2M_EXPORT int __iswctype(wint_t wc, wctype_t desc)
{
	return iswctype(wc, desc);
}

G2M_EXPORT wint_t __towctrans(wint_t wc, wctrans_t desc)
{
	return towctrans(wc, desc);
}

G2M_EXPORT void __fentry__(void)
{
}

__attribute__((no_instrument_function))
G2M_EXPORT void __cyg_profile_func_enter(void *this_fn, void *call_site)
{
	(void)this_fn;
	(void)call_site;
}

__attribute__((no_instrument_function))
G2M_EXPORT void __cyg_profile_func_exit(void *this_fn, void *call_site)
{
	(void)this_fn;
	(void)call_site;
}

/* ------------------------------------------------------------------ */
/* compatibility data objects                                         */
/* ------------------------------------------------------------------ */

/*
 * Lower-case digit table used by glibc's _itoa.  glibc 2.41 defines it as
 * char[36], without a trailing NUL (readelf on the fixture confirms 36).
 */
G2M_EXPORT const char _itoa_lower_digits[36] = {
	'0', '1', '2', '3', '4', '5', '6', '7', '8', '9',
	'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j',
	'k', 'l', 'm', 'n', 'o', 'p', 'q', 'r', 's', 't',
	'u', 'v', 'w', 'x', 'y', 'z'
};

/* gettext domain used by libc messages; fixture size is 5 including NUL. */
G2M_EXPORT const char _libc_intl_domainname[] = "libc";

/*
 * glibc's real type is struct abort_msg_s *, but only the pointer-sized
 * object is part of the ABI.  It is NULL until abort() stores a message.
 */
G2M_EXPORT char *__abort_msg;

/*
 * x86 fpu_control_t is a 16-bit unsigned integer (unsigned int with
 * __mode__(__HI__)).  glibc initialises it to _FPU_DEFAULT, 0x037f on
 * x86-64 (round-to-nearest, 64-bit precision, all exceptions masked).  A
 * constructor reading fnstcw would be pointless for copy relocations: the
 * executable's copy is taken before constructors run, and the runtime
 * control word is normally already 0x037f.
 */
G2M_EXPORT unsigned short __fpu_control = 0x037f;

/* glibc initialises this to 1 (check .rhosts); 0 disables the check. */
G2M_EXPORT int __check_rhosts_file = 1;

G2M_EXPORT char *__rcmd_errstr;

/*
 * Layout of glibc's struct hconf
 * (vendor/glibc-src/glibc-2.41/resolv/res_hconf.h), reproduced locally
 * because musl does not ship that private header.  The layout follows the
 * target's pointer size: 72 bytes/8-byte aligned on LP64, 48 bytes on
 * ILP32 (trimdomain is four pointers, and flags follows it).
 */
struct g2m_hconf {
	int initialized;
	int unused1;
	int unused2[4];
	int num_trimdomains;
	const char *trimdomain[4];
	unsigned int flags;
};

G2M_ASSERT_ARCH(sizeof(struct g2m_hconf) == 72, sizeof(struct g2m_hconf) == 48);
G2M_ASSERT_ARCH(offsetof(struct g2m_hconf, trimdomain) == 32,
		offsetof(struct g2m_hconf, trimdomain) == 28);
G2M_ASSERT_ARCH(offsetof(struct g2m_hconf, flags) == 64,
		offsetof(struct g2m_hconf, flags) == 44);

G2M_EXPORT struct g2m_hconf _res_hconf;
