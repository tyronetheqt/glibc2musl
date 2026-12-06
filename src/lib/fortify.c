/*
 * glibc fortify (_FORTIFY_SOURCE) entry points.
 *
 * These are ABI wrappers around the normal function plus a compile-time
 * object size argument.  We perform the checks we can and otherwise fall
 * back to the plain function.
 */
#include "g2m.h"

#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syslog.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#include <wchar.h>

G2M_EXPORT void __chk_fail(void);
G2M_EXPORT void __fortify_fail(const char *msg);

G2M_EXPORT void __chk_fail(void)
{
	fputs("*** buffer overflow detected ***\n", stderr);
	abort();
}

G2M_EXPORT void __fortify_fail(const char *msg)
{
	fprintf(stderr, "*** %s ***\n", msg ? msg : "buffer overflow detected");
	abort();
}

static int g2m_overflows(size_t len, size_t os)
{
	return os != (size_t)-1 && len > os;
}

/* ---- memory / string ------------------------------------------------ */

#define CHK_MEM(dst, src, n, os, fn) \
	do { if (g2m_overflows((n), (os))) __chk_fail(); return fn((dst), (src), (n)); } while (0)

G2M_EXPORT void *__memcpy_chk(void *d, const void *s, size_t n, size_t os)
{ CHK_MEM(d, s, n, os, memcpy); }
G2M_EXPORT void *__memmove_chk(void *d, const void *s, size_t n, size_t os)
{ CHK_MEM(d, s, n, os, memmove); }
G2M_EXPORT void *__mempcpy_chk(void *d, const void *s, size_t n, size_t os)
{ if (g2m_overflows(n, os)) __chk_fail(); return mempcpy(d, s, n); }
G2M_EXPORT void *__memset_chk(void *d, int c, size_t n, size_t os)
{ if (g2m_overflows(n, os)) __chk_fail(); return memset(d, c, n); }

G2M_EXPORT char *__strcpy_chk(char *d, const char *s, size_t os)
{ if (g2m_overflows(strlen(s) + 1, os)) __chk_fail(); return strcpy(d, s); }
G2M_EXPORT char *__stpcpy_chk(char *d, const char *s, size_t os)
{ if (g2m_overflows(strlen(s) + 1, os)) __chk_fail(); return stpcpy(d, s); }
G2M_EXPORT char *__strncpy_chk(char *d, const char *s, size_t n, size_t os)
{ if (g2m_overflows(n, os)) __chk_fail(); return strncpy(d, s, n); }
G2M_EXPORT char *__stpncpy_chk(char *d, const char *s, size_t n, size_t os)
{ if (g2m_overflows(n, os)) __chk_fail(); return stpncpy(d, s, n); }
G2M_EXPORT char *__strcat_chk(char *d, const char *s, size_t os)
{ if (g2m_overflows(strlen(d) + strlen(s) + 1, os)) __chk_fail(); return strcat(d, s); }
G2M_EXPORT char *__strncat_chk(char *d, const char *s, size_t n, size_t os)
{
	size_t dl = strlen(d), sl = strnlen(s, n);
	if (g2m_overflows(dl + sl + 1, os)) __chk_fail();
	return strncat(d, s, n);
}

/* ---- wide memory / string ------------------------------------------- */

G2M_EXPORT wchar_t *__wcscpy_chk(wchar_t *d, const wchar_t *s, size_t os)
{ if (g2m_overflows(wcslen(s) + 1, os)) __chk_fail(); return wcscpy(d, s); }
G2M_EXPORT wchar_t *__wcpcpy_chk(wchar_t *d, const wchar_t *s, size_t os)
{ if (g2m_overflows(wcslen(s) + 1, os)) __chk_fail(); return wcpcpy(d, s); }
G2M_EXPORT wchar_t *__wcsncpy_chk(wchar_t *d, const wchar_t *s, size_t n, size_t os)
{ if (g2m_overflows(n, os)) __chk_fail(); return wcsncpy(d, s, n); }
G2M_EXPORT wchar_t *__wcpncpy_chk(wchar_t *d, const wchar_t *s, size_t n, size_t os)
{ if (g2m_overflows(n, os)) __chk_fail(); return wcpncpy(d, s, n); }
G2M_EXPORT wchar_t *__wcscat_chk(wchar_t *d, const wchar_t *s, size_t os)
{ if (g2m_overflows(wcslen(d) + wcslen(s) + 1, os)) __chk_fail(); return wcscat(d, s); }
G2M_EXPORT wchar_t *__wcsncat_chk(wchar_t *d, const wchar_t *s, size_t n, size_t os)
{
	size_t dl = wcslen(d), sl = wcsnlen(s, n);
	if (g2m_overflows(dl + sl + 1, os)) __chk_fail();
	return wcsncat(d, s, n);
}
G2M_EXPORT wchar_t *__wmemcpy_chk(wchar_t *d, const wchar_t *s, size_t n, size_t os)
{ if (g2m_overflows(n, os)) __chk_fail(); return wmemcpy(d, s, n); }
G2M_EXPORT wchar_t *__wmemmove_chk(wchar_t *d, const wchar_t *s, size_t n, size_t os)
{ if (g2m_overflows(n, os)) __chk_fail(); return wmemmove(d, s, n); }
G2M_EXPORT wchar_t *__wmempcpy_chk(wchar_t *d, const wchar_t *s, size_t n, size_t os)
{ if (g2m_overflows(n, os)) __chk_fail(); return wmemcpy(d, s, n) + n; }
G2M_EXPORT wchar_t *__wmemset_chk(wchar_t *d, wchar_t c, size_t n, size_t os)
{ if (g2m_overflows(n, os)) __chk_fail(); return wmemset(d, c, n); }

/* ---- formatted output ----------------------------------------------- */

G2M_EXPORT int __printf_chk(int flag, const char *fmt, ...)
{
	va_list ap; int r;
	(void)flag;
	va_start(ap, fmt); r = vprintf(fmt, ap); va_end(ap);
	return r;
}

G2M_EXPORT int __vprintf_chk(int flag, const char *fmt, va_list ap)
{
	(void)flag; return vprintf(fmt, ap);
}

G2M_EXPORT int __fprintf_chk(FILE *fp, int flag, const char *fmt, ...)
{
	va_list ap; int r;
	(void)flag;
	va_start(ap, fmt); r = vfprintf(fp, fmt, ap); va_end(ap);
	return r;
}

G2M_EXPORT int __vfprintf_chk(FILE *fp, int flag, const char *fmt, va_list ap)
{
	(void)flag; return vfprintf(fp, fmt, ap);
}

G2M_EXPORT int __dprintf_chk(int fd, int flag, const char *fmt, ...)
{
	va_list ap; int r;
	(void)flag;
	va_start(ap, fmt); r = vdprintf(fd, fmt, ap); va_end(ap);
	return r;
}

G2M_EXPORT int __vdprintf_chk(int fd, int flag, const char *fmt, va_list ap)
{
	(void)flag; return vdprintf(fd, fmt, ap);
}

G2M_EXPORT int __sprintf_chk(char *s, int flag, size_t slen, const char *fmt, ...)
{
	va_list ap; int r;
	(void)flag;
	va_start(ap, fmt); r = vsnprintf(s, slen, fmt, ap); va_end(ap);
	if (r < 0 || (size_t)r >= slen) __chk_fail();
	return r;
}

G2M_EXPORT int __vsprintf_chk(char *s, int flag, size_t slen, const char *fmt, va_list ap)
{
	int r = vsnprintf(s, slen, fmt, ap);
	(void)flag;
	if (r < 0 || (size_t)r >= slen) __chk_fail();
	return r;
}

G2M_EXPORT int __snprintf_chk(char *s, size_t maxlen, int flag, size_t slen, const char *fmt, ...)
{
	va_list ap; int r;
	(void)flag;
	if (maxlen > slen) __chk_fail();
	va_start(ap, fmt); r = vsnprintf(s, maxlen, fmt, ap); va_end(ap);
	return r;
}

G2M_EXPORT int __vsnprintf_chk(char *s, size_t maxlen, int flag, size_t slen, const char *fmt, va_list ap)
{
	(void)flag;
	if (maxlen > slen) __chk_fail();
	return vsnprintf(s, maxlen, fmt, ap);
}

G2M_EXPORT int __asprintf_chk(char **strp, int flag, const char *fmt, ...)
{
	va_list ap; int r;
	(void)flag;
	va_start(ap, fmt); r = vasprintf(strp, fmt, ap); va_end(ap);
	return r;
}

G2M_EXPORT int __vasprintf_chk(char **strp, int flag, const char *fmt, va_list ap)
{
	(void)flag; return vasprintf(strp, fmt, ap);
}

G2M_EXPORT int __swprintf_chk(wchar_t *s, size_t n, int flag, size_t slen, const wchar_t *fmt, ...)
{
	va_list ap; int r;
	(void)flag;
	if (n > slen) __chk_fail();
	va_start(ap, fmt); r = vswprintf(s, n, fmt, ap); va_end(ap);
	return r;
}

G2M_EXPORT int __vswprintf_chk(wchar_t *s, size_t n, int flag, size_t slen, const wchar_t *fmt, va_list ap)
{
	(void)flag;
	if (n > slen) __chk_fail();
	return vswprintf(s, n, fmt, ap);
}

G2M_EXPORT int __wprintf_chk(int flag, const wchar_t *fmt, ...)
{
	va_list ap; int r;
	(void)flag;
	va_start(ap, fmt); r = vwprintf(fmt, ap); va_end(ap);
	return r;
}

G2M_EXPORT int __vwprintf_chk(int flag, const wchar_t *fmt, va_list ap)
{
	(void)flag; return vwprintf(fmt, ap);
}

G2M_EXPORT int __fwprintf_chk(FILE *fp, int flag, const wchar_t *fmt, ...)
{
	va_list ap; int r;
	(void)flag;
	va_start(ap, fmt); r = vfwprintf(fp, fmt, ap); va_end(ap);
	return r;
}

G2M_EXPORT int __vfwprintf_chk(FILE *fp, int flag, const wchar_t *fmt, va_list ap)
{
	(void)flag; return vfwprintf(fp, fmt, ap);
}

/* ---- input ---------------------------------------------------------- */

/*
 * glibc's __fgets_chk reads at most the object size and only aborts when
 * the line would actually have filled the object without a terminator.  It
 * does not abort just because N is larger than the object: a short line
 * fits.  Clamp the read to the object and report truncation only when the
 * clamped read stopped at the object boundary with more input pending.
 */
static int g2m_fgets_would_overflow(char *s, size_t slen, FILE *fp)
{
	size_t len;

	if (!s || slen < 2) return 0;
	len = strlen(s);
	if (len != slen - 1) return 0;
	if (s[len - 1] == '\n') return 0;
	return !feof(fp) && !ferror(fp);
}

G2M_EXPORT char *__fgets_chk(char *s, size_t slen, int n, FILE *fp)
{
	char *r;

	if (!fp) { errno = EINVAL; return NULL; }
	if (n <= 0 || slen == 0) return NULL;
	if ((size_t)n > slen) {
		r = fgets(s, (int)slen, fp);
		if (r && g2m_fgets_would_overflow(s, slen, fp)) __chk_fail();
		return r;
	}
	return fgets(s, n, fp);
}

G2M_EXPORT char *__fgets_unlocked_chk(char *s, size_t slen, int n, FILE *fp)
{
	char *r;

	if (!fp) { errno = EINVAL; return NULL; }
	if (n <= 0 || slen == 0) return NULL;
	if ((size_t)n > slen) {
		r = fgets_unlocked(s, (int)slen, fp);
		if (r && g2m_fgets_would_overflow(s, slen, fp)) __chk_fail();
		return r;
	}
	return fgets_unlocked(s, n, fp);
}

G2M_EXPORT size_t __fread_chk(void *ptr, size_t ptrlen, size_t size, size_t n, FILE *fp)
{
	if (size && n > ptrlen / size) __chk_fail();
	return fread(ptr, size, n, fp);
}

G2M_EXPORT size_t __fread_unlocked_chk(void *ptr, size_t ptrlen, size_t size, size_t n, FILE *fp)
{
	if (size && n > ptrlen / size) __chk_fail();
	return fread_unlocked(ptr, size, n, fp);
}

G2M_EXPORT ssize_t __read_chk(int fd, void *buf, size_t nbytes, size_t buflen)
{
	if (nbytes > buflen) __chk_fail();
	return read(fd, buf, nbytes);
}

G2M_EXPORT ssize_t __readlink_chk(const char *path, char *buf, size_t len, size_t buflen)
{
	if (len > buflen) __chk_fail();
	return readlink(path, buf, len);
}

G2M_EXPORT ssize_t __readlinkat_chk(int fd, const char *path, char *buf, size_t len, size_t buflen)
{
	if (len > buflen) __chk_fail();
	return readlinkat(fd, path, buf, len);
}

G2M_EXPORT char *__getcwd_chk(char *buf, size_t len, size_t buflen)
{
	if (len > buflen) __chk_fail();
	return getcwd(buf, len);
}

G2M_EXPORT char *__getwd_chk(char *buf, size_t buflen)
{
	char *r;

	if (!buf) { errno = EINVAL; return NULL; }
	r = getcwd(buf, buflen);
	/* glibc only aborts when the buffer was too small for the result. */
	if (!r && errno == ERANGE) __chk_fail();
	return r;
}

G2M_EXPORT char *__gets_chk(char *buf, size_t len)
{
	if (!buf || !len) __chk_fail();
	if (!fgets(buf, (int)len, stdin)) return NULL;
	buf[strcspn(buf, "\n")] = 0;
	return buf;
}

G2M_EXPORT int __gethostname_chk(char *buf, size_t len, size_t buflen)
{
	if (len > buflen) __chk_fail();
	return gethostname(buf, len);
}

G2M_EXPORT int __getdomainname_chk(char *buf, size_t len, size_t buflen)
{
	if (len > buflen) __chk_fail();
	return getdomainname(buf, len);
}

G2M_EXPORT int __getgroups_chk(int size, gid_t *list, size_t listlen)
{
	if (size < 0 || (size_t)size * sizeof(gid_t) > listlen) __chk_fail();
	return getgroups(size, list);
}

G2M_EXPORT int __getlogin_r_chk(char *buf, size_t len, size_t buflen)
{
	if (len > buflen) __chk_fail();
	return getlogin_r(buf, len);
}

G2M_EXPORT int __ttyname_r_chk(int fd, char *buf, size_t len, size_t buflen)
{
	if (len > buflen) __chk_fail();
	return ttyname_r(fd, buf, len);
}

G2M_EXPORT size_t __confstr_chk(int name, char *buf, size_t len, size_t buflen)
{
	if (len > buflen) __chk_fail();
	return confstr(name, buf, len);
}

G2M_EXPORT char *__realpath_chk(const char *path, char *resolved, size_t resolvedlen)
{
	if (resolvedlen < PATH_MAX) __chk_fail();
	return realpath(path, resolved);
}

G2M_EXPORT int __poll_chk(struct pollfd *fds, nfds_t nfds, int timeout, size_t fdslen)
{
	if (nfds > fdslen / sizeof(struct pollfd)) __chk_fail();
	return poll(fds, nfds, timeout);
}

G2M_EXPORT int __ppoll_chk(struct pollfd *fds, nfds_t nfds, const struct timespec *tmo,
			   const sigset_t *ss, size_t fdslen)
{
	if (nfds > fdslen / sizeof(struct pollfd)) __chk_fail();
	return ppoll(fds, nfds, tmo, ss);
}

G2M_EXPORT ssize_t __recv_chk(int fd, void *buf, size_t len, size_t buflen, int flags)
{
	if (len > buflen) __chk_fail();
	return recv(fd, buf, len, flags);
}

G2M_EXPORT ssize_t __recvfrom_chk(int fd, void *buf, size_t len, size_t buflen, int flags,
				  struct sockaddr *addr, socklen_t *addrlen)
{
	if (len > buflen) __chk_fail();
	return recvfrom(fd, buf, len, flags, addr, addrlen);
}

G2M_EXPORT ssize_t __pread_chk(int fd, void *buf, size_t nbytes, off_t offset, size_t buflen)
{
	if (nbytes > buflen) __chk_fail();
	return pread(fd, buf, nbytes, offset);
}

G2M_EXPORT ssize_t __pread64_chk(int fd, void *buf, size_t nbytes, off_t offset, size_t buflen)
{
	if (nbytes > buflen) __chk_fail();
	return pread(fd, buf, nbytes, offset);
}

G2M_EXPORT long int __fdelt_chk(long int d)
{
	if (d < 0 || d >= FD_SETSIZE) __chk_fail();
	return d / (8 * sizeof(long));
}

G2M_EXPORT long int __fdelt_warn(long int d)
{
	if (d < 0 || d >= FD_SETSIZE) __chk_fail();
	return d / (8 * sizeof(long));
}

G2M_EXPORT void __explicit_bzero_chk(void *dst, size_t len, size_t dstlen)
{
	if (len > dstlen) __chk_fail();
	explicit_bzero(dst, len);
}

G2M_EXPORT void __longjmp_chk(jmp_buf env, int val)
{
	longjmp(env, val);
}

G2M_EXPORT void __syslog_chk(int pri, int flag, const char *fmt, ...)
{
	va_list ap;
	(void)flag;
	va_start(ap, fmt); vsyslog(pri, fmt, ap); va_end(ap);
}

G2M_EXPORT void __vsyslog_chk(int pri, int flag, const char *fmt, va_list ap)
{
	(void)flag; vsyslog(pri, fmt, ap);
}

/* ---- multibyte conversion ------------------------------------------- */

G2M_EXPORT size_t __mbsrtowcs_chk(wchar_t *dst, const char **src, size_t len,
				 mbstate_t *ps, size_t dstlen)
{
	if (dst && g2m_overflows(len, dstlen)) __chk_fail();
	return mbsrtowcs(dst, src, len, ps);
}

G2M_EXPORT size_t __mbsnrtowcs_chk(wchar_t *dst, const char **src, size_t nmc,
				  size_t len, mbstate_t *ps, size_t dstlen)
{
	if (dst && g2m_overflows(len, dstlen)) __chk_fail();
	return mbsnrtowcs(dst, src, nmc, len, ps);
}

G2M_EXPORT size_t __mbstowcs_chk(wchar_t *dst, const char *src, size_t len, size_t dstlen)
{
	if (dst && g2m_overflows(len, dstlen)) __chk_fail();
	return mbstowcs(dst, src, len);
}

G2M_EXPORT size_t __wcrtomb_chk(char *s, wchar_t wc, mbstate_t *ps, size_t buflen)
{
	if (buflen < MB_CUR_MAX) __chk_fail();
	return wcrtomb(s, wc, ps);
}
