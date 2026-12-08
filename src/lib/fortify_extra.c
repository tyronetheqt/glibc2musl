/*
 * Remaining glibc _FORTIFY_SOURCE entry points.
 *
 * fortify.c owns the original set of _chk wrappers.  This file fills in the
 * glibc 2.41 _chk exports that were still missing, so prebuilt glibc
 * applications do not fail to relocate against the shim.
 *
 * Each wrapper performs the same documented object-size check as glibc and
 * then delegates to the normal function.  When the check cannot be expressed
 * exactly with a single libc call, the check is still performed before any
 * write, and the abort path is never skipped.
 */
#include "g2m.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mqueue.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

G2M_EXPORT void __chk_fail(void);
G2M_EXPORT void __fortify_fail(const char *msg);

/*
 * glibc's checks compare the requested length against the compiler-provided
 * object size.  A size of (size_t) -1 means "unknown" and never aborts.
 */
static int g2m_overflows(size_t len, size_t os)
{
	return os != (size_t)-1 && len > os;
}

/* ---- wide bounded string helpers ------------------------------------- */

/*
 * musl has strlcpy/strlcat but not the wide equivalents, so mirror glibc's
 * wcslcpy/wcslcat semantics locally.  Both return the length they tried to
 * create, which is how callers detect truncation.
 */
static size_t g2m_wcslcpy(wchar_t *dst, const wchar_t *src, size_t size)
{
	size_t srclen = wcslen(src);

	if (srclen >= size) {
		if (size > 0) {
			wmemcpy(dst, src, size);
			dst[size - 1] = L'\0';
		}
	} else {
		wmemcpy(dst, src, srclen + 1);
	}
	return srclen;
}

static size_t g2m_wcslcat(wchar_t *dst, const wchar_t *src, size_t size)
{
	size_t srclen = wcslen(src);

	/* Like glibc, allow dst == NULL when size == 0. */
	if (size == 0)
		return srclen;

	size_t dstlen = wcsnlen(dst, size);
	if (dstlen != size) {
		size_t to_copy = size - dstlen - 1;

		if (to_copy > srclen)
			to_copy = srclen;
		wmemcpy(dst + dstlen, src, to_copy);
		dst[dstlen + to_copy] = L'\0';
	}
	return dstlen + srclen;
}

/* ---- wide string input ----------------------------------------------- */

/*
 * glibc's __fgetws_chk reads at most MIN(n - 1, size) wide characters and
 * aborts when that filled the whole object (there would be no room for the
 * terminator).  Reading through getwc keeps that boundary exact for both the
 * locking and the unlocked entry point; fgetws itself would write the
 * terminator one element past a full object.
 */
static wchar_t *g2m_fgetws_chk(wchar_t *s, size_t size, int n, FILE *fp,
			      int locked)
{
	size_t count = 0;
	size_t limit;
	wint_t wc;
	wchar_t *result = NULL;

	if (!fp)
		return NULL;
	if (n <= 0)
		return NULL;

	limit = (size_t)n - 1;
	if (limit > size)
		limit = size;

	if (locked)
		flockfile(fp);
	while (count < limit) {
		wc = getwc_unlocked(fp);
		if (wc == WEOF)
			break;
		s[count++] = (wchar_t)wc;
		if (wc == L'\n')
			break;
	}
	if (count == 0 || (ferror(fp) && errno != EAGAIN)) {
		result = NULL;
	} else if (count >= size) {
		__chk_fail();
	} else {
		s[count] = L'\0';
		result = s;
	}
	if (locked)
		funlockfile(fp);
	return result;
}

G2M_EXPORT wchar_t *__fgetws_chk(wchar_t *s, size_t size, int n, FILE *fp)
{
	return g2m_fgetws_chk(s, size, n, fp, 1);
}

G2M_EXPORT wchar_t *__fgetws_unlocked_chk(wchar_t *s, size_t size, int n,
					 FILE *fp)
{
	return g2m_fgetws_chk(s, size, n, fp, 0);
}

/* ---- terminal names -------------------------------------------------- */

G2M_EXPORT int __ptsname_r_chk(int fd, char *buf, size_t buflen, size_t nreal)
{
	if (g2m_overflows(buflen, nreal))
		__chk_fail();
	return ptsname_r(fd, buf, buflen);
}

/* ---- bounded string copy/append -------------------------------------- */

G2M_EXPORT size_t __strlcat_chk(char *dst, const char *src, size_t n,
				size_t dstlen)
{
	if (g2m_overflows(n, dstlen))
		__chk_fail();
	return strlcat(dst, src, n);
}

G2M_EXPORT size_t __wcslcpy_chk(wchar_t *dst, const wchar_t *src, size_t n,
				size_t dstlen)
{
	if (g2m_overflows(n, dstlen))
		__chk_fail();
	return g2m_wcslcpy(dst, src, n);
}

G2M_EXPORT size_t __wcslcat_chk(wchar_t *dst, const wchar_t *src, size_t n,
				size_t dstlen)
{
	if (g2m_overflows(n, dstlen))
		__chk_fail();
	return g2m_wcslcat(dst, src, n);
}

/* ---- wide character conversion --------------------------------------- */

G2M_EXPORT size_t __wcsrtombs_chk(char *dst, const wchar_t **src, size_t len,
				  mbstate_t *ps, size_t dstlen)
{
	if (g2m_overflows(len, dstlen))
		__chk_fail();
	return wcsrtombs(dst, src, len, ps);
}

G2M_EXPORT size_t __wcsnrtombs_chk(char *dst, const wchar_t **src, size_t nwc,
				   size_t len, mbstate_t *ps, size_t dstlen)
{
	if (g2m_overflows(len, dstlen))
		__chk_fail();
	return wcsnrtombs(dst, src, nwc, len, ps);
}

G2M_EXPORT int __wctomb_chk(char *s, wchar_t wc, size_t buflen)
{
	/*
	 * glibc checks against MB_CUR_MAX because wctomb may emit a full
	 * multibyte sequence; a smaller object could never hold the result.
	 */
	if (buflen < MB_CUR_MAX)
		__chk_fail();
	return wctomb(s, wc);
}

/* ---- message queues -------------------------------------------------- */

/*
 * mq_open is variadic: mode and attributes are only read when O_CREAT is
 * set.  The fortified two-argument form is used when the compiler cannot
 * see any variadic arguments, so O_CREAT here would let mq_open consume
 * indeterminate stack values.  glibc rejects that combination instead.
 */
G2M_EXPORT mqd_t __mq_open_2(const char *name, int oflag)
{
	if (oflag & O_CREAT)
		__fortify_fail("invalid mq_open call: O_CREAT without mode and attr");
	return mq_open(name, oflag);
}
