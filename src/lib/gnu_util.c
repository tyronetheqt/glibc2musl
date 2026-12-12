/*
 * GNU utility extensions that musl does not provide.
 *
 * Fresh implementation written from the public interface semantics; no
 * GNU C Library source was copied.  The errno name table mirrors glibc's
 * canonical x86-64 choices (EAGAIN, EDEADLK, EOPNOTSUPP) rather than the
 * equivalent aliases.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"
#include "caller_class.h"

#include <dlfcn.h>
#include <errno.h>
#include <langinfo.h>
#include <regex.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>


G2M_EXPORT void *rawmemchr(const void *s, int c)
{
	const unsigned char *p = s;
	unsigned char uc = (unsigned char)c;

	/* The caller guarantees that c occurs somewhere in the object. */
	while (*p != uc)
		p++;
	return (void *)(uintptr_t)p;
}


/*
 * Two basename(3) contracts share one symbol on a musl host:
 *
 *   - glibc's <string.h> GNU basename takes a const path, never writes to
 *     it, does not trim trailing slashes, and maps "/usr/lib/", "/" and ""
 *     to "".  glibc-compiled code imports it as basename@GLIBC_2.2.5.
 *   - musl's <libgen.h> POSIX basename takes a mutable path, strips
 *     trailing slashes in place, and maps "" to ".".
 *
 * The preload sits in front of musl's basename, so it must restore the GNU
 * contract for glibc callers (writing a literal argument would fault) and
 * leave the POSIX contract alone for musl callers.  The caller is
 * classified by the ELF object holding the return address through the
 * public g2m_caller_is_glibc() (/proc/self/maps based: no loader lock and
 * no dl_iterate_phdr).
 *
 * UNKNOWN (no /proc, or an unmapped/anonymous return address) is treated
 * as glibc.  The GNU variant only reads its argument, so that choice can
 * never fault on a literal, whereas assuming POSIX could.  The cost is
 * POSIX semantics for an unclassifiable musl caller, which is the
 * conservative direction for memory safety.
 */
char *basename(const char *);
extern char *__xpg_basename(char *);

/*
 * musl's POSIX basename, resolved once on first use.  States: 0 unresolved,
 * 1 resolution in progress, 2 resolved, 3 unavailable.  A concurrent or
 * recursive caller (dlsym itself calling basename) takes the fallback
 * rather than waiting, so resolution can neither deadlock nor recurse.
 */
typedef char *g2m_basename_fn(char *);

static g2m_basename_fn *g2m_posix_basename;
static int g2m_posix_basename_state;

static char *g2m_posix_basename_fallback(char *path)
{
	return __xpg_basename(path);
}

static g2m_basename_fn *g2m_posix_basename_get(void)
{
	int state = __atomic_load_n(&g2m_posix_basename_state, __ATOMIC_ACQUIRE);
	g2m_basename_fn *fn;

	if (state == 2)
		return __atomic_load_n(&g2m_posix_basename, __ATOMIC_RELAXED);
	if (state != 0)
		return g2m_posix_basename_fallback;
	if (!__atomic_compare_exchange_n(&g2m_posix_basename_state, &state, 1,
					0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
		return g2m_posix_basename_fallback;
	fn = (g2m_basename_fn *)dlsym(RTLD_NEXT, "basename");
	/*
	 * RTLD_NEXT is supposed to skip this shim.  If a duplicate preload
	 * or a loader quirk hands back this very function, calling it would
	 * classify the caller again and could loop; keep the POSIX
	 * fallback instead.
	 */
	if (!fn || (void *)fn == (void *)basename) {
		__atomic_store_n(&g2m_posix_basename_state, 3, __ATOMIC_RELEASE);
		return g2m_posix_basename_fallback;
	}
	__atomic_store_n(&g2m_posix_basename, fn, __ATOMIC_RELAXED);
	__atomic_store_n(&g2m_posix_basename_state, 2, __ATOMIC_RELEASE);
	return fn;
}

G2M_EXPORT char *basename(const char *filename)
{
	const char *slash;

	/* Only the mutating POSIX variant may write, and only for a caller
	 * that brought a mutable buffer: musl-native code. */
	if (g2m_caller_is_glibc(__builtin_return_address(0)) == G2M_CALLER_MUSL)
		return g2m_posix_basename_get()((char *)(uintptr_t)filename);

	slash = strrchr(filename, '/');
	return (char *)(uintptr_t)(slash ? slash + 1 : filename);
}


/*
 * Match RESPONSE against one locale pattern.  Returns MATCH on success,
 * NOMATCH when the pattern does not match, and -1 when the locale pattern
 * cannot be compiled.  The pattern is compiled per call so locale changes
 * and concurrent callers need no shared cache.
 */
static int g2m_rpmatch_one(const char *response, nl_item item, int match,
			   int nomatch)
{
	const char *pattern = nl_langinfo(item);
	regex_t re;
	int rc;

	if (regcomp(&re, pattern, REG_EXTENDED) != 0)
		return -1;
	rc = regexec(&re, response, 0, NULL, 0) == 0 ? match : nomatch;
	regfree(&re);
	return rc;
}

G2M_EXPORT int rpmatch(const char *response)
{
	int rc;

	if (!response)
		return -1;

	/* glibc tries YESEXPR first; a non-zero result (match or error) is
	 * final, otherwise NOEXPR decides. */
	rc = g2m_rpmatch_one(response, YESEXPR, 1, 0);
	return rc ? rc : g2m_rpmatch_one(response, NOEXPR, 0, -1);
}


/*
 * Canonical errno names as glibc reports them on x86-64 Linux.  Index 0
 * is glibc's "0" (there is no symbolic name for success), unassigned
 * values stay NULL, and alias names are omitted where they share a value
 * with the canonical name (EWOULDBLOCK, EDEADLOCK, ENOTSUP).
 */
static const char *const g2m_errornames[] = {
	[0] = "0",
	[EPERM] = "EPERM", [ENOENT] = "ENOENT", [ESRCH] = "ESRCH",
	[EINTR] = "EINTR", [EIO] = "EIO", [ENXIO] = "ENXIO",
	[E2BIG] = "E2BIG", [ENOEXEC] = "ENOEXEC", [EBADF] = "EBADF",
	[ECHILD] = "ECHILD", [EAGAIN] = "EAGAIN", [ENOMEM] = "ENOMEM",
	[EACCES] = "EACCES", [EFAULT] = "EFAULT", [ENOTBLK] = "ENOTBLK",
	[EBUSY] = "EBUSY", [EEXIST] = "EEXIST", [EXDEV] = "EXDEV",
	[ENODEV] = "ENODEV", [ENOTDIR] = "ENOTDIR", [EISDIR] = "EISDIR",
	[EINVAL] = "EINVAL", [ENFILE] = "ENFILE", [EMFILE] = "EMFILE",
	[ENOTTY] = "ENOTTY", [ETXTBSY] = "ETXTBSY", [EFBIG] = "EFBIG",
	[ENOSPC] = "ENOSPC", [ESPIPE] = "ESPIPE", [EROFS] = "EROFS",
	[EMLINK] = "EMLINK", [EPIPE] = "EPIPE", [EDOM] = "EDOM",
	[ERANGE] = "ERANGE", [EDEADLK] = "EDEADLK",
	[ENAMETOOLONG] = "ENAMETOOLONG", [ENOLCK] = "ENOLCK",
	[ENOSYS] = "ENOSYS", [ENOTEMPTY] = "ENOTEMPTY", [ELOOP] = "ELOOP",
	[ENOMSG] = "ENOMSG", [EIDRM] = "EIDRM", [ECHRNG] = "ECHRNG",
	[EL2NSYNC] = "EL2NSYNC", [EL3HLT] = "EL3HLT", [EL3RST] = "EL3RST",
	[ELNRNG] = "ELNRNG", [EUNATCH] = "EUNATCH", [ENOCSI] = "ENOCSI",
	[EL2HLT] = "EL2HLT", [EBADE] = "EBADE", [EBADR] = "EBADR",
	[EXFULL] = "EXFULL", [ENOANO] = "ENOANO", [EBADRQC] = "EBADRQC",
	[EBADSLT] = "EBADSLT", [EBFONT] = "EBFONT", [ENOSTR] = "ENOSTR",
	[ENODATA] = "ENODATA", [ETIME] = "ETIME", [ENOSR] = "ENOSR",
	[ENONET] = "ENONET", [ENOPKG] = "ENOPKG", [EREMOTE] = "EREMOTE",
	[ENOLINK] = "ENOLINK", [EADV] = "EADV", [ESRMNT] = "ESRMNT",
	[ECOMM] = "ECOMM", [EPROTO] = "EPROTO", [EMULTIHOP] = "EMULTIHOP",
	[EDOTDOT] = "EDOTDOT", [EBADMSG] = "EBADMSG",
	[EOVERFLOW] = "EOVERFLOW", [ENOTUNIQ] = "ENOTUNIQ",
	[EBADFD] = "EBADFD", [EREMCHG] = "EREMCHG", [ELIBACC] = "ELIBACC",
	[ELIBBAD] = "ELIBBAD", [ELIBSCN] = "ELIBSCN", [ELIBMAX] = "ELIBMAX",
	[ELIBEXEC] = "ELIBEXEC", [EILSEQ] = "EILSEQ",
	[ERESTART] = "ERESTART", [ESTRPIPE] = "ESTRPIPE",
	[EUSERS] = "EUSERS", [ENOTSOCK] = "ENOTSOCK",
	[EDESTADDRREQ] = "EDESTADDRREQ", [EMSGSIZE] = "EMSGSIZE",
	[EPROTOTYPE] = "EPROTOTYPE", [ENOPROTOOPT] = "ENOPROTOOPT",
	[EPROTONOSUPPORT] = "EPROTONOSUPPORT",
	[ESOCKTNOSUPPORT] = "ESOCKTNOSUPPORT", [EOPNOTSUPP] = "EOPNOTSUPP",
	[EPFNOSUPPORT] = "EPFNOSUPPORT", [EAFNOSUPPORT] = "EAFNOSUPPORT",
	[EADDRINUSE] = "EADDRINUSE", [EADDRNOTAVAIL] = "EADDRNOTAVAIL",
	[ENETDOWN] = "ENETDOWN", [ENETUNREACH] = "ENETUNREACH",
	[ENETRESET] = "ENETRESET", [ECONNABORTED] = "ECONNABORTED",
	[ECONNRESET] = "ECONNRESET", [ENOBUFS] = "ENOBUFS",
	[EISCONN] = "EISCONN", [ENOTCONN] = "ENOTCONN",
	[ESHUTDOWN] = "ESHUTDOWN", [ETOOMANYREFS] = "ETOOMANYREFS",
	[ETIMEDOUT] = "ETIMEDOUT", [ECONNREFUSED] = "ECONNREFUSED",
	[EHOSTDOWN] = "EHOSTDOWN", [EHOSTUNREACH] = "EHOSTUNREACH",
	[EALREADY] = "EALREADY", [EINPROGRESS] = "EINPROGRESS",
	[ESTALE] = "ESTALE", [EUCLEAN] = "EUCLEAN", [ENOTNAM] = "ENOTNAM",
	[ENAVAIL] = "ENAVAIL", [EISNAM] = "EISNAM", [EREMOTEIO] = "EREMOTEIO",
	[EDQUOT] = "EDQUOT", [ENOMEDIUM] = "ENOMEDIUM",
	[EMEDIUMTYPE] = "EMEDIUMTYPE", [ECANCELED] = "ECANCELED",
	[ENOKEY] = "ENOKEY", [EKEYEXPIRED] = "EKEYEXPIRED",
	[EKEYREVOKED] = "EKEYREVOKED", [EKEYREJECTED] = "EKEYREJECTED",
	[EOWNERDEAD] = "EOWNERDEAD", [ENOTRECOVERABLE] = "ENOTRECOVERABLE",
	[ERFKILL] = "ERFKILL", [EHWPOISON] = "EHWPOISON",
};

G2M_EXPORT const char *strerrorname_np(int errnum)
{
	if (errnum < 0
	    || (size_t)errnum >= sizeof g2m_errornames / sizeof g2m_errornames[0])
		return NULL;
	return g2m_errornames[errnum];
}


/*
 * Nonzero when GID is the real or effective group or one of the
 * supplementary groups.  Linux getgroups() reports only the
 * supplementary list, so getgid()/getegid() are checked explicitly.
 * Returns 0 on error without clobbering the errno of the failing call;
 * successful calls leave errno untouched, as glibc's does.
 */
G2M_EXPORT int group_member(gid_t gid)
{
	gid_t *groups;
	int n, i;

	if (gid == getgid() || gid == getegid())
		return 1;

	n = getgroups(0, NULL);
	if (n <= 0)
		return 0;
	if ((size_t)n > SIZE_MAX / sizeof *groups)
		return 0;
	groups = malloc((size_t)n * sizeof *groups);
	if (!groups)
		return 0;
	n = getgroups(n, groups);
	if (n < 0) {
		free(groups);
		return 0;
	}
	for (i = 0; i < n; i++) {
		if (groups[i] == gid) {
			free(groups);
			return 1;
		}
	}
	free(groups);
	return 0;
}


/*
 * musl does not install the GNU <argz.h>/<envz.h> interfaces.  An argz
 * vector is a malloc'd byte block holding NUL-terminated strings back to
 * back; its length counts every byte, including the final terminator.  An
 * envz vector is an argz whose entries look like NAME=VALUE (an entry
 * without '=' is a "null" entry).
 *
 * The return value of the error_t functions is 0 on success and an errno
 * value (ENOMEM, EINVAL) on failure.
 */

G2M_EXPORT int argz_append(char **argz, size_t *argz_len, const char *buf,
			   size_t buf_len)
{
	size_t new_len;
	char *p;

	if (buf_len == 0)
		return 0;
	if (buf_len > (size_t)-1 - *argz_len)
		return ENOMEM;
	new_len = *argz_len + buf_len;
	p = realloc(*argz, new_len);
	if (!p)
		return ENOMEM;
	memcpy(p + *argz_len, buf, buf_len);
	*argz = p;
	*argz_len = new_len;
	return 0;
}

G2M_EXPORT int argz_add(char **argz, size_t *argz_len, const char *str)
{
	return argz_append(argz, argz_len, str, strlen(str) + 1);
}

G2M_EXPORT int argz_create(char *const argv[], char **argz,
			   size_t *argz_len)
{
	size_t len = 0, i;
	char *p;

	for (i = 0; argv[i]; i++) {
		size_t l = strlen(argv[i]) + 1;

		if (l > (size_t)-1 - len)
			return ENOMEM;
		len += l;
	}
	if (len == 0) {
		*argz = NULL;
		*argz_len = 0;
		return 0;
	}
	p = malloc(len);
	if (!p)
		return ENOMEM;
	*argz = p;
	for (i = 0; argv[i]; i++) {
		size_t l = strlen(argv[i]) + 1;

		memcpy(p, argv[i], l);
		p += l;
	}
	*argz_len = len;
	return 0;
}

/*
 * Split STRING on SEP.  Like glibc, runs of separators (and a leading one)
 * collapse, and a trailing separator leaves one empty final entry; the
 * vector always ends with the terminator of its last entry.
 */
G2M_EXPORT int argz_create_sep(const char *string, int sep, char **argz,
			       size_t *argz_len)
{
	size_t slen = strlen(string);
	const char *r;
	char *p, *w;

	if (slen == 0) {
		*argz = NULL;
		*argz_len = 0;
		return 0;
	}
	if (slen == SIZE_MAX)
		return ENOMEM;
	p = malloc(slen + 1);
	if (!p)
		return ENOMEM;
	w = p;
	r = string;
	do {
		if (*r == (char)sep) {
			/* Only terminate a field that is non-empty. */
			if (w > p && w[-1] != '\0')
				*w++ = '\0';
		} else {
			*w++ = *r;
		}
	} while (*r++ != '\0');
	*argz = p;
	*argz_len = (size_t)(w - p);
	return 0;
}

G2M_EXPORT int argz_add_sep(char **argz, size_t *argz_len, const char *string,
			    int delim)
{
	char *tmp;
	size_t tmp_len;
	int rc;

	if (*string == '\0')
		return 0;
	rc = argz_create_sep(string, delim, &tmp, &tmp_len);
	if (rc)
		return rc;
	rc = argz_append(argz, argz_len, tmp, tmp_len);
	free(tmp);
	return rc;
}

G2M_EXPORT size_t argz_count(const char *argz, size_t len)
{
	size_t count = 0;

	while (len > 0) {
		/* strnlen: a malformed vector without a terminator must not
		   be read past LEN.  */
		size_t l = strnlen(argz, len);

		if (l + 1 > len)
			break;
		argz += l + 1;
		len -= l + 1;
		count++;
	}
	return count;
}

G2M_EXPORT void argz_extract(const char *argz, size_t len, char **argv)
{
	while (len > 0) {
		size_t l = strnlen(argz, len);

		*argv++ = (char *)(uintptr_t)argz;
		if (l + 1 > len)
			break;
		argz += l + 1;
		len -= l + 1;
	}
	*argv = NULL;
}

G2M_EXPORT void argz_stringify(char *argz, size_t len, int sep)
{
	while (len > 0) {
		size_t part = strnlen(argz, len);

		argz += part;
		len -= part;
		if (len <= 1)	/* keep the vector's final terminator */
			break;
		*argz++ = (char)sep;
		len--;
	}
}

G2M_EXPORT char *argz_next(const char *argz, size_t argz_len,
			   const char *entry)
{
	if (entry) {
		if (entry < argz + argz_len) {
			/* Bounded equivalent of strchr(entry, '\0') + 1:
			   an unterminated vector ends at ARGZ + ARGZ_LEN
			   instead of being scanned past its length.  */
			const char *nul = memchr(entry, '\0',
				(size_t)(argz + argz_len - entry));

			entry = nul ? nul + 1 : argz + argz_len;
		}
		return entry >= argz + argz_len ? NULL : (char *)(uintptr_t)entry;
	}
	return argz_len > 0 ? (char *)(uintptr_t)argz : NULL;
}

G2M_EXPORT void argz_delete(char **argz, size_t *argz_len, char *entry)
{
	size_t entry_len, offset;

	if (!entry || !argz || !*argz || !argz_len)
		return;
	if (entry < *argz || (size_t)(entry - *argz) >= *argz_len)
		return;
	offset = (size_t)(entry - *argz);
	/* strnlen: a malformed entry without a terminator must not be
	   read past the declared vector length.  */
	entry_len = strnlen(entry, *argz_len - offset) + 1;
	if (entry_len == 0 || entry_len > *argz_len - offset)
		return;
	*argz_len -= entry_len;
	memmove(entry, entry + entry_len, *argz_len - offset);
	if (*argz_len == 0) {
		free(*argz);
		*argz = NULL;
	}
}

G2M_EXPORT int argz_insert(char **argz, size_t *argz_len, char *before,
			   const char *entry)
{
	size_t entry_len, after_before, new_len, before_off;
	char *p;

	if (!before)
		return argz_add(argz, argz_len, entry);
	if (!argz || !*argz || !argz_len)
		return EINVAL;
	if (before < *argz || before >= *argz + *argz_len)
		return EINVAL;
	if (before > *argz)
		while (before[-1])
			before--;	/* start of the entry */
	before_off = (size_t)(before - *argz);
	after_before = *argz_len - before_off;
	entry_len = strlen(entry) + 1;
	if (entry_len > (size_t)-1 - *argz_len)
		return ENOMEM;
	new_len = *argz_len + entry_len;
	p = realloc(*argz, new_len);
	if (!p)
		return ENOMEM;
	before = p + before_off;
	memmove(before + entry_len, before, after_before);
	memmove(before, entry, entry_len);
	*argz = p;
	*argz_len = new_len;
	return 0;
}

/* Append N bytes of S to the NUL-terminated buffer *BUF. */
static int g2m_argz_buf_append(char **buf, size_t *len, const char *s, size_t n)
{
	char *p;
	size_t need;

	if (__builtin_add_overflow(*len, n, &need) ||
	    __builtin_add_overflow(need, (size_t)1, &need))
		return ENOMEM;
	p = realloc(*buf, need);
	if (!p)
		return ENOMEM;
	memcpy(p + *len, s, n);
	*len += n;
	p[*len] = '\0';
	*buf = p;
	return 0;
}

/* Bounded strstr: find NEEDLE in the HAY_LEN bytes at HAY. */
static const char *g2m_mem_find(const char *hay, size_t hay_len,
			       const char *needle, size_t needle_len)
{
	if (needle_len == 0)
		return hay;
	while (hay_len >= needle_len) {
		const char *p = memchr(hay, needle[0],
				      hay_len - needle_len + 1);

		if (!p)
			return NULL;
		if (memcmp(p, needle, needle_len) == 0)
			return p;
		hay_len -= (size_t)(p - hay) + 1;
		hay = p + 1;
	}
	return NULL;
}

G2M_EXPORT int argz_replace(char **argz, size_t *argz_len, const char *str,
			    const char *with, unsigned int *replace_count)
{
	size_t str_len, with_len;
	char *entry, *copy = NULL;
	size_t copy_len = 0;
	unsigned int replaced = 0;
	int rc = 0;

	if (!str || !*str)
		return 0;
	str_len = strlen(str);
	with_len = strlen(with);

	/* Match glibc: nothing is allocated when STR never occurs.
	   g2m_mem_find keeps every scan inside the declared length, and
	   the entry length keeps it inside one entry. */
	for (entry = NULL; (entry = argz_next(*argz, *argz_len, entry)); ) {
		size_t elen =
			strnlen(entry, (size_t)(*argz + *argz_len - entry));

		if (g2m_mem_find(entry, elen, str, str_len))
			break;
	}
	if (!entry)
		return 0;

	entry = NULL;
	while ((entry = argz_next(*argz, *argz_len, entry))) {
		size_t entry_len =
			strnlen(entry, (size_t)(*argz + *argz_len - entry));
		char *out = NULL;
		size_t out_len = 0;
		const char *p = entry;
		size_t left = entry_len;
		int had_match = 0;

		for (;;) {
			const char *m = g2m_mem_find(p, left, str, str_len);

			if (!m)
				break;
			had_match = 1;
			rc = g2m_argz_buf_append(&out, &out_len, p,
						(size_t)(m - p));
			if (!rc)
				rc = g2m_argz_buf_append(&out, &out_len, with,
							with_len);
			if (rc)
				break;
			left -= (size_t)(m - p) + str_len;
			p = m + str_len;
		}
		if (!rc)
			rc = g2m_argz_buf_append(&out, &out_len, p, left);
		if (rc) {
			free(out);
			break;
		}
		if (had_match) {
			rc = argz_add(&copy, &copy_len, out);
			replaced++;
		} else {
			/* Append exactly ENTRY_LEN bytes plus a terminator;
			   argz_add would strlen past the vector.  The
			   helper writes the terminator but tracks only the
			   payload, so count it in the vector length.  */
			rc = g2m_argz_buf_append(&copy, &copy_len, entry,
						entry_len);
			if (!rc)
				copy_len++;
		}
		free(out);
		if (rc)
			break;
	}

	if (rc) {
		free(copy);
		return rc;
	}
	free(*argz);
	*argz = copy;
	*argz_len = copy_len;
	if (replace_count)
		*replace_count += replaced;
	return 0;
}


#define G2M_ENVZ_SEP '='

G2M_EXPORT char *envz_entry(const char *envz, size_t envz_len,
			    const char *name)
{
	if (!envz || !name)
		return NULL;
	while (envz_len) {
		const char *p = name;
		const char *entry = envz;

		while (envz_len && *p == *envz && *p && *p != G2M_ENVZ_SEP)
			p++, envz++, envz_len--;
		/* The ENVZ_LEN guard keeps the comparison from reading the
		   byte after the vector when it has no terminator.  */
		if (envz_len
		    && (*envz == '\0' || *envz == G2M_ENVZ_SEP)
		    && (*p == '\0' || *p == G2M_ENVZ_SEP))
			return (char *)(uintptr_t)entry;
		while (envz_len && *envz)
			envz++, envz_len--;
		if (envz_len)
			envz++, envz_len--;
	}
	return NULL;
}

G2M_EXPORT char *envz_get(const char *envz, size_t envz_len,
			  const char *name)
{
	char *entry = envz_entry(envz, envz_len, name);
	size_t left;
	const char *p;

	if (!entry)
		return NULL;
	p = entry;
	left = envz_len - (size_t)(entry - envz);
	/* Bounded scan for the value separator: a malformed entry
	   without a terminator stops at the declared length.  */
	while (left && *p && *p != G2M_ENVZ_SEP)
		p++, left--;
	return left && *p == G2M_ENVZ_SEP ? (char *)(uintptr_t)(p + 1)
					  : NULL;
}

G2M_EXPORT void envz_remove(char **envz, size_t *envz_len, const char *name)
{
	char *entry = envz_entry(*envz, *envz_len, name);

	if (entry)
		argz_delete(envz, envz_len, entry);
}

G2M_EXPORT int envz_add(char **envz, size_t *envz_len, const char *name,
			const char *value)
{
	size_t name_len, value_len, old_len, added;
	char *p;

	envz_remove(envz, envz_len, name);
	if (!value)
		/* A "null" entry: envz_entry finds it, envz_get returns
		 * NULL.  envz_merge can use it to mask another value. */
		return argz_add(envz, envz_len, name);

	name_len = strlen(name);
	value_len = strlen(value);
	old_len = *envz_len;
	if (__builtin_add_overflow(name_len, (size_t)1, &added) ||
	    __builtin_add_overflow(added, value_len, &added) ||
	    __builtin_add_overflow(added, (size_t)1, &added) ||
	    added > (size_t)-1 - old_len)
		return ENOMEM;
	p = realloc(*envz, old_len + added);
	if (!p)
		return ENOMEM;
	memcpy(p + old_len, name, name_len);
	p[old_len + name_len] = G2M_ENVZ_SEP;
	memcpy(p + old_len + name_len + 1, value, value_len + 1);
	*envz = p;
	*envz_len = old_len + added;
	return 0;
}

G2M_EXPORT int envz_merge(char **envz, size_t *envz_len, const char *envz2,
			  size_t envz2_len, int override)
{
	int rc = 0;

	while (envz2_len && !rc) {
		/* strnlen: do not look for a terminator past ENVZ2_LEN,
		   and do not hand an unterminated name to envz_entry.  */
		size_t l = strnlen(envz2, envz2_len) + 1;
		char *old;

		if (l == 0 || l > envz2_len)
			break;
		old = envz_entry(*envz, *envz_len, envz2);
		if (!old) {
			rc = argz_append(envz, envz_len, envz2, l);
		} else if (override) {
			argz_delete(envz, envz_len, old);
			rc = argz_append(envz, envz_len, envz2, l);
		}
		envz2 += l;
		envz2_len -= l;
	}
	return rc;
}

G2M_EXPORT void envz_strip(char **envz, size_t *envz_len)
{
	char *entry = *envz;
	size_t left = *envz_len;

	while (left) {
		size_t entry_len = strnlen(entry, left) + 1;

		if (entry_len == 0 || entry_len > left)
			break;
		left -= entry_len;
		if (!memchr(entry, G2M_ENVZ_SEP, entry_len - 1))
			memmove(entry, entry + entry_len, left);
		else
			entry += entry_len;
	}
	*envz_len = (size_t)(entry - *envz);
}


G2M_EXPORT char *__strdup(const char *s)
{
	return strdup(s);
}

/*
 * glibc exports __strndup as the strong definition and strndup as a weak
 * alias (both GLIBC_2.2.5).  musl only provides strndup, so mirror the
 * alias here: at most N bytes, always NUL terminated, NULL on malloc
 * failure.
 */
G2M_EXPORT char *__strndup(const char *s, size_t n)
{
	return strndup(s, n);
}
