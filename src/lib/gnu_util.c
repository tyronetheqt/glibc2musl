/*
 * GNU utility extensions that musl does not provide: rawmemchr, rpmatch
 * and strerrorname_np.
 *
 * Fresh implementation written from the public interface semantics; no
 * GNU C Library source was copied.  The errno name table mirrors glibc's
 * canonical x86-64 choices (EAGAIN, EDEADLK, EOPNOTSUPP) rather than the
 * equivalent aliases.
 */
#include "g2m.h"

#include <errno.h>
#include <langinfo.h>
#include <regex.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

/* ---- rawmemchr ------------------------------------------------------- */

G2M_EXPORT void *rawmemchr(const void *s, int c)
{
	const unsigned char *p = s;
	unsigned char uc = (unsigned char)c;

	/* The caller guarantees that c occurs somewhere in the object. */
	while (*p != uc)
		p++;
	return (void *)p;
}

/* ---- rpmatch --------------------------------------------------------- */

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

/* ---- strerrorname_np ------------------------------------------------- */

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

/* ---- group_member ---------------------------------------------------- */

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
