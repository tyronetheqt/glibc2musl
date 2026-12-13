/*
 * nss_backend.c - glibc NSS module entry points for the files and dns
 * backends, forwarded to musl's public database and resolver APIs.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 *
 * glibc's NSS modules are shared objects exporting names such as
 * _nss_files_getpwnam_r.  In glibc these are GLIBC_PRIVATE symbols inside
 * libc.so.6; the prototypes are described by nss/nss.h and nss/function.def.
 * musl has no NSS module ABI, so this file reproduces the entry points that
 * can be implemented honestly on top of musl's passwd/group/netdb functions.
 *
 * Status translation follows glibc's NSS contract:
 *   0                 -> NSS_STATUS_SUCCESS
 *   ENOENT / ESRCH    -> NSS_STATUS_NOTFOUND
 *   ERANGE            -> NSS_STATUS_TRYAGAIN with *errnop = ERANGE
 *   EAGAIN            -> NSS_STATUS_TRYAGAIN
 *   anything else     -> NSS_STATUS_UNAVAIL
 *
 * Not implemented (documented in the final report):
 *   - _nss_dns_getnetbyname_r / _nss_dns_getnetbyaddr_r: musl has no DNS
 *     network-name resolver; forwarding to /etc/networks would not be the
 *     dns backend.
 *   - _nss_dns_gethostent_r: glibc's dns backend has no host enumeration.
 *   - alias, ethers, netgroup, shadow and gshadow entry points: outside the
 *     requested files/dns pwd, grp, hosts, services, protocols, networks and
 *     rpc scope.
 */

#include "g2m.h"

#include <arpa/inet.h>
#include <errno.h>
#include <grp.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pwd.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>

#ifndef NETDB_INTERNAL
#define NETDB_INTERNAL -1
#endif

/* ------------------------------------------------------------------ */
/* glibc ABI types musl does not provide                               */
/* ------------------------------------------------------------------ */

/* <nss.h> */
enum nss_status {
	NSS_STATUS_TRYAGAIN = -2,
	NSS_STATUS_UNAVAIL,
	NSS_STATUS_NOTFOUND,
	NSS_STATUS_SUCCESS,
	NSS_STATUS_RETURN
};

/* <nss.h>: data structure used by gethostbyname4_r. */
struct gaih_addrtuple {
	struct gaih_addrtuple *next;
	char *name;
	int family;
	uint32_t addr[4];
	uint32_t scopeid;
};

/* <rpc/netdb.h> is not installed by musl. */
struct rpcent {
	char *r_name;
	char **r_aliases;
	int r_number;
};

#if G2M_WORDSIZE == 64
_Static_assert(sizeof(struct gaih_addrtuple) == 40,
	       "glibc x86-64 gaih_addrtuple layout");
_Static_assert(offsetof(struct gaih_addrtuple, name) == 8,
	       "gaih_addrtuple name offset");
_Static_assert(offsetof(struct gaih_addrtuple, family) == 16,
	       "gaih_addrtuple family offset");
_Static_assert(offsetof(struct gaih_addrtuple, addr) == 20,
	       "gaih_addrtuple addr offset");
_Static_assert(offsetof(struct gaih_addrtuple, scopeid) == 36,
	       "gaih_addrtuple scopeid offset");
_Static_assert(sizeof(struct rpcent) == 24, "glibc x86-64 rpcent layout");
_Static_assert(offsetof(struct rpcent, r_aliases) == 8,
	       "rpcent aliases offset");
_Static_assert(offsetof(struct rpcent, r_number) == 16,
	       "rpcent number offset");
#else
/*
 * i386: pointers are 4 bytes.  struct gaih_addrtuple is nss/nss.h
 * (next, name, int family, uint32_t addr[4], uint32_t scopeid) and
 * struct rpcent is inet/rpc/netdb.h.
 */
_Static_assert(sizeof(struct gaih_addrtuple) == 32,
	       "glibc i386 gaih_addrtuple layout");
_Static_assert(offsetof(struct gaih_addrtuple, name) == 4,
	       "gaih_addrtuple name offset");
_Static_assert(offsetof(struct gaih_addrtuple, family) == 8,
	       "gaih_addrtuple family offset");
_Static_assert(offsetof(struct gaih_addrtuple, addr) == 12,
	       "gaih_addrtuple addr offset");
_Static_assert(offsetof(struct gaih_addrtuple, scopeid) == 28,
	       "gaih_addrtuple scopeid offset");
_Static_assert(sizeof(struct rpcent) == 12, "glibc i386 rpcent layout");
_Static_assert(offsetof(struct rpcent, r_aliases) == 4,
	       "rpcent aliases offset");
_Static_assert(offsetof(struct rpcent, r_number) == 8,
	       "rpcent number offset");
#endif

/*
 * Reentrant database iterators/lookups implemented by the shim itself
 * (gnu_misc2.c, nss_files.c, rpc_compat.c) because musl does not export them.
 * Their prototypes are not in musl's headers.
 */
extern int getpwent_r(struct passwd *, char *, size_t, struct passwd **);
extern int getgrent_r(struct group *, char *, size_t, struct group **);
extern int getservent_r(struct servent *, char *, size_t, struct servent **);
extern int getprotoent_r(struct protoent *, char *, size_t, struct protoent **);
extern int getprotobyname_r(const char *, struct protoent *, char *, size_t,
			   struct protoent **);
extern int getprotobynumber_r(int, struct protoent *, char *, size_t,
			      struct protoent **);
extern int getnetent_r(struct netent *, char *, size_t, struct netent **,
		       int *);
extern int gethostent_r(struct hostent *, char *, size_t, struct hostent **,
			int *);
extern int getnetbyname_r(const char *, struct netent *, char *, size_t,
			 struct netent **, int *);
extern int getnetbyaddr_r(uint32_t, int, struct netent *, char *, size_t,
			 struct netent **, int *);
extern int getrpcbyname_r(const char *, struct rpcent *, char *, size_t,
			 struct rpcent **);
extern int getrpcbynumber_r(int, struct rpcent *, char *, size_t,
			   struct rpcent **);
extern int getrpcent_r(struct rpcent *, char *, size_t, struct rpcent **);
extern void setrpcent(int);
extern void endrpcent(void);

/* ------------------------------------------------------------------ */
/* Status translation                                                 */
/* ------------------------------------------------------------------ */

static enum nss_status
g2m_nss_status(int rc, int *errnop)
{
	if (rc == 0)
		return NSS_STATUS_SUCCESS;
	switch (rc) {
	case ENOENT:
	case ESRCH:
		return NSS_STATUS_NOTFOUND;
	case ERANGE:
		if (errnop)
			*errnop = ERANGE;
		return NSS_STATUS_TRYAGAIN;
	case EAGAIN:
		if (errnop)
			*errnop = EAGAIN;
		return NSS_STATUS_TRYAGAIN;
	default:
		if (errnop)
			*errnop = rc;
		return NSS_STATUS_UNAVAIL;
	}
}

static enum nss_status
g2m_nss_host_status(int rc, int *errnop, int *herrnop, int herr)
{
	if (rc == 0)
		return NSS_STATUS_SUCCESS;
	if (rc == ERANGE) {
		if (errnop)
			*errnop = ERANGE;
		if (herrnop)
			*herrnop = NETDB_INTERNAL;
		return NSS_STATUS_TRYAGAIN;
	}
	if (rc == ENOENT || rc == ESRCH) {
		if (herrnop)
			*herrnop = herr != 0 ? herr : HOST_NOT_FOUND;
		return NSS_STATUS_NOTFOUND;
	}
	if (rc == EAGAIN) {
		if (errnop)
			*errnop = EAGAIN;
		if (herrnop)
			*herrnop = TRY_AGAIN;
		return NSS_STATUS_TRYAGAIN;
	}
	if (errnop)
		*errnop = rc;
	if (herrnop)
		*herrnop = NETDB_INTERNAL;
	return NSS_STATUS_UNAVAIL;
}

/* ------------------------------------------------------------------ */
/* passwd                                                             */
/* ------------------------------------------------------------------ */

G2M_EXPORT enum nss_status
_nss_files_getpwnam_r(const char *name, struct passwd *result, char *buffer,
		      size_t buflen, int *errnop)
{
	struct passwd *found = NULL;
	int rc = getpwnam_r(name, result, buffer, buflen, &found);

	if (rc == 0 && found == NULL)
		return NSS_STATUS_NOTFOUND;
	return g2m_nss_status(rc, errnop);
}

G2M_EXPORT enum nss_status
_nss_files_getpwuid_r(uid_t uid, struct passwd *result, char *buffer,
		      size_t buflen, int *errnop)
{
	struct passwd *found = NULL;
	int rc = getpwuid_r(uid, result, buffer, buflen, &found);

	if (rc == 0 && found == NULL)
		return NSS_STATUS_NOTFOUND;
	return g2m_nss_status(rc, errnop);
}

G2M_EXPORT enum nss_status
_nss_files_getpwent_r(struct passwd *result, char *buffer, size_t buflen,
		      int *errnop)
{
	struct passwd *found = NULL;
	int rc = getpwent_r(result, buffer, buflen, &found);

	if (rc == 0 && found == NULL)
		return NSS_STATUS_NOTFOUND;
	return g2m_nss_status(rc, errnop);
}

G2M_EXPORT enum nss_status
_nss_files_setpwent(int stayopen)
{
	(void)stayopen;
	setpwent();
	return NSS_STATUS_SUCCESS;
}

G2M_EXPORT enum nss_status
_nss_files_endpwent(void)
{
	endpwent();
	return NSS_STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* group                                                              */
/* ------------------------------------------------------------------ */

G2M_EXPORT enum nss_status
_nss_files_getgrnam_r(const char *name, struct group *result, char *buffer,
		      size_t buflen, int *errnop)
{
	struct group *found = NULL;
	int rc = getgrnam_r(name, result, buffer, buflen, &found);

	if (rc == 0 && found == NULL)
		return NSS_STATUS_NOTFOUND;
	return g2m_nss_status(rc, errnop);
}

G2M_EXPORT enum nss_status
_nss_files_getgrgid_r(gid_t gid, struct group *result, char *buffer,
		      size_t buflen, int *errnop)
{
	struct group *found = NULL;
	int rc = getgrgid_r(gid, result, buffer, buflen, &found);

	if (rc == 0 && found == NULL)
		return NSS_STATUS_NOTFOUND;
	return g2m_nss_status(rc, errnop);
}

G2M_EXPORT enum nss_status
_nss_files_getgrent_r(struct group *result, char *buffer, size_t buflen,
		      int *errnop)
{
	struct group *found = NULL;
	int rc = getgrent_r(result, buffer, buflen, &found);

	if (rc == 0 && found == NULL)
		return NSS_STATUS_NOTFOUND;
	return g2m_nss_status(rc, errnop);
}

G2M_EXPORT enum nss_status
_nss_files_setgrent(int stayopen)
{
	(void)stayopen;
	setgrent();
	return NSS_STATUS_SUCCESS;
}

G2M_EXPORT enum nss_status
_nss_files_endgrent(void)
{
	endgrent();
	return NSS_STATUS_SUCCESS;
}

/*
 * Append the supplementary groups of USER to the caller's growable array.
 * musl's getgrouplist() reads the group database, so this is an honest
 * forwarding; the array growth protocol is the one glibc's initgroups uses.
 */
G2M_EXPORT enum nss_status
_nss_files_initgroups_dyn(const char *user, gid_t group, long int *start,
			  long int *size, gid_t **groupsp, long int limit,
			  int *errnop)
{
	gid_t *list;
	int cap = 16, n, rc;
	long int i, j;
	enum nss_status status = NSS_STATUS_SUCCESS;

	if (user == NULL || start == NULL || size == NULL || groupsp == NULL
	    || *groupsp == NULL || *start < 0 || *size < 0) {
		if (errnop)
			*errnop = EINVAL;
		return NSS_STATUS_UNAVAIL;
	}

	for (;;) {
		list = malloc((size_t)cap * sizeof *list);
		if (list == NULL) {
			if (errnop)
				*errnop = ENOMEM;
			return NSS_STATUS_TRYAGAIN;
		}
		n = cap;
		rc = getgrouplist(user, group, list, &n);
		if (rc >= 0)
			break;
		free(list);
		if (n <= cap) {
			if (cap > INT_MAX / 2)
				return NSS_STATUS_UNAVAIL;
			cap *= 2;
		} else {
			cap = n;
		}
	}

	for (i = 0; i < n; i++) {
		gid_t gid = list[i];

		if (gid == group)
			continue;
		for (j = 0; j < *start; j++)
			if ((*groupsp)[j] == gid)
				break;
		if (j < *start)
			continue;
		if (limit > 0 && *start >= limit)
			break;
		if (*start == *size) {
			long int newsize;
			gid_t *grown;

			if (*size > LONG_MAX / 2)
				break;
			newsize = *size * 2;
			if (newsize <= *size)
				newsize = *size + 1;
			if (limit > 0 && newsize > limit)
				newsize = limit;
			if (newsize <= *size
			    || (size_t)newsize > SIZE_MAX / sizeof **groupsp)
				break;
			grown = realloc(*groupsp,
					(size_t)newsize * sizeof **groupsp);
			if (grown == NULL) {
				if (errnop)
					*errnop = ENOMEM;
				status = NSS_STATUS_TRYAGAIN;
				break;
			}
			*groupsp = grown;
			*size = newsize;
		}
		(*groupsp)[(*start)++] = gid;
	}

	free(list);
	return status;
}

/* ------------------------------------------------------------------ */
/* hosts                                                              */
/* ------------------------------------------------------------------ */

static enum nss_status
g2m_hostent_lookup(const char *name, int af, struct hostent *result,
		   char *buffer, size_t buflen, int *errnop, int *herrnop)
{
	struct hostent *found = NULL;
	int herr = 0;
	int rc;

	if (af == AF_INET)
		rc = gethostbyname_r(name, result, buffer, buflen, &found,
				     &herr);
	else
		rc = gethostbyname2_r(name, af, result, buffer, buflen, &found,
				      &herr);

	if (rc == 0) {
		if (found == NULL) {
			if (herrnop)
				*herrnop = herr != 0 ? herr : HOST_NOT_FOUND;
			return NSS_STATUS_NOTFOUND;
		}
		if (herrnop)
			*herrnop = herr;
		return NSS_STATUS_SUCCESS;
	}
	return g2m_nss_host_status(rc, errnop, herrnop, herr);
}

G2M_EXPORT enum nss_status
_nss_files_gethostbyname_r(const char *name, struct hostent *result,
			   char *buffer, size_t buflen, int *errnop,
			   int *herrnop)
{
	return g2m_hostent_lookup(name, AF_INET, result, buffer, buflen,
				  errnop, herrnop);
}

G2M_EXPORT enum nss_status
_nss_files_gethostbyname2_r(const char *name, int af, struct hostent *result,
			    char *buffer, size_t buflen, int *errnop,
			    int *herrnop)
{
	return g2m_hostent_lookup(name, af, result, buffer, buflen, errnop,
				  herrnop);
}

G2M_EXPORT enum nss_status
_nss_files_gethostbyname3_r(const char *name, int af, struct hostent *result,
			    char *buffer, size_t buflen, int *errnop,
			    int *herrnop, int32_t *ttlp, char **canonp)
{
	enum nss_status status = g2m_hostent_lookup(name, af, result, buffer,
						    buflen, errnop, herrnop);

	if (status == NSS_STATUS_SUCCESS) {
		/* musl's legacy host API does not expose a TTL. */
		if (ttlp)
			*ttlp = 0;
		if (canonp)
			*canonp = result->h_name;
	}
	return status;
}

G2M_EXPORT enum nss_status
_nss_files_gethostbyaddr_r(const void *addr, socklen_t len, int af,
			   struct hostent *result, char *buffer,
			   size_t buflen, int *errnop, int *herrnop)
{
	struct hostent *found = NULL;
	int herr = 0;
	int rc = gethostbyaddr_r(addr, len, af, result, buffer, buflen,
				 &found, &herr);

	if (rc == 0) {
		if (found == NULL) {
			if (herrnop)
				*herrnop = herr != 0 ? herr : HOST_NOT_FOUND;
			return NSS_STATUS_NOTFOUND;
		}
		if (herrnop)
			*herrnop = herr;
		return NSS_STATUS_SUCCESS;
	}
	return g2m_nss_host_status(rc, errnop, herrnop, herr);
}

G2M_EXPORT enum nss_status
_nss_files_gethostbyaddr2_r(const void *addr, socklen_t len, int af,
			    struct hostent *result, char *buffer,
			    size_t buflen, int *errnop, int *herrnop,
			    int32_t *ttlp)
{
	enum nss_status status = _nss_files_gethostbyaddr_r(addr, len, af,
							    result, buffer,
							    buflen, errnop,
							    herrnop);
	if (status == NSS_STATUS_SUCCESS && ttlp)
		*ttlp = 0;
	return status;
}

G2M_EXPORT enum nss_status
_nss_files_gethostent_r(struct hostent *result, char *buffer, size_t buflen,
			int *errnop, int *herrnop)
{
	struct hostent *found = NULL;
	int herr = 0;
	int rc = gethostent_r(result, buffer, buflen, &found, &herr);

	if (rc == 0) {
		if (found == NULL) {
			if (herrnop)
				*herrnop = herr != 0 ? herr : HOST_NOT_FOUND;
			return NSS_STATUS_NOTFOUND;
		}
		if (herrnop)
			*herrnop = herr;
		return NSS_STATUS_SUCCESS;
	}
	return g2m_nss_host_status(rc, errnop, herrnop, herr);
}

G2M_EXPORT enum nss_status
_nss_files_sethostent(int stayopen)
{
	sethostent(stayopen);
	return NSS_STATUS_SUCCESS;
}

G2M_EXPORT enum nss_status
_nss_files_endhostent(void)
{
	endhostent();
	return NSS_STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* gethostbyname4_r (struct gaih_addrtuple)                            */
/* ------------------------------------------------------------------ */

static enum nss_status
g2m_gai_status(int rc, int *errnop, int *herrnop)
{
	switch (rc) {
	case 0:
		return NSS_STATUS_SUCCESS;
	case EAI_AGAIN:
		if (errnop)
			*errnop = EAGAIN;
		if (herrnop)
			*herrnop = TRY_AGAIN;
		return NSS_STATUS_TRYAGAIN;
	case EAI_MEMORY:
		if (errnop)
			*errnop = ENOMEM;
		if (herrnop)
			*herrnop = NETDB_INTERNAL;
		return NSS_STATUS_UNAVAIL;
	case EAI_SYSTEM:
		return g2m_nss_host_status(errno, errnop, herrnop, 0);
	case EAI_NONAME:
	case EAI_NODATA:
		if (herrnop)
			*herrnop = HOST_NOT_FOUND;
		return NSS_STATUS_NOTFOUND;
	default:
		if (herrnop)
			*herrnop = NO_RECOVERY;
		return NSS_STATUS_NOTFOUND;
	}
}

/*
 * Fill the gaih_addrtuple chain from musl's getaddrinfo().
 *
 * The caller owns BUFFER; this function only writes inside it, and computes
 * the complete required size before writing anything so a short buffer
 * leaves the caller's memory untouched and returns the ERANGE retry
 * protocol.  Existing tuples chained from *PAT (if any) are preserved and
 * the new chain is appended.
 */
static enum nss_status
g2m_gethostbyname4_r(const char *name, struct gaih_addrtuple **pat,
		    char *buffer, size_t buflen, int *errnop, int *herrnop,
		    int32_t *ttlp)
{
	struct addrinfo hints, *res = NULL, *ai;
	struct gaih_addrtuple *first = NULL, **tailp;
	const char *canon;
	size_t naddr = 0, clen, used;
	uintptr_t cur;
	int rc;

	if (name == NULL || pat == NULL || buffer == NULL) {
		if (errnop)
			*errnop = EINVAL;
		if (herrnop)
			*herrnop = NETDB_INTERNAL;
		return NSS_STATUS_UNAVAIL;
	}

	memset(&hints, 0, sizeof hints);
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_flags = AI_CANONNAME;
	rc = getaddrinfo(name, NULL, &hints, &res);
	if (rc != 0)
		return g2m_gai_status(rc, errnop, herrnop);

	for (ai = res; ai != NULL; ai = ai->ai_next)
		if (ai->ai_addr != NULL
		    && (ai->ai_family == AF_INET
			|| ai->ai_family == AF_INET6))
			naddr++;
	if (naddr == 0) {
		freeaddrinfo(res);
		if (herrnop)
			*herrnop = NO_DATA;
		return NSS_STATUS_NOTFOUND;
	}

	canon = (res->ai_canonname && res->ai_canonname[0])
		    ? res->ai_canonname : name;
	clen = strlen(canon) + 1;

	/* Size the chain: each tuple is aligned, then the canonical name. */
	cur = (uintptr_t)buffer;
	for (size_t i = 0; i < naddr; i++) {
		cur = (cur + _Alignof(struct gaih_addrtuple) - 1)
		      & ~(uintptr_t)(_Alignof(struct gaih_addrtuple) - 1);
		cur += sizeof(struct gaih_addrtuple);
	}
	used = (size_t)(cur - (uintptr_t)buffer) + clen;
	if (used > buflen) {
		freeaddrinfo(res);
		if (errnop)
			*errnop = ERANGE;
		if (herrnop)
			*herrnop = NETDB_INTERNAL;
		return NSS_STATUS_TRYAGAIN;
	}

	char *w = buffer;
	tailp = &first;
	for (ai = res; ai != NULL; ai = ai->ai_next) {
		struct gaih_addrtuple *t;

		if (ai->ai_addr == NULL
		    || (ai->ai_family != AF_INET
			&& ai->ai_family != AF_INET6))
			continue;
		w = (char *)(((uintptr_t)w + _Alignof(struct gaih_addrtuple) - 1)
			     & ~(uintptr_t)(_Alignof(struct gaih_addrtuple) - 1));
		t = (struct gaih_addrtuple *)w;
		w += sizeof *t;
		memset(t, 0, sizeof *t);
		t->family = ai->ai_family;
		if (ai->ai_family == AF_INET) {
			const struct sockaddr_in *sin =
				(const struct sockaddr_in *)ai->ai_addr;
			memcpy(t->addr, &sin->sin_addr, sizeof sin->sin_addr);
		} else {
			const struct sockaddr_in6 *sin6 =
				(const struct sockaddr_in6 *)ai->ai_addr;
			memcpy(t->addr, &sin6->sin6_addr, sizeof sin6->sin6_addr);
			t->scopeid = sin6->sin6_scope_id;
		}
		*tailp = t;
		tailp = &t->next;
	}

	/* The canonical name is shared by the first tuple only. */
	memcpy(w, canon, clen);
	first->name = w;
	if (ttlp)
		*ttlp = 0;

	if (*pat == NULL) {
		*pat = first;
	} else {
		struct gaih_addrtuple *q = *pat;
		while (q->next != NULL)
			q = q->next;
		q->next = first;
	}
	freeaddrinfo(res);
	return NSS_STATUS_SUCCESS;
}

G2M_EXPORT enum nss_status
_nss_files_gethostbyname4_r(const char *name, struct gaih_addrtuple **pat,
			    char *buffer, size_t buflen, int *errnop,
			    int *herrnop, int32_t *ttlp)
{
	return g2m_gethostbyname4_r(name, pat, buffer, buflen, errnop, herrnop,
				   ttlp);
}

/* ------------------------------------------------------------------ */
/* dns hosts                                                          */
/* ------------------------------------------------------------------ */

G2M_EXPORT enum nss_status
_nss_dns_gethostbyname_r(const char *name, struct hostent *result,
			char *buffer, size_t buflen, int *errnop,
			int *herrnop)
{
	return g2m_hostent_lookup(name, AF_INET, result, buffer, buflen,
				  errnop, herrnop);
}

G2M_EXPORT enum nss_status
_nss_dns_gethostbyname2_r(const char *name, int af, struct hostent *result,
			 char *buffer, size_t buflen, int *errnop,
			 int *herrnop)
{
	return g2m_hostent_lookup(name, af, result, buffer, buflen, errnop,
				  herrnop);
}

G2M_EXPORT enum nss_status
_nss_dns_gethostbyname3_r(const char *name, int af, struct hostent *result,
			 char *buffer, size_t buflen, int *errnop,
			 int *herrnop, int32_t *ttlp, char **canonp)
{
	enum nss_status status = g2m_hostent_lookup(name, af, result, buffer,
						    buflen, errnop, herrnop);

	if (status == NSS_STATUS_SUCCESS) {
		if (ttlp)
			*ttlp = 0;
		if (canonp)
			*canonp = result->h_name;
	}
	return status;
}

G2M_EXPORT enum nss_status
_nss_dns_gethostbyname4_r(const char *name, struct gaih_addrtuple **pat,
			 char *buffer, size_t buflen, int *errnop,
			 int *herrnop, int32_t *ttlp)
{
	return g2m_gethostbyname4_r(name, pat, buffer, buflen, errnop, herrnop,
				   ttlp);
}

G2M_EXPORT enum nss_status
_nss_dns_gethostbyaddr_r(const void *addr, socklen_t len, int af,
			struct hostent *result, char *buffer, size_t buflen,
			int *errnop, int *herrnop)
{
	struct hostent *found = NULL;
	int herr = 0;
	int rc = gethostbyaddr_r(addr, len, af, result, buffer, buflen,
				 &found, &herr);

	if (rc == 0) {
		if (found == NULL) {
			if (herrnop)
				*herrnop = herr != 0 ? herr : HOST_NOT_FOUND;
			return NSS_STATUS_NOTFOUND;
		}
		if (herrnop)
			*herrnop = herr;
		return NSS_STATUS_SUCCESS;
	}
	return g2m_nss_host_status(rc, errnop, herrnop, herr);
}

G2M_EXPORT enum nss_status
_nss_dns_gethostbyaddr2_r(const void *addr, socklen_t len, int af,
			 struct hostent *result, char *buffer, size_t buflen,
			 int *errnop, int *herrnop, int32_t *ttlp)
{
	enum nss_status status = _nss_dns_gethostbyaddr_r(addr, len, af, result,
							  buffer, buflen,
							  errnop, herrnop);
	if (status == NSS_STATUS_SUCCESS && ttlp)
		*ttlp = 0;
	return status;
}

/* ------------------------------------------------------------------ */
/* services                                                           */
/* ------------------------------------------------------------------ */

G2M_EXPORT enum nss_status
_nss_files_getservbyname_r(const char *name, const char *proto,
			   struct servent *result, char *buffer,
			   size_t buflen, int *errnop)
{
	struct servent *found = NULL;
	int rc = getservbyname_r(name, proto, result, buffer, buflen, &found);

	if (rc == 0 && found == NULL)
		return NSS_STATUS_NOTFOUND;
	return g2m_nss_status(rc, errnop);
}

G2M_EXPORT enum nss_status
_nss_files_getservbyport_r(int port, const char *proto,
			   struct servent *result, char *buffer,
			   size_t buflen, int *errnop)
{
	struct servent *found = NULL;
	int rc = getservbyport_r(port, proto, result, buffer, buflen, &found);

	if (rc == 0 && found == NULL)
		return NSS_STATUS_NOTFOUND;
	return g2m_nss_status(rc, errnop);
}

G2M_EXPORT enum nss_status
_nss_files_getservent_r(struct servent *result, char *buffer, size_t buflen,
			int *errnop)
{
	struct servent *found = NULL;
	int rc = getservent_r(result, buffer, buflen, &found);

	if (rc == 0 && found == NULL)
		return NSS_STATUS_NOTFOUND;
	return g2m_nss_status(rc, errnop);
}

G2M_EXPORT enum nss_status
_nss_files_setservent(int stayopen)
{
	setservent(stayopen);
	return NSS_STATUS_SUCCESS;
}

G2M_EXPORT enum nss_status
_nss_files_endservent(void)
{
	endservent();
	return NSS_STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* protocols                                                          */
/* ------------------------------------------------------------------ */

G2M_EXPORT enum nss_status
_nss_files_getprotobyname_r(const char *name, struct protoent *result,
			    char *buffer, size_t buflen, int *errnop)
{
	struct protoent *found = NULL;
	int rc = getprotobyname_r(name, result, buffer, buflen, &found);

	if (rc == 0 && found == NULL)
		return NSS_STATUS_NOTFOUND;
	return g2m_nss_status(rc, errnop);
}

G2M_EXPORT enum nss_status
_nss_files_getprotobynumber_r(int proto, struct protoent *result,
			      char *buffer, size_t buflen, int *errnop)
{
	struct protoent *found = NULL;
	int rc = getprotobynumber_r(proto, result, buffer, buflen, &found);

	if (rc == 0 && found == NULL)
		return NSS_STATUS_NOTFOUND;
	return g2m_nss_status(rc, errnop);
}

G2M_EXPORT enum nss_status
_nss_files_getprotoent_r(struct protoent *result, char *buffer,
			 size_t buflen, int *errnop)
{
	struct protoent *found = NULL;
	int rc = getprotoent_r(result, buffer, buflen, &found);

	if (rc == 0 && found == NULL)
		return NSS_STATUS_NOTFOUND;
	return g2m_nss_status(rc, errnop);
}

G2M_EXPORT enum nss_status
_nss_files_setprotoent(int stayopen)
{
	setprotoent(stayopen);
	return NSS_STATUS_SUCCESS;
}

G2M_EXPORT enum nss_status
_nss_files_endprotoent(void)
{
	endprotoent();
	return NSS_STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* networks                                                           */
/* ------------------------------------------------------------------ */

G2M_EXPORT enum nss_status
_nss_files_getnetbyname_r(const char *name, struct netent *result,
			  char *buffer, size_t buflen, int *errnop,
			  int *herrnop)
{
	struct netent *found = NULL;
	int herr = 0;
	int rc = getnetbyname_r(name, result, buffer, buflen, &found, &herr);

	if (rc == 0) {
		if (found == NULL) {
			if (herrnop)
				*herrnop = herr != 0 ? herr : HOST_NOT_FOUND;
			return NSS_STATUS_NOTFOUND;
		}
		if (herrnop)
			*herrnop = herr;
		return NSS_STATUS_SUCCESS;
	}
	return g2m_nss_host_status(rc, errnop, herrnop, herr);
}

G2M_EXPORT enum nss_status
_nss_files_getnetbyaddr_r(uint32_t net, int type, struct netent *result,
			  char *buffer, size_t buflen, int *errnop,
			  int *herrnop)
{
	struct netent *found = NULL;
	int herr = 0;
	int rc = getnetbyaddr_r(net, type, result, buffer, buflen, &found,
				&herr);

	if (rc == 0) {
		if (found == NULL) {
			if (herrnop)
				*herrnop = herr != 0 ? herr : HOST_NOT_FOUND;
			return NSS_STATUS_NOTFOUND;
		}
		if (herrnop)
			*herrnop = herr;
		return NSS_STATUS_SUCCESS;
	}
	return g2m_nss_host_status(rc, errnop, herrnop, herr);
}

G2M_EXPORT enum nss_status
_nss_files_getnetent_r(struct netent *result, char *buffer, size_t buflen,
		       int *errnop, int *herrnop)
{
	struct netent *found = NULL;
	int herr = 0;
	int rc = getnetent_r(result, buffer, buflen, &found, &herr);

	if (rc == 0) {
		if (found == NULL) {
			if (herrnop)
				*herrnop = herr != 0 ? herr : HOST_NOT_FOUND;
			return NSS_STATUS_NOTFOUND;
		}
		if (herrnop)
			*herrnop = herr;
		return NSS_STATUS_SUCCESS;
	}
	return g2m_nss_host_status(rc, errnop, herrnop, herr);
}

G2M_EXPORT enum nss_status
_nss_files_setnetent(int stayopen)
{
	setnetent(stayopen);
	return NSS_STATUS_SUCCESS;
}

G2M_EXPORT enum nss_status
_nss_files_endnetent(void)
{
	endnetent();
	return NSS_STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* Sun RPC                                                            */
/* ------------------------------------------------------------------ */

G2M_EXPORT enum nss_status
_nss_files_getrpcbyname_r(const char *name, struct rpcent *result,
			  char *buffer, size_t buflen, int *errnop)
{
	struct rpcent *found = NULL;
	int rc = getrpcbyname_r(name, result, buffer, buflen, &found);

	if (rc == 0 && found == NULL)
		return NSS_STATUS_NOTFOUND;
	return g2m_nss_status(rc, errnop);
}

G2M_EXPORT enum nss_status
_nss_files_getrpcbynumber_r(int number, struct rpcent *result, char *buffer,
			    size_t buflen, int *errnop)
{
	struct rpcent *found = NULL;
	int rc = getrpcbynumber_r(number, result, buffer, buflen, &found);

	if (rc == 0 && found == NULL)
		return NSS_STATUS_NOTFOUND;
	return g2m_nss_status(rc, errnop);
}

G2M_EXPORT enum nss_status
_nss_files_getrpcent_r(struct rpcent *result, char *buffer, size_t buflen,
		       int *errnop)
{
	struct rpcent *found = NULL;
	int rc = getrpcent_r(result, buffer, buflen, &found);

	if (rc == 0 && found == NULL)
		return NSS_STATUS_NOTFOUND;
	return g2m_nss_status(rc, errnop);
}

G2M_EXPORT enum nss_status
_nss_files_setrpcent(int stayopen)
{
	setrpcent(stayopen);
	return NSS_STATUS_SUCCESS;
}

G2M_EXPORT enum nss_status
_nss_files_endrpcent(void)
{
	endrpcent();
	return NSS_STATUS_SUCCESS;
}
