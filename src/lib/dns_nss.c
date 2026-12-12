/*
 * dns_nss.c - glibc NSS "dns" backend entry points not provided by
 * nss_backend.c.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 *
 * glibc's NSS modules are shared objects exporting names such as
 * _nss_dns_getcanonname_r.  In glibc these are GLIBC_PRIVATE symbols inside
 * libc.so.6; the prototypes are described by nss/nss.h and nss/function.def.
 * musl has no NSS module ABI, so this file reproduces the entry points that
 * can be implemented honestly on top of musl's resolver API.
 *
 * Status contract (glibc):
 *   SUCCESS              -> result filled
 *   NOTFOUND             -> no entry, *errnop = 0
 *   TRYAGAIN             -> buffer too small, *errnop = ERANGE
 *   UNAVAIL              -> resolver failure
 *
 * _nss_dns_getcanonname_r canonicalizes a host name with
 * getaddrinfo(AI_CANONNAME) and copies the canonical name into the caller's
 * buffer.
 *
 * _nss_dns_getnetbyname_r / _nss_dns_getnetbyaddr_r: musl has no DNS
 * network-name resolver, and forwarding to /etc/networks would be the files
 * backend, not the dns backend.  These therefore report NOTFOUND with
 * *errnop = 0, which is the honest answer for a DNS backend that has no
 * network-information record type.  They never write to RESULT or BUFFER.
 */

#include "g2m.h"

#include <errno.h>
#include <netdb.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

#ifndef NETDB_INTERNAL
#define NETDB_INTERNAL -1
#endif

/* <nss.h> (values are part of the glibc ABI). */
enum nss_status {
	NSS_STATUS_TRYAGAIN = -2,
	NSS_STATUS_UNAVAIL,
	NSS_STATUS_NOTFOUND,
	NSS_STATUS_SUCCESS,
	NSS_STATUS_RETURN
};

/*
 * struct netent is ABI-compatible between glibc and musl on both
 * targets: two pointers followed by int and uint32_t.  It is 24 bytes
 * on x86-64 LP64 and 16 bytes on i386 ILP32 (bits/netdb.h).
 */
#if G2M_WORDSIZE == 64
_Static_assert(sizeof(struct netent) == 24, "glibc x86-64 netent layout");
_Static_assert(offsetof(struct netent, n_name) == 0, "netent name offset");
_Static_assert(offsetof(struct netent, n_aliases) == 8, "netent aliases offset");
_Static_assert(offsetof(struct netent, n_addrtype) == 16,
	       "netent addrtype offset");
_Static_assert(offsetof(struct netent, n_net) == 20, "netent net offset");
#else
_Static_assert(sizeof(struct netent) == 16, "glibc i386 netent layout");
_Static_assert(offsetof(struct netent, n_name) == 0, "netent name offset");
_Static_assert(offsetof(struct netent, n_aliases) == 4, "netent aliases offset");
_Static_assert(offsetof(struct netent, n_addrtype) == 8,
	       "netent addrtype offset");
_Static_assert(offsetof(struct netent, n_net) == 12, "netent net offset");
#endif
_Static_assert(NSS_STATUS_TRYAGAIN == -2 && NSS_STATUS_UNAVAIL == -1
		       && NSS_STATUS_NOTFOUND == 0 && NSS_STATUS_SUCCESS == 1
		       && NSS_STATUS_RETURN == 2,
	       "glibc nss_status values");

static enum nss_status
g2m_dns_gai_status(int rc, int *errnop, int *h_errnop)
{
	switch (rc) {
	case 0:
		return NSS_STATUS_SUCCESS;
	case EAI_AGAIN:
		if (errnop)
			*errnop = EAGAIN;
		if (h_errnop)
			*h_errnop = TRY_AGAIN;
		return NSS_STATUS_TRYAGAIN;
	case EAI_MEMORY:
		if (errnop)
			*errnop = ENOMEM;
		if (h_errnop)
			*h_errnop = NETDB_INTERNAL;
		return NSS_STATUS_UNAVAIL;
	case EAI_SYSTEM:
		if (errnop)
			*errnop = errno;
		if (h_errnop)
			*h_errnop = NETDB_INTERNAL;
		return NSS_STATUS_UNAVAIL;
	case EAI_NONAME:
	case EAI_NODATA:
		if (errnop)
			*errnop = 0;
		if (h_errnop)
			*h_errnop = HOST_NOT_FOUND;
		return NSS_STATUS_NOTFOUND;
	default:
		if (errnop)
			*errnop = 0;
		if (h_errnop)
			*h_errnop = NO_RECOVERY;
		return NSS_STATUS_NOTFOUND;
	}
}

G2M_EXPORT enum nss_status
_nss_dns_getcanonname_r(const char *name, char *buffer, size_t buflen,
			char **result, int *errnop, int *h_errnop)
{
	struct addrinfo hints, *res = NULL;
	const char *canon;
	size_t len;
	int rc;

	if (errnop)
		*errnop = 0;
	if (h_errnop)
		*h_errnop = 0;

	if (name == NULL || buffer == NULL || result == NULL) {
		if (errnop)
			*errnop = EINVAL;
		if (h_errnop)
			*h_errnop = NETDB_INTERNAL;
		return NSS_STATUS_UNAVAIL;
	}
	*result = NULL;

	memset(&hints, 0, sizeof hints);
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_flags = AI_CANONNAME;
	rc = getaddrinfo(name, NULL, &hints, &res);
	if (rc != 0)
		return g2m_dns_gai_status(rc, errnop, h_errnop);
	if (res == NULL) {
		if (h_errnop)
			*h_errnop = HOST_NOT_FOUND;
		return NSS_STATUS_NOTFOUND;
	}

	canon = (res->ai_canonname != NULL && res->ai_canonname[0] != '\0')
			? res->ai_canonname
			: name;
	len = strlen(canon) + 1;
	if (len > buflen) {
		freeaddrinfo(res);
		if (errnop)
			*errnop = ERANGE;
		if (h_errnop)
			*h_errnop = NETDB_INTERNAL;
		return NSS_STATUS_TRYAGAIN;
	}

	memcpy(buffer, canon, len);
	*result = buffer;
	freeaddrinfo(res);
	return NSS_STATUS_SUCCESS;
}

G2M_EXPORT enum nss_status
_nss_dns_getnetbyname_r(const char *name, struct netent *result, char *buffer,
			size_t buflen, int *errnop)
{
	(void)name;
	(void)result;
	(void)buffer;
	(void)buflen;
	if (errnop)
		*errnop = 0;
	return NSS_STATUS_NOTFOUND;
}

G2M_EXPORT enum nss_status
_nss_dns_getnetbyaddr_r(uint32_t net, int type, struct netent *result,
			char *buffer, size_t buflen, int *errnop)
{
	(void)net;
	(void)type;
	(void)result;
	(void)buffer;
	(void)buflen;
	if (errnop)
		*errnop = 0;
	return NSS_STATUS_NOTFOUND;
}
