/*
 * Resolver compatibility.
 *
 * musl already implements the classic resolver (res_query, res_search,
 * res_send, res_init, ...).  glibc additionally exports reentrant and
 * underscore-prefixed entry points.  Packet construction (res_nmkquery)
 * honors the caller's (glibc-layout) resolver state; the I/O entry
 * points delegate to musl's global resolver and ignore it.
 */
#include "g2m.h"

#include <arpa/nameser.h>
#include <ctype.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <resolv.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* glibc extension: request the AD bit in queries and keep it in
   responses.  musl's <resolv.h> does not define it.  */
#ifndef RES_TRUSTAD
#define RES_TRUSTAD 0x04000000
#endif

/* Defined below, with the other DNS name helpers.  */
static int g2m_ns_name_compress(const char *src, unsigned char *dst,
			       size_t dstsiz,
			       const unsigned char **dnptrs,
			       const unsigned char **lastdnptr);
G2M_EXPORT unsigned int res_randomid(void);

G2M_EXPORT int __res_init(void)
{
	return res_init();
}

G2M_EXPORT int res_ninit(res_state state)
{
	int ret = res_init();

	if (state) {
		memset(state, 0, sizeof(*state));
		/* Defaults glibc installs before applying the system
		   configuration.  No name servers or search list are
		   copied into the caller's state: the shim does not
		   pretend to have loaded the system DNS state, and
		   resolver I/O continues to use musl's global state.  */
		state->retrans = RES_TIMEOUT;
		state->retry = RES_DFLRETRY;
		state->options = RES_RECURSE | RES_DEFNAMES | RES_DNSRCH;
		state->id = (unsigned short)res_randomid();
		state->ndots = 1;
	}
	return ret;
}

G2M_EXPORT int res_nquery(res_state state, const char *name, int class, int type,
			  unsigned char *answer, int anslen)
{
	(void)state;
	return res_query(name, class, type, answer, anslen);
}

G2M_EXPORT int res_nsearch(res_state state, const char *name, int class, int type,
			   unsigned char *answer, int anslen)
{
	(void)state;
	return res_search(name, class, type, answer, anslen);
}

G2M_EXPORT int res_nquerydomain(res_state state, const char *name, const char *domain,
				int class, int type, unsigned char *answer, int anslen)
{
	(void)state;
	return res_querydomain(name, domain, class, type, answer, anslen);
}

G2M_EXPORT int res_nsend(res_state state, const unsigned char *msg, int msglen,
			 unsigned char *answer, int anslen)
{
	(void)state;
	return res_send((const void *)msg, msglen, answer, anslen);
}

G2M_EXPORT int res_nmkquery(res_state state, int op, const char *dname, int class,
			    int type, const unsigned char *data, int datalen,
			    const unsigned char *newrr, unsigned char *buf, int buflen)
{
	const unsigned char *dnptrs[20], **dpp, **lastdnptr;
	unsigned char *cp, *end;
	char completion[NS_MAXDNAME];
	unsigned short id, flags, arcount = 0;
	int room, n, rd, ad;

	(void)datalen;
	(void)newrr;

	if (state == NULL || dname == NULL || buf == NULL)
		return -1;
	if (class < 0 || class > 65535 || type < 0 || type > 65535)
		return -1;
	if (op != QUERY && op != NS_NOTIFY_OP)
		return -1;

	/* Reserve the header, the question's fixed fields and, for a
	   NOTIFY with a completion name, the additional record's fixed
	   fields.  The name encoder checks the space left for names.  */
	if (buflen < HFIXEDSZ + QFIXEDSZ)
		return -1;
	room = buflen - HFIXEDSZ - QFIXEDSZ;
	if (op == NS_NOTIFY_OP && data != NULL) {
		const unsigned char *nul = memchr(data, '\0', sizeof completion);

		if (nul == NULL)
			return -1;
		memcpy(completion, data, (size_t)(nul - data) + 1);
		room -= RRFIXEDSZ;
	}
	if (room < 0)
		return -1;

	rd = (state->options & RES_RECURSE) != 0;
	ad = (state->options & RES_TRUSTAD) != 0;

	cp = buf + HFIXEDSZ;
	dpp = dnptrs;
	*dpp++ = buf;
	*dpp++ = NULL;
	lastdnptr = dnptrs + sizeof dnptrs / sizeof dnptrs[0];

	n = g2m_ns_name_compress(dname, cp, (size_t)room, dnptrs, lastdnptr);
	if (n < 0)
		return -1;
	cp += n;
	room -= n;
	NS_PUT16(type, cp);
	NS_PUT16(class, cp);

	if (op == NS_NOTIFY_OP && data != NULL) {
		n = g2m_ns_name_compress(completion, cp, (size_t)room,
					dnptrs, lastdnptr);
		if (n < 0)
			return -1;
		cp += n;
		NS_PUT16(T_NULL, cp);
		NS_PUT16(class, cp);
		NS_PUT32(0, cp);
		NS_PUT16(0, cp);
		arcount = 1;
	}
	end = cp;

	/* Serialize the header as wire bytes: BUF has no alignment or
	   struct-layout requirement.  */
	id = (unsigned short)res_randomid();
	flags = (unsigned short)((op << 11) | (rd << 8) | (ad << 5));
	cp = buf;
	NS_PUT16(id, cp);
	NS_PUT16(flags, cp);
	NS_PUT16(1, cp);	/* qdcount */
	NS_PUT16(0, cp);	/* ancount */
	NS_PUT16(0, cp);	/* nscount */
	NS_PUT16(arcount, cp);

	/* As glibc does, remember the ID of the generated packet in the
	   caller's state.  */
	memcpy(&state->id, buf, 2);
	return (int)(end - buf);
}

G2M_EXPORT void res_nclose(res_state state)
{
	if (state) memset(state, 0, sizeof(*state));
}

G2M_EXPORT void res_ndestroy(res_state state)
{
	res_nclose(state);
}

/* glibc's headers redirect some names to double-underscore aliases. */
G2M_EXPORT int __res_ninit(res_state state) { return res_ninit(state); }
G2M_EXPORT void __res_nclose(res_state state) { res_nclose(state); }
G2M_EXPORT int __res_nquery(res_state state, const char *name, int class, int type,
			    unsigned char *answer, int anslen)
{ return res_nquery(state, name, class, type, answer, anslen); }
G2M_EXPORT int __res_nsearch(res_state state, const char *name, int class, int type,
			     unsigned char *answer, int anslen)
{ return res_nsearch(state, name, class, type, answer, anslen); }
G2M_EXPORT int __res_nsend(res_state state, const unsigned char *msg, int msglen,
			   unsigned char *answer, int anslen)
{ return res_nsend(state, msg, msglen, answer, anslen); }

G2M_EXPORT unsigned int res_randomid(void)
{
	unsigned int id;

	/* DNS transaction IDs must not be predictable or repeat within a
	   second; glibc seeds them from the random device. */
	if (getentropy(&id, sizeof id) == 0)
		return id & 0xffff;
	return (unsigned int)(time(NULL) ^ (unsigned long)getpid()) & 0xffff;
}

/* glibc's <resolv.h> redirects res_randomid to this name. */
G2M_EXPORT unsigned int __res_randomid(void)
{
	return res_randomid();
}

/*
 * DNS name encoding helpers.
 *
 * Adapted from glibc resolv/ns_name.c and the per-function files
 * (ns_name_ntop.c, ns_name_pton.c, ns_name_unpack.c, ns_name_pack.c,
 * ns_name_compress.c, ns_name_skip.c), which carry the ISC licence:
 *
 * Copyright (c) 2004 by Internet Systems Consortium, Inc. ("ISC")
 * Copyright (c) 1996,1999 by Internet Software Consortium.
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND ISC DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS.  IN NO EVENT SHALL ISC BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT
 * OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/* Thinking in noninternationalized US-ASCII (per the DNS spec), is
   this character special ("in need of quoting")?  */
static int
g2m_special(int ch)
{
	switch (ch) {
	case '"':
	case '.':
	case ';':
	case '\\':
	case '(':
	case ')':
	case '@':
	case '$':
		return 1;
	default:
		return 0;
	}
}

/* Visible and not a space when printed?  */
static int
g2m_printable(int ch)
{
	return ch > 0x20 && ch < 0x7f;
}

static int
g2m_ns_name_ntop(const unsigned char *src, char *dst, size_t dstsiz)
{
	const unsigned char *cp = src;
	char *dn = dst, *eom = dst + dstsiz;
	unsigned char c;
	int l;

	while ((l = *cp++) != 0) {
		if (l >= 64) {
			/* Some kind of compression pointer.  */
			errno = EMSGSIZE;
			return -1;
		}
		if (dn != dst) {
			if (dn >= eom) {
				errno = EMSGSIZE;
				return -1;
			}
			*dn++ = '.';
		}
		for (; l > 0; l--) {
			c = *cp++;
			if (g2m_special(c)) {
				if (eom - dn < 2) {
					errno = EMSGSIZE;
					return -1;
				}
				*dn++ = '\\';
				*dn++ = (char)c;
			} else if (!g2m_printable(c)) {
				if (eom - dn < 4) {
					errno = EMSGSIZE;
					return -1;
				}
				*dn++ = '\\';
				*dn++ = (char)('0' + (c / 100));
				*dn++ = (char)('0' + ((c % 100) / 10));
				*dn++ = (char)('0' + (c % 10));
			} else {
				if (eom - dn < 2) {
					errno = EMSGSIZE;
					return -1;
				}
				*dn++ = (char)c;
			}
		}
	}
	if (dn == dst) {
		if (dn >= eom) {
			errno = EMSGSIZE;
			return -1;
		}
		*dn++ = '.';
	}
	if (dn >= eom) {
		errno = EMSGSIZE;
		return -1;
	}
	*dn++ = '\0';
	return (int)(dn - dst);
}

static int
g2m_ns_name_pton(const char *src, unsigned char *dst, size_t dstsiz)
{
	unsigned char *label, *bp, *eom;
	int c, n, escaped;

	escaped = 0;
	bp = dst;
	eom = dst + dstsiz;
	label = bp++;

	while ((c = *src++) != 0) {
		if (escaped) {
			if ('0' <= c && c <= '9') {
				n = (c - '0') * 100;
				if ((c = *src++) == 0 || c < '0' || c > '9') {
					errno = EMSGSIZE;
					return -1;
				}
				n += (c - '0') * 10;
				if ((c = *src++) == 0 || c < '0' || c > '9') {
					errno = EMSGSIZE;
					return -1;
				}
				n += c - '0';
				if (n > 255) {
					errno = EMSGSIZE;
					return -1;
				}
				c = n;
			}
			escaped = 0;
		} else if (c == '\\') {
			escaped = 1;
			continue;
		} else if (c == '.') {
			c = (int)(bp - label - 1);
			if ((c & NS_CMPRSFLGS) != 0) {	/* Label too big.  */
				errno = EMSGSIZE;
				return -1;
			}
			if (label >= eom) {
				errno = EMSGSIZE;
				return -1;
			}
			*label = (unsigned char)c;
			/* Fully qualified?  */
			if (*src == '\0') {
				if (c != 0) {
					if (bp >= eom) {
						errno = EMSGSIZE;
						return -1;
					}
					*bp++ = '\0';
				}
				if ((bp - dst) > MAXCDNAME) {
					errno = EMSGSIZE;
					return -1;
				}
				return 1;
			}
			if (c == 0 || *src == '.') {
				errno = EMSGSIZE;
				return -1;
			}
			label = bp++;
			continue;
		}
		if (bp >= eom) {
			errno = EMSGSIZE;
			return -1;
		}
		*bp++ = (unsigned char)c;
	}
	if (escaped) {			/* Trailing backslash.  */
		errno = EMSGSIZE;
		return -1;
	}
	c = (int)(bp - label - 1);
	if ((c & NS_CMPRSFLGS) != 0) {	/* Label too big.  */
		errno = EMSGSIZE;
		return -1;
	}
	if (label >= eom) {
		errno = EMSGSIZE;
		return -1;
	}
	*label = (unsigned char)c;
	if (c != 0) {
		if (bp >= eom) {
			errno = EMSGSIZE;
			return -1;
		}
		*bp++ = 0;
	}
	if ((bp - dst) > MAXCDNAME) {	/* src too big.  */
		errno = EMSGSIZE;
		return -1;
	}
	return 0;
}

static int
g2m_ns_name_unpack(const unsigned char *msg, const unsigned char *eom,
		   const unsigned char *src, unsigned char *dst,
		   size_t dstsiz)
{
	const unsigned char *srcp, *dstlim;
	unsigned char *dstp;
	int n, len, checked;

	len = -1;
	checked = 0;
	dstp = dst;
	srcp = src;
	if (dstsiz == 0) {
		/* The root label still writes its terminating NUL.  */
		errno = EMSGSIZE;
		return -1;
	}
	dstlim = dst + dstsiz;
	if (srcp < msg || srcp >= eom) {
		errno = EMSGSIZE;
		return -1;
	}
	/* Fetch next label in domain name.  */
	while ((n = *srcp++) != 0) {
		/* Check for indirection.  */
		switch (n & NS_CMPRSFLGS) {
		case 0:
			/* Limit checks.  */
			if (n >= 64) {
				errno = EMSGSIZE;
				return -1;
			}
			/* NB: n + 1 and >= to cover the *dstp = '\0'
			   assignment below.  */
			if (n + 1 >= dstlim - dstp || n >= eom - srcp) {
				errno = EMSGSIZE;
				return -1;
			}
			checked += n + 1;
			*dstp++ = (unsigned char)n;
			memcpy(dstp, srcp, (size_t)n);
			dstp += n;
			srcp += n;
			break;

		case NS_CMPRSFLGS:
			if (srcp >= eom) {
				errno = EMSGSIZE;
				return -1;
			}
			if (len < 0)
				len = (int)(srcp - src + 1);
			{
				int target = ((n & 0x3f) << 8) | *srcp;

				if (target >= eom - msg) {
					/* Out of range.  */
					errno = EMSGSIZE;
					return -1;
				}
				srcp = msg + target;
			}
			checked += 2;
			/* Check for loops in the compressed name; if we've
			   looked at the whole message, there must be a loop.  */
			if (checked >= eom - msg) {
				errno = EMSGSIZE;
				return -1;
			}
			break;

		default:
			errno = EMSGSIZE;
			return -1;
		}
	}
	*dstp = '\0';
	if (len < 0)
		len = (int)(srcp - src);
	return len;
}

/* Thinking in noninternationalized USASCII (per the DNS spec), convert
   this character to lower case if it's upper case.  */
static int
g2m_mklower(int ch)
{
	if (ch >= 'A' && ch <= 'Z')
		return ch - 'A' + 'a';
	return ch;
}

/* Search for the counted-label name in an array of compressed names.
   Returns the offset from MSG if found, or -1.  DNPTRS is the pointer
   to the first name on the list, not the pointer to the start of the
   message.  */
static int
g2m_dn_find(const unsigned char *domain, const unsigned char *msg,
	    const unsigned char **dnptrs, const unsigned char **lastdnptr)
{
	const unsigned char *dn, *cp, *sp;
	const unsigned char **cpp;
	unsigned int n;

	for (cpp = dnptrs; cpp < lastdnptr; cpp++) {
		sp = *cpp;
		/* Terminate search on: root label, compression pointer,
		   unusable offset.  */
		while (*sp != 0 && (*sp & NS_CMPRSFLGS) == 0 &&
		       (sp - msg) < 0x4000) {
			dn = domain;
			cp = sp;
			while ((n = *cp++) != 0) {
				/* Check for indirection.  */
				switch (n & NS_CMPRSFLGS) {
				case 0:	/* Normal case, n == len.  */
					if (n != *dn++)
						goto next;

					for (; n > 0; n--)
						if (g2m_mklower(*dn++) !=
						    g2m_mklower(*cp++))
							goto next;
					/* Is next root for both?  */
					if (*dn == '\0' && *cp == '\0')
						return (int)(sp - msg);
					if (*dn)
						continue;
					goto next;
				case NS_CMPRSFLGS:	/* Indirection.  */
					cp = msg + (((n & 0x3f) << 8) | *cp);
					break;

				default:	/* Illegal type.  */
					errno = EMSGSIZE;
					return -1;
				}
			}
		next:;
			sp += *sp + 1;
		}
	}
	errno = ENOENT;
	return -1;
}

static int
g2m_ns_name_pack(const unsigned char *src, unsigned char *dst, int dstsiz,
		 const unsigned char **dnptrs,
		 const unsigned char **lastdnptr)
{
	unsigned char *dstp;
	const unsigned char **cpp, **lpp, *eob, *msg;
	const unsigned char *srcp;
	int n, l, first = 1;

	srcp = src;
	dstp = dst;
	eob = dstp + dstsiz;
	lpp = cpp = NULL;
	if (dnptrs != NULL) {
		if ((msg = *dnptrs++) != NULL) {
			for (cpp = dnptrs; *cpp != NULL; cpp++)
				;
			lpp = cpp;	/* End of list to search.  */
		}
	} else
		msg = NULL;

	/* Make sure the domain we are about to add is legal.  */
	l = 0;
	do {
		n = *srcp;
		if (n >= 64) {
			errno = EMSGSIZE;
			return -1;
		}
		l += n + 1;
		if (l > MAXCDNAME) {
			errno = EMSGSIZE;
			return -1;
		}
		srcp += n + 1;
	} while (n != 0);

	/* From here on we need to reset the compression pointer array on
	   error.  */
	srcp = src;
	do {
		/* Look to see if we can use pointers.  */
		n = *srcp;
		if (n != 0 && msg != NULL) {
			l = g2m_dn_find(srcp, msg, dnptrs, lpp);
			if (l >= 0) {
				if (eob - dstp <= 1)
					goto cleanup;
				*dstp++ = (unsigned char)((l >> 8) | NS_CMPRSFLGS);
				*dstp++ = (unsigned char)(l % 256);
				return (int)(dstp - dst);
			}
			/* Not found, save it.  */
			if (lastdnptr != NULL && cpp < lastdnptr - 1 &&
			    (dstp - msg) < 0x4000 && first) {
				*cpp++ = dstp;
				*cpp = NULL;
				first = 0;
			}
		}
		/* Copy label to buffer.  */
		if (n >= 64)
			/* Should not happen.  */
			goto cleanup;
		if (n + 1 > eob - dstp)
			goto cleanup;
		memcpy(dstp, srcp, (size_t)(n + 1));
		srcp += n + 1;
		dstp += n + 1;
	} while (n != 0);

	if (dstp > eob) {
cleanup:
		if (msg != NULL)
			*lpp = NULL;
		errno = EMSGSIZE;
		return -1;
	}
	return (int)(dstp - dst);
}

static int
g2m_ns_name_compress(const char *src, unsigned char *dst, size_t dstsiz,
		     const unsigned char **dnptrs,
		     const unsigned char **lastdnptr)
{
	unsigned char tmp[NS_MAXCDNAME];

	if (g2m_ns_name_pton(src, tmp, sizeof tmp) < 0)
		return -1;
	return g2m_ns_name_pack(tmp, dst, (int)dstsiz, dnptrs, lastdnptr);
}

static int
g2m_ns_name_skip(const unsigned char **ptrptr, const unsigned char *eom)
{
	const unsigned char *cp;
	unsigned int n;

	cp = *ptrptr;
	while (cp < eom) {
		n = *cp++;
		if (n == 0) {
			/* End of domain name without indirection.  */
			*ptrptr = cp;
			return 0;
		}

		/* Check for indirection.  */
		switch (n & NS_CMPRSFLGS) {
		case 0:		/* Normal case, n == len.  */
			if ((size_t)(eom - cp) < n)
				goto malformed;
			cp += n;
			break;
		case NS_CMPRSFLGS:	/* Indirection.  */
			if (cp == eom)
				/* No room for second indirection byte.  */
				goto malformed;
			*ptrptr = cp + 1;
			return 0;
		default:	/* Illegal type.  */
			goto malformed;
		}
	}

malformed:
	errno = EMSGSIZE;
	return -1;
}

static int
g2m_ns_name_uncompress(const unsigned char *msg, const unsigned char *eom,
		       const unsigned char *src, char *dst, size_t dstsiz)
{
	unsigned char tmp[NS_MAXCDNAME];
	int n = g2m_ns_name_unpack(msg, eom, src, tmp, sizeof tmp);

	if (n < 0)
		return -1;
	if (g2m_ns_name_ntop(tmp, dst, dstsiz) < 0)
		return -1;
	return n;
}

G2M_EXPORT int ns_name_ntop(const unsigned char *src, char *dst, size_t dstsiz)
{
	return g2m_ns_name_ntop(src, dst, dstsiz);
}

G2M_EXPORT int __ns_name_ntop(const unsigned char *src, char *dst,
			     size_t dstsiz)
{
	return g2m_ns_name_ntop(src, dst, dstsiz);
}

G2M_EXPORT int ns_name_pton(const char *src, unsigned char *dst, size_t dstsiz)
{
	return g2m_ns_name_pton(src, dst, dstsiz);
}

G2M_EXPORT int __ns_name_pton(const char *src, unsigned char *dst,
			     size_t dstsiz)
{
	return g2m_ns_name_pton(src, dst, dstsiz);
}

G2M_EXPORT int ns_name_unpack(const unsigned char *msg,
			     const unsigned char *eom,
			     const unsigned char *src, unsigned char *dst,
			     size_t dstsiz)
{
	return g2m_ns_name_unpack(msg, eom, src, dst, dstsiz);
}

G2M_EXPORT int __ns_name_unpack(const unsigned char *msg,
			       const unsigned char *eom,
			       const unsigned char *src, unsigned char *dst,
			       size_t dstsiz)
{
	return g2m_ns_name_unpack(msg, eom, src, dst, dstsiz);
}

G2M_EXPORT int ns_name_pack(const unsigned char *src, unsigned char *dst,
			   int dstsiz, const unsigned char **dnptrs,
			   const unsigned char **lastdnptr)
{
	return g2m_ns_name_pack(src, dst, dstsiz, dnptrs, lastdnptr);
}

G2M_EXPORT int __ns_name_pack(const unsigned char *src, unsigned char *dst,
			     int dstsiz, const unsigned char **dnptrs,
			     const unsigned char **lastdnptr)
{
	return g2m_ns_name_pack(src, dst, dstsiz, dnptrs, lastdnptr);
}

G2M_EXPORT int ns_name_compress(const char *src, unsigned char *dst,
			       size_t dstsiz, const unsigned char **dnptrs,
			       const unsigned char **lastdnptr)
{
	return g2m_ns_name_compress(src, dst, dstsiz, dnptrs, lastdnptr);
}

G2M_EXPORT int __ns_name_compress(const char *src, unsigned char *dst,
				 size_t dstsiz,
				 const unsigned char **dnptrs,
				 const unsigned char **lastdnptr)
{
	return g2m_ns_name_compress(src, dst, dstsiz, dnptrs, lastdnptr);
}

G2M_EXPORT int ns_name_skip(const unsigned char **ptrptr,
			   const unsigned char *eom)
{
	return g2m_ns_name_skip(ptrptr, eom);
}

G2M_EXPORT int __ns_name_skip(const unsigned char **ptrptr,
			     const unsigned char *eom)
{
	return g2m_ns_name_skip(ptrptr, eom);
}

/* Public ns_name_uncompress already exists in musl; only the internal
   alias is provided here.  */
G2M_EXPORT int __ns_name_uncompress(const unsigned char *msg,
				   const unsigned char *eom,
				   const unsigned char *src, char *dst,
				   size_t dstsiz)
{
	return g2m_ns_name_uncompress(msg, eom, src, dst, dstsiz);
}

/*
 * Domain name syntax checking.
 *
 * Adapted from glibc resolv/res-name-checking.c (LGPL-2.1-or-later),
 * itself based on BSD/ISC code.
 */

/* Return true if the string consists of printable ASCII characters
   only.  */
static int
g2m_printable_string(const char *dn)
{
	for (;;) {
		char ch = *dn++;

		if (ch == '\0')
			return 1;
		if (ch <= ' ' || ch > '~')
			return 0;
	}
}

/* Return true if DN points to a name consisting only of [0-9a-zA-Z_-]
   characters.  DN must be in DNS wire format, without compression.  */
static int
g2m_binary_hnok(const unsigned char *dn)
{
	for (;;) {
		size_t label_length = *dn;
		const unsigned char *label_end;

		if (label_length == 0)
			break;
		++dn;
		label_end = dn + label_length;
		do {
			unsigned char ch = *dn;

			if (!(('0' <= ch && ch <= '9') ||
			      ('A' <= ch && ch <= 'Z') ||
			      ('a' <= ch && ch <= 'z') ||
			      ch == '-' || ch == '_'))
				return 0;
			++dn;
		} while (dn < label_end);
	}
	return 1;
}

/* Return true if the binary domain name has a first label which starts
   with '-'.  */
static int
g2m_binary_leading_dash(const unsigned char *dn)
{
	return dn[0] > 0 && dn[1] == '-';
}

static int
g2m_res_hnok(const char *dn)
{
	unsigned char buf[NS_MAXCDNAME];

	return g2m_printable_string(dn)
		&& g2m_ns_name_pton(dn, buf, sizeof buf) >= 0
		&& !g2m_binary_leading_dash(buf) && g2m_binary_hnok(buf);
}

/* Hostname-like (A, MX, WKS) owners can have "*" as their first label
   but must otherwise be as a host name.  */
static int
g2m_res_ownok(const char *dn)
{
	unsigned char buf[NS_MAXCDNAME];

	if (!g2m_printable_string(dn)
	    || g2m_ns_name_pton(dn, buf, sizeof buf) < 0
	    || g2m_binary_leading_dash(buf))
		return 0;
	if (buf[0] == 1 && buf[1] == '*')
		/* Skip over the leading "*." part.  */
		return g2m_binary_hnok(buf + 2);
	return g2m_binary_hnok(buf);
}

/* SOA RNAMEs and RP RNAMEs can have any byte in their first label, but
   the rest of the name has to look like a host name.  */
static int
g2m_res_mailok(const char *dn)
{
	unsigned char buf[NS_MAXCDNAME];
	unsigned char label_length, *tail;

	if (!g2m_printable_string(dn)
	    || g2m_ns_name_pton(dn, buf, sizeof buf) < 0)
		return 0;
	label_length = buf[0];
	/* "." is a valid missing representation.  */
	if (label_length == 0)
		return 1;
	/* Skip over the first label.  */
	tail = buf + 1 + label_length;
	if (*tail == 0)
		/* More than one label is required (except for ".").  */
		return 0;
	return g2m_binary_hnok(tail);
}

/* Return 1 if DN is a syntactically valid domain name.  Empty names are
   accepted.  */
static int
g2m_res_dnok(const char *dn)
{
	unsigned char buf[NS_MAXCDNAME];

	return g2m_printable_string(dn)
		&& g2m_ns_name_pton(dn, buf, sizeof buf) >= 0;
}

G2M_EXPORT int res_hnok(const char *dn) { return g2m_res_hnok(dn); }
G2M_EXPORT int __res_hnok(const char *dn) { return g2m_res_hnok(dn); }
G2M_EXPORT int __libc_res_hnok(const char *dn) { return g2m_res_hnok(dn); }
G2M_EXPORT int res_ownok(const char *dn) { return g2m_res_ownok(dn); }
G2M_EXPORT int __res_ownok(const char *dn) { return g2m_res_ownok(dn); }
G2M_EXPORT int res_mailok(const char *dn) { return g2m_res_mailok(dn); }
G2M_EXPORT int __res_mailok(const char *dn) { return g2m_res_mailok(dn); }
G2M_EXPORT int res_dnok(const char *dn) { return g2m_res_dnok(dn); }
G2M_EXPORT int __res_dnok(const char *dn) { return g2m_res_dnok(dn); }
G2M_EXPORT int __libc_res_dnok(const char *dn) { return g2m_res_dnok(dn); }

/*
 * Resolver state helpers.
 */

/* Name server address at the specified index in a res_state.  */
G2M_EXPORT struct sockaddr *
__res_get_nsaddr(struct __res_state *statp, unsigned int n)
{
	if (statp == NULL || n >= MAXNS)
		return NULL;

	if (statp->nsaddr_list[n].sin_family == 0
	    && statp->_u._ext.nsaddrs[n] != NULL)
		/* nsaddrs[n] holds an address that is larger than
		   struct sockaddr, and user code did not update
		   nsaddr_list[n].  */
		return (struct sockaddr *)statp->_u._ext.nsaddrs[n];
	else
		/* User code updated nsaddr_list[n], or it has the same
		   content as nsaddrs[n].  */
		return (struct sockaddr *)(void *)&statp->nsaddr_list[n];
}

/* Close all open sockets.  If FREE_ADDR is true, deallocate any
   separately allocated name server addresses.

   Unlike glibc, the state has not necessarily been initialized by
   glibc's res_init (musl's is a static zero-initialized object), so a
   zero socket descriptor without any VC/connection flag is treated as
   "not open" rather than closing descriptor 0.  */
G2M_EXPORT void
__res_iclose(struct __res_state *statp, int free_addr)
{
	int ns;

	if (statp == NULL)
		return;

	if (statp->_vcsock >= 0
	    && !(statp->_vcsock == 0 && statp->_flags == 0)) {
		close(statp->_vcsock);
		statp->_vcsock = -1;
		statp->_flags &= ~(RES_F_VC | RES_F_CONN);
	}
	for (ns = 0; ns < statp->nscount && ns < MAXNS; ns++) {
		if (statp->_u._ext.nsaddrs[ns] == NULL)
			continue;
		if (statp->_u._ext.nssocks[ns] > 0) {
			close(statp->_u._ext.nssocks[ns]);
			statp->_u._ext.nssocks[ns] = -1;
		}
		if (free_addr) {
			free(statp->_u._ext.nsaddrs[ns]);
			statp->_u._ext.nsaddrs[ns] = NULL;
		}
	}
}

/*
 * Temporary resolver contexts.
 *
 * glibc's resolv_context objects carry their own resolver
 * configuration and reference counts.  musl only has one process-wide
 * resolver state, so the wrapper here just points at the caller's
 * state (or the global one).  The first fields match glibc's private
 * struct resolv_context layout so that DSOs which inspect resp/conf
 * keep working; put() only releases the TLS slot.
 */
struct resolv_context {
	struct __res_state *resp;
	void *conf;
	size_t __refcount;
	int __from_res;
	struct resolv_context *__next;
};

#define G2M_CONTEXT_MAX 64
static __thread struct resolv_context g2m_contexts[G2M_CONTEXT_MAX];
static __thread unsigned int g2m_context_count;

static struct resolv_context *
g2m_context_alloc(struct __res_state *resp, int from_res)
{
	struct resolv_context *ctx;
	unsigned int slot;

	if (resp == NULL)
		resp = __res_state();
	slot = g2m_context_count;
	if (slot >= G2M_CONTEXT_MAX)
		return NULL;
	g2m_context_count = slot + 1;
	ctx = &g2m_contexts[slot];
	memset(ctx, 0, sizeof *ctx);
	ctx->resp = resp;
	ctx->__refcount = 1;
	ctx->__from_res = from_res;
	return ctx;
}

G2M_EXPORT struct resolv_context *__resolv_context_get(void)
{
	return g2m_context_alloc(__res_state(), 1);
}

G2M_EXPORT struct resolv_context *__resolv_context_get_preinit(void)
{
	/* musl's res_init is a no-op; the state is already usable.  */
	return g2m_context_alloc(__res_state(), 1);
}

G2M_EXPORT struct resolv_context *
__resolv_context_get_override(struct __res_state *resp)
{
	return g2m_context_alloc(resp, 0);
}

G2M_EXPORT void __resolv_context_put(struct resolv_context *ctx)
{
	if (ctx == NULL)
		return;
	if (g2m_context_count > 0
	    && ctx == &g2m_contexts[g2m_context_count - 1])
		g2m_context_count--;
}

/*
 * Context-based resolver entry points.  The extra glibc-internal
 * output parameters (answerp, answerp2, ...) belong to glibc's
 * multi-query implementation and are ignored; musl's public functions
 * return the answer in the caller's buffer.
 */

static int g2m_ns_samename(const char *a, const char *b);

G2M_EXPORT const char *
__res_context_hostalias(struct resolv_context *ctx, const char *name,
			char *dst, size_t siz)
{
	struct __res_state *statp;
	const char *file;
	char buf[BUFSIZ];
	FILE *fp;

	if (siz == 0)
		return NULL;
	statp = (ctx != NULL && ctx->resp != NULL) ? ctx->resp : __res_state();
	if (statp->options & RES_NOALIASES)
		return NULL;
	file = secure_getenv("HOSTALIASES");
	if (file == NULL || (fp = fopen(file, "r")) == NULL)
		return NULL;
	while (fgets(buf, sizeof buf, fp)) {
		char *cp1 = buf, *cp2;

		while (*cp1 && !isspace((unsigned char)*cp1))
			++cp1;
		if (!*cp1)
			break;
		*cp1 = '\0';
		if (g2m_ns_samename(buf, name) == 1) {
			while (isspace((unsigned char)*++cp1))
				;
			if (!*cp1)
				break;
			for (cp2 = cp1 + 1;
			     *cp2 && !isspace((unsigned char)*cp2); ++cp2)
				;
			*cp2 = '\0';
			strncpy(dst, cp1, siz - 1);
			dst[siz - 1] = '\0';
			fclose(fp);
			return dst;
		}
	}
	fclose(fp);
	return NULL;
}

G2M_EXPORT int
__res_context_query(struct resolv_context *ctx, const char *name,
		    int class, int type, unsigned char *answer, int anslen,
		    unsigned char **answerp, unsigned char **answerp2,
		    int *nanswerp2, int *resplen2, int *answerp2_malloced)
{
	(void)ctx;
	(void)answerp;
	(void)answerp2;
	(void)nanswerp2;
	(void)resplen2;
	(void)answerp2_malloced;
	return res_query(name, class, type, answer, anslen);
}

G2M_EXPORT int
__res_context_search(struct resolv_context *ctx, const char *name,
		     int class, int type, unsigned char *answer, int anslen,
		     unsigned char **answerp, unsigned char **answerp2,
		     int *nanswerp2, int *resplen2, int *answerp2_malloced)
{
	(void)ctx;
	(void)answerp;
	(void)answerp2;
	(void)nanswerp2;
	(void)resplen2;
	(void)answerp2_malloced;
	return res_search(name, class, type, answer, anslen);
}

/*
 * Thin wrappers over the public musl resolver entry points.
 */

G2M_EXPORT int
__res_query(const char *name, int class, int type, unsigned char *answer,
	    int anslen)
{
	return res_query(name, class, type, answer, anslen);
}

/*
 * glibc exports classic res_search under the double-underscore name as a
 * libresolv compatibility symbol (GLIBC_2.2); its headers never redirect
 * res_search itself.  musl implements the same search-list algorithm, so
 * delegate to it.
 */
G2M_EXPORT int
__res_search(const char *name, int class, int type, unsigned char *answer,
	     int anslen)
{
	return res_search(name, class, type, answer, anslen);
}

G2M_EXPORT int
__res_send(const unsigned char *msg, int msglen, unsigned char *answer,
	   int anslen)
{
	return res_send(msg, msglen, answer, anslen);
}

G2M_EXPORT int
__res_mkquery(int op, const char *dname, int class, int type,
	      const unsigned char *data, int datalen,
	      const unsigned char *newrr, unsigned char *buf, int buflen)
{
	return res_mkquery(op, dname, class, type, data, datalen, newrr, buf,
			   buflen);
}

G2M_EXPORT int
__res_nmkquery(res_state state, int op, const char *dname, int class,
	       int type, const unsigned char *data, int datalen,
	       const unsigned char *newrr, unsigned char *buf, int buflen)
{
	return res_nmkquery(state, op, dname, class, type, data, datalen,
			    newrr, buf, buflen);
}

/* Add an EDNS0 OPT record to the packet BUF, which already contains N0
   bytes.  ANSLEN is the advertised UDP buffer size.  */
G2M_EXPORT int
__res_nopt(struct resolv_context *ctx, int n0, unsigned char *buf,
	   int buflen, int anslen)
{
	unsigned short flags = 0, buffer_size;
	HEADER *hp = (HEADER *)buf;
	unsigned char *cp = buf + n0;
	unsigned char *ep = buf + buflen;
	struct __res_state *statp;

	statp = (ctx != NULL && ctx->resp != NULL) ? ctx->resp : __res_state();
	if ((ep - cp) < 1 + RRFIXEDSZ)
		return -1;

	/* Add the root label.  */
	*cp++ = 0;
	NS_PUT16(ns_t_opt, cp);	/* Record type.  */
	if (anslen < 512)
		buffer_size = 512;
	else if (anslen > 1200)	/* RESOLV_EDNS_BUFFER_SIZE.  */
		buffer_size = 1200;
	else
		buffer_size = (unsigned short)anslen;
	NS_PUT16(buffer_size, cp);
	*cp++ = NOERROR;	/* Extended RCODE.  */
	*cp++ = 0;		/* EDNS version.  */
	if (statp->options & RES_USE_DNSSEC)
		flags |= NS_OPT_DNSSEC_OK;
	NS_PUT16(flags, cp);
	NS_PUT16(0, cp);	/* RDATA length (no options are present).  */
	hp->arcount = htons(ntohs(hp->arcount) + 1);

	return (int)(cp - buf);
}

G2M_EXPORT int
__res_querydomain(const char *name, const char *domain, int class, int type,
		  unsigned char *answer, int anslen)
{
	return res_querydomain(name, domain, class, type, answer, anslen);
}

G2M_EXPORT int
__res_nquerydomain(res_state state, const char *name, const char *domain,
		   int class, int type, unsigned char *answer, int anslen)
{
	return res_nquerydomain(state, name, domain, class, type, answer,
				anslen);
}

/*
 * dn_comp/dn_expand/dn_skipname internals.
 *
 * Adapted from glibc resolv/dn_comp.c, dn_expand.c and dn_skipname.c
 * (LGPL-2.1-or-later, with the BSD/ISC notices above).
 */

static int
g2m_dn_expand(const unsigned char *msg, const unsigned char *eom,
	      const unsigned char *src, char *dst, int dstsiz)
{
	int n = g2m_ns_name_uncompress(msg, eom, src, dst, (size_t)dstsiz);

	if (n > 0 && dst[0] == '.')
		dst[0] = '\0';
	return n;
}

static int
g2m_dn_skipname(const unsigned char *ptr, const unsigned char *eom)
{
	const unsigned char *saveptr = ptr;

	if (g2m_ns_name_skip(&ptr, eom) < 0)
		return -1;
	return (int)(ptr - saveptr);
}

G2M_EXPORT int
__dn_comp(const char *src, unsigned char *dst, int dstsiz,
	  unsigned char **dnptrs, unsigned char **lastdnptr)
{
	/* The packer only appends pointers to the array, and the ABI of
	 * __dn_comp hands it unsigned char ** rather than const ones.  */
	return g2m_ns_name_compress(src, dst, (size_t)dstsiz,
				   (const unsigned char **)dnptrs,
				   (const unsigned char **)lastdnptr);
}

G2M_EXPORT int
__dn_expand(const unsigned char *msg, const unsigned char *eom,
	    const unsigned char *src, char *dst, int dstsiz)
{
	return g2m_dn_expand(msg, eom, src, dst, dstsiz);
}

G2M_EXPORT int
__libc_dn_expand(const unsigned char *msg, const unsigned char *eom,
		 const unsigned char *src, char *dst, int dstsiz)
{
	return g2m_dn_expand(msg, eom, src, dst, dstsiz);
}

G2M_EXPORT int
__dn_skipname(const unsigned char *ptr, const unsigned char *eom)
{
	return g2m_dn_skipname(ptr, eom);
}

G2M_EXPORT int
__libc_dn_skipname(const unsigned char *ptr, const unsigned char *eom)
{
	return g2m_dn_skipname(ptr, eom);
}

/*
 * Query buffer comparison.
 *
 * Adapted from glibc resolv/res_nameinquery.c and res_queriesmatch.c
 * (LGPL-2.1-or-later, with the BSD/ISC notices above).
 */

/* Canonicalize SRC the way glibc's ns_makecanon does: strip trailing
   unescaped dots and append exactly one.  */
static int
g2m_ns_makecanon(const char *src, char *dst, size_t dstsize)
{
	size_t n = strlen(src);

	if (n + 2 > dstsize) {
		errno = EMSGSIZE;
		return -1;
	}
	memcpy(dst, src, n + 1);
	while (n >= 1 && dst[n - 1] == '.')
		if (n >= 2 && dst[n - 2] == '\\'
		    && (n < 3 || dst[n - 3] != '\\'))
			break;
		else
			dst[--n] = '\0';
	dst[n++] = '.';
	dst[n] = '\0';
	return 0;
}

/* Case-insensitive name comparison after trailing-dot normalization.  */
static int
g2m_ns_samename(const char *a, const char *b)
{
	char ta[NS_MAXDNAME], tb[NS_MAXDNAME];

	if (g2m_ns_makecanon(a, ta, sizeof ta) < 0
	    || g2m_ns_makecanon(b, tb, sizeof tb) < 0)
		return -1;
	return strcasecmp(ta, tb) == 0 ? 1 : 0;
}

G2M_EXPORT int
__libc_res_nameinquery(const char *name, int type, int class,
		       const unsigned char *buf, const unsigned char *eom)
{
	const unsigned char *cp = buf + HFIXEDSZ;
	int qdcount = ntohs(((const HEADER *)buf)->qdcount);

	while (qdcount-- > 0) {
		char tname[MAXDNAME + 1];
		int n, ttype, tclass;

		n = g2m_dn_expand(buf, eom, cp, tname, sizeof tname);
		if (n < 0)
			return -1;
		cp += n;
		if (cp + 2 * NS_INT16SZ > eom)
			return -1;
		NS_GET16(ttype, cp);
		NS_GET16(tclass, cp);
		if (ttype == type && tclass == class
		    && g2m_ns_samename(tname, name) == 1)
			return 1;
	}
	return 0;
}

G2M_EXPORT int
__libc_res_queriesmatch(const unsigned char *buf1, const unsigned char *eom1,
			const unsigned char *buf2, const unsigned char *eom2)
{
	int qdcount;
	const unsigned char *cp;

	if (eom1 - buf1 < HFIXEDSZ || eom2 - buf2 < HFIXEDSZ)
		return -1;

	/* Only the header section is present in replies to dynamic
	   update packets.  */
	if (((const HEADER *)buf1)->opcode == ns_o_update
	    && ((const HEADER *)buf2)->opcode == ns_o_update)
		return 1;

	/* Note that we initially do not convert QDCOUNT to host byte
	   order.  We can compare it with the second buffer's QDCOUNT
	   value without doing this.  */
	qdcount = ((const HEADER *)buf1)->qdcount;
	if (qdcount != ((const HEADER *)buf2)->qdcount)
		return 0;

	qdcount = htons((unsigned short)qdcount);
	cp = buf1 + HFIXEDSZ;

	while (qdcount-- > 0) {
		char tname[MAXDNAME + 1];
		int n, ttype, tclass;

		n = g2m_dn_expand(buf1, eom1, cp, tname, sizeof tname);
		if (n < 0)
			return -1;
		cp += n;
		if (eom1 - cp < 4)
			return -1;
		NS_GET16(ttype, cp);
		NS_GET16(tclass, cp);
		if (!__libc_res_nameinquery(tname, ttype, tclass, buf2, eom2))
			return 0;
	}
	return 1;
}

/*
 * __resp is glibc's thread-local pointer to the resolver state.  musl
 * has a single static state object, so the pointer is thread-local but
 * always points at that one object.
 */
G2M_EXPORT __thread struct __res_state *__resp;

__attribute__((constructor))
static void
g2m_resp_init(void)
{
	__resp = __res_state();
}
