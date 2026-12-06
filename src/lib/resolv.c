/*
 * Resolver compatibility.
 *
 * musl already implements the classic resolver (res_query, res_search,
 * res_send, res_init, ...).  glibc additionally exports reentrant and
 * underscore-prefixed entry points; implement those on top of musl's
 * global resolver, ignoring the caller's (glibc-layout) state object.
 */
#include "g2m.h"

#include <errno.h>
#include <netdb.h>
#include <resolv.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

G2M_EXPORT int __res_init(void)
{
	return res_init();
}

G2M_EXPORT int res_ninit(res_state state)
{
	if (state) memset(state, 0, sizeof(*state));
	return res_init();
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
	(void)state;
	return res_mkquery(op, dname, class, type, data, datalen, newrr, buf, buflen);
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
