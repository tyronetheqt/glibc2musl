/*
 * ONC RPC (SunRPC) and XDR compatibility for the glibc2musl shim.
 *
 * glibc keeps a SunRPC implementation in libc (the code that used to live in
 * libtirpc's ancestor).  Modern binaries such as lsof are linked against
 * libtirpc instead, but in a glibc2musl runtime libtirpc is not present, so
 * the shim has to satisfy those relocations.  This file implements the
 * subset honestly:
 *
 *   xdr_void       real: a no-op that reports success (there is nothing to
 *                  encode or decode).
 *   getrpcbynumber real: parses the rpc(5) database with the classic static
 *                  buffer API; getrpcbynumber_r is provided as well because
 *                  glibc 2.41 exports it.
 *   clnt_create    real: a minimal ONC RPC client over IPv4 UDP or TCP.  It
 *                  asks the rpcbind/portmapper for the program's port and
 *                  connects to it.  AUTH_NULL is used; AUTH_UNIX/DES and the
 *                  "unix" transport are not implemented.  PMAPPROC_GETPORT
 *                  and any procedure whose arguments/results can be handled
 *                  by the caller's XDR routines work, which covers lsof's
 *                  PMAPPROC_DUMP call with xdr_void/xdr_pmaplist.
 *   xdr_pmaplist   real: encodes/decodes/frees a pmap linked list using the
 *                  caller-provided XDR operations, exactly like glibc's
 *                  implementation.
 *
 * Nothing here pretends an RPC succeeded: connection, timeout, protocol and
 * decode failures are reported through enum clnt_stat and errno.
 *
 * ABI notes (x86-64 glibc, LP64)
 * -----------------------------
 * The structures below mirror glibc's rpc header declarations byte for byte;
 * they are redeclared because musl has no RPC headers.  Sizes/offsets on
 * x86-64:
 *
 *   XDR (48 bytes):      x_op 0, x_ops 8, x_public 16, x_private 24,
 *                        x_base 32, x_handy 40
 *   struct xdr_ops:      ten function pointers, 80 bytes
 *   CLIENT (24 bytes):   cl_auth 0, cl_ops 8, cl_private 16
 *   struct clnt_ops:     cl_call 0, cl_abort 8, cl_geterr 16, cl_freeres 24,
 *                        cl_destroy 32, cl_control 40
 *   struct rpcent:       r_name 0, r_aliases 8, r_number 16 (size 24)
 *   struct pmap:         pm_prog 0, pm_vers 8, pm_prot 16, pm_port 24
 *                        (four unsigned longs, size 32)
 *   struct pmaplist:     pml_map 0 (32 bytes), pml_next 32 (size 40)
 *
 * Do not substitute a different layout: glibc binaries (lsof in particular)
 * walk CLIENT.cl_ops and struct pmaplist themselves.
 *
 * Test hooks: G2M_RPC_FILE overrides the rpc(5) database path and
 * G2M_RPCBIND_PORT overrides the rpcbind port.  They exist only so the
 * glibc-linked tests can run an unprivileged fixture; the defaults are
 * /etc/rpc and 111.
 */
#include "g2m.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

/* ------------------------------------------------------------------ */
/* glibc-layout RPC/XDR types (see the ABI notes above).                */

typedef int bool_t;
typedef struct XDR XDR;
typedef bool_t (*g2m_xdrproc_t)(XDR *, void *, ...);

#define G2M_TRUE 1
#define G2M_FALSE 0

enum xdr_op {
	XDR_ENCODE = 0,
	XDR_DECODE = 1,
	XDR_FREE = 2
};

struct XDR {
	enum xdr_op x_op;
	struct xdr_ops {
		bool_t (*x_getlong)(XDR *, long *);
		bool_t (*x_putlong)(XDR *, const long *);
		bool_t (*x_getbytes)(XDR *, char *, unsigned int);
		bool_t (*x_putbytes)(XDR *, const char *, unsigned int);
		unsigned int (*x_getpostn)(const XDR *);
		bool_t (*x_setpostn)(XDR *, unsigned int);
		int32_t *(*x_inline)(XDR *, unsigned int);
		void (*x_destroy)(XDR *);
		bool_t (*x_getint32)(XDR *, int32_t *);
		bool_t (*x_putint32)(XDR *, const int32_t *);
	} *x_ops;
	char *x_public;
	char *x_private;
	char *x_base;
	unsigned int x_handy;
};

#define XDR_GETLONG(xdrs, lp) \
	((*(xdrs)->x_ops->x_getlong)((xdrs), (lp)))
#define XDR_PUTLONG(xdrs, lp) \
	((*(xdrs)->x_ops->x_putlong)((xdrs), (lp)))
#define XDR_GETBYTES(xdrs, addr, len) \
	((*(xdrs)->x_ops->x_getbytes)((xdrs), (addr), (len)))
#define XDR_PUTBYTES(xdrs, addr, len) \
	((*(xdrs)->x_ops->x_putbytes)((xdrs), (addr), (len)))
#define XDR_GETPOS(xdrs) \
	((*(xdrs)->x_ops->x_getpostn)((xdrs)))
#define XDR_SETPOS(xdrs, pos) \
	((*(xdrs)->x_ops->x_setpostn)((xdrs), (pos)))
#define XDR_INLINE(xdrs, len) \
	((*(xdrs)->x_ops->x_inline)((xdrs), (len)))

enum clnt_stat {
	RPC_SUCCESS = 0,
	RPC_CANTENCODEARGS = 1,
	RPC_CANTDECODERES = 2,
	RPC_CANTSEND = 3,
	RPC_CANTRECV = 4,
	RPC_TIMEDOUT = 5,
	RPC_VERSMISMATCH = 6,
	RPC_AUTHERROR = 7,
	RPC_PROGUNAVAIL = 8,
	RPC_PROGVERSMISMATCH = 9,
	RPC_PROCUNAVAIL = 10,
	RPC_CANTDECODEARGS = 11,
	RPC_SYSTEMERROR = 12,
	RPC_UNKNOWNHOST = 13,
	RPC_RPCBFAILURE = 14,
	RPC_PROGNOTREGISTERED = 15,
	RPC_FAILED = 16,
	RPC_UNKNOWNPROTO = 17,
	RPC_INTR = 18,
	RPC_UNKNOWNADDR = 19,
	RPC_TLIERROR = 20,
	RPC_NOBROADCAST = 21,
	RPC_N2AXLATEFAILURE = 22,
	RPC_UDERROR = 23,
	RPC_INPROGRESS = 24,
	RPC_STALERACHANDLE = 25
};

struct rpc_err {
	enum clnt_stat re_status;
	union {
		int RE_errno;
		int RE_why;
		struct {
			unsigned long low;
			unsigned long high;
		} RE_vers;
		struct {
			long s1;
			long s2;
		} RE_lb;
	} ru;
};

typedef struct CLIENT CLIENT;
struct CLIENT {
	void *cl_auth; /* AUTH *; only AUTH_NULL is understood here */
	struct clnt_ops {
		enum clnt_stat (*cl_call)(CLIENT *, unsigned long,
					  g2m_xdrproc_t, void *,
					  g2m_xdrproc_t, void *, struct timeval);
		void (*cl_abort)(void);
		void (*cl_geterr)(CLIENT *, struct rpc_err *);
		bool_t (*cl_freeres)(CLIENT *, g2m_xdrproc_t, void *);
		void (*cl_destroy)(CLIENT *);
		bool_t (*cl_control)(CLIENT *, int, char *);
	} *cl_ops;
	char *cl_private;
};

/* rpc(5) database entry, glibc <rpc/netdb.h>. */
struct rpcent {
	char *r_name;
	char **r_aliases;
	int r_number;
};

/* Portmapper protocol, glibc <rpc/pmap_prot.h>. */
struct pmap {
	unsigned long pm_prog;
	unsigned long pm_vers;
	unsigned long pm_prot;
	unsigned long pm_port;
};

struct pmaplist {
	struct pmap pml_map;
	struct pmaplist *pml_next;
};

_Static_assert(sizeof(XDR) == 48, "glibc x86-64 XDR layout");
_Static_assert(offsetof(XDR, x_ops) == 8, "glibc x86-64 XDR layout");
_Static_assert(offsetof(XDR, x_handy) == 40, "glibc x86-64 XDR layout");
_Static_assert(sizeof(struct xdr_ops) == 80, "glibc x86-64 xdr_ops layout");
_Static_assert(sizeof(CLIENT) == 24, "glibc x86-64 CLIENT layout");
_Static_assert(offsetof(CLIENT, cl_ops) == 8, "glibc x86-64 CLIENT layout");
_Static_assert(sizeof(struct clnt_ops) == 48, "glibc x86-64 clnt_ops layout");
_Static_assert(sizeof(struct rpc_err) == 24, "glibc x86-64 rpc_err layout");
_Static_assert(sizeof(struct rpcent) == 24, "glibc x86-64 rpcent layout");
_Static_assert(sizeof(struct pmap) == 32, "glibc x86-64 pmap layout");
_Static_assert(sizeof(struct pmaplist) == 40, "glibc x86-64 pmaplist layout");
_Static_assert(offsetof(struct pmaplist, pml_next) == 32,
	       "glibc x86-64 pmaplist layout");

/* ------------------------------------------------------------------ */
/* Memory XDR stream (the equivalent of glibc's xdrmem_create).        */

static bool_t g2m_mem_getint32(XDR *xdrs, int32_t *ip)
{
	uint32_t v;

	if (xdrs->x_handy < 4)
		return G2M_FALSE;
	memcpy(&v, xdrs->x_private, 4);
	*ip = (int32_t)ntohl(v);
	xdrs->x_private += 4;
	xdrs->x_handy -= 4;
	return G2M_TRUE;
}

static bool_t g2m_mem_putint32(XDR *xdrs, const int32_t *ip)
{
	uint32_t v;

	if (xdrs->x_handy < 4)
		return G2M_FALSE;
	v = htonl((uint32_t)*ip);
	memcpy(xdrs->x_private, &v, 4);
	xdrs->x_private += 4;
	xdrs->x_handy -= 4;
	return G2M_TRUE;
}

static bool_t g2m_mem_getlong(XDR *xdrs, long *lp)
{
	int32_t v;

	if (!g2m_mem_getint32(xdrs, &v))
		return G2M_FALSE;
	*lp = v; /* glibc sign-extends a 32-bit wire long */
	return G2M_TRUE;
}

static bool_t g2m_mem_putlong(XDR *xdrs, const long *lp)
{
	int32_t v = (int32_t)*lp;

	return g2m_mem_putint32(xdrs, &v);
}

static bool_t g2m_mem_getbytes(XDR *xdrs, char *addr, unsigned int len)
{
	if (xdrs->x_handy < len)
		return G2M_FALSE;
	memcpy(addr, xdrs->x_private, len);
	xdrs->x_private += len;
	xdrs->x_handy -= len;
	return G2M_TRUE;
}

static bool_t g2m_mem_putbytes(XDR *xdrs, const char *addr, unsigned int len)
{
	if (xdrs->x_handy < len)
		return G2M_FALSE;
	memcpy(xdrs->x_private, addr, len);
	xdrs->x_private += len;
	xdrs->x_handy -= len;
	return G2M_TRUE;
}

static unsigned int g2m_mem_getpostn(const XDR *xdrs)
{
	return (unsigned int)(xdrs->x_private - xdrs->x_base);
}

static bool_t g2m_mem_setpostn(XDR *xdrs, unsigned int pos)
{
	size_t used = (size_t)(xdrs->x_private - xdrs->x_base);
	size_t total = used + xdrs->x_handy;

	if (pos > total)
		return G2M_FALSE;
	xdrs->x_private = xdrs->x_base + pos;
	xdrs->x_handy = (unsigned int)(total - pos);
	return G2M_TRUE;
}

static int32_t *g2m_mem_inline(XDR *xdrs, unsigned int len)
{
	int32_t *result = NULL;

	if (len <= xdrs->x_handy) {
		result = (int32_t *)xdrs->x_private;
		xdrs->x_private += len;
		xdrs->x_handy -= len;
	}
	return result;
}

static void g2m_mem_destroy(XDR *xdrs)
{
	(void)xdrs;
}

static const struct xdr_ops g2m_mem_ops = {
	g2m_mem_getlong,
	g2m_mem_putlong,
	g2m_mem_getbytes,
	g2m_mem_putbytes,
	g2m_mem_getpostn,
	g2m_mem_setpostn,
	g2m_mem_inline,
	g2m_mem_destroy,
	g2m_mem_getint32,
	g2m_mem_putint32,
};

static void g2m_mem_xdr_create(XDR *xdrs, void *buf, unsigned int len,
			       enum xdr_op op)
{
	xdrs->x_op = op;
	xdrs->x_ops = (struct xdr_ops *)&g2m_mem_ops;
	xdrs->x_public = NULL;
	xdrs->x_private = xdrs->x_base = buf;
	xdrs->x_handy = len;
}

/* ------------------------------------------------------------------ */
/* XDR primitives used by the RPC code and by xdr_pmaplist.            */

static bool_t g2m_xdr_uint32(XDR *xdrs, uint32_t *up)
{
	long l;

	switch (xdrs->x_op) {
	case XDR_ENCODE:
		l = (long)*up;
		return XDR_PUTLONG(xdrs, &l);
	case XDR_DECODE:
		if (!XDR_GETLONG(xdrs, &l))
			return G2M_FALSE;
		*up = (uint32_t)l;
		return G2M_TRUE;
	case XDR_FREE:
		return G2M_TRUE;
	}
	return G2M_FALSE;
}

/* Same wire format and range checks as glibc's xdr_u_long. */
static bool_t g2m_xdr_ulong(XDR *xdrs, unsigned long *ulp)
{
	uint32_t v;

	switch (xdrs->x_op) {
	case XDR_ENCODE:
		if (*ulp > 0xffffffffUL)
			return G2M_FALSE;
		v = (uint32_t)*ulp;
		return g2m_xdr_uint32(xdrs, &v);
	case XDR_DECODE:
		if (!g2m_xdr_uint32(xdrs, &v))
			return G2M_FALSE;
		*ulp = v;
		return G2M_TRUE;
	case XDR_FREE:
		return G2M_TRUE;
	}
	return G2M_FALSE;
}

static bool_t g2m_xdr_bool(XDR *xdrs, bool_t *bp)
{
	uint32_t v;

	switch (xdrs->x_op) {
	case XDR_ENCODE:
		v = *bp ? 1 : 0;
		return g2m_xdr_uint32(xdrs, &v);
	case XDR_DECODE:
		if (!g2m_xdr_uint32(xdrs, &v))
			return G2M_FALSE;
		*bp = v != 0;
		return G2M_TRUE;
	case XDR_FREE:
		return G2M_TRUE;
	}
	return G2M_FALSE;
}

static bool_t g2m_xdr_pmap_proc(XDR *xdrs, void *obj, ...)
{
	struct pmap *p = obj;

	return g2m_xdr_ulong(xdrs, &p->pm_prog) &&
	       g2m_xdr_ulong(xdrs, &p->pm_vers) &&
	       g2m_xdr_ulong(xdrs, &p->pm_prot) &&
	       g2m_xdr_ulong(xdrs, &p->pm_port);
}

/* glibc's xdr_reference: decode allocates, free releases, encode passes on. */
static bool_t g2m_xdr_reference(XDR *xdrs, char **pp, unsigned int size,
			       g2m_xdrproc_t proc)
{
	char *loc = *pp;
	bool_t stat;

	if (loc == NULL) {
		switch (xdrs->x_op) {
		case XDR_FREE:
			return G2M_TRUE;
		case XDR_DECODE:
			*pp = loc = calloc(1, size);
			if (loc == NULL)
				return G2M_FALSE;
			break;
		default:
			break;
		}
	}

	stat = (*proc)(xdrs, loc, (unsigned int)-1);

	if (xdrs->x_op == XDR_FREE) {
		free(loc);
		*pp = NULL;
	}
	return stat;
}

/*
 * glibc's xdr_pmaplist, reimplemented with the local XDR primitives.  The
 * list is exchanged as a recursive union: a bool says whether another pmap
 * follows, so the C linked list has no explicit length on the wire.
 */
G2M_EXPORT bool_t xdr_pmaplist(XDR *xdrs, struct pmaplist **rp)
{
	bool_t more_elements;
	int freeing = (xdrs->x_op == XDR_FREE);
	struct pmaplist *next = NULL;
	unsigned long count = 0;

	if (rp == NULL)
		return G2M_FALSE;

	while (G2M_TRUE) {
		more_elements = *rp != NULL ? G2M_TRUE : G2M_FALSE;
		if (!g2m_xdr_bool(xdrs, &more_elements))
			return G2M_FALSE;
		if (!more_elements)
			return G2M_TRUE;
		if (++count > 65536) /* defensive bound on a hostile list */
			return G2M_FALSE;
		if (freeing)
			next = (*rp)->pml_next;
		if (!g2m_xdr_reference(xdrs, (char **)rp,
				      (unsigned int)sizeof(struct pmaplist),
				      (g2m_xdrproc_t)g2m_xdr_pmap_proc))
			return G2M_FALSE;
		rp = freeing ? &next : &((*rp)->pml_next);
	}
}

/* ------------------------------------------------------------------ */
/* RPC message constants and client state.                            */

#define G2M_RPC_VERSION 2u
#define G2M_MSG_CALL 0u
#define G2M_MSG_REPLY 1u
#define G2M_MSG_ACCEPTED 0u
#define G2M_MSG_DENIED 1u

#define G2M_ACCEPT_SUCCESS 0u
#define G2M_ACCEPT_PROG_UNAVAIL 1u
#define G2M_ACCEPT_PROG_MISMATCH 2u
#define G2M_ACCEPT_PROC_UNAVAIL 3u
#define G2M_ACCEPT_GARBAGE_ARGS 4u
#define G2M_ACCEPT_SYSTEM_ERR 5u

#define G2M_AUTH_NULL 0u

#define G2M_PMAPPORT 111u
#define G2M_PMAPPROG 100000UL
#define G2M_PMAPVERS 2UL
#define G2M_PMAPPROC_GETPORT 3UL
#define G2M_PMAPPROC_DUMP 4UL

#define G2M_RPC_BUF_SIZE (64u * 1024u)
#define G2M_PMAP_TIMEOUT_SEC 5
#define G2M_TCP_CONNECT_TIMEOUT_MS 5000
#define G2M_DEFAULT_RETRY_SEC 5

struct g2m_rpc_priv {
	int fd;
	int closefd;
	int proto; /* IPPROTO_UDP or IPPROTO_TCP */
	int broken; /* a timed-out TCP stream cannot be resynchronised */
	struct sockaddr_in addr;
	unsigned long prog;
	unsigned long vers;
	struct timeval retry;
	struct timeval timeout;
	struct rpc_err last_error;
};

static enum clnt_stat g2m_clnt_call(CLIENT *cl, unsigned long proc,
				    g2m_xdrproc_t inproc, void *in,
				    g2m_xdrproc_t outproc, void *out,
				    struct timeval timeout);
static void g2m_clnt_abort(void);
static void g2m_clnt_geterr(CLIENT *cl, struct rpc_err *err);
static bool_t g2m_clnt_freeres(CLIENT *cl, g2m_xdrproc_t outproc, void *out);
static void g2m_clnt_destroy(CLIENT *cl);
static bool_t g2m_clnt_control(CLIENT *cl, int request, char *info);

static const struct clnt_ops g2m_clnt_ops = {
	g2m_clnt_call,
	g2m_clnt_abort,
	g2m_clnt_geterr,
	g2m_clnt_freeres,
	g2m_clnt_destroy,
	g2m_clnt_control,
};

/* ------------------------------------------------------------------ */
/* Time, poll and socket helpers.                                     */

static int64_t g2m_now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int g2m_poll(int fd, short events, int timeout_ms)
{
	struct pollfd pfd;
	int r;

	pfd.fd = fd;
	pfd.events = events;
	pfd.revents = 0;
	do {
		r = poll(&pfd, 1, timeout_ms);
	} while (r < 0 && errno == EINTR);
	if (r <= 0)
		return r;
	return 1;
}

static int g2m_recv_all(int fd, void *buf, size_t len, int64_t deadline)
{
	char *p = buf;

	while (len > 0) {
		int64_t left = deadline - g2m_now_ms();
		ssize_t n;
		int r;

		if (left <= 0) {
			errno = ETIMEDOUT;
			return -1;
		}
		r = g2m_poll(fd, POLLIN, left > 0x7fffffff ? 0x7fffffff : (int)left);
		if (r == 0) {
			errno = ETIMEDOUT;
			return -1;
		}
		if (r < 0)
			return -1;
		n = recv(fd, p, len, 0);
		if (n < 0) {
			if (errno == EINTR || errno == EAGAIN ||
			    errno == EWOULDBLOCK)
				continue;
			return -1;
		}
		if (n == 0) {
			errno = ECONNRESET;
			return -1;
		}
		p += n;
		len -= (size_t)n;
	}
	return 0;
}

static int g2m_send_all(int fd, const void *buf, size_t len, int64_t deadline)
{
	const char *p = buf;

	while (len > 0) {
		int64_t left = deadline - g2m_now_ms();
		ssize_t n;
		int r;

		if (left <= 0) {
			errno = ETIMEDOUT;
			return -1;
		}
		r = g2m_poll(fd, POLLOUT, left > 0x7fffffff ? 0x7fffffff : (int)left);
		if (r == 0) {
			errno = ETIMEDOUT;
			return -1;
		}
		if (r < 0)
			return -1;
#ifdef MSG_NOSIGNAL
		n = send(fd, p, len, MSG_NOSIGNAL);
#else
		n = send(fd, p, len, 0);
#endif
		if (n < 0) {
			if (errno == EINTR || errno == EAGAIN ||
			    errno == EWOULDBLOCK)
				continue;
			return -1;
		}
		p += n;
		len -= (size_t)n;
	}
	return 0;
}

static int g2m_tcp_connect(int fd, const struct sockaddr_in *addr,
			  int timeout_ms)
{
	int flags, r, err = 0;
	socklen_t errlen = sizeof(err);

	flags = fcntl(fd, F_GETFL, 0);
	if (flags < 0)
		return -1;
	if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
		return -1;

	r = connect(fd, (const struct sockaddr *)addr, sizeof(*addr));
	if (r < 0 && errno != EINPROGRESS)
		return -1;
	if (r < 0) {
		r = g2m_poll(fd, POLLOUT, timeout_ms);
		if (r == 0) {
			errno = ETIMEDOUT;
			return -1;
		}
		if (r < 0)
			return -1;
		if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &errlen) < 0)
			return -1;
		if (err != 0) {
			errno = err;
			return -1;
		}
	}
	/* Keep O_NONBLOCK: all I/O goes through poll. */
	return 0;
}

static int g2m_tcp_send_record(int fd, const void *buf, size_t len,
			      int64_t deadline)
{
	uint32_t hdr = htonl(0x80000000u | (uint32_t)len);

	if (g2m_send_all(fd, &hdr, sizeof hdr, deadline) < 0)
		return -1;
	return g2m_send_all(fd, buf, len, deadline);
}

static ssize_t g2m_tcp_recv_record(int fd, void *buf, size_t cap,
				  int64_t deadline)
{
	size_t total = 0;

	for (;;) {
		uint32_t hdr, frag;

		if (g2m_recv_all(fd, &hdr, sizeof hdr, deadline) < 0)
			return -1;
		hdr = ntohl(hdr);
		frag = hdr & 0x7fffffffu;
		if (frag > cap - total) {
			errno = EMSGSIZE;
			return -1;
		}
		if (g2m_recv_all(fd, (char *)buf + total, frag, deadline) < 0)
			return -1;
		total += frag;
		if (hdr & 0x80000000u)
			return (ssize_t)total;
	}
}

/* ------------------------------------------------------------------ */
/* RPC call encoding/decoding.                                        */

static uint32_t g2m_next_xid(void)
{
	static uint32_t counter;
	struct timespec ts;
	uint32_t c = __atomic_add_fetch(&counter, 1, __ATOMIC_RELAXED);

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint32_t)ts.tv_nsec ^ ((uint32_t)ts.tv_sec << 16) ^
	       (c * 2654435761u) ^ (uint32_t)getpid();
}

/* Skips len bytes plus the XDR pad. */
static bool_t g2m_xdr_skip(XDR *xdrs, uint32_t len)
{
	uint64_t padded = ((uint64_t)len + 3u) & ~(uint64_t)3u;
	unsigned int pos = XDR_GETPOS(xdrs);

	if ((uint64_t)pos + padded > 0xffffffffu)
		return G2M_FALSE;
	return XDR_SETPOS(xdrs, (unsigned int)(pos + padded));
}

static bool_t g2m_xdr_auth_null(XDR *xdrs)
{
	uint32_t v = G2M_AUTH_NULL;

	if (!g2m_xdr_uint32(xdrs, &v))
		return G2M_FALSE;
	v = 0; /* credential/verifier length */
	return g2m_xdr_uint32(xdrs, &v);
}

static bool_t g2m_xdr_call_header(XDR *xdrs, uint32_t xid,
				  unsigned long prog, unsigned long vers,
				  unsigned long proc)
{
	uint32_t v;

	if (prog > 0xffffffffUL || vers > 0xffffffffUL ||
	    proc > 0xffffffffUL)
		return G2M_FALSE;

	v = xid;
	if (!g2m_xdr_uint32(xdrs, &v))
		return G2M_FALSE;
	v = G2M_MSG_CALL;
	if (!g2m_xdr_uint32(xdrs, &v))
		return G2M_FALSE;
	v = G2M_RPC_VERSION;
	if (!g2m_xdr_uint32(xdrs, &v))
		return G2M_FALSE;
	v = (uint32_t)prog;
	if (!g2m_xdr_uint32(xdrs, &v))
		return G2M_FALSE;
	v = (uint32_t)vers;
	if (!g2m_xdr_uint32(xdrs, &v))
		return G2M_FALSE;
	v = (uint32_t)proc;
	if (!g2m_xdr_uint32(xdrs, &v))
		return G2M_FALSE;
	if (!g2m_xdr_auth_null(xdrs)) /* credential */
		return G2M_FALSE;
	return g2m_xdr_auth_null(xdrs); /* verifier */
}

/*
 * Returns 0 when a complete reply was decoded (stat is set), 1 when the
 * datagram belongs to an older call (stale xid) and -1 on malformed input.
 */
static int g2m_xdr_decode_reply(XDR *xdrs, uint32_t xid,
				g2m_xdrproc_t outproc, void *out,
				struct rpc_err *err, enum clnt_stat *stat)
{
	uint32_t v = 0;

	*stat = RPC_FAILED;
	if (!g2m_xdr_uint32(xdrs, &v))
		return -1;
	if (v != xid)
		return 1;
	if (!g2m_xdr_uint32(xdrs, &v) || v != G2M_MSG_REPLY)
		return -1;
	if (!g2m_xdr_uint32(xdrs, &v))
		return -1;

	if (v == G2M_MSG_DENIED) {
		uint32_t reject;

		if (!g2m_xdr_uint32(xdrs, &reject))
			return -1;
		if (reject == 0) { /* RPC_MISMATCH */
			uint32_t low, high;

			if (!g2m_xdr_uint32(xdrs, &low) ||
			    !g2m_xdr_uint32(xdrs, &high))
				return -1;
			err->re_status = RPC_VERSMISMATCH;
			err->ru.RE_vers.low = low;
			err->ru.RE_vers.high = high;
			*stat = RPC_VERSMISMATCH;
			return 0;
		}
		if (reject == 1) { /* AUTH_ERROR */
			uint32_t why;

			if (!g2m_xdr_uint32(xdrs, &why))
				return -1;
			err->re_status = RPC_AUTHERROR;
			err->ru.RE_why = (int)why;
			*stat = RPC_AUTHERROR;
			return 0;
		}
		err->re_status = RPC_FAILED;
		return 0;
	}
	if (v != G2M_MSG_ACCEPTED)
		return -1;

	/* Verifier: flavor, length, body. */
	{
		uint32_t flavor, len;

		if (!g2m_xdr_uint32(xdrs, &flavor) ||
		    !g2m_xdr_uint32(xdrs, &len))
			return -1;
		(void)flavor;
		if (!g2m_xdr_skip(xdrs, len))
			return -1;
	}

	if (!g2m_xdr_uint32(xdrs, &v))
		return -1;
	switch (v) {
	case G2M_ACCEPT_SUCCESS:
		if (outproc != NULL) {
			if (!(*outproc)(xdrs, out, 0)) {
				*stat = RPC_CANTDECODERES;
				break;
			}
		}
		*stat = RPC_SUCCESS;
		break;
	case G2M_ACCEPT_PROG_UNAVAIL:
		*stat = RPC_PROGUNAVAIL;
		break;
	case G2M_ACCEPT_PROG_MISMATCH: {
		uint32_t low, high;

		if (!g2m_xdr_uint32(xdrs, &low) ||
		    !g2m_xdr_uint32(xdrs, &high))
			return -1;
		err->ru.RE_vers.low = low;
		err->ru.RE_vers.high = high;
		*stat = RPC_PROGVERSMISMATCH;
		break;
	}
	case G2M_ACCEPT_PROC_UNAVAIL:
		*stat = RPC_PROCUNAVAIL;
		break;
	case G2M_ACCEPT_GARBAGE_ARGS:
		*stat = RPC_CANTDECODEARGS;
		break;
	case G2M_ACCEPT_SYSTEM_ERR:
		*stat = RPC_SYSTEMERROR;
		break;
	default:
		*stat = RPC_FAILED;
		break;
	}
	err->re_status = *stat;
	return 0;
}

/* ------------------------------------------------------------------ */
/* Client call implementation.                                       */

static enum clnt_stat g2m_rpc_call(CLIENT *cl, unsigned long proc,
				   g2m_xdrproc_t inproc, void *in,
				   g2m_xdrproc_t outproc, void *out,
				   struct timeval timeout)
{
	struct g2m_rpc_priv *p = cl ? (struct g2m_rpc_priv *)cl->cl_private : NULL;
	unsigned char *callbuf = NULL, *replybuf = NULL;
	XDR out_xdrs, in_xdrs;
	size_t call_len;
	uint32_t xid;
	enum clnt_stat stat = RPC_FAILED;
	int64_t timeout_ms, deadline;
	int retry_ms;

	if (p == NULL || p->fd < 0)
		return RPC_FAILED;
	if (p->broken) {
		p->last_error.re_status = RPC_CANTRECV;
		return RPC_CANTRECV;
	}

	if (timeout.tv_sec < 0) {
		timeout.tv_sec = 60;
		timeout.tv_usec = 0;
	}
	timeout_ms = (int64_t)timeout.tv_sec * 1000 + timeout.tv_usec / 1000;
	if (timeout_ms <= 0)
		timeout_ms = 1;
	if (timeout_ms > 0x7fffffff)
		timeout_ms = 0x7fffffff;
	deadline = g2m_now_ms() + timeout_ms;

	retry_ms = (int)(p->retry.tv_sec * 1000 + p->retry.tv_usec / 1000);
	if (retry_ms <= 0)
		retry_ms = G2M_DEFAULT_RETRY_SEC * 1000;

	callbuf = malloc(G2M_RPC_BUF_SIZE);
	replybuf = malloc(G2M_RPC_BUF_SIZE);
	if (callbuf == NULL || replybuf == NULL) {
		stat = RPC_SYSTEMERROR;
		errno = ENOMEM;
		goto done;
	}

	xid = g2m_next_xid();
	g2m_mem_xdr_create(&out_xdrs, callbuf, G2M_RPC_BUF_SIZE, XDR_ENCODE);
	if (!g2m_xdr_call_header(&out_xdrs, xid, p->prog, p->vers, proc)) {
		stat = RPC_CANTENCODEARGS;
		goto done;
	}
	if (inproc != NULL && !(*inproc)(&out_xdrs, in, 0)) {
		stat = RPC_CANTENCODEARGS;
		goto done;
	}
	call_len = (size_t)(out_xdrs.x_private - out_xdrs.x_base);

	if (p->proto == IPPROTO_UDP) {
		int64_t next_send = 0;

		for (;;) {
			int64_t now = g2m_now_ms(), wait;
			ssize_t n;
			int r;

			if (now >= deadline) {
				stat = RPC_TIMEDOUT;
				break;
			}
			if (now >= next_send) {
				n = send(p->fd, callbuf, call_len, 0);
				if (n < 0) {
					if (errno == EINTR)
						continue;
					if (errno == EAGAIN ||
					    errno == EWOULDBLOCK) {
						int left = (int)(deadline - now);

						if (left > 0)
							(void)g2m_poll(p->fd,
								       POLLOUT,
								       left);
						continue;
					}
					stat = RPC_CANTSEND;
					break;
				}
				next_send = now + retry_ms;
			}
			wait = (next_send < deadline ? next_send : deadline) - now;
			if (wait < 0)
				wait = 0;
			r = g2m_poll(p->fd, POLLIN,
				     wait > 0x7fffffff ? 0x7fffffff : (int)wait);
			if (r < 0) {
				stat = RPC_CANTRECV;
				break;
			}
			if (r == 0)
				continue; /* retransmit */
			n = recv(p->fd, replybuf, G2M_RPC_BUF_SIZE, 0);
			if (n < 0) {
				if (errno == EINTR || errno == EAGAIN ||
				    errno == EWOULDBLOCK)
					continue;
				stat = RPC_CANTRECV;
				break;
			}
			g2m_mem_xdr_create(&in_xdrs, replybuf,
					   (unsigned int)n, XDR_DECODE);
			r = g2m_xdr_decode_reply(&in_xdrs, xid, outproc, out,
						&p->last_error, &stat);
			if (r == 1) {
				stat = RPC_FAILED;
				continue; /* stale reply, keep waiting */
			}
			if (r < 0) {
				stat = RPC_CANTRECV;
				p->last_error.re_status = stat;
				p->last_error.ru.RE_errno = EPROTO;
			}
			break;
		}
	} else {
		if (g2m_tcp_send_record(p->fd, callbuf, call_len, deadline) < 0) {
			stat = RPC_CANTSEND;
			p->broken = 1;
		} else {
			ssize_t n = g2m_tcp_recv_record(p->fd, replybuf,
						       G2M_RPC_BUF_SIZE,
						       deadline);

			if (n < 0) {
				stat = RPC_CANTRECV;
				p->broken = 1;
			} else {
				int r;

				g2m_mem_xdr_create(&in_xdrs, replybuf,
						   (unsigned int)n, XDR_DECODE);
				r = g2m_xdr_decode_reply(&in_xdrs, xid, outproc,
							out, &p->last_error,
							&stat);
				if (r != 0) {
					stat = RPC_CANTRECV;
					p->last_error.re_status = stat;
					p->last_error.ru.RE_errno = EPROTO;
					p->broken = 1;
				}
			}
		}
	}

done:
	if (callbuf != NULL)
		free(callbuf);
	if (replybuf != NULL)
		free(replybuf);
	p->last_error.re_status = stat;
	if (stat == RPC_CANTSEND || stat == RPC_CANTRECV)
		p->last_error.ru.RE_errno = errno;
	return stat;
}

static enum clnt_stat g2m_clnt_call(CLIENT *cl, unsigned long proc,
				    g2m_xdrproc_t inproc, void *in,
				    g2m_xdrproc_t outproc, void *out,
				    struct timeval timeout)
{
	return g2m_rpc_call(cl, proc, inproc, in, outproc, out, timeout);
}

static void g2m_clnt_abort(void)
{
	/* Synchronous calls cannot be aborted from another entry point. */
}

static void g2m_clnt_geterr(CLIENT *cl, struct rpc_err *err)
{
	struct g2m_rpc_priv *p = cl ? (struct g2m_rpc_priv *)cl->cl_private : NULL;

	if (err == NULL)
		return;
	if (p != NULL)
		*err = p->last_error;
	else {
		memset(err, 0, sizeof(*err));
		err->re_status = RPC_FAILED;
	}
}

static bool_t g2m_clnt_freeres(CLIENT *cl, g2m_xdrproc_t outproc, void *out)
{
	XDR xdrs;

	(void)cl;
	if (outproc == NULL)
		return G2M_FALSE;
	memset(&xdrs, 0, sizeof xdrs);
	xdrs.x_op = XDR_FREE;
	return (*outproc)(&xdrs, out, 0);
}

static void g2m_clnt_destroy(CLIENT *cl)
{
	struct g2m_rpc_priv *p;

	if (cl == NULL)
		return;
	p = (struct g2m_rpc_priv *)cl->cl_private;
	if (p != NULL) {
		if (p->closefd && p->fd >= 0)
			close(p->fd);
		free(p);
	}
	free(cl);
}

static bool_t g2m_clnt_control(CLIENT *cl, int request, char *info)
{
	struct g2m_rpc_priv *p = cl ? (struct g2m_rpc_priv *)cl->cl_private : NULL;

	if (p == NULL)
		return G2M_FALSE;
	switch (request) {
	case 1: /* CLSET_TIMEOUT */
		if (info == NULL)
			return G2M_FALSE;
		memcpy(&p->timeout, info, sizeof(p->timeout));
		return G2M_TRUE;
	case 2: /* CLGET_TIMEOUT */
		if (info == NULL)
			return G2M_FALSE;
		memcpy(info, &p->timeout, sizeof(p->timeout));
		return G2M_TRUE;
	case 4: /* CLSET_RETRY_TIMEOUT */
		if (info == NULL)
			return G2M_FALSE;
		memcpy(&p->retry, info, sizeof(p->retry));
		return G2M_TRUE;
	case 5: /* CLGET_RETRY_TIMEOUT */
		if (info == NULL)
			return G2M_FALSE;
		memcpy(info, &p->retry, sizeof(p->retry));
		return G2M_TRUE;
	case 3: /* CLGET_SERVER_ADDR */
		if (info == NULL)
			return G2M_FALSE;
		memcpy(info, &p->addr, sizeof(p->addr));
		return G2M_TRUE;
	case 6: /* CLGET_FD */
		if (info == NULL)
			return G2M_FALSE;
		*(int *)info = p->fd;
		return G2M_TRUE;
	case 8: /* CLSET_FD_CLOSE */
		p->closefd = 1;
		return G2M_TRUE;
	case 9: /* CLSET_FD_NCLOSE */
		p->closefd = 0;
		return G2M_TRUE;
	case 12: /* CLGET_VERS */
		if (info == NULL)
			return G2M_FALSE;
		*(unsigned long *)info = p->vers;
		return G2M_TRUE;
	case 14: /* CLGET_PROG */
		if (info == NULL)
			return G2M_FALSE;
		*(unsigned long *)info = p->prog;
		return G2M_TRUE;
	default:
		return G2M_FALSE;
	}
}

/* ------------------------------------------------------------------ */
/* Client creation and the portmapper lookup.                         */

static CLIENT *g2m_rpc_client_create(const struct sockaddr_in *addr,
				     unsigned long prog, unsigned long vers,
				     int proto)
{
	int type = proto == IPPROTO_UDP ? SOCK_DGRAM : SOCK_STREAM;
	int fd;
	struct g2m_rpc_priv *p;
	CLIENT *cl;

	if (proto != IPPROTO_UDP && proto != IPPROTO_TCP) {
		errno = EPFNOSUPPORT;
		return NULL;
	}
	fd = socket(AF_INET, type, proto);
	if (fd < 0)
		return NULL;
	p = calloc(1, sizeof(*p));
	cl = calloc(1, sizeof(*cl));
	if (p == NULL || cl == NULL) {
		free(p);
		free(cl);
		close(fd);
		errno = ENOMEM;
		return NULL;
	}

	if (proto == IPPROTO_TCP) {
		if (g2m_tcp_connect(fd, addr, G2M_TCP_CONNECT_TIMEOUT_MS) < 0) {
			int saved = errno;

			free(p);
			free(cl);
			close(fd);
			errno = saved;
			return NULL;
		}
	} else {
		if (connect(fd, (const struct sockaddr *)addr, sizeof(*addr)) < 0) {
			int saved = errno;

			free(p);
			free(cl);
			close(fd);
			errno = saved;
			return NULL;
		}
	}

	p->fd = fd;
	p->closefd = 1;
	p->proto = proto;
	p->addr = *addr;
	p->prog = prog;
	p->vers = vers;
	p->retry.tv_sec = G2M_DEFAULT_RETRY_SEC;
	p->retry.tv_usec = 0;
	p->timeout.tv_sec = 60;
	p->timeout.tv_usec = 0;
	p->last_error.re_status = RPC_SUCCESS;

	cl->cl_auth = NULL; /* AUTH_NULL */
	cl->cl_ops = (struct clnt_ops *)&g2m_clnt_ops;
	cl->cl_private = (char *)p;
	return cl;
}

static unsigned short g2m_rpcbind_port(void)
{
	const char *s = getenv("G2M_RPCBIND_PORT");

	if (s != NULL && *s != '\0') {
		char *end;
		unsigned long v = strtoul(s, &end, 10);

		if (*end == '\0' && v > 0 && v <= 65535)
			return (unsigned short)v;
	}
	return (unsigned short)G2M_PMAPPORT;
}

static unsigned short g2m_pmap_getport(struct sockaddr_in *addr,
				       unsigned long program,
				       unsigned long version,
				       unsigned int protocol)
{
	struct sockaddr_in pmap_addr = *addr;
	struct pmap parms;
	struct timeval tv = { G2M_PMAP_TIMEOUT_SEC, 0 };
	unsigned long port = 0;
	CLIENT *cl;

	pmap_addr.sin_port = htons(g2m_rpcbind_port());
	cl = g2m_rpc_client_create(&pmap_addr, G2M_PMAPPROG, G2M_PMAPVERS,
				   protocol == IPPROTO_TCP ? IPPROTO_TCP :
							    IPPROTO_UDP);
	if (cl == NULL)
		return 0;

	parms.pm_prog = program;
	parms.pm_vers = version;
	parms.pm_prot = protocol;
	parms.pm_port = 0;
	if (g2m_clnt_call(cl, G2M_PMAPPROC_GETPORT,
			  (g2m_xdrproc_t)g2m_xdr_pmap_proc, &parms,
			  (g2m_xdrproc_t)g2m_xdr_ulong, &port, tv) != RPC_SUCCESS)
		port = 0;
	g2m_clnt_destroy(cl);

	if (port > 65535)
		port = 0;
	return (unsigned short)port;
}

G2M_EXPORT CLIENT *clnt_create(const char *hostname, unsigned long prog,
			       unsigned long vers, const char *proto)
{
	struct addrinfo hints, *res = NULL;
	struct sockaddr_in sin;
	int proto_num, rc;
	unsigned short port;

	if (hostname == NULL || proto == NULL) {
		errno = EINVAL;
		return NULL;
	}
	if (strcmp(proto, "udp") == 0)
		proto_num = IPPROTO_UDP;
	else if (strcmp(proto, "tcp") == 0)
		proto_num = IPPROTO_TCP;
	else if (strcmp(proto, "unix") == 0) {
		/* AF_UNIX RPC transport is not implemented. */
		errno = ENOTSUP;
		return NULL;
	} else {
		errno = EPFNOSUPPORT;
		return NULL;
	}

	memset(&hints, 0, sizeof hints);
	hints.ai_family = AF_INET;
	hints.ai_socktype = proto_num == IPPROTO_UDP ? SOCK_DGRAM : SOCK_STREAM;
	hints.ai_protocol = proto_num;
	rc = getaddrinfo(hostname, NULL, &hints, &res);
	if (rc != 0 || res == NULL) {
		errno = EHOSTUNREACH;
		return NULL;
	}
	memcpy(&sin, res->ai_addr, sizeof sin);
	freeaddrinfo(res);
	sin.sin_port = 0;

	port = g2m_pmap_getport(&sin, prog, vers, (unsigned int)proto_num);
	if (port == 0) {
		errno = ENOENT; /* no binder answer or program not registered */
		return NULL;
	}
	sin.sin_port = htons(port);
	return g2m_rpc_client_create(&sin, prog, vers, proto_num);
}

/* ------------------------------------------------------------------ */
/* xdr_void: nothing to transfer, so success is the truthful answer.   */

G2M_EXPORT bool_t xdr_void(void)
{
	return G2M_TRUE;
}

/* ------------------------------------------------------------------ */
/* rpc(5) database lookup, glibc <rpc/netdb.h> semantics.             */

#define G2M_RPC_LINE_MAX 1024
#define G2M_RPC_STATIC_BUF 1024
#define G2M_RPC_MAX_ALIASES 128

/*
 * Fills result from the first matching entry.  *out is set to result on a
 * match and to NULL when the number is not found.  The return value is a
 * errno-style status (0, ERANGE, or the open error).
 */
static int g2m_rpc_lookup(int number, struct rpcent *result, char *buffer,
			 size_t buflen, struct rpcent **out)
{
	const char *path = getenv("G2M_RPC_FILE");
	char line[G2M_RPC_LINE_MAX];
	FILE *fp;

	if (out != NULL)
		*out = NULL;
	if (path == NULL || *path == '\0')
		path = "/etc/rpc";

	fp = fopen(path, "r");
	if (fp == NULL)
		return errno != 0 ? errno : ENOENT;

	while (fgets(line, sizeof line, fp) != NULL) {
		char *hash = strchr(line, '#');
		char *save = NULL;
		char *name, *numstr, *alias;
		char *aliasv[G2M_RPC_MAX_ALIASES];
		size_t alias_count = 0, alias_bytes = 0, name_len;
		size_t ptr_bytes, align, off, need;
		char *str;
		char **aliases;
		char *endp;
		long n;
		size_t i;

		if (hash != NULL)
			*hash = '\0';
		name = strtok_r(line, " \t\r\n", &save);
		if (name == NULL)
			continue;
		numstr = strtok_r(NULL, " \t\r\n", &save);
		if (numstr == NULL)
			continue;
		n = strtol(numstr, &endp, 10);
		if (endp == numstr || *endp != '\0')
			continue;
		if (n < (long)(-0x7fffffff - 1) || n > 0x7fffffffL)
			continue;
		if ((int)n != number)
			continue;

		while ((alias = strtok_r(NULL, " \t\r\n", &save)) != NULL) {
			if (alias_count == G2M_RPC_MAX_ALIASES)
				break;
			aliasv[alias_count++] = alias;
			alias_bytes += strlen(alias) + 1;
		}

		name_len = strlen(name) + 1;
		ptr_bytes = (alias_count + 1) * sizeof(char *);
		align = _Alignof(char *);
		off = (align - ((uintptr_t)buffer % align)) % align;
		need = off + ptr_bytes + name_len + alias_bytes;
		if (need > buflen) {
			fclose(fp);
			return ERANGE;
		}

		aliases = (char **)(buffer + off);
		str = (char *)(aliases + alias_count + 1);
		memcpy(str, name, name_len);
		result->r_name = str;
		str += name_len;
		for (i = 0; i < alias_count; i++) {
			size_t len = strlen(aliasv[i]) + 1;

			aliases[i] = str;
			memcpy(str, aliasv[i], len);
			str += len;
		}
		aliases[alias_count] = NULL;
		result->r_aliases = aliases;
		result->r_number = number;
		if (out != NULL)
			*out = result;
		fclose(fp);
		return 0;
	}

	fclose(fp);
	return 0;
}

/*
 * Classic non-reentrant API: the result lives in a static buffer and is
 * overwritten by the next call, exactly like glibc's getrpcbynumber.
 */
G2M_EXPORT struct rpcent *getrpcbynumber(int number)
{
	static struct {
		struct rpcent ent;
		char buf[G2M_RPC_STATIC_BUF];
	} st;
	struct rpcent *result = NULL;

	if (g2m_rpc_lookup(number, &st.ent, st.buf, sizeof st.buf, &result) != 0)
		return NULL;
	return result;
}

G2M_EXPORT int getrpcbynumber_r(int number, struct rpcent *result_buf,
				char *buffer, size_t buflen,
				struct rpcent **result)
{
	if (result == NULL)
		return EINVAL;
	*result = NULL;
	if (result_buf == NULL || buffer == NULL)
		return EINVAL;
	return g2m_rpc_lookup(number, result_buf, buffer, buflen, result);
}
