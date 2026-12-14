/*
 * glibc-linked tests for the service side of src/lib/rpc_compat.c.
 *
 * tests/rpc_compat.c drives the client half against a hand-written server.
 * This fixture does the reverse: it builds a real ONC RPC service with
 * svcudp_create()/svc_register(), sends crafted call messages over a UDP
 * socket, and runs them through svc_getreq_common(), checking the reply
 * bytes for success, procedure/program/version errors, bad credentials,
 * garbage arguments and malformed calls.  The dispatch function decodes its
 * arguments through the transport's xp_getargs/xp_freeargs.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

static int failures;

#define CHECK(cond) do {						\
	if (!(cond)) {							\
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);	\
		failures++;						\
	}								\
} while (0)

/* glibc-layout RPC types (<rpc/svc.h>, <rpc/rpc_msg.h>, ...). */
typedef int bool_t;
typedef bool_t (*xdrproc_t)(void *, void *, ...);
typedef struct SVCXPRT SVCXPRT;

struct opaque_auth {
	int oa_flavor;
	char *oa_base;
	unsigned int oa_length;
};

struct svc_req {
	unsigned long rq_prog;
	unsigned long rq_vers;
	unsigned long rq_proc;
	struct opaque_auth rq_cred;
	char *rq_clntcred;
	SVCXPRT *rq_xprt;
};

struct xp_ops {
	bool_t (*xp_recv)(SVCXPRT *, void *);
	int (*xp_stat)(SVCXPRT *);
	bool_t (*xp_getargs)(SVCXPRT *, xdrproc_t, char *);
	bool_t (*xp_reply)(SVCXPRT *, void *);
	bool_t (*xp_freeargs)(SVCXPRT *, xdrproc_t, char *);
	void (*xp_destroy)(SVCXPRT *);
};

struct SVCXPRT {
	int xp_sock;
	unsigned short xp_port;
	const struct xp_ops *xp_ops;
	int xp_addrlen;
	struct sockaddr_in xp_raddr;
	struct opaque_auth xp_verf;
	char *xp_p1;
	char *xp_p2;
	char xp_pad[256];
};

/* Symbol bindings: the fixture's libc keeps the Sun RPC entry points as
 * non-default compat symbols, so each one is versioned explicitly. */
extern void *g2m_test_svcudp_create(int);
extern SVCXPRT *g2m_test_svcudp_bufcreate(int, unsigned int, unsigned int);
extern int g2m_test_svcudp_enablecache(void *, unsigned long);
extern int g2m_test_svc_register(void *, unsigned long, unsigned long,
				void (*)(struct svc_req *, SVCXPRT *),
				unsigned long);
extern void g2m_test_svc_unregister(unsigned long, unsigned long);
extern void g2m_test_xprt_register(SVCXPRT *);
extern void g2m_test_xprt_unregister(SVCXPRT *);
extern void g2m_test_svc_getreq_common(const int);
extern void g2m_test_svc_getreq_poll(struct pollfd *, int);
extern struct pollfd *g2m_test_svc_pollfd;
extern int g2m_test_svc_max_pollfd;
extern int g2m_test_svc_sendreply(SVCXPRT *, xdrproc_t, char *);
extern void g2m_test_svcerr_decode(SVCXPRT *);
extern void g2m_test_svcerr_noproc(SVCXPRT *);
extern void g2m_test_svcerr_noprog(SVCXPRT *);
extern void g2m_test_svcerr_progvers(SVCXPRT *, unsigned long, unsigned long);
extern void g2m_test_svcerr_auth(SVCXPRT *, int);
extern void g2m_test_svcerr_systemerr(SVCXPRT *);
extern int g2m_test__rpc_dtablesize(void);
extern bool_t g2m_test_xdr_int(void *, int *, ...);

__asm__(".symver g2m_test_svcudp_create,svcudp_create@GLIBC_2.2.5");
__asm__(".symver g2m_test_svcudp_bufcreate,svcudp_bufcreate@GLIBC_2.2.5");
__asm__(".symver g2m_test_svcudp_enablecache,svcudp_enablecache@GLIBC_2.2.5");
__asm__(".symver g2m_test_svc_register,svc_register@GLIBC_2.2.5");
__asm__(".symver g2m_test_svc_unregister,svc_unregister@GLIBC_2.2.5");
__asm__(".symver g2m_test_xprt_register,xprt_register@GLIBC_2.2.5");
__asm__(".symver g2m_test_xprt_unregister,xprt_unregister@GLIBC_2.2.5");
__asm__(".symver g2m_test_svc_getreq_common,svc_getreq_common@GLIBC_2.2.5");
__asm__(".symver g2m_test_svc_getreq_poll,svc_getreq_poll@GLIBC_2.2.5");
__asm__(".symver g2m_test_svc_pollfd,svc_pollfd@GLIBC_2.2.5");
__asm__(".symver g2m_test_svc_max_pollfd,svc_max_pollfd@GLIBC_2.2.5");
__asm__(".symver g2m_test_svc_sendreply,svc_sendreply@GLIBC_2.2.5");
__asm__(".symver g2m_test_svcerr_decode,svcerr_decode@GLIBC_2.2.5");
__asm__(".symver g2m_test_svcerr_noproc,svcerr_noproc@GLIBC_2.2.5");
__asm__(".symver g2m_test_svcerr_noprog,svcerr_noprog@GLIBC_2.2.5");
__asm__(".symver g2m_test_svcerr_progvers,svcerr_progvers@GLIBC_2.2.5");
__asm__(".symver g2m_test_svcerr_auth,svcerr_auth@GLIBC_2.2.5");
__asm__(".symver g2m_test_svcerr_systemerr,svcerr_systemerr@GLIBC_2.2.5");
__asm__(".symver g2m_test__rpc_dtablesize,_rpc_dtablesize@GLIBC_2.2.5");
__asm__(".symver g2m_test_xdr_int,xdr_int@GLIBC_2.2.5");

#define svcudp_create g2m_test_svcudp_create
#define svcudp_enablecache g2m_test_svcudp_enablecache
#define svc_register g2m_test_svc_register
#define svc_unregister g2m_test_svc_unregister
#define svc_getreq_common g2m_test_svc_getreq_common
#define svc_sendreply g2m_test_svc_sendreply
#define svcerr_decode g2m_test_svcerr_decode
#define svcerr_noproc g2m_test_svcerr_noproc
#define svcerr_noprog g2m_test_svcerr_noprog
#define svcerr_progvers g2m_test_svcerr_progvers
#define svcerr_auth g2m_test_svcerr_auth
#define svcerr_systemerr g2m_test_svcerr_systemerr
#define _rpc_dtablesize g2m_test__rpc_dtablesize
#define xdr_int g2m_test_xdr_int

#define PROG 0x31230040UL
#define VERS 2UL

static SVCXPRT *xprt;
static int server_fd;
static int client_fd;
static struct sockaddr_in server_addr;

static int dispatch_calls;
static int dispatch_last_arg;
static int dispatch_getargs_failed;

/* Service procedure: proc 1 takes an int and returns it doubled; proc 2
 * reports a system error; anything else is an unknown procedure. */
static void dispatch(struct svc_req *rq, SVCXPRT *transp)
{
	int arg = 0;
	int out;

	dispatch_calls++;
	if (rq->rq_proc == 1) {
		if (!transp->xp_ops->xp_getargs(transp, (xdrproc_t)xdr_int,
					       (char *)&arg)) {
			dispatch_getargs_failed++;
			svcerr_decode(transp);
			return;
		}
		dispatch_last_arg = arg;
		out = arg * 2;
		CHECK(svc_sendreply(transp, (xdrproc_t)xdr_int,
				    (char *)&out) == 1);
		CHECK(transp->xp_ops->xp_freeargs(transp,
						  (xdrproc_t)xdr_int,
						  (char *)&arg) == 1);
	} else if (rq->rq_proc == 2) {
		svcerr_systemerr(transp);
	} else {
		svcerr_noproc(transp);
	}
}

static void put32(unsigned char **pp, uint32_t v)
{
	unsigned char *p = *pp;

	p[0] = (unsigned char)(v >> 24);
	p[1] = (unsigned char)(v >> 16);
	p[2] = (unsigned char)(v >> 8);
	p[3] = (unsigned char)v;
	*pp = p + 4;
}

static int get32(const unsigned char **pp, const unsigned char *end,
		 uint32_t *vp)
{
	const unsigned char *p = *pp;

	if ((size_t)(end - p) < 4)
		return -1;
	*vp = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	      ((uint32_t)p[2] << 8) | (uint32_t)p[3];
	*pp = p + 4;
	return 0;
}

/* Send a call.  CRED_FLAVOR 0 means AUTH_NULL; 1 sends a four byte
 * AUTH_UNIX-shaped credential.  WITH_ARG appends one int argument. */
static void send_call(uint32_t xid, uint32_t prog, uint32_t vers,
		      uint32_t proc, int with_arg, int arg, int cred_flavor)
{
	unsigned char buf[128], *p = buf;
	ssize_t n;

	put32(&p, xid);
	put32(&p, 0); /* CALL */
	put32(&p, 2); /* rpcvers */
	put32(&p, prog);
	put32(&p, vers);
	put32(&p, proc);
	if (cred_flavor == 0) {
		put32(&p, 0);
		put32(&p, 0);
	} else {
		put32(&p, (uint32_t)cred_flavor);
		put32(&p, 4);
		memcpy(p, "abcd", 4);
		p += 4;
	}
	put32(&p, 0); /* verifier: AUTH_NULL */
	put32(&p, 0);
	if (with_arg)
		put32(&p, (uint32_t)arg);
	n = send(client_fd, buf, (size_t)(p - buf), 0);
	CHECK(n == p - buf);
}

struct reply {
	uint32_t xid;
	uint32_t type;
	uint32_t rp_stat;
	uint32_t verf_flavor;
	uint32_t verf_len;
	uint32_t accept_stat;
	uint32_t low;
	uint32_t high;
	uint32_t reject_stat;
	uint32_t auth_why;
	uint32_t result;
	int has_vers;
	int has_auth;
	int has_result;
};

/* Receive and decode one reply; returns 0 on success. */
static int recv_reply(struct reply *r)
{
	unsigned char buf[512];
	const unsigned char *p = buf, *end;
	ssize_t n;

	memset(r, 0, sizeof *r);
	n = recv(client_fd, buf, sizeof buf, 0);
	if (n <= 0)
		return -1;
	end = buf + n;
	if (get32(&p, end, &r->xid) || get32(&p, end, &r->type) ||
	    get32(&p, end, &r->rp_stat))
		return -1;
	if (r->rp_stat == 0) { /* MSG_ACCEPTED */
		if (get32(&p, end, &r->verf_flavor) ||
		    get32(&p, end, &r->verf_len) ||
		    get32(&p, end, &r->accept_stat))
			return -1;
		if (r->accept_stat == 2) { /* PROG_MISMATCH */
			if (get32(&p, end, &r->low) ||
			    get32(&p, end, &r->high))
				return -1;
			r->has_vers = 1;
		} else if (r->accept_stat == 0) { /* SUCCESS */
			if (get32(&p, end, &r->result))
				return -1;
			r->has_result = 1;
		}
	} else { /* MSG_DENIED */
		if (get32(&p, end, &r->reject_stat))
			return -1;
		if (r->reject_stat == 1) { /* AUTH_ERROR */
			if (get32(&p, end, &r->auth_why))
				return -1;
			r->has_auth = 1;
		}
	}
	return 0;
}

/* Expect no reply (the call was rejected before a reply could form). */
static void expect_no_reply(void)
{
	struct reply r;

	CHECK(recv_reply(&r) == -1);
	CHECK(errno == EAGAIN || errno == EWOULDBLOCK);
}

static void test_setup(void)
{
	struct timeval tv = { 2, 0 };

	CHECK(_rpc_dtablesize() > 0);
	xprt = (SVCXPRT *)svcudp_create(-1);
	CHECK(xprt != NULL);
	if (xprt == NULL)
		return;
	server_fd = xprt->xp_sock;
	CHECK(server_fd >= 0);
	CHECK(xprt->xp_port != 0);
	CHECK(svcudp_enablecache(xprt, 16) == 1);
	CHECK(svcudp_enablecache(xprt, 0) == 0);

	memset(&server_addr, 0, sizeof server_addr);
	server_addr.sin_family = AF_INET;
	server_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	server_addr.sin_port = htons(xprt->xp_port);

	client_fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(client_fd >= 0);
	if (client_fd >= 0) {
		CHECK(connect(client_fd, (struct sockaddr *)&server_addr,
			      sizeof server_addr) == 0);
		setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &tv,
			   sizeof tv);
	}
	setsockopt(server_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
	CHECK(svc_register(xprt, PROG, VERS, dispatch, 0) == 1);
}

static void test_success(void)
{
	struct reply r;

	dispatch_calls = 0;
	send_call(0x11111111, PROG, VERS, 1, 1, 21, 0);
	svc_getreq_common(server_fd);
	CHECK(dispatch_calls == 1);
	CHECK(dispatch_last_arg == 21);
	CHECK(recv_reply(&r) == 0);
	CHECK(r.xid == 0x11111111);
	CHECK(r.type == 1); /* REPLY */
	CHECK(r.rp_stat == 0); /* MSG_ACCEPTED */
	CHECK(r.verf_flavor == 0 && r.verf_len == 0);
	CHECK(r.accept_stat == 0); /* SUCCESS */
	CHECK(r.has_result && r.result == 42);
}

static void test_errors(void)
{
	struct reply r;

	/* Unknown procedure inside a registered program. */
	send_call(0x22222222, PROG, VERS, 99, 0, 0, 0);
	svc_getreq_common(server_fd);
	CHECK(recv_reply(&r) == 0);
	CHECK(r.xid == 0x22222222);
	CHECK(r.accept_stat == 3); /* PROC_UNAVAIL */

	/* Registered program, wrong version: mismatch reports the range. */
	send_call(0x33333333, PROG, VERS + 1, 1, 0, 0, 0);
	svc_getreq_common(server_fd);
	CHECK(recv_reply(&r) == 0);
	CHECK(r.accept_stat == 2); /* PROG_MISMATCH */
	CHECK(r.has_vers && r.low == VERS && r.high == VERS);

	/* Unregistered program. */
	send_call(0x44444444, PROG + 1, VERS, 1, 0, 0, 0);
	svc_getreq_common(server_fd);
	CHECK(recv_reply(&r) == 0);
	CHECK(r.accept_stat == 1); /* PROG_UNAVAIL */

	/* Unsupported credential flavor: denied with AUTH_TOOWEAK. */
	send_call(0x55555555, PROG, VERS, 1, 0, 0, 1);
	svc_getreq_common(server_fd);
	CHECK(recv_reply(&r) == 0);
	CHECK(r.rp_stat == 1); /* MSG_DENIED */
	CHECK(r.has_auth && r.reject_stat == 1 && r.auth_why == 5);

	/* Arguments that do not decode: the dispatch sees garbage args. */
	dispatch_getargs_failed = 0;
	send_call(0x66666666, PROG, VERS, 1, 0, 0, 0);
	svc_getreq_common(server_fd);
	CHECK(dispatch_getargs_failed == 1);
	CHECK(recv_reply(&r) == 0);
	CHECK(r.accept_stat == 4); /* GARBAGE_ARGS */

	/* System error reply. */
	send_call(0x77777777, PROG, VERS, 2, 0, 0, 0);
	svc_getreq_common(server_fd);
	CHECK(recv_reply(&r) == 0);
	CHECK(r.accept_stat == 5); /* SYSTEM_ERR */
}

static void test_malformed(void)
{
	unsigned char buf[128] = { 0 };
	struct reply r;

	/* A datagram shorter than the fixed call header is dropped. */
	CHECK(send(client_fd, buf, sizeof buf, 0) == (ssize_t)sizeof buf);
	svc_getreq_common(server_fd);
	expect_no_reply();

	/* A truncated message type is dropped as well. */
	{
		unsigned char *p = buf;

		put32(&p, 0x88888888);
		put32(&p, 1); /* REPLY, not CALL */
		CHECK(send(client_fd, buf, 8, 0) == 8);
		svc_getreq_common(server_fd);
		expect_no_reply();
	}

	/* A call header that stops after the RPC version fails decoding. */
	{
		unsigned char *p = buf;

		put32(&p, 0x99999999);
		put32(&p, 0);
		put32(&p, 2);
		CHECK(send(client_fd, buf, (size_t)(p - buf), 0) ==
		      p - buf);
		svc_getreq_common(server_fd);
		expect_no_reply();
	}

	/* Descriptors outside the transport table are ignored. */
	svc_getreq_common(-1);
	svc_getreq_common(1 << 20);
	(void)r;
}

static void other_dispatch(struct svc_req *rq, SVCXPRT *transp)
{
	(void)rq;
	(void)transp;
}

static void test_registration(void)
{
	struct reply r;

	/* Registering the same program/version with another dispatcher
	 * fails; the existing binding stays usable. */
	CHECK(svc_register(xprt, PROG, VERS, dispatch, 0) == 1);
	CHECK(svc_register(xprt, PROG, VERS, other_dispatch, 0) == 0);
	CHECK(svc_register(xprt, PROG, VERS, NULL, 0) == 0);

	svc_unregister(PROG, VERS);
	svc_unregister(PROG, VERS); /* idempotent */

	send_call(0xaaaaaaaa, PROG, VERS, 1, 1, 1, 0);
	svc_getreq_common(server_fd);
	CHECK(recv_reply(&r) == 0);
	CHECK(r.accept_stat == 1); /* PROG_UNAVAIL after unregister */
}

static int transport_status_calls;

static int count_transport_status(SVCXPRT *transp)
{
	(void)transp;
	transport_status_calls++;
	return 2; /* XPRT_IDLE */
}

static void detach_transport(struct svc_req *rq, SVCXPRT *transp)
{
	(void)rq;
	g2m_test_xprt_unregister(transp);
}

static void test_poll_registration(void)
{
	const struct xp_ops *ops = xprt->xp_ops;
	struct xp_ops observed = *ops;
	int ready, slots = g2m_test_svc_max_pollfd;

	g2m_test_xprt_register(xprt);
	CHECK(g2m_test_svc_max_pollfd == slots);
	observed.xp_stat = count_transport_status;
	xprt->xp_ops = &observed;
	CHECK(svc_register(xprt, PROG, VERS, detach_transport, 0) == 1);
	send_call(0xbbbbbbbb, PROG, VERS, 1, 0, 0, 0);
	ready = poll(g2m_test_svc_pollfd, (nfds_t)g2m_test_svc_max_pollfd, 1000);
	CHECK(ready == 1);
	if (ready > 0)
		g2m_test_svc_getreq_poll(g2m_test_svc_pollfd, ready);
	CHECK(transport_status_calls == 0);
	xprt->xp_ops = ops;
	svc_unregister(PROG, VERS);
}

int main(void)
{
	SVCXPRT *too_large;

	setvbuf(stdout, NULL, _IONBF, 0);
	errno = 0;
	too_large = g2m_test_svcudp_bufcreate(-1, UINT_MAX, UINT_MAX);
	CHECK(too_large == NULL && errno == EOVERFLOW);
	if (too_large != NULL)
		too_large->xp_ops->xp_destroy(too_large);
	test_setup();
	if (xprt != NULL) {
		test_success();
		test_errors();
		test_malformed();
		test_registration();
		test_poll_registration();
		xprt->xp_ops->xp_destroy(xprt);
	}
	if (client_fd >= 0)
		close(client_fd);

	if (failures != 0) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	puts("rpc_svc OK");
	return 0;
}
