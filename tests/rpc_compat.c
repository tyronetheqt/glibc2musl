/*
 * glibc-linked tests for src/lib/rpc_compat.c.
 *
 * The test is built against the glibc sysroot and executed through the musl
 * loader stub with the shim preloaded, so the clnt_create, xdr and
 * getrpcbynumber calls resolve to the shim.  No RPC result is mocked: the
 * test forks a tiny real ONC RPC server on loopback (UDP and TCP), points the
 * client at it with the G2M_RPCBIND_PORT test hook, performs the portmapper
 * GETPORT exchange, then performs a PMAPPROC_DUMP call whose pmap list is
 * decoded by the shim's xdr_pmaplist.  getrpcbynumber is tested against a real
 * rpc(5) fixture file through G2M_RPC_FILE.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

#define CHECK(cond) do {						\
	if (!(cond)) {							\
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);	\
		failures++;						\
	}								\
} while (0)

/* ------------------------------------------------------------------ */
/* glibc-layout RPC types needed to drive the shim's CLIENT vtable.    */

typedef int bool_t;
typedef bool_t (*xdrproc_t)(void *, void *, ...);
typedef struct CLIENT CLIENT;

struct CLIENT {
	void *cl_auth;
	struct clnt_ops {
		int (*cl_call)(CLIENT *, unsigned long, xdrproc_t, void *,
			       xdrproc_t, void *, struct timeval);
		void (*cl_abort)(void);
		void (*cl_geterr)(CLIENT *, void *);
		int (*cl_freeres)(CLIENT *, xdrproc_t, void *);
		void (*cl_destroy)(CLIENT *);
		int (*cl_control)(CLIENT *, int, char *);
	} *cl_ops;
	void *cl_private;
};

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

_Static_assert(offsetof(CLIENT, cl_ops) == 8, "glibc x86-64 CLIENT layout");
_Static_assert(sizeof(struct pmap) == 32, "glibc x86-64 pmap layout");
_Static_assert(sizeof(struct pmaplist) == 40, "glibc x86-64 pmaplist layout");
_Static_assert(offsetof(struct pmaplist, pml_next) == 32,
	       "glibc x86-64 pmaplist layout");

/*
 * glibc 2.41 keeps the SunRPC entry points as non-default GLIBC_2.2.5 compat
 * symbols, so an ordinary unversioned reference cannot link against libc.
 * Reference the compat versions explicitly (as lsof references the TIRPC
 * versions); at run time the musl loader matches them to the shim's
 * unversioned definitions, just as it does for libselinux's getpidcon.
 */
extern CLIENT *g2m_test_clnt_create(const char *, unsigned long,
				    unsigned long, const char *);
extern int g2m_test_xdr_void(void);
extern int g2m_test_xdr_pmaplist(void *, void *);

__asm__(".symver g2m_test_clnt_create,clnt_create@GLIBC_2.2.5");
__asm__(".symver g2m_test_xdr_void,xdr_void@GLIBC_2.2.5");
__asm__(".symver g2m_test_xdr_pmaplist,xdr_pmaplist@GLIBC_2.2.5");

#define clnt_create g2m_test_clnt_create
#define xdr_void g2m_test_xdr_void
#define xdr_pmaplist g2m_test_xdr_pmaplist

/* ------------------------------------------------------------------ */
/* Minimal XDR helpers for the test-side RPC server.                   */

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

static int skip_opaque(const unsigned char **pp, const unsigned char *end,
		       uint32_t len)
{
	uint64_t padded = ((uint64_t)len + 3u) & ~(uint64_t)3u;

	if ((uint64_t)(end - *pp) < padded)
		return -1;
	*pp += padded;
	return 0;
}

static void put_reply_head(unsigned char **o, uint32_t xid,
			   uint32_t accept_stat)
{
	put32(o, xid);
	put32(o, 1); /* REPLY */
	put32(o, 0); /* MSG_ACCEPTED */
	put32(o, 0); /* verifier flavor AUTH_NULL */
	put32(o, 0); /* verifier length */
	put32(o, accept_stat);
}

/*
 * Decodes one RPC call and writes a matching reply.  Returns 0 when a reply
 * was produced.  Only the portmapper procedures used by the shim are
 * implemented; the pmap list is fixed test data.
 */
static int handle_call(const unsigned char *buf, size_t len,
		       unsigned char *out, size_t *outlen,
		       unsigned short service_port)
{
	const unsigned char *p = buf, *end = buf + len;
	unsigned char *o = out;
	uint32_t xid, type, rpcvers, prog, vers, proc;
	uint32_t flavor, alen, vflavor, vlen;

	if (get32(&p, end, &xid) || get32(&p, end, &type) ||
	    get32(&p, end, &rpcvers) || get32(&p, end, &prog) ||
	    get32(&p, end, &vers) || get32(&p, end, &proc))
		return -1;
	if (type != 0 || rpcvers != 2 || prog != 100000 || vers != 2)
		return -1;
	if (get32(&p, end, &flavor) || get32(&p, end, &alen) ||
	    skip_opaque(&p, end, alen))
		return -1;
	if (get32(&p, end, &vflavor) || get32(&p, end, &vlen) ||
	    skip_opaque(&p, end, vlen))
		return -1;

	if (proc == 3) { /* PMAPPROC_GETPORT */
		uint32_t a, b, c, d;

		if (get32(&p, end, &a) || get32(&p, end, &b) ||
		    get32(&p, end, &c) || get32(&p, end, &d))
			return -1;
		put_reply_head(&o, xid, 0);
		put32(&o, service_port);
	} else if (proc == 4) { /* PMAPPROC_DUMP */
		put_reply_head(&o, xid, 0);
		put32(&o, 1);
		put32(&o, 100000);
		put32(&o, 2);
		put32(&o, 6); /* IPPROTO_TCP */
		put32(&o, 111);
		put32(&o, 1);
		put32(&o, 100003);
		put32(&o, 3);
		put32(&o, 17); /* IPPROTO_UDP */
		put32(&o, 2049);
		put32(&o, 0);
	} else {
		put_reply_head(&o, xid, 3); /* PROC_UNAVAIL */
	}
	*outlen = (size_t)(o - out);
	return 0;
}

static int read_full(int fd, void *buf, size_t len)
{
	char *p = buf;

	while (len > 0) {
		ssize_t n = read(fd, p, len);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (n == 0)
			return -1;
		p += n;
		len -= (size_t)n;
	}
	return 0;
}

static int write_full(int fd, const void *buf, size_t len)
{
	const char *p = buf;

	while (len > 0) {
		ssize_t n = write(fd, p, len);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		p += n;
		len -= (size_t)n;
	}
	return 0;
}

static void serve_udp(int fd, unsigned short service_port)
{
	unsigned char buf[8192], out[8192];

	for (;;) {
		struct sockaddr_in peer;
		socklen_t peerlen = sizeof peer;
		ssize_t n = recvfrom(fd, buf, sizeof buf, 0,
				     (struct sockaddr *)&peer, &peerlen);
		size_t olen;

		if (n < 0) {
			if (errno == EINTR)
				continue;
			_exit(0);
		}
		if (n == 0)
			continue;
		if (handle_call(buf, (size_t)n, out, &olen, service_port) == 0)
			(void)sendto(fd, out, olen, 0,
				     (struct sockaddr *)&peer, peerlen);
	}
}

static void serve_tcp(int fd, unsigned short service_port)
{
	unsigned char buf[8192], out[8192];

	for (;;) {
		int c = accept(fd, NULL, NULL);

		if (c < 0) {
			if (errno == EINTR)
				continue;
			_exit(0);
		}
		for (;;) {
			uint32_t hdr, flen;
			size_t olen;

			if (read_full(c, &hdr, sizeof hdr) != 0)
				break;
			hdr = ntohl(hdr);
			flen = hdr & 0x7fffffffu;
			if (!(hdr & 0x80000000u) || flen > sizeof buf)
				break;
			if (read_full(c, buf, flen) != 0)
				break;
			if (handle_call(buf, flen, out, &olen, service_port) != 0)
				break;
			hdr = htonl(0x80000000u | (uint32_t)olen);
			if (write_full(c, &hdr, sizeof hdr) != 0 ||
			    write_full(c, out, olen) != 0)
				break;
		}
		close(c);
	}
}

struct server {
	int fd;
	int proto;
	unsigned short port;
	pid_t pid;
};

static int server_start(struct server *s, int proto)
{
	struct sockaddr_in addr;
	socklen_t alen = sizeof addr;
	int fd, one = 1;

	memset(s, 0, sizeof *s);
	fd = socket(AF_INET, proto == IPPROTO_UDP ? SOCK_DGRAM : SOCK_STREAM,
		    proto);
	if (fd < 0)
		return -1;
	(void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
	memset(&addr, 0, sizeof addr);
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr.sin_port = 0;
	if (bind(fd, (struct sockaddr *)&addr, sizeof addr) < 0 ||
	    getsockname(fd, (struct sockaddr *)&addr, &alen) < 0) {
		close(fd);
		return -1;
	}
	if (proto == IPPROTO_TCP && listen(fd, 4) < 0) {
		close(fd);
		return -1;
	}
	s->fd = fd;
	s->proto = proto;
	s->port = ntohs(addr.sin_port);
	s->pid = fork();
	if (s->pid < 0) {
		close(fd);
		return -1;
	}
	if (s->pid == 0) {
		if (proto == IPPROTO_UDP)
			serve_udp(fd, s->port);
		else
			serve_tcp(fd, s->port);
		_exit(0);
	}
	return 0;
}

static void server_stop(struct server *s)
{
	if (s->pid > 0) {
		kill(s->pid, SIGTERM);
		while (waitpid(s->pid, NULL, 0) < 0 && errno == EINTR)
			;
	}
	if (s->fd >= 0)
		close(s->fd);
}

/* ------------------------------------------------------------------ */
/* Test cases.                                                       */

static void test_xdr_void(void)
{
	CHECK(xdr_void() == 1);
}

static void test_getrpc(void)
{
	char path[] = "/tmp/opencode/rpc_compat_XXXXXX";
	const char *fixture =
		"# rpc fixture\n"
		"portmapper 100000 portmap sunrpc\n"
		"nfs 100003 nfsprog\n";
	struct rpcent *e;
	struct rpcent rb, *rp;
	char buf[512];
	int fd;

	fd = mkstemp(path);
	if (fd < 0) {
		strcpy(path, "/tmp/rpc_compat_XXXXXX");
		fd = mkstemp(path);
	}
	CHECK(fd >= 0);
	if (fd < 0)
		return;
	CHECK(write(fd, fixture, strlen(fixture)) == (ssize_t)strlen(fixture));
	close(fd);
	CHECK(setenv("G2M_RPC_FILE", path, 1) == 0);

	e = getrpcbynumber(100000);
	CHECK(e != NULL);
	if (e != NULL) {
		CHECK(strcmp(e->r_name, "portmapper") == 0);
		CHECK(e->r_number == 100000);
		CHECK(e->r_aliases != NULL);
		if (e->r_aliases != NULL) {
			CHECK(strcmp(e->r_aliases[0], "portmap") == 0);
			CHECK(strcmp(e->r_aliases[1], "sunrpc") == 0);
			CHECK(e->r_aliases[2] == NULL);
		}
	}
	CHECK(getrpcbynumber(424242) == NULL);

	/* The classic API reuses one static result buffer. */
	e = getrpcbynumber(100003);
	CHECK(e != NULL && strcmp(e->r_name, "nfs") == 0);
	e = getrpcbynumber(100000);
	CHECK(e != NULL && strcmp(e->r_name, "portmapper") == 0);

	rp = NULL;
	CHECK(getrpcbynumber_r(100003, &rb, buf, sizeof buf, &rp) == 0);
	CHECK(rp == &rb);
	CHECK(strcmp(rb.r_name, "nfs") == 0);

	rp = (struct rpcent *)1;
	CHECK(getrpcbynumber_r(100003, &rb, buf, 4, &rp) == ERANGE);
	CHECK(rp == NULL);

	rp = (struct rpcent *)1;
	CHECK(getrpcbynumber_r(424242, &rb, buf, sizeof buf, &rp) == 0);
	CHECK(rp == NULL);

	unsetenv("G2M_RPC_FILE");
	unlink(path);
}

static void test_rpc(const char *proto, int proto_num)
{
	struct server s;
	struct pmaplist *list = NULL;
	struct timeval tv = { 5, 0 };
	char portstr[16];
	CLIENT *cl;
	int stat;

	if (server_start(&s, proto_num) != 0) {
		CHECK(0);
		return;
	}
	snprintf(portstr, sizeof portstr, "%u", (unsigned)s.port);
	CHECK(setenv("G2M_RPCBIND_PORT", portstr, 1) == 0);

	cl = clnt_create("127.0.0.1", 100000UL, 2UL, proto);
	if (cl == NULL)
		printf("FAIL clnt_create(%s): errno=%d (%s)\n",
		       proto, errno, strerror(errno));
	CHECK(cl != NULL);
	if (cl != NULL) {
		stat = cl->cl_ops->cl_call(cl, 4,
					   (xdrproc_t)xdr_void, NULL,
					   (xdrproc_t)xdr_pmaplist, &list, tv);
		CHECK(stat == 0);
		CHECK(list != NULL);
		if (list != NULL) {
			CHECK(list->pml_map.pm_prog == 100000UL);
			CHECK(list->pml_map.pm_vers == 2UL);
			CHECK(list->pml_map.pm_prot == 6UL);
			CHECK(list->pml_map.pm_port == 111UL);
			CHECK(list->pml_next != NULL);
			if (list->pml_next != NULL) {
				CHECK(list->pml_next->pml_map.pm_prog == 100003UL);
				CHECK(list->pml_next->pml_map.pm_vers == 3UL);
				CHECK(list->pml_next->pml_map.pm_prot == 17UL);
				CHECK(list->pml_next->pml_map.pm_port == 2049UL);
				CHECK(list->pml_next->pml_next == NULL);
			}
		}
		/* XDR_FREE path: releases the decoded list. */
		CHECK(cl->cl_ops->cl_freeres(cl, (xdrproc_t)xdr_pmaplist,
					     &list) == 1);
		CHECK(list == NULL);
		cl->cl_ops->cl_destroy(cl);
	}

	unsetenv("G2M_RPCBIND_PORT");
	server_stop(&s);
}

static void test_unsupported(void)
{
	CLIENT *cl;

	errno = 0;
	cl = clnt_create("127.0.0.1", 100000UL, 2UL, "sctp");
	CHECK(cl == NULL);
	CHECK(errno == EPFNOSUPPORT);

	errno = 0;
	cl = clnt_create("127.0.0.1", 100000UL, 2UL, "unix");
	CHECK(cl == NULL);
	CHECK(errno == ENOTSUP);
}

int main(void)
{
	test_xdr_void();
	test_getrpc();
	test_rpc("udp", IPPROTO_UDP);
	test_rpc("tcp", IPPROTO_TCP);
	test_unsupported();

	if (failures != 0) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	puts("rpc_compat OK");
	return 0;
}
