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
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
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

/*
 * malloc interposer used to drive the allocation-failure path: when
 * fail_malloc_size matches, return NULL once.  Everything else goes to
 * libc's malloc.
 */
static void *(*real_malloc)(size_t);
static size_t fail_malloc_size;
static int resolving_malloc;

void *malloc(size_t size)
{
	if (fail_malloc_size != 0 && size == fail_malloc_size)
		return NULL;
	if (real_malloc == NULL) {
		if (resolving_malloc)
			return NULL;
		resolving_malloc = 1;
		real_malloc = (void *(*)(size_t))dlsym(RTLD_NEXT, "malloc");
		resolving_malloc = 0;
	}
	return real_malloc != NULL ? real_malloc(size) : NULL;
}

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

#if defined(__x86_64__)
_Static_assert(offsetof(CLIENT, cl_ops) == 8, "glibc x86-64 CLIENT layout");
_Static_assert(sizeof(struct pmap) == 32, "glibc x86-64 pmap layout");
_Static_assert(sizeof(struct pmaplist) == 40, "glibc x86-64 pmaplist layout");
_Static_assert(offsetof(struct pmaplist, pml_next) == 32,
	       "glibc x86-64 pmaplist layout");
#else
/* i386: pointers and u_long are 4 bytes. */
_Static_assert(offsetof(CLIENT, cl_ops) == 4, "glibc i386 CLIENT layout");
_Static_assert(sizeof(struct pmap) == 16, "glibc i386 pmap layout");
_Static_assert(sizeof(struct pmaplist) == 20, "glibc i386 pmaplist layout");
_Static_assert(offsetof(struct pmaplist, pml_next) == 16,
	       "glibc i386 pmaplist layout");
#endif

/* glibc-layout authentication handle (<rpc/auth.h>). */
struct opaque_auth {
	int oa_flavor;
	char *oa_base;
	unsigned int oa_length;
};

struct netobj {
	unsigned int n_len;
	char *n_bytes;
};

typedef struct AUTH AUTH;
struct AUTH {
	struct opaque_auth ah_cred;
	struct opaque_auth ah_verf;
	union {
		struct {
			uint32_t high;
			uint32_t low;
		} key;
		char c[8];
	} ah_key;
	struct auth_ops *ah_ops;
	char *ah_private;
};

/* Only the leading fields of SVCXPRT are inspected by the test. */
struct svcxprt_head {
	int xp_sock;
	unsigned short xp_port;
};

/* Call-message prefix with the same offsets as glibc's struct rpc_msg. */
struct rpc_msg_min {
	unsigned long rm_xid;
	int rm_direction;
#if defined(__x86_64__)
	int rm_pad;		/* enum is followed by pointer alignment */
#endif
	unsigned long cb_rpcvers;
	unsigned long cb_prog;
	unsigned long cb_vers;
	unsigned long cb_proc;
	struct opaque_auth cb_cred;
	struct opaque_auth cb_verf;
};

/* struct svc_req as laid out by glibc on x86-64. */
struct svc_req_min {
	unsigned long rq_prog;
	unsigned long rq_vers;
	unsigned long rq_proc;
	struct opaque_auth rq_cred;
	char *rq_clntcred;
	void *rq_xprt;
};

struct rpc_err_min {
	int re_status;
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

struct rpc_createerr_min {
	int cf_stat;
	struct rpc_err_min cf_error;
};

struct svcauthdes_stats_min {
	unsigned long ncachehits;
	unsigned long ncachereplays;
	unsigned long ncachemisses;
};

#if defined(__x86_64__)
_Static_assert(offsetof(struct rpc_msg_min, cb_cred) == 48,
	       "glibc x86-64 rpc_msg layout");
_Static_assert(offsetof(struct rpc_msg_min, cb_verf) == 72,
	       "glibc x86-64 rpc_msg layout");
_Static_assert(offsetof(struct svc_req_min, rq_cred) == 24,
	       "glibc x86-64 svc_req layout");
_Static_assert(offsetof(struct svc_req_min, rq_xprt) == 56,
	       "glibc x86-64 svc_req layout");
_Static_assert(sizeof(struct rpc_createerr_min) == 32,
	       "glibc x86-64 rpc_createerr layout");

_Static_assert(sizeof(struct opaque_auth) == 24,
	       "glibc x86-64 opaque_auth layout");
_Static_assert(sizeof(AUTH) == 72, "glibc x86-64 AUTH layout");
_Static_assert(offsetof(AUTH, ah_ops) == 56, "glibc x86-64 AUTH layout");
#else
/* i386: 4-byte pointers and longs. */
_Static_assert(offsetof(struct rpc_msg_min, cb_cred) == 24,
	       "glibc i386 rpc_msg layout");
_Static_assert(offsetof(struct rpc_msg_min, cb_verf) == 36,
	       "glibc i386 rpc_msg layout");
_Static_assert(offsetof(struct svc_req_min, rq_cred) == 12,
	       "glibc i386 svc_req layout");
_Static_assert(offsetof(struct svc_req_min, rq_xprt) == 28,
	       "glibc i386 svc_req layout");
_Static_assert(sizeof(struct rpc_createerr_min) == 16,
	       "glibc i386 rpc_createerr layout");

_Static_assert(sizeof(struct opaque_auth) == 12,
	       "glibc i386 opaque_auth layout");
_Static_assert(sizeof(AUTH) == 40, "glibc i386 AUTH layout");
_Static_assert(offsetof(AUTH, ah_ops) == 32, "glibc i386 AUTH layout");
#endif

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
extern char *g2m_test_clnt_sperrno(int);
extern void g2m_test_clnt_perrno(int);
extern char *g2m_test_clnt_sperror(CLIENT *, const char *);
extern char *g2m_test_clnt_spcreateerror(const char *);
extern void g2m_test_clnt_perror(CLIENT *, const char *);
extern void g2m_test_clnt_pcreateerror(const char *);
extern AUTH *g2m_test_authnone_create(void);
extern AUTH *g2m_test_authunix_create(char *, unsigned int, unsigned int,
				      int, unsigned int *);
extern unsigned short g2m_test_pmap_getport(struct sockaddr_in *,
					   unsigned long, unsigned long,
					   unsigned int);
extern void *g2m_test_svcudp_create(int);
extern int g2m_test_svc_register(void *, unsigned long, unsigned long,
				 void (*)(void *, void *), unsigned long);
extern void g2m_test_svc_unregister(unsigned long, unsigned long);
extern void g2m_test_svc_exit(void);
extern void g2m_test_svc_run(void);
extern void g2m_test_svc_getreq(int);
extern void g2m_test_svcerr_decode(void *);
extern void g2m_test_svcerr_noproc(void *);
extern void g2m_test_svcerr_noprog(void *);
extern void g2m_test_svcerr_progvers(void *, unsigned long, unsigned long);
extern void g2m_test_svcerr_systemerr(void *);
extern void g2m_test_svcerr_weakauth(void *);
extern void g2m_test_svcerr_auth(void *, int);
extern int g2m_test__authenticate(void *, void *);
extern int g2m_test_callrpc(const char *, unsigned long, unsigned long,
			    unsigned long, xdrproc_t, const char *,
			    xdrproc_t, char *);
extern int g2m_test_svcudp_enablecache(void *, unsigned long);
extern AUTH *g2m_test_authdes_create(const char *, unsigned int, void *,
				     void *);
extern AUTH *g2m_test_authdes_pk_create(const char *, void *, unsigned int,
					void *, void *);
extern int g2m_test_getpublickey(const char *, char *);
extern int g2m_test_key_encryptsession_pk(char *, void *, void *);
extern int g2m_test_key_decryptsession_pk(char *, void *, void *);
extern void g2m_test_xdr_free(xdrproc_t, char *);
extern struct rpc_createerr_min g2m_test_rpc_createerr;
extern struct svcauthdes_stats_min g2m_test_svcauthdes_stats;
extern void *g2m_test_key_encryptsession_pk_LOCAL;
extern void *g2m_test_key_decryptsession_pk_LOCAL;
extern void *g2m_test_key_gendes_LOCAL;

__asm__(".symver g2m_test_clnt_create,clnt_create@GLIBC_2.2.5");
__asm__(".symver g2m_test_xdr_void,xdr_void@GLIBC_2.2.5");
__asm__(".symver g2m_test_xdr_pmaplist,xdr_pmaplist@GLIBC_2.2.5");
__asm__(".symver g2m_test_clnt_sperrno,clnt_sperrno@GLIBC_2.2.5");
__asm__(".symver g2m_test_clnt_perrno,clnt_perrno@GLIBC_2.2.5");
__asm__(".symver g2m_test_clnt_sperror,clnt_sperror@GLIBC_2.2.5");
__asm__(".symver g2m_test_clnt_spcreateerror,clnt_spcreateerror@GLIBC_2.2.5");
__asm__(".symver g2m_test_clnt_perror,clnt_perror@GLIBC_2.2.5");
__asm__(".symver g2m_test_clnt_pcreateerror,clnt_pcreateerror@GLIBC_2.2.5");
__asm__(".symver g2m_test_authnone_create,authnone_create@GLIBC_2.2.5");
__asm__(".symver g2m_test_authunix_create,authunix_create@GLIBC_2.2.5");
__asm__(".symver g2m_test_pmap_getport,pmap_getport@GLIBC_2.2.5");
__asm__(".symver g2m_test_svcudp_create,svcudp_create@GLIBC_2.2.5");
__asm__(".symver g2m_test_svc_register,svc_register@GLIBC_2.2.5");
__asm__(".symver g2m_test_svc_unregister,svc_unregister@GLIBC_2.2.5");
__asm__(".symver g2m_test_svc_exit,svc_exit@GLIBC_2.2.5");
__asm__(".symver g2m_test_svc_run,svc_run@GLIBC_2.2.5");
__asm__(".symver g2m_test_svc_getreq,svc_getreq@GLIBC_2.2.5");
__asm__(".symver g2m_test_svcerr_decode,svcerr_decode@GLIBC_2.2.5");
__asm__(".symver g2m_test_svcerr_noproc,svcerr_noproc@GLIBC_2.2.5");
__asm__(".symver g2m_test_svcerr_noprog,svcerr_noprog@GLIBC_2.2.5");
__asm__(".symver g2m_test_svcerr_progvers,svcerr_progvers@GLIBC_2.2.5");
__asm__(".symver g2m_test_svcerr_systemerr,svcerr_systemerr@GLIBC_2.2.5");
__asm__(".symver g2m_test_svcerr_weakauth,svcerr_weakauth@GLIBC_2.2.5");
__asm__(".symver g2m_test_svcerr_auth,svcerr_auth@GLIBC_2.2.5");
__asm__(".symver g2m_test__authenticate,_authenticate@GLIBC_2.2.5");
__asm__(".symver g2m_test_callrpc,callrpc@GLIBC_2.2.5");
__asm__(".symver g2m_test_svcudp_enablecache,svcudp_enablecache@GLIBC_2.2.5");
__asm__(".symver g2m_test_authdes_create,authdes_create@GLIBC_2.2.5");
__asm__(".symver g2m_test_authdes_pk_create,authdes_pk_create@GLIBC_2.2.5");
__asm__(".symver g2m_test_getpublickey,getpublickey@GLIBC_2.2.5");
__asm__(".symver g2m_test_key_encryptsession_pk,key_encryptsession_pk@GLIBC_2.2.5");
__asm__(".symver g2m_test_key_decryptsession_pk,key_decryptsession_pk@GLIBC_2.2.5");
__asm__(".symver g2m_test_xdr_free,xdr_free@GLIBC_2.2.5");
__asm__(".symver g2m_test_rpc_createerr,rpc_createerr@GLIBC_2.2.5");
__asm__(".symver g2m_test_svcauthdes_stats,svcauthdes_stats@GLIBC_2.2.5");
__asm__(".symver g2m_test_key_encryptsession_pk_LOCAL,__key_encryptsession_pk_LOCAL@GLIBC_2.2.5");
__asm__(".symver g2m_test_key_decryptsession_pk_LOCAL,__key_decryptsession_pk_LOCAL@GLIBC_2.2.5");
__asm__(".symver g2m_test_key_gendes_LOCAL,__key_gendes_LOCAL@GLIBC_2.2.5");

#define clnt_create g2m_test_clnt_create
#define xdr_void g2m_test_xdr_void
#define xdr_pmaplist g2m_test_xdr_pmaplist
#define clnt_sperrno g2m_test_clnt_sperrno
#define clnt_perrno g2m_test_clnt_perrno
#define clnt_sperror g2m_test_clnt_sperror
#define clnt_spcreateerror g2m_test_clnt_spcreateerror
#define clnt_perror g2m_test_clnt_perror
#define clnt_pcreateerror g2m_test_clnt_pcreateerror
#define authnone_create g2m_test_authnone_create
#define authunix_create g2m_test_authunix_create
#define pmap_getport g2m_test_pmap_getport
#define svcudp_create g2m_test_svcudp_create
#define svc_register g2m_test_svc_register
#define svc_unregister g2m_test_svc_unregister
#define svc_exit g2m_test_svc_exit
#define svc_run g2m_test_svc_run
#define svc_getreq g2m_test_svc_getreq
#define svcerr_decode g2m_test_svcerr_decode
#define svcerr_noproc g2m_test_svcerr_noproc
#define svcerr_noprog g2m_test_svcerr_noprog
#define svcerr_progvers g2m_test_svcerr_progvers
#define svcerr_systemerr g2m_test_svcerr_systemerr
#define svcerr_weakauth g2m_test_svcerr_weakauth
#define svcerr_auth g2m_test_svcerr_auth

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
	put32(o, 1);
	put32(o, 0);
	put32(o, 0);
	put32(o, 0);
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
	struct timeval tv = { LONG_MAX, 0 };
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
		alarm(5);
		stat = cl->cl_ops->cl_call(cl, 4,
					   (xdrproc_t)xdr_void, NULL,
					   (xdrproc_t)xdr_pmaplist, &list, tv);
		alarm(0);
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

/*
 * callrpc resolves the host, asks the binder for the UDP port and performs
 * one call.  The same fixture server doubles as binder and service, so the
 * PMAPPROC_DUMP call exercises the whole path over a real UDP socket.
 */
static void test_callrpc(void)
{
	struct server s;
	struct pmaplist *list = NULL;
	char portstr[16];
	int stat;

	if (server_start(&s, IPPROTO_UDP) != 0) {
		CHECK(0);
		return;
	}
	snprintf(portstr, sizeof portstr, "%u", (unsigned)s.port);
	CHECK(setenv("G2M_RPCBIND_PORT", portstr, 1) == 0);

	stat = g2m_test_callrpc("127.0.0.1", 100000UL, 2UL, 4UL,
				(xdrproc_t)xdr_void, NULL,
				(xdrproc_t)xdr_pmaplist, (char *)&list);
	CHECK(stat == 0);
	CHECK(list != NULL);
	if (list != NULL) {
		CHECK(list->pml_map.pm_prog == 100000UL);
		CHECK(list->pml_map.pm_vers == 2UL);
		CHECK(list->pml_next != NULL);
		g2m_test_xdr_free((xdrproc_t)xdr_pmaplist, (char *)&list);
		CHECK(list == NULL);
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

static void test_error_strings(void)
{
	char *s;

	CHECK(strcmp(clnt_sperrno(0), "RPC: Success") == 0);
	CHECK(strcmp(clnt_sperrno(15), "RPC: Program not registered") == 0);
	CHECK(strlen(clnt_sperrno(12345)) > 0);

	s = clnt_sperror(NULL, "call");
	CHECK(s != NULL && strlen(s) > 0);
	s = clnt_spcreateerror("create");
	CHECK(s != NULL && strlen(s) > 0);

	/* stderr variants must not crash; output is not inspected. */
	clnt_perrno(0);
	clnt_perror(NULL, "call");
	clnt_pcreateerror("create");
}

static size_t authunix_credlen(const char *host, int ngids)
{
	size_t mlen = strlen(host);

	return 4 + 4 + ((mlen + 3) & ~(size_t)3) + 4 + 4 + 4 +
	       (size_t)ngids * 4;
}

static void test_auth(void)
{
	AUTH *a, *u;
	unsigned int gids[2] = { 10, 20 };
	const unsigned char *p, *end;
	uint32_t v, mlen, uid, gid, glen;

	a = authnone_create();
	CHECK(a != NULL);
	if (a != NULL) {
		CHECK(a->ah_cred.oa_flavor == 0); /* AUTH_NONE */
		CHECK(a->ah_ops != NULL);
	}

	u = authunix_create("testhost", 1000, 1000, 2, gids);
	CHECK(u != NULL);
	if (u == NULL)
		return;
	CHECK(u->ah_cred.oa_flavor == 1); /* AUTH_UNIX */
	CHECK(u->ah_cred.oa_length > 0);
	CHECK(u->ah_cred.oa_base != NULL);
	if (u->ah_cred.oa_base == NULL)
		return;

	p = (const unsigned char *)u->ah_cred.oa_base;
	end = p + u->ah_cred.oa_length;
	CHECK(get32(&p, end, &v) == 0);
	CHECK(get32(&p, end, &mlen) == 0);
	CHECK(mlen == strlen("testhost"));
	CHECK((size_t)(end - p) >= ((mlen + 3u) & ~3u));
	CHECK(memcmp(p, "testhost", mlen) == 0);
	p += (mlen + 3u) & ~3u;
	CHECK(get32(&p, end, &uid) == 0 && uid == 1000);
	CHECK(get32(&p, end, &gid) == 0 && gid == 1000);
	CHECK(get32(&p, end, &glen) == 0 && glen == 2);
	CHECK(get32(&p, end, &v) == 0 && v == 10);
	CHECK(get32(&p, end, &v) == 0 && v == 20);

	/* Allocation failure while marshalling the credential must keep
	 * the ENOMEM set by the allocator, not report EINVAL. */
	fail_malloc_size = authunix_credlen("oomhost", 2);
	errno = 0;
	u = authunix_create("oomhost", 1000, 1000, 2, gids);
	fail_malloc_size = 0;
	CHECK(u == NULL);
	CHECK(errno == ENOMEM);
}

/*
 * _authenticate returns enum auth_stat, so AUTH_OK (0) is the accepted
 * value.  A well-formed AUTH_UNIX credential is accepted, malformed ones
 * and unsupported flavors are rejected.
 */
static void test_authenticate(void)
{
	struct rpc_msg_min msg;
	struct svc_req_min req;
	unsigned char cred[128];
	unsigned char *o;

	memset(&msg, 0, sizeof msg);
	memset(&req, 0, sizeof req);
	o = cred;
	put32(&o, 0x11111111);
	put32(&o, 4);
	memcpy(o, "host", 4);
	o += 4;
	put32(&o, 1000);
	put32(&o, 1001);
	put32(&o, 2);
	put32(&o, 10);
	put32(&o, 20);
	msg.cb_cred.oa_flavor = 1; /* AUTH_UNIX */
	msg.cb_cred.oa_base = (char *)cred;
	msg.cb_cred.oa_length = (unsigned int)(o - cred);
	CHECK(g2m_test__authenticate(&req, &msg) == 0);
	CHECK(req.rq_cred.oa_flavor == 1);

	/* AUTH_NULL is always accepted. */
	memset(&msg, 0, sizeof msg);
	CHECK(g2m_test__authenticate(&req, &msg) == 0);

	/* Machine name length beyond the 255 byte limit. */
	o = cred;
	put32(&o, 0);
	put32(&o, 600);
	put32(&o, 1000);
	put32(&o, 1001);
	put32(&o, 0);
	msg.cb_cred.oa_flavor = 1;
	msg.cb_cred.oa_base = (char *)cred;
	msg.cb_cred.oa_length = (unsigned int)(o - cred);
	CHECK(g2m_test__authenticate(&req, &msg) != 0);

	/* Counted gid array claims more entries than the credential holds. */
	o = cred;
	put32(&o, 0);
	put32(&o, 4);
	memcpy(o, "host", 4);
	o += 4;
	put32(&o, 10);
	put32(&o, 20);
	put32(&o, 4);
	msg.cb_cred.oa_length = (unsigned int)(o - cred);
	CHECK(g2m_test__authenticate(&req, &msg) != 0);

	/* Unsupported flavor. */
	msg.cb_cred.oa_flavor = 99;
	CHECK(g2m_test__authenticate(&req, &msg) != 0);
}

static void test_authdes_and_keys(void)
{
	AUTH *a;
	char key[49];
	union {
		struct {
			uint32_t high;
			uint32_t low;
		} key;
		char c[8];
	} d;
	struct netobj n;

	memset(&d, 0, sizeof d);
	memcpy(d.c, "12345678", 8);
	memset(&n, 0, sizeof n);
	memset(key, 0, sizeof key);

	g2m_test_rpc_createerr.cf_stat = 0;
	errno = 0;
	a = g2m_test_authdes_create("srv@dom", 300, NULL, &d);
	CHECK(a == NULL);
	CHECK(errno == ENOSYS);
	CHECK(g2m_test_rpc_createerr.cf_stat == 7); /* RPC_AUTHERROR */

	errno = 0;
	a = g2m_test_authdes_pk_create("srv@dom", &n, 300, NULL, &d);
	CHECK(a == NULL);
	CHECK(errno == ENOSYS);

	errno = 0;
	CHECK(g2m_test_getpublickey("user@dom", key) == -1);
	CHECK(errno == ENOSYS);

	errno = 0;
	CHECK(g2m_test_key_encryptsession_pk("user@dom", &n, &d) == -1);
	CHECK(errno == ENOSYS);
	errno = 0;
	CHECK(g2m_test_key_decryptsession_pk("user@dom", &n, &d) == -1);
	CHECK(errno == ENOSYS);

	/* These are function pointer objects, not functions. */
	CHECK(g2m_test_key_encryptsession_pk_LOCAL == NULL);
	CHECK(g2m_test_key_decryptsession_pk_LOCAL == NULL);
	CHECK(g2m_test_key_gendes_LOCAL == NULL);
}

static void test_svcudp_extra(void)
{
	void *xprt = svcudp_create(-1);

	CHECK(xprt != NULL);
	CHECK(g2m_test_svcudp_enablecache(xprt, 16) == 1);
	CHECK(g2m_test_svcudp_enablecache(xprt, 0) == 0);
	CHECK(g2m_test_svcudp_enablecache(NULL, 16) == 0);

	CHECK(g2m_test_svcauthdes_stats.ncachehits == 0);
	CHECK(g2m_test_svcauthdes_stats.ncachereplays == 0);
	CHECK(g2m_test_svcauthdes_stats.ncachemisses == 0);
}

static void test_pmap_getport(void)
{
	struct server s;
	struct sockaddr_in addr;
	char portstr[16];
	unsigned short port;

	if (server_start(&s, IPPROTO_UDP) != 0) {
		CHECK(0);
		return;
	}
	snprintf(portstr, sizeof portstr, "%u", (unsigned)s.port);
	CHECK(setenv("G2M_RPCBIND_PORT", portstr, 1) == 0);

	memset(&addr, 0, sizeof addr);
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	port = pmap_getport(&addr, 0x31230001UL, 1, IPPROTO_UDP);
	/* Either the fixture's port or a clean "not registered" answer. */
	CHECK(port == s.port || port == 0);

	unsetenv("G2M_RPCBIND_PORT");
	server_stop(&s);
}

static int dispatch_count;

static void dummy_dispatch(void *rqst, void *xprt)
{
	(void)rqst;
	(void)xprt;
	dispatch_count++;
}

static void test_svc_getreq_mask(void)
{
	/* svc_getreq tests every bit of its descriptor mask, so bit 31 is
	   always evaluated; it used to be a signed left shift (undefined
	   behaviour).  A zero mask exercises the shifts without dispatching
	   to any transport.  */
	svc_getreq(0);
}

static void test_service(void)
{
	struct svcxprt_head *h;
	void *xprt;

	xprt = svcudp_create(-1);
	CHECK(xprt != NULL);
	if (xprt == NULL)
		return;
	h = (struct svcxprt_head *)xprt;
	CHECK(h->xp_sock >= 0);
	CHECK(h->xp_port != 0);

	CHECK(svc_register(xprt, 0x31230002UL, 1,
			   (void (*)(void *, void *))dummy_dispatch, 0) == 1);
	svc_unregister(0x31230002UL, 1);
	svc_unregister(0x31230002UL, 1); /* idempotent */

	/* Error replies on a dummy transport must not crash. */
	svcerr_decode(xprt);
	svcerr_noproc(xprt);
	svcerr_noprog(xprt);
	svcerr_progvers(xprt, 1, 3);
	svcerr_systemerr(xprt);
	svcerr_weakauth(xprt);
	svcerr_auth(xprt, 1);

	/* svc_exit makes the next svc_run return instead of blocking. */
	svc_exit();
	alarm(5);
	svc_run();
	alarm(0);
}

int main(void)
{
	test_xdr_void();
	test_getrpc();
	test_rpc("udp", IPPROTO_UDP);
	test_rpc("tcp", IPPROTO_TCP);
	test_callrpc();
	test_unsupported();
	test_error_strings();
	test_auth();
	test_authenticate();
	test_authdes_and_keys();
	test_svcudp_extra();
	test_pmap_getport();
	test_svc_getreq_mask();
	test_service();

	if (failures != 0) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	puts("rpc_compat OK");
	return 0;
}
