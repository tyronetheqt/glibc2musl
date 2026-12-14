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
 * ABI notes (glibc)
 * -----------------
 * The structures below mirror glibc's rpc header declarations byte for byte;
 * they are redeclared because musl has no RPC headers.  Sizes/offsets on
 * x86-64 (LP64):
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
 * On i386 (ILP32) every pointer and u_long is 4 bytes: XDR is 24 (x_ops 4,
 * x_handy 20), xdr_ops 40, CLIENT 12 (cl_ops 4), clnt_ops 24, rpcent 12,
 * pmap 16 and pmaplist 20 (pml_next 16).  The static assertions below pin
 * both layouts.
 *
 * Do not substitute a different layout: glibc binaries (lsof in particular)
 * walk CLIENT.cl_ops and struct pmaplist themselves.
 *
 * Test hooks: G2M_RPC_FILE overrides the rpc(5) database path and
 * G2M_RPCBIND_PORT overrides the rpcbind port.  They exist only so the
 * glibc-linked tests can run an unprivileged fixture; the defaults are
 * /etc/rpc and 111.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <limits.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

/*
 * struct timeval crosses the ABI by value in the RPC entry points
 * (clntudp_bufcreate, clntudp_create, pmap_rmtcall and the cl_call ops
 * slot).  glibc i386 defaults to 32-bit time_t, so its timeval is two
 * 32-bit longs (8 bytes) while musl's is two 64-bit fields (16 bytes).
 * Take the caller's layout at the boundary; internal code uses this type
 * throughout this file (no musl interface here consumes a timeval).
 * With G2M_TIME_BITS=64 the glibc and musl timeval layouts agree.
 */
#if G2M_WORDSIZE == 64 || G2M_TIME_BITS == 64
typedef struct timeval g2m_rpc_timeval;
#else
typedef struct {
	int32_t tv_sec;
	int32_t tv_usec;
} g2m_rpc_timeval;
#endif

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
					  g2m_xdrproc_t, void *, g2m_rpc_timeval);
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

#if G2M_WORDSIZE == 64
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
#else
/*
 * i386: pointers and longs are 4 bytes (sunrpc/rpc headers).
 *   XDR 24 (x_ops 4, x_handy 20), xdr_ops 40 (ten pointers)
 *   CLIENT 12 (cl_ops 4), clnt_ops 24 (six pointers)
 *   rpc_err 12 (status + two-long union)
 *   rpcent 12, pmap 16 (four u_long), pmaplist 20 (pml_next at 16)
 */
_Static_assert(sizeof(XDR) == 24, "glibc i386 XDR layout");
_Static_assert(offsetof(XDR, x_ops) == 4, "glibc i386 XDR layout");
_Static_assert(offsetof(XDR, x_handy) == 20, "glibc i386 XDR layout");
_Static_assert(sizeof(struct xdr_ops) == 40, "glibc i386 xdr_ops layout");
_Static_assert(sizeof(CLIENT) == 12, "glibc i386 CLIENT layout");
_Static_assert(offsetof(CLIENT, cl_ops) == 4, "glibc i386 CLIENT layout");
_Static_assert(sizeof(struct clnt_ops) == 24, "glibc i386 clnt_ops layout");
_Static_assert(sizeof(struct rpc_err) == 12, "glibc i386 rpc_err layout");
_Static_assert(sizeof(struct rpcent) == 12, "glibc i386 rpcent layout");
_Static_assert(sizeof(struct pmap) == 16, "glibc i386 pmap layout");
_Static_assert(sizeof(struct pmaplist) == 20, "glibc i386 pmaplist layout");
_Static_assert(offsetof(struct pmaplist, pml_next) == 16,
	       "glibc i386 pmaplist layout");
#endif

/*
 * Authentication, service transport and RPC message types.  These mirror
 * glibc's <rpc/auth.h>, <rpc/svc.h> and <rpc/rpc_msg.h> on x86-64; the
 * sizes below were checked against a program built with the glibc headers.
 */
struct opaque_auth {
	int oa_flavor;
	char *oa_base;
	unsigned int oa_length;
};

union des_block {
	struct {
		uint32_t high;
		uint32_t low;
	} key;
	char c[8];
};

/* <rpc/auth.h>: counted opaque byte string used by the key protocol. */
struct netobj {
	unsigned int n_len;
	char *n_bytes;
};

/* <rpc/auth_des.h>: only ever handled by pointer in this file. */
struct authdes_cred;
struct cryptkeyres;

typedef struct AUTH AUTH;
struct AUTH {
	struct opaque_auth ah_cred;
	struct opaque_auth ah_verf;
	union des_block ah_key;
	struct auth_ops {
		void (*ah_nextverf)(AUTH *);
		int (*ah_marshal)(AUTH *, XDR *);
		int (*ah_validate)(AUTH *, struct opaque_auth *);
		int (*ah_refresh)(AUTH *);
		void (*ah_destroy)(AUTH *);
	} *ah_ops;
	char *ah_private;
};

enum auth_stat {
	AUTH_OK = 0,
	AUTH_BADCRED = 1,
	AUTH_REJECTEDCRED = 2,
	AUTH_BADVERF = 3,
	AUTH_REJECTEDVERF = 4,
	AUTH_TOOWEAK = 5,
	AUTH_INVALIDRESP = 6,
	AUTH_FAILED = 7
};

struct rpc_msg {
	unsigned long rm_xid;
	int rm_direction; /* enum msg_type */
	union {
		struct {
			unsigned long cb_rpcvers;
			unsigned long cb_prog;
			unsigned long cb_vers;
			unsigned long cb_proc;
			struct opaque_auth cb_cred;
			struct opaque_auth cb_verf;
		} RM_cmb;
		struct {
			int rp_stat; /* enum reply_stat */
			union {
				struct {
					struct opaque_auth ar_verf;
					int ar_stat; /* enum accept_stat */
					union {
						struct {
							unsigned long low;
							unsigned long high;
						} AR_versions;
						struct {
							char *where;
							g2m_xdrproc_t proc;
						} AR_results;
					} ru;
				} RP_ar;
				struct {
					int rj_stat; /* enum reject_stat */
					union {
						struct {
							unsigned long low;
							unsigned long high;
						} RJ_versions;
						int RJ_why; /* enum auth_stat */
					} ru;
				} RP_dr;
			} ru;
		} RM_rmb;
	} ru;
};

enum xprt_stat {
	XPRT_DIED,
	XPRT_MOREREQS,
	XPRT_IDLE
};

typedef struct SVCXPRT SVCXPRT;
struct SVCXPRT {
	int xp_sock;
	unsigned short xp_port;
	const struct xp_ops {
		bool_t (*xp_recv)(SVCXPRT *, struct rpc_msg *);
		enum xprt_stat (*xp_stat)(SVCXPRT *);
		bool_t (*xp_getargs)(SVCXPRT *, g2m_xdrproc_t, char *);
		bool_t (*xp_reply)(SVCXPRT *, struct rpc_msg *);
		bool_t (*xp_freeargs)(SVCXPRT *, g2m_xdrproc_t, char *);
		void (*xp_destroy)(SVCXPRT *);
	} *xp_ops;
	int xp_addrlen;
	struct sockaddr_in xp_raddr;
	struct opaque_auth xp_verf;
	char *xp_p1;
	char *xp_p2;
	char xp_pad[256];
};

struct svc_req {
	unsigned long rq_prog;
	unsigned long rq_vers;
	unsigned long rq_proc;
	struct opaque_auth rq_cred;
	char *rq_clntcred;
	SVCXPRT *rq_xprt;
};

struct rpc_createerr {
	enum clnt_stat cf_stat;
	struct rpc_err cf_error;
};

#if G2M_WORDSIZE == 64
_Static_assert(sizeof(struct opaque_auth) == 24, "glibc x86-64 opaque_auth layout");
_Static_assert(offsetof(struct opaque_auth, oa_base) == 8,
	       "glibc x86-64 opaque_auth layout");
_Static_assert(sizeof(AUTH) == 72, "glibc x86-64 AUTH layout");
_Static_assert(offsetof(AUTH, ah_verf) == 24, "glibc x86-64 AUTH layout");
_Static_assert(offsetof(AUTH, ah_ops) == 56, "glibc x86-64 AUTH layout");
_Static_assert(offsetof(AUTH, ah_private) == 64, "glibc x86-64 AUTH layout");
_Static_assert(sizeof(struct auth_ops) == 40, "glibc x86-64 auth_ops layout");
_Static_assert(sizeof(SVCXPRT) == 336, "glibc x86-64 SVCXPRT layout");
_Static_assert(offsetof(SVCXPRT, xp_ops) == 8, "glibc x86-64 SVCXPRT layout");
_Static_assert(offsetof(SVCXPRT, xp_addrlen) == 16, "glibc x86-64 SVCXPRT layout");
_Static_assert(offsetof(SVCXPRT, xp_raddr) == 20, "glibc x86-64 SVCXPRT layout");
_Static_assert(offsetof(SVCXPRT, xp_verf) == 40, "glibc x86-64 SVCXPRT layout");
_Static_assert(offsetof(SVCXPRT, xp_p1) == 64, "glibc x86-64 SVCXPRT layout");
_Static_assert(offsetof(SVCXPRT, xp_p2) == 72, "glibc x86-64 SVCXPRT layout");
_Static_assert(offsetof(SVCXPRT, xp_pad) == 80, "glibc x86-64 SVCXPRT layout");
_Static_assert(sizeof(struct xp_ops) == 48, "glibc x86-64 xp_ops layout");
_Static_assert(sizeof(struct svc_req) == 64, "glibc x86-64 svc_req layout");
_Static_assert(offsetof(struct svc_req, rq_cred) == 24,
	       "glibc x86-64 svc_req layout");
_Static_assert(offsetof(struct svc_req, rq_clntcred) == 48,
	       "glibc x86-64 svc_req layout");
_Static_assert(offsetof(struct svc_req, rq_xprt) == 56,
	       "glibc x86-64 svc_req layout");
_Static_assert(sizeof(struct rpc_msg) == 96, "glibc x86-64 rpc_msg layout");
_Static_assert(offsetof(struct rpc_msg, ru) == 16, "glibc x86-64 rpc_msg layout");
_Static_assert(offsetof(struct rpc_msg, ru.RM_cmb.cb_prog) == 24,
	       "glibc x86-64 rpc_msg layout");
_Static_assert(offsetof(struct rpc_msg, ru.RM_cmb.cb_cred) == 48,
	       "glibc x86-64 rpc_msg layout");
_Static_assert(offsetof(struct rpc_msg, ru.RM_cmb.cb_verf) == 72,
	       "glibc x86-64 rpc_msg layout");
_Static_assert(offsetof(struct rpc_msg, ru.RM_rmb.ru.RP_ar) == 24,
	       "glibc x86-64 rpc_msg layout");
_Static_assert(offsetof(struct rpc_msg, ru.RM_rmb.ru.RP_ar.ar_stat) == 48,
	       "glibc x86-64 rpc_msg layout");
_Static_assert(offsetof(struct rpc_msg, ru.RM_rmb.ru.RP_ar.ru) == 56,
	       "glibc x86-64 rpc_msg layout");
_Static_assert(sizeof(struct rpc_createerr) == 32,
	       "glibc x86-64 rpc_createerr layout");
_Static_assert(offsetof(struct rpc_createerr, cf_error) == 8,
	       "glibc x86-64 rpc_createerr layout");
#else
/*
 * i386 (sunrpc/rpc/{auth,svc,rpc_msg,clnt}.h).  Pointers, u_long and
 * socklen_t are 4 bytes.
 *   opaque_auth 12 (oa_base 4)
 *   AUTH 40: cred 12, verf 12 (@12), des_block key 8 (@24),
 *     auth_ops * @32, private @36; auth_ops is five pointers (20)
 *   SVCXPRT 308: sock 0, port 4, xp_ops 8, addrlen 12, raddr 16 (16 bytes),
 *     verf 32 (12), p1 44, p2 48, pad 52 + 256; xp_ops is six pointers (24)
 *   svc_req 32: three u_long, cred @12, clntcred @24, xprt @28
 *   rpc_msg 48: xid 0, direction 4, union @8 (call_body 40;
 *     reply_body 28); cb_prog @12, cb_cred @24, cb_verf @36,
 *     RP_ar @12, ar_stat @24, ar.ru @28
 *   rpc_createerr 16: cf_stat + rpc_err @4
 */
_Static_assert(sizeof(struct opaque_auth) == 12, "glibc i386 opaque_auth layout");
_Static_assert(offsetof(struct opaque_auth, oa_base) == 4,
	       "glibc i386 opaque_auth layout");
_Static_assert(sizeof(AUTH) == 40, "glibc i386 AUTH layout");
_Static_assert(offsetof(AUTH, ah_verf) == 12, "glibc i386 AUTH layout");
_Static_assert(offsetof(AUTH, ah_ops) == 32, "glibc i386 AUTH layout");
_Static_assert(offsetof(AUTH, ah_private) == 36, "glibc i386 AUTH layout");
_Static_assert(sizeof(struct auth_ops) == 20, "glibc i386 auth_ops layout");
_Static_assert(sizeof(SVCXPRT) == 308, "glibc i386 SVCXPRT layout");
_Static_assert(offsetof(SVCXPRT, xp_ops) == 8, "glibc i386 SVCXPRT layout");
_Static_assert(offsetof(SVCXPRT, xp_addrlen) == 12, "glibc i386 SVCXPRT layout");
_Static_assert(offsetof(SVCXPRT, xp_raddr) == 16, "glibc i386 SVCXPRT layout");
_Static_assert(offsetof(SVCXPRT, xp_verf) == 32, "glibc i386 SVCXPRT layout");
_Static_assert(offsetof(SVCXPRT, xp_p1) == 44, "glibc i386 SVCXPRT layout");
_Static_assert(offsetof(SVCXPRT, xp_p2) == 48, "glibc i386 SVCXPRT layout");
_Static_assert(offsetof(SVCXPRT, xp_pad) == 52, "glibc i386 SVCXPRT layout");
_Static_assert(sizeof(struct xp_ops) == 24, "glibc i386 xp_ops layout");
_Static_assert(sizeof(struct svc_req) == 32, "glibc i386 svc_req layout");
_Static_assert(offsetof(struct svc_req, rq_cred) == 12,
	       "glibc i386 svc_req layout");
_Static_assert(offsetof(struct svc_req, rq_clntcred) == 24,
	       "glibc i386 svc_req layout");
_Static_assert(offsetof(struct svc_req, rq_xprt) == 28,
	       "glibc i386 svc_req layout");
_Static_assert(sizeof(struct rpc_msg) == 48, "glibc i386 rpc_msg layout");
_Static_assert(offsetof(struct rpc_msg, ru) == 8, "glibc i386 rpc_msg layout");
_Static_assert(offsetof(struct rpc_msg, ru.RM_cmb.cb_prog) == 12,
	       "glibc i386 rpc_msg layout");
_Static_assert(offsetof(struct rpc_msg, ru.RM_cmb.cb_cred) == 24,
	       "glibc i386 rpc_msg layout");
_Static_assert(offsetof(struct rpc_msg, ru.RM_cmb.cb_verf) == 36,
	       "glibc i386 rpc_msg layout");
_Static_assert(offsetof(struct rpc_msg, ru.RM_rmb.ru.RP_ar) == 12,
	       "glibc i386 rpc_msg layout");
_Static_assert(offsetof(struct rpc_msg, ru.RM_rmb.ru.RP_ar.ar_stat) == 24,
	       "glibc i386 rpc_msg layout");
_Static_assert(offsetof(struct rpc_msg, ru.RM_rmb.ru.RP_ar.ru) == 28,
	       "glibc i386 rpc_msg layout");
_Static_assert(sizeof(struct rpc_createerr) == 16,
	       "glibc i386 rpc_createerr layout");
_Static_assert(offsetof(struct rpc_createerr, cf_error) == 4,
	       "glibc i386 rpc_createerr layout");
#endif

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

static struct xdr_ops g2m_mem_ops = {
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
	xdrs->x_ops = &g2m_mem_ops;
	xdrs->x_public = NULL;
	xdrs->x_private = xdrs->x_base = buf;
	xdrs->x_handy = len;
}

/* ------------------------------------------------------------------ */
/* XDR primitives used by the RPC code and by xdr_pmaplist.            */

static bool_t g2m_xdr_uint32(XDR *xdrs, uint32_t *up)
{
	long l = 0;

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
		if (freeing) {
			if (*rp == NULL)
				return G2M_FALSE;
			next = (*rp)->pml_next;
			if (!g2m_xdr_reference(xdrs, (char **)rp,
					      (unsigned int)sizeof(struct pmaplist),
					      (g2m_xdrproc_t)g2m_xdr_pmap_proc))
				return G2M_FALSE;
			rp = &next;
		} else {
			if (!g2m_xdr_reference(xdrs, (char **)rp,
					      (unsigned int)sizeof(struct pmaplist),
					      (g2m_xdrproc_t)g2m_xdr_pmap_proc))
				return G2M_FALSE;
			/* Decode allocates the node; a successful
			   g2m_xdr_reference never leaves *rp NULL.  */
			if (*rp == NULL)
				return G2M_FALSE;
			rp = &((*rp)->pml_next);
		}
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
#define G2M_AUTH_UNIX 1u

#define G2M_REJECT_RPC_MISMATCH 0u
#define G2M_REJECT_AUTH_ERROR 1u

#define G2M_PMAPPORT 111u
#define G2M_PMAPPROG 100000UL
#define G2M_PMAPVERS 2UL
#define G2M_PMAPPROC_GETPORT 3UL
#define G2M_PMAPPROC_DUMP 4UL
#define G2M_PMAPPROC_SET 1UL
#define G2M_PMAPPROC_UNSET 2UL
#define G2M_PMAPPROC_CALLIT 5UL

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
	g2m_rpc_timeval retry;
	g2m_rpc_timeval timeout;
	struct rpc_err last_error;
};

static enum clnt_stat g2m_clnt_call(CLIENT *cl, unsigned long proc,
				    g2m_xdrproc_t inproc, void *in,
				    g2m_xdrproc_t outproc, void *out,
				    g2m_rpc_timeval timeout);
static void g2m_clnt_abort(void);
static void g2m_clnt_geterr(CLIENT *cl, struct rpc_err *err);
static bool_t g2m_clnt_freeres(CLIENT *cl, g2m_xdrproc_t outproc, void *out);
static void g2m_clnt_destroy(CLIENT *cl);
static bool_t g2m_clnt_control(CLIENT *cl, int request, char *info);

static struct clnt_ops g2m_clnt_ops = {
	g2m_clnt_call,
	g2m_clnt_abort,
	g2m_clnt_geterr,
	g2m_clnt_freeres,
	g2m_clnt_destroy,
	g2m_clnt_control,
};

/* ------------------------------------------------------------------ */
/* Global RPC objects.                                                */

G2M_EXPORT struct rpc_createerr rpc_createerr;
G2M_EXPORT fd_set svc_fdset;
G2M_EXPORT struct pollfd *svc_pollfd;
G2M_EXPORT int svc_max_pollfd;
G2M_EXPORT struct opaque_auth _null_auth;
G2M_EXPORT struct {
	unsigned long ncachehits;
	unsigned long ncachereplays;
	unsigned long ncachemisses;
} svcauthdes_stats;

/* ------------------------------------------------------------------ */
/* Authentication.                                                    */

#define G2M_MAX_AUTH_BYTES 400

static bool_t g2m_xdr_opaque_auth(XDR *xdrs, const struct opaque_auth *oa)
{
	uint32_t v;
	unsigned int pad;
	char zero[3] = { 0, 0, 0 };

	if (xdrs->x_op == XDR_FREE)
		return G2M_TRUE;
	v = (uint32_t)oa->oa_flavor;
	if (!g2m_xdr_uint32(xdrs, &v))
		return G2M_FALSE;
	v = oa->oa_length;
	if (!g2m_xdr_uint32(xdrs, &v))
		return G2M_FALSE;
	pad = (4u - (oa->oa_length & 3u)) & 3u;
	if (oa->oa_length != 0) {
		if (xdrs->x_op == XDR_ENCODE) {
			if (!XDR_PUTBYTES(xdrs, oa->oa_base, oa->oa_length))
				return G2M_FALSE;
			if (pad && !XDR_PUTBYTES(xdrs, zero, pad))
				return G2M_FALSE;
		} else {
			if (!XDR_GETBYTES(xdrs, oa->oa_base, oa->oa_length))
				return G2M_FALSE;
			if (pad && !XDR_GETBYTES(xdrs, zero, pad))
				return G2M_FALSE;
		}
	}
	return G2M_TRUE;
}

static void g2m_authnone_nextverf(AUTH *auth)
{
	(void)auth;
}

static int g2m_authnone_marshal(AUTH *auth, XDR *xdrs)
{
	if (auth == NULL || xdrs == NULL)
		return 0;
	return g2m_xdr_opaque_auth(xdrs, &auth->ah_cred) &&
	       g2m_xdr_opaque_auth(xdrs, &auth->ah_verf);
}

static int g2m_authnone_validate(AUTH *auth, struct opaque_auth *verf)
{
	(void)auth;
	(void)verf;
	return 1;
}

static int g2m_authnone_refresh(AUTH *auth)
{
	(void)auth;
	return 0;
}

static void g2m_authnone_destroy(AUTH *auth)
{
	(void)auth;
}

static struct auth_ops g2m_authnone_ops = {
	g2m_authnone_nextverf,
	g2m_authnone_marshal,
	g2m_authnone_validate,
	g2m_authnone_refresh,
	g2m_authnone_destroy,
};

static AUTH g2m_authnone;
static pthread_once_t g2m_authnone_once = PTHREAD_ONCE_INIT;

static void g2m_authnone_init(void)
{
	g2m_authnone.ah_cred = _null_auth;
	g2m_authnone.ah_verf = _null_auth;
	g2m_authnone.ah_ops = &g2m_authnone_ops;
	g2m_authnone.ah_private = NULL;
}

G2M_EXPORT AUTH *authnone_create(void)
{
	/* glibc uses __libc_once here: concurrent first callers must not
	   observe a half-initialised handle. */
	pthread_once(&g2m_authnone_once, g2m_authnone_init);
	return &g2m_authnone;
}

struct g2m_audata {
	struct opaque_auth au_cred;
	char au_marshed[G2M_MAX_AUTH_BYTES];
	unsigned int au_mpos;
};

static void g2m_authunix_nextverf(AUTH *auth)
{
	(void)auth;
}

static int g2m_authunix_marshal(AUTH *auth, XDR *xdrs)
{
	struct g2m_audata *au;

	if (auth == NULL || xdrs == NULL || auth->ah_private == NULL)
		return 0;
	au = (struct g2m_audata *)auth->ah_private;
	if (xdrs->x_op != XDR_ENCODE)
		return 0;
	return XDR_PUTBYTES(xdrs, au->au_marshed, au->au_mpos);
}

static int g2m_authunix_validate(AUTH *auth, struct opaque_auth *verf)
{
	(void)auth;
	(void)verf;
	return 1;
}

static int g2m_authunix_refresh(AUTH *auth)
{
	(void)auth;
	return 0;
}

static void g2m_authunix_destroy(AUTH *auth)
{
	struct g2m_audata *au;

	if (auth == NULL)
		return;
	au = (struct g2m_audata *)auth->ah_private;
	if (au != NULL) {
		free(au->au_cred.oa_base);
		free(au);
	}
	free(auth);
}

static struct auth_ops g2m_authunix_ops = {
	g2m_authunix_nextverf,
	g2m_authunix_marshal,
	g2m_authunix_validate,
	g2m_authunix_refresh,
	g2m_authunix_destroy,
};

/*
 * Serialises an AUTH_UNIX credential (RFC 1057 section 9.2) by hand: the
 * XDR primitives are local to this file and xdr_opaque_auth belongs to the
 * XDR layer.
 */
G2M_EXPORT AUTH *authunix_create(char *machname, unsigned int uid,
				 unsigned int gid, int len,
				 unsigned int *aup_gids)
{
	AUTH *auth;
	struct g2m_audata *au;
	XDR xdrs;
	char tmp[G2M_MAX_AUTH_BYTES];
	uint32_t v, credlen, start, mlen;
	unsigned int pad, i;
	size_t need;

	if (len < 0)
		len = 0;
	mlen = machname != NULL ? (uint32_t)strlen(machname) : 0;
	if (mlen > 255)
		mlen = 255;
	need = 4 + 4 + 4 + 4 + ((mlen + 3u) & ~3u) + 4 + 4 + 4 +
	       (size_t)len * 4 + 8;
	if (need > G2M_MAX_AUTH_BYTES) {
		errno = EINVAL;
		return NULL;
	}

	auth = calloc(1, sizeof(*auth));
	au = calloc(1, sizeof(*au));
	if (auth == NULL || au == NULL) {
		free(auth);
		free(au);
		errno = ENOMEM;
		return NULL;
	}

	g2m_mem_xdr_create(&xdrs, tmp, sizeof tmp, XDR_ENCODE);
	v = G2M_AUTH_UNIX;
	if (!g2m_xdr_uint32(&xdrs, &v))
		goto fail;
	v = 0; /* credential length, patched below */
	if (!g2m_xdr_uint32(&xdrs, &v))
		goto fail;
	start = (uint32_t)(xdrs.x_private - xdrs.x_base);
	v = (uint32_t)time(NULL);
	if (!g2m_xdr_uint32(&xdrs, &v))
		goto fail;
	v = mlen;
	if (!g2m_xdr_uint32(&xdrs, &v))
		goto fail;
	if (mlen != 0 && !XDR_PUTBYTES(&xdrs, machname, mlen))
		goto fail;
	pad = (4u - (mlen & 3u)) & 3u;
	if (pad) {
		char zero[3] = { 0, 0, 0 };

		if (!XDR_PUTBYTES(&xdrs, zero, pad))
			goto fail;
	}
	v = uid;
	if (!g2m_xdr_uint32(&xdrs, &v))
		goto fail;
	v = gid;
	if (!g2m_xdr_uint32(&xdrs, &v))
		goto fail;
	v = (uint32_t)len;
	if (!g2m_xdr_uint32(&xdrs, &v))
		goto fail;
	for (i = 0; i < (unsigned int)len; i++) {
		v = aup_gids != NULL ? (uint32_t)aup_gids[i] : 0;
		if (!g2m_xdr_uint32(&xdrs, &v))
			goto fail;
	}
	credlen = (uint32_t)(xdrs.x_private - xdrs.x_base) - start;
	v = htonl(credlen);
	memcpy(tmp + start - 4, &v, 4);

	v = 0; /* verifier: AUTH_NULL, length 0 */
	if (!g2m_xdr_uint32(&xdrs, &v) || !g2m_xdr_uint32(&xdrs, &v))
		goto fail;
	au->au_mpos = (unsigned int)(xdrs.x_private - xdrs.x_base);
	memcpy(au->au_marshed, tmp, au->au_mpos);

	au->au_cred.oa_flavor = (int)G2M_AUTH_UNIX;
	au->au_cred.oa_length = credlen;
	au->au_cred.oa_base = malloc(credlen);
	if (au->au_cred.oa_base == NULL) {
		errno = ENOMEM;
		goto fail;
	}
	memcpy(au->au_cred.oa_base, tmp + start, credlen);

	auth->ah_cred = au->au_cred;
	auth->ah_verf = _null_auth;
	auth->ah_ops = &g2m_authunix_ops;
	auth->ah_private = (char *)au;
	return auth;

fail:
	{
		int saved = errno;

		free(au);
		free(auth);
		errno = saved != 0 ? saved : EINVAL;
	}
	return NULL;
}

G2M_EXPORT AUTH *authunix_create_default(void)
{
	char machname[256];
	unsigned int *gids = NULL;
	int ngroups, len;
	unsigned int uid, gid;
	AUTH *auth;

	if (gethostname(machname, sizeof machname) < 0)
		machname[0] = '\0';
	machname[sizeof machname - 1] = '\0';
	uid = (unsigned int)geteuid();
	gid = (unsigned int)getegid();

	ngroups = getgroups(0, NULL);
	if (ngroups > 0) {
		gids = malloc((size_t)ngroups * sizeof(*gids));
		if (gids == NULL) {
			errno = ENOMEM;
			return NULL;
		}
		len = getgroups(ngroups, (gid_t *)gids);
		if (len < 0)
			len = 0;
	} else {
		len = 0;
	}
	auth = authunix_create(machname, uid, gid, len, gids);
	free(gids);
	return auth;
}

/*
 * Validates a raw AUTH_UNIX credential: timestamp, machine name (at most
 * MAX_MACHINE_NAME bytes), uid, gid and up to NGRPS gids, all inside the
 * opaque credential length.  Returns 1 when the credential is well formed.
 */
static int g2m_unix_cred_ok(const struct opaque_auth *oa)
{
	XDR xdrs;
	uint32_t stamp = 0, namelen = 0, uid = 0, gid = 0, ngids = 0;
	uint32_t tmp = 0, i;
	uint32_t padded;

	if (oa == NULL || oa->oa_base == NULL)
		return 0;
	if (oa->oa_length < 5u * 4u)
		return 0;
	g2m_mem_xdr_create(&xdrs, oa->oa_base, oa->oa_length, XDR_DECODE);
	if (!g2m_xdr_uint32(&xdrs, &stamp)
	    || !g2m_xdr_uint32(&xdrs, &namelen))
		return 0;
	(void)stamp;
	if (namelen > 255u)
		return 0;
	padded = (namelen + 3u) & ~3u;
	if (xdrs.x_handy < padded)
		return 0;
	xdrs.x_private += padded;
	xdrs.x_handy -= padded;
	if (!g2m_xdr_uint32(&xdrs, &uid)
	    || !g2m_xdr_uint32(&xdrs, &gid)
	    || !g2m_xdr_uint32(&xdrs, &ngids))
		return 0;
	(void)uid;
	(void)gid;
	if (ngids > 16u)
		return 0;
	if (xdrs.x_handy < ngids * 4u)
		return 0;
	for (i = 0; i < ngids; i++) {
		if (!g2m_xdr_uint32(&xdrs, &tmp))
			return 0;
	}
	return 1;
}

/*
 * Server-side authenticator, glibc <rpc/svc_auth.h> semantics: the result
 * is an enum auth_stat, so AUTH_OK (0) means accepted.  AUTH_NULL is always
 * accepted; AUTH_UNIX is accepted only when the credential parses; every
 * other flavor (including AUTH_DES, which needs a keyserver) is rejected.
 */
G2M_EXPORT enum auth_stat _authenticate(struct svc_req *rqst,
					struct rpc_msg *msg)
{
	int cred_flavor;

	if (rqst == NULL || msg == NULL)
		return AUTH_BADCRED;
	rqst->rq_cred = msg->ru.RM_cmb.cb_cred;
	if (rqst->rq_xprt != NULL) {
		rqst->rq_xprt->xp_verf.oa_flavor = _null_auth.oa_flavor;
		rqst->rq_xprt->xp_verf.oa_length = 0;
	}
	cred_flavor = rqst->rq_cred.oa_flavor;
	switch (cred_flavor) {
	case (int)G2M_AUTH_NULL:
		return AUTH_OK;
	case (int)G2M_AUTH_UNIX:
		if (!g2m_unix_cred_ok(&rqst->rq_cred))
			return AUTH_BADCRED;
		if (rqst->rq_xprt != NULL
		    && msg->ru.RM_cmb.cb_verf.oa_length != 0) {
			rqst->rq_xprt->xp_verf.oa_flavor =
				msg->ru.RM_cmb.cb_verf.oa_flavor;
			rqst->rq_xprt->xp_verf.oa_base =
				msg->ru.RM_cmb.cb_verf.oa_base;
			rqst->rq_xprt->xp_verf.oa_length =
				msg->ru.RM_cmb.cb_verf.oa_length;
		}
		return AUTH_OK;
	default:
		return AUTH_REJECTEDCRED;
	}
}

/* ------------------------------------------------------------------ */
/* Time, poll and socket helpers.                                     */

static int64_t g2m_now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int g2m_timeout_ms(g2m_rpc_timeval timeout)
{
	int64_t ms;

	if (__builtin_mul_overflow((int64_t)timeout.tv_sec, 1000, &ms) ||
	    __builtin_add_overflow(ms, (int64_t)timeout.tv_usec / 1000, &ms))
		return timeout.tv_sec < 0 ? 0 : INT_MAX;
	if (ms > INT_MAX)
		return INT_MAX;
	return ms > 0 ? (int)ms : 0;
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

static bool_t g2m_xdr_call_header(XDR *xdrs, uint32_t xid,
				  unsigned long prog, unsigned long vers,
				  unsigned long proc, AUTH *auth)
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
	if (auth == NULL)
		auth = authnone_create();
	if (!g2m_xdr_opaque_auth(xdrs, &auth->ah_cred))
		return G2M_FALSE;
	return g2m_xdr_opaque_auth(xdrs, &auth->ah_verf);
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
		uint32_t reject = 0;

		if (!g2m_xdr_uint32(xdrs, &reject))
			return -1;
		if (reject == 0) { /* RPC_MISMATCH */
			uint32_t low = 0, high = 0;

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
			uint32_t why = 0;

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
		uint32_t flavor = 0, len = 0;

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
		uint32_t low = 0, high = 0;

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
				   g2m_rpc_timeval timeout)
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
	timeout_ms = g2m_timeout_ms(timeout);
	if (timeout_ms == 0)
		timeout_ms = 1;
	deadline = g2m_now_ms() + timeout_ms;

	retry_ms = g2m_timeout_ms(p->retry);
	if (retry_ms == 0)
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
	if (!g2m_xdr_call_header(&out_xdrs, xid, p->prog, p->vers, proc,
				 (AUTH *)cl->cl_auth)) {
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
				n = sendto(p->fd, callbuf, call_len, 0,
					   (struct sockaddr *)&p->addr,
					   sizeof(p->addr));
				if (n < 0) {
					if (errno == EINTR)
						continue;
					if (errno == EAGAIN
#if EWOULDBLOCK != EAGAIN
					    || errno == EWOULDBLOCK
#endif
					    ) {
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
			n = recvfrom(p->fd, replybuf, G2M_RPC_BUF_SIZE, 0,
				     NULL, NULL);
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
				    g2m_rpc_timeval timeout)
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

static void g2m_set_create_error(enum clnt_stat stat, int err)
{
	rpc_createerr.cf_stat = stat;
	rpc_createerr.cf_error.re_status = stat;
	if (stat == RPC_SYSTEMERROR)
		rpc_createerr.cf_error.ru.RE_errno = err;
	else
		rpc_createerr.cf_error.ru.RE_errno = 0;
}

/*
 * Allocates a CLIENT around an IPv4 socket.  When sockp is non-NULL the
 * caller's descriptor is used as-is (and *sockp is updated when a socket
 * had to be created); otherwise a private socket is created and owned.
 */
static CLIENT *g2m_client_make(const struct sockaddr_in *addr,
			       unsigned long prog,
			       unsigned long vers, int proto, int *sockp)
{
	int type = proto == IPPROTO_UDP ? SOCK_DGRAM : SOCK_STREAM;
	int fd, made = 0;
	struct g2m_rpc_priv *p;
	CLIENT *cl;

	if (addr == NULL || (proto != IPPROTO_UDP && proto != IPPROTO_TCP)) {
		errno = EPFNOSUPPORT;
		g2m_set_create_error(RPC_SYSTEMERROR, EPFNOSUPPORT);
		return NULL;
	}
	if (sockp != NULL && *sockp >= 0) {
		fd = *sockp;
	} else {
		fd = socket(AF_INET, type, proto);
		if (fd < 0) {
			g2m_set_create_error(RPC_SYSTEMERROR, errno);
			return NULL;
		}
		made = 1;
		if (sockp != NULL)
			*sockp = fd;
	}

	if (proto == IPPROTO_TCP && made) {
		if (g2m_tcp_connect(fd, addr, G2M_TCP_CONNECT_TIMEOUT_MS) < 0) {
			int saved = errno;

			close(fd);
			if (sockp != NULL)
				*sockp = -1;
			errno = saved;
			g2m_set_create_error(RPC_SYSTEMERROR, saved);
			return NULL;
		}
	}

	p = calloc(1, sizeof(*p));
	cl = calloc(1, sizeof(*cl));
	if (p == NULL || cl == NULL) {
		free(p);
		free(cl);
		if (made) {
			close(fd);
			if (sockp != NULL)
				*sockp = -1;
		}
		errno = ENOMEM;
		g2m_set_create_error(RPC_SYSTEMERROR, ENOMEM);
		return NULL;
	}

	p->fd = fd;
	p->closefd = made;
	p->proto = proto;
	p->addr = *addr;
	p->prog = prog;
	p->vers = vers;
	p->retry.tv_sec = G2M_DEFAULT_RETRY_SEC;
	p->retry.tv_usec = 0;
	p->timeout.tv_sec = 60;
	p->timeout.tv_usec = 0;
	p->last_error.re_status = RPC_SUCCESS;

	cl->cl_auth = authnone_create();
	cl->cl_ops = &g2m_clnt_ops;
	cl->cl_private = (char *)p;
	return cl;
}

static CLIENT *g2m_rpc_client_create(const struct sockaddr_in *addr,
				     unsigned long prog, unsigned long vers,
				     int proto)
{
	return g2m_client_make(addr, prog, vers, proto, NULL);
}

/* AUTH_NULL client creators over the caller's socket descriptor. */
G2M_EXPORT CLIENT *clntudp_bufcreate(struct sockaddr_in *raddr,
				    unsigned long program,
				    unsigned long version,
				    g2m_rpc_timeval wait, int *sockp,
				    unsigned int sendsz, unsigned int recvsz)
{
	CLIENT *cl;

	(void)sendsz;
	(void)recvsz;
	cl = g2m_client_make(raddr, program, version, IPPROTO_UDP, sockp);
	if (cl != NULL) {
		struct g2m_rpc_priv *p = (struct g2m_rpc_priv *)cl->cl_private;

		p->retry = wait;
	}
	return cl;
}

G2M_EXPORT CLIENT *clntudp_create(struct sockaddr_in *raddr,
				 unsigned long program, unsigned long version,
				 g2m_rpc_timeval wait, int *sockp)
{
	return clntudp_bufcreate(raddr, program, version, wait, sockp,
				G2M_RPC_BUF_SIZE, G2M_RPC_BUF_SIZE);
}

G2M_EXPORT CLIENT *clnttcp_create(struct sockaddr_in *raddr,
				 unsigned long prog, unsigned long version,
				 int *sockp, unsigned int sendsz,
				 unsigned int recvsz)
{
	(void)sendsz;
	(void)recvsz;
	return g2m_client_make(raddr, prog, version, IPPROTO_TCP, sockp);
}

G2M_EXPORT CLIENT *clntraw_create(unsigned long prog, unsigned long vers)
{
	(void)prog;
	(void)vers;
	errno = ENOTSUP;
	g2m_set_create_error(RPC_SYSTEMERROR, ENOTSUP);
	return NULL;
}

G2M_EXPORT CLIENT *clntunix_create(struct sockaddr_un *raddr,
				  unsigned long prog, unsigned long vers,
				  int *sockp, unsigned int sendsz,
				  unsigned int recvsz)
{
	(void)raddr;
	(void)prog;
	(void)vers;
	(void)sockp;
	(void)sendsz;
	(void)recvsz;
	errno = ENOTSUP;
	g2m_set_create_error(RPC_SYSTEMERROR, ENOTSUP);
	return NULL;
}

static unsigned short g2m_rpcbind_port(void)
{
	const char *s = secure_getenv("G2M_RPCBIND_PORT");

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
				       unsigned int protocol,
				       enum clnt_stat *statp)
{
	struct sockaddr_in pmap_addr = *addr;
	struct pmap parms;
	g2m_rpc_timeval tv = { G2M_PMAP_TIMEOUT_SEC, 0 };
	unsigned long port = 0;
	enum clnt_stat stat;
	int sock = -1;
	CLIENT *cl;

	if (statp != NULL)
		*statp = RPC_SUCCESS;
	pmap_addr.sin_port = htons(g2m_rpcbind_port());
	cl = g2m_client_make(&pmap_addr, G2M_PMAPPROG, G2M_PMAPVERS,
			     protocol == IPPROTO_TCP ? IPPROTO_TCP :
						      IPPROTO_UDP,
			     &sock);
	if (cl == NULL) {
		if (statp != NULL)
			*statp = RPC_SYSTEMERROR;
		return 0;
	}

	parms.pm_prog = program;
	parms.pm_vers = version;
	parms.pm_prot = protocol;
	parms.pm_port = 0;
	stat = g2m_clnt_call(cl, G2M_PMAPPROC_GETPORT,
			     (g2m_xdrproc_t)g2m_xdr_pmap_proc, &parms,
			     (g2m_xdrproc_t)g2m_xdr_ulong, &port, tv);
	g2m_clnt_destroy(cl);

	if (stat == RPC_SUCCESS && port == 0)
		stat = RPC_PROGNOTREGISTERED;
	if (port > 65535)
		port = 0;
	if (statp != NULL)
		*statp = stat;
	return (unsigned short)port;
}

G2M_EXPORT unsigned short pmap_getport(struct sockaddr_in *address,
				       unsigned long program,
				       unsigned long version,
				       unsigned int protocol)
{
	enum clnt_stat stat;
	unsigned short port;

	if (address == NULL) {
		g2m_set_create_error(RPC_UNKNOWNADDR, EINVAL);
		return 0;
	}
	port = g2m_pmap_getport(address, program, version, protocol, &stat);
	if (port == 0)
		g2m_set_create_error(stat, 0);
	return port;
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
		g2m_set_create_error(RPC_SYSTEMERROR, EINVAL);
		return NULL;
	}
	if (strcmp(proto, "udp") == 0)
		proto_num = IPPROTO_UDP;
	else if (strcmp(proto, "tcp") == 0)
		proto_num = IPPROTO_TCP;
	else if (strcmp(proto, "unix") == 0) {
		/* AF_UNIX RPC transport is not implemented. */
		errno = ENOTSUP;
		g2m_set_create_error(RPC_SYSTEMERROR, ENOTSUP);
		return NULL;
	} else {
		errno = EPFNOSUPPORT;
		g2m_set_create_error(RPC_SYSTEMERROR, EPFNOSUPPORT);
		return NULL;
	}

	memset(&hints, 0, sizeof hints);
	hints.ai_family = AF_INET;
	hints.ai_socktype = proto_num == IPPROTO_UDP ? SOCK_DGRAM : SOCK_STREAM;
	hints.ai_protocol = proto_num;
	rc = getaddrinfo(hostname, NULL, &hints, &res);
	if (rc != 0 || res == NULL) {
		errno = EHOSTUNREACH;
		g2m_set_create_error(RPC_UNKNOWNHOST, 0);
		return NULL;
	}
	memcpy(&sin, res->ai_addr, sizeof sin);
	freeaddrinfo(res);
	sin.sin_port = 0;

	port = g2m_pmap_getport(&sin, prog, vers, (unsigned int)proto_num,
				NULL);
	if (port == 0) {
		errno = ENOENT; /* no binder answer or program not registered */
		g2m_set_create_error(RPC_PROGNOTREGISTERED, 0);
		return NULL;
	}
	sin.sin_port = htons(port);
	return g2m_rpc_client_create(&sin, prog, vers, proto_num);
}

/* ------------------------------------------------------------------ */
/* Error reporting, matching glibc's clnt_perr.c strings.             */

struct g2m_rpc_errtab {
	enum clnt_stat status;
	const char *message;
};

static const struct g2m_rpc_errtab g2m_rpc_errlist[] = {
	{ RPC_SUCCESS, "RPC: Success" },
	{ RPC_CANTENCODEARGS, "RPC: Can't encode arguments" },
	{ RPC_CANTDECODERES, "RPC: Can't decode result" },
	{ RPC_CANTSEND, "RPC: Unable to send" },
	{ RPC_CANTRECV, "RPC: Unable to receive" },
	{ RPC_TIMEDOUT, "RPC: Timed out" },
	{ RPC_VERSMISMATCH, "RPC: Incompatible versions of RPC" },
	{ RPC_AUTHERROR, "RPC: Authentication error" },
	{ RPC_PROGUNAVAIL, "RPC: Program unavailable" },
	{ RPC_PROGVERSMISMATCH, "RPC: Program/version mismatch" },
	{ RPC_PROCUNAVAIL, "RPC: Procedure unavailable" },
	{ RPC_CANTDECODEARGS, "RPC: Server can't decode arguments" },
	{ RPC_SYSTEMERROR, "RPC: Remote system error" },
	{ RPC_UNKNOWNHOST, "RPC: Unknown host" },
	{ RPC_UNKNOWNPROTO, "RPC: Unknown protocol" },
	{ RPC_RPCBFAILURE, "RPC: Port mapper failure" },
	{ RPC_PROGNOTREGISTERED, "RPC: Program not registered" },
	{ RPC_FAILED, "RPC: Failed (unspecified error)" },
};

static const char *g2m_auth_errmsg(enum auth_stat stat)
{
	switch (stat) {
	case AUTH_OK:
		return "Authentication OK";
	case AUTH_BADCRED:
		return "Invalid client credential";
	case AUTH_REJECTEDCRED:
		return "Server rejected credential";
	case AUTH_BADVERF:
		return "Invalid client verifier";
	case AUTH_REJECTEDVERF:
		return "Server rejected verifier";
	case AUTH_TOOWEAK:
		return "Client credential too weak";
	case AUTH_INVALIDRESP:
		return "Invalid server verifier";
	case AUTH_FAILED:
		return "Failed (unspecified error)";
	}
	return NULL;
}

G2M_EXPORT char *clnt_sperrno(enum clnt_stat stat)
{
	size_t i;

	for (i = 0; i < sizeof g2m_rpc_errlist / sizeof g2m_rpc_errlist[0];
	     i++) {
		if (g2m_rpc_errlist[i].status == stat)
			return (char *)(uintptr_t)g2m_rpc_errlist[i].message;
	}
	return (char *)(uintptr_t)"RPC: (unknown error code)";
}

G2M_EXPORT void clnt_perrno(enum clnt_stat num)
{
	fputs(clnt_sperrno(num), stderr);
}

G2M_EXPORT char *clnt_sperror(CLIENT *cl, const char *msg)
{
	static char buf[1024];
	struct rpc_err e;
	const char *errstr;

	memset(&e, 0, sizeof e);
	if (cl != NULL && cl->cl_ops != NULL && cl->cl_ops->cl_geterr != NULL)
		cl->cl_ops->cl_geterr(cl, &e);
	else
		e.re_status = RPC_FAILED;
	errstr = clnt_sperrno(e.re_status);

	switch (e.re_status) {
	case RPC_CANTSEND:
	case RPC_CANTRECV:
		snprintf(buf, sizeof buf, "%s: %s; errno = %s\n", msg,
			 errstr, strerror(e.ru.RE_errno));
		break;
	case RPC_VERSMISMATCH:
	case RPC_PROGVERSMISMATCH:
		snprintf(buf, sizeof buf,
			 "%s: %s; low version = %lu, high version = %lu",
			 msg, errstr, e.ru.RE_vers.low, e.ru.RE_vers.high);
		break;
	case RPC_AUTHERROR: {
		const char *why = g2m_auth_errmsg((enum auth_stat)e.ru.RE_why);

		if (why != NULL)
			snprintf(buf, sizeof buf, "%s: %s; why = %s\n", msg,
				 errstr, why);
		else
			snprintf(buf, sizeof buf,
				 "%s: %s; why = (unknown authentication error - %d)\n",
				 msg, errstr, (int)e.ru.RE_why);
		break;
	}
	default:
		snprintf(buf, sizeof buf, "%s: %s\n", msg, errstr);
		break;
	}
	return buf;
}

G2M_EXPORT void clnt_perror(CLIENT *clnt, const char *msg)
{
	fputs(clnt_sperror(clnt, msg), stderr);
}

G2M_EXPORT char *clnt_spcreateerror(const char *msg)
{
	static char buf[1024];
	const char *connector = "";
	const char *errstr = "";

	switch (rpc_createerr.cf_stat) {
	case RPC_RPCBFAILURE:
		connector = " - ";
		errstr = clnt_sperrno(rpc_createerr.cf_error.re_status);
		break;
	case RPC_SYSTEMERROR:
		connector = " - ";
		errstr = strerror(rpc_createerr.cf_error.ru.RE_errno);
		break;
	default:
		break;
	}
	snprintf(buf, sizeof buf, "%s: %s%s%s\n", msg,
		 clnt_sperrno(rpc_createerr.cf_stat), connector, errstr);
	return buf;
}

G2M_EXPORT void clnt_pcreateerror(const char *msg)
{
	fputs(clnt_spcreateerror(msg), stderr);
}

/* ------------------------------------------------------------------ */
/* Service side: transports, dispatch and the poll/select interface.  */

#define G2M_SVC_BUF_SIZE (64u * 1024u)
#define G2M_SVC_TCP_TIMEOUT_MS 5000

struct g2m_svc_callout {
	struct g2m_svc_callout *next;
	unsigned long prog;
	unsigned long vers;
	void (*dispatch)(struct svc_req *, SVCXPRT *);
	int mapped;
};

static struct g2m_svc_callout *g2m_svc_head;
static SVCXPRT **g2m_xports;
static int g2m_xports_size;
static int g2m_svc_exit_flag;

G2M_EXPORT bool_t pmap_set(unsigned long program, unsigned long vers,
			  int protocol, unsigned short port);
G2M_EXPORT bool_t pmap_unset(unsigned long program, unsigned long vers);

G2M_EXPORT int _rpc_dtablesize(void)
{
	static int size;

	if (size == 0) {
		long n = sysconf(_SC_OPEN_MAX);

		size = (n > 0 && n < 65536) ? (int)n : FD_SETSIZE;
	}
	return size;
}

G2M_EXPORT void xprt_register(SVCXPRT *xprt)
{
	int sock, i, slot = -1;
	struct pollfd *newp;

	if (xprt == NULL)
		return;
	sock = xprt->xp_sock;
	if (sock < 0)
		return;
	if (g2m_xports == NULL) {
		g2m_xports_size = _rpc_dtablesize();
		if (g2m_xports_size <= 0)
			g2m_xports_size = FD_SETSIZE;
		g2m_xports = calloc((size_t)g2m_xports_size,
				    sizeof(*g2m_xports));
		if (g2m_xports == NULL)
			return;
	}
	if (sock >= g2m_xports_size)
		return;

	for (i = 0; i < svc_max_pollfd; i++) {
		if (svc_pollfd[i].fd == sock) {
			slot = i;
			break;
		}
		if (svc_pollfd[i].fd == -1 && slot < 0)
			slot = i;
	}
	if (slot < 0) {
		newp = realloc(svc_pollfd,
			       ((size_t)svc_max_pollfd + 1) * sizeof(*svc_pollfd));
		if (newp == NULL)
			return;
		svc_pollfd = newp;
		slot = svc_max_pollfd++;
	}
	svc_pollfd[slot] = (struct pollfd){ .fd = sock, .events = POLLIN | POLLPRI };
	g2m_xports[sock] = xprt;
	if (sock < FD_SETSIZE)
		FD_SET(sock, &svc_fdset);
}

G2M_EXPORT void xprt_unregister(SVCXPRT *xprt)
{
	int sock, i;

	if (xprt == NULL)
		return;
	sock = xprt->xp_sock;
	if (g2m_xports == NULL || sock < 0 || sock >= g2m_xports_size ||
	    g2m_xports[sock] != xprt)
		return;
	g2m_xports[sock] = NULL;
	if (sock < FD_SETSIZE)
		FD_CLR(sock, &svc_fdset);
	for (i = 0; i < svc_max_pollfd; i++) {
		if (svc_pollfd[i].fd == sock)
			svc_pollfd[i].fd = -1;
	}
}

/* ------------------------------------------------------------------ */
/* Service transports.                                                */

struct g2m_svc_priv {
	int tcp;	 /* TCP record framing (connection or rendezvous) */
	int rendezvous;	 /* listening socket: xp_recv accepts */
	unsigned int bufsize;
	char *buf;
	XDR xdrs;
	uint32_t xid;
	int dead;
	unsigned long cache_size; /* recorded by svcudp_enablecache, see below */
};

#define G2M_SVC_DATA(x) ((struct g2m_svc_priv *)(x)->xp_p1)

static bool_t g2m_svc_decode_auth(XDR *xdrs, struct opaque_auth *oa)
{
	uint32_t flavor = 0, len = 0;

	if (!g2m_xdr_uint32(xdrs, &flavor) || !g2m_xdr_uint32(xdrs, &len))
		return G2M_FALSE;
	oa->oa_flavor = (int)flavor;
	oa->oa_length = len;
	if (len == 0) {
		oa->oa_base = NULL;
		return G2M_TRUE;
	}
	oa->oa_base = xdrs->x_private;
	if (xdrs->x_handy < len)
		return G2M_FALSE;
	{
		uint32_t padded = (len + 3u) & ~3u;

		if (xdrs->x_handy < padded)
			return G2M_FALSE;
		xdrs->x_private += padded;
		xdrs->x_handy -= padded;
	}
	return G2M_TRUE;
}

static bool_t g2m_svc_decode_call(XDR *xdrs, struct rpc_msg *msg)
{
	uint32_t v = 0;

	if (!g2m_xdr_uint32(xdrs, &v))
		return G2M_FALSE;
	msg->rm_xid = v;
	if (!g2m_xdr_uint32(xdrs, &v) || v != G2M_MSG_CALL)
		return G2M_FALSE;
	msg->rm_direction = G2M_MSG_CALL;
	if (!g2m_xdr_uint32(xdrs, &v) || v != G2M_RPC_VERSION)
		return G2M_FALSE;
	msg->ru.RM_cmb.cb_rpcvers = v;
	if (!g2m_xdr_uint32(xdrs, &v))
		return G2M_FALSE;
	msg->ru.RM_cmb.cb_prog = v;
	if (!g2m_xdr_uint32(xdrs, &v))
		return G2M_FALSE;
	msg->ru.RM_cmb.cb_vers = v;
	if (!g2m_xdr_uint32(xdrs, &v))
		return G2M_FALSE;
	msg->ru.RM_cmb.cb_proc = v;
	if (!g2m_svc_decode_auth(xdrs, &msg->ru.RM_cmb.cb_cred))
		return G2M_FALSE;
	return g2m_svc_decode_auth(xdrs, &msg->ru.RM_cmb.cb_verf);
}

static bool_t g2m_svc_encode_reply(XDR *xdrs, uint32_t xid,
				   struct rpc_msg *msg)
{
	uint32_t v;

	v = xid;
	if (!g2m_xdr_uint32(xdrs, &v))
		return G2M_FALSE;
	v = G2M_MSG_REPLY;
	if (!g2m_xdr_uint32(xdrs, &v))
		return G2M_FALSE;

	if (msg->ru.RM_rmb.rp_stat == (int)G2M_MSG_ACCEPTED) {
		v = G2M_MSG_ACCEPTED;
		if (!g2m_xdr_uint32(xdrs, &v))
			return G2M_FALSE;
		if (!g2m_xdr_opaque_auth(xdrs,
					&msg->ru.RM_rmb.ru.RP_ar.ar_verf))
			return G2M_FALSE;
		v = (uint32_t)msg->ru.RM_rmb.ru.RP_ar.ar_stat;
		if (!g2m_xdr_uint32(xdrs, &v))
			return G2M_FALSE;
		if (msg->ru.RM_rmb.ru.RP_ar.ar_stat ==
		    (int)G2M_ACCEPT_PROG_MISMATCH) {
			v = (uint32_t)msg->ru.RM_rmb.ru.RP_ar.ru.AR_versions.low;
			if (!g2m_xdr_uint32(xdrs, &v))
				return G2M_FALSE;
			v = (uint32_t)msg->ru.RM_rmb.ru.RP_ar.ru.AR_versions.high;
			if (!g2m_xdr_uint32(xdrs, &v))
				return G2M_FALSE;
		}
		if (msg->ru.RM_rmb.ru.RP_ar.ar_stat ==
		    (int)G2M_ACCEPT_SUCCESS &&
		    msg->ru.RM_rmb.ru.RP_ar.ru.AR_results.proc != NULL)
			return (*msg->ru.RM_rmb.ru.RP_ar.ru.AR_results.proc)(
				xdrs,
				msg->ru.RM_rmb.ru.RP_ar.ru.AR_results.where,
				0);
		return G2M_TRUE;
	}

	v = G2M_MSG_DENIED;
	if (!g2m_xdr_uint32(xdrs, &v))
		return G2M_FALSE;
	v = (uint32_t)msg->ru.RM_rmb.ru.RP_dr.rj_stat;
	if (!g2m_xdr_uint32(xdrs, &v))
		return G2M_FALSE;
	if (msg->ru.RM_rmb.ru.RP_dr.rj_stat == (int)G2M_REJECT_AUTH_ERROR) {
		v = (uint32_t)msg->ru.RM_rmb.ru.RP_dr.ru.RJ_why;
		return g2m_xdr_uint32(xdrs, &v);
	}
	v = (uint32_t)msg->ru.RM_rmb.ru.RP_dr.ru.RJ_versions.low;
	if (!g2m_xdr_uint32(xdrs, &v))
		return G2M_FALSE;
	v = (uint32_t)msg->ru.RM_rmb.ru.RP_dr.ru.RJ_versions.high;
	return g2m_xdr_uint32(xdrs, &v);
}

static bool_t g2m_svcudp_recv(SVCXPRT *xprt, struct rpc_msg *msg)
{
	struct g2m_svc_priv *p = G2M_SVC_DATA(xprt);
	socklen_t len = sizeof(xprt->xp_raddr);
	ssize_t n;

	do {
		n = recvfrom(xprt->xp_sock, p->buf, p->bufsize, 0,
			     (struct sockaddr *)&xprt->xp_raddr, &len);
	} while (n < 0 && errno == EINTR);
	xprt->xp_addrlen = (int)len;
	if (n < 16)
		return G2M_FALSE;
	g2m_mem_xdr_create(&p->xdrs, p->buf, (unsigned int)n, XDR_DECODE);
	if (!g2m_svc_decode_call(&p->xdrs, msg))
		return G2M_FALSE;
	p->xid = (uint32_t)msg->rm_xid;
	return G2M_TRUE;
}

static enum xprt_stat g2m_svcudp_stat(SVCXPRT *xprt)
{
	(void)xprt;
	return XPRT_IDLE;
}

static bool_t g2m_svcudp_getargs(SVCXPRT *xprt, g2m_xdrproc_t xdr_args,
				char *args_ptr)
{
	struct g2m_svc_priv *p = G2M_SVC_DATA(xprt);

	if (xdr_args == NULL)
		return G2M_TRUE;
	return (*xdr_args)(&p->xdrs, args_ptr, 0);
}

static bool_t g2m_svcudp_reply(SVCXPRT *xprt, struct rpc_msg *msg)
{
	struct g2m_svc_priv *p = G2M_SVC_DATA(xprt);
	unsigned int len;
	ssize_t n;

	g2m_mem_xdr_create(&p->xdrs, p->buf, p->bufsize, XDR_ENCODE);
	if (!g2m_svc_encode_reply(&p->xdrs, p->xid, msg))
		return G2M_FALSE;
	len = (unsigned int)(p->xdrs.x_private - p->xdrs.x_base);
	n = sendto(xprt->xp_sock, p->buf, len, 0,
		   (struct sockaddr *)&xprt->xp_raddr, (socklen_t)xprt->xp_addrlen);
	return n == (ssize_t)len;
}

static bool_t g2m_svcudp_freeargs(SVCXPRT *xprt, g2m_xdrproc_t xdr_args,
				 char *args_ptr)
{
	struct g2m_svc_priv *p = G2M_SVC_DATA(xprt);

	p->xdrs.x_op = XDR_FREE;
	if (xdr_args == NULL)
		return G2M_TRUE;
	return (*xdr_args)(&p->xdrs, args_ptr, 0);
}

static void g2m_svcudp_destroy(SVCXPRT *xprt)
{
	struct g2m_svc_priv *p;

	if (xprt == NULL)
		return;
	p = G2M_SVC_DATA(xprt);
	xprt_unregister(xprt);
	close(xprt->xp_sock);
	if (p != NULL) {
		free(p->buf);
		free(p);
	}
	free(xprt);
}

static const struct xp_ops g2m_svcudp_ops = {
	g2m_svcudp_recv,
	g2m_svcudp_stat,
	g2m_svcudp_getargs,
	g2m_svcudp_reply,
	g2m_svcudp_freeargs,
	g2m_svcudp_destroy,
};

static SVCXPRT *g2m_svc_alloc(int fd, unsigned int bufsize)
{
	SVCXPRT *xprt;
	struct g2m_svc_priv *p;

	if (bufsize < 1024)
		bufsize = 1024;
	if (bufsize > (unsigned int)INT_MAX - 3) {
		errno = EOVERFLOW;
		return NULL;
	}
	bufsize = (bufsize + 3u) & ~3u;
	xprt = calloc(1, sizeof(*xprt));
	p = calloc(1, sizeof(*p));
	if (xprt == NULL || p == NULL) {
		free(xprt);
		free(p);
		errno = ENOMEM;
		return NULL;
	}
	p->buf = malloc(bufsize);
	if (p->buf == NULL) {
		free(p);
		free(xprt);
		errno = ENOMEM;
		return NULL;
	}
	p->bufsize = bufsize;
	xprt->xp_sock = fd;
	xprt->xp_verf = _null_auth;
	xprt->xp_p1 = (char *)p;
	return xprt;
}

G2M_EXPORT SVCXPRT *svcudp_bufcreate(int sock, unsigned int sendsz,
				     unsigned int recvsz)
{
	struct sockaddr_in addr;
	socklen_t len = sizeof(addr);
	unsigned int bufsize = sendsz > recvsz ? sendsz : recvsz;
	int made = 0;
	SVCXPRT *xprt;

	if (sock == -1) {
		sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
		if (sock < 0)
			return NULL;
		made = 1;
	}
	memset(&addr, 0, sizeof addr);
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_ANY);
	addr.sin_port = 0;
	(void)bind(sock, (struct sockaddr *)&addr, sizeof addr);
	if (getsockname(sock, (struct sockaddr *)&addr, &len) < 0) {
		if (made)
			close(sock);
		return NULL;
	}
	xprt = g2m_svc_alloc(sock, bufsize);
	if (xprt == NULL) {
		if (made)
			close(sock);
		return NULL;
	}
	xprt->xp_port = ntohs(addr.sin_port);
	xprt->xp_ops = &g2m_svcudp_ops;
	xprt_register(xprt);
	return xprt;
}

G2M_EXPORT SVCXPRT *svcudp_create(int sock)
{
	return svcudp_bufcreate(sock, 8800, 8800);
}

/*
 * glibc enables a reply cache here.  The shim records the requested size on
 * the transport but does not replay cached replies: a cache would have to
 * key on the full call (xid, program, version, procedure and peer address)
 * and duplicate the service's side effects.  Returning TRUE keeps callers
 * that only treat FALSE as fatal working; the cache is simply a no-op.
 */
G2M_EXPORT bool_t svcudp_enablecache(SVCXPRT *transp, unsigned long size)
{
	struct g2m_svc_priv *p;

	if (transp == NULL || size == 0)
		return G2M_FALSE;
	p = G2M_SVC_DATA(transp);
	if (p == NULL)
		return G2M_FALSE;
	p->cache_size = size;
	return G2M_TRUE;
}

static bool_t g2m_svctcp_conn_recv(SVCXPRT *xprt, struct rpc_msg *msg)
{
	struct g2m_svc_priv *p = G2M_SVC_DATA(xprt);
	int64_t deadline = g2m_now_ms() + G2M_SVC_TCP_TIMEOUT_MS;
	ssize_t n;

	n = g2m_tcp_recv_record(xprt->xp_sock, p->buf, p->bufsize, deadline);
	if (n < 0) {
		p->dead = 1;
		return G2M_FALSE;
	}
	g2m_mem_xdr_create(&p->xdrs, p->buf, (unsigned int)n, XDR_DECODE);
	if (!g2m_svc_decode_call(&p->xdrs, msg)) {
		p->dead = 1;
		return G2M_FALSE;
	}
	p->xid = (uint32_t)msg->rm_xid;
	return G2M_TRUE;
}

static enum xprt_stat g2m_svctcp_conn_stat(SVCXPRT *xprt)
{
	struct g2m_svc_priv *p = G2M_SVC_DATA(xprt);

	return p->dead ? XPRT_DIED : XPRT_IDLE;
}

static bool_t g2m_svctcp_conn_getargs(SVCXPRT *xprt, g2m_xdrproc_t xdr_args,
				     char *args_ptr)
{
	struct g2m_svc_priv *p = G2M_SVC_DATA(xprt);

	if (xdr_args == NULL)
		return G2M_TRUE;
	return (*xdr_args)(&p->xdrs, args_ptr, 0);
}

static bool_t g2m_svctcp_conn_reply(SVCXPRT *xprt, struct rpc_msg *msg)
{
	struct g2m_svc_priv *p = G2M_SVC_DATA(xprt);
	unsigned int len;

	g2m_mem_xdr_create(&p->xdrs, p->buf, p->bufsize, XDR_ENCODE);
	if (!g2m_svc_encode_reply(&p->xdrs, p->xid, msg))
		return G2M_FALSE;
	len = (unsigned int)(p->xdrs.x_private - p->xdrs.x_base);
	return g2m_tcp_send_record(xprt->xp_sock, p->buf, len,
				  g2m_now_ms() + G2M_SVC_TCP_TIMEOUT_MS) == 0;
}

static bool_t g2m_svctcp_conn_freeargs(SVCXPRT *xprt, g2m_xdrproc_t xdr_args,
				      char *args_ptr)
{
	struct g2m_svc_priv *p = G2M_SVC_DATA(xprt);

	p->xdrs.x_op = XDR_FREE;
	if (xdr_args == NULL)
		return G2M_TRUE;
	return (*xdr_args)(&p->xdrs, args_ptr, 0);
}

static const struct xp_ops g2m_svctcp_conn_ops = {
	g2m_svctcp_conn_recv,
	g2m_svctcp_conn_stat,
	g2m_svctcp_conn_getargs,
	g2m_svctcp_conn_reply,
	g2m_svctcp_conn_freeargs,
	g2m_svcudp_destroy, /* identical resource ownership */
};

static bool_t g2m_svctcp_rendezvous_recv(SVCXPRT *xprt, struct rpc_msg *msg)
{
	struct g2m_svc_priv *rp = G2M_SVC_DATA(xprt);
	struct sockaddr_in addr;
	socklen_t len = sizeof addr;
	SVCXPRT *conn;
	int fd;

	(void)msg;
	for (;;) {
		len = sizeof addr;
		fd = accept(xprt->xp_sock, (struct sockaddr *)&addr, &len);
		if (fd >= 0)
			break;
		if (errno == EINTR)
			continue;
		return G2M_FALSE;
	}
	conn = g2m_svc_alloc(fd, rp->bufsize);
	if (conn == NULL) {
		close(fd);
		return G2M_FALSE;
	}
	conn->xp_ops = &g2m_svctcp_conn_ops;
	conn->xp_raddr = addr;
	conn->xp_addrlen = (int)len;
	conn->xp_port = 0;
	xprt_register(conn);
	return G2M_FALSE;
}

static enum xprt_stat g2m_svctcp_rendezvous_stat(SVCXPRT *xprt)
{
	(void)xprt;
	return XPRT_IDLE;
}

static bool_t g2m_svctcp_rendezvous_getargs(SVCXPRT *xprt,
					   g2m_xdrproc_t xdr_args,
					   char *args_ptr)
{
	(void)xprt;
	(void)xdr_args;
	(void)args_ptr;
	return G2M_FALSE;
}

static bool_t g2m_svctcp_rendezvous_reply(SVCXPRT *xprt, struct rpc_msg *msg)
{
	(void)xprt;
	(void)msg;
	return G2M_FALSE;
}

static bool_t g2m_svctcp_rendezvous_freeargs(SVCXPRT *xprt,
					    g2m_xdrproc_t xdr_args,
					    char *args_ptr)
{
	(void)xprt;
	(void)xdr_args;
	(void)args_ptr;
	return G2M_FALSE;
}

static const struct xp_ops g2m_svctcp_rendezvous_ops = {
	g2m_svctcp_rendezvous_recv,
	g2m_svctcp_rendezvous_stat,
	g2m_svctcp_rendezvous_getargs,
	g2m_svctcp_rendezvous_reply,
	g2m_svctcp_rendezvous_freeargs,
	g2m_svcudp_destroy,
};

G2M_EXPORT SVCXPRT *svctcp_create(int sock, unsigned int send_size,
				  unsigned int recv_size)
{
	struct sockaddr_in addr;
	socklen_t len = sizeof addr;
	unsigned int bufsize = send_size > recv_size ? send_size : recv_size;
	int made = 0;
	SVCXPRT *xprt;

	if (sock == -1) {
		sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
		if (sock < 0)
			return NULL;
		made = 1;
	}
	memset(&addr, 0, sizeof addr);
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_ANY);
	addr.sin_port = 0;
	(void)bind(sock, (struct sockaddr *)&addr, sizeof addr);
	if (getsockname(sock, (struct sockaddr *)&addr, &len) < 0 ||
	    listen(sock, 16) < 0) {
		if (made)
			close(sock);
		return NULL;
	}
	xprt = g2m_svc_alloc(sock, bufsize);
	if (xprt == NULL) {
		if (made)
			close(sock);
		return NULL;
	}
	G2M_SVC_DATA(xprt)->tcp = 1;
	G2M_SVC_DATA(xprt)->rendezvous = 1;
	xprt->xp_port = ntohs(addr.sin_port);
	xprt->xp_ops = &g2m_svctcp_rendezvous_ops;
	xprt_register(xprt);
	return xprt;
}

G2M_EXPORT SVCXPRT *svcfd_create(int fd, unsigned int send_size,
				 unsigned int recv_size)
{
	SVCXPRT *xprt;
	unsigned int bufsize = send_size > recv_size ? send_size : recv_size;

	xprt = g2m_svc_alloc(fd, bufsize);
	if (xprt == NULL)
		return NULL;
	G2M_SVC_DATA(xprt)->tcp = 1;
	xprt->xp_ops = &g2m_svctcp_conn_ops;
	xprt_register(xprt);
	return xprt;
}

G2M_EXPORT SVCXPRT *svcraw_create(void)
{
	errno = ENOTSUP;
	return NULL;
}

G2M_EXPORT SVCXPRT *svcunix_create(int sock, unsigned int sendsize,
				   unsigned int recvsize, char *path)
{
	(void)sock;
	(void)sendsize;
	(void)recvsize;
	(void)path;
	errno = ENOTSUP;
	return NULL;
}

G2M_EXPORT SVCXPRT *svcunixfd_create(int fd, unsigned int sendsize,
				     unsigned int recvsize)
{
	(void)fd;
	(void)sendsize;
	(void)recvsize;
	errno = ENOTSUP;
	return NULL;
}

/* ------------------------------------------------------------------ */
/* Service registration and dispatch.                                 */

static struct g2m_svc_callout *g2m_svc_find(unsigned long prog,
					    unsigned long vers,
					    struct g2m_svc_callout **prev)
{
	struct g2m_svc_callout *s, *p = NULL;

	for (s = g2m_svc_head; s != NULL; s = s->next) {
		if (s->prog == prog && s->vers == vers)
			break;
		p = s;
	}
	if (prev != NULL)
		*prev = p;
	return s;
}

G2M_EXPORT bool_t svc_register(SVCXPRT *xprt, unsigned long prog,
			       unsigned long vers,
			       void (*dispatch)(struct svc_req *, SVCXPRT *),
			       unsigned long protocol)
{
	struct g2m_svc_callout *s, *prev;
	int mapped = 0;

	if (xprt == NULL || dispatch == NULL)
		return G2M_FALSE;
	s = g2m_svc_find(prog, vers, &prev);
	if (s != NULL) {
		if (s->dispatch != dispatch)
			return G2M_FALSE;
	} else {
		s = calloc(1, sizeof(*s));
		if (s == NULL)
			return G2M_FALSE;
		s->prog = prog;
		s->vers = vers;
		s->dispatch = dispatch;
		s->next = g2m_svc_head;
		g2m_svc_head = s;
	}
	if (protocol != 0) {
		if (!pmap_set(prog, vers, (int)protocol,
			      (unsigned short)xprt->xp_port))
			return G2M_FALSE;
		mapped = 1;
	}
	s->mapped = s->mapped || mapped;
	return G2M_TRUE;
}

G2M_EXPORT void svc_unregister(unsigned long prog, unsigned long vers)
{
	struct g2m_svc_callout *s, *prev;

	s = g2m_svc_find(prog, vers, &prev);
	if (s == NULL)
		return;
	if (prev == NULL)
		g2m_svc_head = s->next;
	else
		prev->next = s->next;
	if (s->mapped)
		(void)pmap_unset(prog, vers);
	free(s);
}

G2M_EXPORT bool_t svc_sendreply(SVCXPRT *xprt, g2m_xdrproc_t xdr_results,
			       char *xdr_location)
{
	struct rpc_msg msg;

	memset(&msg, 0, sizeof msg);
	msg.rm_direction = G2M_MSG_REPLY;
	msg.ru.RM_rmb.rp_stat = G2M_MSG_ACCEPTED;
	msg.ru.RM_rmb.ru.RP_ar.ar_verf = xprt->xp_verf;
	msg.ru.RM_rmb.ru.RP_ar.ar_stat = G2M_ACCEPT_SUCCESS;
	msg.ru.RM_rmb.ru.RP_ar.ru.AR_results.where = xdr_location;
	msg.ru.RM_rmb.ru.RP_ar.ru.AR_results.proc = xdr_results;
	return xprt->xp_ops->xp_reply(xprt, &msg);
}

static void g2m_svc_err_reply(SVCXPRT *xprt, int ar_stat)
{
	struct rpc_msg msg;

	memset(&msg, 0, sizeof msg);
	msg.rm_direction = G2M_MSG_REPLY;
	msg.ru.RM_rmb.rp_stat = G2M_MSG_ACCEPTED;
	msg.ru.RM_rmb.ru.RP_ar.ar_verf = xprt->xp_verf;
	msg.ru.RM_rmb.ru.RP_ar.ar_stat = ar_stat;
	(void)xprt->xp_ops->xp_reply(xprt, &msg);
}

G2M_EXPORT void svcerr_decode(SVCXPRT *xprt)
{
	g2m_svc_err_reply(xprt, G2M_ACCEPT_GARBAGE_ARGS);
}

G2M_EXPORT void svcerr_noproc(SVCXPRT *xprt)
{
	g2m_svc_err_reply(xprt, G2M_ACCEPT_PROC_UNAVAIL);
}

G2M_EXPORT void svcerr_noprog(SVCXPRT *xprt)
{
	g2m_svc_err_reply(xprt, G2M_ACCEPT_PROG_UNAVAIL);
}

G2M_EXPORT void svcerr_systemerr(SVCXPRT *xprt)
{
	g2m_svc_err_reply(xprt, G2M_ACCEPT_SYSTEM_ERR);
}

G2M_EXPORT void svcerr_progvers(SVCXPRT *xprt, unsigned long low_vers,
			       unsigned long high_vers)
{
	struct rpc_msg msg;

	memset(&msg, 0, sizeof msg);
	msg.rm_direction = G2M_MSG_REPLY;
	msg.ru.RM_rmb.rp_stat = G2M_MSG_ACCEPTED;
	msg.ru.RM_rmb.ru.RP_ar.ar_verf = xprt->xp_verf;
	msg.ru.RM_rmb.ru.RP_ar.ar_stat = G2M_ACCEPT_PROG_MISMATCH;
	msg.ru.RM_rmb.ru.RP_ar.ru.AR_versions.low = low_vers;
	msg.ru.RM_rmb.ru.RP_ar.ru.AR_versions.high = high_vers;
	(void)xprt->xp_ops->xp_reply(xprt, &msg);
}

G2M_EXPORT void svcerr_auth(SVCXPRT *xprt, enum auth_stat why)
{
	struct rpc_msg msg;

	memset(&msg, 0, sizeof msg);
	msg.rm_direction = G2M_MSG_REPLY;
	msg.ru.RM_rmb.rp_stat = G2M_MSG_DENIED;
	msg.ru.RM_rmb.ru.RP_dr.rj_stat = G2M_REJECT_AUTH_ERROR;
	msg.ru.RM_rmb.ru.RP_dr.ru.RJ_why = (int)why;
	(void)xprt->xp_ops->xp_reply(xprt, &msg);
}

G2M_EXPORT void svcerr_weakauth(SVCXPRT *xprt)
{
	svcerr_auth(xprt, AUTH_TOOWEAK);
}

G2M_EXPORT void svc_getreq_common(const int fd)
{
	SVCXPRT *xprt;
	struct rpc_msg msg;
	enum xprt_stat stat;

	if (fd < 0 || g2m_xports == NULL || fd >= g2m_xports_size)
		return;
	xprt = g2m_xports[fd];
	if (xprt == NULL)
		return;
	do {
		memset(&msg, 0, sizeof msg);
		if (xprt->xp_ops->xp_recv(xprt, &msg)) {
			struct svc_req r;
			struct g2m_svc_callout *s;
			unsigned long low = ~0UL, high = 0;
			int prog_found = 0;

			memset(&r, 0, sizeof r);
			r.rq_prog = msg.ru.RM_cmb.cb_prog;
			r.rq_vers = msg.ru.RM_cmb.cb_vers;
			r.rq_proc = msg.ru.RM_cmb.cb_proc;
			r.rq_cred = msg.ru.RM_cmb.cb_cred;
			r.rq_xprt = xprt;

			if (r.rq_cred.oa_flavor != (int)G2M_AUTH_NULL) {
				svcerr_auth(xprt, AUTH_TOOWEAK);
				goto call_done;
			}
			xprt->xp_verf = _null_auth;
			for (s = g2m_svc_head; s != NULL; s = s->next) {
				if (s->prog != r.rq_prog)
					continue;
				if (s->vers == r.rq_vers) {
					s->dispatch(&r, xprt);
					goto call_done;
				}
				prog_found = 1;
				if (s->vers < low)
					low = s->vers;
				if (s->vers > high)
					high = s->vers;
			}
			if (prog_found)
				svcerr_progvers(xprt, low, high);
			else
				svcerr_noprog(xprt);
		}
call_done:
		/* Dispatch may destroy or replace its own transport. */
		if (g2m_xports[fd] != xprt)
			break;
		stat = xprt->xp_ops->xp_stat(xprt);
		if (stat == XPRT_DIED) {
			xprt->xp_ops->xp_destroy(xprt);
			break;
		}
	} while (stat == XPRT_MOREREQS);
}

G2M_EXPORT void svc_getreq(int rdfds)
{
	int i;

	for (i = 0; i < 32 && i < _rpc_dtablesize(); i++) {
		if (rdfds & (1u << i))
			svc_getreq_common(i);
	}
}

G2M_EXPORT void svc_getreqset(fd_set *readfds)
{
	int setsize = _rpc_dtablesize();
	int fd;

	if (readfds == NULL)
		return;
	if (setsize > FD_SETSIZE)
		setsize = FD_SETSIZE;
	for (fd = 0; fd < setsize; fd++) {
		if (FD_ISSET(fd, readfds))
			svc_getreq_common(fd);
	}
}

static void g2m_svc_getreq_poll(struct pollfd *pfdp, int count, int pollretval)
{
	int i, fds_found;

	if (pfdp == NULL || pollretval <= 0)
		return;
	for (i = fds_found = 0; i < count; i++) {
		/* The exported poll vector itself may be reallocated by a
		   dispatch callback; its existing indices remain valid. */
		struct pollfd p = pfdp[i];

		if (p.fd >= 0 && p.revents) {
			if (p.revents & POLLNVAL) {
				if (g2m_xports != NULL &&
				    p.fd < g2m_xports_size)
					xprt_unregister(g2m_xports[p.fd]);
			} else {
				int live = pfdp == svc_pollfd;

				svc_getreq_common(p.fd);
				if (live)
					pfdp = svc_pollfd;
			}
			if (++fds_found >= pollretval)
				break;
		}
	}
}

G2M_EXPORT void svc_getreq_poll(struct pollfd *pfdp, int pollretval)
{
	g2m_svc_getreq_poll(pfdp, svc_max_pollfd, pollretval);
}

G2M_EXPORT void svc_exit(void)
{
	g2m_svc_exit_flag = 1;
}

G2M_EXPORT void svc_run(void)
{
	struct pollfd *local = NULL;
	int local_max = 0;

	while (!g2m_svc_exit_flag) {
		int i, r;

		if (svc_max_pollfd == 0 || svc_pollfd == NULL)
			break;
		if (local_max != svc_max_pollfd) {
			struct pollfd *n = realloc(local, sizeof(*local) *
						  (size_t)svc_max_pollfd);

			if (n == NULL)
				break;
			local = n;
			local_max = svc_max_pollfd;
		}
		for (i = 0; i < svc_max_pollfd; i++) {
			local[i].fd = svc_pollfd[i].fd;
			local[i].events = svc_pollfd[i].events;
			local[i].revents = 0;
		}
		r = poll(local, (nfds_t)local_max, -1);
		if (r < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (r == 0)
			continue;
		g2m_svc_getreq_poll(local, local_max, r);
	}
	g2m_svc_exit_flag = 0;
	free(local);
}

/* ------------------------------------------------------------------ */
/* Portmapper client helpers, registerrpc and local address lookup.   */

static bool_t g2m_xdr_void_proc(XDR *xdrs, void *obj, ...)
{
	(void)xdrs;
	(void)obj;
	return G2M_TRUE;
}

G2M_EXPORT void get_myaddress(struct sockaddr_in *addr)
{
	struct ifaddrs *ifa = NULL, *run;
	int loopback = 1;

	if (addr == NULL)
		return;
	memset(addr, 0, sizeof *addr);
	addr->sin_family = AF_INET;
	addr->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr->sin_port = htons(g2m_rpcbind_port());

	if (getifaddrs(&ifa) != 0)
		return;
again:
	for (run = ifa; run != NULL; run = run->ifa_next) {
		if ((run->ifa_flags & IFF_UP) != 0 &&
		    run->ifa_addr != NULL &&
		    run->ifa_addr->sa_family == AF_INET &&
		    ((run->ifa_flags & IFF_LOOPBACK) != 0 || loopback == 0)) {
			*addr = *(struct sockaddr_in *)run->ifa_addr;
			addr->sin_port = htons(g2m_rpcbind_port());
			break;
		}
	}
	if (run == NULL && loopback == 1) {
		loopback = 0;
		goto again;
	}
	freeifaddrs(ifa);
}

static CLIENT *g2m_binder_client(void)
{
	struct sockaddr_in addr;
	int sock = -1;

	get_myaddress(&addr);
	return g2m_client_make(&addr, G2M_PMAPPROG, G2M_PMAPVERS,
			       IPPROTO_UDP, &sock);
}

G2M_EXPORT bool_t pmap_set(unsigned long program, unsigned long vers,
			  int protocol, unsigned short port)
{
	struct pmap parms;
	g2m_rpc_timeval tv = { G2M_PMAP_TIMEOUT_SEC, 0 };
	bool_t rslt = G2M_FALSE;
	CLIENT *cl = g2m_binder_client();

	if (cl == NULL)
		return G2M_FALSE;
	parms.pm_prog = program;
	parms.pm_vers = vers;
	parms.pm_prot = (unsigned long)protocol;
	parms.pm_port = port;
	if (g2m_clnt_call(cl, G2M_PMAPPROC_SET,
			  (g2m_xdrproc_t)g2m_xdr_pmap_proc, &parms,
			  (g2m_xdrproc_t)g2m_xdr_bool, &rslt, tv) != RPC_SUCCESS)
		rslt = G2M_FALSE;
	g2m_clnt_destroy(cl);
	return rslt;
}

G2M_EXPORT bool_t pmap_unset(unsigned long program, unsigned long vers)
{
	struct pmap parms;
	g2m_rpc_timeval tv = { G2M_PMAP_TIMEOUT_SEC, 0 };
	bool_t rslt = G2M_FALSE;
	CLIENT *cl = g2m_binder_client();

	if (cl == NULL)
		return G2M_FALSE;
	parms.pm_prog = program;
	parms.pm_vers = vers;
	parms.pm_prot = 0;
	parms.pm_port = 0;
	if (g2m_clnt_call(cl, G2M_PMAPPROC_UNSET,
			  (g2m_xdrproc_t)g2m_xdr_pmap_proc, &parms,
			  (g2m_xdrproc_t)g2m_xdr_bool, &rslt, tv) != RPC_SUCCESS)
		rslt = G2M_FALSE;
	g2m_clnt_destroy(cl);
	return rslt;
}

G2M_EXPORT struct pmaplist *pmap_getmaps(struct sockaddr_in *address)
{
	struct pmaplist *list = NULL;
	g2m_rpc_timeval tv = { G2M_PMAP_TIMEOUT_SEC, 0 };
	int sock = -1;
	CLIENT *cl;

	if (address == NULL)
		return NULL;
	cl = g2m_client_make(address, G2M_PMAPPROG, G2M_PMAPVERS,
			     IPPROTO_UDP, &sock);
	if (cl == NULL)
		return NULL;
	if (g2m_clnt_call(cl, G2M_PMAPPROC_DUMP,
			  (g2m_xdrproc_t)g2m_xdr_void_proc, NULL,
			  (g2m_xdrproc_t)xdr_pmaplist, &list, tv) != RPC_SUCCESS)
		list = NULL;
	g2m_clnt_destroy(cl);
	return list;
}

G2M_EXPORT enum clnt_stat pmap_rmtcall(struct sockaddr_in *addr,
				      unsigned long prog, unsigned long vers,
				      unsigned long proc,
				      g2m_xdrproc_t xdrargs, char *argsp,
				      g2m_xdrproc_t xdrres, char *resp,
				      g2m_rpc_timeval tout,
				      unsigned long *port_ptr)
{
	struct sockaddr_in a;
	unsigned short port;
	enum clnt_stat stat;
	int sock = -1;
	CLIENT *cl;

	if (addr == NULL)
		return RPC_UNKNOWNADDR;
	port = pmap_getport(addr, prog, vers, IPPROTO_UDP);
	if (port == 0)
		return rpc_createerr.cf_stat != RPC_SUCCESS ?
			rpc_createerr.cf_stat : RPC_PROGNOTREGISTERED;
	a = *addr;
	a.sin_port = htons(port);
	cl = g2m_client_make(&a, prog, vers, IPPROTO_UDP, &sock);
	if (cl == NULL)
		return RPC_SYSTEMERROR;
	stat = g2m_clnt_call(cl, proc, xdrargs, argsp, xdrres, resp, tout);
	g2m_clnt_destroy(cl);
	if (port_ptr != NULL)
		*port_ptr = port;
	return stat;
}

G2M_EXPORT int getrpcport(const char *host, unsigned long prognum,
			  unsigned long versnum, unsigned int proto)
{
	struct addrinfo hints, *res = NULL;
	struct sockaddr_in sin;
	int rc;

	if (host == NULL)
		return 0;
	memset(&hints, 0, sizeof hints);
	hints.ai_family = AF_INET;
	hints.ai_socktype = proto == IPPROTO_TCP ? SOCK_STREAM : SOCK_DGRAM;
	hints.ai_protocol = proto;
	rc = getaddrinfo(host, NULL, &hints, &res);
	if (rc != 0 || res == NULL)
		return 0;
	memcpy(&sin, res->ai_addr, sizeof sin);
	freeaddrinfo(res);
	return (int)pmap_getport(&sin, prognum, versnum, proto);
}

/*
 * <rpc/pmap_rmt.h> argument/result containers.  The XDR routines live in
 * xdr_ext.c; both files are part of the same DSO.
 */
struct rmtcallargs {
	unsigned long prog, vers, proc, arglen;
	char *args_ptr;
	g2m_xdrproc_t xdr_args;
};

struct rmtcallres {
	unsigned long *port_ptr;
	unsigned long resultslen;
	char *results_ptr;
	g2m_xdrproc_t xdr_results;
};

typedef bool_t (*g2m_resultproc_t)(char *, struct sockaddr_in *);

extern bool_t xdr_rmtcall_args(XDR *, struct rmtcallargs *);
extern bool_t xdr_rmtcallres(XDR *, struct rmtcallres *);

/*
 * Classic simplified RPC front end: resolve HOST, ask the binder for the
 * program's UDP port, create a UDP client and perform one call.  No client
 * is cached between calls (glibc caches one per thread); the observable
 * result is the same enum clnt_stat value.
 */
G2M_EXPORT int callrpc(const char *host, unsigned long prognum,
		       unsigned long versnum, unsigned long procnum,
		       g2m_xdrproc_t inproc, const char *in,
		       g2m_xdrproc_t outproc, char *out)
{
	struct addrinfo hints, *res = NULL;
	struct sockaddr_in server_addr;
	g2m_rpc_timeval timeout = { 5, 0 }, tottimeout = { 25, 0 };
	enum clnt_stat stat;
	unsigned short port;
	int sock = -1, rc;
	CLIENT *cl;

	if (host == NULL) {
		g2m_set_create_error(RPC_UNKNOWNHOST, 0);
		return (int)RPC_UNKNOWNHOST;
	}
	memset(&hints, 0, sizeof hints);
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_DGRAM;
	hints.ai_protocol = IPPROTO_UDP;
	rc = getaddrinfo(host, NULL, &hints, &res);
	if (rc != 0 || res == NULL) {
		g2m_set_create_error(RPC_UNKNOWNHOST, 0);
		return (int)RPC_UNKNOWNHOST;
	}
	memcpy(&server_addr, res->ai_addr, sizeof server_addr);
	freeaddrinfo(res);
	server_addr.sin_port = 0;

	port = pmap_getport(&server_addr, prognum, versnum, IPPROTO_UDP);
	if (port == 0)
		return (int)rpc_createerr.cf_stat;
	server_addr.sin_port = htons(port);

	cl = clntudp_create(&server_addr, prognum, versnum, timeout, &sock);
	if (cl == NULL)
		return (int)rpc_createerr.cf_stat;
	stat = g2m_clnt_call(cl, procnum, inproc, (void *)(uintptr_t)in,
			     outproc, out, tottimeout);
	g2m_clnt_destroy(cl);
	return (int)stat;
}

static int g2m_broadcast_nets(struct in_addr *addrs, int naddrs)
{
	struct ifaddrs *ifa = NULL, *run;
	int i = 0;

	if (getifaddrs(&ifa) != 0)
		return 0;
	for (run = ifa; run != NULL && i < naddrs; run = run->ifa_next) {
		if ((run->ifa_flags & IFF_BROADCAST) != 0 &&
		    (run->ifa_flags & IFF_UP) != 0 &&
		    run->ifa_addr != NULL &&
		    run->ifa_addr->sa_family == AF_INET &&
		    run->ifa_broadaddr != NULL)
			addrs[i++] = ((struct sockaddr_in *)
				      run->ifa_broadaddr)->sin_addr;
	}
	freeifaddrs(ifa);
	return i;
}

/*
 * Broadcasts a PMAPPROC_CALLIT request on the UDP portmapper port and calls
 * EACHRESULT for every valid response.  Eachresult returning TRUE stops the
 * loop.  When eachresult is NULL the request is only sent (glibc semantics:
 * the result is RPC_SUCCESS).  Modelled on glibc's pmap_rmt.c.
 */
G2M_EXPORT enum clnt_stat clnt_broadcast(unsigned long prog,
					unsigned long vers,
					unsigned long proc,
					g2m_xdrproc_t xargs, char *argsp,
					g2m_xdrproc_t xresults,
					char *resultsp,
					g2m_resultproc_t eachresult)
{
	enum clnt_stat stat = RPC_FAILED;
	struct sockaddr_in baddr, raddr;
	struct rmtcallargs a;
	struct rmtcallres r;
	struct in_addr addrs[20];
	struct rpc_err err;
	g2m_rpc_timeval t;
	char outbuf[1400], inbuf[8800];
	unsigned long port = 0;
	struct pollfd pfd;
	XDR xdrs;
	uint32_t xid;
	int sock = -1, on = 1, nets, i, outlen;
	bool_t done = G2M_FALSE;

	sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	if (sock < 0) {
		stat = RPC_CANTSEND;
		goto done;
	}
	(void)setsockopt(sock, SOL_SOCKET, SO_BROADCAST, &on, sizeof on);
	nets = g2m_broadcast_nets(addrs, 20);

	memset(&baddr, 0, sizeof baddr);
	baddr.sin_family = AF_INET;
	baddr.sin_port = htons(g2m_rpcbind_port());
	baddr.sin_addr.s_addr = htonl(INADDR_ANY);

	xid = g2m_next_xid();
	a.prog = prog;
	a.vers = vers;
	a.proc = proc;
	a.arglen = 0;
	a.args_ptr = argsp;
	a.xdr_args = xargs;
	r.port_ptr = &port;
	r.resultslen = 0;
	r.results_ptr = resultsp;
	r.xdr_results = xresults;

	g2m_mem_xdr_create(&xdrs, outbuf, sizeof outbuf, XDR_ENCODE);
	if (!g2m_xdr_call_header(&xdrs, xid, G2M_PMAPPROG, G2M_PMAPVERS,
				G2M_PMAPPROC_CALLIT, NULL) ||
	    !xdr_rmtcall_args(&xdrs, &a)) {
		stat = RPC_CANTENCODEARGS;
		goto done;
	}
	outlen = (int)(xdrs.x_private - xdrs.x_base);
	if (outlen <= 0 || (size_t)outlen > sizeof outbuf) {
		stat = RPC_CANTENCODEARGS;
		goto done;
	}

	for (t.tv_sec = 4; t.tv_sec <= 14; t.tv_sec += 2) {
		t.tv_usec = 0;
		for (i = 0; i < nets; i++) {
			baddr.sin_addr = addrs[i];
			if (sendto(sock, outbuf, (size_t)outlen, 0,
				   (struct sockaddr *)&baddr,
				   sizeof baddr) != outlen) {
				stat = RPC_CANTSEND;
				goto done;
			}
		}
		if (eachresult == NULL) {
			stat = RPC_SUCCESS;
			goto done;
		}
recv_again:
		pfd.fd = sock;
		pfd.events = POLLIN;
		pfd.revents = 0;
		{
			int ms = (int)(t.tv_sec * 1000 + t.tv_usec / 1000);
			int pr;

			do {
				pr = poll(&pfd, 1, ms);
			} while (pr < 0 && errno == EINTR);
			if (pr == 0) {
				stat = RPC_TIMEDOUT;
				continue;
			}
			if (pr < 0) {
				stat = RPC_CANTRECV;
				goto done;
			}
		}
		{
			socklen_t fromlen = sizeof raddr;
			ssize_t inlen = recvfrom(sock, inbuf, sizeof inbuf, 0,
						(struct sockaddr *)&raddr,
						&fromlen);

			if (inlen < 0) {
				if (errno == EINTR)
					goto recv_again;
				stat = RPC_CANTRECV;
				goto done;
			}
			if (inlen < 4)
				goto recv_again;
			g2m_mem_xdr_create(&xdrs, inbuf, (unsigned int)inlen,
					   XDR_DECODE);
			if (g2m_xdr_decode_reply(&xdrs, xid,
						(g2m_xdrproc_t)xdr_rmtcallres,
						&r, &err, &stat) == 0 &&
			    stat == RPC_SUCCESS) {
				raddr.sin_port = htons((unsigned short)port);
				done = eachresult(resultsp, &raddr);
			}
			if (done) {
				stat = RPC_SUCCESS;
				goto done;
			}
			goto recv_again;
		}
	}

done:
	if (sock >= 0)
		close(sock);
	return stat;
}

struct g2m_simple_proc {
	struct g2m_simple_proc *next;
	unsigned long prog;
	unsigned long vers;
	unsigned long proc;
	char *(*progname)(char *);
	g2m_xdrproc_t inproc;
	g2m_xdrproc_t outproc;
};

static struct g2m_simple_proc *g2m_simple_list;
static SVCXPRT *g2m_simple_transp;

static void g2m_simple_dispatch(struct svc_req *rqstp, SVCXPRT *xprt)
{
	char inbuf[8800];
	struct g2m_simple_proc *pl;
	char *outdata;

	if (rqstp->rq_proc == 0) {
		(void)svc_sendreply(xprt, (g2m_xdrproc_t)g2m_xdr_void_proc,
				    NULL);
		return;
	}
	for (pl = g2m_simple_list; pl != NULL; pl = pl->next) {
		if (pl->prog == rqstp->rq_prog &&
		    pl->proc == rqstp->rq_proc)
			break;
	}
	if (pl == NULL) {
		svcerr_noproc(xprt);
		return;
	}
	memset(inbuf, 0, sizeof inbuf);
	if (!xprt->xp_ops->xp_getargs(xprt, pl->inproc, inbuf)) {
		svcerr_decode(xprt);
		return;
	}
	outdata = (*pl->progname)(inbuf);
	if (outdata != NULL || pl->outproc == (g2m_xdrproc_t)g2m_xdr_void_proc)
		(void)svc_sendreply(xprt, pl->outproc, outdata);
	(void)xprt->xp_ops->xp_freeargs(xprt, pl->inproc, inbuf);
}

G2M_EXPORT int registerrpc(unsigned long prognum, unsigned long versnum,
			   unsigned long procnum,
			   char *(*progname)(char *),
			   g2m_xdrproc_t inproc, g2m_xdrproc_t outproc)
{
	struct g2m_simple_proc *pl;

	if (procnum == 0)
		return -1;
	if (g2m_simple_transp == NULL) {
		g2m_simple_transp = svcudp_create(-1);
		if (g2m_simple_transp == NULL)
			return -1;
	}
	(void)pmap_unset(prognum, versnum);
	if (!svc_register(g2m_simple_transp, prognum, versnum,
			  g2m_simple_dispatch, IPPROTO_UDP))
		return -1;
	pl = malloc(sizeof(*pl));
	if (pl == NULL)
		return -1;
	pl->prog = prognum;
	pl->vers = versnum;
	pl->proc = procnum;
	pl->progname = progname;
	pl->inproc = inproc;
	pl->outproc = outproc;
	pl->next = g2m_simple_list;
	g2m_simple_list = pl;
	return 0;
}

/* ------------------------------------------------------------------ */
/* DES/key helpers: honestly unavailable without a keyserver or DES.  */

struct key_netstarg;

G2M_EXPORT int key_secretkey_is_set(void)
{
	return 0;
}

G2M_EXPORT int key_gendes(union des_block *key)
{
	(void)key;
	errno = ENOSYS;
	return -1;
}

G2M_EXPORT int key_setsecret(char *secretkey)
{
	(void)secretkey;
	errno = ENOSYS;
	return -1;
}

G2M_EXPORT int key_setnet(struct key_netstarg *arg)
{
	(void)arg;
	errno = ENOSYS;
	return -1;
}

G2M_EXPORT int key_encryptsession(char *remotename, union des_block *deskey)
{
	(void)remotename;
	(void)deskey;
	errno = ENOSYS;
	return -1;
}

G2M_EXPORT int key_decryptsession(char *remotename, union des_block *deskey)
{
	(void)remotename;
	(void)deskey;
	errno = ENOSYS;
	return -1;
}

G2M_EXPORT int key_get_conv(char *pkey, union des_block *deskey)
{
	(void)pkey;
	(void)deskey;
	errno = ENOSYS;
	return -1;
}

G2M_EXPORT int xencrypt(char *secret, char *passwd)
{
	(void)secret;
	(void)passwd;
	errno = ENOSYS;
	return 0;
}

G2M_EXPORT int xdecrypt(char *secret, char *passwd)
{
	(void)secret;
	(void)passwd;
	errno = ENOSYS;
	return 0;
}

/*
 * AUTH_DES creation needs a public-key database and DES.  No keyserver is
 * available here, so fail the way glibc's callers expect: NULL handle and
 * RPC_AUTHERROR in rpc_createerr (never a half-working AUTH).
 */
G2M_EXPORT AUTH *authdes_create(const char *servername, unsigned int window,
				struct sockaddr *syncaddr,
				union des_block *ckey)
{
	(void)servername;
	(void)window;
	(void)syncaddr;
	(void)ckey;
	errno = ENOSYS;
	g2m_set_create_error(RPC_AUTHERROR, 0);
	return NULL;
}

G2M_EXPORT AUTH *authdes_pk_create(const char *servername,
				   struct netobj *pkey, unsigned int window,
				   struct sockaddr *syncaddr,
				   union des_block *ckey)
{
	(void)servername;
	(void)pkey;
	(void)window;
	(void)syncaddr;
	(void)ckey;
	errno = ENOSYS;
	g2m_set_create_error(RPC_AUTHERROR, 0);
	return NULL;
}

/*
 * Mapping a DES credential back to a Unix uid/gid goes through the
 * netname2user database, which does not exist without NIS.  glibc returns
 * 0/1; the failure value documented for this shim is -1 with ENOSYS.
 */
G2M_EXPORT int authdes_getucred(const struct authdes_cred *adc, uid_t *uid,
				gid_t *gid, short *grouplen, gid_t *groups)
{
	(void)adc;
	(void)uid;
	(void)gid;
	(void)grouplen;
	(void)groups;
	errno = ENOSYS;
	return -1;
}

G2M_EXPORT int getpublickey(const char *name, char *key)
{
	(void)name;
	(void)key;
	errno = ENOSYS;
	return -1;
}

G2M_EXPORT int getsecretkey(const char *name, char *key, const char *passwd)
{
	(void)name;
	(void)key;
	(void)passwd;
	errno = ENOSYS;
	return -1;
}

G2M_EXPORT int key_encryptsession_pk(char *remotename,
				     struct netobj *remotekey,
				     union des_block *deskey)
{
	(void)remotename;
	(void)remotekey;
	(void)deskey;
	errno = ENOSYS;
	return -1;
}

G2M_EXPORT int key_decryptsession_pk(char *remotename,
				     struct netobj *remotekey,
				     union des_block *deskey)
{
	(void)remotename;
	(void)remotekey;
	(void)deskey;
	errno = ENOSYS;
	return -1;
}

/*
 * The keyserver installs local implementations of these three hooks by
 * storing function pointers into them, so the ABI-correct definition is a
 * NULL pointer object, not a function.  Leaving them NULL tells callers no
 * local keyserver implementation is present (see glibc key_call.c).
 */
typedef struct cryptkeyres *(*g2m_key_pk_fn)(uid_t, char *);
typedef union des_block *(*g2m_gendes_fn)(uid_t, char *);

G2M_EXPORT g2m_key_pk_fn __key_encryptsession_pk_LOCAL;
G2M_EXPORT g2m_key_pk_fn __key_decryptsession_pk_LOCAL;
G2M_EXPORT g2m_gendes_fn __key_gendes_LOCAL;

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
	const char *path = secure_getenv("G2M_RPC_FILE");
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
