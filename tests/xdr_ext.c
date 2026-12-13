/*
 * glibc-linked tests for src/lib/xdr_ext.c.
 *
 * The test is built against the glibc sysroot and executed through the musl
 * loader stub with the shim preloaded.  glibc 2.41 keeps the SunRPC entry
 * points as non-default compat symbols (GLIBC_2.0 ... GLIBC_2.3.4) and the
 * fixture has no RPC headers, so the XDR ABI types are reproduced locally and
 * the functions are resolved from the preloaded shim with dlsym.  Every
 * primitive is exercised as an encode/decode round trip; wire bytes and
 * failure paths are checked explicitly.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

#define CHECK(cond) do {						\
	if (!(cond)) {							\
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);	\
		failures++;						\
	}								\
} while (0)

/* glibc-compatible XDR types (same layout as src/lib/xdr_ext.c).      */

typedef int bool_t;
typedef int enum_t;
typedef char *caddr_t;
typedef unsigned char u_char;
typedef unsigned short u_short;
typedef unsigned int u_int;
typedef unsigned long u_long;

#define TRUE 1
#define FALSE 0
#define LASTUNSIGNED ((u_int)0 - 1)
#define BYTES_PER_XDR_UNIT 4

enum xdr_op { XDR_ENCODE = 0, XDR_DECODE = 1, XDR_FREE = 2 };

typedef struct XDR XDR;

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

typedef bool_t (*xdrproc_t)(XDR *, void *, ...);

struct xdr_discrim {
	int value;
	xdrproc_t proc;
};

#define NULL_xdrproc_t ((xdrproc_t)0)

/* Function declarations: types only, the actual binding is done by     */
/* dlsym against the shim so no versioned libc symbol is referenced.     */

extern void xdrmem_create(XDR *, const caddr_t, u_int, enum xdr_op);
extern void xdrstdio_create(XDR *, FILE *, enum xdr_op);
extern void xdrrec_create(XDR *, u_int, u_int, caddr_t,
			  int (*)(char *, char *, int),
			  int (*)(char *, char *, int));
extern bool_t xdrrec_endofrecord(XDR *, bool_t);
extern bool_t xdrrec_eof(XDR *);
extern bool_t xdrrec_skiprecord(XDR *);
/* Test hook: the record-stream buffer size clamp. */
extern u_int g2m_test_rec_fix_buf_size(u_int);

extern bool_t xdr_array(XDR *, caddr_t *, u_int *, u_int, u_int, xdrproc_t);
extern bool_t xdr_bool(XDR *, bool_t *);
extern bool_t xdr_bytes(XDR *, char **, u_int *, u_int);
extern bool_t xdr_char(XDR *, char *);
extern bool_t xdr_double(XDR *, double *);
extern bool_t xdr_enum(XDR *, enum_t *);
extern bool_t xdr_float(XDR *, float *);
extern void xdr_free(xdrproc_t, char *);
extern bool_t xdr_hyper(XDR *, long long *);
extern bool_t xdr_int(XDR *, int *);
extern bool_t xdr_long(XDR *, long *);
extern bool_t xdr_opaque(XDR *, caddr_t, u_int);
extern bool_t xdr_pointer(XDR *, char **, u_int, xdrproc_t);
extern bool_t xdr_reference(XDR *, caddr_t *, u_int, xdrproc_t);
extern bool_t xdr_short(XDR *, short *);
extern bool_t xdr_string(XDR *, char **, u_int);
extern bool_t xdr_u_char(XDR *, u_char *);
extern bool_t xdr_u_hyper(XDR *, unsigned long long *);
extern bool_t xdr_u_int(XDR *, u_int *);
extern bool_t xdr_u_long(XDR *, u_long *);
extern bool_t xdr_u_short(XDR *, u_short *);
extern bool_t xdr_union(XDR *, enum_t *, char *,
			const struct xdr_discrim *, xdrproc_t);
extern bool_t xdr_vector(XDR *, char *, u_int, u_int, xdrproc_t);
extern bool_t xdr_wrapstring(XDR *, char **);
extern unsigned long xdr_sizeof(xdrproc_t, void *);

extern bool_t xdr_int8_t(XDR *, int8_t *);
extern bool_t xdr_int16_t(XDR *, int16_t *);
extern bool_t xdr_int32_t(XDR *, int32_t *);
extern bool_t xdr_int64_t(XDR *, int64_t *);
extern bool_t xdr_uint8_t(XDR *, uint8_t *);
extern bool_t xdr_uint16_t(XDR *, uint16_t *);
extern bool_t xdr_uint32_t(XDR *, uint32_t *);
extern bool_t xdr_uint64_t(XDR *, uint64_t *);
extern bool_t xdr_longlong_t(XDR *, long long *);
extern bool_t xdr_u_longlong_t(XDR *, unsigned long long *);
extern bool_t xdr_quad_t(XDR *, int64_t *);
extern bool_t xdr_u_quad_t(XDR *, uint64_t *);

/* RPC message structures (glibc rpc/rpc_msg.h, rpc/auth.h, ...). */
#define MAX_AUTH_BYTES 400
#define MAX_NETOBJ_SZ 1024
#define MAX_MACHINE_NAME 255
#define NGRPS 16

struct opaque_auth {
	enum_t oa_flavor;
	caddr_t oa_base;
	u_int oa_length;
};

struct netobj {
	u_int n_len;
	char *n_bytes;
};

union des_block {
	struct {
		uint32_t high;
		uint32_t low;
	} key;
	char c[8];
};
typedef union des_block des_block;

struct authunix_parms {
	u_long aup_time;
	char *aup_machname;
	unsigned int aup_uid;
	unsigned int aup_gid;
	u_int aup_len;
	unsigned int *aup_gids;
};

/* Portmapper, DES auth and keyserver types (<rpc/pmap_prot.h>,
   <rpc/auth_des.h>, <rpc/key_prot.h>, <rpc/pmap_rmt.h>). */
#define MAXNETNAMELEN 255
#define HEXKEYBYTES 48
#define MAXGIDS 16

struct pmap {
	u_long pm_prog;
	u_long pm_vers;
	u_long pm_prot;
	u_long pm_port;
};

enum authdes_namekind { ADN_FULLNAME, ADN_NICKNAME };

struct rpc_timeval {
	uint32_t tv_sec;
	uint32_t tv_usec;
};

struct authdes_fullname {
	char *name;
	des_block key;
	uint32_t window;
};

struct authdes_cred {
	enum authdes_namekind adc_namekind;
	struct authdes_fullname adc_fullname;
	uint32_t adc_nickname;
};

struct authdes_verf {
	union {
		struct rpc_timeval adv_ctime;
		des_block adv_xtime;
	} adv_time_u;
	uint32_t adv_int_u;
};

enum keystatus {
	KEY_SUCCESS = 0,
	KEY_NOSECRET = 1,
	KEY_UNKNOWN = 2,
	KEY_SYSTEMERR = 3
};
typedef enum keystatus keystatus;
typedef char keybuf[HEXKEYBYTES];
typedef char *netnamestr;

struct cryptkeyarg {
	netnamestr remotename;
	des_block deskey;
};

struct cryptkeyarg2 {
	netnamestr remotename;
	struct netobj remotekey;
	des_block deskey;
};

struct cryptkeyres {
	keystatus status;
	union {
		des_block deskey;
	} cryptkeyres_u;
};

struct unixcred {
	u_int uid;
	u_int gid;
	struct {
		u_int gids_len;
		u_int *gids_val;
	} gids;
};

struct getcredres {
	keystatus status;
	union {
		struct unixcred cred;
	} getcredres_u;
};

struct key_netstarg {
	keybuf st_priv_key;
	keybuf st_pub_key;
	netnamestr st_netname;
};

struct key_netstres {
	keystatus status;
	union {
		struct key_netstarg knet;
	} key_netstres_u;
};

struct rmtcallargs {
	u_long prog, vers, proc, arglen;
	caddr_t args_ptr;
	xdrproc_t xdr_args;
};

struct rmtcallres {
	u_long *port_ptr;
	u_long resultslen;
	caddr_t results_ptr;
	xdrproc_t xdr_results;
};

enum msg_type { CALL = 0, REPLY = 1 };
enum reply_stat { MSG_ACCEPTED = 0, MSG_DENIED = 1 };
enum accept_stat {
	SUCCESS = 0,
	PROG_UNAVAIL = 1,
	PROG_MISMATCH = 2,
	PROC_UNAVAIL = 3,
	GARBAGE_ARGS = 4,
	SYSTEM_ERR = 5
};
enum reject_stat { RPC_MISMATCH = 0, AUTH_ERROR = 1 };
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

struct accepted_reply {
	struct opaque_auth ar_verf;
	enum accept_stat ar_stat;
	union {
		struct {
			u_long low;
			u_long high;
		} AR_versions;
		struct {
			caddr_t where;
			xdrproc_t proc;
		} AR_results;
	} ru;
};
#define ar_results ru.AR_results
#define ar_vers ru.AR_versions

struct rejected_reply {
	enum reject_stat rj_stat;
	union {
		struct {
			u_long low;
			u_long high;
		} RJ_versions;
		enum auth_stat RJ_why;
	} ru;
};
#define rj_vers ru.RJ_versions
#define rj_why ru.RJ_why

struct reply_body {
	enum reply_stat rp_stat;
	union {
		struct accepted_reply RP_ar;
		struct rejected_reply RP_dr;
	} ru;
};
#define rp_acpt ru.RP_ar
#define rp_rjct ru.RP_dr

struct call_body {
	u_long cb_rpcvers;
	u_long cb_prog;
	u_long cb_vers;
	u_long cb_proc;
	struct opaque_auth cb_cred;
	struct opaque_auth cb_verf;
};

struct rpc_msg {
	u_long rm_xid;
	enum msg_type rm_direction;
	union {
		struct call_body RM_cmb;
		struct reply_body RM_rmb;
	} ru;
};
#define rm_call ru.RM_cmb
#define rm_reply ru.RM_rmb
#define acpted_rply ru.RM_rmb.ru.RP_ar
#define rjcted_rply ru.RM_rmb.ru.RP_dr

extern bool_t xdr_netobj(XDR *, struct netobj *);
extern bool_t xdr_opaque_auth(XDR *, struct opaque_auth *);
extern bool_t xdr_callhdr(XDR *, struct rpc_msg *);
extern bool_t xdr_callmsg(XDR *, struct rpc_msg *);
extern bool_t xdr_accepted_reply(XDR *, struct accepted_reply *);
extern bool_t xdr_rejected_reply(XDR *, struct rejected_reply *);
extern bool_t xdr_replymsg(XDR *, struct rpc_msg *);
extern bool_t xdr_authunix_parms(XDR *, struct authunix_parms *);
extern bool_t xdr_des_block(XDR *, des_block *);
extern bool_t xdr_pmap(XDR *, struct pmap *);
extern bool_t xdr_authdes_cred(XDR *, struct authdes_cred *);
extern bool_t xdr_authdes_verf(XDR *, struct authdes_verf *);
extern bool_t xdr_keystatus(XDR *, keystatus *);
extern bool_t xdr_keybuf(XDR *, keybuf);
extern bool_t xdr_netnamestr(XDR *, netnamestr *);
extern bool_t xdr_cryptkeyarg(XDR *, struct cryptkeyarg *);
extern bool_t xdr_cryptkeyarg2(XDR *, struct cryptkeyarg2 *);
extern bool_t xdr_cryptkeyres(XDR *, struct cryptkeyres *);
extern bool_t xdr_unixcred(XDR *, struct unixcred *);
extern bool_t xdr_getcredres(XDR *, struct getcredres *);
extern bool_t xdr_key_netstarg(XDR *, struct key_netstarg *);
extern bool_t xdr_key_netstres(XDR *, struct key_netstres *);
extern bool_t xdr_rmtcall_args(XDR *, struct rmtcallargs *);
extern bool_t xdr_rmtcallres(XDR *, struct rmtcallres *);

/* dlsym bindings.                                                     */

static void *shim;

#define DECL_PTR(name) static __typeof__(&name) p_##name
DECL_PTR(xdrmem_create);
DECL_PTR(xdrstdio_create);
DECL_PTR(xdrrec_create);
DECL_PTR(xdrrec_endofrecord);
DECL_PTR(xdrrec_eof);
DECL_PTR(xdrrec_skiprecord);
DECL_PTR(g2m_test_rec_fix_buf_size);
DECL_PTR(xdr_array);
DECL_PTR(xdr_bool);
DECL_PTR(xdr_bytes);
DECL_PTR(xdr_char);
DECL_PTR(xdr_double);
DECL_PTR(xdr_enum);
DECL_PTR(xdr_float);
DECL_PTR(xdr_free);
DECL_PTR(xdr_hyper);
DECL_PTR(xdr_int);
DECL_PTR(xdr_long);
DECL_PTR(xdr_opaque);
DECL_PTR(xdr_pointer);
DECL_PTR(xdr_reference);
DECL_PTR(xdr_short);
DECL_PTR(xdr_string);
DECL_PTR(xdr_u_char);
DECL_PTR(xdr_u_hyper);
DECL_PTR(xdr_u_int);
DECL_PTR(xdr_u_long);
DECL_PTR(xdr_u_short);
DECL_PTR(xdr_union);
DECL_PTR(xdr_vector);
DECL_PTR(xdr_wrapstring);
DECL_PTR(xdr_sizeof);
DECL_PTR(xdr_int8_t);
DECL_PTR(xdr_int16_t);
DECL_PTR(xdr_int32_t);
DECL_PTR(xdr_int64_t);
DECL_PTR(xdr_uint8_t);
DECL_PTR(xdr_uint16_t);
DECL_PTR(xdr_uint32_t);
DECL_PTR(xdr_uint64_t);
DECL_PTR(xdr_longlong_t);
DECL_PTR(xdr_u_longlong_t);
DECL_PTR(xdr_quad_t);
DECL_PTR(xdr_u_quad_t);
DECL_PTR(xdr_netobj);
DECL_PTR(xdr_opaque_auth);
DECL_PTR(xdr_callhdr);
DECL_PTR(xdr_callmsg);
DECL_PTR(xdr_accepted_reply);
DECL_PTR(xdr_rejected_reply);
DECL_PTR(xdr_replymsg);
DECL_PTR(xdr_authunix_parms);
DECL_PTR(xdr_des_block);
DECL_PTR(xdr_pmap);
DECL_PTR(xdr_authdes_cred);
DECL_PTR(xdr_authdes_verf);
DECL_PTR(xdr_keystatus);
DECL_PTR(xdr_keybuf);
DECL_PTR(xdr_netnamestr);
DECL_PTR(xdr_cryptkeyarg);
DECL_PTR(xdr_cryptkeyarg2);
DECL_PTR(xdr_cryptkeyres);
DECL_PTR(xdr_unixcred);
DECL_PTR(xdr_getcredres);
DECL_PTR(xdr_key_netstarg);
DECL_PTR(xdr_key_netstres);
DECL_PTR(xdr_rmtcall_args);
DECL_PTR(xdr_rmtcallres);

#define LOAD(name) do {							\
	p_##name = (__typeof__(&name))dlsym(shim, #name);		\
	if (p_##name == NULL) {						\
		printf("FAIL: dlsym(%s): %s\n", #name, dlerror());	\
		failures++;						\
	}								\
} while (0)

static void load_all(void)
{
	LOAD(xdrmem_create);
	LOAD(xdrstdio_create);
	LOAD(xdrrec_create);
	LOAD(xdrrec_endofrecord);
	LOAD(xdrrec_eof);
	LOAD(xdrrec_skiprecord);
	LOAD(g2m_test_rec_fix_buf_size);
	LOAD(xdr_array);
	LOAD(xdr_bool);
	LOAD(xdr_bytes);
	LOAD(xdr_char);
	LOAD(xdr_double);
	LOAD(xdr_enum);
	LOAD(xdr_float);
	LOAD(xdr_free);
	LOAD(xdr_hyper);
	LOAD(xdr_int);
	LOAD(xdr_long);
	LOAD(xdr_opaque);
	LOAD(xdr_pointer);
	LOAD(xdr_reference);
	LOAD(xdr_short);
	LOAD(xdr_string);
	LOAD(xdr_u_char);
	LOAD(xdr_u_hyper);
	LOAD(xdr_u_int);
	LOAD(xdr_u_long);
	LOAD(xdr_u_short);
	LOAD(xdr_union);
	LOAD(xdr_vector);
	LOAD(xdr_wrapstring);
	LOAD(xdr_sizeof);
	LOAD(xdr_int8_t);
	LOAD(xdr_int16_t);
	LOAD(xdr_int32_t);
	LOAD(xdr_int64_t);
	LOAD(xdr_uint8_t);
	LOAD(xdr_uint16_t);
	LOAD(xdr_uint32_t);
	LOAD(xdr_uint64_t);
	LOAD(xdr_longlong_t);
	LOAD(xdr_u_longlong_t);
	LOAD(xdr_quad_t);
	LOAD(xdr_u_quad_t);
	LOAD(xdr_netobj);
	LOAD(xdr_opaque_auth);
	LOAD(xdr_callhdr);
	LOAD(xdr_callmsg);
	LOAD(xdr_accepted_reply);
	LOAD(xdr_rejected_reply);
	LOAD(xdr_replymsg);
	LOAD(xdr_authunix_parms);
	LOAD(xdr_des_block);
	LOAD(xdr_pmap);
	LOAD(xdr_authdes_cred);
	LOAD(xdr_authdes_verf);
	LOAD(xdr_keystatus);
	LOAD(xdr_keybuf);
	LOAD(xdr_netnamestr);
	LOAD(xdr_cryptkeyarg);
	LOAD(xdr_cryptkeyarg2);
	LOAD(xdr_cryptkeyres);
	LOAD(xdr_unixcred);
	LOAD(xdr_getcredres);
	LOAD(xdr_key_netstarg);
	LOAD(xdr_key_netstres);
	LOAD(xdr_rmtcall_args);
	LOAD(xdr_rmtcallres);
}

/* Helpers.                                                            */

static void mem_create(XDR *x, void *buf, u_int len, enum xdr_op op)
{
	memset(x, 0, sizeof *x);
	p_xdrmem_create(x, (caddr_t)buf, len, op);
}

static size_t used(const XDR *x, const void *base)
{
	return (size_t)(x->x_private - (const char *)base);
}

static void check_bytes(const char *label, const unsigned char *got,
			size_t n, const unsigned char *exp, size_t m)
{
	size_t i;

	if (n == m && memcmp(got, exp, m) == 0)
		return;
	printf("FAIL %s: got %zu bytes [", label, n);
	for (i = 0; i < n; i++)
		printf("%s%02x", i ? " " : "", got[i]);
	printf("], expected %zu bytes [", m);
	for (i = 0; i < m; i++)
		printf("%s%02x", i ? " " : "", exp[i]);
	printf("]\n");
	failures++;
}

#define ROUNDTRIP(fn, type, val) do {					\
	type in_ = (val);						\
	type out_;							\
	unsigned char b_[64];						\
	XDR xe_, xd_;							\
	size_t n_;							\
	memset(&out_, 0, sizeof out_);					\
	memset(b_, 0, sizeof b_);					\
	mem_create(&xe_, b_, sizeof b_, XDR_ENCODE);			\
	CHECK(p_##fn(&xe_, &in_));					\
	n_ = used(&xe_, b_);						\
	mem_create(&xd_, b_, (u_int)n_, XDR_DECODE);			\
	CHECK(p_##fn(&xd_, &out_));					\
	CHECK(memcmp(&in_, &out_, sizeof in_) == 0);			\
	CHECK(xd_.x_handy == 0);						\
} while (0)

struct pair {
	int a;
	int b;
};

static bool_t pair_proc(XDR *x, void *obj, ...)
{
	struct pair *p = obj;

	return p_xdr_int(x, &p->a) && p_xdr_int(x, &p->b);
}

static bool_t array_proc(XDR *x, void *obj, ...)
{
	int *v = obj;
	u_int n = 3;
	char *base = (char *)v;

	return p_xdr_array(x, &base, &n, 8, sizeof(int), (xdrproc_t)p_xdr_int);
}

/* Individual test groups.                                             */

static void test_wire_bytes(void)
{
	static const unsigned char exp_int[] = { 0x01, 0x02, 0x03, 0x04 };
	static const unsigned char exp_long[] = { 0x11, 0x22, 0x33, 0x44 };
	static const unsigned char exp_hyper[] = {
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08
	};
	static const unsigned char exp_string[] = {
		0x00, 0x00, 0x00, 0x03, 'a', 'b', 'c', 0x00
	};
	static const unsigned char exp_array[] = {
		0x00, 0x00, 0x00, 0x02,
		0x00, 0x00, 0x00, 0x01,
		0x00, 0x00, 0x00, 0x02
	};
	unsigned char buf[64];
	XDR x;
	int iv = 0x01020304;
	long lv = 0x11223344;
	long long hv = 0x0102030405060708LL;
	char *sv = (char *)"abc";
	int av[2] = { 1, 2 };
	char *abase = (char *)av;
	u_int an = 2;

	memset(buf, 0, sizeof buf);
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(p_xdr_int(&x, &iv));
	check_bytes("xdr_int", buf, used(&x, buf), exp_int, sizeof exp_int);

	memset(buf, 0, sizeof buf);
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(p_xdr_long(&x, &lv));
	check_bytes("xdr_long", buf, used(&x, buf), exp_long, sizeof exp_long);

	memset(buf, 0, sizeof buf);
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(p_xdr_hyper(&x, &hv));
	check_bytes("xdr_hyper", buf, used(&x, buf), exp_hyper,
		    sizeof exp_hyper);

	memset(buf, 0, sizeof buf);
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(p_xdr_string(&x, &sv, 10));
	check_bytes("xdr_string", buf, used(&x, buf), exp_string,
		    sizeof exp_string);

	memset(buf, 0, sizeof buf);
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(p_xdr_array(&x, &abase, &an, 8, sizeof(int),
			  (xdrproc_t)p_xdr_int));
	check_bytes("xdr_array", buf, used(&x, buf), exp_array,
		    sizeof exp_array);
}

static void test_scalars(void)
{
	ROUNDTRIP(xdr_bool, bool_t, TRUE);
	ROUNDTRIP(xdr_bool, bool_t, FALSE);
	ROUNDTRIP(xdr_char, char, 'Q');
	ROUNDTRIP(xdr_u_char, u_char, 0xfe);
	ROUNDTRIP(xdr_short, short, -1234);
	ROUNDTRIP(xdr_u_short, u_short, 0xbeef);
	ROUNDTRIP(xdr_int, int, -123456789);
	ROUNDTRIP(xdr_u_int, u_int, 0xdeadbeef);
	ROUNDTRIP(xdr_long, long, -987654321L);
	ROUNDTRIP(xdr_u_long, u_long, 0xcafebabeUL);
	ROUNDTRIP(xdr_hyper, long long, -0x0102030405060708LL);
	ROUNDTRIP(xdr_u_hyper, unsigned long long, 0xfedcba9876543210ULL);
	ROUNDTRIP(xdr_longlong_t, long long, 0x1122334455667788LL);
	ROUNDTRIP(xdr_u_longlong_t, unsigned long long, 0x8877665544332211ULL);
	ROUNDTRIP(xdr_quad_t, int64_t, -42);
	ROUNDTRIP(xdr_u_quad_t, uint64_t, 42);
	ROUNDTRIP(xdr_enum, enum_t, 7);
	ROUNDTRIP(xdr_float, float, -2.25f);
	ROUNDTRIP(xdr_double, double, 3.141592653589793);
}

static void test_int_types(void)
{
	ROUNDTRIP(xdr_int8_t, int8_t, -100);
	ROUNDTRIP(xdr_int16_t, int16_t, -30000);
	ROUNDTRIP(xdr_int32_t, int32_t, -2000000000);
	ROUNDTRIP(xdr_int64_t, int64_t, -0x1122334455667788LL);
	ROUNDTRIP(xdr_uint8_t, uint8_t, 200);
	ROUNDTRIP(xdr_uint16_t, uint16_t, 60000);
	ROUNDTRIP(xdr_uint32_t, uint32_t, 4000000000U);
	ROUNDTRIP(xdr_uint64_t, uint64_t, 0x8877665544332211ULL);
}

static void test_opaque_bytes_string(void)
{
	unsigned char buf[128];
	XDR x;
	size_t n;
	char fixed[5] = { 'a', 'b', 'c', 'd', 'e' };
	char fixed_out[5];
	char bytes[4] = { 'w', 'x', 'y', 'z' };
	char *bp = bytes;
	u_int blen = 4;
	char *dp = NULL;
	u_int dlen = 0;
	char *sv = (char *)"hello";
	char *sd = NULL;

	memset(buf, 0, sizeof buf);
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(p_xdr_opaque(&x, fixed, sizeof fixed));
	n = used(&x, buf);
	CHECK(n == 8); /* 5 bytes plus 3 bytes of zero padding */

	memset(fixed_out, 0, sizeof fixed_out);
	mem_create(&x, buf, (u_int)n, XDR_DECODE);
	CHECK(p_xdr_opaque(&x, fixed_out, sizeof fixed_out));
	CHECK(memcmp(fixed, fixed_out, sizeof fixed) == 0);

	memset(buf, 0, sizeof buf);
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(p_xdr_bytes(&x, &bp, &blen, 16));
	n = used(&x, buf);
	mem_create(&x, buf, (u_int)n, XDR_DECODE);
	CHECK(p_xdr_bytes(&x, &dp, &dlen, 16));
	CHECK(dlen == 4 && memcmp(dp, bytes, 4) == 0);
	x.x_op = XDR_FREE;
	CHECK(p_xdr_bytes(&x, &dp, &dlen, 16));
	CHECK(dp == NULL);

	memset(buf, 0, sizeof buf);
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(p_xdr_string(&x, &sv, 32));
	n = used(&x, buf);
	mem_create(&x, buf, (u_int)n, XDR_DECODE);
	CHECK(p_xdr_string(&x, &sd, 32));
	CHECK(sd != NULL && strcmp(sd, "hello") == 0);
	free(sd);
}

static void test_arrays_vectors(void)
{
	int in[3] = { 10, 20, 30 };
	int out[3] = { 0, 0, 0 };
	char *base = (char *)in;
	u_int n = 3;
	char *dbase = NULL;
	u_int dn = 0;
	unsigned char buf[128];
	XDR x;

	/* variable length array */
	memset(buf, 0, sizeof buf);
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(p_xdr_array(&x, &base, &n, 8, sizeof(int),
			  (xdrproc_t)p_xdr_int));
	mem_create(&x, buf, (u_int)used(&x, buf), XDR_DECODE);
	CHECK(p_xdr_array(&x, &dbase, &dn, 8, sizeof(int),
			  (xdrproc_t)p_xdr_int));
	CHECK(dn == 3 && memcmp(dbase, in, sizeof in) == 0);
	x.x_op = XDR_FREE;
	CHECK(p_xdr_array(&x, &dbase, &dn, 8, sizeof(int),
			  (xdrproc_t)p_xdr_int));
	CHECK(dbase == NULL);

	/* fixed length vector */
	memset(buf, 0, sizeof buf);
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(p_xdr_vector(&x, (char *)in, 3, sizeof(int),
			   (xdrproc_t)p_xdr_int));
	mem_create(&x, buf, (u_int)used(&x, buf), XDR_DECODE);
	CHECK(p_xdr_vector(&x, (char *)out, 3, sizeof(int),
			   (xdrproc_t)p_xdr_int));
	CHECK(memcmp(in, out, sizeof in) == 0);
}

static void test_pointer_reference(void)
{
	unsigned char buf[128];
	XDR x;
	struct pair val = { 11, 22 };
	struct pair *pp = &val;
	struct pair *pd = NULL;
	struct pair *vp = &val;
	struct pair *vd = NULL;

	memset(buf, 0, sizeof buf);
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(p_xdr_reference(&x, (caddr_t *)&pp, sizeof val,
			      (xdrproc_t)pair_proc));
	mem_create(&x, buf, (u_int)used(&x, buf), XDR_DECODE);
	CHECK(p_xdr_reference(&x, (caddr_t *)&pd, sizeof val,
			      (xdrproc_t)pair_proc));
	CHECK(pd != NULL && pd->a == 11 && pd->b == 22);
	x.x_op = XDR_FREE;
	CHECK(p_xdr_reference(&x, (caddr_t *)&pd, sizeof val,
			      (xdrproc_t)pair_proc));
	CHECK(pd == NULL);

	memset(buf, 0, sizeof buf);
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(p_xdr_pointer(&x, (char **)&vp, sizeof val,
			    (xdrproc_t)pair_proc));
	mem_create(&x, buf, (u_int)used(&x, buf), XDR_DECODE);
	CHECK(p_xdr_pointer(&x, (char **)&vd, sizeof val,
			    (xdrproc_t)pair_proc));
	CHECK(vd != NULL && vd->a == 11 && vd->b == 22);
	x.x_op = XDR_FREE;
	CHECK(p_xdr_pointer(&x, (char **)&vd, sizeof val,
			    (xdrproc_t)pair_proc));
	CHECK(vd == NULL);

	/* NULL pointer encodes as a FALSE boolean */
	vp = NULL;
	memset(buf, 0, sizeof buf);
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(p_xdr_pointer(&x, (char **)&vp, sizeof val,
			    (xdrproc_t)pair_proc));
	vd = (struct pair *)1; /* must be reset by the decoder */
	mem_create(&x, buf, (u_int)used(&x, buf), XDR_DECODE);
	CHECK(p_xdr_pointer(&x, (char **)&vd, sizeof val,
			    (xdrproc_t)pair_proc));
	CHECK(vd == NULL);
}

static void test_union(void)
{
	struct xdr_discrim choices[3] = {
		{ 1, (xdrproc_t)p_xdr_int },
		{ 2, (xdrproc_t)p_xdr_int },
		{ -1, NULL_xdrproc_t },
	};
	unsigned char buf[32];
	XDR x;
	enum_t disc = 2;
	int val = 99;
	enum_t dout = 0;
	int vout = 0;

	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(p_xdr_union(&x, &disc, (char *)&val, choices, NULL_xdrproc_t));
	mem_create(&x, buf, (u_int)used(&x, buf), XDR_DECODE);
	CHECK(p_xdr_union(&x, &dout, (char *)&vout, choices, NULL_xdrproc_t));
	CHECK(dout == 2 && vout == 99);
}

static void test_sizeof(void)
{
	int iv = -5;
	char *sv = (char *)"abcdef";
	int av[3] = { 1, 2, 3 };
	unsigned long isz, ssz, asz;
	unsigned char buf[64];
	XDR x;

	isz = p_xdr_sizeof((xdrproc_t)p_xdr_int, &iv);
	CHECK(isz == 4);

	ssz = p_xdr_sizeof((xdrproc_t)p_xdr_wrapstring, &sv);
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(p_xdr_wrapstring(&x, &sv));
	CHECK(ssz == used(&x, buf));

	asz = p_xdr_sizeof((xdrproc_t)array_proc, av);
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(array_proc(&x, av));
	CHECK(asz == used(&x, buf));
}

static void test_failures(void)
{
	unsigned char buf[32];
	XDR x;
	int iv;
	char *sv = (char *)"abcdef";
	char *sd = NULL;
	long long hv;
	char *dp = NULL;
	u_int dl = 100;

	/* truncated decode: only two bytes available for an int */
	memset(buf, 0, sizeof buf);
	buf[3] = 1;
	mem_create(&x, buf, 2, XDR_DECODE);
	CHECK(!p_xdr_int(&x, &iv));

	/* decode of a string longer than maxsize */
	memset(buf, 0, sizeof buf);
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(p_xdr_string(&x, &sv, 32));
	mem_create(&x, buf, (u_int)used(&x, buf), XDR_DECODE);
	CHECK(!p_xdr_string(&x, &sd, 3));
	CHECK(sd == NULL);

	/* encode overflow: hyper needs eight bytes, only four fit */
	memset(buf, 0, sizeof buf);
	mem_create(&x, buf, 4, XDR_ENCODE);
	hv = 1;
	CHECK(!p_xdr_hyper(&x, &hv));

	/* counted bytes claiming more data than the buffer holds */
	memset(buf, 0, sizeof buf);
	buf[3] = 8; /* length 8, but no payload follows */
	mem_create(&x, buf, 4, XDR_DECODE);
	CHECK(!p_xdr_bytes(&x, &dp, &dl, 16));
	free(dp);
	dp = NULL;

	/* memory setpos bounds */
	memset(buf, 0, sizeof buf);
	mem_create(&x, buf, 8, XDR_ENCODE);
	CHECK(x.x_ops->x_setpostn(&x, 8));
	CHECK(!x.x_ops->x_setpostn(&x, 9));
}

static void test_stdio(void)
{
	FILE *f = tmpfile();
	XDR xe, xd;
	int in = 12345, out = 0;
	char *sv = (char *)"stdio-xdr";
	char *sd = NULL;

	CHECK(f != NULL);
	if (f == NULL)
		return;
	p_xdrstdio_create(&xe, f, XDR_ENCODE);
	CHECK(p_xdr_int(&xe, &in));
	CHECK(p_xdr_string(&xe, &sv, 64));
	CHECK(fflush(f) == 0);
	rewind(f);
	p_xdrstdio_create(&xd, f, XDR_DECODE);
	CHECK(p_xdr_int(&xd, &out));
	CHECK(out == in);
	CHECK(p_xdr_string(&xd, &sd, 64));
	CHECK(sd != NULL && strcmp(sd, sv) == 0);
	free(sd);
	fclose(f);
}

struct rec_buf {
	unsigned char data[4096];
	size_t len;
	size_t pos;
};

static int rec_write(char *handle, char *buf, int len)
{
	struct rec_buf *b = (struct rec_buf *)handle;

	if (b->len + (size_t)len > sizeof b->data)
		return -1;
	memcpy(b->data + b->len, buf, (size_t)len);
	b->len += (size_t)len;
	return len;
}

static int rec_read(char *handle, char *buf, int len)
{
	struct rec_buf *b = (struct rec_buf *)handle;
	size_t avail = b->len - b->pos;

	if (avail == 0)
		return 0;
	if ((size_t)len > avail)
		len = (int)avail;
	memcpy(buf, b->data + b->pos, (size_t)len);
	b->pos += (size_t)len;
	return len;
}

/*
 * The record stream stores its buffer sizes in u_int, but hands int
 * lengths to the read/write callbacks and adds the two sizes plus the XDR
 * unit.  The clamp must keep that sum inside a 32-bit size_t so a 32-bit
 * target cannot wrap the allocation and place the input buffer outside it,
 * and every callback length must stay a positive int.
 */
static void test_record_size_clamp(void)
{
	u_int a = p_g2m_test_rec_fix_buf_size(UINT_MAX);
	u_int b = p_g2m_test_rec_fix_buf_size(UINT_MAX);

	CHECK(a <= (u_int)INT_MAX);
	CHECK(b <= (u_int)INT_MAX);
	CHECK((unsigned long long)a + b + BYTES_PER_XDR_UNIT <= 0xffffffffULL);
	CHECK(p_g2m_test_rec_fix_buf_size(0) >= 100);
}

static void test_record_stream(void)
{
	struct rec_buf w;
	XDR xe, xd;
	int a = 7, b = 9;
	char *sv = (char *)"rec";
	int oa = 0, ob = 0;
	char *os = NULL;
	struct rec_buf r;

	memset(&w, 0, sizeof w);
	memset(&xe, 0, sizeof xe);
	p_xdrrec_create(&xe, 512, 512, (caddr_t)&w, rec_read, rec_write);
	xe.x_op = XDR_ENCODE;
	CHECK(p_xdr_int(&xe, &a));
	CHECK(p_xdr_string(&xe, &sv, 16));
	CHECK(p_xdrrec_endofrecord(&xe, TRUE));
	CHECK(p_xdr_int(&xe, &b));
	CHECK(p_xdrrec_endofrecord(&xe, TRUE));
	CHECK(w.len > 0);

	r = w;
	r.pos = 0;
	memset(&xd, 0, sizeof xd);
	p_xdrrec_create(&xd, 512, 512, (caddr_t)&r, rec_read, rec_write);
	xd.x_op = XDR_DECODE;
	CHECK(p_xdrrec_skiprecord(&xd));
	CHECK(p_xdr_int(&xd, &oa));
	CHECK(oa == 7);
	CHECK(p_xdr_string(&xd, &os, 16));
	CHECK(os != NULL && strcmp(os, "rec") == 0);
	free(os);
	CHECK(p_xdrrec_skiprecord(&xd));
	CHECK(p_xdr_int(&xd, &ob));
	CHECK(ob == 9);
	CHECK(p_xdrrec_eof(&xd));
}

static void test_netobj_and_auth(void)
{
	unsigned char buf[128];
	XDR x;
	struct netobj n = { 3, (char *)"abc" };
	struct netobj n2 = { 0, NULL };
	struct opaque_auth a = { 1, (char *)"cred", 4 };
	struct opaque_auth a2 = { 0, NULL, 0 };
	des_block d, d2;

	memset(buf, 0, sizeof buf);
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(p_xdr_netobj(&x, &n));
	mem_create(&x, buf, (u_int)used(&x, buf), XDR_DECODE);
	CHECK(p_xdr_netobj(&x, &n2));
	CHECK(n2.n_len == 3 && memcmp(n2.n_bytes, "abc", 3) == 0);
	free(n2.n_bytes);

	memset(buf, 0, sizeof buf);
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(p_xdr_opaque_auth(&x, &a));
	mem_create(&x, buf, (u_int)used(&x, buf), XDR_DECODE);
	CHECK(p_xdr_opaque_auth(&x, &a2));
	CHECK(a2.oa_flavor == 1 && a2.oa_length == 4
	      && memcmp(a2.oa_base, "cred", 4) == 0);
	free(a2.oa_base);

	memset(&d, 0, sizeof d);
	memcpy(d.c, "12345678", 8);
	memset(buf, 0, sizeof buf);
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(p_xdr_des_block(&x, &d));
	mem_create(&x, buf, (u_int)used(&x, buf), XDR_DECODE);
	CHECK(p_xdr_des_block(&x, &d2));
	CHECK(memcmp(&d, &d2, sizeof d) == 0);
}

static void test_rpc_messages(void)
{
	unsigned char buf[256];
	XDR x;
	struct rpc_msg m, m2;
	int result = 4242, out = 0;
	static const unsigned char exp_hdr[] = {
		0x00, 0x00, 0x00, 0x7b,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x02,
		0x00, 0x00, 0x00, 0x09,
		0x00, 0x00, 0x00, 0x01
	};

	/* call header: static part only */
	memset(&m, 0, sizeof m);
	m.rm_xid = 123;
	m.rm_call.cb_prog = 9;
	m.rm_call.cb_vers = 1;
	memset(buf, 0, sizeof buf);
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(p_xdr_callhdr(&x, &m));
	check_bytes("xdr_callhdr", buf, used(&x, buf), exp_hdr,
		    sizeof exp_hdr);

	/* full call message with null credentials */
	memset(&m, 0, sizeof m);
	m.rm_xid = 77;
	m.rm_direction = CALL;
	m.rm_call.cb_rpcvers = 2;
	m.rm_call.cb_prog = 100;
	m.rm_call.cb_vers = 3;
	m.rm_call.cb_proc = 4;
	m.rm_call.cb_cred.oa_flavor = 0;
	m.rm_call.cb_cred.oa_base = NULL;
	m.rm_call.cb_cred.oa_length = 0;
	m.rm_call.cb_verf.oa_flavor = 0;
	m.rm_call.cb_verf.oa_base = NULL;
	m.rm_call.cb_verf.oa_length = 0;
	memset(buf, 0, sizeof buf);
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(p_xdr_callmsg(&x, &m));
	memset(&m2, 0, sizeof m2);
	mem_create(&x, buf, (u_int)used(&x, buf), XDR_DECODE);
	CHECK(p_xdr_callmsg(&x, &m2));
	CHECK(m2.rm_xid == 77 && m2.rm_call.cb_prog == 100
	      && m2.rm_call.cb_vers == 3 && m2.rm_call.cb_proc == 4);

	/* accepted reply carrying an int result */
	memset(&m, 0, sizeof m);
	m.rm_xid = 5;
	m.rm_direction = REPLY;
	m.rm_reply.rp_stat = MSG_ACCEPTED;
	m.acpted_rply.ar_verf.oa_flavor = 0;
	m.acpted_rply.ar_verf.oa_base = NULL;
	m.acpted_rply.ar_verf.oa_length = 0;
	m.acpted_rply.ar_stat = SUCCESS;
	m.acpted_rply.ar_results.where = (caddr_t)&result;
	m.acpted_rply.ar_results.proc = (xdrproc_t)p_xdr_int;
	memset(buf, 0, sizeof buf);
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(p_xdr_replymsg(&x, &m));
	memset(&m2, 0, sizeof m2);
	m2.acpted_rply.ar_results.where = (caddr_t)&out;
	m2.acpted_rply.ar_results.proc = (xdrproc_t)p_xdr_int;
	mem_create(&x, buf, (u_int)used(&x, buf), XDR_DECODE);
	CHECK(p_xdr_replymsg(&x, &m2));
	CHECK(m2.rm_xid == 5 && m2.rm_reply.rp_stat == MSG_ACCEPTED);
	CHECK(out == 4242);

	/* rejected reply */
	memset(&m, 0, sizeof m);
	m.rm_xid = 6;
	m.rm_direction = REPLY;
	m.rm_reply.rp_stat = MSG_DENIED;
	m.rjcted_rply.rj_stat = AUTH_ERROR;
	m.rjcted_rply.rj_why = AUTH_BADCRED;
	memset(buf, 0, sizeof buf);
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(p_xdr_replymsg(&x, &m));
	memset(&m2, 0, sizeof m2);
	mem_create(&x, buf, (u_int)used(&x, buf), XDR_DECODE);
	CHECK(p_xdr_replymsg(&x, &m2));
	CHECK(m2.rjcted_rply.rj_stat == AUTH_ERROR
	      && m2.rjcted_rply.rj_why == AUTH_BADCRED);
}

static void test_authunix(void)
{
	unsigned char buf[256];
	XDR x;
	unsigned int gids[2] = { 10, 20 };
	struct authunix_parms p = {
		0x12345678, (char *)"host", 1000, 1001, 2, gids
	};
	struct authunix_parms q;

	memset(&q, 0, sizeof q);
	memset(buf, 0, sizeof buf);
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(p_xdr_authunix_parms(&x, &p));
	mem_create(&x, buf, (u_int)used(&x, buf), XDR_DECODE);
	CHECK(p_xdr_authunix_parms(&x, &q));
	CHECK(q.aup_time == p.aup_time);
	CHECK(q.aup_machname != NULL && strcmp(q.aup_machname, "host") == 0);
	CHECK(q.aup_uid == 1000 && q.aup_gid == 1001 && q.aup_len == 2);
	CHECK(q.aup_gids != NULL && q.aup_gids[0] == 10 && q.aup_gids[1] == 20);
	free(q.aup_machname);
	free(q.aup_gids);
}

/*
 * Round trips for the portmapper, DES-auth and keyserver XDR routines.
 * Pointer members are compared and released explicitly instead of with a
 * raw memcmp of the struct.
 */
static void test_rpcsvc_xdr(void)
{
	unsigned char buf[1024];
	XDR x;
	des_block d;

	memset(&d, 0, sizeof d);
	memcpy(d.c, "key12345", 8);

	{
		struct pmap p = { 100000, 2, 17, 2049 }, q;

		memset(&q, 0, sizeof q);
		mem_create(&x, buf, sizeof buf, XDR_ENCODE);
		CHECK(p_xdr_pmap(&x, &p));
		mem_create(&x, buf, (u_int)used(&x, buf), XDR_DECODE);
		CHECK(p_xdr_pmap(&x, &q));
		CHECK(q.pm_prog == p.pm_prog && q.pm_vers == p.pm_vers &&
		      q.pm_prot == p.pm_prot && q.pm_port == p.pm_port);
	}

	/* xdr_authdes_cred: full name and nickname variants */
	{
		struct authdes_cred c, c2;

		memset(&c, 0, sizeof c);
		memset(&c2, 0, sizeof c2);
		c.adc_namekind = ADN_FULLNAME;
		c.adc_fullname.name = (char *)"unix.1000@example";
		c.adc_fullname.key = d;
		c.adc_fullname.window = 1234;
		mem_create(&x, buf, sizeof buf, XDR_ENCODE);
		CHECK(p_xdr_authdes_cred(&x, &c));
		mem_create(&x, buf, (u_int)used(&x, buf), XDR_DECODE);
		CHECK(p_xdr_authdes_cred(&x, &c2));
		CHECK(c2.adc_namekind == ADN_FULLNAME);
		CHECK(c2.adc_fullname.name != NULL &&
		      strcmp(c2.adc_fullname.name, c.adc_fullname.name) == 0);
		CHECK(memcmp(&c2.adc_fullname.key, &d, sizeof d) == 0);
		CHECK(c2.adc_fullname.window == 1234);
		free(c2.adc_fullname.name);

		memset(&c, 0, sizeof c);
		memset(&c2, 0, sizeof c2);
		c.adc_namekind = ADN_NICKNAME;
		c.adc_nickname = 0xdeadbeefu;
		mem_create(&x, buf, sizeof buf, XDR_ENCODE);
		CHECK(p_xdr_authdes_cred(&x, &c));
		mem_create(&x, buf, (u_int)used(&x, buf), XDR_DECODE);
		CHECK(p_xdr_authdes_cred(&x, &c2));
		CHECK(c2.adc_namekind == ADN_NICKNAME &&
		      c2.adc_nickname == 0xdeadbeefu);
	}

	{
		struct authdes_verf v, v2;

		memset(&v, 0, sizeof v);
		memset(&v2, 0, sizeof v2);
		memcpy(v.adv_time_u.adv_xtime.c, "12345678", 8);
		v.adv_int_u = 77;
		mem_create(&x, buf, sizeof buf, XDR_ENCODE);
		CHECK(p_xdr_authdes_verf(&x, &v));
		mem_create(&x, buf, (u_int)used(&x, buf), XDR_DECODE);
		CHECK(p_xdr_authdes_verf(&x, &v2));
		CHECK(memcmp(v2.adv_time_u.adv_xtime.c, "12345678", 8) == 0);
		CHECK(v2.adv_int_u == 77);
	}

	{
		keystatus s = KEY_UNKNOWN, s2 = KEY_SUCCESS;

		mem_create(&x, buf, sizeof buf, XDR_ENCODE);
		CHECK(p_xdr_keystatus(&x, &s));
		mem_create(&x, buf, (u_int)used(&x, buf), XDR_DECODE);
		CHECK(p_xdr_keystatus(&x, &s2));
		CHECK(s2 == KEY_UNKNOWN);
	}

	/* xdr_keybuf: exactly HEXKEYBYTES of opaque data */
	{
		keybuf kb, kb2;
		int i;

		for (i = 0; i < HEXKEYBYTES; i++)
			kb[i] = (char)('a' + (i % 26));
		memset(kb2, 0, sizeof kb2);
		mem_create(&x, buf, sizeof buf, XDR_ENCODE);
		CHECK(p_xdr_keybuf(&x, kb));
		mem_create(&x, buf, (u_int)used(&x, buf), XDR_DECODE);
		CHECK(p_xdr_keybuf(&x, kb2));
		CHECK(memcmp(kb, kb2, HEXKEYBYTES) == 0);
	}

	{
		netnamestr nm = (char *)"user@domain", nm2 = NULL;

		mem_create(&x, buf, sizeof buf, XDR_ENCODE);
		CHECK(p_xdr_netnamestr(&x, &nm));
		mem_create(&x, buf, (u_int)used(&x, buf), XDR_DECODE);
		CHECK(p_xdr_netnamestr(&x, &nm2));
		CHECK(nm2 != NULL && strcmp(nm2, nm) == 0);
		free(nm2);
	}

	{
		struct cryptkeyarg a, a2;

		memset(&a2, 0, sizeof a2);
		a.remotename = (char *)"user@host";
		a.deskey = d;
		mem_create(&x, buf, sizeof buf, XDR_ENCODE);
		CHECK(p_xdr_cryptkeyarg(&x, &a));
		mem_create(&x, buf, (u_int)used(&x, buf), XDR_DECODE);
		CHECK(p_xdr_cryptkeyarg(&x, &a2));
		CHECK(a2.remotename != NULL &&
		      strcmp(a2.remotename, a.remotename) == 0);
		CHECK(memcmp(&a2.deskey, &d, sizeof d) == 0);
		free(a2.remotename);
	}

	{
		struct cryptkeyarg2 a, a2;

		memset(&a2, 0, sizeof a2);
		a.remotename = (char *)"user@host";
		a.remotekey.n_len = 4;
		a.remotekey.n_bytes = (char *)"keys";
		a.deskey = d;
		mem_create(&x, buf, sizeof buf, XDR_ENCODE);
		CHECK(p_xdr_cryptkeyarg2(&x, &a));
		mem_create(&x, buf, (u_int)used(&x, buf), XDR_DECODE);
		CHECK(p_xdr_cryptkeyarg2(&x, &a2));
		CHECK(a2.remotename != NULL &&
		      strcmp(a2.remotename, a.remotename) == 0);
		CHECK(a2.remotekey.n_len == 4 &&
		      memcmp(a2.remotekey.n_bytes, "keys", 4) == 0);
		CHECK(memcmp(&a2.deskey, &d, sizeof d) == 0);
		free(a2.remotename);
		free(a2.remotekey.n_bytes);
	}

	/* xdr_cryptkeyres: success carries a key, failure does not */
	{
		struct cryptkeyres r, r2;

		memset(&r, 0, sizeof r);
		memset(&r2, 0, sizeof r2);
		r.status = KEY_SUCCESS;
		r.cryptkeyres_u.deskey = d;
		mem_create(&x, buf, sizeof buf, XDR_ENCODE);
		CHECK(p_xdr_cryptkeyres(&x, &r));
		mem_create(&x, buf, (u_int)used(&x, buf), XDR_DECODE);
		CHECK(p_xdr_cryptkeyres(&x, &r2));
		CHECK(r2.status == KEY_SUCCESS);
		CHECK(memcmp(&r2.cryptkeyres_u.deskey, &d, sizeof d) == 0);

		memset(&r, 0, sizeof r);
		memset(&r2, 0, sizeof r2);
		r.status = KEY_NOSECRET;
		mem_create(&x, buf, sizeof buf, XDR_ENCODE);
		CHECK(p_xdr_cryptkeyres(&x, &r));
		mem_create(&x, buf, (u_int)used(&x, buf), XDR_DECODE);
		CHECK(p_xdr_cryptkeyres(&x, &r2));
		CHECK(r2.status == KEY_NOSECRET);
	}

	{
		u_int gids[3] = { 10, 20, 30 };
		struct unixcred u, u2;

		memset(&u, 0, sizeof u);
		memset(&u2, 0, sizeof u2);
		u.uid = 1000;
		u.gid = 1001;
		u.gids.gids_len = 3;
		u.gids.gids_val = gids;
		mem_create(&x, buf, sizeof buf, XDR_ENCODE);
		CHECK(p_xdr_unixcred(&x, &u));
		mem_create(&x, buf, (u_int)used(&x, buf), XDR_DECODE);
		CHECK(p_xdr_unixcred(&x, &u2));
		CHECK(u2.uid == 1000 && u2.gid == 1001);
		CHECK(u2.gids.gids_len == 3 && u2.gids.gids_val != NULL);
		if (u2.gids.gids_val != NULL) {
			CHECK(u2.gids.gids_val[0] == 10 &&
			      u2.gids.gids_val[1] == 20 &&
			      u2.gids.gids_val[2] == 30);
			free(u2.gids.gids_val);
		}
	}

	/* A non-empty gid array without storage cannot be encoded; this
	 * used to pass NULL down to xdr_u_int. */
	{
		struct unixcred u;

		memset(&u, 0, sizeof u);
		u.gids.gids_len = 1;
		u.gids.gids_val = NULL;
		mem_create(&x, buf, sizeof buf, XDR_ENCODE);
		CHECK(!p_xdr_unixcred(&x, &u));
	}

	{
		u_int gids[2] = { 5, 6 };
		struct getcredres g, g2;

		memset(&g, 0, sizeof g);
		memset(&g2, 0, sizeof g2);
		g.status = KEY_SUCCESS;
		g.getcredres_u.cred.uid = 42;
		g.getcredres_u.cred.gid = 43;
		g.getcredres_u.cred.gids.gids_len = 2;
		g.getcredres_u.cred.gids.gids_val = gids;
		mem_create(&x, buf, sizeof buf, XDR_ENCODE);
		CHECK(p_xdr_getcredres(&x, &g));
		mem_create(&x, buf, (u_int)used(&x, buf), XDR_DECODE);
		CHECK(p_xdr_getcredres(&x, &g2));
		CHECK(g2.status == KEY_SUCCESS);
		CHECK(g2.getcredres_u.cred.uid == 42 &&
		      g2.getcredres_u.cred.gid == 43);
		CHECK(g2.getcredres_u.cred.gids.gids_len == 2);
		free(g2.getcredres_u.cred.gids.gids_val);

		memset(&g, 0, sizeof g);
		memset(&g2, 0, sizeof g2);
		g.status = KEY_SYSTEMERR;
		mem_create(&x, buf, sizeof buf, XDR_ENCODE);
		CHECK(p_xdr_getcredres(&x, &g));
		mem_create(&x, buf, (u_int)used(&x, buf), XDR_DECODE);
		CHECK(p_xdr_getcredres(&x, &g2));
		CHECK(g2.status == KEY_SYSTEMERR);
	}

	/* xdr_key_netstarg / xdr_key_netstres */
	{
		struct key_netstarg k, k2;
		struct key_netstres n, n2;
		int i;

		memset(&k, 0, sizeof k);
		memset(&k2, 0, sizeof k2);
		for (i = 0; i < HEXKEYBYTES; i++) {
			k.st_priv_key[i] = (char)('0' + (i % 10));
			k.st_pub_key[i] = (char)('a' + (i % 26));
		}
		k.st_netname = (char *)"netname@dom";
		mem_create(&x, buf, sizeof buf, XDR_ENCODE);
		CHECK(p_xdr_key_netstarg(&x, &k));
		mem_create(&x, buf, (u_int)used(&x, buf), XDR_DECODE);
		CHECK(p_xdr_key_netstarg(&x, &k2));
		CHECK(memcmp(k.st_priv_key, k2.st_priv_key, HEXKEYBYTES) == 0);
		CHECK(memcmp(k.st_pub_key, k2.st_pub_key, HEXKEYBYTES) == 0);
		CHECK(k2.st_netname != NULL &&
		      strcmp(k2.st_netname, k.st_netname) == 0);
		free(k2.st_netname);

		memset(&n, 0, sizeof n);
		memset(&n2, 0, sizeof n2);
		n.status = KEY_SUCCESS;
		for (i = 0; i < HEXKEYBYTES; i++) {
			n.key_netstres_u.knet.st_priv_key[i] = (char)i;
			n.key_netstres_u.knet.st_pub_key[i] = (char)(i + 1);
		}
		n.key_netstres_u.knet.st_netname = (char *)"net@dom";
		mem_create(&x, buf, sizeof buf, XDR_ENCODE);
		CHECK(p_xdr_key_netstres(&x, &n));
		mem_create(&x, buf, (u_int)used(&x, buf), XDR_DECODE);
		CHECK(p_xdr_key_netstres(&x, &n2));
		CHECK(n2.status == KEY_SUCCESS);
		CHECK(memcmp(n.key_netstres_u.knet.st_priv_key,
			     n2.key_netstres_u.knet.st_priv_key,
			     HEXKEYBYTES) == 0);
		CHECK(n2.key_netstres_u.knet.st_netname != NULL &&
		      strcmp(n2.key_netstres_u.knet.st_netname, "net@dom") == 0);
		free(n2.key_netstres_u.knet.st_netname);

		memset(&n, 0, sizeof n);
		memset(&n2, 0, sizeof n2);
		n.status = KEY_UNKNOWN;
		mem_create(&x, buf, sizeof buf, XDR_ENCODE);
		CHECK(p_xdr_key_netstres(&x, &n));
		mem_create(&x, buf, (u_int)used(&x, buf), XDR_DECODE);
		CHECK(p_xdr_key_netstres(&x, &n2));
		CHECK(n2.status == KEY_UNKNOWN);
	}

	/* xdr_rmtcall_args: argument length is patched in after encoding */
	{
		struct rmtcallargs a, a2;
		int arg = 0x12345678, out = 0;

		memset(&a, 0, sizeof a);
		memset(&a2, 0, sizeof a2);
		a.prog = 100000;
		a.vers = 2;
		a.proc = 5;
		a.args_ptr = (caddr_t)&arg;
		a.xdr_args = (xdrproc_t)p_xdr_int;
		mem_create(&x, buf, sizeof buf, XDR_ENCODE);
		CHECK(p_xdr_rmtcall_args(&x, &a));
		CHECK(a.arglen == 4);
		a2.args_ptr = (caddr_t)&out;
		a2.xdr_args = (xdrproc_t)p_xdr_int;
		mem_create(&x, buf, (u_int)used(&x, buf), XDR_DECODE);
		CHECK(p_xdr_rmtcall_args(&x, &a2));
		CHECK(a2.prog == 100000 && a2.vers == 2 && a2.proc == 5);
		CHECK(out == arg);
	}

	{
		struct rmtcallres r, r2;
		u_long port = 4321, port2 = 0;
		int res = 999, res2 = 0;

		memset(&r, 0, sizeof r);
		memset(&r2, 0, sizeof r2);
		r.port_ptr = &port;
		r.results_ptr = (caddr_t)&res;
		r.xdr_results = (xdrproc_t)p_xdr_int;
		mem_create(&x, buf, sizeof buf, XDR_ENCODE);
		CHECK(p_xdr_rmtcallres(&x, &r));
		r2.port_ptr = &port2;
		r2.results_ptr = (caddr_t)&res2;
		r2.xdr_results = (xdrproc_t)p_xdr_int;
		mem_create(&x, buf, (u_int)used(&x, buf), XDR_DECODE);
		CHECK(p_xdr_rmtcallres(&x, &r2));
		CHECK(port2 == 4321);
		CHECK(res2 == 999);
	}

	/* Encoding without a port pointer fails instead of handing NULL to
	 * xdr_u_long through xdr_reference. */
	{
		struct rmtcallres r;
		int res = 0;

		memset(&r, 0, sizeof r);
		r.results_ptr = (caddr_t)&res;
		r.xdr_results = (xdrproc_t)p_xdr_int;
		mem_create(&x, buf, sizeof buf, XDR_ENCODE);
		CHECK(!p_xdr_rmtcallres(&x, &r));
	}

	/* A failed decode after xdr_reference allocated the port must
	 * free it and leave the caller's pointer null. */
	{
		struct rmtcallres r, r2, r3;
		u_long port = 4321;
		int res = 999;

		memset(&r, 0, sizeof r);
		r.port_ptr = &port;
		r.results_ptr = (caddr_t)&res;
		r.xdr_results = (xdrproc_t)p_xdr_int;
		mem_create(&x, buf, sizeof buf, XDR_ENCODE);
		CHECK(p_xdr_rmtcallres(&x, &r));

		/* Port and resultslen decode; the results int is truncated. */
		memset(&r2, 0, sizeof r2);
		r2.results_ptr = (caddr_t)&res;
		r2.xdr_results = (xdrproc_t)p_xdr_int;
		mem_create(&x, buf, (u_int)(used(&x, buf) - 1), XDR_DECODE);
		CHECK(!p_xdr_rmtcallres(&x, &r2));
		CHECK(r2.port_ptr == NULL);

		/* resultslen itself is truncated. */
		memset(&r3, 0, sizeof r3);
		mem_create(&x, buf, 5, XDR_DECODE);
		CHECK(!p_xdr_rmtcallres(&x, &r3));
		CHECK(r3.port_ptr == NULL);
	}

	/* Truncated decodes must fail rather than read past the buffer. */
	{
		struct pmap p = { 1, 2, 3, 4 }, q;
		keystatus s = KEY_SUCCESS, s2;
		keybuf kb2;

		mem_create(&x, buf, sizeof buf, XDR_ENCODE);
		CHECK(p_xdr_pmap(&x, &p));
		memset(&q, 0, sizeof q);
		mem_create(&x, buf, (u_int)(used(&x, buf) - 1), XDR_DECODE);
		CHECK(!p_xdr_pmap(&x, &q));

		mem_create(&x, buf, sizeof buf, XDR_ENCODE);
		CHECK(p_xdr_keystatus(&x, &s));
		mem_create(&x, buf, 2, XDR_DECODE);
		CHECK(!p_xdr_keystatus(&x, &s2));

		memset(kb2, 0, sizeof kb2);
		{
			keybuf kb;
			int i;

			for (i = 0; i < HEXKEYBYTES; i++)
				kb[i] = (char)i;
			mem_create(&x, buf, sizeof buf, XDR_ENCODE);
			CHECK(p_xdr_keybuf(&x, kb));
		}
		mem_create(&x, buf, HEXKEYBYTES - 1, XDR_DECODE);
		CHECK(!p_xdr_keybuf(&x, kb2));
	}
}

static void test_free(void)
{
	char *s = strdup("to-free");
	char *p = s;

	CHECK(p != NULL);
	p_xdr_free((xdrproc_t)p_xdr_wrapstring, (char *)&p);
	CHECK(p == NULL);
}

int main(void)
{
	const char *libdir = getenv("G2M_LIBDIR");
	char path[1024];

	if (libdir != NULL)
		snprintf(path, sizeof path, "%s/libglibc2musl.so.1", libdir);
	else
		snprintf(path, sizeof path, "libglibc2musl.so.1");
	shim = dlopen(path, RTLD_NOW | RTLD_LOCAL);
	if (shim == NULL)
		shim = dlopen(NULL, RTLD_NOW);
	if (shim == NULL) {
		printf("FAIL: dlopen(%s): %s\n", path, dlerror());
		return 1;
	}
	load_all();
	if (failures != 0)
		return 1;

	test_wire_bytes();
	test_scalars();
	test_int_types();
	test_opaque_bytes_string();
	test_arrays_vectors();
	test_pointer_reference();
	test_union();
	test_sizeof();
	test_failures();
	test_stdio();
	test_record_stream();
	test_record_size_clamp();
	test_netobj_and_auth();
	test_rpc_messages();
	test_authunix();
	test_rpcsvc_xdr();
	test_free();

	if (failures != 0) {
		printf("%d FAILURE(S)\n", failures);
		return 1;
	}
	printf("all xdr_ext checks passed\n");
	return 0;
}
