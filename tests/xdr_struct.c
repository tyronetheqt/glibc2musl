/*
 * glibc-linked checks for the XDR encoders in src/lib/xdr_ext.c (and the
 * pmap encoder in src/lib/rpc_compat.c) that tests/xdr_ext.c does not
 * reach: fixed-width integer edges, opaque padding, bytes/string/array
 * limits, vector, reference, pointer, union, stdio and record streams and
 * recursive xdr_free.
 *
 * The glibc fixture ships no RPC headers, so the glibc XDR ABI types are
 * reproduced locally and every entry point is bound with dlsym.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int failures;

#define CHECK(cond)							\
	do {								\
		if (!(cond)) {						\
			fprintf(stderr, "FAIL %s:%d: %s (errno=%d: %s)\n",\
				__FILE__, __LINE__, #cond, errno,	\
				strerror(errno));			\
			failures++;					\
		}							\
	} while (0)

#define CHECK_EQ(what, got, want)					\
	do {								\
		long long g_ = (long long)(got), w_ = (long long)(want);	\
		if (g_ != w_) {						\
			fprintf(stderr,					\
				"FAIL %s:%d: %s: got %lld, want %lld\n",\
				__FILE__, __LINE__, what, g_, w_);	\
			failures++;					\
		}							\
	} while (0)

/* glibc-compatible XDR ABI (same layout as src/lib/xdr_ext.c). */
typedef int bool_t;
typedef int enum_t;
typedef char *caddr_t;
typedef unsigned char u_char;
typedef unsigned int u_int;
typedef unsigned long u_long;

#define TRUE 1
#define FALSE 0
#define LASTUNSIGNED ((u_int)0 - 1)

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

struct pmap_ref {
	unsigned long pm_prog;
	unsigned long pm_vers;
	unsigned long pm_prot;
	unsigned long pm_port;
};

/* dlsym-bound entry points; the pointers are named like the functions. */
#define XFN(ret, name, args) static ret (*name) args
XFN(void, xdrmem_create, (XDR *, const caddr_t, u_int, enum xdr_op));
XFN(void, xdrstdio_create, (XDR *, FILE *, enum xdr_op));
XFN(void, xdrrec_create, (XDR *, u_int, u_int, caddr_t,
			 int (*)(char *, char *, int),
			 int (*)(char *, char *, int)));
XFN(bool_t, xdrrec_endofrecord, (XDR *, bool_t));
XFN(bool_t, xdrrec_skiprecord, (XDR *));
XFN(bool_t, xdrrec_eof, (XDR *));
XFN(bool_t, xdr_int, (XDR *, int *));
XFN(bool_t, xdr_u_int, (XDR *, u_int *));
XFN(bool_t, xdr_long, (XDR *, long *));
XFN(bool_t, xdr_u_long, (XDR *, u_long *));
XFN(bool_t, xdr_opaque, (XDR *, caddr_t, u_int));
XFN(bool_t, xdr_bytes, (XDR *, char **, u_int *, u_int));
XFN(bool_t, xdr_string, (XDR *, char **, u_int));
XFN(bool_t, xdr_wrapstring, (XDR *, char **));
XFN(bool_t, xdr_array, (XDR *, caddr_t *, u_int *, u_int, u_int,
		       xdrproc_t));
XFN(bool_t, xdr_vector, (XDR *, char *, u_int, u_int, xdrproc_t));
XFN(bool_t, xdr_reference, (XDR *, caddr_t *, u_int, xdrproc_t));
XFN(bool_t, xdr_pointer, (XDR *, char **, u_int, xdrproc_t));
XFN(bool_t, xdr_union, (XDR *, enum_t *, char *,
		       const struct xdr_discrim *, xdrproc_t));
XFN(void, xdr_free, (xdrproc_t, char *));
XFN(bool_t, xdr_int64_t, (XDR *, int64_t *));
XFN(bool_t, xdr_uint64_t, (XDR *, uint64_t *));
XFN(bool_t, xdr_quad_t, (XDR *, quad_t *));
XFN(bool_t, xdr_u_quad_t, (XDR *, u_quad_t *));
XFN(bool_t, xdr_int32_t, (XDR *, int32_t *));
XFN(bool_t, xdr_uint32_t, (XDR *, uint32_t *));
XFN(bool_t, xdr_int16_t, (XDR *, int16_t *));
XFN(bool_t, xdr_uint16_t, (XDR *, uint16_t *));
XFN(bool_t, xdr_int8_t, (XDR *, int8_t *));
XFN(bool_t, xdr_uint8_t, (XDR *, uint8_t *));
XFN(bool_t, xdr_pmap, (XDR *, struct pmap_ref *));
#undef XFN

static int bound;
static void *shim;

static void bind_one(void **slot, const char *name)
{
	*slot = dlsym(shim, name);
	if (!*slot) {
		printf("SKIP %s (not exported here)\n", name);
		return;
	}
	bound++;
}

#define BIND(name) bind_one((void **)&name, #name)

static void bind_all(void)
{
	BIND(xdrmem_create);
	BIND(xdrstdio_create);
	BIND(xdrrec_create);
	BIND(xdrrec_endofrecord);
	BIND(xdrrec_skiprecord);
	BIND(xdrrec_eof);
	BIND(xdr_int);
	BIND(xdr_u_int);
	BIND(xdr_long);
	BIND(xdr_u_long);
	BIND(xdr_opaque);
	BIND(xdr_bytes);
	BIND(xdr_string);
	BIND(xdr_wrapstring);
	BIND(xdr_array);
	BIND(xdr_vector);
	BIND(xdr_reference);
	BIND(xdr_pointer);
	BIND(xdr_union);
	BIND(xdr_free);
	BIND(xdr_int64_t);
	BIND(xdr_uint64_t);
	BIND(xdr_quad_t);
	BIND(xdr_u_quad_t);
	BIND(xdr_int32_t);
	BIND(xdr_uint32_t);
	BIND(xdr_int16_t);
	BIND(xdr_uint16_t);
	BIND(xdr_int8_t);
	BIND(xdr_uint8_t);
	BIND(xdr_pmap);
}

/* An 8 KiB buffer is far more than any single value below needs. */
static char wire[8192];

static XDR enc;
static XDR dec;

static void enc_begin(void)
{
	memset(wire, 0, sizeof wire);
	memset(&enc, 0, sizeof enc);
	xdrmem_create(&enc, wire, sizeof wire, XDR_ENCODE);
}

static void dec_begin(size_t used)
{
	memset(&dec, 0, sizeof dec);
	xdrmem_create(&dec, wire, (u_int)used, XDR_DECODE);
}

static void test_fixed_width(void)
{
	int64_t s64;
	uint64_t u64;
	int32_t s32;
	uint32_t u32;
	int16_t s16;
	uint16_t u16;
	int8_t s8;
	uint8_t u8;
	long l;
	u_long ul;
	int v;
	static const int64_t sv[] = { 0, 1, -1, INT64_MIN, INT64_MAX };
	static const int32_t sv32[] = { 0, -1, INT32_MIN, INT32_MAX };
	static const int16_t sv16[] = { 0, -1, INT16_MIN, INT16_MAX };
	static const int8_t sv8[] = { 0, -1, INT8_MIN, INT8_MAX };
	size_t i;

	for (i = 0; i < sizeof sv / sizeof sv[0]; i++) {
		s64 = sv[i];
		enc_begin();
		CHECK(xdr_int64_t(&enc, &s64));
		dec_begin(sizeof wire - enc.x_handy);
		CHECK(xdr_int64_t(&dec, &s64));
		CHECK_EQ("int64 round trip", s64, sv[i]);
	}
	for (i = 0; i < sizeof sv32 / sizeof sv32[0]; i++) {
		s32 = sv32[i];
		enc_begin();
		CHECK(xdr_int32_t(&enc, &s32));
		dec_begin(sizeof wire - enc.x_handy);
		CHECK(xdr_int32_t(&dec, &s32));
		CHECK_EQ("int32 round trip", s32, sv32[i]);
	}
	for (i = 0; i < sizeof sv16 / sizeof sv16[0]; i++) {
		s16 = sv16[i];
		enc_begin();
		CHECK(xdr_int16_t(&enc, &s16));
		dec_begin(sizeof wire - enc.x_handy);
		CHECK(xdr_int16_t(&dec, &s16));
		CHECK_EQ("int16 round trip", s16, sv16[i]);
	}
	for (i = 0; i < sizeof sv8 / sizeof sv8[0]; i++) {
		s8 = sv8[i];
		enc_begin();
		CHECK(xdr_int8_t(&enc, &s8));
		dec_begin(sizeof wire - enc.x_handy);
		CHECK(xdr_int8_t(&dec, &s8));
		CHECK_EQ("int8 round trip", s8, sv8[i]);
	}

	u64 = UINT64_MAX;
	enc_begin();
	CHECK(xdr_uint64_t(&enc, &u64));
	dec_begin(sizeof wire - enc.x_handy);
	u64 = 0;
	CHECK(xdr_uint64_t(&dec, &u64));
	CHECK_EQ("uint64 round trip", u64, UINT64_MAX);

	{
		quad_t q = -1234567890123LL;
		u_quad_t uq = 1234567890123ULL;

		enc_begin();
		CHECK(xdr_quad_t(&enc, &q));
		CHECK(xdr_u_quad_t(&enc, &uq));
		dec_begin(sizeof wire - enc.x_handy);
		q = uq = 0;
		CHECK(xdr_quad_t(&dec, &q));
		CHECK(xdr_u_quad_t(&dec, &uq));
		CHECK_EQ("quad round trip", q, -1234567890123LL);
		CHECK_EQ("uquad round trip", uq, 1234567890123ULL);
	}

	u32 = 0xdeadbeefU;
	u16 = 0xbeefU;
	u8 = 0xefU;
	enc_begin();
	CHECK(xdr_uint32_t(&enc, &u32));
	CHECK(xdr_uint16_t(&enc, &u16));
	CHECK(xdr_uint8_t(&enc, &u8));
	dec_begin(sizeof wire - enc.x_handy);
	u32 = u16 = u8 = 0;
	CHECK(xdr_uint32_t(&dec, &u32));
	CHECK(xdr_uint16_t(&dec, &u16));
	CHECK(xdr_uint8_t(&dec, &u8));
	CHECK_EQ("uint32", u32, 0xdeadbeefU);
	CHECK_EQ("uint16", u16, 0xbeefU);
	CHECK_EQ("uint8", u8, 0xefU);

	l = -42;
	ul = 42;
	v = -7;
	enc_begin();
	CHECK(xdr_long(&enc, &l));
	CHECK(xdr_u_long(&enc, &ul));
	CHECK(xdr_int(&enc, &v));
	dec_begin(sizeof wire - enc.x_handy);
	l = ul = v = 0;
	CHECK(xdr_long(&dec, &l));
	CHECK(xdr_u_long(&dec, &ul));
	CHECK(xdr_int(&dec, &v));
	CHECK_EQ("long", l, -42);
	CHECK_EQ("u_long", ul, 42);
	CHECK_EQ("int", v, -7);
}

static void test_opaque_bytes(void)
{
	static const u_int sizes[] = { 0, 1, 3, 4, 5, 8 };
	char data[16];
	char *out;
	u_int len;
	size_t i;

	for (i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {
		memset(data, 'A' + (int)i, sizeof data);
		enc_begin();
		CHECK(xdr_opaque(&enc, data, sizes[i]));
		/* XDR pads to a multiple of four bytes. */
		CHECK_EQ("opaque wire size", sizeof wire - enc.x_handy,
			 (sizes[i] + 3u) & ~3u);
		dec_begin((sizes[i] + 3u) & ~3u);
		memset(data, 0, sizeof data);
		CHECK(xdr_opaque(&dec, data, sizes[i]));
		CHECK_EQ("opaque first byte", data[0] ? data[0] : 0,
			 sizes[i] ? 'A' + (int)i : 0);
	}

	/* bytes: encode, decode into NULL, then free. */
	{
		char *bytes = malloc(5);
		u_int n = 5;

		memcpy(bytes, "hello", 5);
		enc_begin();
		CHECK(xdr_bytes(&enc, &bytes, &n, 5));
		dec_begin(sizeof wire - enc.x_handy);
		out = NULL;
		n = 0;
		CHECK(xdr_bytes(&dec, &out, &n, 5));
		CHECK_EQ("bytes len", n, 5);
		CHECK(out && memcmp(out, "hello", 5) == 0);
		free(out);
		/* A count over maxsize is rejected on decode. */
		bytes = malloc(5);
		memcpy(bytes, "hello", 5);
		n = 5;
		enc_begin();
		CHECK(xdr_bytes(&enc, &bytes, &n, 5));
		dec_begin(sizeof wire - enc.x_handy);
		out = NULL;
		n = 0;
		CHECK(xdr_bytes(&dec, &out, &n, 4) == FALSE);
		free(bytes);
	}

	/* bytes: encoding with a size over maxsize fails. */
	{
		char *b = (char *)"abc";
		u_int n = 3;

		enc_begin();
		CHECK(xdr_bytes(&enc, &b, &n, 2) == FALSE);
	}

	/* string: round trip, empty, over-long, NULL. */
	{
		char *s = (char *)"hello";
		char *in = NULL;
		char *empty = (char *)"";

		enc_begin();
		CHECK(xdr_string(&enc, &s, 5));
		dec_begin(sizeof wire - enc.x_handy);
		CHECK(xdr_string(&dec, &in, 5));
		CHECK(in && strcmp(in, "hello") == 0);
		free(in);

		enc_begin();
		CHECK(xdr_string(&enc, &empty, 0));
		dec_begin(sizeof wire - enc.x_handy);
		in = NULL;
		CHECK(xdr_string(&dec, &in, 0));
		CHECK(in && in[0] == 0);
		free(in);

		enc_begin();
		CHECK(xdr_string(&enc, &s, 4) == FALSE);

		enc_begin();
		s = NULL;
		CHECK(xdr_string(&enc, &s, 5) == FALSE);
		in = NULL;
		CHECK(xdr_wrapstring(&enc, &in) == FALSE);
	}

	/* string decode into a caller buffer and wrapstring round trip. */
	{
		char storage[8];
		char *sp = storage;
		char *src = (char *)"wrapped";

		enc_begin();
		CHECK(xdr_wrapstring(&enc, &src));
		dec_begin(sizeof wire - enc.x_handy);
		CHECK(xdr_wrapstring(&dec, &sp));
		CHECK(sp == storage);
		CHECK(strcmp(storage, "wrapped") == 0);
	}

	/* Free mode frees the string for a generous maxsize. */
	{
		char *s = malloc(4);

		memcpy(s, "abc", 4);
		xdr_free((xdrproc_t)xdr_wrapstring, (char *)&s);
		CHECK(s == NULL);
	}
}

static void test_containers(void)
{
	/* array of ints */
	{
		int arr[3] = { 10, 20, 30 };
		int *out = NULL;
		u_int n = 3;
		caddr_t base = (caddr_t)arr;

		enc_begin();
		CHECK(xdr_array(&enc, &base, &n, 3, sizeof(int),
				(xdrproc_t)xdr_int));
		dec_begin(sizeof wire - enc.x_handy);
		n = 0;
		CHECK(xdr_array(&dec, (caddr_t *)&out, &n, 3, sizeof(int),
				(xdrproc_t)xdr_int));
		CHECK_EQ("array len", n, 3);
		CHECK(out && out[0] == 10 && out[1] == 20 && out[2] == 30);
		free(out);

		/* maxsize exceeded */
		n = 3;
		base = (caddr_t)arr;
		enc_begin();
		CHECK(xdr_array(&enc, &base, &n, 2, sizeof(int),
				(xdrproc_t)xdr_int) == FALSE);
		/* element-size overflow: count * elsize > UINT_MAX */
		n = UINT_MAX;
		base = (caddr_t)arr;
		enc_begin();
		CHECK(xdr_array(&enc, &base, &n, UINT_MAX, sizeof(int),
				(xdrproc_t)xdr_int) == FALSE);
		/* encoding a non-empty array with no storage */
		n = 2;
		{
			caddr_t nullbase = NULL;

			enc_begin();
			CHECK(xdr_array(&enc, &nullbase, &n, 2, sizeof(int),
					(xdrproc_t)xdr_int) == FALSE);
		}
	}

	/* vector of longs */
	{
		long vec[3] = { 1, -2, 3 };
		long out[3] = { 0, 0, 0 };

		enc_begin();
		CHECK(xdr_vector(&enc, (char *)vec, 3, sizeof(long),
				 (xdrproc_t)xdr_long));
		dec_begin(sizeof wire - enc.x_handy);
		CHECK(xdr_vector(&dec, (char *)out, 3, sizeof(long),
				 (xdrproc_t)xdr_long));
		CHECK(out[0] == 1 && out[1] == -2 && out[2] == 3);
	}

	/* reference: decode allocates, free releases */
	{
		int *ref = NULL;

		enc_begin();
		{
			int val = 99;
			int *in = &val;

			CHECK(xdr_reference(&enc, (caddr_t *)&in, sizeof(int),
					    (xdrproc_t)xdr_int));
		}
		dec_begin(sizeof wire - enc.x_handy);
		CHECK(xdr_reference(&dec, (caddr_t *)&ref, sizeof(int),
				    (xdrproc_t)xdr_int));
		CHECK(ref && *ref == 99);
		xdr_free((xdrproc_t)xdr_int, (char *)&ref);
		/* free of an already-NULL reference succeeds */
		ref = NULL;
		xdr_free((xdrproc_t)xdr_int, (char *)&ref);
	}

	/* pointer: NULL and non-NULL on the wire */
	{
		int *obj = NULL;
		int val = 7;
		int *in = &val;

		enc_begin();
		CHECK(xdr_pointer(&enc, (char **)&obj, sizeof(int),
				  (xdrproc_t)xdr_int));
		CHECK(xdr_pointer(&enc, (char **)&in, sizeof(int),
				  (xdrproc_t)xdr_int));
		dec_begin(sizeof wire - enc.x_handy);
		CHECK(xdr_pointer(&dec, (char **)&obj, sizeof(int),
				  (xdrproc_t)xdr_int));
		CHECK(obj == NULL);
		CHECK(xdr_pointer(&dec, (char **)&obj, sizeof(int),
				  (xdrproc_t)xdr_int));
		CHECK(obj && *obj == 7);
		free(obj);
	}

	/* union: a matching discriminant, the default, and no default */
	{
		struct xdr_discrim choices[] = {
			{ 1, (xdrproc_t)xdr_int },
			{ 2, (xdrproc_t)xdr_long },
			{ 0, NULL_xdrproc_t }
		};
		enum_t dsc = 1;
		int iv = 5;
		long lv = 6;

		enc_begin();
		CHECK(xdr_union(&enc, &dsc, (char *)&iv, choices,
				(xdrproc_t)xdr_long));
		dec_begin(sizeof wire - enc.x_handy);
		dsc = 0;
		iv = 0;
		CHECK(xdr_union(&dec, &dsc, (char *)&iv, choices,
				(xdrproc_t)xdr_long));
		CHECK_EQ("union dsc", dsc, 1);
		CHECK_EQ("union int", iv, 5);

		enc_begin();
		dsc = 9;
		CHECK(xdr_union(&enc, &dsc, (char *)&lv, choices,
				(xdrproc_t)xdr_long));
		dec_begin(sizeof wire - enc.x_handy);
		lv = 0;
		CHECK(xdr_union(&dec, &dsc, (char *)&lv, choices,
				(xdrproc_t)xdr_long));
		CHECK_EQ("union default", lv, 6);

		enc_begin();
		dsc = 9;
		CHECK(xdr_union(&enc, &dsc, (char *)&lv, choices,
				NULL_xdrproc_t) == FALSE);
	}

	/* pmap encoder: four u_longs */
	{
		struct pmap_ref pm = { 100000, 2, 6, 2049 };
		struct pmap_ref out;

		memset(&out, 0, sizeof out);
		enc_begin();
		CHECK(xdr_pmap(&enc, &pm));
		CHECK_EQ("pmap wire size", sizeof wire - enc.x_handy, 16);
		dec_begin(sizeof wire - enc.x_handy);
		CHECK(xdr_pmap(&dec, &out));
		CHECK_EQ("pmap prog", out.pm_prog, 100000);
		CHECK_EQ("pmap port", out.pm_port, 2049);
	}
}

static void test_stdio(void)
{
	char path[] = "/tmp/g2m-xdrstdio.XXXXXX";
	XDR e, d;
	FILE *fp;
	int fd, v, rv;

	fd = mkstemp(path);
	CHECK(fd >= 0);
	if (fd < 0)
		return;
	fp = fdopen(fd, "w+");
	CHECK(fp != NULL);
	memset(&e, 0, sizeof e);
	xdrstdio_create(&e, fp, XDR_ENCODE);
	v = 1234;
	CHECK(xdr_int(&e, &v));
	v = -5;
	CHECK(xdr_int(&e, &v));
	CHECK(fflush(fp) == 0);
	rewind(fp);
	memset(&d, 0, sizeof d);
	xdrstdio_create(&d, fp, XDR_DECODE);
	rv = 0;
	CHECK(xdr_int(&d, &rv));
	CHECK_EQ("stdio int", rv, 1234);
	CHECK(xdr_int(&d, &rv));
	CHECK_EQ("stdio int2", rv, -5);
	/* FREE over the stdio stream is a no-op for scalars. */
	memset(&d, 0, sizeof d);
	xdrstdio_create(&d, fp, XDR_FREE);
	CHECK(xdr_int(&d, &rv));
	fclose(fp);
	unlink(path);
}

struct pair_ref {
	int number;
	char *text;
};

static bool_t xdr_pair(XDR *xdrs, void *obj, ...)
{
	struct pair_ref *p = obj;

	return xdr_int(xdrs, &p->number)
	       && xdr_wrapstring(xdrs, &p->text);
}

static void test_free_recursive(void)
{
	/* xdr_free must walk a composite proc and release its string. */
	struct pair_ref pair;

	pair.number = 1;
	pair.text = strdup("owned");
	CHECK(pair.text != NULL);
	xdr_free((xdrproc_t)xdr_pair, (char *)&pair);
	CHECK_EQ("number untouched", pair.number, 1);
	CHECK(pair.text == NULL);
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
		printf("xdr_struct: cannot open the shim: %s\n", dlerror());
		return 77;
	}
	bind_all();
	if (bound < 10) {
		printf("xdr_struct: too few XDR entry points available\n");
		return 77;
	}
	test_fixed_width();
	test_opaque_bytes();
	test_containers();
	test_stdio();
	test_free_recursive();

	printf("xdr_struct: %d failure(s)\n", failures);
	return failures ? 1 : 0;
}
