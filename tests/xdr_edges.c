/*
 * glibc-linked edge-case tests for src/lib/xdr_ext.c: branch coverage of the
 * XDR_FREE arms, decode-failure paths, short input, exhausted output, and the
 * size/limit checks of the container encoders.
 *
 * The XDR ABI types are reproduced locally (the glibc fixture has no RPC
 * headers) and every entry point is resolved from the preloaded shim with
 * dlsym, as in tests/xdr_ext.c.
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

/* The subset of the shim's XDR surface used here.                    */
extern void xdrmem_create(XDR *, const caddr_t, u_int, enum xdr_op);
extern bool_t xdr_array(XDR *, caddr_t *, u_int *, u_int, u_int, xdrproc_t);
extern bool_t xdr_bool(XDR *, bool_t *);
extern bool_t xdr_bytes(XDR *, char **, u_int *, u_int);
extern bool_t xdr_char(XDR *, char *);
extern bool_t xdr_double(XDR *, double *);
extern bool_t xdr_enum(XDR *, enum_t *);
extern bool_t xdr_float(XDR *, float *);
extern bool_t xdr_hyper(XDR *, long long *);
extern bool_t xdr_int(XDR *, int *);
extern bool_t xdr_long(XDR *, long *);
extern bool_t xdr_opaque(XDR *, caddr_t, u_int);
extern bool_t xdr_pointer(XDR *, char **, u_int, xdrproc_t);
extern bool_t xdr_reference(XDR *, caddr_t *, u_int, xdrproc_t);
extern bool_t xdr_short(XDR *, short *);
extern bool_t xdr_string(XDR *, char **, u_int);
extern bool_t xdr_u_char(XDR *, unsigned char *);
extern bool_t xdr_u_hyper(XDR *, unsigned long long *);
extern bool_t xdr_u_int(XDR *, u_int *);
extern bool_t xdr_u_long(XDR *, u_long *);
extern bool_t xdr_u_short(XDR *, unsigned short *);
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

static void *shim;

#define DECL_PTR(name) static __typeof__(&name) p_##name
DECL_PTR(xdrmem_create);
DECL_PTR(xdr_array);
DECL_PTR(xdr_bool);
DECL_PTR(xdr_bytes);
DECL_PTR(xdr_char);
DECL_PTR(xdr_double);
DECL_PTR(xdr_enum);
DECL_PTR(xdr_float);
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
	LOAD(xdr_array);
	LOAD(xdr_bool);
	LOAD(xdr_bytes);
	LOAD(xdr_char);
	LOAD(xdr_double);
	LOAD(xdr_enum);
	LOAD(xdr_float);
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
}

static void mem_create(XDR *x, void *buf, u_int len, enum xdr_op op)
{
	memset(x, 0, sizeof *x);
	p_xdrmem_create(x, (caddr_t)buf, len, op);
}

/* One full 32-bit word, big endian. */
static void put_word(unsigned char *p, uint32_t v)
{
	p[0] = (unsigned char)(v >> 24);
	p[1] = (unsigned char)(v >> 16);
	p[2] = (unsigned char)(v >> 8);
	p[3] = (unsigned char)v;
}

/* ------------------------------------------------------------------ */
/* XDR_FREE arms of every single-argument proc                         */
/* ------------------------------------------------------------------ */

static void test_free_scalars(void)
{
	unsigned char buf[4];
	XDR x;
	int i = 7;
	u_int u = 7;
	long l = 7;
	u_long ul = 7;
	short s = 7;
	unsigned short us = 7;
	char c = 'a';
	unsigned char uc = 'a';
	long long ll = -7;
	unsigned long long ull = 7;
	int8_t i8 = 1;
	int16_t i16 = 1;
	int32_t i32 = 1;
	int64_t i64 = 1;
	uint8_t u8 = 1;
	uint16_t u16 = 1;
	uint32_t u32 = 1;
	uint64_t u64 = 1;
	float f = 1.5f;
	double d = 1.5;
	bool_t b = TRUE;
	enum_t e = 1;
	char *str = NULL;

	mem_create(&x, buf, 0, XDR_FREE);
	CHECK(p_xdr_int(&x, &i));
	CHECK(p_xdr_u_int(&x, &u));
	CHECK(p_xdr_long(&x, &l));
	CHECK(p_xdr_u_long(&x, &ul));
	CHECK(p_xdr_short(&x, &s));
	CHECK(p_xdr_u_short(&x, &us));
	CHECK(p_xdr_char(&x, &c));
	CHECK(p_xdr_u_char(&x, &uc));
	CHECK(p_xdr_hyper(&x, &ll));
	CHECK(p_xdr_u_hyper(&x, &ull));
	CHECK(p_xdr_int8_t(&x, &i8));
	CHECK(p_xdr_int16_t(&x, &i16));
	CHECK(p_xdr_int32_t(&x, &i32));
	CHECK(p_xdr_int64_t(&x, &i64));
	CHECK(p_xdr_uint8_t(&x, &u8));
	CHECK(p_xdr_uint16_t(&x, &u16));
	CHECK(p_xdr_uint32_t(&x, &u32));
	CHECK(p_xdr_uint64_t(&x, &u64));
	CHECK(p_xdr_float(&x, &f));
	CHECK(p_xdr_double(&x, &d));
	CHECK(p_xdr_bool(&x, &b));
	CHECK(p_xdr_enum(&x, &e));
	CHECK(p_xdr_opaque(&x, (caddr_t)&i, 3));
	/* xdr_string on FREE with a NULL pointer returns immediately. */
	CHECK(p_xdr_string(&x, &str, 16));
	CHECK(str == NULL);
}

/* ------------------------------------------------------------------ */
/* Decode failures: empty and short input                             */
/* ------------------------------------------------------------------ */

static void test_decode_short(void)
{
	unsigned char buf[8];
	XDR x;
	int i;
	u_int u;
	long l;
	u_long ul;
	short s;
	unsigned short us;
	char c;
	unsigned char uc;
	long long ll;
	unsigned long long ull;
	int8_t i8;
	int16_t i16;
	int32_t i32;
	int64_t i64;
	uint8_t u8;
	uint16_t u16;
	uint32_t u32;
	uint64_t u64;
	float f;
	double d;
	bool_t b;
	enum_t e;

	memset(buf, 0, sizeof buf);

	/* Empty input: the first GETLONG/GETINT32 of every proc fails. */
	mem_create(&x, buf, 0, XDR_DECODE);
	CHECK(!p_xdr_int(&x, &i));
	CHECK(!p_xdr_u_int(&x, &u));
	CHECK(!p_xdr_long(&x, &l));
	CHECK(!p_xdr_u_long(&x, &ul));
	CHECK(!p_xdr_short(&x, &s));
	CHECK(!p_xdr_u_short(&x, &us));
	CHECK(!p_xdr_char(&x, &c));
	CHECK(!p_xdr_u_char(&x, &uc));
	CHECK(!p_xdr_hyper(&x, &ll));
	CHECK(!p_xdr_u_hyper(&x, &ull));
	CHECK(!p_xdr_int8_t(&x, &i8));
	CHECK(!p_xdr_int16_t(&x, &i16));
	CHECK(!p_xdr_int32_t(&x, &i32));
	CHECK(!p_xdr_int64_t(&x, &i64));
	CHECK(!p_xdr_uint8_t(&x, &u8));
	CHECK(!p_xdr_uint16_t(&x, &u16));
	CHECK(!p_xdr_uint32_t(&x, &u32));
	CHECK(!p_xdr_uint64_t(&x, &u64));
	CHECK(!p_xdr_float(&x, &f));
	CHECK(!p_xdr_double(&x, &d));
	CHECK(!p_xdr_bool(&x, &b));
	CHECK(!p_xdr_enum(&x, &e));
	CHECK(!p_xdr_opaque(&x, (caddr_t)&i, 3));

	/*
	 * One word of input: the first half of the 64-bit procs succeeds and
	 * the second GETLONG/GETINT32 is the one that fails.
	 */
	put_word(buf, 1);
	mem_create(&x, buf, 4, XDR_DECODE);
	CHECK(!p_xdr_hyper(&x, &ll));
	mem_create(&x, buf, 4, XDR_DECODE);
	CHECK(!p_xdr_u_hyper(&x, &ull));
	mem_create(&x, buf, 4, XDR_DECODE);
	CHECK(!p_xdr_int64_t(&x, &i64));
	mem_create(&x, buf, 4, XDR_DECODE);
	CHECK(!p_xdr_uint64_t(&x, &u64));
	mem_create(&x, buf, 4, XDR_DECODE);
	CHECK(!p_xdr_double(&x, &d));
}

/* ------------------------------------------------------------------ */
/* Encode failures: output buffer exhausted                           */
/* ------------------------------------------------------------------ */

static void test_encode_nospace(void)
{
	unsigned char buf[4];
	XDR x;
	int i = 1;
	long long ll = 1;
	double d = 1.0;
	int64_t i64 = 1;
	uint32_t u32 = 1;
	u_int n;
	char bbuf[4] = { 1, 2, 3, 4 };
	char *bp = bbuf;
	int vec[2] = { 1, 2 };

	/* Zero-length output: even the first word does not fit. */
	mem_create(&x, buf, 0, XDR_ENCODE);
	CHECK(!p_xdr_int(&x, &i));
	mem_create(&x, buf, 0, XDR_ENCODE);
	CHECK(!p_xdr_opaque(&x, bbuf, 3));
	mem_create(&x, buf, 0, XDR_ENCODE);
	CHECK(!p_xdr_hyper(&x, &ll));

	/* One word fits: the second half of the 64-bit procs fails. */
	mem_create(&x, buf, 4, XDR_ENCODE);
	CHECK(!p_xdr_hyper(&x, &ll));
	mem_create(&x, buf, 4, XDR_ENCODE);
	CHECK(!p_xdr_double(&x, &d));
	mem_create(&x, buf, 4, XDR_ENCODE);
	CHECK(!p_xdr_int64_t(&x, &i64));
	mem_create(&x, buf, 0, XDR_ENCODE);
	CHECK(!p_xdr_uint32_t(&x, &u32));

	/* A container whose count word is written, then the data fails. */
	mem_create(&x, buf, 4, XDR_ENCODE);
	n = 1;
	CHECK(!p_xdr_bytes(&x, &bp, &n, 8));
	mem_create(&x, buf, 4, XDR_ENCODE);
	n = 1;
	CHECK(!p_xdr_array(&x, &bp, &n, 8, 1, (xdrproc_t)p_xdr_int));
	mem_create(&x, buf, 4, XDR_ENCODE);
	CHECK(!p_xdr_vector(&x, (char *)vec, 2, sizeof(int),
			   (xdrproc_t)p_xdr_int));
}

/* ------------------------------------------------------------------ */
/* xdr_string / xdr_wrapstring                                        */
/* ------------------------------------------------------------------ */

static void test_string_edges(void)
{
	unsigned char buf[64];
	XDR x;
	char *s;

	/* Encode with a NULL string is an error. */
	s = NULL;
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(!p_xdr_string(&x, &s, 10));
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(!p_xdr_wrapstring(&x, &s));

	/* Encode longer than maxsize: the length word is written, then the
	 * call fails before any data byte. */
	s = "abcdef";
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(!p_xdr_string(&x, &s, 3));
	CHECK((size_t)(x.x_private - x.x_base) == 4);

	/* Decode an empty string: one byte is allocated for the terminator. */
	put_word(buf, 0);
	s = NULL;
	mem_create(&x, buf, 4, XDR_DECODE);
	CHECK(p_xdr_string(&x, &s, 10));
	CHECK(s != NULL && s[0] == '\0');
	free(s);

	/* Decode a preallocated buffer: no allocation, terminator written. */
	{
		char pre[8];
		memset(pre, 'x', sizeof pre);
		put_word(buf, 3);
		memcpy(buf + 4, "abc", 3);
		buf[7] = 0;
		s = pre;
		mem_create(&x, buf, 8, XDR_DECODE);
		CHECK(p_xdr_string(&x, &s, 10));
		CHECK(s == pre && strcmp(pre, "abc") == 0);
	}

	/* Decode longer than maxsize is rejected before allocating. */
	put_word(buf, 5);
	s = NULL;
	mem_create(&x, buf, 4, XDR_DECODE);
	CHECK(!p_xdr_string(&x, &s, 3));
	CHECK(s == NULL);

	/* size == UINT_MAX makes nodesize wrap to zero: rejected. */
	put_word(buf, 0xffffffffu);
	s = NULL;
	mem_create(&x, buf, 4, XDR_DECODE);
	CHECK(!p_xdr_string(&x, &s, LASTUNSIGNED));
	CHECK(s == NULL);

	/* Truncated data after a valid length word. */
	put_word(buf, 4);
	memcpy(buf + 4, "ab", 2);
	s = NULL;
	mem_create(&x, buf, 6, XDR_DECODE);
	CHECK(!p_xdr_string(&x, &s, 10));
	free(s);

	/* FREE with a live pointer releases it. */
	s = strdup("to-free");
	mem_create(&x, buf, 0, XDR_FREE);
	CHECK(p_xdr_wrapstring(&x, &s));
	CHECK(s == NULL);
}

/* ------------------------------------------------------------------ */
/* xdr_bytes                                                          */
/* ------------------------------------------------------------------ */

static void test_bytes_edges(void)
{
	unsigned char buf[16];
	XDR x;
	char *b;
	u_int n;

	/* Decode count above maxsize is rejected. */
	put_word(buf, 9);
	b = NULL;
	n = 0;
	mem_create(&x, buf, 4, XDR_DECODE);
	CHECK(!p_xdr_bytes(&x, &b, &n, 4));
	CHECK(b == NULL);

	/* Decode count zero: succeeds and leaves the pointer alone. */
	put_word(buf, 0);
	b = NULL;
	mem_create(&x, buf, 4, XDR_DECODE);
	CHECK(p_xdr_bytes(&x, &b, &n, 4));
	CHECK(b == NULL);

	/* Decode a real payload, then free it. */
	put_word(buf, 3);
	memcpy(buf + 4, "abc", 3);
	buf[7] = 0;
	b = NULL;
	mem_create(&x, buf, 8, XDR_DECODE);
	CHECK(p_xdr_bytes(&x, &b, &n, 4));
	CHECK(b != NULL && n == 3 && memcmp(b, "abc", 3) == 0);
	mem_create(&x, buf, 0, XDR_FREE);
	CHECK(p_xdr_bytes(&x, &b, &n, 4));
	CHECK(b == NULL);

	/* FREE with a NULL pointer is a no-op. */
	b = NULL;
	mem_create(&x, buf, 0, XDR_FREE);
	CHECK(p_xdr_bytes(&x, &b, &n, 4));
}

/* ------------------------------------------------------------------ */
/* xdr_array / xdr_vector                                              */
/* ------------------------------------------------------------------ */

static int elem_calls;

static bool_t fail_second(XDR *xdrs, void *obj, ...)
{
	elem_calls++;
	if (elem_calls > 1)
		return FALSE;
	return p_xdr_int(xdrs, (int *)obj);
}

static bool_t fail_first(XDR *xdrs, void *obj, ...)
{
	(void)xdrs;
	(void)obj;
	elem_calls++;
	return FALSE;
}

static void test_array_edges(void)
{
	unsigned char buf[64];
	XDR x;
	char *target;
	u_int count;
	int data[3] = { 10, 20, 30 };

	/* Decode count above maxsize. */
	put_word(buf, 5);
	target = NULL;
	count = 0;
	mem_create(&x, buf, 4, XDR_DECODE);
	CHECK(!p_xdr_array(&x, &target, &count, 3, sizeof(int),
			   (xdrproc_t)p_xdr_int));
	CHECK(target == NULL);
	CHECK(count == 0);

	/* Decode count zero with a NULL target: nothing to allocate. */
	put_word(buf, 0);
	target = NULL;
	mem_create(&x, buf, 4, XDR_DECODE);
	CHECK(p_xdr_array(&x, &target, &count, 3, sizeof(int),
			  (xdrproc_t)p_xdr_int));
	CHECK(target == NULL);

	/* Encode with a NULL target and a nonzero count is refused. */
	target = NULL;
	count = 2;
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(!p_xdr_array(&x, &target, &count, 3, sizeof(int),
			   (xdrproc_t)p_xdr_int));

	/* Encode with a NULL target and count zero is fine. */
	target = NULL;
	count = 0;
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(p_xdr_array(&x, &target, &count, 3, sizeof(int),
			  (xdrproc_t)p_xdr_int));

	/* Decode: element proc fails on the second element. */
	put_word(buf, 3);
	put_word(buf + 4, 1);
	put_word(buf + 8, 2);
	put_word(buf + 12, 3);
	target = NULL;
	count = 0;
	elem_calls = 0;
	mem_create(&x, buf, 16, XDR_DECODE);
	CHECK(!p_xdr_array(&x, &target, &count, 3, sizeof(int), fail_second));
	CHECK(elem_calls == 2);
	free(target);

	/* elsize overflow: c > UINT_MAX / elsize is rejected on decode. */
	put_word(buf, 3);
	target = NULL;
	count = 0;
	mem_create(&x, buf, 4, XDR_DECODE);
	CHECK(!p_xdr_array(&x, &target, &count, LASTUNSIGNED, 0x80000000u,
			   (xdrproc_t)p_xdr_int));
	CHECK(target == NULL);

	/* FREE with a live array releases it; FREE with a NULL one is a
	 * no-op.  Both also accept a count above maxsize. */
	target = (char *)malloc(sizeof data);
	memcpy(target, data, sizeof data);
	count = 3;
	mem_create(&x, buf, 0, XDR_FREE);
	CHECK(p_xdr_array(&x, &target, &count, 2, sizeof(int),
			  (xdrproc_t)p_xdr_int));
	CHECK(target == NULL);
	target = NULL;
	mem_create(&x, buf, 0, XDR_FREE);
	CHECK(p_xdr_array(&x, &target, &count, 2, sizeof(int),
			  (xdrproc_t)p_xdr_int));

	/* xdr_vector: an element proc failing halfway aborts the loop. */
	elem_calls = 0;
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(!p_xdr_vector(&x, (char *)data, 3, sizeof(int), fail_second));
	CHECK(elem_calls == 2);
}

/* ------------------------------------------------------------------ */
/* xdr_reference / xdr_pointer                                        */
/* ------------------------------------------------------------------ */

static void test_reference_pointer(void)
{
	unsigned char buf[8];
	XDR x;
	int *rp;
	char *op;

	/* FREE with a NULL referent is a no-op. */
	rp = NULL;
	mem_create(&x, buf, 0, XDR_FREE);
	CHECK(p_xdr_reference(&x, (caddr_t *)&rp, sizeof(int),
			      (xdrproc_t)p_xdr_int));
	CHECK(rp == NULL);

	/* FREE with a live referent runs the proc and releases it. */
	rp = (int *)malloc(sizeof(int));
	mem_create(&x, buf, 0, XDR_FREE);
	CHECK(p_xdr_reference(&x, (caddr_t *)&rp, sizeof(int),
			      (xdrproc_t)p_xdr_int));
	CHECK(rp == NULL);

	/* Decode allocates the referent before the proc sees the data; a
	 * failed proc leaves the allocation to the caller. */
	rp = NULL;
	mem_create(&x, buf, 0, XDR_DECODE);
	CHECK(!p_xdr_reference(&x, (caddr_t *)&rp, sizeof(int),
			       (xdrproc_t)p_xdr_int));
	CHECK(rp != NULL);
	free(rp);

	/* xdr_pointer encode of a NULL pointer writes the FALSE flag. */
	op = NULL;
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(p_xdr_pointer(&x, &op, sizeof(int), (xdrproc_t)p_xdr_int));
	CHECK((size_t)(x.x_private - x.x_base) == 4);

	/* Decode of the FALSE flag clears the pointer. */
	put_word(buf, 0);
	op = (char *)1;
	mem_create(&x, buf, 4, XDR_DECODE);
	CHECK(p_xdr_pointer(&x, &op, sizeof(int), (xdrproc_t)p_xdr_int));
	CHECK(op == NULL);

	/* Decode of TRUE with no data for the referent fails. */
	put_word(buf, 1);
	op = NULL;
	mem_create(&x, buf, 4, XDR_DECODE);
	CHECK(!p_xdr_pointer(&x, &op, sizeof(int), (xdrproc_t)p_xdr_int));
	free(op);

	/* FREE of a live pointer releases it. */
	op = (char *)malloc(sizeof(int));
	mem_create(&x, buf, 0, XDR_FREE);
	CHECK(p_xdr_pointer(&x, &op, sizeof(int), (xdrproc_t)p_xdr_int));
	CHECK(op == NULL);
}

/* ------------------------------------------------------------------ */
/* xdr_union                                                          */
/* ------------------------------------------------------------------ */

static void test_union_edges(void)
{
	unsigned char buf[16];
	XDR x;
	enum_t disc;
	int val;
	struct xdr_discrim choices[] = {
		{ 1, (xdrproc_t)p_xdr_int },
		{ 2, (xdrproc_t)p_xdr_int },
		{ 0, NULL_xdrproc_t },
	};

	/* Unknown discriminant without a default is an error. */
	put_word(buf, 9);
	disc = 0;
	mem_create(&x, buf, 4, XDR_DECODE);
	CHECK(!p_xdr_union(&x, &disc, (char *)&val, choices, NULL_xdrproc_t));

	/* Unknown discriminant with a default calls the default proc. */
	put_word(buf, 9);
	put_word(buf + 4, 77);
	disc = 0;
	val = 0;
	mem_create(&x, buf, 8, XDR_DECODE);
	CHECK(p_xdr_union(&x, &disc, (char *)&val, choices,
			  (xdrproc_t)p_xdr_int));
	CHECK(disc == 9 && val == 77);

	/* Second choice arm. */
	put_word(buf, 2);
	put_word(buf + 4, 55);
	disc = 0;
	val = 0;
	mem_create(&x, buf, 8, XDR_DECODE);
	CHECK(p_xdr_union(&x, &disc, (char *)&val, choices, NULL_xdrproc_t));
	CHECK(val == 55);

	/* Discriminant cannot be read at all. */
	disc = 0;
	mem_create(&x, buf, 0, XDR_DECODE);
	CHECK(!p_xdr_union(&x, &disc, (char *)&val, choices, NULL_xdrproc_t));

	/* FREE dispatches to the matching arm. */
	disc = 1;
	mem_create(&x, buf, 0, XDR_FREE);
	CHECK(p_xdr_union(&x, &disc, (char *)&val, choices, NULL_xdrproc_t));
}

/* ------------------------------------------------------------------ */
/* xdr_long / xdr_u_long range checks                                 */
/* ------------------------------------------------------------------ */

static void test_long_range(void)
{
	unsigned char buf[8];
	XDR x;
	long l;
	u_long ul;

	/* A long that does not fit in the 32-bit wire type is refused. */
	l = (long)INT32_MAX + 1;
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(!p_xdr_long(&x, &l));
	l = INT32_MAX;
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(p_xdr_long(&x, &l));

	/* Same for unsigned long on a 64-bit host. */
	ul = (u_long)UINT32_MAX + 1;
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(!p_xdr_u_long(&x, &ul));
	ul = UINT32_MAX;
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);
	CHECK(p_xdr_u_long(&x, &ul));
}

/* ------------------------------------------------------------------ */
/* xdr_sizeof agreement with the encoder                              */
/* ------------------------------------------------------------------ */

static void test_sizeof(void)
{
	unsigned char buf[64];
	XDR x;
	int i = -5;
	short s = -2;
	long long ll = 0x1122334455667788LL;
	unsigned long long ull = 0x99aabbccddeeff00ULL;
	int64_t i64 = -1234567890123LL;
	uint64_t u64 = 1234567890123ULL;
	int32_t i32 = -77;
	uint32_t u32 = 77;
	double d = -2.5;
	float f = 0.5f;
	bool_t b = TRUE;
	enum_t e = 3;
	char *str = "hello";

#define SIZEOF_AGREES(proc, ptr) do {					\
	mem_create(&x, buf, sizeof buf, XDR_ENCODE);			\
	CHECK(p_##proc(&x, ptr));					\
	CHECK(p_xdr_sizeof((xdrproc_t)p_##proc, ptr) ==		\
	      (unsigned long)(x.x_private - x.x_base));			\
} while (0)

	SIZEOF_AGREES(xdr_int, &i);
	SIZEOF_AGREES(xdr_short, &s);
	SIZEOF_AGREES(xdr_hyper, &ll);
	SIZEOF_AGREES(xdr_u_hyper, &ull);
	SIZEOF_AGREES(xdr_int64_t, &i64);
	SIZEOF_AGREES(xdr_uint64_t, &u64);
	SIZEOF_AGREES(xdr_int32_t, &i32);
	SIZEOF_AGREES(xdr_uint32_t, &u32);
	SIZEOF_AGREES(xdr_double, &d);
	SIZEOF_AGREES(xdr_float, &f);
	SIZEOF_AGREES(xdr_bool, &b);
	SIZEOF_AGREES(xdr_enum, &e);
	SIZEOF_AGREES(xdr_wrapstring, &str);
#undef SIZEOF_AGREES

	/* A proc that fails makes xdr_sizeof report zero. */
	str = NULL;
	CHECK(p_xdr_sizeof((xdrproc_t)p_xdr_wrapstring, &str) == 0);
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

	test_free_scalars();
	test_decode_short();
	test_encode_nospace();
	test_string_edges();
	test_bytes_edges();
	test_array_edges();
	test_reference_pointer();
	test_union_edges();
	test_long_range();
	test_sizeof();

	if (failures != 0) {
		printf("%d FAILURE(S)\n", failures);
		return 1;
	}
	printf("all xdr_edges checks passed\n");
	return 0;
}
