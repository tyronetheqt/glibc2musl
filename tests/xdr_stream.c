/*
 * glibc-linked tests for the record-oriented and stdio XDR streams in
 * src/lib/xdr_ext.c.
 *
 * The test is built against the glibc sysroot and executed through the musl
 * loader stub with the shim preloaded.  The XDR ABI types are reproduced
 * locally (the fixture has no RPC headers) and the entry points are resolved
 * from the shim with dlsym, like tests/xdr_ext.c.  Record streams are driven
 * through a memory-backed readit/writeit pair so fragment boundaries,
 * short reads, write failures and the EOF/skip paths are deterministic.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int failures;

#define CHECK(cond) do {						\
	if (!(cond)) {							\
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);	\
		failures++;						\
	}								\
} while (0)

/* glibc-compatible XDR types (same layout as src/lib/xdr_ext.c).      */
typedef int bool_t;
typedef char *caddr_t;
typedef unsigned int u_int;

#define TRUE 1
#define FALSE 0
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

extern void xdrstdio_create(XDR *, FILE *, enum xdr_op);
extern void xdrrec_create(XDR *, u_int, u_int, caddr_t,
			  int (*)(char *, char *, int),
			  int (*)(char *, char *, int));
extern bool_t xdrrec_endofrecord(XDR *, bool_t);
extern bool_t xdrrec_eof(XDR *);
extern bool_t xdrrec_skiprecord(XDR *);
extern bool_t xdr_int(XDR *, int *);
extern bool_t xdr_opaque(XDR *, caddr_t, u_int);
extern bool_t xdr_string(XDR *, char **, u_int);

#define DECL_PTR(name) static __typeof__(&name) p_##name
DECL_PTR(xdrstdio_create);
DECL_PTR(xdrrec_create);
DECL_PTR(xdrrec_endofrecord);
DECL_PTR(xdrrec_eof);
DECL_PTR(xdrrec_skiprecord);
DECL_PTR(xdr_int);
DECL_PTR(xdr_opaque);
DECL_PTR(xdr_string);

#define LOAD(shim, name) do {						\
	p_##name = (__typeof__(&name))dlsym(shim, #name);			\
	if (p_##name == NULL) {						\
		printf("FAIL: dlsym(%s): %s\n", #name, dlerror());	\
		failures++;						\
	}								\
} while (0)

/* Memory-backed transport for xdrrec_create.                          */

struct rec_buf {
	unsigned char data[16384];
	size_t len;
	size_t pos;
	int fail_read;
	int fail_write;
};

static int rec_write(char *handle, char *buf, int len)
{
	struct rec_buf *b = (struct rec_buf *)handle;

	if (b->fail_write)
		return -1;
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

	if (b->fail_read)
		return -1;
	if (avail == 0)
		return 0;
	if ((size_t)len > avail)
		len = (int)avail;
	memcpy(buf, b->data + b->pos, (size_t)len);
	b->pos += (size_t)len;
	return len;
}

static void rec_encode_stream(XDR *x, struct rec_buf *b, u_int sendsize)
{
	memset(x, 0, sizeof *x);
	memset(b, 0, sizeof *b);
	p_xdrrec_create(x, sendsize, 100, (caddr_t)b, rec_read, rec_write);
	x->x_op = XDR_ENCODE;
}

static void rec_decode_stream(XDR *x, struct rec_buf *b, u_int recvsize)
{
	memset(x, 0, sizeof *x);
	p_xdrrec_create(x, 100, recvsize, (caddr_t)b, rec_read, rec_write);
	x->x_op = XDR_DECODE;
}

/* A record larger than the send buffer spans fragments; a decode through a
 * small receive buffer reassembles them.  Then skiprecord drops a whole
 * record and eof reports the drained stream. */
static void test_record_roundtrip(void)
{
	struct rec_buf w;
	XDR xe, xd;
	char big[301];
	int a = 42, b = 7, c = 9, oa = 0, ob = 0, oc = 0;
	char *sv, *os = NULL;
	u_int i;

	for (i = 0; i < sizeof big - 1; i++)
		big[i] = (char)('a' + i % 26);
	big[sizeof big - 1] = '\0';
	sv = big;

	rec_encode_stream(&xe, &w, 100);
	CHECK(p_xdr_int(&xe, &a));
	CHECK(p_xdr_string(&xe, &sv, 400));
	CHECK(p_xdr_int(&xe, &b));
	CHECK(p_xdrrec_endofrecord(&xe, TRUE));
	CHECK(p_xdr_int(&xe, &c));
	CHECK(p_xdrrec_endofrecord(&xe, TRUE));
	/* 300 payload bytes cannot fit in one 100 byte send buffer. */
	CHECK(w.len > 100);

	w.pos = 0;
	rec_decode_stream(&xd, &w, 100);
	/* A fresh record stream starts at last_frag; skiprecord arms it. */
	CHECK(p_xdrrec_skiprecord(&xd));
	CHECK(p_xdr_int(&xd, &oa));
	CHECK(oa == 42);
	CHECK(p_xdr_string(&xd, &os, 400));
	CHECK(os != NULL && strcmp(os, big) == 0);
	free(os);
	CHECK(p_xdr_int(&xd, &ob));
	CHECK(ob == 7);
	/* Drop the rest of the first record, if any, then read the second. */
	CHECK(p_xdrrec_skiprecord(&xd));
	CHECK(p_xdr_int(&xd, &oc));
	CHECK(oc == 9);
	CHECK(p_xdrrec_eof(&xd));
}

/* Hand-built fragments: the first without LAST_FRAG, the second with it. */
static void put_be32(unsigned char **p, uint32_t v)
{
	(*p)[0] = (unsigned char)(v >> 24);
	(*p)[1] = (unsigned char)(v >> 16);
	(*p)[2] = (unsigned char)(v >> 8);
	(*p)[3] = (unsigned char)v;
	*p += 4;
}

static void test_record_fragments(void)
{
	struct rec_buf w;
	XDR xd;
	unsigned char *p;
	char got[16];
	int v = 0;

	memset(&w, 0, sizeof w);
	p = w.data;
	put_be32(&p, 8); /* fragment 1: 8 bytes, more follow */
	memcpy(p, "01234567", 8);
	p += 8;
	put_be32(&p, 4 | 0x80000000u); /* fragment 2: 4 bytes, last */
	memcpy(p, "89ab", 4);
	p += 4;
	w.len = (size_t)(p - w.data);

	memset(got, 0, sizeof got);
	rec_decode_stream(&xd, &w, 100);
	CHECK(p_xdrrec_skiprecord(&xd));
	CHECK(p_xdr_opaque(&xd, got, 12));
	CHECK(memcmp(got, "0123456789ab", 12) == 0);

	/* A last fragment that is shorter than the request fails cleanly. */
	w.pos = 0;
	rec_decode_stream(&xd, &w, 100);
	CHECK(p_xdrrec_skiprecord(&xd));
	CHECK(p_xdr_opaque(&xd, got, 12));
	CHECK(!p_xdr_opaque(&xd, got, 4));

	/* Zero-length fragment header is invalid. */
	memset(&w, 0, sizeof w);
	p = w.data;
	put_be32(&p, 0);
	w.len = 4;
	rec_decode_stream(&xd, &w, 100);
	CHECK(p_xdrrec_skiprecord(&xd));
	CHECK(!p_xdr_int(&xd, &v));

	/* Truncated fragment header: readit hits EOF mid-header. */
	memset(&w, 0, sizeof w);
	w.data[0] = 0;
	w.data[1] = 0;
	w.len = 2;
	rec_decode_stream(&xd, &w, 100);
	CHECK(p_xdrrec_skiprecord(&xd));
	CHECK(!p_xdr_int(&xd, &v));
}

/* x_inline on both directions, plus getpos/setpos and destroy. */
static void test_record_inline(void)
{
	struct rec_buf w;
	XDR xe, xd;
	int32_t *in;
	char payload[16];
	char big_payload[3000] = { 0 };
	int v = 0;

	rec_encode_stream(&xe, &w, 100);
	in = xe.x_ops->x_inline(&xe, 8);
	CHECK(in != NULL);
	CHECK(xe.x_ops->x_getpostn(&xe) == 4 + 8);
	CHECK(xe.x_ops->x_inline(&xe, 4096) == NULL);
	CHECK(xe.x_ops->x_putbytes(&xe, "x", 1));
	CHECK(xe.x_ops->x_inline(&xe, 4) == NULL);
	CHECK(xe.x_ops->x_getpostn(&xe) == 4 + 8 + 1);
	xe.x_ops->x_destroy(&xe);
	xe.x_ops->x_destroy(&xe); /* second destroy is a no-op */

	memcpy(payload, "0123456789abcdef", sizeof payload);
	rec_encode_stream(&xe, &w, 100);
	CHECK(p_xdr_opaque(&xe, payload, sizeof payload));
	CHECK(p_xdrrec_endofrecord(&xe, TRUE));

	w.pos = 0;
	rec_decode_stream(&xd, &w, 100);
	CHECK(p_xdrrec_skiprecord(&xd));
	CHECK(p_xdr_opaque(&xd, payload, 4));
	in = xd.x_ops->x_inline(&xd, 8);
	CHECK(in != NULL);
	CHECK(memcmp(in, "456789ab", 8) == 0);
	CHECK(xd.x_ops->x_inline(&xd, 4096) == NULL);
	CHECK(xd.x_ops->x_getpostn(&xd) == 4 + 4 + 8);
	CHECK(!xd.x_ops->x_setpostn(&xd, 0));
	xd.x_ops->x_destroy(&xd);

	/* XDR_FREE has neither a position nor inline storage. */
	memset(&xe, 0, sizeof xe);
	rec_encode_stream(&xe, &w, 100);
	xe.x_op = XDR_FREE;
	CHECK(xe.x_ops->x_getpostn(&xe) == (unsigned int)-1);
	CHECK(xe.x_ops->x_inline(&xe, 4) == NULL);
	xe.x_ops->x_destroy(&xe);

	/* Tiny buffer sizes are rounded up to the default 4000. */
	rec_encode_stream(&xe, &w, 1);
	CHECK(p_xdr_opaque(&xe, big_payload, sizeof big_payload));
	CHECK(p_xdrrec_endofrecord(&xe, TRUE));
	CHECK(w.len == 3004);
	(void)v;
}

/* Write and read failures propagate instead of being ignored. */
static void test_record_errors(void)
{
	struct rec_buf w;
	XDR xe, xd;
	int i, v = 0;

	rec_encode_stream(&xe, &w, 100);
	w.fail_write = 1;
	for (i = 0; i < 32; i++)
		if (!p_xdr_int(&xe, &i))
			break;
	CHECK(i < 32); /* the fragment flush failed */
	CHECK(!p_xdrrec_endofrecord(&xe, TRUE));
	xe.x_ops->x_destroy(&xe);

	memset(&w, 0, sizeof w);
	w.fail_read = 1;
	rec_decode_stream(&xd, &w, 100);
	/* Before skiprecord the stream is still "last fragment". */
	CHECK(!p_xdr_int(&xd, &v));
	CHECK(p_xdrrec_eof(&xd));
	CHECK(p_xdrrec_skiprecord(&xd));
	CHECK(!p_xdr_int(&xd, &v));
	CHECK(p_xdrrec_eof(&xd)); /* a read error reads as EOF */
	CHECK(!p_xdrrec_skiprecord(&xd));
	xd.x_ops->x_destroy(&xd);
}

/* FILE-backed streams: encode, reposition, decode, truncated read, and a
 * write to a read-only stream. */
static void test_stdio(void)
{
	FILE *f = tmpfile();
	XDR xe, xd;
	int in = -7, out = 0;
	char *sv = (char *)"stdio-stream";
	char *sd = NULL;
	char small[4];

	CHECK(f != NULL);
	if (f == NULL)
		return;
	memset(&xe, 0, sizeof xe);
	p_xdrstdio_create(&xe, f, XDR_ENCODE);
	CHECK(p_xdr_int(&xe, &in));
	CHECK(p_xdr_string(&xe, &sv, 64));
	CHECK(xe.x_ops->x_getpostn(&xe) > 0);
	CHECK(xe.x_ops->x_setpostn(&xe, 0));
	CHECK(xe.x_ops->x_inline(&xe, 4) == NULL);
	xe.x_ops->x_destroy(&xe); /* flushes */

	rewind(f);
	memset(&xd, 0, sizeof xd);
	p_xdrstdio_create(&xd, f, XDR_DECODE);
	CHECK(p_xdr_int(&xd, &out));
	CHECK(out == in);
	CHECK(p_xdr_string(&xd, &sd, 64));
	CHECK(sd != NULL && strcmp(sd, sv) == 0);
	free(sd);
	CHECK(!p_xdr_int(&xd, &out)); /* EOF */
	xd.x_ops->x_destroy(&xd);

	/* fseek fails on a pipe: setpos reports it. */
	{
		int fds[2];

		if (pipe(fds) == 0) {
			FILE *pw = fdopen(fds[1], "w");

			CHECK(pw != NULL);
			if (pw != NULL) {
				memset(&xe, 0, sizeof xe);
				p_xdrstdio_create(&xe, pw, XDR_ENCODE);
				CHECK(!xe.x_ops->x_setpostn(&xe, 0));
				xe.x_ops->x_destroy(&xe);
				fclose(pw);
			}
			close(fds[0]);
		}
	}

	/* fwrite fails on a read-only FILE. */
	memset(small, 0, sizeof small);
	f = fmemopen(small, sizeof small, "r");
	CHECK(f != NULL);
	if (f != NULL) {
		memset(&xe, 0, sizeof xe);
		p_xdrstdio_create(&xe, f, XDR_ENCODE);
		CHECK(!p_xdr_opaque(&xe, (caddr_t)"abcdefgh", 8));
		xe.x_ops->x_destroy(&xe);
		fclose(f);
	}
}

int main(void)
{
	const char *libdir = getenv("G2M_LIBDIR");
	char path[1024];
	void *shim;

	if (libdir != NULL)
		snprintf(path, sizeof path, "%s/libglibc2musl.so.1", libdir);
	else
		snprintf(path, sizeof path, "libglibc2musl.so.1");
	shim = dlopen(path, RTLD_NOW | RTLD_LOCAL);
	if (shim == NULL) {
		printf("FAIL: dlopen(%s): %s\n", path, dlerror());
		return 1;
	}
	LOAD(shim, xdrstdio_create);
	LOAD(shim, xdrrec_create);
	LOAD(shim, xdrrec_endofrecord);
	LOAD(shim, xdrrec_eof);
	LOAD(shim, xdrrec_skiprecord);
	LOAD(shim, xdr_int);
	LOAD(shim, xdr_opaque);
	LOAD(shim, xdr_string);
	if (failures != 0)
		return 1;

	test_record_roundtrip();
	test_record_fragments();
	test_record_inline();
	test_record_errors();
	test_stdio();

	if (failures != 0) {
		printf("%d FAILURE(S)\n", failures);
		return 1;
	}
	printf("all xdr_stream checks passed\n");
	return 0;
}
