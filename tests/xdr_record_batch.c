/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* Verify deferred record writes and skipping a partially consumed record. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* The glibc fixture exports the legacy ABI but has no <rpc/xdr.h>. */
enum xdr_op { XDR_ENCODE, XDR_DECODE };
typedef struct xdr XDR;
struct xdr {
	enum xdr_op x_op;
	const struct xdr_ops {
		int (*getlong)(XDR *, long *);
		int (*putlong)(XDR *, const long *);
		int (*getbytes)(XDR *, char *, unsigned int);
		int (*putbytes)(XDR *, const char *, unsigned int);
		unsigned int (*getpos)(XDR *);
		int (*setpos)(XDR *, unsigned int);
		int32_t *(*inline_buffer)(XDR *, unsigned int);
		void (*destroy)(XDR *);
	} *ops;
	char *public_data, *private_data, *base;
	unsigned int handy;
};

extern void xdrrec_create(XDR *, unsigned int, unsigned int, char *,
			  int (*)(char *, char *, int),
			  int (*)(char *, char *, int));
extern int xdrrec_endofrecord(XDR *, int);
extern int xdrrec_skiprecord(XDR *);
extern int xdr_int(XDR *, int *);
__asm__(".symver xdrrec_create,xdrrec_create@GLIBC_2.2.5");
__asm__(".symver xdrrec_endofrecord,xdrrec_endofrecord@GLIBC_2.2.5");
__asm__(".symver xdrrec_skiprecord,xdrrec_skiprecord@GLIBC_2.2.5");
__asm__(".symver xdr_int,xdr_int@GLIBC_2.2.5");

struct transport {
	unsigned char bytes[256];
	size_t len, cursor;
	unsigned int writes, reads;
};

static int failures;

#define CHECK(expr) do { \
	if (!(expr)) { \
		fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expr); \
		failures++; \
	} \
} while (0)

static int save_bytes(char *opaque, char *bytes, int len)
{
	struct transport *wire = (void *)opaque;

	if (len < 0 || (size_t)len > sizeof wire->bytes - wire->len)
		return -1;
	wire->writes++;
	memcpy(wire->bytes + wire->len, bytes, (size_t)len);
	wire->len += (size_t)len;
	return len;
}

static int load_bytes(char *opaque, char *bytes, int len)
{
	struct transport *wire = (void *)opaque;
	size_t chunk = wire->len - wire->cursor;

	if (len <= 0 || chunk == 0)
		return -1;
	if (chunk > (size_t)len)
		chunk = (size_t)len;
	if (chunk > 8)
		chunk = 8; /* first chunk contains the header and first value */
	wire->reads++;
	memcpy(bytes, wire->bytes + wire->cursor, chunk);
	wire->cursor += chunk;
	return (int)chunk;
}

static void decode(struct transport *wire, int expect_skip)
{
	XDR x = { .x_op = XDR_DECODE };
	int decoded = 0;

	xdrrec_create(&x, 128, 128, (char *)wire, load_bytes, save_bytes);
	CHECK(x.ops != NULL);
	if (x.ops == NULL)
		return;
	CHECK(xdrrec_skiprecord(&x));
	CHECK(xdr_int(&x, &decoded) && decoded == 1);
	/* Skip two unread ints in the first record. They require a refill.
	 * With that refill unavailable the skip must report failure. */
	CHECK(!!xdrrec_skiprecord(&x) == expect_skip);
	if (expect_skip) {
		CHECK(wire->reads > 1);
		CHECK(xdr_int(&x, &decoded) && decoded == 99);
	}
	x.ops->destroy(&x);
}

int main(void)
{
	const unsigned char expected[] = {
		0x80, 0, 0, 12, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3,
		0x80, 0, 0, 4, 0, 0, 0, 99
	};
	struct transport wire = { 0 };
	XDR x = { .x_op = XDR_ENCODE };
	int i, last = 99;

	alarm(4);
	xdrrec_create(&x, 128, 128, (char *)&wire, load_bytes, save_bytes);
	CHECK(x.ops != NULL);
	if (x.ops == NULL)
		return 1;
	for (i = 1; i <= 3; i++)
		CHECK(xdr_int(&x, &i));
	CHECK(xdrrec_endofrecord(&x, 0));
	CHECK(wire.writes == 0);
	CHECK(xdr_int(&x, &last));
	CHECK(xdrrec_endofrecord(&x, 1));
	CHECK(wire.writes == 1 && wire.len == sizeof expected);
	CHECK(memcmp(wire.bytes, expected, sizeof expected) == 0);
	x.ops->destroy(&x);

	decode(&wire, 1);
	wire.cursor = 0;
	wire.len = 8;
	decode(&wire, 0);
	return failures != 0;
}
