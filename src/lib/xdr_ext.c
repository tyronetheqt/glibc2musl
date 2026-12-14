/*
 * XDR (external data representation) primitives for the glibc2musl shim.
 *
 * musl ships no Sun RPC/XDR, so this file provides a self-contained XDR
 * implementation (stream handles plus the generic type routines) with the
 * same ABI and wire format as glibc's SunRPC.  rpc_compat.c already exports
 * xdr_void and xdr_pmaplist; they are intentionally not defined here.
 *
 * Derived from the Sun RPC/XDR implementation in the GNU C Library
 * (sunrpc/), which descends from Sun Microsystems' ONC RPC:
 *
 *   Copyright (c) 2010, Oracle America, Inc.
 *     Original Sun RPC code, distributed under the 3-clause BSD license.
 *
 *   Copyright (C) 1998-2025 Free Software Foundation, Inc.
 *     glibc-specific additions, distributed under the GNU Lesser General
 *     Public License, version 2.1 or later.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later AND BSD-3-Clause
 *
 * Modification note for glibc2musl: this is a modified, self-contained
 * reimplementation.  glibc's internal plumbing (mem_alloc, __fxprintf,
 * shlib-compat, libio, __lseek) has been replaced with plain ISO C library
 * calls, the RPC/XDR structures are reproduced locally because musl has no
 * RPC headers, and the record stream uses only the caller supplied
 * read/write callbacks.  The wire format and public ABI are unchanged.
 */
#include "g2m.h"

#include <arpa/inet.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int bool_t;
typedef int enum_t;
typedef char *caddr_t;
typedef unsigned char u_char;
typedef unsigned short u_short;
typedef unsigned int u_int;
typedef unsigned long u_long;
typedef long long quad_t;
typedef unsigned long long u_quad_t;

#ifndef TRUE
#define TRUE 1
#endif
#ifndef FALSE
#define FALSE 0
#endif

#define LASTUNSIGNED ((u_int)0 - 1)
#define BYTES_PER_XDR_UNIT 4
#define RNDUP(x) (((x) + BYTES_PER_XDR_UNIT - 1) & ~(BYTES_PER_XDR_UNIT - 1))

enum xdr_op {
	XDR_ENCODE = 0,
	XDR_DECODE = 1,
	XDR_FREE = 2
};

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
#define XDR_GETINT32(xdrs, ip) \
	((*(xdrs)->x_ops->x_getint32)((xdrs), (ip)))
#define XDR_PUTINT32(xdrs, ip) \
	((*(xdrs)->x_ops->x_putint32)((xdrs), (ip)))

#if G2M_WORDSIZE == 64
_Static_assert(sizeof(XDR) == 48, "glibc x86-64 XDR layout");
_Static_assert(offsetof(XDR, x_ops) == 8, "glibc x86-64 XDR layout");
_Static_assert(offsetof(XDR, x_handy) == 40, "glibc x86-64 XDR layout");
_Static_assert(sizeof(struct xdr_ops) == 80, "glibc x86-64 xdr_ops layout");
#else
/* i386 (sunrpc/rpc/xdr.h): x_op 0, x_ops 4, x_public 8, x_private 12,
 * x_base 16, x_handy 20 -> 24 bytes; ten 4-byte function pointers -> 40. */
_Static_assert(sizeof(XDR) == 24, "glibc i386 XDR layout");
_Static_assert(offsetof(XDR, x_ops) == 4, "glibc i386 XDR layout");
_Static_assert(offsetof(XDR, x_handy) == 20, "glibc i386 XDR layout");
_Static_assert(sizeof(struct xdr_ops) == 40, "glibc i386 xdr_ops layout");
#endif

static bool_t g2m_mem_getint32(XDR *xdrs, int32_t *ip)
{
	uint32_t v;

	if (xdrs->x_handy < BYTES_PER_XDR_UNIT)
		return FALSE;
	memcpy(&v, xdrs->x_private, BYTES_PER_XDR_UNIT);
	xdrs->x_handy -= BYTES_PER_XDR_UNIT;
	*ip = (int32_t)ntohl(v);
	xdrs->x_private += BYTES_PER_XDR_UNIT;
	return TRUE;
}

static bool_t g2m_mem_putint32(XDR *xdrs, const int32_t *ip)
{
	uint32_t v = htonl((uint32_t)*ip);

	if (xdrs->x_handy < BYTES_PER_XDR_UNIT)
		return FALSE;
	memcpy(xdrs->x_private, &v, BYTES_PER_XDR_UNIT);
	xdrs->x_handy -= BYTES_PER_XDR_UNIT;
	xdrs->x_private += BYTES_PER_XDR_UNIT;
	return TRUE;
}

static bool_t g2m_mem_getlong(XDR *xdrs, long *lp)
{
	int32_t v;

	if (!g2m_mem_getint32(xdrs, &v))
		return FALSE;
	*lp = (long)v; /* a wire long is a sign-extended 32-bit value */
	return TRUE;
}

static bool_t g2m_mem_putlong(XDR *xdrs, const long *lp)
{
	int32_t v = (int32_t)*lp;

	return g2m_mem_putint32(xdrs, &v);
}

static bool_t g2m_mem_getbytes(XDR *xdrs, char *addr, unsigned int len)
{
	if (xdrs->x_handy < len)
		return FALSE;
	memcpy(addr, xdrs->x_private, len);
	xdrs->x_private += len;
	xdrs->x_handy -= len;
	return TRUE;
}

static bool_t g2m_mem_putbytes(XDR *xdrs, const char *addr, unsigned int len)
{
	if (xdrs->x_handy < len)
		return FALSE;
	memcpy(xdrs->x_private, addr, len);
	xdrs->x_private += len;
	xdrs->x_handy -= len;
	return TRUE;
}

static unsigned int g2m_mem_getpos(const XDR *xdrs)
{
	return (unsigned int)(xdrs->x_private - xdrs->x_base);
}

static bool_t g2m_mem_setpos(XDR *xdrs, unsigned int pos)
{
	size_t used = (size_t)(xdrs->x_private - xdrs->x_base);
	size_t total = used + xdrs->x_handy;

	if (pos > total)
		return FALSE;
	xdrs->x_private = xdrs->x_base + pos;
	xdrs->x_handy = (unsigned int)(total - pos);
	return TRUE;
}

static int32_t *g2m_mem_inline(XDR *xdrs, unsigned int len)
{
	int32_t *buf = NULL;

	if (xdrs->x_handy >= len &&
	    (uintptr_t)xdrs->x_private % _Alignof(int32_t) == 0) {
		xdrs->x_handy -= len;
		buf = (int32_t *)xdrs->x_private;
		xdrs->x_private += len;
	}
	return buf;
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
	g2m_mem_getpos,
	g2m_mem_setpos,
	g2m_mem_inline,
	g2m_mem_destroy,
	g2m_mem_getint32,
	g2m_mem_putint32,
};

G2M_EXPORT void xdrmem_create(XDR *xdrs, const caddr_t addr,
			     u_int size, enum xdr_op op)
{
	xdrs->x_op = op;
	xdrs->x_ops = &g2m_mem_ops;
	xdrs->x_public = NULL;
	xdrs->x_private = xdrs->x_base = addr;
	xdrs->x_handy = size;
}

static bool_t g2m_stdio_getint32(XDR *xdrs, int32_t *ip)
{
	uint32_t v;

	if (fread(&v, BYTES_PER_XDR_UNIT, 1, (FILE *)xdrs->x_private) != 1)
		return FALSE;
	*ip = (int32_t)ntohl(v);
	return TRUE;
}

static bool_t g2m_stdio_putint32(XDR *xdrs, const int32_t *ip)
{
	uint32_t v = htonl((uint32_t)*ip);

	if (fwrite(&v, BYTES_PER_XDR_UNIT, 1, (FILE *)xdrs->x_private) != 1)
		return FALSE;
	return TRUE;
}

static bool_t g2m_stdio_getlong(XDR *xdrs, long *lp)
{
	int32_t v;

	if (!g2m_stdio_getint32(xdrs, &v))
		return FALSE;
	*lp = (long)v;
	return TRUE;
}

static bool_t g2m_stdio_putlong(XDR *xdrs, const long *lp)
{
	int32_t v = (int32_t)*lp;

	return g2m_stdio_putint32(xdrs, &v);
}

static bool_t g2m_stdio_getbytes(XDR *xdrs, char *addr, unsigned int len)
{
	if (len != 0 && fread(addr, len, 1, (FILE *)xdrs->x_private) != 1)
		return FALSE;
	return TRUE;
}

static bool_t g2m_stdio_putbytes(XDR *xdrs, const char *addr,
				unsigned int len)
{
	if (len != 0 && fwrite(addr, len, 1, (FILE *)xdrs->x_private) != 1)
		return FALSE;
	return TRUE;
}

static unsigned int g2m_stdio_getpos(const XDR *xdrs)
{
	return (unsigned int)ftell((FILE *)xdrs->x_private);
}

static bool_t g2m_stdio_setpos(XDR *xdrs, unsigned int pos)
{
	return fseek((FILE *)xdrs->x_private, (long)pos, SEEK_SET) < 0
		       ? FALSE
		       : TRUE;
}

static int32_t *g2m_stdio_inline(XDR *xdrs, unsigned int len)
{
	(void)xdrs;
	(void)len;
	return NULL;
}

static void g2m_stdio_destroy(XDR *xdrs)
{
	(void)fflush((FILE *)xdrs->x_private);
}

static struct xdr_ops g2m_stdio_ops = {
	g2m_stdio_getlong,
	g2m_stdio_putlong,
	g2m_stdio_getbytes,
	g2m_stdio_putbytes,
	g2m_stdio_getpos,
	g2m_stdio_setpos,
	g2m_stdio_inline,
	g2m_stdio_destroy,
	g2m_stdio_getint32,
	g2m_stdio_putint32,
};

G2M_EXPORT void xdrstdio_create(XDR *xdrs, FILE *file, enum xdr_op op)
{
	xdrs->x_op = op;
	xdrs->x_ops = &g2m_stdio_ops;
	xdrs->x_public = NULL;
	xdrs->x_private = (char *)file;
	xdrs->x_base = NULL;
	xdrs->x_handy = 0;
}

#define LAST_FRAG (1UL << 31)

typedef struct rec_strm {
	caddr_t tcp_handle;
	caddr_t the_buffer;
	int (*writeit)(char *, char *, int);
	caddr_t out_base;
	caddr_t out_finger;
	caddr_t out_boundry;
	caddr_t frag_header;
	bool_t frag_sent;
	int (*readit)(char *, char *, int);
	u_long in_size;
	caddr_t in_base;
	caddr_t in_finger;
	caddr_t in_boundry;
	long fbtbc;
	bool_t last_frag;
	u_int sendsize;
	u_int recvsize;
} RECSTREAM;

static bool_t g2m_rec_fill_input_buf(RECSTREAM *rstrm);
static bool_t g2m_rec_getbytes(XDR *xdrs, char *addr, unsigned int len);

static u_int g2m_rec_fix_buf_size(u_int s)
{
	if (s < 100)
		s = 4000;
	/*
	 * Keep RNDUP below from wrapping around for huge caller sizes, and
	 * cap at INT_MAX - 3: the sizes are stored in u_int, but every
	 * length handed to the caller's read/write callback is an int, and
	 * sendsize + recvsize + BYTES_PER_XDR_UNIT must not wrap size_t on
	 * 32-bit targets.
	 */
	if (s > INT_MAX - (BYTES_PER_XDR_UNIT - 1))
		s = INT_MAX - (BYTES_PER_XDR_UNIT - 1);
	return RNDUP(s);
}

/* Test hook (tests/xdr_ext.c): the record-stream buffer size clamp. */
G2M_EXPORT u_int g2m_test_rec_fix_buf_size(u_int s)
{
	return g2m_rec_fix_buf_size(s);
}

static bool_t g2m_rec_skip_input_bytes(RECSTREAM *rstrm, long cnt)
{
	int current;

	while (cnt > 0) {
		current = (int)(rstrm->in_boundry - rstrm->in_finger);
		if (current == 0) {
			if (!g2m_rec_fill_input_buf(rstrm))
				return FALSE;
			continue;
		}
		current = (cnt < current) ? (int)cnt : current;
		rstrm->in_finger += current;
		cnt -= current;
	}
	return TRUE;
}

static bool_t g2m_rec_flush_out(RECSTREAM *rstrm, bool_t eor)
{
	u_long eormask = (eor == TRUE) ? LAST_FRAG : 0;
	u_long len = (u_long)(rstrm->out_finger
			     - rstrm->frag_header
			     - BYTES_PER_XDR_UNIT);
	uint32_t header = htonl((uint32_t)(len | eormask));

	memcpy(rstrm->frag_header, &header, sizeof header);
	len = (u_long)(rstrm->out_finger - rstrm->out_base);
	if ((*(rstrm->writeit))(rstrm->tcp_handle, rstrm->out_base,
				(int)len) != (int)len)
		return FALSE;
	rstrm->frag_header = rstrm->out_base;
	rstrm->out_finger = rstrm->out_base + BYTES_PER_XDR_UNIT;
	return TRUE;
}

static bool_t g2m_rec_fill_input_buf(RECSTREAM *rstrm)
{
	caddr_t where = rstrm->in_base;
	size_t i = (size_t)rstrm->in_boundry % BYTES_PER_XDR_UNIT;
	int len, capacity;

	where += i;
	capacity = (int)(rstrm->in_size - i);
	len = (*(rstrm->readit))(rstrm->tcp_handle, where, capacity);
	if (len <= 0 || len > capacity)
		return FALSE;
	rstrm->in_finger = where;
	where += len;
	rstrm->in_boundry = where;
	return TRUE;
}

static bool_t g2m_rec_get_input_bytes(RECSTREAM *rstrm, caddr_t addr,
				     int len)
{
	int current;

	while (len > 0) {
		current = (int)(rstrm->in_boundry - rstrm->in_finger);
		if (current == 0) {
			if (!g2m_rec_fill_input_buf(rstrm))
				return FALSE;
			continue;
		}
		current = (len < current) ? len : current;
		memcpy(addr, rstrm->in_finger, (size_t)current);
		rstrm->in_finger += current;
		addr += current;
		len -= current;
	}
	return TRUE;
}

static bool_t g2m_rec_set_input_fragment(RECSTREAM *rstrm)
{
	uint32_t header;

	if (!g2m_rec_get_input_bytes(rstrm, (caddr_t)&header,
				    BYTES_PER_XDR_UNIT))
		return FALSE;
	header = ntohl(header);
	rstrm->last_frag = ((header & LAST_FRAG) == 0) ? FALSE : TRUE;
	if (header == 0)
		return FALSE;
	rstrm->fbtbc = (long)(header & ~LAST_FRAG);
	return TRUE;
}

static bool_t g2m_rec_getlong(XDR *xdrs, long *lp)
{
	RECSTREAM *rstrm = (RECSTREAM *)xdrs->x_private;
	int32_t mylong;

	if (rstrm->fbtbc >= BYTES_PER_XDR_UNIT
	    && rstrm->in_boundry - rstrm->in_finger >= BYTES_PER_XDR_UNIT) {
		uint32_t v;

		memcpy(&v, rstrm->in_finger, BYTES_PER_XDR_UNIT);
		*lp = (long)(int32_t)ntohl(v);
		rstrm->fbtbc -= BYTES_PER_XDR_UNIT;
		rstrm->in_finger += BYTES_PER_XDR_UNIT;
	} else {
		if (!g2m_rec_getbytes(xdrs, (caddr_t)&mylong,
				      BYTES_PER_XDR_UNIT))
			return FALSE;
		*lp = (long)(int32_t)ntohl((uint32_t)mylong);
	}
	return TRUE;
}

static bool_t g2m_rec_putlong(XDR *xdrs, const long *lp)
{
	RECSTREAM *rstrm = (RECSTREAM *)xdrs->x_private;
	uint32_t v = htonl((uint32_t)*lp);

	if (rstrm->out_boundry - rstrm->out_finger < BYTES_PER_XDR_UNIT) {
		rstrm->frag_sent = TRUE;
		if (!g2m_rec_flush_out(rstrm, FALSE))
			return FALSE;
	}
	memcpy(rstrm->out_finger, &v, BYTES_PER_XDR_UNIT);
	rstrm->out_finger += BYTES_PER_XDR_UNIT;
	return TRUE;
}

static bool_t g2m_rec_getbytes(XDR *xdrs, char *addr, unsigned int len)
{
	RECSTREAM *rstrm = (RECSTREAM *)xdrs->x_private;
	unsigned int current;

	while (len > 0) {
		current = (unsigned int)rstrm->fbtbc;
		if (current == 0) {
			if (rstrm->last_frag)
				return FALSE;
			if (!g2m_rec_set_input_fragment(rstrm))
				return FALSE;
			continue;
		}
		current = (len < current) ? len : current;
		if (!g2m_rec_get_input_bytes(rstrm, addr, (int)current))
			return FALSE;
		addr += current;
		rstrm->fbtbc -= current;
		len -= current;
	}
	return TRUE;
}

static bool_t g2m_rec_putbytes(XDR *xdrs, const char *addr,
			      unsigned int len)
{
	RECSTREAM *rstrm = (RECSTREAM *)xdrs->x_private;
	unsigned int current;

	while (len > 0) {
		current = (unsigned int)(rstrm->out_boundry
					 - rstrm->out_finger);
		current = (len < current) ? len : current;
		memcpy(rstrm->out_finger, addr, current);
		rstrm->out_finger += current;
		addr += current;
		len -= current;
		if (rstrm->out_finger == rstrm->out_boundry && len > 0) {
			rstrm->frag_sent = TRUE;
			if (!g2m_rec_flush_out(rstrm, FALSE))
				return FALSE;
		}
	}
	return TRUE;
}

static unsigned int g2m_rec_getpos(const XDR *xdrs)
{
	RECSTREAM *rstrm = (RECSTREAM *)xdrs->x_private;

	switch (xdrs->x_op) {
	case XDR_ENCODE:
		return (unsigned int)(rstrm->out_finger - rstrm->out_base);
	case XDR_DECODE:
		return (unsigned int)(rstrm->in_finger - rstrm->in_base);
	default:
		return (unsigned int)-1;
	}
}

static bool_t g2m_rec_setpos(XDR *xdrs, unsigned int pos)
{
	(void)xdrs;
	(void)pos;
	return FALSE;
}

static int32_t *g2m_rec_inline(XDR *xdrs, unsigned int len)
{
	RECSTREAM *rstrm = (RECSTREAM *)xdrs->x_private;
	int32_t *buf = NULL;

	switch (xdrs->x_op) {
	case XDR_ENCODE:
		if (len <= (size_t)(rstrm->out_boundry - rstrm->out_finger)
		    && (uintptr_t)rstrm->out_finger % _Alignof(int32_t) == 0) {
			buf = (int32_t *)rstrm->out_finger;
			rstrm->out_finger += len;
		}
		break;
	case XDR_DECODE:
		if (len <= (unsigned int)rstrm->fbtbc
		    && len <= (size_t)(rstrm->in_boundry - rstrm->in_finger)
		    && (uintptr_t)rstrm->in_finger % _Alignof(int32_t) == 0) {
			buf = (int32_t *)rstrm->in_finger;
			rstrm->fbtbc -= len;
			rstrm->in_finger += len;
		}
		break;
	default:
		break;
	}
	return buf;
}

static void g2m_rec_destroy(XDR *xdrs)
{
	RECSTREAM *rstrm = (RECSTREAM *)xdrs->x_private;

	if (rstrm == NULL)
		return;
	free(rstrm->the_buffer);
	free(rstrm);
	xdrs->x_private = NULL;
}

static bool_t g2m_rec_getint32(XDR *xdrs, int32_t *ip)
{
	long l;

	if (!g2m_rec_getlong(xdrs, &l))
		return FALSE;
	*ip = (int32_t)l;
	return TRUE;
}

static bool_t g2m_rec_putint32(XDR *xdrs, const int32_t *ip)
{
	long l = (long)*ip;

	return g2m_rec_putlong(xdrs, &l);
}

static struct xdr_ops g2m_rec_ops = {
	g2m_rec_getlong,
	g2m_rec_putlong,
	g2m_rec_getbytes,
	g2m_rec_putbytes,
	g2m_rec_getpos,
	g2m_rec_setpos,
	g2m_rec_inline,
	g2m_rec_destroy,
	g2m_rec_getint32,
	g2m_rec_putint32,
};

G2M_EXPORT void xdrrec_create(XDR *xdrs, u_int sendsize, u_int recvsize,
			     caddr_t tcp_handle,
			     int (*readit)(char *, char *, int),
			     int (*writeit)(char *, char *, int))
{
	RECSTREAM *rstrm;
	caddr_t tmp;
	char *buf;

	sendsize = g2m_rec_fix_buf_size(sendsize);
	recvsize = g2m_rec_fix_buf_size(recvsize);
	rstrm = calloc(1, sizeof(RECSTREAM));
	buf = malloc((size_t)sendsize + recvsize + BYTES_PER_XDR_UNIT);
	if (rstrm == NULL || buf == NULL) {
		free(rstrm);
		free(buf);
		return;
	}
	rstrm->sendsize = sendsize;
	rstrm->recvsize = recvsize;
	rstrm->the_buffer = buf;
	tmp = rstrm->the_buffer;
	if ((size_t)tmp % BYTES_PER_XDR_UNIT)
		tmp += BYTES_PER_XDR_UNIT - (size_t)tmp % BYTES_PER_XDR_UNIT;
	rstrm->out_base = tmp;
	rstrm->in_base = tmp + sendsize;

	xdrs->x_ops = &g2m_rec_ops;
	xdrs->x_public = NULL;
	xdrs->x_private = (char *)rstrm;
	xdrs->x_base = NULL;
	xdrs->x_handy = 0;
	rstrm->tcp_handle = tcp_handle;
	rstrm->readit = readit;
	rstrm->writeit = writeit;
	rstrm->out_finger = rstrm->out_boundry = rstrm->out_base;
	rstrm->frag_header = rstrm->out_base;
	rstrm->out_finger += BYTES_PER_XDR_UNIT;
	rstrm->out_boundry += sendsize;
	rstrm->frag_sent = FALSE;
	rstrm->in_size = recvsize;
	rstrm->in_boundry = rstrm->in_base;
	rstrm->in_finger = (rstrm->in_boundry += recvsize);
	rstrm->fbtbc = 0;
	rstrm->last_frag = TRUE;
}

G2M_EXPORT bool_t xdrrec_skiprecord(XDR *xdrs)
{
	RECSTREAM *rstrm = (RECSTREAM *)xdrs->x_private;

	while (rstrm->fbtbc > 0 || !rstrm->last_frag) {
		if (!g2m_rec_skip_input_bytes(rstrm, rstrm->fbtbc))
			return FALSE;
		rstrm->fbtbc = 0;
		if (!rstrm->last_frag
		    && !g2m_rec_set_input_fragment(rstrm))
			return FALSE;
	}
	rstrm->last_frag = FALSE;
	return TRUE;
}

G2M_EXPORT bool_t xdrrec_eof(XDR *xdrs)
{
	RECSTREAM *rstrm = (RECSTREAM *)xdrs->x_private;

	while (rstrm->fbtbc > 0 || !rstrm->last_frag) {
		if (!g2m_rec_skip_input_bytes(rstrm, rstrm->fbtbc))
			return TRUE;
		rstrm->fbtbc = 0;
		if (!rstrm->last_frag
		    && !g2m_rec_set_input_fragment(rstrm))
			return TRUE;
	}
	return rstrm->in_finger == rstrm->in_boundry;
}

G2M_EXPORT bool_t xdrrec_endofrecord(XDR *xdrs, bool_t sendnow)
{
	RECSTREAM *rstrm = (RECSTREAM *)xdrs->x_private;
	u_long len;
	uint32_t header;

	if (sendnow || rstrm->frag_sent
	    || rstrm->out_boundry - rstrm->out_finger <= BYTES_PER_XDR_UNIT) {
		rstrm->frag_sent = FALSE;
		return g2m_rec_flush_out(rstrm, TRUE);
	}
	len = (u_long)(rstrm->out_finger - rstrm->frag_header
		       - BYTES_PER_XDR_UNIT);
	header = htonl((uint32_t)(len | LAST_FRAG));
	memcpy(rstrm->frag_header, &header, sizeof header);
	rstrm->frag_header = rstrm->out_finger;
	rstrm->out_finger += BYTES_PER_XDR_UNIT;
	return TRUE;
}

#define XDR_FALSE ((long)0)
#define XDR_TRUE ((long)1)

static const char g2m_xdr_zero[BYTES_PER_XDR_UNIT] = { 0, 0, 0, 0 };

G2M_EXPORT bool_t xdr_int(XDR *xdrs, int *ip)
{
	long l;

	switch (xdrs->x_op) {
	case XDR_ENCODE:
		l = (long)*ip;
		return XDR_PUTLONG(xdrs, &l);
	case XDR_DECODE:
		if (!XDR_GETLONG(xdrs, &l))
			return FALSE;
		*ip = (int)l;
		__attribute__((fallthrough));
	case XDR_FREE:
		return TRUE;
	}
	return FALSE;
}

G2M_EXPORT bool_t xdr_u_int(XDR *xdrs, u_int *up)
{
	long l;

	switch (xdrs->x_op) {
	case XDR_ENCODE:
		l = (long)(u_long)*up;
		return XDR_PUTLONG(xdrs, &l);
	case XDR_DECODE:
		if (!XDR_GETLONG(xdrs, &l))
			return FALSE;
		*up = (u_int)(u_long)l;
		__attribute__((fallthrough));
	case XDR_FREE:
		return TRUE;
	}
	return FALSE;
}

G2M_EXPORT bool_t xdr_long(XDR *xdrs, long *lp)
{
	if (xdrs->x_op == XDR_ENCODE
	    && (sizeof(int32_t) == sizeof(long) || (int32_t)*lp == *lp))
		return XDR_PUTLONG(xdrs, lp);
	if (xdrs->x_op == XDR_DECODE)
		return XDR_GETLONG(xdrs, lp);
	if (xdrs->x_op == XDR_FREE)
		return TRUE;
	return FALSE;
}

G2M_EXPORT bool_t xdr_u_long(XDR *xdrs, u_long *ulp)
{
	switch (xdrs->x_op) {
	case XDR_DECODE: {
		long tmp;

		if (XDR_GETLONG(xdrs, &tmp) == FALSE)
			return FALSE;
		*ulp = (uint32_t)tmp;
		return TRUE;
	}
	case XDR_ENCODE: {
		long tmp;

		if (sizeof(uint32_t) != sizeof(u_long)
		    && (uint32_t)*ulp != *ulp)
			return FALSE;
		tmp = (long)*ulp;
		return XDR_PUTLONG(xdrs, &tmp);
	}
	case XDR_FREE:
		return TRUE;
	}
	return FALSE;
}

G2M_EXPORT bool_t xdr_hyper(XDR *xdrs, quad_t *llp)
{
	long t1, t2;
	uint64_t v;

	if (xdrs->x_op == XDR_ENCODE) {
		v = (uint64_t)(u_quad_t)*llp;
		t1 = (long)(uint32_t)(v >> 32);
		t2 = (long)(uint32_t)v;
		return XDR_PUTLONG(xdrs, &t1) && XDR_PUTLONG(xdrs, &t2);
	}
	if (xdrs->x_op == XDR_DECODE) {
		if (!XDR_GETLONG(xdrs, &t1) || !XDR_GETLONG(xdrs, &t2))
			return FALSE;
		v = ((uint64_t)(uint32_t)t1 << 32) | (uint32_t)t2;
		*llp = (quad_t)v;
		return TRUE;
	}
	if (xdrs->x_op == XDR_FREE)
		return TRUE;
	return FALSE;
}

G2M_EXPORT bool_t xdr_u_hyper(XDR *xdrs, u_quad_t *ullp)
{
	long t1, t2;
	uint64_t v;

	if (xdrs->x_op == XDR_ENCODE) {
		v = (uint64_t)*ullp;
		t1 = (long)(uint32_t)(v >> 32);
		t2 = (long)(uint32_t)v;
		return XDR_PUTLONG(xdrs, &t1) && XDR_PUTLONG(xdrs, &t2);
	}
	if (xdrs->x_op == XDR_DECODE) {
		if (!XDR_GETLONG(xdrs, &t1) || !XDR_GETLONG(xdrs, &t2))
			return FALSE;
		v = ((uint64_t)(uint32_t)t1 << 32) | (uint32_t)t2;
		*ullp = (u_quad_t)v;
		return TRUE;
	}
	if (xdrs->x_op == XDR_FREE)
		return TRUE;
	return FALSE;
}

G2M_EXPORT bool_t xdr_longlong_t(XDR *xdrs, quad_t *llp)
{
	return xdr_hyper(xdrs, llp);
}

G2M_EXPORT bool_t xdr_u_longlong_t(XDR *xdrs, u_quad_t *ullp)
{
	return xdr_u_hyper(xdrs, ullp);
}

G2M_EXPORT bool_t xdr_short(XDR *xdrs, short *sp)
{
	long l;

	switch (xdrs->x_op) {
	case XDR_ENCODE:
		l = (long)*sp;
		return XDR_PUTLONG(xdrs, &l);
	case XDR_DECODE:
		if (!XDR_GETLONG(xdrs, &l))
			return FALSE;
		*sp = (short)l;
		return TRUE;
	case XDR_FREE:
		return TRUE;
	}
	return FALSE;
}

G2M_EXPORT bool_t xdr_u_short(XDR *xdrs, u_short *usp)
{
	long l;

	switch (xdrs->x_op) {
	case XDR_ENCODE:
		l = (long)(u_long)*usp;
		return XDR_PUTLONG(xdrs, &l);
	case XDR_DECODE:
		if (!XDR_GETLONG(xdrs, &l))
			return FALSE;
		*usp = (u_short)(u_long)l;
		return TRUE;
	case XDR_FREE:
		return TRUE;
	}
	return FALSE;
}

G2M_EXPORT bool_t xdr_char(XDR *xdrs, char *cp)
{
	int i = (int)*cp;

	if (!xdr_int(xdrs, &i))
		return FALSE;
	*cp = (char)i;
	return TRUE;
}

G2M_EXPORT bool_t xdr_u_char(XDR *xdrs, u_char *cp)
{
	u_int u = (u_int)*cp;

	if (!xdr_u_int(xdrs, &u))
		return FALSE;
	*cp = (u_char)u;
	return TRUE;
}

G2M_EXPORT bool_t xdr_bool(XDR *xdrs, bool_t *bp)
{
	long lb;

	switch (xdrs->x_op) {
	case XDR_ENCODE:
		lb = *bp ? XDR_TRUE : XDR_FALSE;
		return XDR_PUTLONG(xdrs, &lb);
	case XDR_DECODE:
		if (!XDR_GETLONG(xdrs, &lb))
			return FALSE;
		*bp = (lb == XDR_FALSE) ? FALSE : TRUE;
		return TRUE;
	case XDR_FREE:
		return TRUE;
	}
	return FALSE;
}

G2M_EXPORT bool_t xdr_enum(XDR *xdrs, enum_t *ep)
{
	long l;

	switch (xdrs->x_op) {
	case XDR_ENCODE:
		l = (long)*ep;
		return XDR_PUTLONG(xdrs, &l);
	case XDR_DECODE:
		if (!XDR_GETLONG(xdrs, &l))
			return FALSE;
		*ep = (enum_t)l;
		__attribute__((fallthrough));
	case XDR_FREE:
		return TRUE;
	}
	return FALSE;
}

G2M_EXPORT bool_t xdr_opaque(XDR *xdrs, caddr_t cp, u_int cnt)
{
	u_int rndup;
	char crud[BYTES_PER_XDR_UNIT];

	if (cnt == 0)
		return TRUE;
	rndup = cnt % BYTES_PER_XDR_UNIT;
	if (rndup > 0)
		rndup = BYTES_PER_XDR_UNIT - rndup;

	switch (xdrs->x_op) {
	case XDR_DECODE:
		if (!XDR_GETBYTES(xdrs, cp, cnt))
			return FALSE;
		if (rndup == 0)
			return TRUE;
		return XDR_GETBYTES(xdrs, crud, rndup);
	case XDR_ENCODE:
		if (!XDR_PUTBYTES(xdrs, cp, cnt))
			return FALSE;
		if (rndup == 0)
			return TRUE;
		return XDR_PUTBYTES(xdrs, g2m_xdr_zero, rndup);
	case XDR_FREE:
		return TRUE;
	}
	return FALSE;
}

G2M_EXPORT bool_t xdr_bytes(XDR *xdrs, char **cpp, u_int *sizep,
			   u_int maxsize)
{
	char *sp = *cpp;
	u_int nodesize;

	if (!xdr_u_int(xdrs, sizep))
		return FALSE;
	nodesize = *sizep;
	if (nodesize > maxsize && xdrs->x_op != XDR_FREE)
		return FALSE;

	switch (xdrs->x_op) {
	case XDR_DECODE:
		if (nodesize == 0)
			return TRUE;
		if (sp == NULL)
			*cpp = sp = malloc(nodesize);
		if (sp == NULL)
			return FALSE;
		__attribute__((fallthrough));
	case XDR_ENCODE:
		return xdr_opaque(xdrs, sp, nodesize);
	case XDR_FREE:
		if (sp != NULL) {
			free(sp);
			*cpp = NULL;
		}
		return TRUE;
	}
	return FALSE;
}

G2M_EXPORT bool_t xdr_string(XDR *xdrs, char **cpp, u_int maxsize)
{
	char *sp = *cpp;
	u_int size = 0;
	u_int nodesize;

	switch (xdrs->x_op) {
	case XDR_FREE:
		if (sp == NULL)
			return TRUE;
		__attribute__((fallthrough));
	case XDR_ENCODE:
		if (sp == NULL)
			return FALSE;
		size = (u_int)strlen(sp);
		break;
	case XDR_DECODE:
		break;
	}
	if (!xdr_u_int(xdrs, &size))
		return FALSE;
	if (size > maxsize)
		return FALSE;
	nodesize = size + 1;
	if (nodesize == 0)
		return FALSE;

	switch (xdrs->x_op) {
	case XDR_DECODE:
		if (sp == NULL)
			*cpp = sp = malloc(nodesize);
		if (sp == NULL)
			return FALSE;
		sp[size] = 0;
		__attribute__((fallthrough));
	case XDR_ENCODE:
		return xdr_opaque(xdrs, sp, size);
	case XDR_FREE:
		free(sp);
		*cpp = NULL;
		return TRUE;
	}
	return FALSE;
}

G2M_EXPORT bool_t xdr_wrapstring(XDR *xdrs, char **cpp)
{
	return xdr_string(xdrs, cpp, LASTUNSIGNED);
}

G2M_EXPORT bool_t xdr_array(XDR *xdrs, caddr_t *addrp, u_int *sizep,
			   u_int maxsize, u_int elsize, xdrproc_t elproc)
{
	u_int i;
	caddr_t target = *addrp;
	u_int c = xdrs->x_op == XDR_DECODE ? 0 : *sizep;
	bool_t stat = TRUE;

	if (!xdr_u_int(xdrs, &c))
		return FALSE;
	if ((c > maxsize || (elsize != 0 && c > UINT_MAX / elsize))
	    && xdrs->x_op != XDR_FREE)
		return FALSE;

	if (target == NULL) {
		switch (xdrs->x_op) {
		case XDR_DECODE:
			if (c == 0) {
				*sizep = 0;
				return TRUE;
			}
			*addrp = target = calloc(c, elsize);
			if (target == NULL)
				return FALSE;
			break;
		case XDR_FREE:
			return TRUE;
		default:
			break;
		}
	}
	/* Encoding needs storage for every element; passing a NULL target
	   to the element XDR routine would dereference it.  */
	if (target == NULL && c != 0 && xdrs->x_op == XDR_ENCODE)
		return FALSE;

	if (xdrs->x_op == XDR_DECODE)
		*sizep = c;
	for (i = 0; i < c && stat; i++) {
		stat = (*elproc)(xdrs, target, LASTUNSIGNED);
		target += elsize;
	}

	if (xdrs->x_op == XDR_FREE) {
		free(*addrp);
		*addrp = NULL;
	}
	return stat;
}

G2M_EXPORT bool_t xdr_vector(XDR *xdrs, char *basep, u_int nelem,
			    u_int elemsize, xdrproc_t xdr_elem)
{
	u_int i;
	char *elptr = basep;

	for (i = 0; i < nelem; i++) {
		if (!(*xdr_elem)(xdrs, elptr, LASTUNSIGNED))
			return FALSE;
		elptr += elemsize;
	}
	return TRUE;
}

G2M_EXPORT bool_t xdr_reference(XDR *xdrs, caddr_t *pp, u_int size,
			       xdrproc_t proc)
{
	caddr_t loc = *pp;
	bool_t stat;

	if (loc == NULL) {
		switch (xdrs->x_op) {
		case XDR_FREE:
			return TRUE;
		case XDR_DECODE:
			*pp = loc = calloc(1, size);
			if (loc == NULL)
				return FALSE;
			break;
		default:
			break;
		}
	}

	stat = (*proc)(xdrs, loc, LASTUNSIGNED);

	if (xdrs->x_op == XDR_FREE) {
		free(loc);
		*pp = NULL;
	}
	return stat;
}

G2M_EXPORT bool_t xdr_pointer(XDR *xdrs, char **objpp, u_int obj_size,
			     xdrproc_t xdr_obj)
{
	bool_t more_data = (*objpp != NULL);

	if (!xdr_bool(xdrs, &more_data))
		return FALSE;
	if (!more_data) {
		*objpp = NULL;
		return TRUE;
	}
	return xdr_reference(xdrs, (caddr_t *)objpp, obj_size, xdr_obj);
}

G2M_EXPORT bool_t xdr_union(XDR *xdrs, enum_t *dscmp, char *unp,
			   const struct xdr_discrim *choices,
			   xdrproc_t dfault)
{
	enum_t dscm;

	if (!xdr_enum(xdrs, dscmp))
		return FALSE;
	dscm = *dscmp;
	for (; choices->proc != NULL_xdrproc_t; choices++) {
		if (choices->value == dscm)
			return (*choices->proc)(xdrs, unp, LASTUNSIGNED);
	}
	return (dfault == NULL_xdrproc_t)
		       ? FALSE
		       : (*dfault)(xdrs, unp, LASTUNSIGNED);
}

G2M_EXPORT void xdr_free(xdrproc_t proc, char *objp)
{
	XDR x;

	memset(&x, 0, sizeof x);
	x.x_op = XDR_FREE;
	(*proc)(&x, objp);
}

G2M_EXPORT bool_t xdr_int64_t(XDR *xdrs, int64_t *ip)
{
	int32_t t1, t2;

	switch (xdrs->x_op) {
	case XDR_ENCODE:
		t1 = (int32_t)((uint64_t)*ip >> 32);
		t2 = (int32_t)(uint32_t)*ip;
		return XDR_PUTINT32(xdrs, &t1) && XDR_PUTINT32(xdrs, &t2);
	case XDR_DECODE:
		if (!XDR_GETINT32(xdrs, &t1) || !XDR_GETINT32(xdrs, &t2))
			return FALSE;
		*ip = (int64_t)(((uint64_t)(uint32_t)t1 << 32)
				| (uint32_t)t2);
		return TRUE;
	case XDR_FREE:
		return TRUE;
	default:
		return FALSE;
	}
}

G2M_EXPORT bool_t xdr_quad_t(XDR *xdrs, int64_t *ip)
{
	return xdr_int64_t(xdrs, ip);
}

G2M_EXPORT bool_t xdr_uint64_t(XDR *xdrs, uint64_t *uip)
{
	uint32_t t1, t2;

	switch (xdrs->x_op) {
	case XDR_ENCODE:
		t1 = (uint32_t)(*uip >> 32);
		t2 = (uint32_t)*uip;
		return XDR_PUTINT32(xdrs, (int32_t *)&t1)
		       && XDR_PUTINT32(xdrs, (int32_t *)&t2);
	case XDR_DECODE:
		if (!XDR_GETINT32(xdrs, (int32_t *)&t1)
		    || !XDR_GETINT32(xdrs, (int32_t *)&t2))
			return FALSE;
		*uip = ((uint64_t)t1) << 32;
		*uip |= t2;
		return TRUE;
	case XDR_FREE:
		return TRUE;
	default:
		return FALSE;
	}
}

G2M_EXPORT bool_t xdr_u_quad_t(XDR *xdrs, uint64_t *ip)
{
	return xdr_uint64_t(xdrs, ip);
}

G2M_EXPORT bool_t xdr_int32_t(XDR *xdrs, int32_t *lp)
{
	switch (xdrs->x_op) {
	case XDR_ENCODE:
		return XDR_PUTINT32(xdrs, lp);
	case XDR_DECODE:
		return XDR_GETINT32(xdrs, lp);
	case XDR_FREE:
		return TRUE;
	default:
		return FALSE;
	}
}

G2M_EXPORT bool_t xdr_uint32_t(XDR *xdrs, uint32_t *ulp)
{
	switch (xdrs->x_op) {
	case XDR_ENCODE:
		return XDR_PUTINT32(xdrs, (int32_t *)ulp);
	case XDR_DECODE:
		return XDR_GETINT32(xdrs, (int32_t *)ulp);
	case XDR_FREE:
		return TRUE;
	default:
		return FALSE;
	}
}

G2M_EXPORT bool_t xdr_int16_t(XDR *xdrs, int16_t *ip)
{
	int32_t t;

	switch (xdrs->x_op) {
	case XDR_ENCODE:
		t = (int32_t)*ip;
		return XDR_PUTINT32(xdrs, &t);
	case XDR_DECODE:
		if (!XDR_GETINT32(xdrs, &t))
			return FALSE;
		*ip = (int16_t)t;
		return TRUE;
	case XDR_FREE:
		return TRUE;
	default:
		return FALSE;
	}
}

G2M_EXPORT bool_t xdr_uint16_t(XDR *xdrs, uint16_t *uip)
{
	uint32_t ut;

	switch (xdrs->x_op) {
	case XDR_ENCODE:
		ut = (uint32_t)*uip;
		return XDR_PUTINT32(xdrs, (int32_t *)&ut);
	case XDR_DECODE:
		if (!XDR_GETINT32(xdrs, (int32_t *)&ut))
			return FALSE;
		*uip = (uint16_t)ut;
		return TRUE;
	case XDR_FREE:
		return TRUE;
	default:
		return FALSE;
	}
}

G2M_EXPORT bool_t xdr_int8_t(XDR *xdrs, int8_t *ip)
{
	int32_t t;

	switch (xdrs->x_op) {
	case XDR_ENCODE:
		t = (int32_t)*ip;
		return XDR_PUTINT32(xdrs, &t);
	case XDR_DECODE:
		if (!XDR_GETINT32(xdrs, &t))
			return FALSE;
		*ip = (int8_t)t;
		return TRUE;
	case XDR_FREE:
		return TRUE;
	default:
		return FALSE;
	}
}

G2M_EXPORT bool_t xdr_uint8_t(XDR *xdrs, uint8_t *uip)
{
	uint32_t ut;

	switch (xdrs->x_op) {
	case XDR_ENCODE:
		ut = (uint32_t)*uip;
		return XDR_PUTINT32(xdrs, (int32_t *)&ut);
	case XDR_DECODE:
		if (!XDR_GETINT32(xdrs, (int32_t *)&ut))
			return FALSE;
		*uip = (uint8_t)ut;
		return TRUE;
	case XDR_FREE:
		return TRUE;
	default:
		return FALSE;
	}
}

_Static_assert(sizeof(float) == 4, "XDR float is 32 bits");
_Static_assert(sizeof(double) == 8, "XDR double is 64 bits");

G2M_EXPORT bool_t xdr_float(XDR *xdrs, float *fp)
{
	uint32_t bits;
	long l;

	switch (xdrs->x_op) {
	case XDR_ENCODE:
		memcpy(&bits, fp, sizeof bits);
		l = (long)bits;
		return XDR_PUTLONG(xdrs, &l);
	case XDR_DECODE:
		if (!XDR_GETLONG(xdrs, &l))
			return FALSE;
		bits = (uint32_t)l;
		memcpy(fp, &bits, sizeof bits);
		return TRUE;
	case XDR_FREE:
		return TRUE;
	}
	return FALSE;
}

G2M_EXPORT bool_t xdr_double(XDR *xdrs, double *dp)
{
	uint64_t bits;
	long hi, lo;

	switch (xdrs->x_op) {
	case XDR_ENCODE:
		memcpy(&bits, dp, sizeof bits);
		hi = (long)(uint32_t)(bits >> 32);
		lo = (long)(uint32_t)bits;
		return XDR_PUTLONG(xdrs, &hi) && XDR_PUTLONG(xdrs, &lo);
	case XDR_DECODE:
		if (!XDR_GETLONG(xdrs, &hi) || !XDR_GETLONG(xdrs, &lo))
			return FALSE;
		bits = ((uint64_t)(uint32_t)hi << 32) | (uint32_t)lo;
		memcpy(dp, &bits, sizeof bits);
		return TRUE;
	case XDR_FREE:
		return TRUE;
	}
	return FALSE;
}

static bool_t g2m_size_putlong(XDR *xdrs, const long *longp)
{
	(void)longp;
	xdrs->x_handy += BYTES_PER_XDR_UNIT;
	return TRUE;
}

static bool_t g2m_size_putbytes(XDR *xdrs, const char *bp, u_int len)
{
	(void)bp;
	xdrs->x_handy += len;
	return TRUE;
}

static u_int g2m_size_getpos(const XDR *xdrs)
{
	return xdrs->x_handy;
}

static bool_t g2m_size_setpos(XDR *xdrs, u_int len)
{
	(void)xdrs;
	(void)len;
	return FALSE;
}

static int32_t *g2m_size_inline(XDR *xdrs, u_int len)
{
	(void)xdrs;
	(void)len;
	return NULL;
}

static void g2m_size_destroy(XDR *xdrs)
{
	(void)xdrs;
}

static bool_t g2m_size_getlong(XDR *xdrs, long *lp)
{
	(void)xdrs;
	(void)lp;
	return FALSE;
}

static bool_t g2m_size_getbytes(XDR *xdrs, char *addr, u_int len)
{
	(void)xdrs;
	(void)addr;
	(void)len;
	return FALSE;
}

static bool_t g2m_size_getint32(XDR *xdrs, int32_t *ip)
{
	(void)xdrs;
	(void)ip;
	return FALSE;
}

static bool_t g2m_size_putint32(XDR *xdrs, const int32_t *ip)
{
	(void)ip;
	xdrs->x_handy += BYTES_PER_XDR_UNIT;
	return TRUE;
}

G2M_EXPORT unsigned long xdr_sizeof(xdrproc_t func, void *data)
{
	XDR x;
	struct xdr_ops ops;
	bool_t stat;

	ops.x_getlong = g2m_size_getlong;
	ops.x_putlong = g2m_size_putlong;
	ops.x_getbytes = g2m_size_getbytes;
	ops.x_putbytes = g2m_size_putbytes;
	ops.x_getpostn = g2m_size_getpos;
	ops.x_setpostn = g2m_size_setpos;
	ops.x_inline = g2m_size_inline;
	ops.x_destroy = g2m_size_destroy;
	ops.x_getint32 = g2m_size_getint32;
	ops.x_putint32 = g2m_size_putint32;

	x.x_op = XDR_ENCODE;
	x.x_ops = &ops;
	x.x_public = NULL;
	x.x_private = NULL;
	x.x_base = NULL;
	x.x_handy = 0;

	stat = func(&x, data);
	return stat == TRUE ? x.x_handy : 0;
}

#define MAX_AUTH_BYTES 400
#define MAX_NETOBJ_SZ 1024
#define MAX_MACHINE_NAME 255
#define NGRPS 16
#define RPC_MSG_VERSION ((u_long)2)
#define __dontcare__ (-1)

#ifndef AUTH_NULL
#define AUTH_NULL 0
#define AUTH_SYS 1
#define AUTH_UNIX AUTH_SYS
#define AUTH_SHORT 2
#define AUTH_DES 3
#endif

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

#if G2M_WORDSIZE == 64
_Static_assert(sizeof(struct opaque_auth) == 24,
	       "glibc x86-64 opaque_auth layout");
_Static_assert(offsetof(struct opaque_auth, oa_base) == 8,
	       "glibc x86-64 opaque_auth layout");
_Static_assert(sizeof(struct netobj) == 16, "glibc x86-64 netobj layout");
_Static_assert(sizeof(union des_block) == 8, "glibc x86-64 des_block layout");
_Static_assert(sizeof(struct authunix_parms) == 40,
	       "glibc x86-64 authunix_parms layout");
_Static_assert(offsetof(struct authunix_parms, aup_gids) == 32,
	       "glibc x86-64 authunix_parms layout");
_Static_assert(sizeof(struct accepted_reply) == 48,
	       "glibc x86-64 accepted_reply layout");
_Static_assert(sizeof(struct rejected_reply) == 24,
	       "glibc x86-64 rejected_reply layout");
_Static_assert(sizeof(struct reply_body) == 56,
	       "glibc x86-64 reply_body layout");
_Static_assert(sizeof(struct call_body) == 80,
	       "glibc x86-64 call_body layout");
_Static_assert(sizeof(struct rpc_msg) == 96,
	       "glibc x86-64 rpc_msg layout");
_Static_assert(offsetof(struct rpc_msg, ru) == 16,
	       "glibc x86-64 rpc_msg layout");
#else
/*
 * i386: every pointer, long and u_long is 4 bytes.
 *   opaque_auth { int; char *; u_int; } = 12 (oa_base at 4)
 *   netobj { u_int; char *; } = 8
 *   authunix_parms: four 4-byte fields, a pointer and a 4-byte length
 *     before aup_gids -> 24, aup_gids at 20
 *   accepted_reply: 12-byte verifier + 4-byte stat + 8-byte union = 24
 *   rejected_reply: 4-byte stat + 8-byte union = 12
 *   reply_body: 4-byte stat + 24-byte accepted_reply = 28
 *   call_body: 4 u_long + two 12-byte opaque_auth = 40
 *   rpc_msg: 4-byte xid + 4-byte direction + 40-byte union = 48 (ru at 8)
 */
_Static_assert(sizeof(struct opaque_auth) == 12,
	       "glibc i386 opaque_auth layout");
_Static_assert(offsetof(struct opaque_auth, oa_base) == 4,
	       "glibc i386 opaque_auth layout");
_Static_assert(sizeof(struct netobj) == 8, "glibc i386 netobj layout");
_Static_assert(sizeof(union des_block) == 8, "glibc i386 des_block layout");
_Static_assert(sizeof(struct authunix_parms) == 24,
	       "glibc i386 authunix_parms layout");
_Static_assert(offsetof(struct authunix_parms, aup_gids) == 20,
	       "glibc i386 authunix_parms layout");
_Static_assert(sizeof(struct accepted_reply) == 24,
	       "glibc i386 accepted_reply layout");
_Static_assert(sizeof(struct rejected_reply) == 12,
	       "glibc i386 rejected_reply layout");
_Static_assert(sizeof(struct reply_body) == 28,
	       "glibc i386 reply_body layout");
_Static_assert(sizeof(struct call_body) == 40,
	       "glibc i386 call_body layout");
_Static_assert(sizeof(struct rpc_msg) == 48,
	       "glibc i386 rpc_msg layout");
_Static_assert(offsetof(struct rpc_msg, ru) == 8,
	       "glibc i386 rpc_msg layout");
#endif

G2M_EXPORT bool_t xdr_netobj(XDR *xdrs, struct netobj *np)
{
	return xdr_bytes(xdrs, &np->n_bytes, &np->n_len, MAX_NETOBJ_SZ);
}

G2M_EXPORT bool_t xdr_opaque_auth(XDR *xdrs, struct opaque_auth *ap)
{
	if (xdr_enum(xdrs, &ap->oa_flavor))
		return xdr_bytes(xdrs, &ap->oa_base, &ap->oa_length,
				 MAX_AUTH_BYTES);
	return FALSE;
}

G2M_EXPORT bool_t xdr_des_block(XDR *xdrs, des_block *blkp)
{
	return xdr_opaque(xdrs, (caddr_t)blkp, (u_int)sizeof(des_block));
}

G2M_EXPORT bool_t xdr_accepted_reply(XDR *xdrs, struct accepted_reply *ar)
{
	if (!xdr_opaque_auth(xdrs, &ar->ar_verf))
		return FALSE;
	if (!xdr_enum(xdrs, (enum_t *)&ar->ar_stat))
		return FALSE;
	switch (ar->ar_stat) {
	case SUCCESS:
		if (ar->ar_results.proc == NULL)
			return TRUE;
		return (*ar->ar_results.proc)(xdrs, ar->ar_results.where);
	case PROG_MISMATCH:
		if (!xdr_u_long(xdrs, &ar->ar_vers.low))
			return FALSE;
		return xdr_u_long(xdrs, &ar->ar_vers.high);
	default:
		return TRUE;
	}
}

G2M_EXPORT bool_t xdr_rejected_reply(XDR *xdrs, struct rejected_reply *rr)
{
	if (!xdr_enum(xdrs, (enum_t *)&rr->rj_stat))
		return FALSE;
	switch (rr->rj_stat) {
	case RPC_MISMATCH:
		if (!xdr_u_long(xdrs, &rr->rj_vers.low))
			return FALSE;
		return xdr_u_long(xdrs, &rr->rj_vers.high);
	case AUTH_ERROR:
		return xdr_enum(xdrs, (enum_t *)&rr->rj_why);
	}
	return FALSE;
}

static const struct xdr_discrim g2m_reply_dscrm[3] = {
	{ (int)MSG_ACCEPTED, (xdrproc_t)xdr_accepted_reply },
	{ (int)MSG_DENIED, (xdrproc_t)xdr_rejected_reply },
	{ __dontcare__, NULL_xdrproc_t },
};

G2M_EXPORT bool_t xdr_replymsg(XDR *xdrs, struct rpc_msg *rmsg)
{
	if (xdr_u_long(xdrs, &rmsg->rm_xid)
	    && xdr_enum(xdrs, (enum_t *)&rmsg->rm_direction)
	    && rmsg->rm_direction == REPLY)
		return xdr_union(xdrs, (enum_t *)&rmsg->rm_reply.rp_stat,
				 (char *)&rmsg->rm_reply.ru, g2m_reply_dscrm,
				 NULL_xdrproc_t);
	return FALSE;
}

G2M_EXPORT bool_t xdr_callhdr(XDR *xdrs, struct rpc_msg *cmsg)
{
	cmsg->rm_direction = CALL;
	cmsg->rm_call.cb_rpcvers = RPC_MSG_VERSION;
	if (xdrs->x_op == XDR_ENCODE
	    && xdr_u_long(xdrs, &cmsg->rm_xid)
	    && xdr_enum(xdrs, (enum_t *)&cmsg->rm_direction)
	    && xdr_u_long(xdrs, &cmsg->rm_call.cb_rpcvers)
	    && xdr_u_long(xdrs, &cmsg->rm_call.cb_prog))
		return xdr_u_long(xdrs, &cmsg->rm_call.cb_vers);
	return FALSE;
}

G2M_EXPORT bool_t xdr_callmsg(XDR *xdrs, struct rpc_msg *cmsg)
{
	if (xdrs->x_op == XDR_ENCODE) {
		if (cmsg->rm_call.cb_cred.oa_length > MAX_AUTH_BYTES
		    || cmsg->rm_call.cb_verf.oa_length > MAX_AUTH_BYTES)
			return FALSE;
	}
	if (xdr_u_long(xdrs, &cmsg->rm_xid)
	    && xdr_enum(xdrs, (enum_t *)&cmsg->rm_direction)
	    && cmsg->rm_direction == CALL
	    && xdr_u_long(xdrs, &cmsg->rm_call.cb_rpcvers)
	    && cmsg->rm_call.cb_rpcvers == RPC_MSG_VERSION
	    && xdr_u_long(xdrs, &cmsg->rm_call.cb_prog)
	    && xdr_u_long(xdrs, &cmsg->rm_call.cb_vers)
	    && xdr_u_long(xdrs, &cmsg->rm_call.cb_proc)
	    && xdr_opaque_auth(xdrs, &cmsg->rm_call.cb_cred))
		return xdr_opaque_auth(xdrs, &cmsg->rm_call.cb_verf);
	return FALSE;
}

G2M_EXPORT bool_t xdr_authunix_parms(XDR *xdrs,
				    struct authunix_parms *p)
{
	u_int *gids = p->aup_gids;
	caddr_t gids_arg;
	bool_t ok;

	if (!xdr_u_long(xdrs, &p->aup_time)
	    || !xdr_string(xdrs, &p->aup_machname, MAX_MACHINE_NAME)
	    || !xdr_u_int(xdrs, &p->aup_uid)
	    || !xdr_u_int(xdrs, &p->aup_gid))
		return FALSE;
	/* xdr_array takes caddr_t *; convert the u_int * through memcpy
	   instead of punning the field's address. */
	memcpy(&gids_arg, &gids, sizeof gids_arg);
	ok = xdr_array(xdrs, &gids_arg, &p->aup_len, NGRPS,
		       (u_int)sizeof(unsigned int), (xdrproc_t)xdr_u_int);
	memcpy(&gids, &gids_arg, sizeof gids);
	p->aup_gids = gids;
	return ok;
}

/*
 * These mirror glibc's sunrpc XDR helpers for <rpc/pmap_prot.h>,
 * <rpc/auth_des.h>, <rpc/key_prot.h> and <rpc/pmap_rmt.h>.  The struct
 * layouts below are copied from those headers (they are the on-the-wire
 * and ABI layouts, not private shim choices).
 */

#define MAXNETNAMELEN 255	/* <rpc/auth.h> */
#define HEXKEYBYTES 48		/* <rpc/key_prot.h> */
#define MAXGIDS 16		/* <rpc/key_prot.h> */

/* <rpc/pmap_prot.h> */
struct pmap {
	u_long pm_prog;
	u_long pm_vers;
	u_long pm_prot;
	u_long pm_port;
};

/* <rpc/auth_des.h> */
enum authdes_namekind {
	ADN_FULLNAME,
	ADN_NICKNAME
};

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

/* <rpc/key_prot.h> */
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

/* <rpc/pmap_rmt.h> */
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

#if G2M_WORDSIZE == 64
_Static_assert(sizeof(struct pmap) == 32, "glibc x86-64 pmap layout");
_Static_assert(sizeof(des_block) == 8, "glibc x86-64 des_block layout");
#else
/* i386: pmap is four 4-byte u_longs; des_block is two 32-bit words. */
_Static_assert(sizeof(struct pmap) == 16, "glibc i386 pmap layout");
_Static_assert(sizeof(des_block) == 8, "glibc i386 des_block layout");
#endif

G2M_EXPORT bool_t xdr_pmap(XDR *xdrs, struct pmap *regs)
{
	if (xdr_u_long(xdrs, &regs->pm_prog)
	    && xdr_u_long(xdrs, &regs->pm_vers)
	    && xdr_u_long(xdrs, &regs->pm_prot))
		return xdr_u_long(xdrs, &regs->pm_port);
	return FALSE;
}

G2M_EXPORT bool_t xdr_authdes_cred(XDR *xdrs, struct authdes_cred *cred)
{
	if (!xdr_enum(xdrs, (enum_t *)&cred->adc_namekind))
		return FALSE;
	switch (cred->adc_namekind) {
	case ADN_FULLNAME:
		if (!xdr_string(xdrs, &cred->adc_fullname.name,
				MAXNETNAMELEN))
			return FALSE;
		if (!xdr_opaque(xdrs, (caddr_t)&cred->adc_fullname.key,
				(u_int)sizeof(des_block)))
			return FALSE;
		if (!xdr_opaque(xdrs, (caddr_t)&cred->adc_fullname.window,
				(u_int)sizeof(cred->adc_fullname.window)))
			return FALSE;
		return TRUE;
	case ADN_NICKNAME:
		if (!xdr_opaque(xdrs, (caddr_t)&cred->adc_nickname,
				(u_int)sizeof(cred->adc_nickname)))
			return FALSE;
		return TRUE;
	default:
		return FALSE;
	}
}

G2M_EXPORT bool_t xdr_authdes_verf(XDR *xdrs, struct authdes_verf *verf)
{
	if (!xdr_opaque(xdrs, (caddr_t)&verf->adv_time_u.adv_xtime,
			(u_int)sizeof(des_block)))
		return FALSE;
	if (!xdr_opaque(xdrs, (caddr_t)&verf->adv_int_u,
			(u_int)sizeof(verf->adv_int_u)))
		return FALSE;
	return TRUE;
}

G2M_EXPORT bool_t xdr_keystatus(XDR *xdrs, keystatus *objp)
{
	return xdr_enum(xdrs, (enum_t *)objp);
}

G2M_EXPORT bool_t xdr_keybuf(XDR *xdrs, keybuf objp)
{
	return xdr_opaque(xdrs, objp, HEXKEYBYTES);
}

G2M_EXPORT bool_t xdr_netnamestr(XDR *xdrs, netnamestr *objp)
{
	return xdr_string(xdrs, objp, MAXNETNAMELEN);
}

G2M_EXPORT bool_t xdr_cryptkeyarg(XDR *xdrs, struct cryptkeyarg *objp)
{
	if (!xdr_netnamestr(xdrs, &objp->remotename))
		return FALSE;
	if (!xdr_des_block(xdrs, &objp->deskey))
		return FALSE;
	return TRUE;
}

G2M_EXPORT bool_t xdr_cryptkeyarg2(XDR *xdrs, struct cryptkeyarg2 *objp)
{
	if (!xdr_netnamestr(xdrs, &objp->remotename))
		return FALSE;
	if (!xdr_netobj(xdrs, &objp->remotekey))
		return FALSE;
	if (!xdr_des_block(xdrs, &objp->deskey))
		return FALSE;
	return TRUE;
}

G2M_EXPORT bool_t xdr_cryptkeyres(XDR *xdrs, struct cryptkeyres *objp)
{
	if (!xdr_keystatus(xdrs, &objp->status))
		return FALSE;
	switch (objp->status) {
	case KEY_SUCCESS:
		if (!xdr_des_block(xdrs, &objp->cryptkeyres_u.deskey))
			return FALSE;
		break;
	default:
		break;
	}
	return TRUE;
}

G2M_EXPORT bool_t xdr_unixcred(XDR *xdrs, struct unixcred *objp)
{
	if (!xdr_u_int(xdrs, &objp->uid))
		return FALSE;
	if (!xdr_u_int(xdrs, &objp->gid))
		return FALSE;
	/* xdr_array cannot encode a non-empty array without storage.  */
	if (xdrs->x_op == XDR_ENCODE && objp->gids.gids_val == NULL
	    && objp->gids.gids_len != 0)
		return FALSE;
	/* xdr_array takes caddr_t *; convert the u_int * through memcpy
	   instead of punning the field's address. */
	{
		u_int *val = objp->gids.gids_val;
		caddr_t val_arg;
		bool_t ok;

		memcpy(&val_arg, &val, sizeof val_arg);
		ok = xdr_array(xdrs, &val_arg, &objp->gids.gids_len,
			       MAXGIDS, (u_int)sizeof(u_int),
			       (xdrproc_t)xdr_u_int);
		memcpy(&val, &val_arg, sizeof val);
		objp->gids.gids_val = val;
		if (!ok)
			return FALSE;
	}
	return TRUE;
}

G2M_EXPORT bool_t xdr_getcredres(XDR *xdrs, struct getcredres *objp)
{
	if (!xdr_keystatus(xdrs, &objp->status))
		return FALSE;
	switch (objp->status) {
	case KEY_SUCCESS:
		if (!xdr_unixcred(xdrs, &objp->getcredres_u.cred))
			return FALSE;
		break;
	default:
		break;
	}
	return TRUE;
}

G2M_EXPORT bool_t xdr_key_netstarg(XDR *xdrs, struct key_netstarg *objp)
{
	if (!xdr_keybuf(xdrs, objp->st_priv_key))
		return FALSE;
	if (!xdr_keybuf(xdrs, objp->st_pub_key))
		return FALSE;
	if (!xdr_netnamestr(xdrs, &objp->st_netname))
		return FALSE;
	return TRUE;
}

G2M_EXPORT bool_t xdr_key_netstres(XDR *xdrs, struct key_netstres *objp)
{
	if (!xdr_keystatus(xdrs, &objp->status))
		return FALSE;
	switch (objp->status) {
	case KEY_SUCCESS:
		if (!xdr_key_netstarg(xdrs, &objp->key_netstres_u.knet))
			return FALSE;
		break;
	default:
		break;
	}
	return TRUE;
}

G2M_EXPORT bool_t xdr_rmtcall_args(XDR *xdrs, struct rmtcallargs *cap)
{
	u_int lenposition, argposition, position;

	if (xdr_u_long(xdrs, &cap->prog)
	    && xdr_u_long(xdrs, &cap->vers)
	    && xdr_u_long(xdrs, &cap->proc)) {
		u_long dummy_arglen = 0;

		lenposition = XDR_GETPOS(xdrs);
		if (!xdr_u_long(xdrs, &dummy_arglen))
			return FALSE;
		argposition = XDR_GETPOS(xdrs);
		if (!(*cap->xdr_args)(xdrs, cap->args_ptr))
			return FALSE;
		position = XDR_GETPOS(xdrs);
		cap->arglen = (u_long)position - (u_long)argposition;
		XDR_SETPOS(xdrs, lenposition);
		if (!xdr_u_long(xdrs, &cap->arglen))
			return FALSE;
		XDR_SETPOS(xdrs, position);
		return TRUE;
	}
	return FALSE;
}

G2M_EXPORT bool_t xdr_rmtcallres(XDR *xdrs, struct rmtcallres *crp)
{
	caddr_t port_ptr = (caddr_t)crp->port_ptr;
	bool_t allocated = (port_ptr == NULL && xdrs->x_op == XDR_DECODE);
	bool_t ok;

	/* Encoding a result needs a port to read from; a NULL pointer would
	   be passed through xdr_reference to xdr_u_long.  */
	if (port_ptr == NULL && xdrs->x_op == XDR_ENCODE)
		return FALSE;
	ok = xdr_reference(xdrs, &port_ptr, (u_int)sizeof(u_long),
			   (xdrproc_t)xdr_u_long);
	if (ok) {
		crp->port_ptr = (u_long *)port_ptr;
		ok = xdr_u_long(xdrs, &crp->resultslen);
	}
	if (ok)
		ok = (*crp->xdr_results)(xdrs, crp->results_ptr);
	if (!ok && allocated) {
		free(port_ptr);
		crp->port_ptr = NULL;
	}
	return ok;
}
