/*
 * glibc-linked edge-case tests for src/lib/inet_opt.c: the error and
 * boundary branches of the RFC 3542 option builder, the legacy RFC 2292
 * option API, routing headers, NSAP conversion, reserved-port binding and
 * multicast source filters.
 *
 * Expected values follow the glibc API contracts (EINVAL/-1 for malformed
 * arguments, boundary offsets accepted exactly up to the buffer end).
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/ip6.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* glibc no longer declares these in a public header. */
extern int rresvport(int *alport);
extern int rresvport_af(int *alport, sa_family_t af);

static int failures;

#define CHECK(cond) do {						\
	if (!(cond)) {							\
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);	\
		failures++;						\
	}								\
} while (0)

#define CHECK_ERR(call, want) do {					\
	errno = 0;							\
	long long got_ = (long long)(call);				\
	if (got_ != (want)) {						\
		printf("FAIL %s:%d: %s == %lld, want %lld (errno %d)\n",	\
		       __FILE__, __LINE__, #call, got_, (long long)(want),\
		       errno);						\
		failures++;						\
	}								\
} while (0)

static size_t cmsg_length(const struct cmsghdr *cmsg)
{
	size_t len;

	memcpy(&len, cmsg, sizeof(len));
	return len;
}

static void cmsg_set_length(struct cmsghdr *cmsg, size_t len)
{
	memcpy(cmsg, &len, sizeof(len));
}

/* ------------------------------------------------------------------ */
/* RFC 3542-style option builder (inet6_opt_*)                        */
/* ------------------------------------------------------------------ */

static void test_opt_builder(void)
{
	unsigned char ext[32];
	void *data;
	socklen_t len;
	uint8_t type;
	int off;

	/* init: length must be a multiple of 8; a NULL buffer only
	 * validates and returns the header size. */
	CHECK_ERR(inet6_opt_init(NULL, 0), 2);
	CHECK_ERR(inet6_opt_init(NULL, 8), 2);
	CHECK_ERR(inet6_opt_init(ext, 7), -1);
	CHECK_ERR(inet6_opt_init(ext, 0), 2);

	/* append: query mode (NULL buffer) returns the new offset. */
	CHECK_ERR(inet6_opt_append(NULL, 0, 2, 0x22, 4, 4, &data), 8);

	/* append rejects Pad1/PadN option types, oversized lengths,
	 * bad alignments and offsets outside the header. */
	CHECK_ERR(inet6_opt_append(ext, sizeof ext, 2, IP6OPT_PAD1, 4, 4,
				  &data), -1);
	CHECK_ERR(inet6_opt_append(ext, sizeof ext, 2, IP6OPT_PADN, 4, 4,
				  &data), -1);
	CHECK_ERR(inet6_opt_append(ext, sizeof ext, 2, 0x22, 256, 4,
				  &data), -1);
	CHECK_ERR(inet6_opt_append(ext, sizeof ext, 2, 0x22, 4, 3,
				  &data), -1);
	CHECK_ERR(inet6_opt_append(ext, sizeof ext, 1, 0x22, 4, 4,
				  &data), -1);
	CHECK_ERR(inet6_opt_append(ext, sizeof ext, 33, 0x22, 4, 4,
				  &data), -1);
	/* data shorter than the alignment */
	CHECK_ERR(inet6_opt_append(ext, sizeof ext, 2, 0x22, 2, 4,
				  &data), -1);

	/* append: no padding, one Pad1 byte, and a PadN run. */
	memset(ext, 0xee, sizeof ext);
	CHECK_ERR(inet6_opt_append(ext, sizeof ext, 2, 0x22, 4, 4, &data), 8);
	CHECK(data == ext + 4);

	memset(ext, 0xee, sizeof ext);
	CHECK_ERR(inet6_opt_append(ext, sizeof ext, 5, 0x22, 4, 4, &data), 12);
	CHECK(ext[5] == IP6OPT_PAD1);
	CHECK(data == ext + 8);

	memset(ext, 0xee, sizeof ext);
	CHECK_ERR(inet6_opt_append(ext, sizeof ext, 2, 0x22, 8, 8, &data), 16);
	CHECK(ext[2] == IP6OPT_PADN && ext[3] == 2);
	CHECK(data == ext + 8);

	/* append: option would run past the buffer end. */
	CHECK_ERR(inet6_opt_append(ext, 16, 2, 0x22, 12, 8, &data), -1);

	/* finish: valid query, bad offsets, Pad1 and PadN tails, and a
	 * non-multiple-of-8 buffer where the padding does not fit. */
	CHECK_ERR(inet6_opt_finish(NULL, 0, 2), 8);
	CHECK_ERR(inet6_opt_finish(ext, sizeof ext, 1), -1);
	CHECK_ERR(inet6_opt_finish(ext, sizeof ext, 33), -1);
	memset(ext, 0xee, sizeof ext);
	CHECK_ERR(inet6_opt_finish(ext, sizeof ext, 7), 8);
	CHECK(ext[7] == IP6OPT_PAD1);
	memset(ext, 0xee, sizeof ext);
	CHECK_ERR(inet6_opt_finish(ext, sizeof ext, 2), 8);
	CHECK(ext[2] == IP6OPT_PADN && ext[3] == 4);
	CHECK_ERR(inet6_opt_finish(ext, 15, 15), -1);

	/* next/find over a hand-built header: Pad1, PadN, then a real
	 * option.  data layout after the 2-byte prefix:
	 *   [2]=Pad1 [3]=PadN,1,pad [6]=0x22,1,0xaa */
	memset(ext, 0, sizeof ext);
	ext[2] = IP6OPT_PAD1;
	ext[3] = IP6OPT_PADN;
	ext[4] = 1;
	ext[5] = 0;
	ext[6] = 0x22;
	ext[7] = 1;
	ext[8] = 0xaa;

	CHECK_ERR(inet6_opt_next(NULL, 0, 0, &type, &len, &data), -1);
	CHECK_ERR(inet6_opt_next(ext, 9, 1, &type, &len, &data), -1);
	CHECK_ERR(inet6_opt_next(ext, 9, 10, &type, &len, &data), -1);
	off = inet6_opt_next(ext, 9, 0, &type, &len, &data);
	CHECK(off == 9 && type == 0x22 && len == 1 && data == ext + 8);
	CHECK_ERR(inet6_opt_next(ext, 9, off, &type, &len, &data), -1);

	/* An option whose length byte runs past the end is rejected. */
	ext[6] = 0x22;
	ext[7] = 10;
	CHECK_ERR(inet6_opt_next(ext, 9, 2, &type, &len, &data), -1);
	/* A final option with no room for its length byte. */
	ext[8] = 0x22;
	ext[7] = 0;
	{
		int o = inet6_opt_find(ext, 9, 0, 0x99, &len, &data);

		CHECK(o == -1);
	}

	/* find skips padding and returns the matching option. */
	ext[6] = 0x22;
	ext[7] = 1;
	CHECK(inet6_opt_find(ext, 9, 0, 0x22, &len, &data) == 9);
}

/* ------------------------------------------------------------------ */
/* Legacy RFC 2292 option API (inet6_option_*)                        */
/* ------------------------------------------------------------------ */

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"

static void test_option_2292(void)
{
	unsigned char area[4096];
	struct cmsghdr *cmsg;
	uint8_t typebuf[4] = { 0x22, 2, 0xaa, 0xbb };
	uint8_t *tp;
	int rc;

	memset(area, 0, sizeof area);
	cmsg = (struct cmsghdr *)area;

	CHECK_ERR(inet6_option_init(area, &cmsg, IPV6_HOPOPTS), 0);
	CHECK(cmsg == (struct cmsghdr *)area);
	CHECK_ERR(inet6_option_init(area, &cmsg, IPV6_RTHDR), -1);
	CHECK(errno == EINVAL);

	/* A fresh header has no options: next returns -1. */
	CHECK_ERR(inet6_option_init(area, &cmsg, IPV6_HOPOPTS), 0);
	tp = NULL;
	CHECK_ERR(inet6_option_next(cmsg, &tp), -1);
	CHECK_ERR(inet6_option_next(NULL, &tp), -1);

	/* A cmsg shorter than CMSG_LEN(0) is rejected. */
	cmsg_set_length(cmsg, 8);
	tp = NULL;
	CHECK_ERR(inet6_option_next(cmsg, &tp), -1);
	CHECK(errno == EINVAL);

	/* append: bad alignment and shift values. */
	CHECK_ERR(inet6_option_init(area, &cmsg, IPV6_HOPOPTS), 0);
	CHECK_ERR(inet6_option_append(cmsg, typebuf, 3, 0), -1);
	CHECK_ERR(inet6_option_append(cmsg, typebuf, 4, -1), -1);
	CHECK_ERR(inet6_option_append(cmsg, typebuf, 4, 8), -1);
	/* A Pad1 type has no length byte: only one byte is copied. */
	{
		uint8_t pad1 = IP6OPT_PAD1;

		CHECK_ERR(inet6_option_append(cmsg, &pad1, 1, 0), 0);
	}
	/* Alignment gap filled with PadN, then the option. */
	CHECK_ERR(inet6_option_append(cmsg, typebuf, 8, 4), 0);
	/* Alignment gap of exactly one byte is filled with Pad1. */
	{
		uint8_t t[2] = { 0x33, 1 };

		cmsg_set_length(cmsg, CMSG_LEN(3));
		CHECK_ERR(inet6_option_append(cmsg, t, 4, 0), 0);
	}
	/* The header length byte overflow: a 2056-byte option area. */
	{
		struct cmsghdr *big = (struct cmsghdr *)area;

		cmsg_set_length(big, CMSG_LEN(2048));
		CHECK_ERR(inet6_option_append(big, typebuf, 1, 0), -1);
		CHECK(errno == EINVAL);
	}
	/* opt_align and opt_shift overflow from a forged cmsg length. */
	{
		struct cmsghdr *big = (struct cmsghdr *)area;

		cmsg_set_length(big, CMSG_LEN(0) + (size_t)(INT_MAX - 3));
		CHECK_ERR(inet6_option_append(big, typebuf, 8, 0), -1);
		cmsg_set_length(big, CMSG_LEN(0) + (size_t)(INT_MAX - 3));
		CHECK_ERR(inet6_option_append(big, typebuf, 1, 7), -1);
		cmsg_set_length(big, CMSG_LEN(0) + (size_t)(INT_MAX - 3));
		CHECK_ERR(inet6_option_append(big, typebuf, 1, 0), -1);
	}

	/* alloc: invalid arguments and the same overflow points. */
	CHECK_ERR(inet6_option_init(area, &cmsg, IPV6_HOPOPTS), 0);
	CHECK(inet6_option_alloc(cmsg, 4, 3, 0) == NULL);
	CHECK(inet6_option_alloc(cmsg, 4, 4, 8) == NULL);
	CHECK(inet6_option_alloc(cmsg, -1, 4, 0) == NULL);
	CHECK(inet6_option_alloc(cmsg, 4, 4, 0) != NULL);
	{
		struct cmsghdr *big = (struct cmsghdr *)area;

		cmsg_set_length(big, CMSG_LEN(2048));
		CHECK(inet6_option_alloc(big, 8, 1, 0) == NULL);
		cmsg_set_length(big, CMSG_LEN(0) + (size_t)(INT_MAX - 3));
		CHECK(inet6_option_alloc(big, 4, 8, 0) == NULL);
		cmsg_set_length(big, CMSG_LEN(0) + (size_t)(INT_MAX - 100));
		CHECK(inet6_option_alloc(big, INT_MAX, 1, 0) == NULL);
	}

	/* next: walk Pad1, PadN and a real option in a hand-built area. */
	{
		unsigned char *data;

		CHECK_ERR(inet6_option_init(area, &cmsg, IPV6_HOPOPTS), 0);
		data = (unsigned char *)CMSG_DATA(cmsg);
		cmsg_set_length(cmsg, CMSG_LEN(9));
		data[0] = 0;
		data[1] = 0;
		data[2] = IP6OPT_PAD1;
		data[3] = IP6OPT_PADN;
		data[4] = 1;
		data[5] = 0;
		data[6] = 0x22;
		data[7] = 1;
		data[8] = 0xaa;
		tp = NULL;
		CHECK_ERR(inet6_option_next(cmsg, &tp), 0);
		CHECK(tp == data + 2);
		CHECK_ERR(inet6_option_next(cmsg, &tp), 0);
		CHECK(tp == data + 3);
		CHECK_ERR(inet6_option_next(cmsg, &tp), 0);
		CHECK(tp == data + 6);
		CHECK_ERR(inet6_option_next(cmsg, &tp), -1);

		/* Out-of-range pointer offsets. */
		tp = data + 1;
		CHECK_ERR(inet6_option_next(cmsg, &tp), -1);
		tp = data + 9;
		CHECK_ERR(inet6_option_next(cmsg, &tp), -1);

		/* First option: a non-Pad1 type with no room for a length
		 * byte at the end of the area. */
		cmsg_set_length(cmsg, CMSG_LEN(3));
		data[2] = 0x22;
		tp = NULL;
		CHECK_ERR(inet6_option_next(cmsg, &tp), -1);

		/* Back to the full area: find walks padding to the match,
		 * then misses. */
		cmsg_set_length(cmsg, CMSG_LEN(9));
		data[2] = IP6OPT_PAD1;
		tp = NULL;
		CHECK_ERR(inet6_option_find(cmsg, &tp, 0x22), 0);
		CHECK(tp == data + 6);
		tp = NULL;
		CHECK_ERR(inet6_option_find(cmsg, &tp, 0x99), -1);
	}
}

#pragma GCC diagnostic pop

/* ------------------------------------------------------------------ */
/* Routing headers                                                    */
/* ------------------------------------------------------------------ */

static void test_rthdr(void)
{
	unsigned char hdr[8 + 127 * 16], out[8 + 127 * 16];
	struct in6_addr a0 = { { 1 } }, a1 = { { 2 } }, *ap;
	struct ip6_rthdr0 *rth;
	void *p;

	CHECK(inet6_rth_space(IPV6_RTHDR_TYPE_0, 0) == 8);
	CHECK(inet6_rth_space(IPV6_RTHDR_TYPE_0, -1) == 0);
	CHECK(inet6_rth_space(IPV6_RTHDR_TYPE_0, 128) == 0);
	CHECK(inet6_rth_space(IPV6_RTHDR_TYPE_0, 127) == 8 + 127 * 16);

	CHECK(inet6_rth_init(NULL, sizeof hdr, IPV6_RTHDR_TYPE_0, 2) == NULL);
	CHECK(inet6_rth_init(hdr, sizeof hdr, IPV6_RTHDR_TYPE_0, 128) == NULL);
	CHECK(inet6_rth_init(hdr, sizeof hdr, IPV6_RTHDR_TYPE_0, -1) == NULL);
	CHECK(inet6_rth_init(hdr, 8, IPV6_RTHDR_TYPE_0, 1) == NULL);
	p = inet6_rth_init(hdr, sizeof hdr, IPV6_RTHDR_TYPE_0, 2);
	CHECK(p == hdr);

	CHECK_ERR(inet6_rth_add(NULL, &a0), -1);
	rth = (struct ip6_rthdr0 *)hdr;
	rth->ip6r0_type = IPV6_RTHDR_TYPE_0;
	CHECK_ERR(inet6_rth_add(hdr, &a0), 0);
	CHECK_ERR(inet6_rth_add(hdr, &a1), 0);
	/* all segments used */
	CHECK_ERR(inet6_rth_add(hdr, &a0), -1);
	CHECK(errno == EINVAL);

	CHECK(inet6_rth_segments(NULL) == -1);
	{
		struct ip6_rthdr *bad = (struct ip6_rthdr *)out;

		memset(out, 0, sizeof out);
		bad->ip6r_type = 1;
		CHECK(inet6_rth_segments(bad) == -1);
	}
	CHECK(inet6_rth_segments(hdr) == 2);

	CHECK(inet6_rth_getaddr(NULL, 0) == NULL);
	CHECK(inet6_rth_getaddr(hdr, -1) == NULL);
	CHECK(inet6_rth_getaddr(hdr, 2) == NULL);
	{
		struct ip6_rthdr *bad = (struct ip6_rthdr *)out;

		memset(out, 0, sizeof out);
		bad->ip6r_type = 1;
		CHECK(inet6_rth_getaddr(bad, 0) == NULL);
	}
	ap = inet6_rth_getaddr(hdr, 1);
	CHECK(ap != NULL && memcmp(ap, &a1, sizeof a1) == 0);

	CHECK_ERR(inet6_rth_reverse(NULL, out), -1);
	CHECK_ERR(inet6_rth_reverse(hdr, NULL), -1);
	{
		struct ip6_rthdr *bad = (struct ip6_rthdr *)out;

		memset(out, 0, sizeof out);
		bad->ip6r_type = 1;
		CHECK_ERR(inet6_rth_reverse(bad, out), -1);
	}
	memset(out, 0, sizeof out);
	CHECK_ERR(inet6_rth_reverse(hdr, out), 0);
	rth = (struct ip6_rthdr0 *)out;
	CHECK(rth->ip6r0_segleft == 2);
	CHECK(memcmp(&rth->ip6r0_addr[0], &a1, sizeof a1) == 0);
	CHECK(memcmp(&rth->ip6r0_addr[1], &a0, sizeof a0) == 0);
}

/* ------------------------------------------------------------------ */
/* NSAP conversion                                                    */
/* ------------------------------------------------------------------ */

static void test_nsap(void)
{
	unsigned char buf[8];
	unsigned char big[1024];
	char text[3 * 1024 + 2];

	CHECK(inet_nsap_addr("0123.4567", buf, sizeof buf) == 4);
	CHECK(buf[0] == 0x01 && buf[1] == 0x23 && buf[2] == 0x45 &&
	      buf[3] == 0x67);
	CHECK(inet_nsap_addr("aAbB", buf, sizeof buf) == 2);
	CHECK(buf[0] == 0xaa && buf[1] == 0xbb);
	CHECK(inet_nsap_addr("01234", buf, sizeof buf) == 0);
	CHECK(inet_nsap_addr("0123zz", buf, sizeof buf) == 0);
	CHECK(inet_nsap_addr("012345", buf, 2) == 2);
	CHECK(inet_nsap_addr("", buf, sizeof buf) == 0);

	CHECK(inet_nsap_ntoa(0, buf, text) == text && text[0] == '\0');
	CHECK(inet_nsap_ntoa(2, NULL, text) == text && text[0] == '\0');
	buf[0] = 0xab;
	CHECK(strcmp(inet_nsap_ntoa(1, buf, text), "AB") == 0);
	buf[1] = 0xcd;
	buf[2] = 0xef;
	CHECK(strcmp(inet_nsap_ntoa(3, buf, text), "AB.CDEF") == 0);
	memset(big, 0x5a, sizeof big);
	CHECK(inet_nsap_ntoa(1024, big, NULL) != NULL);
	CHECK(inet_nsap_ntoa(2048, big, text) != NULL);
	CHECK(strlen(text) > 1000);
}

/* ------------------------------------------------------------------ */
/* Reserved-port binding                                              */
/* ------------------------------------------------------------------ */

static void test_resvport(void)
{
	struct sockaddr_in sin;
	int fd, rc, port;

	fd = socket(AF_INET, SOCK_STREAM, 0);
	CHECK(fd >= 0);

	/* NULL address: defaults to AF_INET and the reserved range. */
	errno = 0;
	rc = bindresvport(fd, NULL);
	CHECK(rc == 0 || (rc == -1 &&
			 (errno == EACCES || errno == EPERM || errno == EAGAIN)));

	memset(&sin, 0, sizeof sin);
	sin.sin_family = AF_INET6;
	CHECK_ERR(bindresvport(fd, &sin), -1);
	CHECK(errno == EAFNOSUPPORT);

	/* Bad descriptor: bind fails with EBADF and the loop gives up. */
	memset(&sin, 0, sizeof sin);
	sin.sin_family = AF_INET;
	sin.sin_port = htons(700);
	CHECK_ERR(bindresvport(-1, &sin), -1);
	CHECK(errno == EBADF);

	/* Out-of-range port falls back to the low end. */
	sin.sin_port = htons(80);
	CHECK_ERR(bindresvport(-1, &sin), -1);
	close(fd);

	/* rresvport/rresvport_af create their own socket; success depends on
	 * the host's unprivileged-port policy, so accept either outcome but
	 * validate the port when it succeeds. */
	port = 700;
	fd = rresvport(&port);
	if (fd >= 0) {
		CHECK(port >= 512 && port <= 1023);
		close(fd);
	} else {
		CHECK(errno == EACCES || errno == EPERM || errno == EAGAIN);
	}
	fd = rresvport(NULL);
	if (fd >= 0)
		close(fd);
	fd = rresvport_af(&port, AF_INET);
	if (fd >= 0)
		close(fd);
	port = 700;
	fd = rresvport_af(&port, AF_INET6);
	if (fd >= 0) {
		CHECK(port >= 512 && port <= 1023);
		close(fd);
	}
	CHECK_ERR(rresvport_af(&port, AF_UNIX), -1);
	CHECK(errno == EAFNOSUPPORT);
}

/* ------------------------------------------------------------------ */
/* Multicast source filters                                           */
/* ------------------------------------------------------------------ */

static void test_source_filter(void)
{
	struct sockaddr_in g4;
	struct sockaddr_in6 g6;
	struct in_addr src[2] = { { 1 }, { 2 } };
	struct sockaddr_storage ssrc[2];
	uint32_t fmode, numsrc;

	memset(&g4, 0, sizeof g4);
	g4.sin_family = AF_INET;
	memset(&g6, 0, sizeof g6);
	g6.sin6_family = AF_INET6;
	memset(ssrc, 0, sizeof ssrc);

	/* Argument validation. */
	fmode = 0;
	numsrc = 0;
	CHECK_ERR(getipv4sourcefilter(-1, g4.sin_addr, g4.sin_addr, NULL,
				      &numsrc, NULL), -1);
	CHECK(errno == EINVAL);
	CHECK_ERR(getipv4sourcefilter(-1, g4.sin_addr, g4.sin_addr, &fmode,
				      NULL, NULL), -1);
	numsrc = 1;
	CHECK_ERR(getipv4sourcefilter(-1, g4.sin_addr, g4.sin_addr, &fmode,
				      &numsrc, NULL), -1);
	CHECK(errno == EINVAL);

	/* Valid arguments, bad descriptor: getsockopt fails and errno is
	 * preserved across the free. */
	numsrc = 0;
	CHECK_ERR(getipv4sourcefilter(-1, g4.sin_addr, g4.sin_addr, &fmode,
				      &numsrc, NULL), -1);
	CHECK(errno == EBADF);

	/* A count that cannot be represented is refused before malloc. */
	numsrc = UINT32_MAX;
	CHECK_ERR(getipv4sourcefilter(-1, g4.sin_addr, g4.sin_addr, &fmode,
				      &numsrc, NULL), -1);
	CHECK(errno == EINVAL);

	/* getsourcefilter: NULL group and the other invalid pointers. */
	numsrc = 0;
	CHECK_ERR(getsourcefilter(-1, 0, NULL, sizeof g4, &fmode, &numsrc,
				  NULL), -1);
	CHECK_ERR(getsourcefilter(-1, 0, (struct sockaddr *)&g4, sizeof g4,
				  NULL, &numsrc, NULL), -1);
	CHECK_ERR(getsourcefilter(-1, 0, (struct sockaddr *)&g4, sizeof g4,
				  &fmode, NULL, NULL), -1);
	numsrc = 1;
	CHECK_ERR(getsourcefilter(-1, 0, (struct sockaddr *)&g4, sizeof g4,
				  &fmode, &numsrc, NULL), -1);
	CHECK(errno == EINVAL);

	/* IPv4 and IPv6 groups select different socket levels; both reach
	 * getsockopt and fail on the bad descriptor.  A zero grouplen also
	 * exercises the bounded copy. */
	numsrc = 0;
	CHECK_ERR(getsourcefilter(-1, 0, (struct sockaddr *)&g4, 0, &fmode,
				  &numsrc, NULL), -1);
	CHECK(errno == EBADF);
	numsrc = 0;
	CHECK_ERR(getsourcefilter(-1, 0, (struct sockaddr *)&g6, sizeof g6,
				  &fmode, &numsrc, NULL), -1);
	CHECK(errno == EBADF);

	/* sets: argument validation, then the setsockopt failure. */
	CHECK_ERR(setipv4sourcefilter(-1, g4.sin_addr, g4.sin_addr, 0, 1,
				      NULL), -1);
	CHECK(errno == EINVAL);
	CHECK_ERR(setipv4sourcefilter(-1, g4.sin_addr, g4.sin_addr, 0, 0,
				      NULL), -1);
	CHECK_ERR(setipv4sourcefilter(-1, g4.sin_addr, g4.sin_addr, 0, 2,
				      src), -1);
	CHECK_ERR(setipv4sourcefilter(-1, g4.sin_addr, g4.sin_addr, 0,
				      UINT32_MAX, src), -1);
	CHECK(errno == EINVAL);

	CHECK_ERR(setsourcefilter(-1, 0, NULL, sizeof g4, 0, 0, NULL), -1);
	CHECK(errno == EINVAL);
	CHECK_ERR(setsourcefilter(-1, 0, (struct sockaddr *)&g4, sizeof g4, 0,
				  1, NULL), -1);
	CHECK(errno == EINVAL);
	CHECK_ERR(setsourcefilter(-1, 0, (struct sockaddr *)&g4, sizeof g4, 0,
				  0, NULL), -1);
	CHECK_ERR(setsourcefilter(-1, 0, (struct sockaddr *)&g6, sizeof g6, 0,
				  2, ssrc), -1);
}

int main(void)
{
	test_opt_builder();
	test_option_2292();
	test_rthdr();
	test_nsap();
	test_resvport();
	test_source_filter();

	if (failures != 0) {
		printf("%d FAILURE(S)\n", failures);
		return 1;
	}
	printf("all inet_opt_edges checks passed\n");
	return 0;
}
