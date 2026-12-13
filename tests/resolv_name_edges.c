/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * DNS name wire-format edges: ns_name_unpack/pack/skip/uncompress and the
 * pton/ntop round trip.  Compression pointers are the classic place for
 * loops and out-of-range reads, so every pointer here is crafted by hand.
 */
#define _GNU_SOURCE
#include <arpa/nameser.h>
#include <errno.h>
#include <resolv.h>
#include <stdio.h>
#include <string.h>

static int failures;

#define CHECK(cond) \
	do { \
		if (!(cond)) { \
			printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			failures++; \
		} \
	} while (0)

/* Wire form of "www.example.com". */
static const unsigned char www_example_com[] = {
	3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
	3, 'c', 'o', 'm', 0
};

static void test_unpack_plain(void)
{
	const unsigned char *msg = www_example_com;
	const unsigned char *eom = msg + sizeof www_example_com;
	unsigned char dst[NS_MAXCDNAME];
	char text[NS_MAXDNAME];
	int n;

	errno = 0;
	n = ns_name_unpack(msg, eom, msg, dst, sizeof dst);
	CHECK(n == (int)sizeof www_example_com);
	CHECK(memcmp(dst, www_example_com, sizeof www_example_com) == 0);
	CHECK(ns_name_ntop(dst, text, sizeof text) == (int)strlen("www.example.com") + 1);
	CHECK(strcmp(text, "www.example.com") == 0);

	/* Root name: one zero byte. */
	{
		static const unsigned char root[] = { 0 };

		n = ns_name_unpack(root, root + 1, root, dst, sizeof dst);
		CHECK(n == 1);
		CHECK(dst[0] == 0);
		CHECK(ns_name_ntop(dst, text, sizeof text) == 2);
		CHECK(strcmp(text, ".") == 0);
	}
}

static void test_unpack_compressed(void)
{
	/* "www.example.com", then "ftp" + pointer to offset 0. */
	unsigned char msg[64];
	size_t base = sizeof www_example_com;
	unsigned char dst[NS_MAXCDNAME];
	char text[NS_MAXDNAME];
	int n;

	memcpy(msg, www_example_com, base);
	msg[base] = 3;
	msg[base + 1] = 'f';
	msg[base + 2] = 't';
	msg[base + 3] = 'p';
	msg[base + 4] = 0xc0;
	msg[base + 5] = 0x00;
	n = ns_name_unpack(msg, msg + base + 6, msg + base, dst, sizeof dst);
	/* Length of the name at SRC: 4 literal bytes + 2 pointer bytes. */
	CHECK(n == 6);
	CHECK(ns_name_ntop(dst, text, sizeof text) > 0);
	CHECK(strcmp(text, "ftp.www.example.com") == 0);
}

static void test_unpack_pointers(void)
{
	unsigned char dst[NS_MAXCDNAME];

	/* Self-pointer: must be caught as a loop, not followed forever. */
	{
		static const unsigned char msg[] = { 0xc0, 0x00 };

		errno = 0;
		CHECK(ns_name_unpack(msg, msg + sizeof msg, msg, dst,
				     sizeof dst) == -1);
		CHECK(errno == EMSGSIZE);
	}
	/* Two pointers pointing at each other. */
	{
		static const unsigned char msg[] = { 0xc0, 0x02, 0xc0, 0x00 };

		errno = 0;
		CHECK(ns_name_unpack(msg, msg + sizeof msg, msg, dst,
				     sizeof dst) == -1);
		CHECK(errno == EMSGSIZE);
	}
	/* Pointer target beyond the end of the message. */
	{
		static const unsigned char msg[] = { 0xc0, 0x40 };

		errno = 0;
		CHECK(ns_name_unpack(msg, msg + sizeof msg, msg, dst,
				     sizeof dst) == -1);
		CHECK(errno == EMSGSIZE);
	}
	/* Second pointer byte missing. */
	{
		static const unsigned char msg[] = { 0xc0 };

		errno = 0;
		CHECK(ns_name_unpack(msg, msg + sizeof msg, msg, dst,
				     sizeof dst) == -1);
		CHECK(errno == EMSGSIZE);
	}
	/* Reserved label type 0x40. */
	{
		static const unsigned char msg[] = { 0x40, 0x00 };

		errno = 0;
		CHECK(ns_name_unpack(msg, msg + sizeof msg, msg, dst,
				     sizeof dst) == -1);
		CHECK(errno == EMSGSIZE);
	}
	/* Source outside the message. */
	{
		unsigned char outside[2] = { 0, 0 };

		errno = 0;
		CHECK(ns_name_unpack(www_example_com,
				     www_example_com + sizeof www_example_com,
				     outside, dst, sizeof dst) == -1);
		CHECK(errno == EMSGSIZE);
	}
}

static void test_unpack_truncated(void)
{
	unsigned char dst[NS_MAXCDNAME];

	/* Label claims 3 bytes, only 2 are present. */
	{
		static const unsigned char msg[] = { 3, 'a', 'b' };

		errno = 0;
		CHECK(ns_name_unpack(msg, msg + sizeof msg, msg, dst,
				     sizeof dst) == -1);
		CHECK(errno == EMSGSIZE);
	}
	/* No terminating root label before eom. */
	{
		static const unsigned char msg[] = { 1, 'a' };

		errno = 0;
		CHECK(ns_name_unpack(msg, msg + sizeof msg, msg, dst,
				     sizeof dst) == -1);
		CHECK(errno == EMSGSIZE);
	}
	/* Destination too small: "www.example.com" needs 17 bytes. */
	CHECK(ns_name_unpack(www_example_com,
			     www_example_com + sizeof www_example_com,
			     www_example_com, dst, 4) == -1);
	/* Even a root name needs room for the terminating NUL. */
	{
		static const unsigned char root[] = { 0 };

		errno = 0;
		CHECK(ns_name_unpack(root, root + 1, root, dst, 0) == -1);
		CHECK(errno == EMSGSIZE);
	}
}

static void test_skip(void)
{
	const unsigned char *p;
	const unsigned char *eom;

	p = www_example_com;
	eom = p + sizeof www_example_com;
	CHECK(ns_name_skip(&p, eom) == 0);
	CHECK(p == eom);

	/* A pointer terminates the name; skip stops right after it. */
	{
		static const unsigned char msg[] = { 3, 'f', 't', 'p', 0xc0, 0x00 };

		p = msg;
		eom = msg + sizeof msg;
		CHECK(ns_name_skip(&p, eom) == 0);
		CHECK(p == msg + 6);
	}
	/* Truncated label. */
	{
		static const unsigned char msg[] = { 5, 'a' };

		p = msg;
		errno = 0;
		CHECK(ns_name_skip(&p, msg + sizeof msg) == -1);
		CHECK(errno == EMSGSIZE);
	}
	/* Pointer with no second byte. */
	{
		static const unsigned char msg[] = { 0xc0 };

		p = msg;
		errno = 0;
		CHECK(ns_name_skip(&p, msg + sizeof msg) == -1);
		CHECK(errno == EMSGSIZE);
	}
	/* Never reaches the root label. */
	{
		static const unsigned char msg[] = { 1, 'a' };

		p = msg;
		errno = 0;
		CHECK(ns_name_skip(&p, msg + sizeof msg) == -1);
		CHECK(errno == EMSGSIZE);
	}
}

static void test_pack(void)
{
	unsigned char src[NS_MAXCDNAME];
	unsigned char dst[NS_MAXCDNAME];
	const unsigned char *dnptrs[8];
	const unsigned char **lastdnptr = dnptrs + 8;
	int n1, n2;

	/* Build the wire names with pton first. */
	CHECK(ns_name_pton("www.example.com", src, sizeof src) == 0);
	dnptrs[0] = dst;
	dnptrs[1] = NULL;
	n1 = ns_name_pack(src, dst, sizeof dst, dnptrs, lastdnptr);
	CHECK(n1 == (int)sizeof www_example_com);
	CHECK(memcmp(dst, www_example_com, sizeof www_example_com) == 0);

	/* The second name shares the "example.com" suffix and must compress.
	   dnptrs keeps the table ns_name_pack filled in for the first name. */
	CHECK(ns_name_pton("ftp.example.com", src, sizeof src) == 0);
	n2 = ns_name_pack(src, dst + n1, sizeof dst - n1, dnptrs, lastdnptr);
	CHECK(n2 > 0);
	/* "ftp" label plus a pointer: 4 + 2 bytes. */
	CHECK(n2 == 6);
	CHECK(dst[n1] == 3 && memcmp(dst + n1 + 1, "ftp", 3) == 0);
	CHECK((dst[n1 + 4] & NS_CMPRSFLGS) == NS_CMPRSFLGS);
	{
		int target = ((dst[n1 + 4] & 0x3f) << 8) | dst[n1 + 5];
		unsigned char unpacked[NS_MAXCDNAME];
		char text[NS_MAXDNAME];

		CHECK(target == 4); /* "www" is 4 bytes, "example.com" starts here */
		CHECK(ns_name_unpack(dst, dst + n1 + n2, dst + n1, unpacked,
				     sizeof unpacked) > 0);
		CHECK(ns_name_ntop(unpacked, text, sizeof text) > 0);
		CHECK(strcmp(text, "ftp.example.com") == 0);
	}

	/* No compression table: plain copy. */
	CHECK(ns_name_pton("ftp.example.com", src, sizeof src) == 0);
	CHECK(ns_name_pack(src, dst, sizeof dst, NULL, NULL)
	      == (int)(1 + 3 + 1 + 7 + 1 + 3 + 1));

	/* Destination too small: fails and clears the table slot. */
	CHECK(ns_name_pton("www.example.com", src, sizeof src) == 0);
	dnptrs[0] = dst;
	dnptrs[1] = NULL;
	errno = 0;
	CHECK(ns_name_pack(src, dst, 4, dnptrs, lastdnptr) == -1);
	CHECK(errno == EMSGSIZE);
	CHECK(dnptrs[1] == NULL);

	/* Illegal source label (>= 64) is rejected up front. */
	src[0] = 64;
	errno = 0;
	CHECK(ns_name_pack(src, dst, sizeof dst, NULL, NULL) == -1);
	CHECK(errno == EMSGSIZE);

	/* Source name longer than MAXCDNAME is rejected. */
	memset(src, 0, sizeof src);
	src[0] = 63;
	memset(src + 1, 'a', 63);
	src[64] = 63;
	memset(src + 65, 'b', 63);
	src[128] = 63;
	memset(src + 129, 'c', 63);
	src[192] = 63; /* 4 * 64 > MAXCDNAME: rejected before the data */
	errno = 0;
	CHECK(ns_name_pack(src, dst, sizeof dst, NULL, NULL) == -1);
	CHECK(errno == EMSGSIZE);
}

static void test_uncompress(void)
{
	char text[NS_MAXDNAME];
	int n;

	n = ns_name_uncompress(www_example_com,
			       www_example_com + sizeof www_example_com,
			       www_example_com, text, sizeof text);
	CHECK(n > 0);
	CHECK(strcmp(text, "www.example.com") == 0);

	/* Output buffer too small for the printable form. */
	errno = 0;
	CHECK(ns_name_uncompress(www_example_com,
				 www_example_com + sizeof www_example_com,
				 www_example_com, text, 4) == -1);
	CHECK(errno == EMSGSIZE);
}

static void test_ntop_edges(void)
{
	unsigned char wire[NS_MAXCDNAME];
	char text[16];

	/* Non-printable bytes become three-digit escapes. */
	{
		static const unsigned char msg[] = { 2, 0x01, 0xff, 0 };

		CHECK(ns_name_ntop(msg, text, sizeof text) > 0);
		CHECK(strcmp(text, "\\001\\255") == 0);
	}
	/* A label length with the compression bits set is not a name. */
	{
		static const unsigned char msg[] = { 0xc0, 0x00 };

		errno = 0;
		CHECK(ns_name_ntop(msg, text, sizeof text) == -1);
		CHECK(errno == EMSGSIZE);
	}
	/* Output too small for the root name's "." plus NUL. */
	{
		static const unsigned char root[] = { 0 };

		errno = 0;
		CHECK(ns_name_ntop(root, text, 1) == -1);
		CHECK(errno == EMSGSIZE);
	}
	(void)wire;
}

int main(void)
{
	test_unpack_plain();
	test_unpack_compressed();
	test_unpack_pointers();
	test_unpack_truncated();
	test_skip();
	test_pack();
	test_uncompress();
	test_ntop_edges();
	if (failures) {
		printf("resolv_name_edges: %d failure(s)\n", failures);
		return 1;
	}
	puts("resolv_name_edges OK");
	return 0;
}
