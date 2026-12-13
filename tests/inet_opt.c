/*
 * Tests for the IPv6 option / routing-header helpers, NSAP conversion,
 * reserved-port binding and multicast source filters provided by the shim.
 *
 * Built against the real glibc headers and linked with glibc, then run with
 * the shim preloaded so the shim's implementations are exercised.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/ip6.h>
#include <netdb.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int failures;

#define CHECK(cond, ...)						\
	do {								\
		if (!(cond)) {						\
			printf("FAIL: " __VA_ARGS__);			\
			printf("\n");					\
			failures++;					\
		}							\
	} while (0)

static void test_rfc3542_options(void)
{
	unsigned char ext[64];
	void *data;
	uint8_t type;
	socklen_t len;
	int off, n;

	memset(ext, 0, sizeof ext);
	off = inet6_opt_init(ext, sizeof ext);
	CHECK(off == 2, "inet6_opt_init returned %d, want 2", off);
	CHECK(ext[1] == 7, "inet6_opt_init length byte %u, want 7", ext[1]);

	off = inet6_opt_append(ext, sizeof ext, off, IP6OPT_ROUTER_ALERT, 2, 2,
			      &data);
	CHECK(off == 6, "append Router Alert offset %d, want 6", off);
	CHECK(data == ext + 4, "append Router Alert data offset %ld, want 4",
	      (long) ((unsigned char *) data - ext));
	if (data != NULL)
		memcpy(data, "\0\0", 2);

	off = inet6_opt_append(ext, sizeof ext, off, 0x22, 4, 4, &data);
	CHECK(off == 12, "append 0x22 offset %d, want 12", off);
	CHECK(data == ext + 8, "append 0x22 data offset %ld, want 8",
	      (long) ((unsigned char *) data - ext));
	if (data != NULL)
		memset(data, 0x22, 4);

	off = inet6_opt_finish(ext, sizeof ext, off);
	CHECK(off == 16, "inet6_opt_finish returned %d, want 16", off);
	CHECK(ext[12] == IP6OPT_PADN && ext[13] == 2 && ext[14] == 0 &&
		      ext[15] == 0,
	      "finish padding %02x %02x %02x %02x, want 01 02 00 00",
	      ext[12], ext[13], ext[14], ext[15]);

	n = inet6_opt_next(ext, 16, 0, &type, &len, &data);
	CHECK(n == 6 && type == IP6OPT_ROUTER_ALERT && len == 2 &&
		      data == ext + 4,
	      "next #1 n=%d type=%u len=%u data=%ld", n, type, len,
	      (long) ((unsigned char *) data - ext));
	n = inet6_opt_next(ext, 16, n, &type, &len, &data);
	CHECK(n == 12 && type == 0x22 && len == 4 && data == ext + 8,
	      "next #2 n=%d type=%u len=%u data=%ld", n, type, len,
	      (long) ((unsigned char *) data - ext));
	n = inet6_opt_next(ext, 16, n, &type, &len, &data);
	CHECK(n == -1, "next at end returned %d, want -1", n);

	n = inet6_opt_find(ext, 16, 0, 0x22, &len, &data);
	CHECK(n == 12 && len == 4 && data == ext + 8,
	      "find(0x22) n=%d len=%u data=%ld", n, len,
	      (long) ((unsigned char *) data - ext));
	n = inet6_opt_find(ext, 16, 0, 0x99, &len, &data);
	CHECK(n == -1, "find(0x99) returned %d, want -1", n);

	{
		unsigned char in[4] = { 1, 2, 3, 4 }, out[4] = { 0 };
		unsigned char back[4] = { 0 };
		int o = inet6_opt_set_val(out, 0, in, 4);

		CHECK(o == 4 && memcmp(out, in, 4) == 0,
		      "set_val o=%d out=%02x%02x%02x%02x", o, out[0], out[1],
		      out[2], out[3]);
		o = inet6_opt_get_val(out, 0, back, 4);
		CHECK(o == 4 && memcmp(back, in, 4) == 0,
		      "get_val o=%d back=%02x%02x%02x%02x", o, back[0],
		      back[1], back[2], back[3]);
	}
}

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
static void test_rfc2292_options(void)
{
	unsigned char opt[128];
	struct cmsghdr *cmsg;
	uint8_t *dp;

	CHECK(inet6_option_space(4) == (int) CMSG_SPACE(6),
	      "inet6_option_space(4)=%d want %d", inet6_option_space(4),
	      (int) CMSG_SPACE(6));

	memset(opt, 0, sizeof opt);
	CHECK(inet6_option_init(opt, &cmsg, IPV6_HOPOPTS) == 0,
	      "inet6_option_init failed");
	CHECK(cmsg->cmsg_level == IPPROTO_IPV6 &&
		      cmsg->cmsg_type == IPV6_HOPOPTS,
	      "cmsg level/type %d/%d", cmsg->cmsg_level, cmsg->cmsg_type);

	CHECK(inet6_option_append(cmsg,
				 (uint8_t[]){ IP6OPT_ROUTER_ALERT, 2, 0, 0 },
				 1, 0) == 0,
	      "inet6_option_append failed");

	dp = NULL;
	CHECK(inet6_option_next(cmsg, &dp) == 0 && dp != NULL &&
		      dp[0] == IP6OPT_ROUTER_ALERT,
	      "inet6_option_next did not find Router Alert");

	dp = NULL;
	CHECK(inet6_option_find(cmsg, &dp, IP6OPT_ROUTER_ALERT) == 0 &&
		      dp != NULL && dp[0] == IP6OPT_ROUTER_ALERT,
	      "inet6_option_find did not find Router Alert");

	/* IP6OPT_PAD1 has no length byte: exactly one byte is copied.  The
	 * bogus 0xff after it must never be read as a 255-byte option
	 * length (that used to overflow the ancillary buffer). */
	{
		struct cmsghdr *pad;
		uint8_t *pd;

		memset(opt, 0, sizeof opt);
		CHECK(inet6_option_init(opt, &pad, IPV6_HOPOPTS) == 0,
		      "inet6_option_init (PAD1) failed");
		CHECK(inet6_option_append(pad,
					 (uint8_t[]){ IP6OPT_PAD1, 0xff },
					 1, 0) == 0,
		      "inet6_option_append(PAD1) failed");
		pd = (uint8_t *) CMSG_DATA(pad);
		CHECK(pd[2] == IP6OPT_PAD1, "PAD1 not stored: %02x", pd[2]);
		CHECK(pd[3] == IP6OPT_PADN,
		      "PAD1 was not followed by alignment padding: %02x",
		      pd[3]);
		CHECK(pad->cmsg_len == CMSG_LEN(8),
		      "PAD1 cmsg_len=%zu want %zu", (size_t) pad->cmsg_len,
		      (size_t) CMSG_LEN(8));
	}

	dp = inet6_option_alloc(cmsg, 4, 4, 0);
	CHECK(dp != NULL, "inet6_option_alloc returned NULL");
	if (dp != NULL)
		memset(dp, 0x5a, 4);

	/* An alignment that cannot be represented must be rejected instead
	 * of wrapping the offset into a wild data pointer. */
	errno = 0;
	CHECK(inet6_option_append(cmsg,
				 (uint8_t[]){ IP6OPT_ROUTER_ALERT, 2, 0, 0 },
				 INT_MAX, 0) == -1 && errno == EINVAL,
	      "inet6_option_append(INT_MAX align) errno=%d", errno);
	errno = 0;
	CHECK(inet6_option_alloc(cmsg, 4, INT_MAX, 0) == NULL
	      && errno == EINVAL,
	      "inet6_option_alloc(INT_MAX align) errno=%d", errno);
}
#pragma GCC diagnostic pop

static void test_routing(void)
{
	struct in6_addr a1, a2, *ap;
	unsigned char rh[40], rev[40];
	socklen_t space;
	void *r;

	space = inet6_rth_space(IPV6_RTHDR_TYPE_0, 2);
	CHECK(space == 8 + 2 * 16, "rth_space=%u want 40", (unsigned) space);
	CHECK(inet6_rth_space(1, 2) == 0, "rth_space(type 1) != 0");

	r = inet6_rth_init(rh, sizeof rh, IPV6_RTHDR_TYPE_0, 2);
	CHECK(r == rh, "inet6_rth_init returned %p", r);
	CHECK(rh[1] == 4 && rh[2] == 0 && rh[3] == 0,
	      "rth header len/type/segleft %u/%u/%u, want 4/0/0", rh[1],
	      rh[2], rh[3]);
	CHECK(inet6_rth_init(rh, 8, IPV6_RTHDR_TYPE_0, 2) == NULL,
	      "inet6_rth_init accepted a short buffer");

	inet_pton(AF_INET6, "2001:db8::1", &a1);
	inet_pton(AF_INET6, "2001:db8::2", &a2);
	CHECK(inet6_rth_add(rh, &a1) == 0, "rth_add #1 failed");
	CHECK(inet6_rth_add(rh, &a2) == 0, "rth_add #2 failed");
	CHECK(rh[3] == 2, "segleft=%u want 2", rh[3]);
	CHECK(inet6_rth_segments(rh) == 2, "rth_segments=%d want 2",
	      inet6_rth_segments(rh));

	ap = inet6_rth_getaddr(rh, 0);
	CHECK(ap != NULL && memcmp(ap, &a1, sizeof a1) == 0,
	      "rth_getaddr(0) mismatch");
	ap = inet6_rth_getaddr(rh, 1);
	CHECK(ap != NULL && memcmp(ap, &a2, sizeof a2) == 0,
	      "rth_getaddr(1) mismatch");
	CHECK(inet6_rth_getaddr(rh, 2) == NULL,
	      "rth_getaddr(2) should be NULL");

	CHECK(inet6_rth_reverse(rh, rev) == 0, "rth_reverse failed");
	ap = inet6_rth_getaddr(rev, 0);
	CHECK(ap != NULL && memcmp(ap, &a2, sizeof a2) == 0,
	      "reversed addr 0 mismatch");
	ap = inet6_rth_getaddr(rev, 1);
	CHECK(ap != NULL && memcmp(ap, &a1, sizeof a1) == 0,
	      "reversed addr 1 mismatch");
	CHECK(rev[3] == 2, "reversed segleft=%u want 2", rev[3]);
}

static void test_nsap(void)
{
	static const unsigned char want[6] = { 0x47, 0x00, 0x05,
					       0x80, 0x12, 0x34 };
	unsigned char bin[16], bin2[16];
	char buf[128];
	unsigned int n, m;
	char *s;

	n = inet_nsap_addr("47.0005.801234", bin, sizeof bin);
	CHECK(n == 6, "nsap_addr returned %u want 6", n);
	CHECK(memcmp(bin, want, 6) == 0, "nsap_addr bytes mismatch");
	s = inet_nsap_ntoa(6, bin, buf);
	CHECK(s == buf && strcmp(buf, "47.0005.8012.34") == 0,
	      "nsap_ntoa=\"%s\" want \"47.0005.8012.34\"", buf);
	m = inet_nsap_addr(buf, bin2, sizeof bin2);
	CHECK(m == 6 && memcmp(bin, bin2, 6) == 0,
	      "nsap round trip m=%u", m);
	CHECK(inet_nsap_addr("zz", bin, sizeof bin) == 0,
	      "nsap_addr accepted invalid input");
}

static void test_resvport(void)
{
	int s, fd, port;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s >= 0) {
		struct sockaddr_in sin;

		memset(&sin, 0, sizeof sin);
		sin.sin_family = AF_INET;
		errno = 0;
		if (bindresvport(s, &sin) == 0) {
			port = ntohs(sin.sin_port);
			CHECK(port >= 512 && port <= 1023,
			      "bindresvport chose port %d", port);
		} else if (errno == EPERM || errno == EACCES) {
			printf("SKIP: bindresvport not permitted (errno=%d)\n",
			       errno);
		} else {
			CHECK(0, "bindresvport failed errno=%d", errno);
		}
		close(s);
	} else {
		CHECK(0, "socket(AF_INET) failed errno=%d", errno);
	}

	port = 0;
	fd = rresvport_af(&port, AF_INET);
	if (fd >= 0) {
		CHECK(port >= 512 && port <= 1023,
		      "rresvport_af(AF_INET) port %d", port);
		close(fd);
	} else if (errno == EPERM || errno == EACCES) {
		printf("SKIP: rresvport_af(AF_INET) not permitted (errno=%d)\n",
		       errno);
	} else {
		CHECK(0, "rresvport_af(AF_INET) failed errno=%d", errno);
	}

	port = 0;
	errno = 0;
	fd = rresvport_af(&port, AF_INET6);
	if (fd >= 0) {
		CHECK(port >= 512 && port <= 1023,
		      "rresvport_af(AF_INET6) port %d", port);
		close(fd);
	} else if (errno == EPERM || errno == EACCES ||
		   errno == EAFNOSUPPORT) {
		printf("SKIP: rresvport_af(AF_INET6) errno=%d\n", errno);
	} else {
		CHECK(0, "rresvport_af(AF_INET6) failed errno=%d", errno);
	}

	port = 0;
	errno = 0;
	fd = rresvport_af(&port, AF_UNIX);
	CHECK(fd == -1 && errno == EAFNOSUPPORT,
	      "rresvport_af(AF_UNIX) fd=%d errno=%d", fd, errno);
	if (fd >= 0)
		close(fd);
}

static void test_sourcefilter(void)
{
	int s = socket(AF_INET, SOCK_DGRAM, 0);
	struct in_addr ifaddr = { 0 }, group, src, slist[8];
	struct ip_mreqn mreq;
	struct sockaddr_in gsin;
	struct sockaddr_storage sslist[8];
	uint32_t fmode, numsrc;
	int joined, r;

	if (s < 0) {
		CHECK(0, "socket(AF_INET) failed errno=%d", errno);
		return;
	}
	inet_pton(AF_INET, "224.0.0.1", &group);
	memset(&mreq, 0, sizeof mreq);
	mreq.imr_multiaddr = group;
	joined = setsockopt(s, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq,
			    sizeof mreq) == 0;

	/*
	 * Counts whose byte size overflows socklen_t must be rejected
	 * before the size is truncated and the buffer under-allocated.
	 */
	fmode = 0;
	numsrc = 0x40000000u;
	errno = 0;
	r = getipv4sourcefilter(s, ifaddr, group, &fmode, &numsrc, slist);
	CHECK(r == -1 && errno == EINVAL,
	      "getipv4sourcefilter oversized r=%d errno=%d", r, errno);
	errno = 0;
	r = setipv4sourcefilter(s, ifaddr, group, MCAST_INCLUDE, 0x40000000u,
				slist);
	CHECK(r == -1 && errno == EINVAL,
	      "setipv4sourcefilter oversized r=%d errno=%d", r, errno);

	fmode = 0;
	numsrc = 8;
	errno = 0;
	r = getipv4sourcefilter(s, ifaddr, group, &fmode, &numsrc, slist);
	if (r == 0) {
		CHECK((fmode == MCAST_INCLUDE || fmode == MCAST_EXCLUDE) &&
			      numsrc <= 8,
		      "getipv4sourcefilter fmode=%u numsrc=%u", fmode, numsrc);
	} else {
		CHECK(errno != 0, "getipv4sourcefilter errno is 0");
	}

	if (joined) {
		inet_pton(AF_INET, "127.0.0.1", &src);
		errno = 0;
		r = setipv4sourcefilter(s, ifaddr, group, MCAST_INCLUDE, 1,
					&src);
		if (r == 0) {
			fmode = 0;
			numsrc = 8;
			memset(slist, 0, sizeof slist);
			r = getipv4sourcefilter(s, ifaddr, group, &fmode,
						&numsrc, slist);
			CHECK(r == 0 && fmode == MCAST_INCLUDE && numsrc == 1 &&
				      slist[0].s_addr == src.s_addr,
			      "ipv4 filter round trip r=%d fmode=%u numsrc=%u",
			      r, fmode, numsrc);
		} else {
			CHECK(errno != 0,
			      "setipv4sourcefilter errno is 0");
		}
	}

	memset(&gsin, 0, sizeof gsin);
	gsin.sin_family = AF_INET;
	gsin.sin_addr = group;
	fmode = 0;
	numsrc = 8;
	errno = 0;
	r = getsourcefilter(s, 0, (struct sockaddr *) &gsin, sizeof gsin,
			    &fmode, &numsrc, sslist);
	if (r == 0) {
		CHECK(numsrc <= 8, "getsourcefilter numsrc=%u", numsrc);
	} else {
		CHECK(errno != 0, "getsourcefilter errno is 0");
	}

	fmode = 0;
	numsrc = 0x40000000u;
	errno = 0;
	r = getsourcefilter(s, 0, (struct sockaddr *) &gsin, sizeof gsin,
			    &fmode, &numsrc, sslist);
	CHECK(r == -1 && errno == EINVAL,
	      "getsourcefilter oversized r=%d errno=%d", r, errno);
	errno = 0;
	r = setsourcefilter(s, 0, (struct sockaddr *) &gsin, sizeof gsin,
			    MCAST_INCLUDE, 0x40000000u, sslist);
	CHECK(r == -1 && errno == EINVAL,
	      "setsourcefilter oversized r=%d errno=%d", r, errno);

	memset(sslist, 0, sizeof sslist);
	memcpy(&sslist[0], &gsin, sizeof gsin);
	errno = 0;
	r = setsourcefilter(s, 0, (struct sockaddr *) &gsin, sizeof gsin,
			    MCAST_INCLUDE, 1, sslist);
	if (r != 0)
		CHECK(errno != 0, "setsourcefilter errno is 0");
	close(s);
}

int main(void)
{
	test_rfc3542_options();
	test_rfc2292_options();
	test_routing();
	test_nsap();
	test_resvport();
	test_sourcefilter();

	if (failures != 0) {
		printf("%d inet_opt check(s) failed\n", failures);
		return 1;
	}
	printf("inet_opt OK\n");
	return 0;
}
