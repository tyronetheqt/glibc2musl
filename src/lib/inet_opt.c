/*
 * IPv6 option / routing-header helpers, NSAP address conversion, reserved
 * port binding and multicast source-filter compatibility.
 *
 * musl does not provide any of these glibc entry points, so they are
 * implemented here from the RFC 3542 (and obsolete RFC 2292) contracts.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/ip6.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* musl does not declare these. */
extern unsigned int inet_nsap_addr(const char *cp, unsigned char *buf,
				  int len);
extern char *inet_nsap_ntoa(int len, const unsigned char *cp, char *buf);
extern int bindresvport(int sockfd, struct sockaddr_in *sock_in);
extern int rresvport(int *alport);
extern int rresvport_af(int *alport, sa_family_t af);
extern int getipv4sourcefilter(int s, struct in_addr interface_addr,
			      struct in_addr group, uint32_t *fmode,
			      uint32_t *numsrc, struct in_addr *slist);
extern int setipv4sourcefilter(int s, struct in_addr interface_addr,
			      struct in_addr group, uint32_t fmode,
			      uint32_t numsrc,
			      const struct in_addr *slist);
extern int getsourcefilter(int s, uint32_t interface_addr,
			   const struct sockaddr *group, socklen_t grouplen,
			   uint32_t *fmode, uint32_t *numsrc,
			   struct sockaddr_storage *slist);
extern int setsourcefilter(int s, uint32_t interface_addr,
			   const struct sockaddr *group, socklen_t grouplen,
			   uint32_t fmode, uint32_t numsrc,
			   const struct sockaddr_storage *slist);


/* Round OFFSET up to a multiple of ALIGN.  Returns -1 instead of wrapping
 * when the rounded value would not fit in an int. */
static int opt_align(int offset, int align, int *out)
{
	if (align <= 0 || offset > INT_MAX - (align - 1))
		return -1;
	*out = ((offset + align - 1) / align) * align;
	return 0;
}

/* Add PLUSY to the aligned OFFSET, rejecting a negative or overflowing
 * result (the data pointer arithmetic below must stay in the buffer). */
static int opt_shift(int *offset, int plusy)
{
	long long v = (long long)*offset + plusy;

	if (v < 0 || v > INT_MAX)
		return -1;
	*offset = (int)v;
	return 0;
}

G2M_EXPORT int inet6_opt_init(void *extbuf, socklen_t extlen)
{
	if (extlen % 8 != 0)
		return -1;
	if (extbuf != NULL && extlen > 0) {
		struct ip6_ext *ext = extbuf;

		ext->ip6e_len = (uint8_t) ((extlen >> 3) - 1);
	}
	return 2;
}

G2M_EXPORT int inet6_opt_append(void *extbuf, socklen_t extlen, int offset,
			       uint8_t type, socklen_t len, uint8_t align,
			       void **databufp)
{
	int padlen;
	unsigned char *ext = extbuf;

	if (type == IP6OPT_PAD1 || type == IP6OPT_PADN)
		return -1;
	if (len > 255)
		return -1;
	if (align != 1 && align != 2 && align != 4 && align != 8)
		return -1;
	if (offset < 2 || (extbuf != NULL && (socklen_t) offset > extlen))
		return -1;
	/* glibc rejects an option whose data is shorter than its alignment. */
	if ((socklen_t) len < align)
		return -1;

	padlen = (int) ((align - (((unsigned int) offset + 2) % align)) % align);
	if (ext != NULL &&
	    (socklen_t) (offset + padlen + 2 + (int) len) > extlen)
		return -1;

	if (ext != NULL) {
		if (padlen == 1) {
			ext[offset] = IP6OPT_PAD1;
		} else if (padlen > 1) {
			ext[offset] = IP6OPT_PADN;
			ext[offset + 1] = (uint8_t) (padlen - 2);
			memset(ext + offset + 2, 0, (size_t) (padlen - 2));
		}
		ext[offset + padlen] = type;
		ext[offset + padlen + 1] = (uint8_t) len;
		*databufp = ext + offset + padlen + 2;
	}
	return offset + padlen + 2 + (int) len;
}

G2M_EXPORT int inet6_opt_finish(void *extbuf, socklen_t extlen, int offset)
{
	int padlen;
	unsigned char *ext = extbuf;

	if (offset < 2 || (extbuf != NULL && (socklen_t) offset > extlen))
		return -1;

	padlen = (8 - (offset % 8)) % 8;
	if (ext != NULL && (socklen_t) (offset + padlen) > extlen)
		return -1;

	if (ext != NULL) {
		if (padlen == 1) {
			ext[offset] = IP6OPT_PAD1;
		} else if (padlen > 1) {
			ext[offset] = IP6OPT_PADN;
			ext[offset + 1] = (uint8_t) (padlen - 2);
			memset(ext + offset + 2, 0, (size_t) (padlen - 2));
		}
	}
	return offset + padlen;
}

G2M_EXPORT int inet6_opt_next(void *extbuf, socklen_t extlen, int offset,
			     uint8_t *typep, socklen_t *lenp,
			     void **databufp)
{
	unsigned char *ext = extbuf;
	int end = (int) extlen;

	if (ext == NULL)
		return -1;
	if (offset == 0)
		offset = 2;
	if (offset < 2 || offset > end)
		return -1;

	for (;;) {
		uint8_t type;

		if (offset >= end)
			return -1;
		type = ext[offset];
		if (type == IP6OPT_PAD1) {
			offset++;
			continue;
		}
		if (offset + 2 > end)
			return -1;
		if (offset + 2 + ext[offset + 1] > end)
			return -1;
		if (type == IP6OPT_PADN) {
			offset += 2 + ext[offset + 1];
			continue;
		}
		*typep = type;
		*lenp = ext[offset + 1];
		*databufp = ext + offset + 2;
		return offset + 2 + ext[offset + 1];
	}
}

G2M_EXPORT int inet6_opt_find(void *extbuf, socklen_t extlen, int offset,
			     uint8_t type, socklen_t *lenp, void **databufp)
{
	uint8_t opttype;
	socklen_t optlen;
	void *databuf;

	while ((offset = inet6_opt_next(extbuf, extlen, offset, &opttype,
				       &optlen, &databuf)) != -1) {
		if (opttype == type) {
			*lenp = optlen;
			*databufp = databuf;
			return offset;
		}
	}
	return -1;
}

G2M_EXPORT int inet6_opt_get_val(void *databuf, int offset, void *val,
				socklen_t vallen)
{
	memcpy(val, (unsigned char *) databuf + offset, vallen);
	return offset + (int) vallen;
}

G2M_EXPORT int inet6_opt_set_val(void *databuf, int offset, void *val,
				socklen_t vallen)
{
	memcpy((unsigned char *) databuf + offset, val, vallen);
	return offset + (int) vallen;
}


/* cmsg_len is socklen_t in musl's struct cmsghdr but size_t in glibc's; both
 * occupy the same (pointer-sized) slot, so access the whole slot through
 * memcpy rather than the musl member. */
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

/* glibc exports the CMSG_NXTHDR logic as a function; musl only has the
 * macro.  The macro already validates cmsg_len and the buffer end, which is
 * the contract glibc's __cmsg_nxthdr documents. */
G2M_EXPORT struct cmsghdr *__cmsg_nxthdr(struct msghdr *mhdr,
					struct cmsghdr *cmsg)
{
	return CMSG_NXTHDR(mhdr, cmsg);
}

/*
 * Pad the extension header up to the next 8-octet boundary and store the
 * resulting extension-header length in the second byte.  Returns the padded
 * offset, or -1 when the header would no longer fit its 8-bit length (glibc
 * rejects the same limit).
 */
static int opt2292_pad(struct cmsghdr *cmsg, int offset)
{
	unsigned char *data = (unsigned char *) CMSG_DATA(cmsg);
	int padlen = (8 - (offset % 8)) % 8;

	if (padlen == 1) {
		data[offset] = IP6OPT_PAD1;
	} else if (padlen > 1) {
		data[offset] = IP6OPT_PADN;
		data[offset + 1] = (uint8_t) (padlen - 2);
		memset(data + offset + 2, 0, (size_t) (padlen - 2));
	}
	offset += padlen;
	if ((offset >> 3) - 1 >= 256)
		return -1;
	cmsg_set_length(cmsg, CMSG_LEN((size_t) offset));
	data[1] = (uint8_t) ((offset >> 3) - 1);
	return offset;
}

/* Fill the gap before an option with Pad1/PadN options. */
static void opt2292_fill_pad(unsigned char *data, int from, int to)
{
	while (from < to) {
		int gap = to - from;

		if (gap == 1) {
			data[from++] = IP6OPT_PAD1;
		} else {
			int n = gap - 2;

			if (n > 255)
				n = 255;
			data[from] = IP6OPT_PADN;
			data[from + 1] = (uint8_t) n;
			memset(data + from + 2, 0, (size_t) n);
			from += 2 + n;
		}
	}
}

/* Current extension-header length, treating the 2-byte prefix as consumed. */
static int opt2292_offset(const struct cmsghdr *cmsg)
{
	int offset = (int) (cmsg_length(cmsg) - CMSG_LEN(0));

	return offset < 2 ? 2 : offset;
}

G2M_EXPORT int inet6_option_space(int nbytes)
{
	return (int) CMSG_SPACE((size_t) nbytes + 2);
}

G2M_EXPORT int inet6_option_init(void *bp, struct cmsghdr **cmsgp, int type)
{
	struct cmsghdr *cmsg = bp;

	if (type != IPV6_HOPOPTS && type != IPV6_DSTOPTS) {
		errno = EINVAL;
		return -1;
	}
	cmsg_set_length(cmsg, CMSG_LEN(0));
	cmsg->cmsg_level = IPPROTO_IPV6;
	cmsg->cmsg_type = type;
	*cmsgp = cmsg;
	return 0;
}

G2M_EXPORT int inet6_option_append(struct cmsghdr *cmsg, const uint8_t *typep,
				  int multx, int plusy)
{
	unsigned char *data = (unsigned char *) CMSG_DATA(cmsg);
	int cur, offset, end, optlen;

	if ((multx != 1 && multx != 2 && multx != 4 && multx != 8) ||
	    plusy < 0 || plusy > 7) {
		errno = EINVAL;
		return -1;
	}
	cur = opt2292_offset(cmsg);
	if (opt_align(cur, multx, &offset) < 0 || opt_shift(&offset, plusy) < 0) {
		errno = EINVAL;
		return -1;
	}
	opt2292_fill_pad(data, cur, offset);
	/* IP6OPT_PAD1 has no length byte: exactly one byte is copied. */
	optlen = typep[0] == IP6OPT_PAD1 ? 1 : (int) typep[1] + 2;
	if (offset > INT_MAX - optlen) {
		errno = EINVAL;
		return -1;
	}
	end = offset + optlen;
	if (opt2292_pad(cmsg, end) < 0) {
		errno = EINVAL;
		return -1;
	}
	memcpy(data + offset, typep, (size_t) optlen);
	return 0;
}

G2M_EXPORT uint8_t *inet6_option_alloc(struct cmsghdr *cmsg, int datalen,
				      int multx, int plusy)
{
	unsigned char *data = (unsigned char *) CMSG_DATA(cmsg);
	int cur, offset, end;

	if ((multx != 1 && multx != 2 && multx != 4 && multx != 8) ||
	    plusy < 0 || plusy > 7 || datalen < 0) {
		errno = EINVAL;
		return NULL;
	}
	cur = opt2292_offset(cmsg);
	if (opt_align(cur, multx, &offset) < 0 || opt_shift(&offset, plusy) < 0) {
		errno = EINVAL;
		return NULL;
	}
	opt2292_fill_pad(data, cur, offset);
	if (datalen > INT_MAX - offset) {
		errno = EINVAL;
		return NULL;
	}
	end = offset + datalen;
	if (opt2292_pad(cmsg, end) < 0) {
		errno = EINVAL;
		return NULL;
	}
	return data + offset;
}

G2M_EXPORT int inet6_option_next(const struct cmsghdr *cmsg, uint8_t **tptrp)
{
	unsigned char *data;
	int len, offset;

	if (cmsg == NULL || cmsg_length(cmsg) < CMSG_LEN(0)) {
		errno = EINVAL;
		return -1;
	}
	len = (int) (cmsg_length(cmsg) - CMSG_LEN(0));
	data = (unsigned char *) CMSG_DATA(cmsg);

	if (*tptrp == NULL) {
		offset = 2;
	} else {
		offset = (int) (*tptrp - data);
		if (offset < 2 || offset >= len) {
			errno = EINVAL;
			return -1;
		}
		if (data[offset] == IP6OPT_PAD1)
			offset += 1;
		else
			offset += 2 + data[offset + 1];
	}
	if (offset >= len)
		return -1;
	if (data[offset] != IP6OPT_PAD1 && offset + 2 > len)
		return -1;

	*tptrp = data + offset;
	return 0;
}

G2M_EXPORT int inet6_option_find(const struct cmsghdr *cmsg, uint8_t **tptrp,
				int type)
{
	while (inet6_option_next(cmsg, tptrp) == 0) {
		if ((*tptrp)[0] == type)
			return 0;
	}
	return -1;
}


G2M_EXPORT socklen_t inet6_rth_space(int type, int segments)
{
	if (type != IPV6_RTHDR_TYPE_0 || segments < 0 || segments > 127)
		return 0;
	return (socklen_t) (8 + segments * (int) sizeof(struct in6_addr));
}

G2M_EXPORT void *inet6_rth_init(void *bp, socklen_t bp_len, int type,
			       int segments)
{
	struct ip6_rthdr0 *rth;

	if (bp == NULL || type != IPV6_RTHDR_TYPE_0 ||
	    segments < 0 || segments > 127)
		return NULL;
	if (bp_len < inet6_rth_space(type, segments))
		return NULL;

	rth = bp;
	memset(rth, 0, (size_t) bp_len);
	rth->ip6r0_type = (uint8_t) type;
	rth->ip6r0_len = (uint8_t) (2 * segments);
	rth->ip6r0_segleft = 0;
	return bp;
}

G2M_EXPORT int inet6_rth_add(void *bp, const struct in6_addr *addr)
{
	struct ip6_rthdr0 *rth = bp;
	int segments;

	if (rth == NULL || rth->ip6r0_type != IPV6_RTHDR_TYPE_0) {
		errno = EINVAL;
		return -1;
	}
	segments = rth->ip6r0_len >> 1;
	if (rth->ip6r0_segleft >= segments) {
		errno = EINVAL;
		return -1;
	}
	rth->ip6r0_addr[rth->ip6r0_segleft] = *addr;
	rth->ip6r0_segleft++;
	return 0;
}

G2M_EXPORT int inet6_rth_segments(const void *bp)
{
	const struct ip6_rthdr *rth = bp;

	if (rth == NULL || rth->ip6r_type != IPV6_RTHDR_TYPE_0)
		return -1;
	return rth->ip6r_len >> 1;
}

G2M_EXPORT struct in6_addr *inet6_rth_getaddr(const void *bp, int index)
{
	const struct ip6_rthdr0 *rth = bp;
	int segments;

	if (rth == NULL || rth->ip6r0_type != IPV6_RTHDR_TYPE_0 || index < 0)
		return NULL;
	segments = rth->ip6r0_len >> 1;
	if (index >= segments)
		return NULL;
	/* The routing header is caller-owned; the ABI returns a writable
	 * pointer into it.  */
	return (struct in6_addr *)(uintptr_t)&rth->ip6r0_addr[index];
}

G2M_EXPORT int inet6_rth_reverse(const void *in, void *out)
{
	const struct ip6_rthdr0 *rth_in = in;
	struct ip6_rthdr0 *rth_out = out;
	int segments, i;

	if (rth_in == NULL || rth_out == NULL ||
	    rth_in->ip6r0_type != IPV6_RTHDR_TYPE_0) {
		errno = EINVAL;
		return -1;
	}
	segments = rth_in->ip6r0_len >> 1;
	memcpy(rth_out, rth_in,
	       sizeof(struct ip6_rthdr0) +
		       (size_t) segments * sizeof(struct in6_addr));
	for (i = 0; i < segments; i++)
		rth_out->ip6r0_addr[i] = rth_in->ip6r0_addr[segments - i - 1];
	rth_out->ip6r0_segleft = (uint8_t) segments;
	return 0;
}


G2M_EXPORT unsigned int inet_nsap_addr(const char *cp, unsigned char *buf,
				      int len)
{
	unsigned int n = 0;
	int nibble = 0;
	unsigned int val = 0;

	while (*cp != '\0') {
		char c = *cp++;
		int h;

		if (c == '.')
			continue;
		if (c >= '0' && c <= '9')
			h = c - '0';
		else if (c >= 'a' && c <= 'f')
			h = c - 'a' + 10;
		else if (c >= 'A' && c <= 'F')
			h = c - 'A' + 10;
		else
			return 0;
		val = (val << 4) | (unsigned int) h;
		if (++nibble == 2) {
			if ((int) n >= len)
				return n;
			buf[n++] = (unsigned char) val;
			nibble = 0;
			val = 0;
		}
	}
	if (nibble != 0)
		return 0;
	return n;
}

G2M_EXPORT char *inet_nsap_ntoa(int len, const unsigned char *cp, char *buf)
{
	static char tmp[3 * 1024 + 2];
	char *p;
	int i;

	if (buf == NULL)
		buf = tmp;
	if (len <= 0 || cp == NULL) {
		buf[0] = '\0';
		return buf;
	}
	if (len > 1024)
		len = 1024; /* keep the static buffer bounded */

	p = buf;
	p += sprintf(p, "%02X", cp[0]);
	for (i = 1; i < len; i += 2) {
		if (i + 1 < len)
			p += sprintf(p, ".%02X%02X", cp[i], cp[i + 1]);
		else
			p += sprintf(p, ".%02X", cp[i]);
	}
	return buf;
}


#define G2M_RESVPORT_LOW  512
#define G2M_RESVPORT_HIGH 1023
#define G2M_RESVPORT_NUM  (G2M_RESVPORT_HIGH - G2M_RESVPORT_LOW + 1)

G2M_EXPORT int bindresvport(int sockfd, struct sockaddr_in *sock_in)
{
	struct sockaddr_in local;
	int start, i;

	if (sock_in == NULL) {
		memset(&local, 0, sizeof(local));
		local.sin_family = AF_INET;
		sock_in = &local;
	} else if (sock_in->sin_family != AF_INET) {
		errno = EAFNOSUPPORT;
		return -1;
	}

	start = ntohs(sock_in->sin_port);
	if (start < G2M_RESVPORT_LOW || start > G2M_RESVPORT_HIGH)
		start = G2M_RESVPORT_LOW;

	for (i = 0; i < G2M_RESVPORT_NUM; i++) {
		int port = G2M_RESVPORT_LOW + (start - G2M_RESVPORT_LOW + i) %
						  G2M_RESVPORT_NUM;

		sock_in->sin_port = htons((uint16_t) port);
		if (bind(sockfd, (struct sockaddr *) sock_in,
			 sizeof(*sock_in)) == 0)
			return 0;
		if (errno != EADDRINUSE && errno != EADDRNOTAVAIL)
			return -1;
	}
	errno = EAGAIN;
	return -1;
}

G2M_EXPORT int rresvport(int *alport)
{
	struct sockaddr_in sin;
	int s, save;

	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_port = htons((uint16_t) (alport != NULL ? *alport : 0));

	s = socket(AF_INET, SOCK_STREAM, 0);
	if (s < 0)
		return -1;
	if (bindresvport(s, &sin) < 0) {
		save = errno;
		close(s);
		errno = save;
		return -1;
	}
	if (alport != NULL)
		*alport = ntohs(sin.sin_port);
	return s;
}

G2M_EXPORT int rresvport_af(int *alport, sa_family_t af)
{
	struct sockaddr_in6 sin6;
	int s, start, i, save;

	if (af == AF_INET)
		return rresvport(alport);
	if (af != AF_INET6) {
		errno = EAFNOSUPPORT;
		return -1;
	}

	memset(&sin6, 0, sizeof(sin6));
	sin6.sin6_family = AF_INET6;
	start = alport != NULL ? *alport : 0;
	if (start < G2M_RESVPORT_LOW || start > G2M_RESVPORT_HIGH)
		start = G2M_RESVPORT_LOW;

	s = socket(AF_INET6, SOCK_STREAM, 0);
	if (s < 0)
		return -1;
	for (i = 0; i < G2M_RESVPORT_NUM; i++) {
		int port = G2M_RESVPORT_LOW + (start - G2M_RESVPORT_LOW + i) %
						  G2M_RESVPORT_NUM;

		sin6.sin6_port = htons((uint16_t) port);
		if (bind(s, (struct sockaddr *) &sin6, sizeof(sin6)) == 0) {
			if (alport != NULL)
				*alport = port;
			return s;
		}
		if (errno != EADDRINUSE && errno != EADDRNOTAVAIL)
			break;
	}
	save = errno;
	close(s);
	errno = save;
	return -1;
}


/*
 * The IP_MSFILTER / MCAST_MSFILTER sizes are the count times an element
 * size plus a fixed header, and the kernel's option length is an int.
 * Computing them in uint32_t/socklen_t arithmetic truncates for large
 * counts and under-allocates the buffer that is then filled.  Return the
 * exact size, or fail for a count that cannot be represented.
 */
static int g2m_ip_msfilter_size(uint32_t numsrc, socklen_t *lenp)
{
	size_t base = sizeof(struct ip_msfilter) - sizeof(struct in_addr);
	size_t total;

	if (numsrc > (SIZE_MAX - base) / sizeof(struct in_addr))
		return -1;
	total = base + (size_t)numsrc * sizeof(struct in_addr);
	if (total > (size_t)INT_MAX)
		return -1;
	*lenp = (socklen_t)total;
	return 0;
}

static int g2m_group_filter_size(uint32_t numsrc, socklen_t *lenp)
{
	size_t base = sizeof(struct group_filter) -
		      sizeof(struct sockaddr_storage);
	size_t total;

	if (numsrc > (SIZE_MAX - base) / sizeof(struct sockaddr_storage))
		return -1;
	total = base + (size_t)numsrc * sizeof(struct sockaddr_storage);
	if (total > (size_t)INT_MAX)
		return -1;
	*lenp = (socklen_t)total;
	return 0;
}

G2M_EXPORT int getipv4sourcefilter(int s, struct in_addr interface_addr,
				  struct in_addr group, uint32_t *fmode,
				  uint32_t *numsrc, struct in_addr *slist)
{
	uint32_t requested;
	socklen_t len;
	struct ip_msfilter *imsf;

	if (!fmode || !numsrc || (*numsrc > 0 && !slist)) {
		errno = EINVAL;
		return -1;
	}
	requested = *numsrc;
	if (g2m_ip_msfilter_size(requested, &len) < 0) {
		errno = EINVAL;
		return -1;
	}
	imsf = malloc(len);
	if (imsf == NULL)
		return -1;
	imsf->imsf_multiaddr = group;
	imsf->imsf_interface = interface_addr;
	imsf->imsf_fmode = 0;
	imsf->imsf_numsrc = requested;
	if (getsockopt(s, IPPROTO_IP, IP_MSFILTER, imsf, &len) < 0) {
		int save = errno;

		free(imsf);
		errno = save;
		return -1;
	}
	*fmode = imsf->imsf_fmode;
	/* Never hand back more entries than the caller's array can hold. */
	if (imsf->imsf_numsrc < requested)
		requested = imsf->imsf_numsrc;
	*numsrc = requested;
	if (requested > 0)
		memcpy(slist, imsf->imsf_slist,
		       requested * sizeof(struct in_addr));
	free(imsf);
	return 0;
}

G2M_EXPORT int setipv4sourcefilter(int s, struct in_addr interface_addr,
				  struct in_addr group, uint32_t fmode,
				  uint32_t numsrc,
				  const struct in_addr *slist)
{
	socklen_t len;
	struct ip_msfilter *imsf;
	int ret;

	if (numsrc > 0 && !slist) {
		errno = EINVAL;
		return -1;
	}
	if (g2m_ip_msfilter_size(numsrc, &len) < 0) {
		errno = EINVAL;
		return -1;
	}
	imsf = malloc(len);
	if (imsf == NULL)
		return -1;
	imsf->imsf_multiaddr = group;
	imsf->imsf_interface = interface_addr;
	imsf->imsf_fmode = fmode;
	imsf->imsf_numsrc = numsrc;
	if (numsrc > 0)
		memcpy(imsf->imsf_slist, slist,
		       numsrc * sizeof(struct in_addr));
	ret = setsockopt(s, IPPROTO_IP, IP_MSFILTER, imsf, len);
	{
		int save = errno;

		free(imsf);
		errno = save;
	}
	return ret;
}

static int sourcefilter_level(const struct sockaddr *group)
{
	return group->sa_family == AF_INET ? IPPROTO_IP : IPPROTO_IPV6;
}

G2M_EXPORT int getsourcefilter(int s, uint32_t interface_addr,
			      const struct sockaddr *group, socklen_t grouplen,
			      uint32_t *fmode, uint32_t *numsrc,
			      struct sockaddr_storage *slist)
{
	uint32_t requested;
	socklen_t len;
	struct group_filter *gf;

	if (!group || !fmode || !numsrc || (*numsrc > 0 && !slist)) {
		errno = EINVAL;
		return -1;
	}
	requested = *numsrc;
	if (g2m_group_filter_size(requested, &len) < 0) {
		errno = EINVAL;
		return -1;
	}
	gf = malloc(len);
	if (gf == NULL)
		return -1;
	gf->gf_interface = interface_addr;
	memset(&gf->gf_group, 0, sizeof(gf->gf_group));
	memcpy(&gf->gf_group, group,
	       grouplen < sizeof(gf->gf_group) ? grouplen :
						sizeof(gf->gf_group));
	gf->gf_fmode = 0;
	gf->gf_numsrc = requested;
	if (getsockopt(s, sourcefilter_level(group), MCAST_MSFILTER, gf,
		       &len) < 0) {
		int save = errno;

		free(gf);
		errno = save;
		return -1;
	}
	*fmode = gf->gf_fmode;
	/* Never hand back more entries than the caller's array can hold. */
	if (gf->gf_numsrc < requested)
		requested = gf->gf_numsrc;
	*numsrc = requested;
	if (requested > 0)
		memcpy(slist, gf->gf_slist,
		       requested * sizeof(struct sockaddr_storage));
	free(gf);
	return 0;
}

G2M_EXPORT int setsourcefilter(int s, uint32_t interface_addr,
			      const struct sockaddr *group, socklen_t grouplen,
			      uint32_t fmode, uint32_t numsrc,
			      const struct sockaddr_storage *slist)
{
	socklen_t len;
	struct group_filter *gf;
	int ret;

	if (!group || (numsrc > 0 && !slist)) {
		errno = EINVAL;
		return -1;
	}
	if (g2m_group_filter_size(numsrc, &len) < 0) {
		errno = EINVAL;
		return -1;
	}
	gf = malloc(len);
	if (gf == NULL)
		return -1;
	gf->gf_interface = interface_addr;
	memset(&gf->gf_group, 0, sizeof(gf->gf_group));
	memcpy(&gf->gf_group, group,
	       grouplen < sizeof(gf->gf_group) ? grouplen :
						sizeof(gf->gf_group));
	gf->gf_fmode = fmode;
	gf->gf_numsrc = numsrc;
	if (numsrc > 0)
		memcpy(gf->gf_slist, slist,
		       numsrc * sizeof(struct sockaddr_storage));
	ret = setsockopt(s, sourcefilter_level(group), MCAST_MSFILTER, gf,
			 len);
	{
		int save = errno;

		free(gf);
		errno = save;
	}
	return ret;
}
