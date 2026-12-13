/*
 * remainder_misc.c -- assorted glibc ABI entry points that do not belong to
 * one of the larger shim subsystems.
 *
 * Implemented here:
 *   __assert, the file-change detection helpers, __inet_aton_exact,
 *   __inet_pton_length, __inet6_scopeid_pton, the IDNA/Punycode pair,
 *   addseverity, cfree, dysize, modify_ldt, __sysctl, __strtok_r_1c,
 *   __mbrtowc, __libc_ns_makecanon/__libc_ns_samename, __libc_msgrcv,
 *   __libc_msgsnd, __libc_clntudp_bufcreate, __libc_rpc_getport,
 *   _seterr_reply, __ivaliduser, _obstack, mcount/_mcount/
 *   _dl_mcount_wrapper and __wcstof128_internal (x86-64 only).
 *
 * Several of these are deliberately partial:
 *   - IDNA implements RFC 3492 Punycode for labels.  It does not perform the
 *     UTS #46 mapping/normalisation that libidn2 does, so names which need
 *     mapping reject with EAI_IDN_ENCODE.
 *   - __ivaliduser only understands numeric IPv4 host entries (no reverse
 *     DNS, netgroups, NIS or wildcards).  It never grants more access than
 *     glibc's parser would.
 *   - __sysctl reports ENOSYS because the sysctl(2) system call no longer
 *     exists.
 *   - mcount/_mcount/_dl_mcount_wrapper are no-ops: profiling data is not
 *     recorded.  The gmon histogram in gmon.c is real, the call graph is not.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fmtmsg.h>
#include <limits.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <obstack.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/msg.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#include <wchar.h>

/* ------------------------------------------------------------------ */
/* __assert                                                            */
/* ------------------------------------------------------------------ */

/*
 * glibc's assertion message (see assert/assert.c):
 *   prog: file:line: function: Assertion `expr' failed.
 * with the program-name and function parts omitted when empty.
 */
G2M_EXPORT __attribute__((noreturn)) void
__assert(const char *assertion, const char *file, int line,
	 const char *function)
{
	const char *prog = program_invocation_short_name;

	if (prog == NULL)
		prog = "";
	fprintf(stderr, "%s%s%s:%d: %s%sAssertion `%s' failed.\n",
		prog, prog[0] ? ": " : "",
		file ? file : "?", line,
		function ? function : "", function ? ": " : "",
		assertion ? assertion : "");
	fflush(stderr);
	abort();
}

/* ------------------------------------------------------------------ */
/* File change detection                                               */
/* ------------------------------------------------------------------ */

/*
 * Layout of glibc's struct file_change_detection (include/file_change_
 * detection.h): off64_t size, ino64_t ino, struct __timespec64 mtime,
 * struct __timespec64 ctime.
 *
 * struct __timespec64 (include/struct___timespec64.h) is not musl's
 * timespec on i386.  There __TIMESIZE == 32, so glibc defines it as
 * { __time64_t tv_sec; __int32_t tv_nsec; __int32_t :32; } - 16 bytes with
 * tv_nsec at 8 - while musl's 16-byte timespec puts tv_nsec at 12 (it
 * mirrors the kernel's 64-bit tv_sec/tv_nsec pair with padding in between
 * on little-endian).  On x86-64 both are { long; long } with tv_nsec at 8.
 */
#if G2M_WORDSIZE == 64
typedef struct timespec g2m_timespec64;
#else
typedef struct {
	int64_t tv_sec;
	int32_t tv_nsec;
	int32_t __pad;
} g2m_timespec64;
#endif

struct file_change_detection {
	off_t size;
	ino_t ino;
	g2m_timespec64 mtime;
	g2m_timespec64 ctime;
};

_Static_assert(sizeof(struct file_change_detection) == 48,
	       "glibc file_change_detection layout");
_Static_assert(offsetof(struct file_change_detection, ino) == 8,
	       "glibc file_change_detection layout");
_Static_assert(offsetof(struct file_change_detection, mtime) == 16,
	       "glibc file_change_detection layout");
_Static_assert(offsetof(struct file_change_detection, ctime) == 32,
	       "glibc file_change_detection layout");

G2M_EXPORT bool __file_is_unchanged(
	const struct file_change_detection *left,
	const struct file_change_detection *right)
{
	if (left->size < 0 || right->size < 0)
		/* Negative sizes are markers and never match.  */
		return false;
	else if (left->size == 0 && right->size == 0)
		/* Both files are empty or do not exist.  */
		return true;
	else
		return left->size == right->size
			&& left->ino == right->ino
			&& left->mtime.tv_sec == right->mtime.tv_sec
			&& left->mtime.tv_nsec == right->mtime.tv_nsec
			&& left->ctime.tv_sec == right->ctime.tv_sec
			&& left->ctime.tv_nsec == right->ctime.tv_nsec;
}

G2M_EXPORT void __file_change_detection_for_stat(
	struct file_change_detection *file, const struct stat *st)
{
	if (S_ISDIR(st->st_mode))
		/* Treat as empty file.  */
		file->size = 0;
	else if (!S_ISREG(st->st_mode))
		/* Non-regular files cannot be cached.  */
		file->size = -1;
	else {
		file->size = st->st_size;
		file->ino = st->st_ino;
		file->mtime.tv_sec = st->st_mtim.tv_sec;
		file->mtime.tv_nsec = st->st_mtim.tv_nsec;
		file->ctime.tv_sec = st->st_ctim.tv_sec;
		file->ctime.tv_nsec = st->st_ctim.tv_nsec;
	}
}

G2M_EXPORT bool __file_change_detection_for_path(
	struct file_change_detection *file, const char *path)
{
	struct stat st;

	if (stat(path, &st) != 0)
		switch (errno) {
		case EACCES:
		case EISDIR:
		case ELOOP:
		case ENOENT:
		case ENOTDIR:
		case EPERM:
			/* File-system contents, not a resource outage.  */
			file->size = 0;
			return true;
		default:
			return false;
		}
	__file_change_detection_for_stat(file, &st);
	return true;
}

G2M_EXPORT bool __file_change_detection_for_fp(
	struct file_change_detection *file, FILE *fp)
{
	struct stat st;

	if (fp == NULL) {
		file->size = 0;
		return true;
	}
	if (fstat(fileno(fp), &st) != 0)
		/* Already have a descriptor: every error is fatal.  */
		return false;
	__file_change_detection_for_stat(file, &st);
	return true;
}

/* ------------------------------------------------------------------ */
/* IPv4/IPv6 text conversion                                           */
/* ------------------------------------------------------------------ */

/*
 * Strict inet_aton: the whole string must be consumed.  This follows
 * glibc's inet_aton_end() (resolv/inet_addr.c), including the historical
 * hexadecimal/octal and a.b.c shorthand forms, but rejects trailing
 * whitespace or garbage.
 */
G2M_EXPORT int __inet_aton_exact(const char *cp, struct in_addr *addr)
{
	static const in_addr_t max[4] = {
		0xffffffff, 0xffffff, 0xffff, 0xff
	};
	in_addr_t val = 0;
	char c;
	union iaddr {
		uint8_t bytes[4];
		uint32_t word;
	} res;
	uint8_t *pp = res.bytes;
	int digit = 0;
	int saved_errno = errno;

	if (cp == NULL) {
		errno = saved_errno;
		return 0;
	}
	errno = 0;
	res.word = 0;
	c = *cp;
	for (;;) {
		if (!isdigit((unsigned char)c))
			goto ret_0;
		{
			char *endp;
			unsigned long ul = strtoul(cp, &endp, 0);

			if (ul == ULONG_MAX && errno == ERANGE)
				goto ret_0;
			if (ul > 0xffffffffUL)
				goto ret_0;
			val = (in_addr_t)ul;
			digit = cp != endp;
			cp = endp;
		}
		c = *cp;
		if (c == '.') {
			if (pp > res.bytes + 2 || val > 0xff)
				goto ret_0;
			*pp++ = (uint8_t)val;
			c = *++cp;
		} else
			break;
	}
	if (c != '\0' && (!isascii((unsigned char)c)
			  || !isspace((unsigned char)c)))
		goto ret_0;
	if (!digit)
		goto ret_0;
	if (val > max[pp - res.bytes])
		goto ret_0;
	if (*cp != '\0')
		goto ret_0;
	if (addr != NULL)
		addr->s_addr = res.word | htonl(val);
	errno = saved_errno;
	return 1;

ret_0:
	errno = saved_errno;
	return 0;
}

G2M_EXPORT int __inet_pton_length(int af, const char *src, size_t srclen,
				  void *dst)
{
	char *buf;
	int ret;
	size_t alloc;

	if (af != AF_INET && af != AF_INET6) {
		errno = EAFNOSUPPORT;
		return -1;
	}
	if (src == NULL || dst == NULL) {
		errno = EINVAL;
		return -1;
	}
	/* A NUL inside the counted string is not a valid address byte.  */
	if (memchr(src, '\0', srclen) != NULL)
		return 0;
	if (srclen == SIZE_MAX) {
		errno = ENOMEM;
		return -1;
	}
	alloc = srclen + 1;
	buf = malloc(alloc);
	if (buf == NULL)
		return -1;
	memcpy(buf, src, srclen);
	buf[srclen] = '\0';
	ret = inet_pton(af, buf, dst);
	free(buf);
	return ret;
}

G2M_EXPORT int __inet6_scopeid_pton(const struct in6_addr *address,
				    const char *scope, uint32_t *result)
{
	if (address == NULL || scope == NULL || result == NULL) {
		errno = EINVAL;
		return -1;
	}

	if (IN6_IS_ADDR_LINKLOCAL(address)
	    || IN6_IS_ADDR_MC_NODELOCAL(address)
	    || IN6_IS_ADDR_MC_LINKLOCAL(address)) {
		unsigned int number = if_nametoindex(scope);

		if (number != 0) {
			*result = number;
			return 0;
		}
	}

	if (isdigit((unsigned char)scope[0])) {
		char *end;
		unsigned long long number;

		errno = 0;
		number = strtoull(scope, &end, 10);
		if (*end == '\0' && errno != ERANGE && number <= UINT32_MAX) {
			*result = (uint32_t)number;
			return 0;
		}
	}

	errno = EINVAL;
	return -1;
}

/* ------------------------------------------------------------------ */
/* IDNA / Punycode                                                     */
/* ------------------------------------------------------------------ */

#define G2M_PUNY_BASE 36
#define G2M_PUNY_TMIN 1
#define G2M_PUNY_TMAX 26
#define G2M_PUNY_SKEW 38
#define G2M_PUNY_DAMP 700
#define G2M_PUNY_INITIAL_BIAS 72
#define G2M_PUNY_INITIAL_N 128
#define G2M_PUNY_MAXINT 0x7fffffffU

struct g2m_idna_buf {
	char *data;
	size_t len;
	size_t cap;
};

static int g2m_idna_reserve(struct g2m_idna_buf *b, size_t extra)
{
	size_t need, cap;
	char *p;

	if (extra > SIZE_MAX - b->len - 1)
		return -1;
	need = b->len + extra + 1;
	if (need <= b->cap)
		return 0;
	cap = b->cap ? b->cap : 32;
	while (cap < need) {
		if (cap > SIZE_MAX / 2) {
			cap = need;
			break;
		}
		cap *= 2;
	}
	p = realloc(b->data, cap);
	if (p == NULL)
		return -1;
	b->data = p;
	b->cap = cap;
	return 0;
}

static int g2m_idna_append(struct g2m_idna_buf *b, const char *s, size_t n)
{
	if (g2m_idna_reserve(b, n) != 0)
		return -1;
	memcpy(b->data + b->len, s, n);
	b->len += n;
	b->data[b->len] = '\0';
	return 0;
}

static int g2m_idna_append_byte(struct g2m_idna_buf *b, char c)
{
	return g2m_idna_append(b, &c, 1);
}

static char g2m_puny_digit(uint32_t d)
{
	return d < 26 ? (char)('a' + d) : (char)('0' + (d - 26));
}

static int g2m_puny_digit_value(char c)
{
	if (c >= 'a' && c <= 'z')
		return c - 'a';
	if (c >= 'A' && c <= 'Z')
		return c - 'A';
	if (c >= '0' && c <= '9')
		return c - '0' + 26;
	return -1;
}

static uint32_t g2m_puny_adapt(uint32_t delta, uint32_t numpoints,
			      int firsttime)
{
	uint32_t k = 0;

	delta = firsttime ? delta / G2M_PUNY_DAMP : delta / 2;
	delta += delta / numpoints;
	while (delta > ((G2M_PUNY_BASE - G2M_PUNY_TMIN) * G2M_PUNY_TMAX) / 2) {
		delta /= G2M_PUNY_BASE - G2M_PUNY_TMIN;
		k += G2M_PUNY_BASE;
	}
	return k + (G2M_PUNY_BASE - G2M_PUNY_TMIN + 1) * delta
		/ (delta + G2M_PUNY_SKEW);
}

static int g2m_punycode_encode(const uint32_t *cp, size_t len, char *out,
			      size_t cap, size_t *outlen)
{
	size_t b = 0, h = 0, o = 0, j;
	uint32_t n = G2M_PUNY_INITIAL_N;
	uint32_t delta = 0;
	uint32_t bias = G2M_PUNY_INITIAL_BIAS;

	for (j = 0; j < len; j++)
		if (cp[j] < 0x80) {
			if (o >= cap)
				return -1;
			out[o++] = (char)cp[j];
			b++;
		}
	h = b;
	if (b > 0) {
		if (o >= cap)
			return -1;
		out[o++] = '-';
	}
	while (h < len) {
		uint32_t m = UINT32_MAX;

		for (j = 0; j < len; j++)
			if (cp[j] >= n && cp[j] < m)
				m = cp[j];
		if (m == UINT32_MAX)
			return -1;
		if ((uint64_t)(m - n) * (h + 1)
		    > (uint64_t)(G2M_PUNY_MAXINT - delta))
			return -1;
		delta += (m - n) * (uint32_t)(h + 1);
		n = m;
		for (j = 0; j < len; j++) {
			if (cp[j] < n) {
				if (delta == G2M_PUNY_MAXINT)
					return -1;
				delta++;
			}
			if (cp[j] == n) {
				uint32_t q = delta;
				uint32_t k;

				for (k = G2M_PUNY_BASE;; k += G2M_PUNY_BASE) {
					uint32_t t = k <= bias ? G2M_PUNY_TMIN
						: (k >= bias + G2M_PUNY_TMAX
						   ? G2M_PUNY_TMAX : k - bias);

					if (q < t)
						break;
					if (o >= cap)
						return -1;
					out[o++] = g2m_puny_digit(
						t + (q - t)
						% (G2M_PUNY_BASE - t));
					q = (q - t) / (G2M_PUNY_BASE - t);
				}
				if (o >= cap)
					return -1;
				out[o++] = g2m_puny_digit(q);
				bias = g2m_puny_adapt(delta,
						      (uint32_t)(h + 1),
						      h == b);
				delta = 0;
				h++;
			}
		}
		delta++;
		n++;
	}
	*outlen = o;
	return 0;
}

static int g2m_punycode_decode(const char *in, size_t len, uint32_t *out,
			       size_t cap, size_t *outlen)
{
	size_t o = 0, pos = 0, j;
	size_t delim = len;
	uint32_t n = G2M_PUNY_INITIAL_N;
	uint32_t i = 0;
	uint32_t bias = G2M_PUNY_INITIAL_BIAS;

	/* The last delimiter separates the literal (basic) part.  */
	for (j = 0; j < len; j++)
		if (in[j] == '-')
			delim = j;
	if (delim != len) {
		for (j = 0; j < delim; j++) {
			unsigned char c = (unsigned char)in[j];

			if (c >= 0x80 || o >= cap)
				return -1;
			out[o++] = c;
		}
		pos = delim + 1;
	}
	while (pos < len) {
		uint32_t oldi = i;
		uint32_t w = 1;
		uint32_t k;

		for (k = G2M_PUNY_BASE;; k += G2M_PUNY_BASE) {
			int digit;
			uint32_t t;

			if (pos >= len)
				return -1;
			digit = g2m_puny_digit_value(in[pos++]);
			if (digit < 0)
				return -1;
			if ((uint32_t)digit > (G2M_PUNY_MAXINT - i) / w)
				return -1;
			i += (uint32_t)digit * w;
			t = k <= bias ? G2M_PUNY_TMIN
				: (k >= bias + G2M_PUNY_TMAX
				   ? G2M_PUNY_TMAX : k - bias);
			if ((uint32_t)digit < t)
				break;
			if (w > G2M_PUNY_MAXINT / (G2M_PUNY_BASE - t))
				return -1;
			w *= G2M_PUNY_BASE - t;
		}
		if (i / (o + 1) > G2M_PUNY_MAXINT - n)
			return -1;
		bias = g2m_puny_adapt(i - oldi, (uint32_t)(o + 1), oldi == 0);
		n += i / (uint32_t)(o + 1);
		i %= (uint32_t)(o + 1);
		if (o >= cap)
			return -1;
		memmove(out + i + 1, out + i, (o - i) * sizeof(*out));
		out[i] = n;
		o++;
		i++;
	}
	*outlen = o;
	return 0;
}

static int g2m_utf8_decode(const char *s, size_t len, uint32_t *cp,
			   size_t *used)
{
	const unsigned char *p = (const unsigned char *)s;
	unsigned char c;
	uint32_t v;
	size_t n, i;

	if (len == 0)
		return -1;
	c = p[0];
	if (c < 0x80) {
		*cp = c;
		*used = 1;
		return 0;
	} else if ((c & 0xe0) == 0xc0) {
		n = 2;
		v = c & 0x1f;
		if (v < 2)
			return -1;
	} else if ((c & 0xf0) == 0xe0) {
		n = 3;
		v = c & 0x0f;
	} else if ((c & 0xf8) == 0xf0) {
		n = 4;
		v = c & 0x07;
	} else
		return -1;
	if (len < n)
		return -1;
	for (i = 1; i < n; i++) {
		if ((p[i] & 0xc0) != 0x80)
			return -1;
		v = (v << 6) | (p[i] & 0x3f);
	}
	if ((n == 2 && v < 0x80) || (n == 3 && v < 0x800)
	    || (n == 4 && v < 0x10000) || v > 0x10ffff
	    || (v >= 0xd800 && v <= 0xdfff))
		return -1;
	*cp = v;
	*used = n;
	return 0;
}

static int g2m_utf8_append(struct g2m_idna_buf *b, uint32_t cp)
{
	char tmp[4];
	size_t n;

	if (cp < 0x80) {
		tmp[0] = (char)cp;
		n = 1;
	} else if (cp < 0x800) {
		tmp[0] = (char)(0xc0 | (cp >> 6));
		tmp[1] = (char)(0x80 | (cp & 0x3f));
		n = 2;
	} else if (cp < 0x10000) {
		if (cp >= 0xd800 && cp <= 0xdfff)
			return -1;
		tmp[0] = (char)(0xe0 | (cp >> 12));
		tmp[1] = (char)(0x80 | ((cp >> 6) & 0x3f));
		tmp[2] = (char)(0x80 | (cp & 0x3f));
		n = 3;
	} else if (cp <= 0x10ffff) {
		tmp[0] = (char)(0xf0 | (cp >> 18));
		tmp[1] = (char)(0x80 | ((cp >> 12) & 0x3f));
		tmp[2] = (char)(0x80 | ((cp >> 6) & 0x3f));
		tmp[3] = (char)(0x80 | (cp & 0x3f));
		n = 4;
	} else
		return -1;
	return g2m_idna_append(b, tmp, n);
}

/*
 * Encode one non-ASCII label as an "xn--" ACE label.  Returns 0 on success,
 * -1 for an encoding error, -2 for an allocation failure.
 */
static int g2m_idna_encode_label(struct g2m_idna_buf *b, const char *label,
				 size_t len)
{
	uint32_t *cp;
	size_t ncp = 0, pos = 0, enc_cap, enclen;
	char *enc;
	int ret = -1;

	if (len > SIZE_MAX / sizeof(*cp))
		return -2;
	cp = malloc(len * sizeof(*cp));
	if (cp == NULL)
		return -2;
	while (pos < len) {
		size_t used;

		if (g2m_utf8_decode(label + pos, len - pos, &cp[ncp], &used)
		    != 0)
			goto out;
		ncp++;
		pos += used;
	}
	if (len > (SIZE_MAX - 32) / 8)
		goto out;
	enc_cap = len * 8 + 32;
	enc = malloc(enc_cap);
	if (enc == NULL) {
		ret = -2;
		goto out;
	}
	if (g2m_punycode_encode(cp, ncp, enc, enc_cap, &enclen) != 0) {
		free(enc);
		goto out;
	}
	if (g2m_idna_append(b, "xn--", 4) != 0
	    || g2m_idna_append(b, enc, enclen) != 0)
		ret = -2;
	else
		ret = 0;
	free(enc);
out:
	free(cp);
	return ret;
}

/* Decode one "xn--" ACE label.  Return 0, -1 (invalid) or -2 (memory). */
static int g2m_idna_decode_label(struct g2m_idna_buf *b, const char *label,
				size_t len)
{
	uint32_t *cp;
	size_t ncp = 0, i;
	int ret = 0;

	if (len == 0)
		return -1;
	if (len > SIZE_MAX / sizeof(*cp))
		return -2;
	cp = malloc(len * sizeof(*cp));
	if (cp == NULL)
		return -2;
	if (g2m_punycode_decode(label, len, cp, len, &ncp) != 0) {
		ret = -1;
		goto out;
	}
	for (i = 0; i < ncp; i++) {
		/* A surrogate or a value above U+10FFFF is invalid
		 * punycode, not an allocation failure: report it as such
		 * instead of letting g2m_utf8_append's shared -1 mean
		 * EAI_MEMORY. */
		if (cp[i] > 0x10ffff || (cp[i] >= 0xd800 && cp[i] <= 0xdfff)) {
			ret = -1;
			goto out;
		}
		if (g2m_utf8_append(b, cp[i]) != 0) {
			ret = -2;
			goto out;
		}
	}
out:
	free(cp);
	return ret;
}

static int g2m_idna_is_ascii(const char *s, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++)
		if ((unsigned char)s[i] >= 0x80)
			return 0;
	return 1;
}

G2M_EXPORT int __idna_to_dns_encoding(const char *name, char **result)
{
	struct g2m_idna_buf b = { NULL, 0, 0 };
	const char *p;
	int rc = 0;

	if (name == NULL || result == NULL)
		return EAI_IDN_ENCODE;

	/*
	 * glibc's fast path: an ASCII name is already in DNS encoding.
	 */
	if (g2m_idna_is_ascii(name, strlen(name))) {
		char *copy = strdup(name);

		if (copy == NULL)
			return EAI_MEMORY;
		*result = copy;
		return 0;
	}

	p = name;
	for (;;) {
		const char *dot = strchr(p, '.');
		size_t len = dot ? (size_t)(dot - p) : strlen(p);
		size_t label_start = b.len;

		if (len > 0) {
			if (g2m_idna_is_ascii(p, len)) {
				if (g2m_idna_append(&b, p, len) != 0) {
					rc = -2;
					break;
				}
			} else {
				int r = g2m_idna_encode_label(&b, p, len);

				if (r != 0) {
					rc = r;
					break;
				}
			}
		}
		/*
		 * RFC 1035 sizes: one label (ACE prefix included) is at
		 * most 63 octets and the whole name at most 255.  libidn2
		 * reports these as "too big" errors, which glibc maps to
		 * EAI_IDN_ENCODE; the ASCII fast path above is glibc's
		 * unchecked one.
		 */
		if (b.len - label_start > 63 || b.len > 255) {
			rc = -1;
			break;
		}
		if (dot == NULL)
			break;
		if (g2m_idna_append_byte(&b, '.') != 0) {
			rc = -2;
			break;
		}
		p = dot + 1;
	}

	if (rc != 0) {
		free(b.data);
		return rc == -2 ? EAI_MEMORY : EAI_IDN_ENCODE;
	}
	if (b.data == NULL) {
		b.data = strdup("");
		if (b.data == NULL)
			return EAI_MEMORY;
	}
	*result = b.data;
	return 0;
}

G2M_EXPORT int __idna_from_dns_encoding(const char *name, char **result)
{
	struct g2m_idna_buf b = { NULL, 0, 0 };
	const char *p;
	int rc = 0;

	if (name == NULL || result == NULL)
		return EAI_IDN_ENCODE;

	p = name;
	for (;;) {
		const char *dot = strchr(p, '.');
		size_t len = dot ? (size_t)(dot - p) : strlen(p);

		if (len >= 4 && strncasecmp(p, "xn--", 4) == 0) {
			int r = g2m_idna_decode_label(&b, p + 4, len - 4);

			if (r != 0) {
				rc = r;
				break;
			}
		} else if (len > 0) {
			if (g2m_idna_append(&b, p, len) != 0) {
				rc = -2;
				break;
			}
		}
		if (dot == NULL)
			break;
		if (g2m_idna_append_byte(&b, '.') != 0) {
			rc = -2;
			break;
		}
		p = dot + 1;
	}

	if (rc != 0) {
		free(b.data);
		return rc == -2 ? EAI_MEMORY : EAI_IDN_ENCODE;
	}
	if (b.data == NULL) {
		b.data = strdup("");
		if (b.data == NULL)
			return EAI_MEMORY;
	}
	*result = b.data;
	return 0;
}

/* ------------------------------------------------------------------ */
/* addseverity                                                         */
/* ------------------------------------------------------------------ */

/*
 * glibc keeps a linked list of severity classes for fmtmsg().  Only
 * severities above MM_INFO can be added, so the built-in classes never
 * change and a simple list of user entries is enough.  The string is owned
 * by the caller (glibc does not copy it either).  Passing NULL removes the
 * entry.
 */
struct g2m_severity {
	int severity;
	const char *string;
	struct g2m_severity *next;
};

static pthread_mutex_t g2m_severity_lock = PTHREAD_MUTEX_INITIALIZER;
static struct g2m_severity *g2m_severity_list;

G2M_EXPORT int addseverity(int severity, const char *string)
{
	struct g2m_severity *run, *prev = NULL;
	int result = MM_OK;

	if (severity <= MM_INFO) {
		errno = EINVAL;
		return MM_NOTOK;
	}

	pthread_mutex_lock(&g2m_severity_lock);
	for (run = g2m_severity_list; run != NULL; run = run->next) {
		if (run->severity == severity)
			break;
		prev = run;
	}

	if (run != NULL) {
		if (string != NULL)
			run->string = string;
		else {
			if (prev == NULL)
				g2m_severity_list = run->next;
			else
				prev->next = run->next;
			free(run);
		}
	} else if (string != NULL) {
		run = malloc(sizeof(*run));
		if (run == NULL)
			result = MM_NOTOK;
		else {
			run->severity = severity;
			run->string = string;
			run->next = g2m_severity_list;
			g2m_severity_list = run;
		}
	} else
		result = MM_NOTOK;
	pthread_mutex_unlock(&g2m_severity_lock);
	return result;
}

/* ------------------------------------------------------------------ */
/* Small legacy interfaces                                             */
/* ------------------------------------------------------------------ */

G2M_EXPORT void cfree(void *ptr)
{
	free(ptr);
}

G2M_EXPORT int dysize(int year)
{
	int leap = (year % 4 == 0 && (year % 100 != 0 || year % 400 == 0));

	return leap ? 366 : 365;
}

G2M_EXPORT int modify_ldt(int func, void *ptr, unsigned long bytecount)
{
#ifdef SYS_modify_ldt
	long r = syscall(SYS_modify_ldt, func, ptr, bytecount);
	int ir;

	/*
	 * The kernel's modify_ldt returns a 32-bit int which is
	 * zero-extended in %rax (for example -ENOSYS becomes 0xffffffda), so
	 * neither the generic syscall() wrapper nor a plain 64-bit sign check
	 * recognises the error.  Narrow to int and set errno ourselves.
	 */
	if (r == -1)
		return -1;
	ir = (int)r;
	if (ir < 0 && ir >= -4095) {
		errno = -ir;
		return -1;
	}
	return ir;
#else
	(void)func;
	(void)ptr;
	(void)bytecount;
	errno = ENOSYS;
	return -1;
#endif
}

G2M_EXPORT int __sysctl(int *name, int nlen, void *oldval,
			size_t *oldlenp, void *newval, size_t newlen)
{
	(void)name;
	(void)nlen;
	(void)oldval;
	(void)oldlenp;
	(void)newval;
	(void)newlen;
	/* sysctl(2) was removed from Linux; glibc returns ENOSYS.  */
	errno = ENOSYS;
	return -1;
}

G2M_EXPORT char *__strtok_r_1c(char *s, char delim, char **save_ptr)
{
	char *token;

	if (s == NULL)
		s = *save_ptr;
	while (*s != '\0' && *s == delim)
		s++;
	if (*s == '\0') {
		*save_ptr = s;
		return NULL;
	}
	token = s;
	while (*s != '\0' && *s != delim)
		s++;
	if (*s != '\0')
		*s++ = '\0';
	*save_ptr = s;
	return token;
}

G2M_EXPORT size_t __mbrtowc(wchar_t *pwc, const char *s, size_t n,
			    mbstate_t *ps)
{
	return mbrtowc(pwc, s, n, ps);
}

/* ------------------------------------------------------------------ */
/* DNS name helpers                                                    */
/* ------------------------------------------------------------------ */

#ifndef NS_MAXDNAME
#define NS_MAXDNAME 1025
#endif

G2M_EXPORT int __libc_ns_makecanon(const char *src, char *dst,
				  size_t dstsize)
{
	size_t n = strlen(src);

	/* Room for the name, one appended dot and the terminator.  */
	if (dstsize < 2 || n > dstsize - 2) {
		errno = EMSGSIZE;
		return -1;
	}
	memcpy(dst, src, n + 1);
	while (n >= 1U && dst[n - 1] == '.') {
		if (n >= 2U && dst[n - 2] == '\\'
		    && (n < 3U || dst[n - 3] != '\\'))
			break;
		dst[--n] = '\0';
	}
	dst[n++] = '.';
	dst[n] = '\0';
	return 0;
}

G2M_EXPORT int __libc_ns_samename(const char *a, const char *b)
{
	char ta[NS_MAXDNAME], tb[NS_MAXDNAME];

	if (__libc_ns_makecanon(a, ta, sizeof ta) < 0
	    || __libc_ns_makecanon(b, tb, sizeof tb) < 0)
		return -1;
	return strcasecmp(ta, tb) == 0 ? 1 : 0;
}

/* ------------------------------------------------------------------ */
/* SysV message queues                                                 */
/* ------------------------------------------------------------------ */

G2M_EXPORT int __libc_msgrcv(int msqid, void *msgp, size_t msgsz,
			     long msgtyp, int msgflg)
{
#ifdef SYS_msgrcv
	return (int)syscall(SYS_msgrcv, msqid, msgp, msgsz, msgtyp, msgflg);
#else
	return (int)msgrcv(msqid, msgp, msgsz, msgtyp, msgflg);
#endif
}

G2M_EXPORT int __libc_msgsnd(int msqid, const void *msgp, size_t msgsz,
			     int msgflg)
{
#ifdef SYS_msgsnd
	return (int)syscall(SYS_msgsnd, msqid, msgp, msgsz, msgflg);
#else
	return (int)msgsnd(msqid, msgp, msgsz, msgflg);
#endif
}

/* ------------------------------------------------------------------ */
/* RPC odds and ends                                                   */
/* ------------------------------------------------------------------ */

/*
 * The RPC types are private to rpc_compat.c, but the wrappers below only
 * need pointers and a timeval, so declare what is used.  The timeval is
 * passed by value and must have the caller's layout: glibc i386 is time32
 * (two 32-bit longs, 8 bytes) while musl's is 16 bytes.  Must match
 * g2m_rpc_timeval in rpc_compat.c.
 */
typedef struct CLIENT CLIENT;

#if G2M_WORDSIZE == 64 || G2M_TIME_BITS == 64
typedef struct timeval g2m_rpc_timeval;
#else
typedef struct {
	int32_t tv_sec;
	int32_t tv_usec;
} g2m_rpc_timeval;
#endif

extern CLIENT *clntudp_bufcreate(struct sockaddr_in *, unsigned long,
				 unsigned long, g2m_rpc_timeval, int *,
				 unsigned int, unsigned int);
extern unsigned short pmap_getport(struct sockaddr_in *, unsigned long,
				   unsigned long, unsigned int);

G2M_EXPORT CLIENT *__libc_clntudp_bufcreate(struct sockaddr_in *raddr,
					   unsigned long program,
					   unsigned long version,
					   g2m_rpc_timeval wait, int *sockp,
					   unsigned int sendsz,
					   unsigned int recvsz)
{
	return clntudp_bufcreate(raddr, program, version, wait, sockp,
				sendsz, recvsz);
}

G2M_EXPORT unsigned short __libc_rpc_getport(struct sockaddr_in *address,
					     unsigned long program,
					     unsigned long version,
					     unsigned int protocol,
					     int timeout_sec,
					     int timeout_usec)
{
	(void)timeout_sec;
	(void)timeout_usec;
	return pmap_getport(address, program, version, protocol);
}

/*
 * _seterr_reply: this mirrors the layout of glibc's <rpc/rpc_msg.h> and
 * <rpc/clnt.h> structures (checked against rpc_compat.c, which asserts the
 * same sizes against the glibc headers).
 */
struct g2m_opaque_auth {
	int oa_flavor;
	char *oa_base;
	unsigned int oa_length;
};

struct g2m_rpc_msg {
	unsigned long rm_xid;
	int rm_direction;
	union {
		struct {
			unsigned long cb_rpcvers;
			unsigned long cb_prog;
			unsigned long cb_vers;
			unsigned long cb_proc;
			struct g2m_opaque_auth cb_cred;
			struct g2m_opaque_auth cb_verf;
		} RM_cmb;
		struct {
			int rp_stat;
			union {
				struct {
					struct g2m_opaque_auth ar_verf;
					int ar_stat;
					union {
						struct {
							unsigned long low;
							unsigned long high;
						} AR_versions;
						struct {
							char *where;
							void *proc;
						} AR_results;
					} ru;
				} RP_ar;
				struct {
					int rj_stat;
					union {
						struct {
							unsigned long low;
							unsigned long high;
						} RJ_versions;
						int RJ_why;
					} ru;
				} RP_dr;
			} ru;
		} RM_rmb;
	} ru;
};

struct g2m_rpc_err {
	int re_status;
	union {
		int RE_errno;
		int RE_why;
		struct {
			unsigned long low;
			unsigned long high;
		} RE_vers;
		struct {
			long s1;
			long s2;
		} RE_lb;
	} ru;
};

#if G2M_WORDSIZE == 64
_Static_assert(sizeof(struct g2m_rpc_msg) == 96, "glibc x86-64 rpc_msg layout");
_Static_assert(sizeof(struct g2m_rpc_err) == 24, "glibc x86-64 rpc_err layout");
_Static_assert(offsetof(struct g2m_rpc_msg, ru) == 16,
	       "glibc x86-64 rpc_msg layout");
_Static_assert(offsetof(struct g2m_rpc_msg,
			ru.RM_rmb.ru.RP_ar.ar_stat) == 48,
	       "glibc x86-64 rpc_msg layout");
_Static_assert(offsetof(struct g2m_rpc_msg, ru.RM_rmb.ru.RP_ar.ru) == 56,
	       "glibc x86-64 rpc_msg layout");
#else
/*
 * i386 (sunrpc/rpc/rpc_msg.h, rpc/clnt.h): u_long, pointers and enums are
 * 4 bytes.  rpc_msg is 48 (ru at 8, ar_stat at 24, ar.ru at 28); rpc_err
 * is 12 (status plus a two-long union).
 */
_Static_assert(sizeof(struct g2m_rpc_msg) == 48, "glibc i386 rpc_msg layout");
_Static_assert(sizeof(struct g2m_rpc_err) == 12, "glibc i386 rpc_err layout");
_Static_assert(offsetof(struct g2m_rpc_msg, ru) == 8,
	       "glibc i386 rpc_msg layout");
_Static_assert(offsetof(struct g2m_rpc_msg,
			ru.RM_rmb.ru.RP_ar.ar_stat) == 24,
	       "glibc i386 rpc_msg layout");
_Static_assert(offsetof(struct g2m_rpc_msg, ru.RM_rmb.ru.RP_ar.ru) == 28,
	       "glibc i386 rpc_msg layout");
#endif

enum {
	G2M_RPC_SUCCESS = 0,
	G2M_RPC_VERSMISMATCH = 6,
	G2M_RPC_AUTHERROR = 7,
	G2M_RPC_PROGUNAVAIL = 8,
	G2M_RPC_PROGVERSMISMATCH = 9,
	G2M_RPC_PROCUNAVAIL = 10,
	G2M_RPC_CANTDECODEARGS = 11,
	G2M_RPC_SYSTEMERROR = 12,
	G2M_RPC_FAILED = 16
};

enum {
	G2M_MSG_ACCEPTED = 0,
	G2M_MSG_DENIED = 1
};

enum {
	G2M_SUCCESS = 0,
	G2M_PROG_UNAVAIL = 1,
	G2M_PROG_MISMATCH = 2,
	G2M_PROC_UNAVAIL = 3,
	G2M_GARBAGE_ARGS = 4,
	G2M_SYSTEM_ERR = 5
};

enum {
	G2M_RPC_MISMATCH = 0,
	G2M_AUTH_ERROR = 1
};

static void g2m_rpc_accepted(int acpt_stat, struct g2m_rpc_err *error)
{
	switch (acpt_stat) {
	case G2M_PROG_UNAVAIL:
		error->re_status = G2M_RPC_PROGUNAVAIL;
		return;
	case G2M_PROG_MISMATCH:
		error->re_status = G2M_RPC_PROGVERSMISMATCH;
		return;
	case G2M_PROC_UNAVAIL:
		error->re_status = G2M_RPC_PROCUNAVAIL;
		return;
	case G2M_GARBAGE_ARGS:
		error->re_status = G2M_RPC_CANTDECODEARGS;
		return;
	case G2M_SYSTEM_ERR:
		error->re_status = G2M_RPC_SYSTEMERROR;
		return;
	case G2M_SUCCESS:
		error->re_status = G2M_RPC_SUCCESS;
		return;
	}
	error->re_status = G2M_RPC_FAILED;
	error->ru.RE_lb.s1 = (long)G2M_MSG_ACCEPTED;
	error->ru.RE_lb.s2 = (long)acpt_stat;
}

static void g2m_rpc_rejected(int rjct_stat, struct g2m_rpc_err *error)
{
	switch (rjct_stat) {
	case G2M_RPC_MISMATCH:
		error->re_status = G2M_RPC_VERSMISMATCH;
		return;
	case G2M_AUTH_ERROR:
		error->re_status = G2M_RPC_AUTHERROR;
		return;
	default:
		error->re_status = G2M_RPC_FAILED;
		error->ru.RE_lb.s1 = (long)G2M_MSG_DENIED;
		error->ru.RE_lb.s2 = (long)rjct_stat;
		return;
	}
}

G2M_EXPORT void _seterr_reply(struct g2m_rpc_msg *msg,
			      struct g2m_rpc_err *error)
{
	switch (msg->ru.RM_rmb.rp_stat) {
	case G2M_MSG_ACCEPTED:
		if (msg->ru.RM_rmb.ru.RP_ar.ar_stat == G2M_SUCCESS) {
			error->re_status = G2M_RPC_SUCCESS;
			return;
		}
		g2m_rpc_accepted(msg->ru.RM_rmb.ru.RP_ar.ar_stat, error);
		break;
	case G2M_MSG_DENIED:
		g2m_rpc_rejected(msg->ru.RM_rmb.ru.RP_dr.rj_stat, error);
		break;
	default:
		error->re_status = G2M_RPC_FAILED;
		error->ru.RE_lb.s1 = (long)msg->ru.RM_rmb.rp_stat;
		break;
	}
	switch (error->re_status) {
	case G2M_RPC_VERSMISMATCH:
		error->ru.RE_vers.low =
			msg->ru.RM_rmb.ru.RP_dr.ru.RJ_versions.low;
		error->ru.RE_vers.high =
			msg->ru.RM_rmb.ru.RP_dr.ru.RJ_versions.high;
		break;
	case G2M_RPC_AUTHERROR:
		error->ru.RE_why = msg->ru.RM_rmb.ru.RP_dr.ru.RJ_why;
		break;
	case G2M_RPC_PROGVERSMISMATCH:
		error->ru.RE_vers.low =
			msg->ru.RM_rmb.ru.RP_ar.ru.AR_versions.low;
		error->ru.RE_vers.high =
			msg->ru.RM_rmb.ru.RP_ar.ru.AR_versions.high;
		break;
	default:
		break;
	}
}

/* ------------------------------------------------------------------ */
/* __ivaliduser                                                        */
/* ------------------------------------------------------------------ */

/*
 * Conservative replacement for glibc's old hosts.equiv/.rhosts line
 * checker.  Only a literal numeric IPv4 address is accepted as the host
 * (there is no reverse DNS here), and only a matching remote user is
 * accepted on a "host user" line.  A bare "host" line is accepted only
 * when the remote and local user names are identical.  Netgroup, NIS,
 * wildcard and negation entries never grant access.
 *
 * The raddr argument is uint32_t in glibc's rcmd.c; it is an IPv4 address
 * in network byte order.
 */
G2M_EXPORT int __ivaliduser(FILE *hostf, uint32_t raddr, const char *luser,
			    const char *ruser)
{
	struct in_addr in;
	char numeric[INET_ADDRSTRLEN];
	char *line = NULL;
	size_t cap = 0;
	int ret = -1;

	if (hostf == NULL || luser == NULL || ruser == NULL)
		return -1;
	in.s_addr = raddr;
	if (inet_ntop(AF_INET, &in, numeric, sizeof numeric) == NULL)
		return -1;

	while (getline(&line, &cap, hostf) > 0) {
		char *tok[3];
		char *p = line;
		char *hash = strchr(p, '#');
		int nt = 0;

		if (hash != NULL)
			*hash = '\0';
		while (nt < 3) {
			while (*p && isspace((unsigned char)*p))
				p++;
			if (!*p)
				break;
			tok[nt++] = p;
			while (*p && !isspace((unsigned char)*p))
				p++;
			if (*p)
				*p++ = '\0';
		}
		if (nt == 0)
			continue;
		/* Only literal numeric addresses may grant access.  */
		if (strcmp(tok[0], numeric) != 0)
			continue;
		if (nt >= 2) {
			if (strcmp(tok[1], ruser) == 0) {
				ret = 0;
				break;
			}
			continue;
		}
		if (strcmp(ruser, luser) == 0) {
			ret = 0;
			break;
		}
	}
	free(line);
	return ret;
}

/* ------------------------------------------------------------------ */
/* _obstack compatibility object                                       */
/* ------------------------------------------------------------------ */

/*
 * glibc exports this pointer (struct obstack *_obstack_compat) under the
 * name _obstack for very old obstack users that did not pass an obstack
 * themselves.  It starts out NULL; nothing in the modern API uses it.
 */
G2M_EXPORT struct obstack *_obstack = NULL;

/* ------------------------------------------------------------------ */
/* Profiling hooks                                                     */
/* ------------------------------------------------------------------ */

/*
 * Profiling is not recorded.  These hooks exist so that -pg binaries and
 * profiled shared objects resolve, but the call graph is lost.  The flat
 * histogram implemented in gmon.c is unaffected.
 */
G2M_EXPORT void _mcount(void)
{
}

G2M_EXPORT void mcount(void)
{
}

G2M_EXPORT void _dl_mcount_wrapper(void *selfpc)
{
	(void)selfpc;
	_mcount();
}

/* ------------------------------------------------------------------ */
/* Float128 wide-character conversion                                   */
/* ------------------------------------------------------------------ */

/*
 * binary128 is x86-64 only in this shim: on i386 the libgcc tf
 * soft-float helpers needed for _Float128 conversions are unavailable
 * to the port (see src/lib/float128_math.c).
 */
#if defined(__x86_64__)
extern _Float128 wcstof128(const wchar_t *__restrict,
			  wchar_t **__restrict);

G2M_EXPORT _Float128 __wcstof128_internal(const wchar_t *nptr,
					  wchar_t **endptr, int group)
{
	/* The shim has no thousands-separator handling; group is ignored. */
	(void)group;
	return wcstof128(nptr, endptr);
}
#endif
