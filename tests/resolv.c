/* SPDX-License-Identifier: LGPL-3.0-or-later */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <arpa/nameser.h>
#include <dlfcn.h>
#include <errno.h>
#include <netinet/in.h>
#include <resolv.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

/* Private glibc-compatibility entry points implemented by the shim.  */
extern int __libc_res_hnok(const char *);
extern int __libc_res_dnok(const char *);
extern struct sockaddr *__res_get_nsaddr(struct __res_state *, unsigned int);
extern void __res_iclose(struct __res_state *, int);
extern __thread struct __res_state *__resp;
extern int __libc_dn_expand(const unsigned char *, const unsigned char *,
			   const unsigned char *, char *, int);
extern int __libc_dn_skipname(const unsigned char *, const unsigned char *);

/* The __res_* / __dn_* compat aliases live in libresolv.so.2 in glibc,
   which is not part of the test link, so resolve them with dlsym at
   runtime instead.  */
typedef int (*name_check_fn)(const char *);
typedef int (*dn_comp_fn)(const char *, unsigned char *, int,
			  unsigned char **, unsigned char **);
typedef int (*dn_expand_fn)(const unsigned char *, const unsigned char *,
			    const unsigned char *, char *, int);
typedef int (*dn_skipname_fn)(const unsigned char *,
			      const unsigned char *);
typedef int (*nmkquery_fn)(struct __res_state *, int, const char *, int, int,
			   const unsigned char *, int, const unsigned char *,
			   unsigned char *, int);

static name_check_fn p_res_hnok, p_res_dnok, p_res_mailok, p_res_ownok;
static dn_comp_fn p_dn_comp;
static dn_expand_fn p_dn_expand;
static dn_skipname_fn p_dn_skipname;
static nmkquery_fn p_res_nmkquery;
typedef const char *(*hostalias_fn)(void *, const char *, char *, size_t);
static hostalias_fn p_hostalias;

extern int __libc_res_nameinquery(const char *, int, int,
				  const unsigned char *,
				  const unsigned char *);
extern int __libc_res_queriesmatch(const unsigned char *,
				   const unsigned char *,
				   const unsigned char *,
				   const unsigned char *);

struct resolv_context;
extern struct resolv_context *__resolv_context_get(void);
extern struct resolv_context *__resolv_context_get_preinit(void);
extern struct resolv_context *
__resolv_context_get_override(struct __res_state *);
extern void __resolv_context_put(struct resolv_context *);
extern int __res_nopt(struct resolv_context *, int, unsigned char *, int, int);

static int failures;

#define CHECK(cond) \
	do { \
		if (!(cond)) { \
			printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			failures++; \
		} \
	} while (0)

/* Like CHECK, but only call FN if the (weak) symbol was resolved.  */
#define CHECK_FN(fn, cond) \
	do { \
		if ((fn) == NULL) { \
			printf("FAIL %s:%d: %s missing\n", \
			       __FILE__, __LINE__, #fn); \
			failures++; \
		} else { \
			CHECK(cond); \
		} \
	} while (0)

static void
load_private(void)
{
	p_res_hnok = (name_check_fn)dlsym(RTLD_DEFAULT, "__res_hnok");
	p_res_dnok = (name_check_fn)dlsym(RTLD_DEFAULT, "__res_dnok");
	p_res_mailok = (name_check_fn)dlsym(RTLD_DEFAULT, "__res_mailok");
	p_res_ownok = (name_check_fn)dlsym(RTLD_DEFAULT, "__res_ownok");
	p_dn_comp = (dn_comp_fn)dlsym(RTLD_DEFAULT, "__dn_comp");
	p_dn_expand = (dn_expand_fn)dlsym(RTLD_DEFAULT, "__dn_expand");
	p_dn_skipname = (dn_skipname_fn)dlsym(RTLD_DEFAULT, "__dn_skipname");
	p_res_nmkquery =
		(nmkquery_fn)dlsym(RTLD_DEFAULT, "__res_nmkquery");
	p_hostalias =
		(hostalias_fn)dlsym(RTLD_DEFAULT, "__res_context_hostalias");
}

static void
check_name(const char *name, int hnok, int dnok, int mailok, int ownok)
{
	CHECK(res_hnok(name) == hnok);
	CHECK_FN(p_res_hnok, p_res_hnok(name) == hnok);
	CHECK(__libc_res_hnok(name) == hnok);
	CHECK(res_dnok(name) == dnok);
	CHECK_FN(p_res_dnok, p_res_dnok(name) == dnok);
	CHECK(__libc_res_dnok(name) == dnok);
	CHECK(res_mailok(name) == mailok);
	CHECK_FN(p_res_mailok, p_res_mailok(name) == mailok);
	CHECK(res_ownok(name) == ownok);
	CHECK_FN(p_res_ownok, p_res_ownok(name) == ownok);
}

/* Return the wire-format length of an uncompressed encoded name.  */
static int
wire_length(const unsigned char *p)
{
	int n = 0;

	while (p[n] != 0)
		n += p[n] + 1;
	return n + 1;
}

static void
test_ns_name(void)
{
	static const char *const names[] = {
		"www.example.com",
		"a\\.b.example",
		".",
		"foo_bar.example.com",
	};
	unsigned char wire[NS_MAXCDNAME], wire2[NS_MAXCDNAME];
	char text[NS_MAXDNAME];
	size_t i;

	for (i = 0; i < sizeof names / sizeof names[0]; i++) {
		int n = ns_name_pton(names[i], wire, sizeof wire);
		int t;

		CHECK(n >= 0);
		t = ns_name_ntop(wire, text, sizeof text);
		CHECK(t > 0);
		CHECK(ns_name_pton(text, wire2, sizeof wire2) >= 0);
		CHECK(wire_length(wire) == wire_length(wire2));
		CHECK(memcmp(wire, wire2, (size_t)wire_length(wire)) == 0);
	}

	/* Numeric escape produces the same label as a quoted dot.  */
	CHECK(ns_name_pton("a\\046b.example", wire, sizeof wire) >= 0);
	CHECK(ns_name_ntop(wire, text, sizeof text) > 0);
	CHECK(strcmp(text, "a\\.b.example") == 0);

	/* Maximal 255-byte name: 63 + 63 + 63 + 61 labels.  */
	{
		char maxname[300];
		int pos = 0, j;

		for (j = 0; j < 3; j++) {
			memset(maxname + pos, 'a' + j, 63);
			pos += 63;
			maxname[pos++] = '.';
		}
		memset(maxname + pos, 'z', 61);
		pos += 61;
		maxname[pos++] = '.';
		maxname[pos] = '\0';
		CHECK(pos == 254);
		CHECK(ns_name_pton(maxname, wire, sizeof wire) == 1);
		CHECK(wire_length(wire) == 255);
		CHECK(ns_name_ntop(wire, text, sizeof text) > 0);
		CHECK(ns_name_pton(text, wire2, sizeof wire2) == 0);
		CHECK(wire_length(wire2) == 255);
		CHECK(memcmp(wire, wire2, 255) == 0);
	}

	/* Overlong label is rejected.  */
	{
		char bad[80];

		memset(bad, 'x', 64);
		bad[64] = '\0';
		CHECK(ns_name_pton(bad, wire, sizeof wire) < 0);
	}

	/* A zero-sized output buffer is rejected before the root label's
	   terminator is written past it.  */
	{
		unsigned char tiny[1];
		int n = ns_name_pton("example.com", wire, sizeof wire);
		int wl;

		CHECK(n >= 0);
		wl = wire_length(wire);
		errno = 0;
		CHECK(ns_name_unpack(wire, wire + wl, wire, tiny, 0) < 0);
		CHECK(errno == EMSGSIZE);
	}
}

static void
test_ns_name_compress(void)
{
	unsigned char msg[512];
	const unsigned char *dnptrs[10];
	const unsigned char **lastdnptr = dnptrs + 10;
	char out[NS_MAXDNAME];
	int n1, n2, n;

	memset(msg, 0, sizeof msg);
	dnptrs[0] = msg;
	dnptrs[1] = NULL;
	n1 = ns_name_compress("www.example.com", msg, sizeof msg,
			      dnptrs, lastdnptr);
	CHECK(n1 > 0);

	n2 = ns_name_compress("mail.example.com", msg + n1, sizeof msg - n1,
			      dnptrs, lastdnptr);
	CHECK(n2 > 0);
	/* "mail" label plus a compression pointer, not 18 bytes.  */
	CHECK(n2 < 18);
	/* The tail must be a compression pointer.  */
	CHECK((msg[n1 + 5] & NS_CMPRSFLGS) == NS_CMPRSFLGS);

	n = ns_name_uncompress(msg, msg + n1 + n2, msg + n1, out, sizeof out);
	CHECK(n == n2);
	CHECK(strcmp(out, "mail.example.com") == 0);

	/* __ns_name_uncompress is the shim's internal alias.  */
	{
		extern int __ns_name_uncompress(const unsigned char *,
						const unsigned char *,
						const unsigned char *, char *,
						size_t);
		n = __ns_name_uncompress(msg, msg + n1 + n2, msg + n1, out,
					 sizeof out);
		CHECK(n == n2);
		CHECK(strcmp(out, "mail.example.com") == 0);
	}
}

static void
test_dn(void)
{
	unsigned char buf[256];
	unsigned char *dnptrs[10];
	char out[NS_MAXDNAME];
	int n, m;

	memset(buf, 0, sizeof buf);
	dnptrs[0] = buf;
	dnptrs[1] = NULL;
	n = -1;
	CHECK_FN(p_dn_comp,
		 (n = p_dn_comp("foo.example.com", buf, sizeof buf,
				dnptrs, dnptrs + 10)) > 0);

	if (n > 0) {
		CHECK_FN(p_dn_expand,
			 (m = p_dn_expand(buf, buf + n, buf, out,
					  sizeof out)) == n);
		CHECK(strcmp(out, "foo.example.com") == 0);

		CHECK_FN(p_dn_skipname, p_dn_skipname(buf, buf + n) == n);
		CHECK(__libc_dn_skipname(buf, buf + n) == n);
		CHECK(__libc_dn_expand(buf, buf + n, buf, out, sizeof out) == n);
		CHECK(strcmp(out, "foo.example.com") == 0);
	}

	/* The public musl entry points round-trip the same name.  */
	memset(buf, 0, sizeof buf);
	dnptrs[0] = buf;
	dnptrs[1] = NULL;
	n = dn_comp("bar.example.com", buf, sizeof buf, dnptrs, dnptrs + 10);
	CHECK(n > 0);
	m = dn_expand(buf, buf + n, buf, out, sizeof out);
	CHECK(m == n);
	CHECK(strcmp(out, "bar.example.com") == 0);
	CHECK(dn_skipname(buf, buf + n) == n);
}

static void
test_name_checks(void)
{
	check_name("example.com", 1, 1, 1, 1);
	check_name("example.com.", 1, 1, 1, 1);
	check_name("foo_bar.example.com", 1, 1, 1, 1);
	check_name("-foo.example.com", 0, 1, 1, 0);
	check_name("foo..example.com", 0, 0, 0, 0);
	check_name("exa$mple.com", 0, 1, 1, 0);
	check_name("user@example.com", 0, 1, 1, 0);
	check_name("user@example", 0, 1, 0, 0);
	check_name("user@example.com.", 0, 1, 1, 0);
	check_name("a b", 0, 0, 0, 0);
	check_name("*", 0, 1, 0, 1);
	/* mailok only validates the tail after the first label.  */
	check_name("*.example.com", 0, 1, 1, 1);
	check_name(".", 1, 1, 1, 1);
	check_name("", 1, 1, 1, 1);
	check_name("host", 1, 1, 0, 1);
}

static void
test_nsaddr(void)
{
	struct __res_state *st = __res_state();
	struct sockaddr *sa;
	static struct sockaddr_in6 v6;
	struct in6_addr loopback;

	CHECK(st != NULL);
	memset(st, 0, sizeof *st);
	st->nscount = 1;
	st->nsaddr_list[0].sin_family = AF_INET;
	st->nsaddr_list[0].sin_port = htons(53);
	st->nsaddr_list[0].sin_addr.s_addr = htonl(0x7f000001);

	sa = __res_get_nsaddr(st, 0);
	CHECK(sa == (struct sockaddr *)(void *)&st->nsaddr_list[0]);
	CHECK(((struct sockaddr_in *)sa)->sin_addr.s_addr ==
	      htonl(0x7f000001));

	/* An IPv6 address stored only in the extended area is returned
	   directly.  */
	memset(&v6, 0, sizeof v6);
	v6.sin6_family = AF_INET6;
	v6.sin6_port = htons(53);
	inet_pton(AF_INET6, "::1", &loopback);
	v6.sin6_addr = loopback;
	st->nsaddr_list[0].sin_family = 0;
	st->_u._ext.nsaddrs[0] = &v6;
	sa = __res_get_nsaddr(st, 0);
	CHECK(sa == (struct sockaddr *)(void *)&v6);
	CHECK(((struct sockaddr_in6 *)sa)->sin6_port == htons(53));

	st->_u._ext.nsaddrs[0] = NULL;
	st->nscount = 0;

	/* Closing an uninitialized state must not close stdin.  */
	memset(st, 0, sizeof *st);
	st->_vcsock = -1;
	__res_iclose(st, 1);
}

/*
 * glibc also exports the classic res_search entry point under its internal
 * double-underscore name.  Use an over-long name so both functions fail in
 * query construction, without touching the network.
 */
static void
test_res_search_alias(void)
{
	typedef int (*res_search_fn)(const char *, int, int,
				     unsigned char *, int);
	res_search_fn p_res_search;
	unsigned char answer[512];
	char bad[NS_MAXDNAME + 8];
	int a, b;

	p_res_search = (res_search_fn)dlsym(RTLD_DEFAULT, "__res_search");
	CHECK(p_res_search != NULL);
	if (!p_res_search)
		return;
	memset(bad, 'a', sizeof bad - 1);
	bad[sizeof bad - 1] = '\0';
	errno = 0;
	a = res_search(bad, ns_c_in, ns_t_a, answer, sizeof answer);
	errno = 0;
	b = p_res_search(bad, ns_c_in, ns_t_a, answer, sizeof answer);
	CHECK(a == b);
	CHECK(a == -1);
}

static void
test_context(void)
{
	struct resolv_context *ctx;
	struct __res_state local;

	ctx = __resolv_context_get();
	CHECK(ctx != NULL);
	__resolv_context_put(ctx);

	ctx = __resolv_context_get_preinit();
	CHECK(ctx != NULL);
	__resolv_context_put(ctx);

	memset(&local, 0, sizeof local);
	ctx = __resolv_context_get_override(&local);
	CHECK(ctx != NULL);
	__resolv_context_put(ctx);

	/* NULL is explicitly tolerated by glibc as well.  */
	__resolv_context_put(NULL);

	CHECK(__resp != NULL);
	CHECK(__resp == __res_state());
}

/* Build a minimal DNS query for NAME/TYPE/CLASS.  Returns the length.  */
static int
make_query(unsigned char *buf, int buflen, const char *name, int type,
	   int class)
{
	unsigned char *hp = buf;
	unsigned char *p = buf + HFIXEDSZ;
	int n;

	if (buflen < HFIXEDSZ + QFIXEDSZ)
		return -1;
	memset(buf, 0, (size_t)buflen);
	NS_PUT16(0x1234, hp);
	NS_PUT16(0x0100, hp);
	NS_PUT16(1, hp);
	NS_PUT16(0, hp);
	NS_PUT16(0, hp);
	NS_PUT16(0, hp);

	n = dn_comp(name, p, buflen - HFIXEDSZ, NULL, NULL);
	if (n < 0)
		return -1;
	p += n;
	if (p + QFIXEDSZ > buf + buflen)
		return -1;
	NS_PUT16(type, p);
	NS_PUT16(class, p);
	return (int)(p - buf);
}

static void
test_query_helpers(void)
{
	unsigned char q1[512], q2[512], q3[512];
	_Alignas(unsigned short) unsigned char storage[513];
	int n1 = make_query(q1, sizeof q1, "example.com", ns_t_a, ns_c_in);
	int n2 = make_query(q2, sizeof q2, "example.com", ns_t_a, ns_c_in);
	int n3 = make_query(q3, sizeof q3, "other.com", ns_t_a, ns_c_in);

	CHECK(n1 > 0);
	CHECK(n2 == n1);
	CHECK(n3 > 0);

	CHECK(__libc_res_nameinquery("example.com", ns_c_in, ns_t_a,
				     q1, q1 + n1) == 1);
	CHECK(__libc_res_nameinquery("other.com", ns_c_in, ns_t_a,
				     q1, q1 + n1) == 0);
	CHECK(__libc_res_queriesmatch(q1, q1 + n1, q2, q2 + n2) == 1);
	CHECK(__libc_res_queriesmatch(q1, q1 + n1, q3, q3 + n3) == 0);
	if (n2 > 0) {
		unsigned char *unaligned = storage + 1;

		memcpy(unaligned, q2, (size_t)n2);
		CHECK(__libc_res_queriesmatch(q1, q1 + n1,
					      unaligned, unaligned + n2) == 1);
		CHECK(__libc_res_queriesmatch(q1, q1 + n1,
					      unaligned, unaligned + n2 - 1) == -1);
		CHECK(__libc_res_nameinquery("example.com", ns_t_a, ns_c_in,
					     unaligned, unaligned + 4) == -1);
	}

	/* EDNS0 OPT record.  */
	{
		struct resolv_context *ctx = __resolv_context_get();
		int m;

		CHECK(ctx != NULL);
		m = __res_nopt(ctx, n1, q1, sizeof q1, 512);
		CHECK(m == n1 + 11);
		CHECK(q1[10] == 0 && q1[11] == 1);
		CHECK(q1[n1] == 0);
		CHECK(q1[n1 + 1] == 0 && q1[n1 + 2] == 41);
		__resolv_context_put(ctx);
	}
}

/* Length of the wire-format name at P (bounded by EOM), or -1.  */
static int
wire_name_len(const unsigned char *p, const unsigned char *eom)
{
	const unsigned char *start = p;

	while (p < eom) {
		unsigned int n = *p++;

		if (n == 0)
			return (int)(p - start);
		if ((n & NS_CMPRSFLGS) == NS_CMPRSFLGS)
			return p < eom ? (int)(p + 1 - start) : -1;
		if (n > 63 || (size_t)(eom - p) < n)
			return -1;
		p += n;
	}
	return -1;
}

/* Header fields, read as wire bytes so no struct cast or alignment
   assumption is involved.  */
struct dns_header {
	unsigned short id, flags, qd, an, ns, ar;
};

static int
parse_header(const unsigned char *buf, int len, struct dns_header *h)
{
	const unsigned char *p = buf;

	if (len < HFIXEDSZ)
		return -1;
	NS_GET16(h->id, p);
	NS_GET16(h->flags, p);
	NS_GET16(h->qd, p);
	NS_GET16(h->an, p);
	NS_GET16(h->ns, p);
	NS_GET16(h->ar, p);
	return HFIXEDSZ;
}

struct question {
	const unsigned char *tail;	/* first byte after TYPE/CLASS */
	unsigned short type, class;
};

/* Parse the packet's single question.  Returns the offset just past it,
   or -1 if it is malformed or truncated.  */
static int
parse_question(const unsigned char *buf, int len, struct question *q)
{
	const unsigned char *p;
	int n;

	q->tail = buf;
	q->type = q->class = 0;
	if (len < HFIXEDSZ)
		return -1;
	p = buf + HFIXEDSZ;
	n = wire_name_len(p, buf + len);
	if (n < 0 || (size_t)(buf + len - (p + n)) < 2 * NS_INT16SZ)
		return -1;
	p += n;
	NS_GET16(q->type, p);
	NS_GET16(q->class, p);
	q->tail = p;
	return (int)(p - buf);
}

/* Build a QUERY with OPTIONS and check its header and question.  The
   name is only decoded and compared when the packet length is sound.  */
static void
check_query(struct __res_state *st, const char *name, int class, int type,
	    unsigned long options, int rd, int ad)
{
	unsigned char buf[512];
	struct dns_header h;
	struct question q;
	char out[NS_MAXDNAME];
	int n;

	st->options = options;
	n = res_nmkquery(st, QUERY, name, class, type, NULL, 0, NULL,
			 buf, sizeof buf);
	CHECK(n > HFIXEDSZ + QFIXEDSZ);
	if (n <= HFIXEDSZ + QFIXEDSZ)
		return;
	CHECK(parse_header(buf, n, &h) == HFIXEDSZ);
	CHECK((h.flags >> 11 & 0xf) == QUERY);
	CHECK((h.flags >> 8 & 1) == rd);
	CHECK((h.flags >> 5 & 1) == ad);
	CHECK((h.flags & 0x8000) == 0);	/* no QR */
	CHECK(h.qd == 1 && h.an == 0 && h.ns == 0 && h.ar == 0);
	CHECK(memcmp(&st->id, buf, 2) == 0);
	CHECK(parse_question(buf, n, &q) == n);
	CHECK(q.type == type);
	CHECK(q.class == class);
	CHECK(dn_expand(buf, buf + n, buf + HFIXEDSZ, out, sizeof out) > 0);
	if (strcmp(name, ".") == 0)
		CHECK(out[0] == '\0');
	else
		CHECK(strcasecmp(out, name) == 0);
}

static void
test_mkquery_defaults(void)
{
	struct __res_state st;

	memset(&st, 0, sizeof st);
	CHECK(res_ninit(&st) == 0);
	/* res_ninit provides glibc's pre-configuration defaults without
	   claiming that the system DNS state was loaded.  */
	CHECK((st.options & RES_RECURSE) != 0);
	CHECK(st.retrans == RES_TIMEOUT);
	CHECK(st.retry == RES_DFLRETRY);
	CHECK(st.nscount == 0);
	check_query(&st, "www.example.com", ns_c_in, ns_t_a, st.options, 1, 0);
}

static void
test_mkquery_flags(void)
{
	static const struct {
		unsigned long options;
		int rd, ad;
	} cases[] = {
		{ 0, 0, 0 },
		{ RES_TRUSTAD, 0, 1 },
		{ RES_RECURSE, 1, 0 },
		{ RES_RECURSE | RES_TRUSTAD, 1, 1 },
	};
	struct __res_state st;
	size_t i;

	memset(&st, 0, sizeof st);
	for (i = 0; i < sizeof cases / sizeof cases[0]; i++)
		check_query(&st, "example.com", ns_c_in, ns_t_a,
			    cases[i].options, cases[i].rd, cases[i].ad);
}

static void
test_mkquery_fields(void)
{
	struct __res_state st;

	memset(&st, 0, sizeof st);
	/* Class and type are full 16-bit values, unlike musl's 8-bit
	   truncation.  */
	check_query(&st, "example.com", 0x1234, 0xabcd, RES_RECURSE, 1, 0);
	/* Root name and zero class/type are valid.  */
	check_query(&st, ".", 0, 0, RES_RECURSE, 1, 0);
}

static void
test_mkquery_notify(void)
{
	struct __res_state st;
	unsigned char buf[512];
	struct dns_header h;
	struct question q;
	char out[NS_MAXDNAME];
	unsigned short u16;
	unsigned int u32;
	int n, nl;

	memset(&st, 0, sizeof st);
	st.options = RES_RECURSE;

	/* A completion domain name appends a T_NULL additional record,
	   compressed against the question name.  */
	n = res_nmkquery(&st, NS_NOTIFY_OP, "example.com", ns_c_in, ns_t_soa,
			 (const unsigned char *)"master.example.com", 0, NULL,
			 buf, sizeof buf);
	CHECK(n > HFIXEDSZ + QFIXEDSZ + RRFIXEDSZ);
	if (n <= HFIXEDSZ + QFIXEDSZ + RRFIXEDSZ)
		return;
	CHECK(parse_header(buf, n, &h) == HFIXEDSZ);
	CHECK((h.flags >> 11 & 0xf) == NS_NOTIFY_OP);
	CHECK((h.flags >> 8 & 1) == 1);
	CHECK(h.qd == 1 && h.ar == 1);
	CHECK(parse_question(buf, n, &q) > 0);
	CHECK(q.type == ns_t_soa && q.class == ns_c_in);
	if (q.tail == buf)
		return;

	nl = wire_name_len(q.tail, buf + n);
	CHECK(nl == 9);	/* "master" plus a compression pointer */
	if (nl != 9 || (size_t)(buf + n - (q.tail + nl)) != RRFIXEDSZ)
		return;
	CHECK((q.tail[nl - 2] & NS_CMPRSFLGS) == NS_CMPRSFLGS);
	CHECK(dn_expand(buf, buf + n, q.tail, out, sizeof out) > 0);
	CHECK(strcmp(out, "master.example.com") == 0);
	{
		const unsigned char *p = q.tail + nl;

		NS_GET16(u16, p);
		CHECK(u16 == T_NULL);
		NS_GET16(u16, p);
		CHECK(u16 == ns_c_in);
		NS_GET32(u32, p);
		CHECK(u32 == 0);
		NS_GET16(u16, p);
		CHECK(u16 == 0);
	}

	/* Without a completion name there is no additional record.  */
	n = res_nmkquery(&st, NS_NOTIFY_OP, "example.com", ns_c_in, ns_t_soa,
			 NULL, 0, NULL, buf, sizeof buf);
	CHECK(n == HFIXEDSZ + 13 + QFIXEDSZ);
	if (n != HFIXEDSZ + 13 + QFIXEDSZ)
		return;
	CHECK(parse_header(buf, n, &h) == HFIXEDSZ);
	CHECK((h.flags >> 11 & 0xf) == NS_NOTIFY_OP);
	CHECK(h.ar == 0);
}

static void
test_mkquery_alignment(void)
{
	struct __res_state st;
	unsigned char storage[256];
	unsigned char *buf = storage + 1;	/* deliberately odd */
	struct dns_header h;
	struct question q;
	int n, i;

	memset(storage, 0xa5, sizeof storage);
	memset(&st, 0, sizeof st);
	st.options = RES_RECURSE;
	n = res_nmkquery(&st, NS_NOTIFY_OP, "example.com", ns_c_in, ns_t_soa,
			 (const unsigned char *)"master.example.com", 0, NULL,
			 buf, 128);
	CHECK(n > 0 && n < 128);
	if (n <= 0 || n >= 128)
		return;
	/* Canaries around the buffer handed to the shim must survive.  */
	CHECK(storage[0] == 0xa5);
	for (i = 1 + 128; i < (int)sizeof storage; i++)
		CHECK(storage[i] == 0xa5);
	CHECK(parse_header(buf, n, &h) == HFIXEDSZ);
	CHECK(h.qd == 1 && h.ar == 1);
	CHECK(parse_question(buf, n, &q) > 0);
	if (q.tail == buf)
		return;
	CHECK(q.type == ns_t_soa && q.class == ns_c_in);
}

struct bad_query {
	int op, class, type, buflen;	/* buflen < 0: full buffer */
	const char *name;
	const unsigned char *data;
};

static void
test_mkquery_errors(void)
{
	static const struct bad_query bad[] = {
		{ ns_o_iquery, ns_c_in, ns_t_a, -1, "example.com", NULL },
		{ ns_o_status, ns_c_in, ns_t_a, -1, "example.com", NULL },
		{ ns_o_update, ns_c_in, ns_t_a, -1, "example.com", NULL },
		{ 15, ns_c_in, ns_t_a, -1, "example.com", NULL },
		{ QUERY, -1, ns_t_a, -1, "example.com", NULL },
		{ QUERY, 65536, ns_t_a, -1, "example.com", NULL },
		{ QUERY, ns_c_in, -1, -1, "example.com", NULL },
		{ QUERY, ns_c_in, 65536, -1, "example.com", NULL },
		{ QUERY, ns_c_in, ns_t_a, -1, NULL, NULL },
		{ QUERY, ns_c_in, ns_t_a, HFIXEDSZ - 1, "example.com", NULL },
		{ QUERY, ns_c_in, ns_t_a, HFIXEDSZ + QFIXEDSZ,
		  "example.com", NULL },
		{ QUERY, ns_c_in, ns_t_a, HFIXEDSZ + 13 + QFIXEDSZ - 1,
		  "example.com", NULL },
		{ NS_NOTIFY_OP, ns_c_in, ns_t_soa,
		  HFIXEDSZ + 13 + QFIXEDSZ + RRFIXEDSZ, "example.com",
		  (const unsigned char *)"master.example.com" },
		{ QUERY, ns_c_in, ns_t_a, -1, "bad..name", NULL },
		{ QUERY, ns_c_in, ns_t_a, -1, "trailing\\", NULL },
	};
	struct __res_state st;
	unsigned char buf[512];
	size_t i;

	memset(&st, 0, sizeof st);
	st.options = RES_RECURSE;
	for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		int buflen = bad[i].buflen < 0 ? (int)sizeof buf : bad[i].buflen;

		CHECK(res_nmkquery(&st, bad[i].op, bad[i].name, bad[i].class,
				   bad[i].type, bad[i].data, 0, NULL, buf,
				   buflen) == -1);
	}
	CHECK(res_nmkquery(&st, QUERY, "example.com", ns_c_in, ns_t_a,
			   NULL, 0, NULL, NULL, sizeof buf) == -1);
	/* An exactly fitting buffer still succeeds.  */
	CHECK(res_nmkquery(&st, QUERY, "example.com", ns_c_in, ns_t_a,
			   NULL, 0, NULL, buf,
			   HFIXEDSZ + 13 + QFIXEDSZ) ==
	      HFIXEDSZ + 13 + QFIXEDSZ);
}

static void
test_mkquery_alias(void)
{
	struct __res_state st;
	unsigned char buf[512];
	struct dns_header h;
	struct question q;
	int n;

	if (p_res_nmkquery == NULL) {
		CHECK(0);
		return;
	}
	memset(&st, 0, sizeof st);
	st.options = RES_RECURSE;
	n = p_res_nmkquery(&st, QUERY, "example.com", ns_c_in, ns_t_a,
			   NULL, 0, NULL, buf, sizeof buf);
	CHECK(n == HFIXEDSZ + 13 + QFIXEDSZ);
	if (n <= HFIXEDSZ)
		return;
	CHECK(parse_header(buf, n, &h) == HFIXEDSZ);
	CHECK((h.flags >> 8 & 1) == 1);
	CHECK(memcmp(&st.id, buf, 2) == 0);
	CHECK(parse_question(buf, n, &q) == n);
}

static void
test_mkquery(void)
{
	test_mkquery_defaults();
	test_mkquery_flags();
	test_mkquery_fields();
	test_mkquery_notify();
	test_mkquery_alignment();
	test_mkquery_errors();
	test_mkquery_alias();
}

/*
 * HOSTALIASES is honoured through secure_getenv(): it must still work for
 * an ordinary process (the secure case cannot be simulated from a test).
 */
static void
test_hostalias(void)
{
	char template[] = "/tmp/g2m-hostalias.XXXXXX";
	char dst[64];
	int fd = mkstemp(template);

	if (fd < 0) {
		puts("NOTE: mkstemp failed for hostalias test");
		return;
	}
	if (write(fd, "myalias myhost\n", 15) != 15) {
		close(fd);
		unlink(template);
		puts("NOTE: write failed for hostalias test");
		return;
	}
	close(fd);
	CHECK(setenv("HOSTALIASES", template, 1) == 0);
	CHECK_FN(p_hostalias,
		 p_hostalias(NULL, "myalias", dst, sizeof dst) != NULL
		 && strcmp(dst, "myhost") == 0);
	CHECK_FN(p_hostalias,
		 p_hostalias(NULL, "no-such-alias", dst, sizeof dst) == NULL);
	CHECK_FN(p_hostalias,
		 p_hostalias(NULL, "myalias", dst, 0) == NULL);
	unsetenv("HOSTALIASES");
	unlink(template);
}

int main(void)
{
	struct __res_state st;

	if (__res_init() != 0)
		return 1;
	memset(&st, 0, sizeof st);
	if (res_ninit(&st) != 0)
		return 2;
	res_nclose(&st);

	load_private();

	test_ns_name();
	test_ns_name_compress();
	test_dn();
	test_name_checks();
	test_nsaddr();
	test_res_search_alias();
	test_context();
	test_query_helpers();
	test_mkquery();
	test_hostalias();

	if (failures) {
		printf("resolv: %d failure(s)\n", failures);
		return 1;
	}
	puts("resolv OK");
	return 0;
}
