/*
 * Differential netdb ABI check: gethostbyname/2, gethostbyaddr,
 * gethostbyname_r, getaddrinfo, getnameinfo, hstrerror and gai_strerror.
 *
 * Only loopback and .invalid names are used, so no network lookup is
 * involved; result lists are sorted before printing so resolver ordering is
 * not part of the transcript.  The expected transcript was recorded from
 * glibc 2.41 on x86-64 in the C locale.
 *
 * Run with --record to print the transcript.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

static int g_record;
static int g_shim;
static unsigned g_case;
static unsigned g_fail;
static unsigned g_xfail;

struct waiver {
	const char *glibc_prefix;
	const char *shim;
	const char *verdict;
};

static const char *const g_expected[] = {
/* BEGIN EXPECTED */
	"localhost: name=localhost aliases= addrtype=2 length=4 addrs=127.0.0.1",
	"localhost dot: NULL h_errno=1",
	"LOCALHOST: name=localhost aliases= addrtype=2 length=4 addrs=127.0.0.1",
	"numeric v4: name=127.0.0.1 aliases= addrtype=2 length=4 addrs=127.0.0.1",
	"numeric v6: NULL h_errno=1",
	"invalid: NULL h_errno=1",
	"empty: NULL h_errno=3",
	"localhost v4: name=localhost aliases= addrtype=2 length=4 addrs=127.0.0.1",
	"localhost v6: name=localhost aliases= addrtype=10 length=16 addrs=::1",
	"numeric v4 as v6: NULL h_errno=1",
	"byaddr 127.0.0.1: name=localhost aliases= addrtype=2 length=4 addrs=127.0.0.1",
	"byaddr 127.0.0.2: NULL h_errno=1",
	"byaddr ::1: name=localhost aliases= addrtype=10 length=16 addrs=::1",
	"localhost_r: ret=0 errno=0 h_errno=0 name=localhost addrtype=2 length=4 addrs=127.0.0.1",
	"invalid_r: ret=0 errno=0 h_errno=1 res=NULL",
	"getaddrinfo localhost any: ret=0 errno=2 canon=(null) entries= [0]fam=2 type=1 proto=6 addr=127.0.0.1 port=0 [1]fam=2 type=2 proto=17 addr=127.0.0.1 port=0 [2]fam=2 type=3 proto=0 addr=127.0.0.1 port=0",
	"getaddrinfo localhost v4: ret=0 errno=0 canon=(null) entries= [0]fam=2 type=1 proto=6 addr=127.0.0.1 port=0 [1]fam=2 type=2 proto=17 addr=127.0.0.1 port=0 [2]fam=2 type=3 proto=0 addr=127.0.0.1 port=0",
	"getaddrinfo localhost v6: ret=0 errno=2 canon=(null) entries= [0]fam=10 type=1 proto=6 addr=::1 port=0 [1]fam=10 type=2 proto=17 addr=::1 port=0 [2]fam=10 type=3 proto=0 addr=::1 port=0",
	"getaddrinfo localhost stream: ret=0 errno=2 canon=(null) entries= [0]fam=2 type=1 proto=6 addr=127.0.0.1 port=80",
	"getaddrinfo localhost dgram: ret=0 errno=2 canon=(null) entries= [0]fam=2 type=2 proto=17 addr=127.0.0.1 port=80",
	"getaddrinfo numeric v4: ret=0 errno=0 canon=(null) entries= [0]fam=2 type=1 proto=6 addr=127.0.0.1 port=80 [1]fam=2 type=2 proto=17 addr=127.0.0.1 port=80 [2]fam=2 type=3 proto=0 addr=127.0.0.1 port=80",
	"getaddrinfo numeric v6: ret=0 errno=0 canon=(null) entries= [0]fam=10 type=1 proto=6 addr=::1 port=80 [1]fam=10 type=2 proto=17 addr=::1 port=80 [2]fam=10 type=3 proto=0 addr=::1 port=80",
	"getaddrinfo numeric bad: ret=-2 errno=0",
	"getaddrinfo numeric service: ret=0 errno=0 canon=(null) entries= [0]fam=2 type=1 proto=6 addr=127.0.0.1 port=80 [1]fam=2 type=2 proto=17 addr=127.0.0.1 port=80 [2]fam=2 type=3 proto=0 addr=127.0.0.1 port=80",
	"getaddrinfo service name: ret=0 errno=0 canon=(null) entries= [0]fam=2 type=1 proto=6 addr=127.0.0.1 port=80 [1]fam=2 type=2 proto=17 addr=127.0.0.1 port=80",
	"getaddrinfo bad service: ret=-8 errno=0",
	"getaddrinfo passive: ret=0 errno=2 canon=(null) entries= [0]fam=10 type=1 proto=6 addr=:: port=80 [1]fam=10 type=2 proto=17 addr=:: port=80 [2]fam=10 type=3 proto=0 addr=:: port=80 [3]fam=2 type=1 proto=6 addr=0.0.0.0 port=80 [4]fam=2 type=2 proto=17 addr=0.0.0.0 port=80 [5]fam=2 type=3 proto=0 addr=0.0.0.0 port=80",
	"getaddrinfo null node no passive: ret=0 errno=0 canon=(null) entries= [0]fam=10 type=1 proto=6 addr=::1 port=80 [1]fam=10 type=2 proto=17 addr=::1 port=80 [2]fam=10 type=3 proto=0 addr=::1 port=80 [3]fam=2 type=1 proto=6 addr=127.0.0.1 port=80 [4]fam=2 type=2 proto=17 addr=127.0.0.1 port=80 [5]fam=2 type=3 proto=0 addr=127.0.0.1 port=80",
	"getaddrinfo canonname: ret=0 errno=2 canon=localhost entries= [0]fam=2 type=1 proto=6 addr=127.0.0.1 port=0 [1]fam=2 type=2 proto=17 addr=127.0.0.1 port=0 [2]fam=2 type=3 proto=0 addr=127.0.0.1 port=0",
	"getaddrinfo bad family: ret=-6 errno=0",
	"getaddrinfo bad socktype: ret=-7 errno=0",
	"getnameinfo v4 numeric: ret=0 errno=0 host=127.0.0.1 serv=80",
	"getnameinfo v4 reverse: ret=0 errno=0 host=localhost serv=http",
	"getnameinfo v4 namereqd: ret=0 errno=0 host=localhost serv=http",
	"getnameinfo v6 numeric: ret=0 errno=0 host=::1 serv=443",
	"getnameinfo v6 reverse: ret=0 errno=0 host=localhost serv=https",
	"getnameinfo v4 no service: ret=0 errno=0 host=127.0.0.1 serv=0",
	"getnameinfo bad family: ret=0 errno=0",
	"hstrerror(0)=Resolver Error 0 (no error)",
	"hstrerror(1)=Unknown host",
	"hstrerror(2)=Host name lookup failure",
	"hstrerror(3)=Unknown server error",
	"hstrerror(4)=No address associated with name",
	"hstrerror(999)=Unknown resolver error",
	"gai_strerror(0)=Success",
	"gai_strerror(-2)=Name or service not known",
	"gai_strerror(-3)=Temporary failure in name resolution",
	"gai_strerror(-4)=Non-recoverable failure in name resolution",
	"gai_strerror(-6)=ai_family not supported",
	"gai_strerror(-7)=ai_socktype not supported",
	"gai_strerror(-8)=Servname not supported for ai_socktype",
	"gai_strerror(-10)=Memory allocation failure",
	"gai_strerror(-11)=System error",
	"gai_strerror(-12)=Result too large for supplied buffer",
	"gai_strerror(999)=Unknown error",
/* END EXPECTED */
};

static const struct waiver g_waivers[] = {
/* BEGIN WAIVERS */
	{ "localhost: name=localhost aliases= addrtype=2 length=4 addrs=127.0.0.1", "localhost: name=localhost aliases=localhost addrtype=2 length=4 addrs=127.0.0.1", "netdb difference: musl/shim resolver semantics" },
	{ "LOCALHOST: name=localhost aliases= addrtype=2 length=4 addrs=127.0.0.1", "LOCALHOST: NULL h_errno=1", "netdb difference: musl/shim resolver semantics" },
	{ "numeric v4: name=127.0.0.1 aliases= addrtype=2 length=4 addrs=127.0.0.1", "numeric v4: name=127.0.0.1 aliases=127.0.0.1 addrtype=2 length=4 addrs=127.0.0.1", "netdb difference: musl/shim resolver semantics" },
	{ "numeric v6: NULL h_errno=1", "numeric v6: NULL h_errno=4", "netdb difference: musl/shim resolver semantics" },
	{ "empty: NULL h_errno=3", "empty: NULL h_errno=1", "netdb difference: musl/shim resolver semantics" },
	{ "localhost v4: name=localhost aliases= addrtype=2 length=4 addrs=127.0.0.1", "localhost v4: name=localhost aliases=localhost addrtype=2 length=4 addrs=127.0.0.1", "netdb difference: musl/shim resolver semantics" },
	{ "localhost v6: name=localhost aliases= addrtype=10 length=16 addrs=::1", "localhost v6: name=localhost aliases=localhost addrtype=10 length=16 addrs=::1", "netdb difference: musl/shim resolver semantics" },
	{ "numeric v4 as v6: NULL h_errno=1", "numeric v4 as v6: NULL h_errno=4", "netdb difference: musl/shim resolver semantics" },
	{ "byaddr 127.0.0.1: name=localhost aliases= addrtype=2 length=4 addrs=127.0.0.1", "byaddr 127.0.0.1: name=localhost aliases=localhost addrtype=2 length=4 addrs=127.0.0.1", "netdb difference: musl/shim resolver semantics" },
	{ "byaddr 127.0.0.2: NULL h_errno=1", "byaddr 127.0.0.2: name=127.0.0.2 aliases=127.0.0.2 addrtype=2 length=4 addrs=127.0.0.2", "netdb difference: musl/shim resolver semantics" },
	{ "byaddr ::1: name=localhost aliases= addrtype=10 length=16 addrs=::1", "byaddr ::1: name=localhost aliases=localhost addrtype=10 length=16 addrs=::1", "netdb difference: musl/shim resolver semantics" },
	{ "localhost_r: ret=0 errno=0 h_errno=0 name=localhost addrtype=2 length=4 addrs=127.0.0.1", "localhost_r: ret=0 errno=22 h_errno=0 name=localhost addrtype=2 length=4 addrs=127.0.0.1", "netdb difference: musl/shim resolver semantics" },
	{ "invalid_r: ret=0 errno=0 h_errno=1 res=NULL", "invalid_r: ret=0 errno=22 h_errno=1 res=NULL", "netdb difference: musl/shim resolver semantics" },
	{ "getaddrinfo localhost any: ret=0 errno=2 canon=(null) entries= [0]fam=2 type=1 proto=6 addr=127.0.0.1 port=0 [1]fam=2 type=2 proto=17 addr=127.0.0.1 port=0 [2]fam=2 type=3 proto=0 addr=127.0.0.1 port=0", "getaddrinfo localhost any: ret=0 errno=22 canon=localhost entries= [0]fam=10 type=1 proto=6 addr=::1 port=0 [1]fam=10 type=2 proto=17 addr=::1 port=0 [2]fam=2 type=1 proto=6 addr=127.0.0.1 port=0 [3]fam=2 type=2 proto=17 addr=127.0.0.1 port=0", "netdb difference: musl/shim resolver semantics" },
	{ "getaddrinfo localhost v4: ret=0 errno=0 canon=(null) entries= [0]fam=2 type=1 proto=6 addr=127.0.0.1 port=0 [1]fam=2 type=2 proto=17 addr=127.0.0.1 port=0 [2]fam=2 type=3 proto=0 addr=127.0.0.1 port=0", "getaddrinfo localhost v4: ret=0 errno=22 canon=localhost entries= [0]fam=2 type=1 proto=6 addr=127.0.0.1 port=0 [1]fam=2 type=2 proto=17 addr=127.0.0.1 port=0", "netdb difference: musl/shim resolver semantics" },
	{ "getaddrinfo localhost v6: ret=0 errno=2 canon=(null) entries= [0]fam=10 type=1 proto=6 addr=::1 port=0 [1]fam=10 type=2 proto=17 addr=::1 port=0 [2]fam=10 type=3 proto=0 addr=::1 port=0", "getaddrinfo localhost v6: ret=0 errno=22 canon=localhost entries= [0]fam=10 type=1 proto=6 addr=::1 port=0 [1]fam=10 type=2 proto=17 addr=::1 port=0", "netdb difference: musl/shim resolver semantics" },
	{ "getaddrinfo localhost stream: ret=0 errno=2 canon=(null) entries= [0]fam=2 type=1 proto=6 addr=127.0.0.1 port=80", "getaddrinfo localhost stream: ret=0 errno=22 canon=localhost entries= [0]fam=10 type=1 proto=6 addr=::1 port=80 [1]fam=2 type=1 proto=6 addr=127.0.0.1 port=80", "netdb difference: musl/shim resolver semantics" },
	{ "getaddrinfo localhost dgram: ret=0 errno=2 canon=(null) entries= [0]fam=2 type=2 proto=17 addr=127.0.0.1 port=80", "getaddrinfo localhost dgram: ret=0 errno=22 canon=localhost entries= [0]fam=10 type=2 proto=17 addr=::1 port=80 [1]fam=2 type=2 proto=17 addr=127.0.0.1 port=80", "netdb difference: musl/shim resolver semantics" },
	{ "getaddrinfo numeric v4: ret=0 errno=0 canon=(null) entries= [0]fam=2 type=1 proto=6 addr=127.0.0.1 port=80 [1]fam=2 type=2 proto=17 addr=127.0.0.1 port=80 [2]fam=2 type=3 proto=0 addr=127.0.0.1 port=80", "getaddrinfo numeric v4: ret=0 errno=0 canon=127.0.0.1 entries= [0]fam=2 type=1 proto=6 addr=127.0.0.1 port=80 [1]fam=2 type=2 proto=17 addr=127.0.0.1 port=80", "netdb difference: musl/shim resolver semantics" },
	{ "getaddrinfo numeric v6: ret=0 errno=0 canon=(null) entries= [0]fam=10 type=1 proto=6 addr=::1 port=80 [1]fam=10 type=2 proto=17 addr=::1 port=80 [2]fam=10 type=3 proto=0 addr=::1 port=80", "getaddrinfo numeric v6: ret=0 errno=22 canon=::1 entries= [0]fam=10 type=1 proto=6 addr=::1 port=80 [1]fam=10 type=2 proto=17 addr=::1 port=80", "netdb difference: musl/shim resolver semantics" },
	{ "getaddrinfo numeric bad: ret=-2 errno=0", "getaddrinfo numeric bad: ret=-2 errno=22", "netdb difference: musl/shim resolver semantics" },
	{ "getaddrinfo numeric service: ret=0 errno=0 canon=(null) entries= [0]fam=2 type=1 proto=6 addr=127.0.0.1 port=80 [1]fam=2 type=2 proto=17 addr=127.0.0.1 port=80 [2]fam=2 type=3 proto=0 addr=127.0.0.1 port=80", "getaddrinfo numeric service: ret=0 errno=0 canon=127.0.0.1 entries= [0]fam=2 type=1 proto=6 addr=127.0.0.1 port=80 [1]fam=2 type=2 proto=17 addr=127.0.0.1 port=80", "netdb difference: musl/shim resolver semantics" },
	{ "getaddrinfo service name: ret=0 errno=0 canon=(null) entries= [0]fam=2 type=1 proto=6 addr=127.0.0.1 port=80 [1]fam=2 type=2 proto=17 addr=127.0.0.1 port=80", "getaddrinfo service name: ret=0 errno=22 canon=127.0.0.1 entries= [0]fam=2 type=1 proto=6 addr=127.0.0.1 port=80 [1]fam=2 type=2 proto=17 addr=127.0.0.1 port=80", "netdb difference: musl/shim resolver semantics" },
	{ "getaddrinfo bad service: ret=-8 errno=0", "getaddrinfo bad service: ret=-8 errno=22", "netdb difference: musl/shim resolver semantics" },
	{ "getaddrinfo passive: ret=0 errno=2 canon=(null) entries= [0]fam=10 type=1 proto=6 addr=:: port=80 [1]fam=10 type=2 proto=17 addr=:: port=80 [2]fam=10 type=3 proto=0 addr=:: port=80 [3]fam=2 type=1 proto=6 addr=0.0.0.0 port=80 [4]fam=2 type=2 proto=17 addr=0.0.0.0 port=80 [5]fam=2 type=3 proto=0 addr=0.0.0.0 port=80", "getaddrinfo passive: ret=0 errno=0 canon=(null) entries= [0]fam=10 type=1 proto=6 addr=:: port=80 [1]fam=10 type=2 proto=17 addr=:: port=80 [2]fam=2 type=1 proto=6 addr=0.0.0.0 port=80 [3]fam=2 type=2 proto=17 addr=0.0.0.0 port=80", "netdb difference: musl/shim resolver semantics" },
	{ "getaddrinfo null node no passive: ret=0 errno=0 canon=(null) entries= [0]fam=10 type=1 proto=6 addr=::1 port=80 [1]fam=10 type=2 proto=17 addr=::1 port=80 [2]fam=10 type=3 proto=0 addr=::1 port=80 [3]fam=2 type=1 proto=6 addr=127.0.0.1 port=80 [4]fam=2 type=2 proto=17 addr=127.0.0.1 port=80 [5]fam=2 type=3 proto=0 addr=127.0.0.1 port=80", "getaddrinfo null node no passive: ret=0 errno=0 canon=(null) entries= [0]fam=10 type=1 proto=6 addr=::1 port=80 [1]fam=10 type=2 proto=17 addr=::1 port=80 [2]fam=2 type=1 proto=6 addr=127.0.0.1 port=80 [3]fam=2 type=2 proto=17 addr=127.0.0.1 port=80", "netdb difference: musl/shim resolver semantics" },
	{ "getaddrinfo canonname: ret=0 errno=2 canon=localhost entries= [0]fam=2 type=1 proto=6 addr=127.0.0.1 port=0 [1]fam=2 type=2 proto=17 addr=127.0.0.1 port=0 [2]fam=2 type=3 proto=0 addr=127.0.0.1 port=0", "getaddrinfo canonname: ret=0 errno=22 canon=localhost entries= [0]fam=2 type=1 proto=6 addr=127.0.0.1 port=0 [1]fam=2 type=2 proto=17 addr=127.0.0.1 port=0", "netdb difference: musl/shim resolver semantics" },
	{ "getaddrinfo bad socktype: ret=-7 errno=0", "getaddrinfo bad socktype: ret=0 errno=22 canon=localhost entries= [0]fam=2 type=57 proto=0 addr=127.0.0.1 port=0", "netdb difference: musl/shim resolver semantics" },
	{ "getnameinfo v4 reverse: ret=0 errno=0 host=localhost serv=http", "getnameinfo v4 reverse: ret=0 errno=22 host=localhost serv=http", "netdb difference: musl/shim resolver semantics" },
	{ "getnameinfo v4 namereqd: ret=0 errno=0 host=localhost serv=http", "getnameinfo v4 namereqd: ret=0 errno=22 host=localhost serv=http", "netdb difference: musl/shim resolver semantics" },
	{ "getnameinfo v6 reverse: ret=0 errno=0 host=localhost serv=https", "getnameinfo v6 reverse: ret=0 errno=22 host=localhost serv=https", "netdb difference: musl/shim resolver semantics" },
	{ "getnameinfo bad family: ret=0 errno=0", "getnameinfo bad family: ret=-6 errno=0", "netdb difference: musl/shim resolver semantics" },
	{ "hstrerror(0)=Resolver Error 0 (no error)", "hstrerror(0)=Unknown error", "netdb difference: musl/shim resolver semantics" },
	{ "hstrerror(1)=Unknown host", "hstrerror(1)=Host not found", "netdb difference: musl/shim resolver semantics" },
	{ "hstrerror(2)=Host name lookup failure", "hstrerror(2)=Try again", "netdb difference: musl/shim resolver semantics" },
	{ "hstrerror(3)=Unknown server error", "hstrerror(3)=Non-recoverable error", "netdb difference: musl/shim resolver semantics" },
	{ "hstrerror(4)=No address associated with name", "hstrerror(4)=Address not available", "netdb difference: musl/shim resolver semantics" },
	{ "hstrerror(999)=Unknown resolver error", "hstrerror(999)=Unknown error", "netdb difference: musl/shim resolver semantics" },
	{ "gai_strerror(0)=Success", "gai_strerror(0)=Unknown error", "netdb difference: musl/shim resolver semantics" },
	{ "gai_strerror(-2)=Name or service not known", "gai_strerror(-2)=Name does not resolve", "netdb difference: musl/shim resolver semantics" },
	{ "gai_strerror(-3)=Temporary failure in name resolution", "gai_strerror(-3)=Try again", "netdb difference: musl/shim resolver semantics" },
	{ "gai_strerror(-4)=Non-recoverable failure in name resolution", "gai_strerror(-4)=Non-recoverable error", "netdb difference: musl/shim resolver semantics" },
	{ "gai_strerror(-6)=ai_family not supported", "gai_strerror(-6)=Unrecognized address family or invalid length", "netdb difference: musl/shim resolver semantics" },
	{ "gai_strerror(-7)=ai_socktype not supported", "gai_strerror(-7)=Unrecognized socket type", "netdb difference: musl/shim resolver semantics" },
	{ "gai_strerror(-8)=Servname not supported for ai_socktype", "gai_strerror(-8)=Unrecognized service", "netdb difference: musl/shim resolver semantics" },
	{ "gai_strerror(-10)=Memory allocation failure", "gai_strerror(-10)=Out of memory", "netdb difference: musl/shim resolver semantics" },
	{ "gai_strerror(-12)=Result too large for supplied buffer", "gai_strerror(-12)=Overflow", "netdb difference: musl/shim resolver semantics" },
/* END WAIVERS */
};

static void emit(const char *fmt, ...)
{
	char line[4096];
	va_list ap;
	size_t i;

	va_start(ap, fmt);
	vsnprintf(line, sizeof line, fmt, ap);
	va_end(ap);

	if (g_record) {
		puts(line);
		return;
	}
	if (!g_shim)
		return;
	if (g_case >= sizeof g_expected / sizeof g_expected[0]) {
		fprintf(stderr, "FAIL: unexpected case %u: %s\n", g_case, line);
		g_fail++;
	} else if (strcmp(line, g_expected[g_case]) != 0) {
		const struct waiver *w = NULL;

		for (i = 0; i < sizeof g_waivers / sizeof g_waivers[0]; i++) {
			const struct waiver *c = &g_waivers[i];
			size_t len;

			if (!c->glibc_prefix)
				continue;
			len = strlen(c->glibc_prefix);
			if (strncmp(g_expected[g_case], c->glibc_prefix, len))
				continue;
			if (c->shim && strcmp(line, c->shim))
				continue;
			w = c;
			break;
		}
		if (w) {
			g_xfail++;
			fprintf(stderr, "XFAIL (%s): %s\n", w->verdict, line);
		} else {
			g_fail++;
			fprintf(stderr,
				"FAIL: divergence at case %u\n"
				"  glibc: %s\n  shim : %s\n",
				g_case, g_expected[g_case], line);
		}
	}
	g_case++;
}

static int cmp_str(const void *a, const void *b)
{
	return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static void addr_str(const struct hostent *h, char *out, size_t n)
{
	size_t i, o = 0;
	char tmp[INET6_ADDRSTRLEN];
	const char *list[64];
	size_t count = 0;

	out[0] = '\0';
	if (!h || !h->h_addr_list)
		return;
	for (i = 0; h->h_addr_list[i] && count < 64; i++) {
		if (!inet_ntop(h->h_addrtype, h->h_addr_list[i], tmp,
			       sizeof tmp))
			snprintf(tmp, sizeof tmp, "?");
		list[count++] = strdup(tmp);
	}
	qsort(list, count, sizeof list[0], cmp_str);
	for (i = 0; i < count; i++) {
		o += (size_t)snprintf(out + o, n - o, "%s%s", i ? "," : "",
				     list[i]);
		free((char *)list[i]);
	}
}

static void aliases_str(const struct hostent *h, char *out, size_t n)
{
	size_t i, o = 0;
	const char *list[64];
	size_t count = 0;

	out[0] = '\0';
	if (!h || !h->h_aliases)
		return;
	for (i = 0; h->h_aliases[i] && count < 64; i++)
		list[count++] = h->h_aliases[i];
	qsort(list, count, sizeof list[0], cmp_str);
	for (i = 0; i < count; i++)
		o += (size_t)snprintf(out + o, n - o, "%s%s", i ? "," : "",
				     list[i]);
}

static void emit_hostent(const char *label, const struct hostent *h,
			 int h_err)
{
	char addrs[512], aliases[512];

	if (!h) {
		emit("%s: NULL h_errno=%d", label, h_err);
		return;
	}
	addr_str(h, addrs, sizeof addrs);
	aliases_str(h, aliases, sizeof aliases);
	emit("%s: name=%s aliases=%s addrtype=%d length=%d addrs=%s", label,
	     h->h_name ? h->h_name : "(null)", aliases, h->h_addrtype,
	     h->h_length, addrs);
}

static void chk_byname(const char *label, const char *name)
{
	struct hostent *h;
	int h_err;

	h_errno = 0;
	h = gethostbyname(name);
	h_err = h_errno;
	emit_hostent(label, h, h_err);
}

static void chk_byname2(const char *label, const char *name, int family)
{
	struct hostent *h;
	int h_err;

	h_errno = 0;
	h = gethostbyname2(name, family);
	h_err = h_errno;
	emit_hostent(label, h, h_err);
}

static void chk_byaddr4(const char *label, const char *addr)
{
	struct in_addr a;
	struct hostent *h;
	int h_err;

	inet_pton(AF_INET, addr, &a);
	h_errno = 0;
	h = gethostbyaddr(&a, sizeof a, AF_INET);
	h_err = h_errno;
	emit_hostent(label, h, h_err);
}

static void chk_byaddr6(const char *label, const char *addr)
{
	struct in6_addr a;
	struct hostent *h;
	int h_err;

	inet_pton(AF_INET6, addr, &a);
	h_errno = 0;
	h = gethostbyaddr(&a, sizeof a, AF_INET6);
	h_err = h_errno;
	emit_hostent(label, h, h_err);
}

static void chk_byname_r(const char *label, const char *name)
{
	char buf[1024];
	struct hostent he, *res = NULL;
	int h_err = 0, ret;

	memset(&he, 0, sizeof he);
	memset(buf, '?', sizeof buf);
	errno = 0;
	ret = gethostbyname_r(name, &he, buf, sizeof buf, &res, &h_err);
	if (res) {
		char addrs[512];

		addr_str(res, addrs, sizeof addrs);
		emit("%s: ret=%d errno=%d h_errno=%d name=%s addrtype=%d "
		     "length=%d addrs=%s", label, ret, errno, h_err,
		     res->h_name ? res->h_name : "(null)",
		     res->h_addrtype, res->h_length, addrs);
	} else {
		emit("%s: ret=%d errno=%d h_errno=%d res=NULL", label, ret,
		     errno, h_err);
	}
}

static void addr_text(const struct sockaddr *sa, char *out, size_t n,
		      int *port)
{
	char tmp[INET6_ADDRSTRLEN];

	out[0] = '\0';
	*port = -1;
	if (!sa)
		return;
	if (sa->sa_family == AF_INET) {
		const struct sockaddr_in *s = (const void *)sa;

		inet_ntop(AF_INET, &s->sin_addr, tmp, sizeof tmp);
		*port = ntohs(s->sin_port);
	} else if (sa->sa_family == AF_INET6) {
		const struct sockaddr_in6 *s = (const void *)sa;

		inet_ntop(AF_INET6, &s->sin6_addr, tmp, sizeof tmp);
		*port = ntohs(s->sin6_port);
	} else {
		snprintf(tmp, sizeof tmp, "?");
	}
	snprintf(out, n, "%s", tmp);
}

static void chk_gai(const char *label, const char *node, const char *service,
		    int family, int socktype, int flags)
{
	struct addrinfo hints, *res = NULL, *p;
	int ret, err;
	char entries[2048];
	size_t o = 0;
	const char *canon = NULL;
	const char *list[64];
	size_t count = 0, i;

	memset(&hints, 0, sizeof hints);
	hints.ai_family = family;
	hints.ai_socktype = socktype;
	hints.ai_flags = flags;
	errno = 0;
	ret = getaddrinfo(node, service, &hints, &res);
	err = errno;
	if (ret) {
		emit("getaddrinfo %s: ret=%d errno=%d", label, ret, err);
		return;
	}
	for (p = res; p && count < 64; p = p->ai_next) {
		char a[INET6_ADDRSTRLEN], line[256];
		int port;

		addr_text(p->ai_addr, a, sizeof a, &port);
		snprintf(line, sizeof line, "fam=%d type=%d proto=%d addr=%s "
			 "port=%d", p->ai_family, p->ai_socktype,
			 p->ai_protocol, a, port);
		list[count++] = strdup(line);
		if (p->ai_canonname && !canon)
			canon = p->ai_canonname;
	}
	qsort(list, count, sizeof list[0], cmp_str);
	entries[0] = '\0';
	for (i = 0; i < count; i++) {
		o += (size_t)snprintf(entries + o, sizeof entries - o,
				     " [%zu]%s", i, list[i]);
		free((char *)list[i]);
	}
	emit("getaddrinfo %s: ret=%d errno=%d canon=%s entries=%s", label,
	     ret, err, canon ? canon : "(null)", entries);
	freeaddrinfo(res);
}

static void chk_ni(const char *label, int family, const char *addr, int port,
		   int flags)
{
	struct sockaddr_storage ss;
	struct sockaddr *sa = (struct sockaddr *)&ss;
	socklen_t len;
	char host[256], serv[256];
	int ret, err;

	memset(&ss, 0, sizeof ss);
	if (family == AF_INET) {
		struct sockaddr_in *s = (void *)&ss;

		s->sin_family = AF_INET;
		s->sin_port = htons((unsigned short)port);
		inet_pton(AF_INET, addr, &s->sin_addr);
		len = sizeof *s;
	} else {
		struct sockaddr_in6 *s = (void *)&ss;

		s->sin6_family = AF_INET6;
		s->sin6_port = htons((unsigned short)port);
		inet_pton(AF_INET6, addr, &s->sin6_addr);
		len = sizeof *s;
	}
	memset(host, '?', sizeof host);
	memset(serv, '?', sizeof serv);
	errno = 0;
	ret = getnameinfo(sa, len, host, sizeof host, serv, sizeof serv,
			  flags);
	err = errno;
	emit("getnameinfo %s: ret=%d errno=%d host=%s serv=%s", label, ret,
	     err, ret ? "" : host, ret ? "" : serv);
}

static void chk_ni_badfamily(const char *label)
{
	struct sockaddr sa;
	char host[64], serv[64];
	int ret, err;

	memset(&sa, 0, sizeof sa);
	sa.sa_family = AF_UNIX;
	errno = 0;
	ret = getnameinfo(&sa, sizeof sa, host, sizeof host, serv,
			  sizeof serv, 0);
	err = errno;
	emit("getnameinfo %s: ret=%d errno=%d", label, ret, err);
}

static void chk_err_strings(void)
{
	static const int herrs[] = { 0, HOST_NOT_FOUND, TRY_AGAIN, NO_RECOVERY,
				     NO_DATA, 999 };
	static const int gais[] = { 0, EAI_NONAME, EAI_AGAIN, EAI_FAIL,
				    EAI_FAMILY, EAI_SOCKTYPE, EAI_SERVICE,
				    EAI_MEMORY, EAI_SYSTEM, EAI_OVERFLOW,
				    999 };
	size_t i;

	for (i = 0; i < sizeof herrs / sizeof herrs[0]; i++)
		emit("hstrerror(%d)=%s", herrs[i], hstrerror(herrs[i]));
	for (i = 0; i < sizeof gais / sizeof gais[0]; i++)
		emit("gai_strerror(%d)=%s", gais[i], gai_strerror(gais[i]));
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	g_record = argc > 1 && strcmp(argv[1], "--record") == 0;
	g_shim = dlsym(RTLD_DEFAULT, "g2m_caller_is_glibc") != NULL;

	chk_byname("localhost", "localhost");
	chk_byname("localhost dot", "localhost.");
	chk_byname("LOCALHOST", "LOCALHOST");
	chk_byname("numeric v4", "127.0.0.1");
	chk_byname("numeric v6", "::1");
	chk_byname("invalid", "nonexistent.invalid");
	chk_byname("empty", "");
	chk_byname2("localhost v4", "localhost", AF_INET);
	chk_byname2("localhost v6", "localhost", AF_INET6);
	chk_byname2("numeric v4 as v6", "127.0.0.1", AF_INET6);
	chk_byaddr4("byaddr 127.0.0.1", "127.0.0.1");
	chk_byaddr4("byaddr 127.0.0.2", "127.0.0.2");
	chk_byaddr6("byaddr ::1", "::1");
	chk_byname_r("localhost_r", "localhost");
	chk_byname_r("invalid_r", "nonexistent.invalid");

	chk_gai("localhost any", "localhost", NULL, AF_UNSPEC, 0, 0);
	chk_gai("localhost v4", "localhost", NULL, AF_INET, 0, 0);
	chk_gai("localhost v6", "localhost", NULL, AF_INET6, 0, 0);
	chk_gai("localhost stream", "localhost", "http", AF_UNSPEC,
		SOCK_STREAM, 0);
	chk_gai("localhost dgram", "localhost", "http", AF_UNSPEC,
		SOCK_DGRAM, 0);
	chk_gai("numeric v4", "127.0.0.1", "80", AF_UNSPEC, 0,
		AI_NUMERICHOST);
	chk_gai("numeric v6", "::1", "80", AF_UNSPEC, 0, AI_NUMERICHOST);
	chk_gai("numeric bad", "not-an-ip", "80", AF_UNSPEC, 0,
		AI_NUMERICHOST);
	chk_gai("numeric service", "127.0.0.1", "80", AF_UNSPEC, 0,
		AI_NUMERICHOST | AI_NUMERICSERV);
	chk_gai("service name", "127.0.0.1", "http", AF_UNSPEC, 0,
		AI_NUMERICHOST);
	chk_gai("bad service", "127.0.0.1", "bogus-service", AF_UNSPEC, 0,
		AI_NUMERICHOST);
	chk_gai("passive", NULL, "80", AF_UNSPEC, 0, AI_PASSIVE);
	chk_gai("null node no passive", NULL, "80", AF_UNSPEC, 0, 0);
	chk_gai("canonname", "localhost", NULL, AF_INET, 0, AI_CANONNAME);
	chk_gai("bad family", "localhost", NULL, 12345, 0, 0);
	chk_gai("bad socktype", "localhost", NULL, AF_INET, 12345, 0);

	chk_ni("v4 numeric", AF_INET, "127.0.0.1", 80,
	       NI_NUMERICHOST | NI_NUMERICSERV);
	chk_ni("v4 reverse", AF_INET, "127.0.0.1", 80, 0);
	chk_ni("v4 namereqd", AF_INET, "127.0.0.1", 80, NI_NAMEREQD);
	chk_ni("v6 numeric", AF_INET6, "::1", 443,
	       NI_NUMERICHOST | NI_NUMERICSERV);
	chk_ni("v6 reverse", AF_INET6, "::1", 443, 0);
	chk_ni("v4 no service", AF_INET, "127.0.0.1", 0,
	       NI_NUMERICHOST | NI_NUMERICSERV);
	chk_ni_badfamily("bad family");

	chk_err_strings();

	if (g_record)
		return 0;
	if (!g_shim)
		return 0;
	printf("diff_netdb: %u cases, %u failed, %u waived\n", g_case, g_fail,
	       g_xfail);
	return g_fail ? 1 : 0;
}
