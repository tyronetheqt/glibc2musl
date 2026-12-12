/*
 * Allocation-failure injection coverage for the shim.
 *
 * The test binary interposes malloc/calloc/realloc/free and fails one
 * allocation after N successful ones.  Each target API runs in a forked
 * child with the counter armed, for N = 0..40, and must exit cleanly (never
 * on a signal) without leaking or double freeing what it owns.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <argp.h>
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <execinfo.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <glob.h>
#include <grp.h>
#include <iconv.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pwd.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

/* ------------------------------------------------------------------ */
/* allocation interposer                                              */
/* ------------------------------------------------------------------ */

static void *(*real_malloc)(size_t);
static void *(*real_calloc)(size_t, size_t);
static void *(*real_realloc)(void *, size_t);
static void (*real_free)(void *);

static int resolving;
static long fail_after = -1;
static int injected;
static int in_alloc;

/* dlsym() may allocate while we resolve the real allocator. */
static char boot_arena[65536];
static size_t boot_used;

static void *boot_alloc(size_t size)
{
	size_t off = (boot_used + 15) & ~(size_t)15;

	if (size > sizeof boot_arena - off)
		return NULL;
	boot_used = off + size;
	return boot_arena + off;
}

static int in_boot(const void *p)
{
	uintptr_t u = (uintptr_t)p;
	uintptr_t b = (uintptr_t)boot_arena;

	return u >= b && u < b + sizeof boot_arena;
}

#define TRACK_SLOTS 1024
#define TOMB_SLOTS 64
#define TOMBSTONE ((void *)(uintptr_t)1)

static void *track[TRACK_SLOTS];
static void *tombs[TOMB_SLOTS];
static unsigned tomb_next;
static long live;
static int tracking;
static int double_freed;

static size_t track_slot(void *p)
{
	return ((uintptr_t)p >> 4) % TRACK_SLOTS;
}

static void track_add(void *p)
{
	size_t i, n;

	if (!tracking || p == NULL)
		return;
	for (n = 0; n < TOMB_SLOTS; n++)
		if (tombs[n] == p)
			tombs[n] = NULL;
	i = track_slot(p);
	for (n = 0; n < TRACK_SLOTS; n++, i = (i + 1) % TRACK_SLOTS) {
		if (track[i] == NULL || track[i] == TOMBSTONE) {
			track[i] = p;
			live++;
			return;
		}
	}
}

static int track_del(void *p)
{
	size_t i = track_slot(p), n;

	for (n = 0; n < TRACK_SLOTS; n++, i = (i + 1) % TRACK_SLOTS) {
		if (track[i] == NULL)
			return 0;
		if (track[i] == p) {
			track[i] = TOMBSTONE;
			live--;
			return 1;
		}
	}
	return 0;
}

static int recently_freed(void *p)
{
	unsigned i;

	for (i = 0; i < TOMB_SLOTS; i++)
		if (tombs[i] == p)
			return 1;
	return 0;
}

static void track_reset(void)
{
	memset(track, 0, sizeof track);
	memset(tombs, 0, sizeof tombs);
	tomb_next = 0;
	live = 0;
	double_freed = 0;
}

static void resolve_real(void)
{
	if (resolving || real_malloc != NULL)
		return;
	resolving = 1;
	real_malloc = (void *(*)(size_t))dlsym(RTLD_NEXT, "malloc");
	real_calloc = (void *(*)(size_t, size_t))dlsym(RTLD_NEXT, "calloc");
	real_realloc = (void *(*)(void *, size_t))dlsym(RTLD_NEXT, "realloc");
	real_free = (void (*)(void *))dlsym(RTLD_NEXT, "free");
	resolving = 0;
}

static int fail_point(void)
{
	if (fail_after < 0)
		return 0;
	if (fail_after == 0) {
		fail_after = -1;
		injected = 1;
		return 1;
	}
	fail_after--;
	return 0;
}

void *malloc(size_t size)
{
	void *p;

	if (resolving)
		return boot_alloc(size);
	if (real_malloc == NULL)
		resolve_real();
	if (real_malloc == NULL)
		return NULL;
	if (in_alloc)
		return real_malloc(size);
	if (fail_point())
		return NULL;
	in_alloc = 1;
	p = real_malloc(size);
	in_alloc = 0;
	track_add(p);
	return p;
}

void *calloc(size_t n, size_t size)
{
	void *p;

	if (size != 0 && n > (size_t)-1 / size)
		return NULL;
	if (resolving) {
		p = boot_alloc(n * size);
		if (p != NULL)
			memset(p, 0, n * size);
		return p;
	}
	if (real_calloc == NULL)
		resolve_real();
	if (real_calloc == NULL)
		return NULL;
	if (in_alloc)
		return real_calloc(n, size);
	if (fail_point())
		return NULL;
	in_alloc = 1;
	p = real_calloc(n, size);
	in_alloc = 0;
	track_add(p);
	return p;
}

void *realloc(void *p, size_t size)
{
	void *q;

	if (in_boot(p))
		return NULL;
	if (resolving)
		return NULL;
	if (real_realloc == NULL)
		resolve_real();
	if (real_realloc == NULL)
		return NULL;
	if (in_alloc)
		return real_realloc(p, size);
	if (fail_point())
		return NULL;
	in_alloc = 1;
	q = real_realloc(p, size);
	in_alloc = 0;
	if (q != NULL) {
		if (p == NULL)
			track_add(q);
		else if (tracking && track_del(p))
			track_add(q);
	} else if (size == 0 && p != NULL && tracking) {
		track_del(p);
	}
	return q;
}

void free(void *p)
{
	if (p == NULL)
		return;
	if (in_boot(p))
		return;
	if (real_free == NULL) {
		resolve_real();
		if (real_free == NULL)
			return;
	}
	if (in_alloc) {
		real_free(p);
		return;
	}
	if (tracking) {
		if (track_del(p)) {
			tombs[tomb_next++ % TOMB_SLOTS] = p;
			real_free(p);
			return;
		}
		if (recently_freed(p)) {
			double_freed = 1;
			return;
		}
	}
	real_free(p);
}

char *strdup(const char *s)
{
	size_t n = strlen(s) + 1;
	char *p = malloc(n);

	if (p != NULL)
		memcpy(p, s, n);
	return p;
}

char *strndup(const char *s, size_t n)
{
	size_t len = strnlen(s, n);
	char *p = malloc(len + 1);

	if (p != NULL) {
		memcpy(p, s, len);
		p[len] = '\0';
	}
	return p;
}

static void injection_off(void)
{
	fail_after = -1;
}

/* ------------------------------------------------------------------ */
/* cases                                                              */
/* ------------------------------------------------------------------ */

static char glob_dir[256];
static char glob_pattern[320];

static void setup_fixtures(void)
{
	static const char *const names[] = { "alpha.txt", "beta.txt", "gamma.dat" };
	char path[512];
	size_t i;

	snprintf(glob_dir, sizeof glob_dir, "/tmp/opencode/g2m-alloc-XXXXXX");
	if (mkdtemp(glob_dir) == NULL) {
		strcpy(glob_dir, "/tmp/g2m-alloc-XXXXXX");
		if (mkdtemp(glob_dir) == NULL) {
			perror("mkdtemp");
			exit(2);
		}
	}
	for (i = 0; i < 3; i++) {
		int fd;

		snprintf(path, sizeof path, "%s/%s", glob_dir, names[i]);
		fd = open(path, O_CREAT | O_WRONLY, 0644);
		if (fd < 0) {
			perror(path);
			exit(2);
		}
		close(fd);
	}
	snprintf(glob_pattern, sizeof glob_pattern, "%s/{alpha,beta}*",
		 glob_dir);
}

static void cleanup_fixtures(void)
{
	static const char *const names[] = { "alpha.txt", "beta.txt", "gamma.dat" };
	char path[512];
	size_t i;

	for (i = 0; i < 3; i++) {
		snprintf(path, sizeof path, "%s/%s", glob_dir, names[i]);
		unlink(path);
	}
	rmdir(glob_dir);
}

static int case_glob(void)
{
	glob_t g;
	int rc;

	memset(&g, 0, sizeof g);
	rc = glob(glob_pattern, GLOB_BRACE | GLOB_MARK, NULL, &g);
	injection_off();
	globfree(&g);
	if (rc != 0 && rc != GLOB_NOSPACE && rc != GLOB_ABORTED &&
	    rc != GLOB_NOMATCH)
		return 1;
	return 0;
}

static int case_fnmatch(void)
{
	int rc = fnmatch("@(foo|bar|baz)*([0-9])", "baz42", FNM_EXTMATCH);

	injection_off();
	if (rc != 0 && rc != FNM_NOMATCH)
		return 1;
	return 0;
}

/* SunRPC types: musl has no <rpc/xdr.h>, and glibc's entry points are
 * non-default GLIBC_2.2.5 compat symbols.  The layout is glibc x86-64's. */
typedef int bool_t;
typedef char *caddr_t;
typedef unsigned int u_int;
typedef bool_t (*xdrproc_t)(void *, void *, ...);

enum xdr_op { XDR_ENCODE = 0, XDR_DECODE = 1, XDR_FREE = 2 };

typedef struct XDR XDR;
struct XDR {
	enum xdr_op x_op;
	void *x_ops;
	char *x_public;
	char *x_private;
	char *x_base;
	unsigned int x_handy;
};

#if defined(__x86_64__)
_Static_assert(sizeof(XDR) == 48, "glibc x86-64 XDR layout");
#else
/* i386: six 4-byte words. */
_Static_assert(sizeof(XDR) == 24, "glibc i386 XDR layout");
#endif

extern void g2m_test_xdrmem_create(XDR *, caddr_t, u_int, enum xdr_op);
extern bool_t g2m_test_xdr_string(XDR *, char **, u_int);
extern bool_t g2m_test_xdr_array(XDR *, caddr_t *, u_int *, u_int, u_int,
				xdrproc_t);
extern bool_t g2m_test_xdr_int(XDR *, int *);

__asm__(".symver g2m_test_xdrmem_create,xdrmem_create@GLIBC_2.2.5");
__asm__(".symver g2m_test_xdr_string,xdr_string@GLIBC_2.2.5");
__asm__(".symver g2m_test_xdr_array,xdr_array@GLIBC_2.2.5");
__asm__(".symver g2m_test_xdr_int,xdr_int@GLIBC_2.2.5");

#define xdrmem_create g2m_test_xdrmem_create
#define xdr_string g2m_test_xdr_string
#define xdr_array g2m_test_xdr_array
#define xdr_int g2m_test_xdr_int

static void put_be32(char *p, uint32_t v)
{
	p[0] = (char)(v >> 24);
	p[1] = (char)(v >> 16);
	p[2] = (char)(v >> 8);
	p[3] = (char)v;
}

static int case_xdr_string(void)
{
	char wire[20];
	XDR x;
	char *s = NULL;
	bool_t ok;

	put_be32(wire, 16);
	memcpy(wire + 4, "0123456789abcdef", 16);
	xdrmem_create(&x, wire, sizeof wire, XDR_DECODE);
	ok = xdr_string(&x, &s, 32);
	injection_off();
	free(s);
	if (ok != 0 && ok != 1)
		return 1;
	return 0;
}

static int case_xdr_array(void)
{
	char wire[20];
	XDR x;
	int *arr = NULL;
	u_int n = 0;
	bool_t ok;

	put_be32(wire, 4);
	put_be32(wire + 4, 11);
	put_be32(wire + 8, 22);
	put_be32(wire + 12, 33);
	put_be32(wire + 16, 44);
	xdrmem_create(&x, wire, sizeof wire, XDR_DECODE);
	ok = xdr_array(&x, (caddr_t *)&arr, &n, 8, sizeof(int),
		       (xdrproc_t)xdr_int);
	injection_off();
	free(arr);
	if (ok != 0 && ok != 1)
		return 1;
	return 0;
}

static int argp_verbose;

static error_t argp_parser(int key, char *arg, struct argp_state *state)
{
	(void)state;
	switch (key) {
	case 'v':
		argp_verbose++;
		break;
	case 'o':
		(void)arg;
		break;
	case ARGP_KEY_ARG:
		break;
	default:
		return ARGP_ERR_UNKNOWN;
	}
	return 0;
}

static struct argp_option argp_options[] = {
	{ "verbose", 'v', 0, 0, "Verbose output", 0 },
	{ "output", 'o', "FILE", 0, "Output file", 0 },
	{ 0 }
};

static struct argp argp_def = {
	argp_options, argp_parser, "[FILE...]", "Allocation failure probe."
};

static int case_argp(void)
{
	char *argv[] = { "prog", "-v", "-o", "out", "file", NULL };
	int rc = argp_parse(&argp_def, 5, argv, ARGP_NO_EXIT | ARGP_NO_ERRS,
			   NULL, NULL);

	injection_off();
	if (rc != 0 && rc != ENOMEM && rc != EINVAL)
		return 1;
	return 0;
}

static int case_backtrace(void)
{
	void *frames[16];
	int n = backtrace(frames, 16);
	char **sym = backtrace_symbols(frames, n);

	injection_off();
	free(sym);
	return 0;
}

static int case_getpwnam(void)
{
	struct passwd pw, *res = NULL;
	char buf[1024];
	int rc = getpwnam_r("root", &pw, buf, sizeof buf, &res);

	injection_off();
	if (rc != 0 && rc != ENOMEM && rc != ERANGE && rc != ENOENT &&
	    rc != EIO)
		return 1;
	return 0;
}

static int case_getgrnam(void)
{
	struct group gr, *res = NULL;
	char buf[1024];
	int rc = getgrnam_r("root", &gr, buf, sizeof buf, &res);

	injection_off();
	if (rc != 0 && rc != ENOMEM && rc != ERANGE && rc != ENOENT &&
	    rc != EIO)
		return 1;
	return 0;
}

static int case_getaddrinfo(void)
{
	struct addrinfo hints, *res = NULL;
	int rc;

	memset(&hints, 0, sizeof hints);
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
	rc = getaddrinfo("127.0.0.1", "80", &hints, &res);
	injection_off();
	if (rc == 0)
		freeaddrinfo(res);
	else if (rc != EAI_MEMORY && rc != EAI_SYSTEM && rc != EAI_FAIL)
		return 1;
	return 0;
}

static int case_getnameinfo(void)
{
	struct sockaddr_in sin;
	char host[64], serv[16];
	int rc;

	memset(&sin, 0, sizeof sin);
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sin.sin_port = htons(80);
	rc = getnameinfo((struct sockaddr *)&sin, sizeof sin, host,
			 sizeof host, serv, sizeof serv,
			 NI_NUMERICHOST | NI_NUMERICSERV);
	injection_off();
	if (rc != 0 && rc != EAI_MEMORY && rc != EAI_SYSTEM && rc != EAI_FAIL)
		return 1;
	return 0;
}

static int case_iconv(void)
{
	static const char *const pairs[][2] = {
		{ "UTF-8", "ISO-8859-1" },
		{ "UTF-16LE", "UTF-8" },
		{ "ISO-2022-JP", "UTF-8" },
	};
	size_t i;
	int bad = 0;

	for (i = 0; i < sizeof pairs / sizeof pairs[0]; i++) {
		iconv_t cd = iconv_open(pairs[i][0], pairs[i][1]);
		char in[] = "hello world", out[64];
		char *ip = in, *op = out;
		size_t il = sizeof in - 1, ol = sizeof out, rc;
		int saved;

		if (cd == (iconv_t)-1)
			continue;
		rc = iconv(cd, &ip, &il, &op, &ol);
		saved = errno;
		iconv_close(cd);
		if (rc == (size_t)-1 && saved != E2BIG && saved != EILSEQ &&
		    saved != EINVAL && saved != ENOMEM)
			bad = 1;
	}
	injection_off();
	return bad;
}

static int case_asprintf(void)
{
	char *s = NULL;
	int rc = asprintf(&s, "%0*d", 2048, 7);

	injection_off();
	if (rc >= 0 && (s == NULL || strlen(s) != 2048)) {
		free(s);
		return 1;
	}
	free(s);
	return 0;
}

static int case_snprintf(void)
{
	char *buf = malloc(4096);
	int rc = -1;

	if (buf != NULL)
		rc = snprintf(buf, 4096, "%*s", 4000, "x");
	injection_off();
	free(buf);
	if (rc >= 4096)
		return 1;
	return 0;
}

/* ------------------------------------------------------------------ */
/* driver                                                             */
/* ------------------------------------------------------------------ */

struct testcase {
	const char *name;
	int (*fn)(void);
};

static const struct testcase cases[] = {
	{ "glob", case_glob },
	{ "fnmatch", case_fnmatch },
	{ "xdr_string", case_xdr_string },
	{ "xdr_array", case_xdr_array },
	{ "argp_parse", case_argp },
	{ "backtrace_symbols", case_backtrace },
	{ "getpwnam_r", case_getpwnam },
	{ "getgrnam_r", case_getgrnam },
	{ "getaddrinfo", case_getaddrinfo },
	{ "getnameinfo", case_getnameinfo },
	{ "iconv", case_iconv },
	{ "asprintf", case_asprintf },
	{ "snprintf", case_snprintf },
};

#define FAIL_CAP 40
#define CHILD_LIMIT 800

enum {
	CHILD_OK = 0,
	CHILD_API = 1,
	CHILD_LEAK = 2,
	CHILD_DOUBLE = 3,
	CHILD_NOTRIGGER = 42
};

int main(void)
{
	size_t i;
	int children = 0, failures = 0;

	if (dlsym(RTLD_DEFAULT, "g2m_caller_is_glibc") == NULL) {
		puts("SKIP: glibc2musl shim not loaded");
		return 77;
	}

	setup_fixtures();
	for (i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		int n, runs = 0;

		cases[i].fn();	/* warm caches and lazy library state */
		for (n = 0; n <= FAIL_CAP && children < CHILD_LIMIT; n++) {
			pid_t pid;
			int status, code;

			pid = fork();
			if (pid < 0) {
				perror("fork");
				failures++;
				break;
			}
			if (pid == 0) {
				int rc;

				alarm(5);
				track_reset();
				tracking = 1;
				injected = 0;
				fail_after = n;
				rc = cases[i].fn();
				injection_off();
				if (rc == 0 && !injected)
					rc = CHILD_NOTRIGGER;
				else if (rc == 0 && double_freed)
					rc = CHILD_DOUBLE;
				else if (rc == 0 && live != 0)
					rc = CHILD_LEAK;
				tracking = 0;
				_exit(rc);
			}
			while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
				;
			children++;
			if (WIFSIGNALED(status)) {
				printf("FAIL %s N=%d: signal %d\n",
				       cases[i].name, n, WTERMSIG(status));
				failures++;
				break;
			}
			code = WEXITSTATUS(status);
			if (code == CHILD_NOTRIGGER)
				break;
			if (code != 0) {
				printf("FAIL %s N=%d: %s\n", cases[i].name, n,
				       code == CHILD_LEAK ? "leaked allocation" :
				       code == CHILD_DOUBLE ? "double free" :
				       code == CHILD_API ? "unexpected API result" :
				       "unexpected child status");
				failures++;
			}
			runs++;
		}
		printf("%s: %d injected run(s)\n", cases[i].name, runs);
	}
	cleanup_fixtures();

	printf("alloc_fail: %d child run(s), %d failure(s)\n", children,
	       failures);
	if (failures != 0)
		return 1;
	puts("alloc_fail OK");
	return 0;
}
