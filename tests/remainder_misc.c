/*
 * Tests for src/lib/remainder_misc.c.
 *
 * The test is built against the real glibc headers and linked with glibc,
 * then run with the shim preloaded.  Internal symbols that glibc does not
 * export are reached with dlsym(RTLD_DEFAULT), the same pattern as the
 * other glibc-linked shim tests.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <fmtmsg.h>
#include <locale.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <wchar.h>

static int failures;

#define CHECK(cond, ...)						\
	do {								\
		if (!(cond)) {						\
			printf("FAIL: " __VA_ARGS__);			\
			printf("\n");					\
			failures++;					\
		}							\
	} while (0)

static void *get_sym(const char *name)
{
	void *p = dlsym(RTLD_DEFAULT, name);

	if (p == NULL)
		printf("FAIL: dlsym(%s): %s\n", name, dlerror());
	return p;
}

/* Layout of glibc's struct file_change_detection on x86-64. */
struct fcd {
	off_t size;
	ino_t ino;
	struct timespec mtime;
	struct timespec ctime;
};

/* Layout of glibc's RPC message/error structures on x86-64. */
struct test_opaque_auth {
	int oa_flavor;
	char *oa_base;
	unsigned int oa_length;
};

struct test_rpc_msg {
	unsigned long rm_xid;
	int rm_direction;
	union {
		struct {
			unsigned long cb_rpcvers;
			unsigned long cb_prog;
			unsigned long cb_vers;
			unsigned long cb_proc;
			struct test_opaque_auth cb_cred;
			struct test_opaque_auth cb_verf;
		} RM_cmb;
		struct {
			int rp_stat;
			union {
				struct {
					struct test_opaque_auth ar_verf;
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

struct test_rpc_err {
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

typedef int (*inet_aton_exact_fn)(const char *, struct in_addr *);
typedef int (*inet_pton_length_fn)(int, const char *, size_t, void *);
typedef int (*inet6_scopeid_fn)(const struct in6_addr *, const char *,
			       uint32_t *);
typedef int (*idna_fn)(const char *, char **);
typedef int (*addseverity_fn)(int, const char *);
typedef void (*cfree_fn)(void *);
typedef int (*dysize_fn)(int);
typedef int (*modify_ldt_fn)(int, void *, unsigned long);
typedef int (*sysctl_fn)(int *, int, void *, size_t *, void *, size_t);
typedef char *(*strtok_1c_fn)(char *, char, char **);
typedef size_t (*mbrtowc_fn)(wchar_t *, const char *, size_t, mbstate_t *);
typedef int (*ns_makecanon_fn)(const char *, char *, size_t);
typedef int (*ns_samename_fn)(const char *, const char *);
typedef int (*msgrcv_fn)(int, void *, size_t, long, int);
typedef int (*msgsnd_fn)(int, const void *, size_t, int);
typedef void (*seterr_fn)(struct test_rpc_msg *, struct test_rpc_err *);
typedef int (*ivaliduser_fn)(FILE *, uint32_t, const char *, const char *);
typedef void (*assert_fn)(const char *, const char *, int, const char *);
/* binary128 is x86-64 only in the shim (i386 has no tf helpers). */
#if defined(__x86_64__)
typedef _Float128 (*wcstof128_internal_fn)(const wchar_t *, wchar_t **, int);
#endif
typedef void (*fc_for_stat_fn)(struct fcd *, const struct stat *);
typedef bool (*fc_for_path_fn)(struct fcd *, const char *);
typedef bool (*fc_for_fp_fn)(struct fcd *, FILE *);
typedef bool (*fc_unchanged_fn)(const struct fcd *, const struct fcd *);


static void test_assert(void)
{
	assert_fn fn = (assert_fn)get_sym("__assert");
	char buf[1024];
	int fds[2];
	ssize_t n;
	int status;
	pid_t pid;

	if (fn == NULL)
		return;
	if (pipe(fds) != 0) {
		printf("FAIL: pipe: %s\n", strerror(errno));
		failures++;
		return;
	}
	pid = fork();
	if (pid == 0) {
		close(fds[0]);
		dup2(fds[1], STDERR_FILENO);
		close(fds[1]);
		fn("1 == 2", "testfile.c", 42, "testfunc");
		_exit(0);
	}
	close(fds[1]);
	n = read(fds[0], buf, sizeof buf - 1);
	close(fds[0]);
	buf[n > 0 ? n : 0] = '\0';
	waitpid(pid, &status, 0);
	CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT,
	      "__assert did not abort (status %#x)", status);
	CHECK(strstr(buf, "testfile.c:42: testfunc: Assertion `1 == 2' failed.")
	      != NULL, "__assert message was %s", buf);
}

static void test_file_change(void)
{
	fc_for_path_fn for_path =
		(fc_for_path_fn)get_sym("__file_change_detection_for_path");
	fc_for_fp_fn for_fp =
		(fc_for_fp_fn)get_sym("__file_change_detection_for_fp");
	fc_for_stat_fn for_stat =
		(fc_for_stat_fn)get_sym("__file_change_detection_for_stat");
	fc_unchanged_fn unchanged =
		(fc_unchanged_fn)get_sym("__file_is_unchanged");
	char path[] = "/tmp/g2m-fcd-XXXXXX";
	struct fcd a, b, c;
	struct stat st;
	FILE *fp;
	int fd;

	if (for_path == NULL || for_fp == NULL || for_stat == NULL
	    || unchanged == NULL)
		return;

	fd = mkstemp(path);
	if (fd < 0) {
		printf("FAIL: mkstemp: %s\n", strerror(errno));
		failures++;
		return;
	}
	if (write(fd, "hello", 5) != 5) {
		printf("FAIL: write: %s\n", strerror(errno));
		failures++;
	}
	close(fd);

	memset(&a, 0, sizeof a);
	memset(&b, 0, sizeof b);
	CHECK(for_path(&a, path), "for_path(existing) failed");
	CHECK(for_path(&b, path), "for_path(existing #2) failed");
	CHECK(unchanged(&a, &b), "existing file should be unchanged");
	CHECK(!unchanged(&a, &(struct fcd){ .size = -1 }),
	      "negative size must never match");

	fp = fopen(path, "r");
	CHECK(fp != NULL, "fopen(%s): %s", path, strerror(errno));
	if (fp != NULL) {
		memset(&c, 0, sizeof c);
		CHECK(for_fp(&c, fp), "for_fp failed");
		CHECK(unchanged(&a, &c), "for_fp should match for_path");
		fclose(fp);
	}
	memset(&c, 0, sizeof c);
	CHECK(for_fp(&c, NULL), "for_fp(NULL) should succeed");
	CHECK(c.size == 0, "for_fp(NULL) size %ld, want 0", (long)c.size);

	if (stat(path, &st) == 0) {
		memset(&c, 0, sizeof c);
		for_stat(&c, &st);
		CHECK(unchanged(&a, &c), "for_stat should match for_path");
	}

	fd = open(path, O_WRONLY | O_APPEND);
	if (fd >= 0) {
		if (write(fd, "more data", 9) != 9)
			printf("FAIL: append: %s\n", strerror(errno));
		close(fd);
	}
	memset(&b, 0, sizeof b);
	CHECK(for_path(&b, path), "for_path(modified) failed");
	CHECK(!unchanged(&a, &b), "modified file should be changed");

	unlink(path);
	memset(&b, 0, sizeof b);
	CHECK(for_path(&b, path), "for_path(missing) failed");
	CHECK(b.size == 0, "missing file size %ld, want 0", (long)b.size);
	memset(&c, 0, sizeof c);
	CHECK(unchanged(&b, &c), "missing file should compare equal to empty");
}

static void test_inet_aton_exact(void)
{
	inet_aton_exact_fn fn =
		(inet_aton_exact_fn)get_sym("__inet_aton_exact");
	struct in_addr a;

	if (fn == NULL)
		return;
	a.s_addr = 0;
	CHECK(fn("127.0.0.1", &a) == 1 && a.s_addr == htonl(0x7f000001),
	      "inet_aton_exact(127.0.0.1) = %#x", (unsigned)a.s_addr);
	a.s_addr = 0;
	CHECK(fn("0x7f.1", &a) == 1 && a.s_addr == htonl(0x7f000001),
	      "inet_aton_exact(0x7f.1) = %#x", (unsigned)a.s_addr);
	CHECK(fn("10.0.0.256", &a) == 0, "inet_aton_exact(10.0.0.256) accepted");
	CHECK(fn("10.0.0.1junk", &a) == 0, "trailing garbage accepted");
	CHECK(fn("10.0.0.1 ", &a) == 0, "trailing space accepted");
}

static void test_inet_pton_length(void)
{
	inet_pton_length_fn fn =
		(inet_pton_length_fn)get_sym("__inet_pton_length");
	unsigned char out[16];
	const char s4[] = "127.0.0.1XYZ";
	const char s6[] = "::1junk";

	if (fn == NULL)
		return;
	memset(out, 0, sizeof out);
	CHECK(fn(AF_INET, s4, 9, out) == 1 && out[0] == 127 && out[3] == 1,
	      "inet_pton_length(AF_INET, len 9) failed");
	CHECK(fn(AF_INET, s4, 10, out) == 0, "length 10 should be invalid");
	memset(out, 0, sizeof out);
	CHECK(fn(AF_INET6, s6, 3, out) == 1 && out[15] == 1,
	      "inet_pton_length(AF_INET6, ::1) failed");
	errno = 0;
	CHECK(fn(999, s4, 7, out) == -1 && errno == EAFNOSUPPORT,
	      "bad family: %d errno %d", -1, errno);
}

static void test_inet6_scopeid(void)
{
	inet6_scopeid_fn fn =
		(inet6_scopeid_fn)get_sym("__inet6_scopeid_pton");
	struct in6_addr a6;
	uint32_t result = 0;
	unsigned int lo;

	if (fn == NULL)
		return;
	memset(&a6, 0, sizeof a6);
	a6.s6_addr[0] = 0xfe;
	a6.s6_addr[1] = 0x80;
	a6.s6_addr[15] = 1;
	CHECK(fn(&a6, "1", &result) == 0 && result == 1,
	      "scopeid(\"1\") = %u", result);
	lo = if_nametoindex("lo");
	CHECK(lo != 0, "if_nametoindex(lo) = 0");
	result = 0;
	CHECK(fn(&a6, "lo", &result) == 0 && result == lo,
	      "scopeid(\"lo\") = %u, want %u", result, lo);
	errno = 0;
	CHECK(fn(&a6, "no-such-interface", &result) == -1 && errno == EINVAL,
	      "bogus scope accepted");
	errno = 0;
	CHECK(fn(&a6, "", &result) == -1 && errno == EINVAL,
	      "empty scope accepted");
}

static void test_idna(void)
{
	idna_fn to = (idna_fn)get_sym("__idna_to_dns_encoding");
	idna_fn from = (idna_fn)get_sym("__idna_from_dns_encoding");
	char *ace = NULL;
	char *back = NULL;
	char *ascii = NULL;
	int r;

	if (to == NULL || from == NULL)
		return;

	r = to("b\xc3\xbc" "cher.example", &ace);
	CHECK(r == 0 && ace != NULL, "idna_to failed: %d", r);
	if (r == 0 && ace != NULL) {
		CHECK(strcmp(ace, "xn--bcher-kva.example") == 0,
		      "idna_to = %s", ace);
		r = from(ace, &back);
		CHECK(r == 0 && back != NULL, "idna_from failed: %d", r);
		if (r == 0 && back != NULL)
			CHECK(strcmp(back, "b\xc3\xbc" "cher.example") == 0,
			      "idna round trip = %s", back);
	}
	free(ace);
	free(back);

	r = to("example.com", &ascii);
	CHECK(r == 0 && ascii != NULL && strcmp(ascii, "example.com") == 0,
	      "ASCII idna_to = %s", ascii ? ascii : "(null)");
	free(ascii);

	ace = NULL;
	r = to("\xff.example", &ace);
	CHECK(r == EAI_IDN_ENCODE, "invalid UTF-8 returned %d", r);
	free(ace);
}

static void test_addseverity(void)
{
	addseverity_fn fn = (addseverity_fn)get_sym("addseverity");

	if (fn == NULL)
		return;
	CHECK(fn(10, "custom") == 0, "addseverity(10) failed");
	CHECK(fn(10, NULL) == 0, "addseverity(10, NULL) remove failed");
	CHECK(fn(10, NULL) == -1, "removing absent severity should fail");
	CHECK(fn(MM_INFO, "x") == -1, "MM_INFO should be rejected");
}

static void test_small(void)
{
	cfree_fn cfree = (cfree_fn)get_sym("cfree");
	dysize_fn dysize = (dysize_fn)get_sym("dysize");
	modify_ldt_fn modify_ldt = (modify_ldt_fn)get_sym("modify_ldt");
	sysctl_fn sysctl = (sysctl_fn)get_sym("__sysctl");
	void *p;

	if (cfree != NULL) {
		p = malloc(32);
		CHECK(p != NULL, "malloc failed");
		cfree(p);
	}
	if (dysize != NULL) {
		CHECK(dysize(2024) == 366, "dysize(2024) = %d", dysize(2024));
		CHECK(dysize(2025) == 365, "dysize(2025) = %d", dysize(2025));
		CHECK(dysize(2000) == 366, "dysize(2000) = %d", dysize(2000));
		CHECK(dysize(1900) == 365, "dysize(1900) = %d", dysize(1900));
	}
	if (modify_ldt != NULL) {
		errno = 0;
		CHECK(modify_ldt(-1, NULL, 0) == -1
		      && (errno == EINVAL || errno == ENOSYS
			  || errno == EPERM),
		      "modify_ldt(-1) errno = %d", errno);
	}
	if (sysctl != NULL) {
		int name[2] = { 1, 1 };
		size_t len = 0;

		errno = 0;
		CHECK(sysctl(name, 2, NULL, &len, NULL, 0) == -1
		      && errno == ENOSYS, "__sysctl errno = %d", errno);
	}
}

static void test_strtok_mbrtowc(void)
{
	strtok_1c_fn strtok_1c =
		(strtok_1c_fn)get_sym("__strtok_r_1c");
	mbrtowc_fn mbrtowc = (mbrtowc_fn)get_sym("__mbrtowc");

	if (strtok_1c != NULL) {
		char buf[] = "a,b,,c";
		char *save = NULL;
		char *t;

		t = strtok_1c(buf, ',', &save);
		CHECK(t != NULL && strcmp(t, "a") == 0, "strtok #1 = %s", t);
		t = strtok_1c(NULL, ',', &save);
		CHECK(t != NULL && strcmp(t, "b") == 0, "strtok #2 = %s", t);
		t = strtok_1c(NULL, ',', &save);
		CHECK(t != NULL && strcmp(t, "c") == 0, "strtok #3 = %s", t);
		t = strtok_1c(NULL, ',', &save);
		CHECK(t == NULL, "strtok #4 = %s, want NULL", t);
	}
	if (mbrtowc != NULL) {
		mbstate_t st;
		wchar_t wc;
		size_t r;

		memset(&st, 0, sizeof st);
		r = mbrtowc(&wc, "A", 1, &st);
		CHECK(r == 1 && wc == L'A', "mbrtowc(A) = %zu wc %#x", r,
		      (unsigned)wc);
		memset(&st, 0, sizeof st);
		errno = 0;
		r = mbrtowc(&wc, "\xc3", 1, &st);
		/*
		 * The shim forwards to musl's mbrtowc.  In the C locale
		 * musl treats the byte as a single-byte character (r == 1),
		 * while a UTF-8 locale reports an incomplete sequence.
		 */
		CHECK(r == (size_t)-2 || r == 1,
		      "mbrtowc(partial) = %zu, want -2 or 1", r);
		memset(&st, 0, sizeof st);
		r = mbrtowc(&wc, "", 1, &st);
		CHECK(r == 0, "mbrtowc(NUL) = %zu, want 0", r);
	}
}

static void test_ns_names(void)
{
	ns_makecanon_fn canon =
		(ns_makecanon_fn)get_sym("__libc_ns_makecanon");
	ns_samename_fn same =
		(ns_samename_fn)get_sym("__libc_ns_samename");
	char dst[64];

	if (canon != NULL) {
		CHECK(canon("foo", dst, sizeof dst) == 0
		      && strcmp(dst, "foo.") == 0, "canon(foo) = %s", dst);
		CHECK(canon("foo..", dst, sizeof dst) == 0
		      && strcmp(dst, "foo.") == 0, "canon(foo..) = %s", dst);
		CHECK(canon("foo\\.", dst, sizeof dst) == 0
		      && strcmp(dst, "foo\\..") == 0,
		      "canon(foo\\.) = %s", dst);
		errno = 0;
		CHECK(canon("foo", dst, 4) == -1 && errno == EMSGSIZE,
		      "canon small buffer errno = %d", errno);
	}
	if (same != NULL) {
		CHECK(same("Foo.Example", "foo.example.") == 1,
		      "samename case-insensitive failed");
		CHECK(same("a.example", "b.example") == 0,
		      "samename different names matched");
	}
}

static void test_msg(void)
{
	msgrcv_fn msgrcv = (msgrcv_fn)get_sym("__libc_msgrcv");
	msgsnd_fn msgsnd = (msgsnd_fn)get_sym("__libc_msgsnd");
	struct {
		long mtype;
		char mtext[32];
	} m, r;
	int q;

	if (msgrcv == NULL || msgsnd == NULL)
		return;
	q = msgget(IPC_PRIVATE, 0600 | IPC_CREAT);
	if (q < 0) {
		printf("SKIP: msgget: %s\n", strerror(errno));
		return;
	}
	memset(&m, 0, sizeof m);
	m.mtype = 1;
	strcpy(m.mtext, "hello");
	errno = 0;
	if (msgsnd(q, &m, 6, 0) != 0) {
		if (errno == ENOSYS)
			printf("SKIP: msgsnd unavailable\n");
		else {
			printf("FAIL: msgsnd: %s\n", strerror(errno));
			failures++;
		}
		msgctl(q, IPC_RMID, NULL);
		return;
	}
	memset(&r, 0, sizeof r);
	CHECK(msgrcv(q, &r, sizeof r.mtext, 0, 0) == 6
	      && r.mtype == 1 && strcmp(r.mtext, "hello") == 0,
	      "msgrcv returned %s", r.mtext);
	msgctl(q, IPC_RMID, NULL);
}

static void test_seterr(void)
{
	seterr_fn fn = (seterr_fn)get_sym("_seterr_reply");
	struct test_rpc_msg m;
	struct test_rpc_err e;

	if (fn == NULL)
		return;
	CHECK(sizeof(struct test_rpc_msg) == 96, "rpc_msg size %zu",
	      sizeof(struct test_rpc_msg));
	CHECK(sizeof(struct test_rpc_err) == 24, "rpc_err size %zu",
	      sizeof(struct test_rpc_err));

	memset(&m, 0, sizeof m);
	memset(&e, 0, sizeof e);
	m.rm_direction = 1;
	m.ru.RM_rmb.rp_stat = 0;
	m.ru.RM_rmb.ru.RP_ar.ar_stat = 0;
	e.re_status = 99;
	fn(&m, &e);
	CHECK(e.re_status == 0, "SUCCESS -> status %d", e.re_status);

	memset(&m, 0, sizeof m);
	memset(&e, 0, sizeof e);
	m.ru.RM_rmb.rp_stat = 1;
	m.ru.RM_rmb.ru.RP_dr.rj_stat = 0;
	m.ru.RM_rmb.ru.RP_dr.ru.RJ_versions.low = 2;
	m.ru.RM_rmb.ru.RP_dr.ru.RJ_versions.high = 3;
	fn(&m, &e);
	CHECK(e.re_status == 6, "RPC_MISMATCH -> status %d", e.re_status);
	CHECK(e.ru.RE_vers.low == 2 && e.ru.RE_vers.high == 3,
	      "versions %lu/%lu", e.ru.RE_vers.low, e.ru.RE_vers.high);

	memset(&m, 0, sizeof m);
	memset(&e, 0, sizeof e);
	m.ru.RM_rmb.rp_stat = 0;
	m.ru.RM_rmb.ru.RP_ar.ar_stat = 2; /* PROG_MISMATCH */
	m.ru.RM_rmb.ru.RP_ar.ru.AR_versions.low = 4;
	m.ru.RM_rmb.ru.RP_ar.ru.AR_versions.high = 5;
	fn(&m, &e);
	CHECK(e.re_status == 9, "PROG_MISMATCH -> status %d", e.re_status);
	CHECK(e.ru.RE_vers.low == 4 && e.ru.RE_vers.high == 5,
	      "versions %lu/%lu", e.ru.RE_vers.low, e.ru.RE_vers.high);
}

static void test_ivaliduser(void)
{
	ivaliduser_fn fn = (ivaliduser_fn)get_sym("__ivaliduser");
	uint32_t addr = htonl(0x7f000001);
	FILE *f;

	if (fn == NULL)
		return;
	f = tmpfile();
	if (f == NULL) {
		printf("FAIL: tmpfile: %s\n", strerror(errno));
		failures++;
		return;
	}
	fputs("127.0.0.1 alice\n127.0.0.2 bob\n", f);
	rewind(f);
	CHECK(fn(f, addr, "local", "alice") == 0, "alice should be accepted");
	rewind(f);
	CHECK(fn(f, addr, "local", "bob") == -1, "bob on .1 should be rejected");
	rewind(f);
	CHECK(fn(f, htonl(0x7f000002), "local", "bob") == 0,
	      "bob on .2 should be accepted");
	rewind(f);
	CHECK(fn(f, addr, "local", "carol") == -1,
	      "carol should be rejected");
	fclose(f);

	f = tmpfile();
	if (f == NULL)
		return;
	fputs("127.0.0.1\n", f);
	rewind(f);
	CHECK(fn(f, addr, "alice", "alice") == 0,
	      "bare host with same user should be accepted");
	rewind(f);
	CHECK(fn(f, addr, "alice", "bob") == -1,
	      "bare host with different user should be rejected");
	fclose(f);
}

static void test_misc_symbols(void)
{
#if defined(__x86_64__)
	wcstof128_internal_fn wcstf128 =
		(wcstof128_internal_fn)get_sym("__wcstof128_internal");
#endif
	void *obstack_ptr = get_sym("_obstack");

	CHECK(obstack_ptr != NULL, "_obstack missing");
	CHECK(get_sym("mcount") != NULL, "mcount missing");
	CHECK(get_sym("_mcount") != NULL, "_mcount missing");
	CHECK(get_sym("_dl_mcount_wrapper") != NULL,
	      "_dl_mcount_wrapper missing");
	CHECK(get_sym("__libc_clntudp_bufcreate") != NULL,
	      "__libc_clntudp_bufcreate missing");
	CHECK(get_sym("__libc_rpc_getport") != NULL,
	      "__libc_rpc_getport missing");

#if defined(__x86_64__)
	if (wcstf128 != NULL) {
		wchar_t *end = NULL;
		_Float128 v = wcstf128(L"1.5", &end, 0);

		CHECK(v == (_Float128)1.5 && end != NULL && *end == L'\0',
		      "__wcstof128_internal(1.5) failed");
	}
#endif
}

int main(void)
{
	setlocale(LC_ALL, "C");

	test_assert();
	test_file_change();
	test_inet_aton_exact();
	test_inet_pton_length();
	test_inet6_scopeid();
	test_idna();
	test_addseverity();
	test_small();
	test_strtok_mbrtowc();
	test_ns_names();
	test_msg();
	test_seterr();
	test_ivaliduser();
	test_misc_symbols();

	if (failures != 0) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	printf("remainder_misc: all checks passed\n");
	return 0;
}
