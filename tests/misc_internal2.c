/*
 * glibc-linked checks for src/lib/misc_internal2.c.
 *
 * Internal aliases are resolved with dlsym(RTLD_DEFAULT) while the shim is
 * preloaded, stored in volatile function pointers, and compared with the
 * public function on representative inputs.  Data objects are checked for
 * their documented type/size and sane initial values.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mntent.h>
#include <sched.h>
#include <search.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <wchar.h>
#include <wctype.h>

static int failures;

static void *sym(const char *name)
{
	void *p = dlsym(RTLD_DEFAULT, name);

	if (p == NULL) {
		printf("FAIL dlsym %s: %s\n", name, dlerror());
		failures++;
	}
	return p;
}

static void check_int(const char *what, long long got, long long want)
{
	if (got != want) {
		printf("FAIL %s: got %lld, want %lld\n", what, got, want);
		failures++;
	}
}

static void check_true(const char *what, int cond)
{
	if (!cond) {
		printf("FAIL %s\n", what);
		failures++;
	}
}

static void check_str(const char *what, const char *got, const char *want)
{
	if ((got == NULL) != (want == NULL) ||
	    (got != NULL && strcmp(got, want) != 0)) {
		printf("FAIL %s: got %s, want %s\n", what,
		       got ? got : "(null)", want ? want : "(null)");
		failures++;
	}
}

/*
 * strerror interposer.  musl returns distinct static strings, so a bug
 * that reuses the first result across a second strerror call would stay
 * invisible.  While fake_strerror is set, return one reused buffer like
 * libcs that format into a shared static buffer.
 */
static char *(*real_strerror)(int);
static int fake_strerror;

char *strerror(int errnum)
{
	static char buf[64];

	if (!fake_strerror && real_strerror != NULL)
		return real_strerror(errnum);
	snprintf(buf, sizeof buf, "shared error %d", errnum);
	return buf;
}


static int int_cmp(const void *a, const void *b)
{
	int x = *(const int *)a;
	int y = *(const int *)b;

	return (x > y) - (x < y);
}

static int walk_count;

static void walk_action(const void *node, VISIT which, int depth)
{
	(void)node;
	(void)which;
	(void)depth;
	walk_count++;
}

struct walk_r_closure {
	int count;
	int null_closure_seen;
};

static void walk_r_action(const void *node, VISIT which, void *closure)
{
	struct walk_r_closure *c = closure;

	(void)node;
	(void)which;
	if (c == NULL)
		return;
	c->count++;
}

static void test_trees(void)
{
	typedef void *(*tsearch_fn)(const void *, void **,
				    int (*)(const void *, const void *));
	typedef void *(*tfind_fn)(const void *, void *const *,
				  int (*)(const void *, const void *));
	typedef void *(*tdelete_fn)(const void *, void **,
				    int (*)(const void *, const void *));
	typedef void (*twalk_fn)(const void *,
				 void (*)(const void *, VISIT, int));
	typedef void (*twalk_r_fn)(const void *,
				   void (*)(const void *, VISIT, void *),
				   void *);

	static int keys[] = { 5, 2, 8, 1, 9, 3, 7 };
	void *root = NULL, *pubroot = NULL;
	size_t i;
	int missing = 100;

	tsearch_fn volatile p_tsearch = (tsearch_fn)sym("__tsearch");
	tfind_fn volatile p_tfind = (tfind_fn)sym("__tfind");
	tdelete_fn volatile p_tdelete = (tdelete_fn)sym("__tdelete");
	twalk_fn volatile p_twalk = (twalk_fn)sym("__twalk");
	twalk_r_fn volatile p_twalk_r = (twalk_r_fn)sym("__twalk_r");

	for (i = 0; i < sizeof keys / sizeof keys[0]; i++) {
		if (p_tsearch != NULL)
			check_true("__tsearch insert",
				   p_tsearch(&keys[i], &root, int_cmp) != NULL);
		check_true("tsearch insert",
			   tsearch(&keys[i], &pubroot, int_cmp) != NULL);
	}

	for (i = 0; i < sizeof keys / sizeof keys[0]; i++) {
		if (p_tfind != NULL) {
			void *n = p_tfind(&keys[i], &root, int_cmp);

			/* Both glibc and musl nodes start with the key pointer. */
			check_true("__tfind hit",
				   n != NULL &&
				   *(const int *)*(void *const *)n == keys[i]);
		}
	}
	if (p_tfind != NULL)
		check_true("__tfind miss", p_tfind(&missing, &root, int_cmp) == NULL);

	if (p_twalk != NULL) {
		walk_count = 0;
		p_twalk(root, walk_action);
		check_int("__twalk visits", walk_count, 2 *
			  (long long)(sizeof keys / sizeof keys[0]) - 1);
	}

	if (p_twalk_r != NULL) {
		struct walk_r_closure c = { 0, 0 };

		p_twalk_r(root, walk_r_action, &c);
		check_int("__twalk_r visits", c.count, 2 *
			  (long long)(sizeof keys / sizeof keys[0]) - 1);
	}

	if (p_tdelete != NULL) {
		check_true("__tdelete",
			   p_tdelete(&keys[0], &root, int_cmp) != NULL);
		check_true("__tdelete gone",
			   p_tfind(&keys[0], &root, int_cmp) == NULL);
	}
}


static void test_mntent(void)
{
	typedef FILE *(*setmntent_fn)(const char *, const char *);
	typedef struct mntent *(*getmntent_r_fn)(FILE *, struct mntent *,
						 char *, int);
	typedef int (*endmntent_fn)(FILE *);

	setmntent_fn volatile p_set = (setmntent_fn)sym("__setmntent");
	getmntent_r_fn volatile p_get = (getmntent_r_fn)sym("__getmntent_r");
	endmntent_fn volatile p_end = (endmntent_fn)sym("__endmntent");
	char path[] = "/tmp/g2m-mntent-XXXXXX";
	static const char body[] =
		"# a comment\n"
		"/dev/sda1 / ext4 rw 0 1\n"
		"proc /proc proc ro 0 0\n";
	int fd = mkstemp(path);
	FILE *f, *pf;
	int i;

	if (fd < 0) {
		printf("FAIL mkstemp: %s\n", strerror(errno));
		failures++;
		return;
	}
	check_int("write mntent fixture", (long long)write(fd, body,
			sizeof body - 1), (long long)(sizeof body - 1));
	close(fd);

	f = p_set != NULL ? p_set(path, "r") : NULL;
	pf = setmntent(path, "r");
	check_true("__setmntent", f != NULL);
	check_true("setmntent", pf != NULL);

	for (i = 0; i < 4 && f != NULL && pf != NULL; i++) {
		struct mntent m, pm;
		char buf[256], pbuf[256];
		struct mntent *r = p_get != NULL ? p_get(f, &m, buf,
							 sizeof buf) : NULL;
		struct mntent *pr = getmntent_r(pf, &pm, pbuf, sizeof pbuf);

		check_true("__getmntent_r end parity", (r == NULL) == (pr == NULL));
		if (r == NULL || pr == NULL)
			break;
		check_str("mnt_fsname", r->mnt_fsname, pr->mnt_fsname);
		check_str("mnt_dir", r->mnt_dir, pr->mnt_dir);
		check_str("mnt_type", r->mnt_type, pr->mnt_type);
		check_str("mnt_opts", r->mnt_opts, pr->mnt_opts);
		check_int("mnt_freq", r->mnt_freq, pr->mnt_freq);
		check_int("mnt_passno", r->mnt_passno, pr->mnt_passno);
	}

	if (p_end != NULL && f != NULL)
		check_int("__endmntent", p_end(f), endmntent(pf));
	else if (pf != NULL)
		endmntent(pf);
	unlink(path);
}


static void test_strerror_r(void)
{
	typedef char *(*strerror_r_gnu_fn)(int, char *, size_t);
	strerror_r_gnu_fn volatile p = (strerror_r_gnu_fn)sym("__strerror_r");
	char buf[128];
	char small[8];
	char want[64];
	char *r;

	if (p == NULL)
		return;
	real_strerror = (char *(*)(int))dlsym(RTLD_NEXT, "strerror");

	memset(buf, 'Q', sizeof buf);
	r = p(ENOENT, buf, sizeof buf);
	check_true("__strerror_r known", r != NULL &&
		   strstr(r, "No such file") != NULL);

	memset(buf, 'Q', sizeof buf);
	r = p(0, buf, sizeof buf);
	check_str("__strerror_r zero", r, strerror(0));
	check_true("__strerror_r zero leaves buf", buf[0] == 'Q');

	memset(buf, 'Q', sizeof buf);
	r = p(-1, buf, sizeof buf);
	check_true("__strerror_r negative", r == buf &&
		   strstr(buf, "Unknown error -1") != NULL);

	memset(buf, 'Q', sizeof buf);
	r = p(12345, buf, 0);
	check_true("__strerror_r zero length", r == buf && buf[0] == 'Q');

	memset(buf, 'Q', sizeof buf);
	r = p(12345, buf, sizeof buf);
	check_true("__strerror_r unknown returns buf", r == buf);
	check_true("__strerror_r unknown text",
		   strstr(buf, "Unknown error 12345") != NULL);
	check_true("__strerror_r unknown NUL",
		   memchr(buf, '\0', sizeof buf) != NULL);

	memset(small, 'Q', sizeof small);
	r = p(12345, small, sizeof small);
	check_true("__strerror_r truncates", r == small);
	check_true("__strerror_r truncation NUL",
		   memchr(small, '\0', sizeof small) != NULL);

	/* Force strerror to reuse one buffer: the known/unknown decision
	 * must be made from a copy of the first message. */
	snprintf(want, sizeof want, "shared error %d", ENOENT);
	memset(buf, 'Q', sizeof buf);
	fake_strerror = 1;
	r = p(ENOENT, buf, sizeof buf);
	fake_strerror = 0;
	check_true("__strerror_r shared buffer known",
		   r != NULL && strstr(r, want) != NULL);
	check_true("__strerror_r shared buffer not unknown",
		   r != NULL && strstr(r, "Unknown error") == NULL);
}

static void test_fcntl(void)
{
	typedef int (*fcntl_fn)(int, int, ...);
	fcntl_fn volatile p = (fcntl_fn)sym("__fcntl");
	int fd = open("/dev/null", O_RDONLY);
	int flags;

	if (fd < 0) {
		printf("FAIL open /dev/null: %s\n", strerror(errno));
		failures++;
		return;
	}
	if (p != NULL) {
		flags = fcntl(fd, F_GETFL, 0);
		check_int("__fcntl F_GETFL", p(fd, F_GETFL, 0), flags);
		check_int("__fcntl F_SETFL",
			  p(fd, F_SETFL, flags | O_NONBLOCK),
			  fcntl(fd, F_SETFL, flags | O_NONBLOCK));
		check_int("__fcntl F_GETFD", p(fd, F_GETFD, 0),
			  fcntl(fd, F_GETFD, 0));
	}
	close(fd);
}

static void test_mktemp(void)
{
	typedef char *(*mktemp_fn)(char *);
	mktemp_fn volatile p = (mktemp_fn)sym("__mktemp");
	char a[] = "/tmp/g2m-mktemp-XXXXXX";
	char b[] = "/tmp/g2m-mktemp-XXXXXX";
	char *ra, *rb;

	if (p == NULL)
		return;
	ra = p(a);
	rb = mktemp(b);
	check_true("__mktemp returns template", ra == a);
	check_true("__mktemp filled", ra != NULL &&
		   strlen(ra) == strlen("/tmp/g2m-mktemp-XXXXXX") &&
		   strchr(ra + strlen("/tmp/g2m-mktemp-"), 'X') == NULL);
	check_true("__mktemp length parity", ra != NULL && rb != NULL &&
		   strlen(ra) == strlen(rb));
}

static void test_pgrp(void)
{
	typedef pid_t (*getpgrp_fn)(pid_t);
	getpgrp_fn volatile p = (getpgrp_fn)sym("__bsd_getpgrp");

	if (p == NULL)
		return;
	check_int("__bsd_getpgrp self", p(0), getpgid(0));
	check_int("__bsd_getpgrp pid", p(getpid()), getpgid(getpid()));
}

static void test_wide(void)
{
	typedef int (*iswctype_fn)(wint_t, wctype_t);
	typedef wint_t (*towctrans_fn)(wint_t, wctrans_t);
	iswctype_fn volatile p_isw = (iswctype_fn)sym("__iswctype");
	towctrans_fn volatile p_tow = (towctrans_fn)sym("__towctrans");
	wctype_t alpha = wctype("alpha");
	wctrans_t lower = wctrans("tolower");
	static const wint_t chars[] = { L'a', L'Z', L'1', 0x00e9 };

	if (p_isw != NULL && alpha != (wctype_t)0) {
		size_t i;

		for (i = 0; i < sizeof chars / sizeof chars[0]; i++)
			check_int("__iswctype", !!p_isw(chars[i], alpha),
				  !!iswctype(chars[i], alpha));
	}
	if (p_tow != NULL && lower != (wctrans_t)0) {
		check_int("__towctrans A", p_tow(L'A', lower),
			  towctrans(L'A', lower));
		check_int("__towctrans z", p_tow(L'z', lower),
			  towctrans(L'z', lower));
	}
}

static void test_ascii(void)
{
	typedef int (*ascii_fn)(int);
	ascii_fn volatile p_is = (ascii_fn)sym("__isascii_l");
	ascii_fn volatile p_to = (ascii_fn)sym("__toascii_l");

	if (p_is != NULL) {
		check_int("__isascii_l A", p_is('A'), 1);
		check_int("__isascii_l high", p_is(0x80), 0);
	}
	if (p_to != NULL) {
		check_int("__toascii_l", p_to(0x141), 0x41);
		check_int("__toascii_l plain", p_to('z'), 'z');
	}
}

static void test_profile_frequency(void)
{
	typedef int (*profile_freq_fn)(void);
	profile_freq_fn volatile p = (profile_freq_fn)sym("__profile_frequency");
	long ticks = sysconf(_SC_CLK_TCK);

	if (p == NULL)
		return;
	check_int("__profile_frequency", p(),
		  ticks > 0 ? (long long)ticks : 100);
}

static int clone_child(void *arg)
{
	return *(int *)arg + 1;
}

static void test_clone(void)
{
	typedef int (*clone_fn)(int (*)(void *), void *, int, void *, ...);
	clone_fn volatile p = (clone_fn)sym("__clone");
	static char child_stack[64 * 1024] __attribute__((aligned(16)));
	int arg = 41;
	int status = 0;
	pid_t pid;

	if (p == NULL)
		return;
	alarm(10);
	pid = p(clone_child, child_stack + sizeof child_stack, SIGCHLD, &arg);
	if (pid < 0) {
		printf("FAIL __clone: %s\n", strerror(errno));
		failures++;
		alarm(0);
		return;
	}
	check_int("__clone waitpid", waitpid(pid, &status, 0), pid);
	check_true("__clone exit",
		   WIFEXITED(status) && WEXITSTATUS(status) == 42);
	alarm(0);
}


static void test_data(void)
{
	void *p;

	p = sym("_itoa_lower_digits");
	if (p != NULL) {
		const char *digits = p;

		check_int("_itoa_lower_digits[0]", digits[0], '0');
		check_int("_itoa_lower_digits[10]", digits[10], 'a');
		check_int("_itoa_lower_digits[35]", digits[35], 'z');
	}

	p = sym("_libc_intl_domainname");
	if (p != NULL)
		check_str("_libc_intl_domainname", p, "libc");

	p = sym("__abort_msg");
	if (p != NULL)
		check_true("__abort_msg NULL", *(char **)p == NULL);

	p = sym("__fpu_control");
	if (p != NULL)
		check_int("__fpu_control", *(unsigned short *)p, 0x037f);

	p = sym("__check_rhosts_file");
	if (p != NULL)
		check_int("__check_rhosts_file", *(int *)p, 1);

	p = sym("__rcmd_errstr");
	if (p != NULL)
		check_true("__rcmd_errstr NULL", *(char **)p == NULL);

	p = sym("_res_hconf");
	if (p != NULL)
		check_int("_res_hconf initialized", *(int *)p, 0);

	p = sym("loc1");
	if (p != NULL)
		check_true("loc1 NULL", *(char **)p == NULL);
	p = sym("loc2");
	if (p != NULL)
		check_true("loc2 NULL", *(char **)p == NULL);
	p = sym("locs");
	if (p != NULL)
		check_true("locs NULL", *(char **)p == NULL);
}

int main(void)
{
	test_trees();
	test_mntent();
	test_strerror_r();
	test_fcntl();
	test_mktemp();
	test_pgrp();
	test_wide();
	test_ascii();
	test_profile_frequency();
	test_clone();
	test_data();

	if (failures != 0) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	printf("misc_internal2: all checks passed\n");
	return 0;
}
