/*
 * glibc-linked checks for src/lib/gnu_misc2.c.
 *
 * Expected values were obtained by running the same checks against a real
 * glibc 2.41 (the shim test fixture) and are hard-coded here so the shim is
 * compared with glibc behavior, not with itself.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <error.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <locale.h>
#include <math.h>
#include <netdb.h>
#include <pthread.h>
#include <printf.h>
#include <pwd.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>
#include <wchar.h>

/* Reach the exported isinf function instead of the <math.h> macro. */
#undef isinf

static int failures;

static void check_int(const char *what, long long got, long long want)
{
	if (got != want) {
		printf("FAIL %s: got %lld, want %lld\n", what, got, want);
		failures++;
	}
}

static void check_uint(const char *what, unsigned long long got,
		       unsigned long long want)
{
	if (got != want) {
		printf("FAIL %s: got %llu, want %llu\n", what, got, want);
		failures++;
	}
}

static void check_str(const char *what, const char *got, const char *want)
{
	if ((!got || !want) ? got != want : strcmp(got, want) != 0) {
		printf("FAIL %s: got %s, want %s\n", what,
		       got ? got : "(null)", want ? want : "(null)");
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

static void check_ldouble(const char *what, long double got,
			  long double want)
{
	long double diff = got - want;
	long double adiff = diff < 0 ? -diff : diff;
	long double scale = want < 0 ? -want : want;

	if (!(adiff <= 1e-12L * (1.0L + scale))) {
		printf("FAIL %s: got %La, want %La\n", what, got, want);
		failures++;
	}
}

/* ------------------------------------------------------------------ */
/* strto*_l                                                            */
/* ------------------------------------------------------------------ */

/* The glibc header redirects strtoll_l to __isoc23_strtoll_l; these
 * aliases reach the classic (non-C23) symbols. */
extern long long int classic_strtoll_l(const char *, char **, int, locale_t)
	__asm__("strtoll_l");
extern unsigned long long int classic_strtoull_l(const char *, char **, int,
						locale_t)
	__asm__("strtoull_l");

static void test_strto_l(void)
{
	locale_t loc = newlocale(LC_ALL_MASK, "C", (locale_t)0);
	char *end;
	long long ll;
	unsigned long long ull;
	char big[80];

	if (!loc) {
		puts("FAIL newlocale(C)");
		failures++;
		return;
	}

	/* Classic _l symbols: no 0b prefix. */
	errno = 0;
	ll = classic_strtoll_l("  0b101", &end, 0, loc);
	check_int("strtoll_l classic 0b", ll, 0);
	check_str("strtoll_l classic end", end, "b101");
	check_int("strtoll_l classic errno", errno, 0);
	ll = classic_strtoll_l("0x1f", &end, 0, loc);
	check_int("strtoll_l classic hex", ll, 31);

	errno = 0;
	ull = classic_strtoull_l("18446744073709551615", &end, 10, loc);
	check_uint("strtoull_l classic max", ull, ULLONG_MAX);
	check_int("strtoull_l classic errno", errno, 0);
	ull = classic_strtoull_l("-1", &end, 10, loc);
	check_uint("strtoull_l classic negative", ull, ULLONG_MAX);

	/* C23 variants (reached through the header's strtoll_l redirect). */
	errno = 0;
	ll = strtoll_l("0b101", &end, 0, loc);
	check_int("strtoll_l c23 binary base0", ll, 5);
	check_str("strtoll_l c23 end", end, "");
	check_int("strtoll_l c23 errno", errno, 0);
	ll = strtoll_l("-0b11", &end, 0, loc);
	check_int("strtoll_l c23 negative", ll, -3);
	ll = strtoll_l("0B11", &end, 2, loc);
	check_int("strtoll_l c23 base2", ll, 3);
	ll = strtoll_l("0b102", &end, 0, loc);
	check_int("strtoll_l c23 trailing", ll, 2);
	check_str("strtoll_l c23 trailing end", end, "2");
	ll = strtoll_l("0b2", &end, 0, loc);
	check_int("strtoll_l c23 no digits", ll, 0);
	check_str("strtoll_l c23 no digits end", end, "b2");

	ull = strtoull_l("0b1111", &end, 2, loc);
	check_uint("strtoull_l c23 base2", ull, 15);
	ull = strtoull_l("-0b10", &end, 0, loc);
	check_uint("strtoull_l c23 negative", ull, ULLONG_MAX - 1);

	/* Binary overflow keeps the saturation and ERANGE contract. */
	memcpy(big, "0b", 2);
	memset(big + 2, '1', 70);
	big[72] = 0;
	errno = 0;
	ll = strtoll_l(big, &end, 0, loc);
	check_int("strtoll_l c23 overflow", ll, LLONG_MAX);
	check_int("strtoll_l c23 overflow errno", errno, ERANGE);
	errno = 0;
	ull = strtoull_l(big, &end, 0, loc);
	check_uint("strtoull_l c23 overflow", ull, ULLONG_MAX);
	check_int("strtoull_l c23 overflow errno", errno, ERANGE);

	freelocale(loc);
}

/* ------------------------------------------------------------------ */
/* gnu_dev_*                                                           */
/* ------------------------------------------------------------------ */

static void test_gnu_dev(void)
{
	/* Values reported by glibc 2.41 for these inputs. */
	check_uint("gnu_dev_major", gnu_dev_major(0x123456789abcdefULL),
		   19090381);
	check_uint("gnu_dev_minor", gnu_dev_minor(0x123456789abcdefULL),
		   1450744559);
	check_uint("gnu_dev_makedev",
		   gnu_dev_makedev(0x12345678, 0x9abcdef0),
		   1311771985900370160ULL);

	/* The macros in <sys/sysmacros.h> route through the same functions. */
	{
		static const unsigned int majors[] = {
			0, 1, 0xfff, 0x12345, 0xffffffff
		};
		static const unsigned int minors[] = {
			0, 2, 0xff, 0x6789a, 0xffffffff
		};
		size_t i;

		for (i = 0; i < sizeof majors / sizeof majors[0]; i++) {
			unsigned int m = majors[i], n = minors[i];
			unsigned long long dev = makedev(m, n);

			check_uint("major(makedev)", major(dev), m);
			check_uint("minor(makedev)", minor(dev), n);
		}
	}
}

/* ------------------------------------------------------------------ */
/* jnl / ynl                                                           */
/* ------------------------------------------------------------------ */

/*
 * glibc keeps jnl/ynl in libm, which the test link line does not include.
 * A weak reference would be folded to NULL at link time, so look the
 * symbols up at run time: the shim provides them, a plain glibc run
 * without libm simply skips the checks.  Reference values are from
 * glibc 2.41.
 */
typedef long double (*bessel_fn)(int, long double);

static bessel_fn find_bessel(const char *name)
{
	return (bessel_fn)dlsym(RTLD_DEFAULT, name);
}

static void test_bessel(void)
{
	bessel_fn jnl = find_bessel("jnl");
	bessel_fn ynl = find_bessel("ynl");

	if (!jnl || !ynl) {
		puts("SKIP jnl/ynl (not provided)");
		return;
	}
	check_ldouble("jnl(0,1)", jnl(0, 1.0L), 0xc.3e3fedebdc77c1dp-4L);
	check_ldouble("ynl(0,1)", ynl(0, 1.0L), 0xb.4c011379ac6f95p-7L);
	check_ldouble("jnl(1,1)", jnl(1, 1.0L), 0xe.14e4f74b863629bp-5L);
	check_ldouble("ynl(1,1)", ynl(1, 1.0L), -0xc.7fd903eb35ca24fp-4L);
	check_ldouble("jnl(2,3.5)", jnl(2, 3.5L), 0xe.ad171c6361fb832p-5L);
	check_ldouble("ynl(2,3.5)", ynl(2, 3.5L), 0xb.9d76693825ffcd8p-8L);
	check_ldouble("jnl(0,3.5)", jnl(0, 3.5L), -0xc.2a01a67186a846ap-5L);
	check_ldouble("ynl(0,3.5)", ynl(0, 3.5L), 0xc.18ef7ed7716430ap-6L);
	check_ldouble("jnl(1,3.5)", jnl(1, 3.5L), 0x8.cacb1cce7fa353dp-6L);
	check_ldouble("ynl(1,3.5)", ynl(1, 3.5L), 0xd.20437600cb879f8p-5L);
	check_ldouble("jnl(-2,3.5)", jnl(-2, 3.5L), 0xe.ad171c6361fb832p-5L);
	check_ldouble("ynl(5,10.25)", ynl(5, 10.25L),
		      0xa.427e4dc443720e4p-7L);
	check_ldouble("jnl(3,0.5)", jnl(3, 0.5L), 0xa.804407b86dad17dp-12L);
	check_ldouble("ynl(3,0.5)", ynl(3, 0.5L), -0xa.83cec1334596e34p+2L);
	check_true("ynl(2,-1) is NaN", isnan(ynl(2, -1.0L)) != 0);
}

/* ------------------------------------------------------------------ */
/* floating-point classifiers                                          */
/* ------------------------------------------------------------------ */

static void test_classifiers(void)
{
	volatile float fnan = __builtin_nanf(""), finf = __builtin_inff();
	volatile double dnan = __builtin_nan(""), dinf = __builtin_inf();
	volatile long double lnan = __builtin_nanl(""), linf = __builtin_infl();
	/* Call through volatile pointers so the exported symbols are used
	 * rather than a compiler builtin; the volatile inputs keep GCC
	 * from folding the calls away. */
	int (*volatile p_isnanf)(float) = isnanf;
	int (*volatile p_isnanl)(long double) = isnanl;
	int (*volatile p_isinf)(double) = isinf;
	int (*volatile p_isinff)(float) = isinff;
	int (*volatile p_isinfl)(long double) = isinfl;

	check_true("isnanf NaN", p_isnanf(fnan) != 0);
	check_true("isnanf number", p_isnanf(1.0f) == 0);
	check_true("isnanf inf", p_isnanf(finf) == 0);
	check_true("isnanl NaN", p_isnanl(lnan) != 0);
	check_true("isnanl number", p_isnanl(1.0L) == 0);
	check_true("isnanl inf", p_isnanl(linf) == 0);

	check_int("isinf +inf", p_isinf(dinf), 1);
	check_int("isinf -inf", p_isinf(-dinf), -1);
	check_int("isinf number", p_isinf(1.0), 0);
	check_int("isinf NaN", p_isinf(dnan), 0);
	check_int("isinff +inf", p_isinff(finf), 1);
	check_int("isinff -inf", p_isinff(-finf), -1);
	check_int("isinff number", p_isinff(1.0f), 0);
	check_int("isinff NaN", p_isinff(fnan), 0);
	check_int("isinfl +inf", p_isinfl(linf), 1);
	check_int("isinfl -inf", p_isinfl(-linf), -1);
	check_int("isinfl number", p_isinfl(1.0L), 0);
	check_int("isinfl NaN", p_isinfl(lnan), 0);
}

/* ------------------------------------------------------------------ */
/* profiling hook                                                      */
/* ------------------------------------------------------------------ */

static void test_profiling_hook(void)
{
	/* Forcing the import is the test: the binary only loads and runs
	 * when _dl_mcount_wrapper_check resolves.  With profiling disabled
	 * (musl never enables it) the call must be a harmless no-op. */
	_dl_mcount_wrapper_check((void *)&test_profiling_hook);
	_dl_mcount_wrapper_check(NULL);
}

/* ------------------------------------------------------------------ */
/* GNU error()                                                         */
/* ------------------------------------------------------------------ */

static int capture_stderr(FILE **tmp, int *saved)
{
	fflush(stderr);
	*tmp = tmpfile();
	if (!*tmp)
		return -1;
	*saved = dup(STDERR_FILENO);
	if (*saved < 0) {
		fclose(*tmp);
		return -1;
	}
	if (dup2(fileno(*tmp), STDERR_FILENO) < 0) {
		close(*saved);
		fclose(*tmp);
		return -1;
	}
	return 0;
}

static void release_stderr(FILE *tmp, int saved, char *buf, size_t buflen)
{
	size_t n;

	fflush(stderr);
	dup2(saved, STDERR_FILENO);
	close(saved);
	rewind(tmp);
	n = fread(buf, 1, buflen - 1, tmp);
	buf[n] = 0;
	fclose(tmp);
}

static void custom_progname(void)
{
	fputs("CUSTOM: ", stderr);
}

static void test_error(void)
{
	FILE *tmp;
	int saved;
	char out[2048];

	/* program_invocation_name is initialized from argv[0]. */
	check_true("program_invocation_name set",
		   program_invocation_name != NULL);
	if (program_invocation_name) {
		const char *slash = strrchr(program_invocation_name, '/');
		check_str("program_invocation_short_name",
			  program_invocation_short_name,
			  slash ? slash + 1 : program_invocation_name);
		check_true("program_invocation_short_name is gnu_misc2",
			   strstr(program_invocation_short_name, "gnu_misc2")
			   != NULL);
	}

	check_int("error_message_count initial", error_message_count, 0);
	error_message_count = 0;
	if (capture_stderr(&tmp, &saved) == 0) {
		error(0, 0, "plain %d", 42);
		error(0, ENOENT, "with errno");
		release_stderr(tmp, saved, out, sizeof out);
		check_true("error plain line",
			   strstr(out, ": plain 42\n") != NULL);
		check_true("error errno line",
			   strstr(out,
				  ": with errno: No such file or directory\n")
			   != NULL);
		check_int("error_message_count after two",
			  error_message_count, 2);
	} else {
		puts("FAIL capture stderr");
		failures++;
	}

	/* error_print_progname replaces the program-name prefix. */
	error_print_progname = custom_progname;
	error_message_count = 0;
	if (capture_stderr(&tmp, &saved) == 0) {
		error(0, 0, "custom");
		release_stderr(tmp, saved, out, sizeof out);
		check_true("error custom progname",
			   strstr(out, "CUSTOM: custom\n") != NULL);
	} else {
		failures++;
	}
	error_print_progname = NULL;

	/* A nonzero status exits with that status after printing. */
	{
		pid_t pid = fork();

		if (pid == 0) {
			int devnull = open("/dev/null", O_WRONLY);

			if (devnull >= 0)
				dup2(devnull, STDERR_FILENO);
			error(7, 0, "fatal");
			_exit(99);
		} else if (pid < 0) {
			puts("FAIL fork");
			failures++;
		} else {
			int status = 0;

			waitpid(pid, &status, 0);
			check_true("error status exits",
				   WIFEXITED(status)
				   && WEXITSTATUS(status) == 7);
		}
	}

	/* error_one_per_line suppresses repeats of the same file:line. */
	error_one_per_line = 1;
	error_message_count = 0;
	if (capture_stderr(&tmp, &saved) == 0) {
		error_at_line(0, 0, "unique-file.c", 100, "first");
		error_at_line(0, 0, "unique-file.c", 100, "second");
		error_at_line(0, 0, "unique-file.c", 101, "third");
		release_stderr(tmp, saved, out, sizeof out);
		check_true("error_at_line first", strstr(out, "first") != NULL);
		check_true("error_at_line second suppressed",
			   strstr(out, "second") == NULL);
		check_true("error_at_line third", strstr(out, "third") != NULL);
		check_true("error_at_line file:line",
			   strstr(out, "unique-file.c:100: first") != NULL);
		check_int("error_at_line count", error_message_count, 2);
	} else {
		failures++;
	}
	error_one_per_line = 0;
}

/* ------------------------------------------------------------------ */
/* getprotobyname_r                                                    */
/* ------------------------------------------------------------------ */

struct proto_thread_arg {
	int id;
	int failures;
};

static void *proto_thread(void *p)
{
	struct proto_thread_arg *arg = p;
	struct protoent pe, *res;
	char buf[256];
	int i;

	for (i = 0; i < 200; i++) {
		int rc = getprotobyname_r("tcp", &pe, buf, sizeof buf, &res);

		if (rc != 0 || !res || strcmp(pe.p_name, "tcp") != 0
		    || pe.p_proto != 6) {
			arg->failures++;
			break;
		}
		/* Force interleaving between threads. */
		if ((i & 7) == 0)
			sched_yield();
	}
	return NULL;
}

static void test_getprotobyname_r(void)
{
	struct protoent pe, *res;
	char buf[512];
	int rc;

	rc = getprotobyname_r("tcp", &pe, buf, sizeof buf, &res);
	check_int("getprotobyname_r tcp rc", rc, 0);
	check_true("getprotobyname_r tcp result", res == &pe);
	if (res) {
		check_str("getprotobyname_r tcp name", pe.p_name, "tcp");
		check_int("getprotobyname_r tcp proto", pe.p_proto, 6);
		check_true("getprotobyname_r tcp aliases", pe.p_aliases != NULL);
		/* The name pointer must live in the caller's buffer. */
		check_true("getprotobyname_r name in buf", pe.p_name >= buf
			   && pe.p_name < buf + sizeof buf);
	}

	rc = getprotobyname_r("no-such-protocol", &pe, buf, sizeof buf, &res);
	check_int("getprotobyname_r missing rc", rc, 0);
	check_true("getprotobyname_r missing result", res == NULL);

	rc = getprotobyname_r("tcp", &pe, buf, 4, &res);
	check_int("getprotobyname_r short buffer", rc, ERANGE);
	check_true("getprotobyname_r short result", res == NULL);

	/* Concurrent lookups each use their own caller buffer. */
	{
		pthread_t threads[4];
		struct proto_thread_arg args[4];
		int i;

		for (i = 0; i < 4; i++) {
			args[i].id = i;
			args[i].failures = 0;
			if (pthread_create(&threads[i], NULL, proto_thread,
					   &args[i]) != 0) {
				puts("FAIL pthread_create");
				failures++;
				threads[i] = 0;
			}
		}
		for (i = 0; i < 4; i++) {
			if (threads[i])
				pthread_join(threads[i], NULL);
			check_int("getprotobyname_r thread failures",
				  args[i].failures, 0);
		}
	}
}

/* ------------------------------------------------------------------ */
/* getprotobynumber_r / getprotoent_r                                  */
/* ------------------------------------------------------------------ */

static void test_getprotobynumber_r(void)
{
	struct protoent pe, *res;
	char buf[512];
	int rc;

	rc = getprotobynumber_r(6, &pe, buf, sizeof buf, &res);
	check_int("getprotobynumber_r tcp rc", rc, 0);
	check_true("getprotobynumber_r tcp result", res == &pe);
	if (res) {
		check_str("getprotobynumber_r tcp name", pe.p_name, "tcp");
		check_int("getprotobynumber_r tcp proto", pe.p_proto, 6);
		check_true("getprotobynumber_r tcp aliases",
			   pe.p_aliases != NULL);
		check_true("getprotobynumber_r name in buf",
			   pe.p_name >= buf && pe.p_name < buf + sizeof buf);
	}
	rc = getprotobynumber_r(0, &pe, buf, sizeof buf, &res);
	check_int("getprotobynumber_r 0 rc", rc, 0);
	check_str("getprotobynumber_r 0 name", res ? pe.p_name : "", "ip");
	rc = getprotobynumber_r(17, &pe, buf, sizeof buf, &res);
	check_int("getprotobynumber_r udp rc", rc, 0);
	check_str("getprotobynumber_r udp name", res ? pe.p_name : "", "udp");

	rc = getprotobynumber_r(200, &pe, buf, sizeof buf, &res);
	check_int("getprotobynumber_r missing rc", rc, 0);
	check_true("getprotobynumber_r missing result", res == NULL);

	rc = getprotobynumber_r(6, &pe, buf, 2, &res);
	check_int("getprotobynumber_r short buffer", rc, ERANGE);
	check_true("getprotobynumber_r short result", res == NULL);
}

static void test_getprotoent_r(void)
{
	struct protoent pe, *res;
	char buf[512];
	char first[64] = "";
	int rc, count = 0;

	endprotoent();
	rc = getprotoent_r(&pe, buf, sizeof buf, &res);
	check_int("getprotoent_r first rc", rc, 0);
	check_true("getprotoent_r first result", res == &pe);
	if (res)
		snprintf(first, sizeof first, "%s", pe.p_name);

	while (count++ < 1000) {
		rc = getprotoent_r(&pe, buf, sizeof buf, &res);
		if (rc != 0)
			break;
	}
	check_int("getprotoent_r eof rc", rc, ENOENT);
	check_true("getprotoent_r eof result", res == NULL);

	/* endprotoent() rewinds the shared enumeration. */
	endprotoent();
	rc = getprotoent_r(&pe, buf, sizeof buf, &res);
	check_int("getprotoent_r restart rc", rc, 0);
	check_str("getprotoent_r restart name", res ? pe.p_name : "", first);

	/* A too-small buffer is reported, not silently truncated. */
	endprotoent();
	rc = getprotoent_r(&pe, buf, 1, &res);
	check_int("getprotoent_r short buffer", rc, ERANGE);
	check_true("getprotoent_r short result", res == NULL);
	endprotoent();
}

/* ------------------------------------------------------------------ */
/* reentrant database enumeration                                      */
/* ------------------------------------------------------------------ */

static void test_pwent_grent_r(void)
{
	struct passwd pw, *pwres;
	struct group gr, *grres;
	char buf[1024];
	int rc, n;

	setpwent();
	rc = getpwent_r(&pw, buf, sizeof buf, &pwres);
	check_int("getpwent_r first rc", rc, 0);
	check_true("getpwent_r first result", pwres == &pw);
	if (pwres) {
		check_true("getpwent_r name", pw.pw_name && pw.pw_name[0]);
		check_true("getpwent_r name in buf",
			   pw.pw_name >= buf && pw.pw_name < buf + sizeof buf);
	}
	n = 0;
	while (n++ < 100000
	       && (rc = getpwent_r(&pw, buf, sizeof buf, &pwres)) == 0
	       && pwres)
		;
	check_int("getpwent_r eof rc", rc, ENOENT);
	check_true("getpwent_r eof result", pwres == NULL);
	setpwent();
	rc = getpwent_r(&pw, buf, 2, &pwres);
	check_int("getpwent_r small rc", rc, ERANGE);
	check_true("getpwent_r small result", pwres == NULL);
	endpwent();

	setgrent();
	rc = getgrent_r(&gr, buf, sizeof buf, &grres);
	check_int("getgrent_r first rc", rc, 0);
	check_true("getgrent_r first result", grres == &gr);
	if (grres) {
		check_true("getgrent_r name", gr.gr_name && gr.gr_name[0]);
		check_true("getgrent_r members", gr.gr_mem != NULL);
		check_true("getgrent_r name in buf",
			   gr.gr_name >= buf && gr.gr_name < buf + sizeof buf);
	}
	n = 0;
	while (n++ < 100000
	       && (rc = getgrent_r(&gr, buf, sizeof buf, &grres)) == 0
	       && grres)
		;
	check_int("getgrent_r eof rc", rc, ENOENT);
	check_true("getgrent_r eof result", grres == NULL);
	setgrent();
	rc = getgrent_r(&gr, buf, 2, &grres);
	check_int("getgrent_r small rc", rc, ERANGE);
	check_true("getgrent_r small result", grres == NULL);
	endgrent();
}

static void test_servent_r(void)
{
	struct servent se, *res;
	char buf[1024];
	int rc, n = 0;

	setservent(0);
	rc = getservent_r(&se, buf, sizeof buf, &res);
	check_int("getservent_r first rc", rc, 0);
	check_true("getservent_r first result", res == &se);
	if (res) {
		check_true("getservent_r name", se.s_name && se.s_name[0]);
		check_true("getservent_r proto",
			   se.s_proto && (!strcmp(se.s_proto, "tcp")
					  || !strcmp(se.s_proto, "udp")));
		check_true("getservent_r aliases", se.s_aliases != NULL);
	}
	while (n++ < 5
	       && (rc = getservent_r(&se, buf, sizeof buf, &res)) == 0 && res)
		;
	rc = getservent_r(&se, buf, 1, &res);
	check_int("getservent_r small rc", rc, ERANGE);
	check_true("getservent_r small result", res == NULL);
	endservent();
}

static void test_netent_r(void)
{
	struct netent ne, *res;
	char buf[512];
	int herr, rc, n = 0;

	setnetent(0);
	rc = getnetent_r(&ne, buf, sizeof buf, &res, &herr);
	check_int("getnetent_r first rc", rc, 0);
	check_true("getnetent_r first result", res == &ne);
	if (res) {
		check_true("getnetent_r name", ne.n_name && ne.n_name[0]);
		check_int("getnetent_r type", ne.n_addrtype, AF_INET);
	}
	rc = getnetent_r(&ne, buf, 1, &res, &herr);
	check_int("getnetent_r small rc", rc, ERANGE);
	check_true("getnetent_r small result", res == NULL);
	while (n++ < 100
	       && (rc = getnetent_r(&ne, buf, sizeof buf, &res, &herr)) == 0
	       && res)
		;
	check_int("getnetent_r eof rc", rc, ENOENT);
	check_true("getnetent_r eof result", res == NULL);
	endnetent();

	herr = -99;
	rc = getnetbyname_r("loopback", &ne, buf, sizeof buf, &res, &herr);
	check_int("getnetbyname_r rc", rc, 0);
	check_true("getnetbyname_r result", res == &ne);
	if (res) {
		check_str("getnetbyname_r name", ne.n_name, "loopback");
		check_uint("getnetbyname_r net", ne.n_net, 0x7f000000U);
	}
	herr = -99;
	rc = getnetbyname_r("no-such-network", &ne, buf, sizeof buf, &res,
			    &herr);
	check_int("getnetbyname_r missing rc", rc, 0);
	check_true("getnetbyname_r missing result", res == NULL);
	check_int("getnetbyname_r missing herr", herr, HOST_NOT_FOUND);
	herr = -99;
	rc = getnetbyaddr_r(0x7f000000U, AF_INET, &ne, buf, sizeof buf, &res,
			    &herr);
	check_int("getnetbyaddr_r rc", rc, 0);
	check_str("getnetbyaddr_r name", res ? ne.n_name : "", "loopback");
	herr = -99;
	rc = getnetbyaddr_r(0x0a000000U, AF_INET, &ne, buf, sizeof buf, &res,
			    &herr);
	check_int("getnetbyaddr_r missing rc", rc, 0);
	check_true("getnetbyaddr_r missing result", res == NULL);
}

static void test_hostent_r(void)
{
	struct hostent he, *res;
	char buf[1024];
	int herr, rc, n = 0;

	sethostent(0);
	rc = gethostent_r(&he, buf, sizeof buf, &res, &herr);
	check_int("gethostent_r first rc", rc, 0);
	check_true("gethostent_r first result", res == &he);
	if (res) {
		check_true("gethostent_r name", he.h_name && he.h_name[0]);
		check_true("gethostent_r family",
			   he.h_addrtype == AF_INET
			   || he.h_addrtype == AF_INET6);
		check_true("gethostent_r addr", he.h_addr_list[0] != NULL);
		check_int("gethostent_r addr len",
			  he.h_length,
			  he.h_addrtype == AF_INET ? 4 : 16);
	}
	rc = gethostent_r(&he, buf, 1, &res, &herr);
	check_int("gethostent_r small rc", rc, ERANGE);
	check_true("gethostent_r small result", res == NULL);
	while (n++ < 100000
	       && (rc = gethostent_r(&he, buf, sizeof buf, &res, &herr)) == 0
	       && res)
		;
	check_int("gethostent_r eof rc", rc, ENOENT);
	check_true("gethostent_r eof result", res == NULL);
	endhostent();
}

/* ------------------------------------------------------------------ */
/* base64                                                              */
/* ------------------------------------------------------------------ */

/*
 * __b64_* are libresolv entry points on glibc, and the test link line has
 * no -lresolv, so resolve them at run time: the shim provides them.
 */
typedef int (*b64_ntop_fn)(const unsigned char *, size_t, char *, size_t);
typedef int (*b64_pton_fn)(const char *, unsigned char *, size_t);

static b64_ntop_fn b64_ntop;
static b64_pton_fn b64_pton;

static void check_b64(const char *what, const char *plain,
		      const char *encoded)
{
	unsigned char back[64];
	char out[128];
	int n, m;

	n = b64_ntop((const unsigned char *)plain, strlen(plain), out,
		     sizeof out);
	check_int(what, n, (int)strlen(encoded));
	check_str(what, out, encoded);
	if (n < 0)
		return;
	m = b64_pton(encoded, back, sizeof back);
	check_int(what, m, (int)strlen(plain));
	back[m > 0 ? m : 0] = 0;
	check_str(what, (char *)back, plain);
}

static void test_base64(void)
{
	unsigned char raw[16];
	char out[32];

	b64_ntop = (b64_ntop_fn)dlsym(RTLD_DEFAULT, "__b64_ntop");
	b64_pton = (b64_pton_fn)dlsym(RTLD_DEFAULT, "__b64_pton");
	if (!b64_ntop || !b64_pton) {
		puts("SKIP __b64_ntop/__b64_pton (not provided)");
		return;
	}

	check_b64("b64 empty", "", "");
	check_b64("b64 f", "f", "Zg==");
	check_b64("b64 fo", "fo", "Zm8=");
	check_b64("b64 foo", "foo", "Zm9v");
	check_b64("b64 foob", "foob", "Zm9vYg==");
	check_b64("b64 fooba", "fooba", "Zm9vYmE=");
	check_b64("b64 foobar", "foobar", "Zm9vYmFy");

	/* Whitespace is skipped while decoding. */
	check_int("b64 pton whitespace",
		  b64_pton(" Zm9v YmFy\n", raw, sizeof raw), 6);
	check_true("b64 pton whitespace value",
		   memcmp(raw, "foobar", 6) == 0);
	/* Target size checks. */
	check_int("b64 ntop short",
		  b64_ntop((const unsigned char *)"abc", 3, out, 4), -1);
	check_int("b64 ntop exact",
		  b64_ntop((const unsigned char *)"abc", 3, out, 5), 4);
	check_int("b64 pton short", b64_pton("Zm9vYmFy", raw, 5), -1);
	/* Counting mode with a NULL target. */
	check_int("b64 pton count", b64_pton("Zm9vYmFy", NULL, 0), 6);
	/* Malformed input. */
	check_int("b64 pton bad char", b64_pton("Zm9v!mFy", raw, sizeof raw),
		  -1);
	check_int("b64 pton incomplete", b64_pton("Zm9vY", raw, sizeof raw),
		  -1);
	check_int("b64 pton bad pad", b64_pton("Z===", raw, sizeof raw), -1);
	check_int("b64 pton leftover bits", b64_pton("Zh==", raw, sizeof raw),
		  -1);
	check_int("b64 pton junk after pad", b64_pton("Zg==x", raw, sizeof raw),
		  -1);
}

/* ------------------------------------------------------------------ */
/* innetgr                                                             */
/* ------------------------------------------------------------------ */

typedef int (*innetgr_file_fn)(const char *, const char *, const char *,
			       const char *, const char *);

static void test_innetgr(void)
{
	innetgr_file_fn ng =
		(innetgr_file_fn)dlsym(RTLD_DEFAULT, "g2m_innetgr_file");
	char path[] = "/tmp/g2m-netgroup-XXXXXX";
	int fd;
	static const char data[] =
		"admins (host1,alice,example.com) (host2,bob,example.com)\n"
		"everyone admins (host3, , )\n"
		"loop loop\n"
		"multi (h, u, d) \\\n"
		"      (h2, u2, d2)\n";

	check_int("innetgr public no group", innetgr("g2m-no-such-group",
						    "h", "u", "d"), 0);

	/* The seam lets the test exercise matching without writing
	 * /etc/netgroup; it is only present in the shim. */
	if (!ng) {
		puts("SKIP g2m_innetgr_file (not provided)");
		return;
	}
	fd = mkstemp(path);
	if (fd < 0) {
		puts("FAIL mkstemp netgroup");
		failures++;
		return;
	}
	if (write(fd, data, sizeof data - 1) != (ssize_t)(sizeof data - 1)) {
		puts("FAIL write netgroup");
		failures++;
	}
	close(fd);

	check_int("innetgr triple",
		  ng(path, "admins", "host1", "alice", "example.com"), 1);
	check_int("innetgr host case",
		  ng(path, "admins", "HOST1", "alice", "EXAMPLE.COM"), 1);
	check_int("innetgr user case",
		  ng(path, "admins", "host1", "Alice", "example.com"), 0);
	check_int("innetgr wildcard arg",
		  ng(path, "admins", "host1", "alice", NULL), 1);
	check_int("innetgr empty field wildcard",
		  ng(path, "everyone", "host3", "anyone", "anywhere"), 1);
	check_int("innetgr nested",
		  ng(path, "everyone", "host1", "alice", "example.com"), 1);
	check_int("innetgr no match",
		  ng(path, "admins", "nohost", "alice", "example.com"), 0);
	check_int("innetgr cycle", ng(path, "loop", "h", "u", "d"), 0);
	check_int("innetgr continuation",
		  ng(path, "multi", "h2", "u2", "d2"), 1);
	check_int("innetgr missing group",
		  ng(path, "nogroup", "h", "u", "d"), 0);
	unlink(path);
}

/* ------------------------------------------------------------------ */
/* _nl_msg_cat_cntr                                                    */
/* ------------------------------------------------------------------ */

extern int _nl_msg_cat_cntr;

static void test_msg_cat_cntr(void)
{
	/* Exported for gettext implementations; the shim has no catalog
	 * machinery to bump it, but it must exist and be readable. */
	check_true("_nl_msg_cat_cntr readable", _nl_msg_cat_cntr >= 0);
}

/* ------------------------------------------------------------------ */
/* parse_printf_format                                                 */
/* ------------------------------------------------------------------ */

#define PF_SENTINEL 0x12345678

static void check_pf(const char *fmt, size_t want_n, const int *want,
		     size_t want_slots)
{
	int types[8];
	size_t n, i;

	for (i = 0; i < 8; i++)
		types[i] = PF_SENTINEL;
	n = parse_printf_format(fmt, 8, types);
	if (n != want_n) {
		printf("FAIL parse_printf_format(\"%s\"): n=%zu, want %zu\n",
		       fmt, n, want_n);
		failures++;
		return;
	}
	for (i = 0; i < want_slots; i++) {
		if (want[i] == -1) {
			if (types[i] != PF_SENTINEL) {
				printf("FAIL parse_printf_format(\"%s\") "
				       "slot %zu changed\n", fmt, i);
				failures++;
			}
		} else if (types[i] != want[i]) {
			printf("FAIL parse_printf_format(\"%s\") slot %zu: "
			       "got %#x, want %#x\n", fmt, i,
			       (unsigned)types[i], (unsigned)want[i]);
			failures++;
		}
	}
}

static void test_parse_printf_format(void)
{
	static const struct {
		const char *fmt;
		size_t n;
		int types[4];
		size_t slots;
	} cases[] = {
		{ "%d", 1, { PA_INT }, 1 },
		{ "%i", 1, { PA_INT }, 1 },
		{ "%u", 1, { PA_INT }, 1 },
		{ "%x", 1, { PA_INT }, 1 },
		{ "%b", 1, { PA_INT }, 1 },
		{ "%B", 1, { PA_INT }, 1 },
		{ "%hhd", 1, { PA_CHAR }, 1 },
		{ "%hd", 1, { PA_INT | PA_FLAG_SHORT }, 1 },
		{ "%ld", 1, { PA_INT | PA_FLAG_LONG }, 1 },
		{ "%lld", 1, { PA_INT | PA_FLAG_LONG }, 1 },
		{ "%jd", 1, { PA_INT | PA_FLAG_LONG }, 1 },
		{ "%zd", 1, { PA_INT | PA_FLAG_LONG }, 1 },
		{ "%td", 1, { PA_INT | PA_FLAG_LONG }, 1 },
		{ "%Ld", 1, { PA_INT }, 1 },
		{ "%f", 1, { PA_DOUBLE }, 1 },
		{ "%a", 1, { PA_DOUBLE }, 1 },
		{ "%Lf", 1, { PA_DOUBLE | PA_FLAG_LONG_DOUBLE }, 1 },
		{ "%10.3Lg", 1, { PA_DOUBLE | PA_FLAG_LONG_DOUBLE }, 1 },
		{ "%c", 1, { PA_CHAR }, 1 },
		{ "%lc", 1, { PA_CHAR }, 1 },
		{ "%C", 1, { PA_WCHAR }, 1 },
		{ "%s", 1, { PA_STRING }, 1 },
		{ "%ls", 1, { PA_STRING }, 1 },
		{ "%S", 1, { PA_WSTRING }, 1 },
		{ "%p", 1, { PA_POINTER }, 1 },
		{ "%n", 1, { PA_INT | PA_FLAG_PTR }, 1 },
		{ "%hhn", 1, { PA_INT | PA_FLAG_PTR }, 1 },
		{ "%ln", 1, { PA_INT | PA_FLAG_PTR }, 1 },
		{ "%m", 0, { 0 }, 0 },
		{ "%%", 0, { 0 }, 0 },
		{ "%q", 0, { 0 }, 0 },
		{ "%", 0, { 0 }, 0 },
		{ "%5", 0, { 0 }, 0 },
		{ "%*d", 2, { PA_INT, PA_INT }, 2 },
		{ "%.*f", 2, { PA_INT, PA_DOUBLE }, 2 },
		{ "%*.*s", 3, { PA_INT, PA_INT, PA_STRING }, 3 },
		{ "%2$d", 2, { -1, PA_INT }, 2 },
		{ "%1$s %2$d", 2, { PA_STRING, PA_INT }, 2 },
		{ "%2$*1$d", 2, { PA_INT, PA_INT }, 2 },
		{ "%*2$d", 2, { PA_INT, PA_INT }, 2 },
		{ "%1$*2$.*3$f", 3, { PA_DOUBLE, PA_INT, PA_INT }, 3 },
		{ "%1$d %1$d", 1, { PA_INT }, 1 },
		{ "%1$", 1, { -1 }, 1 },
	};
	size_t i;
	int types[4];

	for (i = 0; i < sizeof cases / sizeof cases[0]; i++)
		check_pf(cases[i].fmt, cases[i].n, cases[i].types,
			 cases[i].slots);

	/* A short ARGTYPES array is truncated, but the count is complete. */
	types[0] = PF_SENTINEL;
	check_int("parse_printf_format truncation count",
		  (long long)parse_printf_format("%d %s", 1, types), 2);
	check_int("parse_printf_format truncation type", types[0], PA_INT);

	/* n == 0 with a NULL array is allowed and only reports the count. */
	check_int("parse_printf_format null array",
		  (long long)parse_printf_format("%d", 0, NULL), 1);
}

/* ------------------------------------------------------------------ */
/* random_r family                                                     */
/* ------------------------------------------------------------------ */

union rand_state {
	char c[512];
	int32_t i[128];
};

static void check_random_size(size_t size, int type, int deg, int sep,
			      const int32_t *first)
{
	union rand_state state;
	struct random_data rd;
	int32_t v;
	int i, rc;

	memset(&rd, 0, sizeof rd);
	memset(&state, 0, sizeof state);
	rc = initstate_r(12345, state.c, size, &rd);
	check_int("initstate_r rc", rc, 0);
	check_int("initstate_r type", rd.rand_type, type);
	check_int("initstate_r degree", rd.rand_deg, deg);
	check_int("initstate_r separation", rd.rand_sep, sep);
	for (i = 0; i < 3; i++) {
		rc = random_r(&rd, &v);
		check_int("random_r rc", rc, 0);
		check_int("random_r value", v, first[i]);
	}
}

static void test_random_r(void)
{
	static const int32_t type0[] = { 1406932606, 654583775, 1449466924 };
	static const int32_t type1[] = { 91663297, 228763407, 498755455 };
	static const int32_t type2[] = { 483233980, 1758683219, 554544712 };
	static const int32_t type3[] = { 383100999, 858300821, 357768173 };
	static const int32_t type4[] = { 1533685646, 659883909, 74987985 };
	static const int32_t srandom42[] = { 472624893, 994493761, 100792968 };
	union rand_state state, saved;
	struct random_data rd;
	int32_t v;
	int i, rc;

	check_random_size(8, 0, 0, 0, type0);
	check_random_size(16, 0, 0, 0, type0);
	check_random_size(32, 1, 7, 3, type1);
	check_random_size(64, 2, 15, 1, type2);
	check_random_size(128, 3, 31, 3, type3);
	check_random_size(256, 4, 63, 1, type4);
	check_random_size(257, 4, 63, 1, type4);

	/* Invalid state sizes are rejected with EINVAL. */
	memset(&rd, 0, sizeof rd);
	errno = 0;
	rc = initstate_r(1, state.c, 4, &rd);
	check_int("initstate_r too small rc", rc, -1);
	check_int("initstate_r too small errno", errno, EINVAL);
	errno = 0;
	rc = initstate_r(1, state.c, 7, &rd);
	check_int("initstate_r 7 rc", rc, -1);
	check_int("initstate_r 7 errno", errno, EINVAL);

	/* Save the state, consume numbers, restore, and replay them. */
	memset(&rd, 0, sizeof rd);
	initstate_r(12345, state.c, 256, &rd);
	memcpy(&saved, &state, sizeof saved);
	{
		int32_t first[3], replay[3];

		for (i = 0; i < 3; i++)
			random_r(&rd, &first[i]);
		rc = setstate_r(saved.c, &rd);
		check_int("setstate_r rc", rc, 0);
		check_int("setstate_r type", rd.rand_type, 4);
		for (i = 0; i < 3; i++) {
			random_r(&rd, &replay[i]);
			check_int("setstate_r replay", replay[i], first[i]);
		}
	}

	/* srandom_r reseeds an initialized state. */
	memset(&rd, 0, sizeof rd);
	initstate_r(1, state.c, 256, &rd);
	rc = srandom_r(42, &rd);
	check_int("srandom_r rc", rc, 0);
	for (i = 0; i < 3; i++) {
		random_r(&rd, &v);
		check_int("srandom_r value", v, srandom42[i]);
	}

	/* NULL arguments. */
	errno = 0;
	check_int("random_r null", random_r(NULL, &v), -1);
	check_int("random_r null errno", errno, EINVAL);
	errno = 0;
	check_int("initstate_r null buf", initstate_r(1, state.c, 256, NULL),
		  -1);
	check_int("initstate_r null buf errno", errno, EINVAL);
	errno = 0;
	check_int("setstate_r null buf", setstate_r(state.c, NULL), -1);
	check_int("setstate_r null buf errno", errno, EINVAL);
}

/* ------------------------------------------------------------------ */
/* fortified wrappers                                                  */
/* ------------------------------------------------------------------ */

extern size_t __strlcpy_chk(char *, const char *, size_t, size_t);
extern size_t __wcstombs_chk(char *, const wchar_t *, size_t, size_t);

static int expect_abort(void (*fn)(void))
{
	pid_t pid = fork();
	int status = 0;

	if (pid == 0) {
		struct rlimit no_core = { 0, 0 };
		int devnull = open("/dev/null", O_WRONLY);

		setrlimit(RLIMIT_CORE, &no_core);
		if (devnull >= 0) {
			dup2(devnull, STDERR_FILENO);
			dup2(devnull, STDOUT_FILENO);
		}
		fn();
		_exit(0);
	}
	if (pid < 0)
		return 0;
	waitpid(pid, &status, 0);
	return WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT;
}

static char abort_dst[8];

static void abort_strlcpy(void)
{
	(void)__strlcpy_chk(abort_dst, "x", sizeof abort_dst + 8,
			    sizeof abort_dst);
}

static void abort_wcstombs(void)
{
	char dst[4];
	static const wchar_t src[] = L"abcdef";

	(void)__wcstombs_chk(dst, src, 8, sizeof dst);
}

static void test_fortify(void)
{
	char dst[8];
	wchar_t wsrc[] = L"abc";
	char wdst[16];

	/* Short input that fits must never abort, even with n == dstlen. */
	check_uint("__strlcpy_chk short", __strlcpy_chk(dst, "ab", sizeof dst,
						       sizeof dst), 2);
	check_str("__strlcpy_chk short value", dst, "ab");
	check_uint("__strlcpy_chk exact", __strlcpy_chk(dst, "abcdefg",
						      sizeof dst,
						      sizeof dst), 7);
	check_str("__strlcpy_chk exact value", dst, "abcdefg");
	check_uint("__strlcpy_chk truncate", __strlcpy_chk(dst, "abcdefgh", 4,
							 sizeof dst), 8);
	check_str("__strlcpy_chk truncate value", dst, "abc");
	check_true("__strlcpy_chk overflow aborts", expect_abort(abort_strlcpy));

	check_uint("__wcstombs_chk", __wcstombs_chk(wdst, wsrc, sizeof wdst,
						   sizeof wdst), 3);
	check_str("__wcstombs_chk value", wdst, "abc");
	check_uint("__wcstombs_chk truncate", __wcstombs_chk(wdst, wsrc, 2,
							   sizeof wdst), 2);
	check_true("__wcstombs_chk truncate value", wdst[0] == 'a'
		   && wdst[1] == 'b');
	check_true("__wcstombs_chk overflow aborts",
		   expect_abort(abort_wcstombs));
}

int main(void)
{
	test_strto_l();
	test_gnu_dev();
	test_bessel();
	test_classifiers();
	test_profiling_hook();
	test_error();
	test_getprotobyname_r();
	test_getprotobynumber_r();
	test_getprotoent_r();
	test_pwent_grent_r();
	test_servent_r();
	test_netent_r();
	test_hostent_r();
	test_base64();
	test_innetgr();
	test_msg_cat_cntr();
	test_parse_printf_format();
	test_random_r();
	test_fortify();

	if (failures) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	puts("gnu_misc2 OK");
	return 0;
}
