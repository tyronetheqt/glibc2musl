/*
 * fenv.c -- floating-point environment and the GNU exception-mask
 * extensions.
 *
 * The glibc test link line includes libc but not libm, and glibc keeps
 * every fenv entry point in libm.  Each function is therefore resolved
 * by name from the preloaded shim with dlsym(RTLD_DEFAULT), which still
 * exercises the real SysV ABI through function pointers.  The GNU
 * extensions (fegetexcept, feenableexcept, fedisableexcept) exist only
 * in the shim, so they prove the shim is the implementation under test.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fenv.h>
#include <stdio.h>

/* musl's <fenv.h> lacks the GNU exception-mask extensions. */
#ifndef __GLIBC__
extern int fegetexcept(void);
extern int feenableexcept(int);
extern int fedisableexcept(int);
#endif

typedef int (*clear_fn)(int);
typedef int (*getflag_fn)(fexcept_t *, int);
typedef int (*setflag_fn)(const fexcept_t *, int);
typedef int (*raise_fn)(int);
typedef int (*test_fn)(int);
typedef int (*getround_fn)(void);
typedef int (*setround_fn)(int);
typedef int (*getenv_fn)(fenv_t *);
typedef int (*hold_fn)(fenv_t *);
typedef int (*setenv_fn)(const fenv_t *);
typedef int (*update_fn)(const fenv_t *);
typedef int (*getexcept_fn)(void);
typedef int (*enable_fn)(int);

static clear_fn p_feclearexcept;
static getflag_fn p_fegetexceptflag;
static setflag_fn p_fesetexceptflag;
static raise_fn p_feraiseexcept;
static test_fn p_fetestexcept;
static getround_fn p_fegetround;
static setround_fn p_fesetround;
static getenv_fn p_fegetenv;
static hold_fn p_feholdexcept;
static setenv_fn p_fesetenv;
static update_fn p_feupdateenv;
static getexcept_fn p_fegetexcept;
static enable_fn p_feenableexcept;
static enable_fn p_fedisableexcept;

static int checks;
static int failures;

#define CHECK(cond)							\
	do {								\
		checks++;						\
		if (!(cond)) {						\
			failures++;					\
			printf("FAIL %s:%d: %s\n", __FILE__, __LINE__,	\
			       #cond);					\
		}							\
	} while (0)

/*
 * G2M_FENV_DIRECT links this test against src/lib/fenv.c in a static
 * native binary (the i386 toolchain has no dynamic libc to dlsym from),
 * so the entry points are called directly.
 */
#ifdef G2M_FENV_DIRECT
#define NEED(fn) ((void *)(fn))
#else
static void *need(const char *name)
{
	void *p = dlsym(RTLD_DEFAULT, name);

	checks++;
	if (!p) {
		failures++;
		printf("FAIL resolve %s: %s\n", name, dlerror());
	}
	return p;
}
#define NEED(fn) need(#fn)
#endif

/* Raise one exception and require exactly that flag to appear. */
static void check_raise(int except)
{
	p_feclearexcept(FE_ALL_EXCEPT);
	CHECK(p_fetestexcept(FE_ALL_EXCEPT) == 0);
	CHECK(p_feraiseexcept(except) == 0);
	CHECK((p_fetestexcept(FE_ALL_EXCEPT) & except) == except);
	p_feclearexcept(FE_ALL_EXCEPT);
}

static void test_round(void)
{
	static const int modes[] = {
		FE_TONEAREST, FE_DOWNWARD, FE_UPWARD, FE_TOWARDZERO
	};
	size_t i;
	int before;

	for (i = 0; i < sizeof modes / sizeof modes[0]; i++) {
		CHECK(p_fesetround(modes[i]) == 0);
		CHECK(p_fegetround() == modes[i]);
	}
	CHECK(p_fesetround(FE_TONEAREST) == 0);
	before = p_fegetround();
	CHECK(p_fesetround(0x123) != 0);
	CHECK(p_fegetround() == before);
}

static void test_except(void)
{
	static const int excepts[] = {
		FE_INVALID, FE_DIVBYZERO, FE_OVERFLOW, FE_UNDERFLOW,
		FE_INEXACT
	};
	fexcept_t flag;
	size_t i;

	p_feclearexcept(FE_ALL_EXCEPT);
	CHECK(p_fetestexcept(FE_ALL_EXCEPT) == 0);

	for (i = 0; i < sizeof excepts / sizeof excepts[0]; i++)
		check_raise(excepts[i]);

	/* get/set except flag round trip. */
	p_feclearexcept(FE_ALL_EXCEPT);
	p_feraiseexcept(FE_INEXACT);
	flag = 0;
	CHECK(p_fegetexceptflag(&flag, FE_ALL_EXCEPT) == 0);
	CHECK((flag & FE_INEXACT) != 0);
	p_feclearexcept(FE_ALL_EXCEPT);
	CHECK(p_fetestexcept(FE_INEXACT) == 0);
	CHECK(p_fesetexceptflag(&flag, FE_INEXACT) == 0);
	CHECK((p_fetestexcept(FE_INEXACT) & FE_INEXACT) != 0);
	p_feclearexcept(FE_ALL_EXCEPT);
}

static void test_enable(void)
{
	CHECK(p_fedisableexcept(FE_ALL_EXCEPT) >= 0);
	CHECK(p_fegetexcept() == 0);
	CHECK(p_feenableexcept(FE_INVALID) == 0);
	CHECK(p_fegetexcept() == FE_INVALID);
	CHECK(p_feenableexcept(FE_DIVBYZERO) == FE_INVALID);
	CHECK(p_fegetexcept() == (FE_INVALID | FE_DIVBYZERO));
	CHECK(p_fedisableexcept(FE_INVALID) ==
	      (FE_INVALID | FE_DIVBYZERO));
	CHECK(p_fegetexcept() == FE_DIVBYZERO);
	CHECK(p_fedisableexcept(FE_ALL_EXCEPT) == FE_DIVBYZERO);
	CHECK(p_fegetexcept() == 0);
}

static void test_env(void)
{
	fenv_t env, orig;

	CHECK(p_fegetenv(&orig) == 0);

	/* A saved environment restores rounding, masks and flags. */
	p_feclearexcept(FE_ALL_EXCEPT);
	CHECK(p_fesetround(FE_UPWARD) == 0);
	CHECK(p_feenableexcept(FE_OVERFLOW) == 0);
	p_feraiseexcept(FE_INEXACT);
	CHECK(p_fegetenv(&env) == 0);

	CHECK(p_fesetround(FE_DOWNWARD) == 0);
	p_fedisableexcept(FE_ALL_EXCEPT);
	p_feclearexcept(FE_ALL_EXCEPT);
	CHECK(p_fesetenv(&env) == 0);
	CHECK(p_fegetround() == FE_UPWARD);
	CHECK(p_fegetexcept() == FE_OVERFLOW);
	CHECK((p_fetestexcept(FE_INEXACT) & FE_INEXACT) != 0);

	/* hold/update: saved flags come back, new ones are re-raised. */
	p_feclearexcept(FE_ALL_EXCEPT);
	CHECK(p_fesetround(FE_TONEAREST) == 0);
	p_fedisableexcept(FE_ALL_EXCEPT);
	p_feraiseexcept(FE_INEXACT);
	CHECK(p_feholdexcept(&env) == 0);
	CHECK(p_fetestexcept(FE_ALL_EXCEPT) == 0);
	CHECK(p_fegetexcept() == 0);
	p_feraiseexcept(FE_DIVBYZERO);
	CHECK(p_feupdateenv(&env) == 0);
	CHECK((p_fetestexcept(FE_DIVBYZERO) & FE_DIVBYZERO) != 0);
	CHECK((p_fetestexcept(FE_INEXACT) & FE_INEXACT) != 0);

	/* Default environment: nearest rounding, all exceptions masked. */
	CHECK(p_fesetenv(FE_DFL_ENV) == 0);
	CHECK(p_fegetround() == FE_TONEAREST);
	CHECK(p_fegetexcept() == 0);
	CHECK(p_fetestexcept(FE_ALL_EXCEPT) == 0);

	/* No-mask environment enables every exception. */
#ifdef FE_NOMASK_ENV
	CHECK(p_fesetenv(FE_NOMASK_ENV) == 0);
	CHECK(p_fegetexcept() == FE_ALL_EXCEPT);
#endif

	CHECK(p_fesetenv(&orig) == 0);
}

int main(void)
{
	p_feclearexcept = (clear_fn)NEED(feclearexcept);
	p_fegetexceptflag = (getflag_fn)NEED(fegetexceptflag);
	p_fesetexceptflag = (setflag_fn)NEED(fesetexceptflag);
	p_feraiseexcept = (raise_fn)NEED(feraiseexcept);
	p_fetestexcept = (test_fn)NEED(fetestexcept);
	p_fegetround = (getround_fn)NEED(fegetround);
	p_fesetround = (setround_fn)NEED(fesetround);
	p_fegetenv = (getenv_fn)NEED(fegetenv);
	p_feholdexcept = (hold_fn)NEED(feholdexcept);
	p_fesetenv = (setenv_fn)NEED(fesetenv);
	p_feupdateenv = (update_fn)NEED(feupdateenv);
	p_fegetexcept = (getexcept_fn)NEED(fegetexcept);
	p_feenableexcept = (enable_fn)NEED(feenableexcept);
	p_fedisableexcept = (enable_fn)NEED(fedisableexcept);

	if (failures)
		return 1;

	test_round();
	test_except();
	test_enable();
	test_env();

	printf("fenv: %d checks, %d failures\n", checks, failures);
	return failures != 0;
}
