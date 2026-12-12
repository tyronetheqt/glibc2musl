/*
 * Floating-point environment for glibc ABI consumers.
 *
 * musl provides the ISO C fenv functions, but glibc additionally exports
 * the GNU extensions fegetexcept, feenableexcept and fedisableexcept,
 * which control the exception masks (musl does not have them).  This file
 * implements the complete glibc-visible set, so a glibc program sees one
 * consistent implementation and, in particular, an environment saved by
 * fegetenv and restored by fesetenv keeps the enabled-exception masks.
 *
 * The implementation talks to the hardware directly; it never calls a
 * libc fenv routine, so there is no recursion through the interposed
 * symbols.
 *
 * x86-64: the x87 control/status words and the SSE MXCSR register.  The
 * fenv_t layout is the one glibc documents: the 28-byte x87 environment
 * followed by the MXCSR value.
 *
 * i386: the x87 control/status words.  SSE is used only when CPUID says
 * the CPU has it; the MXCSR value is carried in fenv_t.__eip, which is
 * the same place glibc's i386 implementation keeps it (the i386 fenv_t
 * has no separate MXCSR field).  On a CPU without SSE the x87 unit is
 * the whole environment.
 *
 * Semantics follow glibc: FE_* values are the hardware status bits,
 * feenableexcept/fedisableexcept return the previously enabled set,
 * fesetround returns 1 for an invalid rounding mode, and fesetenv
 * understands FE_DFL_ENV and FE_NOMASK_ENV.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <fenv.h>
#include <stdint.h>

#ifndef __FE_DENORM
#define __FE_DENORM 0x02
#endif

#ifndef FE_NOMASK_ENV
#define FE_NOMASK_ENV ((const fenv_t *)-2)
#endif

/* All exceptions, including the x86-specific denormal operand flag. */
#define G2M_FE_ALL_EXCEPT_X86 \
	((int)(FE_ALL_EXCEPT | __FE_DENORM))
/* x87 extended precision control (glibc's _FPU_EXTENDED). */
#define G2M_FPU_EXTENDED 0x0300


/* ---- x87 helpers ---------------------------------------------------- */

static unsigned short g2m_fnstcw(void)
{
	unsigned short cw;

	__asm__ ("fnstcw %0" : "=m" (cw));
	return cw;
}

static void g2m_fldcw(unsigned short cw)
{
	__asm__ ("fldcw %0" : : "m" (cw));
}

static unsigned short g2m_fnstsw(void)
{
	unsigned short sw;

	__asm__ ("fnstsw %0" : "=a" (sw));
	return sw;
}

static void g2m_fnstenv(fenv_t *env)
{
	__asm__ ("fnstenv %0" : "=m" (*env));
}

static void g2m_fldenv(const fenv_t *env)
{
	__asm__ ("fldenv %0" : : "m" (*env));
}

static void g2m_fnclex(void)
{
	__asm__ ("fnclex");
}

static void g2m_fwait(void)
{
	__asm__ volatile ("fwait");
}


/* ---- SSE helpers ---------------------------------------------------- */

/*
 * The MXCSR is stored in fenv_t.__mxcsr on x86-64.  i386 glibc stores it
 * in fenv_t.__eip because that architecture's fenv_t predates SSE.
 */
#if defined(__x86_64__)
#define G2M_ENV_MXCSR(env) ((env)->__mxcsr)
#else
#define G2M_ENV_MXCSR(env) ((env)->__eip)
#endif

static unsigned int g2m_stmxcsr(void)
{
	unsigned int mxcsr;

	__asm__ ("stmxcsr %0" : "=m" (mxcsr));
	return mxcsr;
}

static void g2m_ldmxcsr(unsigned int mxcsr)
{
	__asm__ ("ldmxcsr %0" : : "m" (mxcsr));
}

#if defined(__x86_64__)
/* SSE2 is part of the x86-64 baseline. */
static int g2m_has_sse(void)
{
	return 1;
}
#else
/* CPUID leaf 1, EDX bit 25.  EBX is preserved around CPUID because it
 * may hold the PIC register. */
static int g2m_has_sse(void)
{
	unsigned int eax = 1, ebx_saved, ecx = 0, edx = 0;

	__asm__ volatile (
		"movl %%ebx, %1\n\t"
		"cpuid\n\t"
		"movl %1, %%ebx"
		: "+a" (eax), "=m" (ebx_saved), "+c" (ecx), "=d" (edx));
	return (int)((edx >> 25) & 1);
}
#endif


/* ---- exception flags ------------------------------------------------ */

G2M_EXPORT int feclearexcept(int excepts)
{
	fenv_t env;

	excepts &= FE_ALL_EXCEPT;
	g2m_fnstenv(&env);
	env.__status_word &= (unsigned short)~excepts;
	g2m_fldenv(&env);
	if (g2m_has_sse())
		g2m_ldmxcsr(g2m_stmxcsr() & ~(unsigned int)excepts);
	return 0;
}

G2M_EXPORT int fegetexceptflag(fexcept_t *flagp, int excepts)
{
	fexcept_t sw = g2m_fnstsw();
	unsigned int mxcsr = 0;

	if (g2m_has_sse())
		mxcsr = g2m_stmxcsr();
	if (flagp)
		*flagp = (fexcept_t)((sw | mxcsr) & FE_ALL_EXCEPT & excepts);
	return 0;
}

G2M_EXPORT int fesetexceptflag(const fexcept_t *flagp, int excepts)
{
	fenv_t env;
	fexcept_t flag = flagp ? *flagp : 0;

	excepts &= FE_ALL_EXCEPT;
	g2m_fnstenv(&env);
	if (g2m_has_sse()) {
		unsigned int mxcsr = g2m_stmxcsr();

		/* Clear in both units; set only in SSE, which cannot
		 * trap on a pending flag. */
		env.__status_word &=
			(unsigned short)~(excepts & ~(int)flag);
		g2m_fldenv(&env);
		mxcsr ^= (mxcsr ^ (unsigned int)flag) & (unsigned int)excepts;
		g2m_ldmxcsr(mxcsr);
	} else {
		env.__status_word ^=
			(unsigned short)((env.__status_word ^ flag) &
					 (unsigned int)excepts);
		if ((~env.__control_word) & env.__status_word &
		    (unsigned int)excepts) {
			/* Setting an unmasked flag would trap. */
			g2m_fldcw(env.__control_word);
			return -1;
		}
		g2m_fldenv(&env);
	}
	return 0;
}

static void g2m_raise_x87_flag(int flag)
{
	fenv_t env;

	g2m_fnstenv(&env);
	env.__status_word |= (unsigned short)flag;
	g2m_fldenv(&env);
	g2m_fwait();
}

static int g2m_feraiseexcept(int excepts)
{
	if (excepts & FE_INVALID) {
#if defined(__x86_64__)
		float f = 0.0f;

		__asm__ __volatile__ ("divss %0, %0" : "+x" (f));
		(void)&f;
#else
		double d;

		__asm__ __volatile__ ("fldz; fdiv %%st, %%st(0); fwait"
				      : "=t" (d));
		(void)&d;
#endif
	}
	if (excepts & FE_DIVBYZERO) {
#if defined(__x86_64__)
		float f = 1.0f;
		float g = 0.0f;

		__asm__ __volatile__ ("divss %1, %0" : "+x" (f) : "x" (g));
		(void)&f;
#else
		double d;

		__asm__ __volatile__ ("fldz; fld1; fdivp %%st, %%st(1); fwait"
				      : "=t" (d));
		(void)&d;
#endif
	}
	/* glibc raises these one at a time in this order. */
	if (excepts & FE_OVERFLOW)
		g2m_raise_x87_flag(FE_OVERFLOW);
	if (excepts & FE_UNDERFLOW)
		g2m_raise_x87_flag(FE_UNDERFLOW);
	if (excepts & FE_INEXACT)
		g2m_raise_x87_flag(FE_INEXACT);
	return 0;
}

G2M_EXPORT int feraiseexcept(int excepts)
{
	return g2m_feraiseexcept(excepts);
}

G2M_EXPORT int fetestexcept(int excepts)
{
	unsigned short sw = g2m_fnstsw();
	unsigned int mxcsr = 0;

	if (g2m_has_sse())
		mxcsr = g2m_stmxcsr();
	return (int)((sw | mxcsr) & (unsigned int)excepts & FE_ALL_EXCEPT);
}


/* ---- rounding ------------------------------------------------------- */

G2M_EXPORT int fegetround(void)
{
	/* glibc reports the x87 rounding mode; SSE is expected to match. */
	return g2m_fnstcw() & 0xc00;
}

G2M_EXPORT int fesetround(int round)
{
	unsigned short cw;

	if (round & ~0xc00)
		return 1;
	cw = g2m_fnstcw();
	cw = (unsigned short)((cw & ~0xc00) | (round & 0xc00));
	g2m_fldcw(cw);
	if (g2m_has_sse()) {
		unsigned int mxcsr = g2m_stmxcsr();

		mxcsr &= ~0x6000u;
		mxcsr |= (unsigned int)round << 3;
		g2m_ldmxcsr(mxcsr);
	}
	return 0;
}


/* ---- environments --------------------------------------------------- */

G2M_EXPORT int fegetenv(fenv_t *envp)
{
	if (!envp)
		return 0;
	g2m_fnstenv(envp);
	/* fnstenv masks all exceptions; restore the saved environment. */
	g2m_fldenv(envp);
	if (g2m_has_sse())
		G2M_ENV_MXCSR(envp) = g2m_stmxcsr();
	return 0;
}

G2M_EXPORT int feholdexcept(fenv_t *envp)
{
	if (!envp)
		return 0;
	g2m_fnstenv(envp);
	g2m_fnclex();
	if (g2m_has_sse()) {
		unsigned int mxcsr = g2m_stmxcsr();

		G2M_ENV_MXCSR(envp) = mxcsr;
		/* Non-stop mode with all exceptions masked and clear. */
		mxcsr = (mxcsr | 0x1f80u) & ~0x3fu;
		g2m_ldmxcsr(mxcsr);
	}
	return 0;
}

static int g2m_fesetenv(const fenv_t *envp)
{
	fenv_t env;
	unsigned int mxcsr = 0;

	g2m_fnstenv(&env);
	if (g2m_has_sse())
		mxcsr = g2m_stmxcsr();

	if (envp == FE_DFL_ENV) {
		env.__control_word |= (unsigned short)G2M_FE_ALL_EXCEPT_X86;
		env.__control_word &= (unsigned short)~FE_TOWARDZERO;
		env.__control_word |= G2M_FPU_EXTENDED;
		env.__status_word &= (unsigned short)~G2M_FE_ALL_EXCEPT_X86;
		env.__eip = 0;
		env.__cs_selector = 0;
		env.__opcode = 0;
		env.__data_offset = 0;
		env.__data_selector = 0;
		mxcsr &= ~(unsigned int)G2M_FE_ALL_EXCEPT_X86;
		mxcsr |= (unsigned int)G2M_FE_ALL_EXCEPT_X86 << 7;
		mxcsr &= ~0x6000u;
		mxcsr |= (unsigned int)FE_TONEAREST << 3;
		mxcsr &= ~0x8040u;
	} else if (envp == FE_NOMASK_ENV) {
		env.__control_word &= (unsigned short)~(FE_ALL_EXCEPT |
						       FE_TOWARDZERO);
		env.__control_word |= __FE_DENORM;
		env.__control_word |= G2M_FPU_EXTENDED;
		env.__status_word &= (unsigned short)~G2M_FE_ALL_EXCEPT_X86;
		env.__eip = 0;
		env.__cs_selector = 0;
		env.__opcode = 0;
		env.__data_offset = 0;
		env.__data_selector = 0;
		mxcsr &= ~(unsigned int)G2M_FE_ALL_EXCEPT_X86;
		mxcsr |= (unsigned int)__FE_DENORM << 7;
		mxcsr &= ~0x6000u;
		mxcsr |= (unsigned int)FE_TONEAREST << 3;
		mxcsr &= ~0x8040u;
	} else {
		env.__control_word &=
			(unsigned short)~(G2M_FE_ALL_EXCEPT_X86 |
					  FE_TOWARDZERO | G2M_FPU_EXTENDED);
		env.__control_word |= envp->__control_word &
			(unsigned short)(G2M_FE_ALL_EXCEPT_X86 |
					 FE_TOWARDZERO | G2M_FPU_EXTENDED);
		env.__status_word &= (unsigned short)~G2M_FE_ALL_EXCEPT_X86;
		env.__status_word |= envp->__status_word &
			(unsigned short)G2M_FE_ALL_EXCEPT_X86;
#if defined(__x86_64__)
		env.__eip = envp->__eip;
		env.__cs_selector = envp->__cs_selector;
		env.__opcode = envp->__opcode;
		env.__data_offset = envp->__data_offset;
		env.__data_selector = envp->__data_selector;
#else
		/* i386 keeps MXCSR in __eip; do not load it as a code
		 * address into the x87 environment. */
		env.__eip = 0;
		env.__cs_selector = 0;
		env.__opcode = 0;
		env.__data_offset = 0;
		env.__data_selector = 0;
#endif
		mxcsr = G2M_ENV_MXCSR(envp);
	}
	g2m_fldenv(&env);
	if (g2m_has_sse())
		g2m_ldmxcsr(mxcsr);
	return 0;
}

G2M_EXPORT int fesetenv(const fenv_t *envp)
{
	return g2m_fesetenv(envp);
}

G2M_EXPORT int feupdateenv(const fenv_t *envp)
{
	unsigned short sw = g2m_fnstsw();
	unsigned int mxcsr = 0;
	int pending;

	if (g2m_has_sse())
		mxcsr = g2m_stmxcsr();
	pending = (int)((sw | mxcsr) & FE_ALL_EXCEPT);
	g2m_fesetenv(envp);
	g2m_feraiseexcept(pending);
	return 0;
}


/* ---- GNU exception-mask extensions ---------------------------------- */

G2M_EXPORT int fegetexcept(void)
{
	return (~g2m_fnstcw()) & FE_ALL_EXCEPT;
}

G2M_EXPORT int feenableexcept(int excepts)
{
	unsigned short cw = g2m_fnstcw();
	int old = (~cw) & FE_ALL_EXCEPT;

	excepts &= FE_ALL_EXCEPT;
	g2m_fldcw((unsigned short)(cw & ~excepts));
	if (g2m_has_sse())
		g2m_ldmxcsr(g2m_stmxcsr() & ~((unsigned int)excepts << 7));
	return old;
}

G2M_EXPORT int fedisableexcept(int excepts)
{
	unsigned short cw = g2m_fnstcw();
	int old = (~cw) & FE_ALL_EXCEPT;

	excepts &= FE_ALL_EXCEPT;
	g2m_fldcw((unsigned short)(cw | excepts));
	if (g2m_has_sse())
		g2m_ldmxcsr(g2m_stmxcsr() | ((unsigned int)excepts << 7));
	return old;
}
