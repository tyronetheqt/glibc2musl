/*
 * glibc printf extension registration (the <printf.h> interface).
 *
 * glibc's printf implementation can dispatch user-registered conversion
 * specifiers, modifiers and argument types.  musl's printf has no such
 * extension hook, and this shim deliberately does not interpose the
 * printf family, so a registration could never be honoured.  Reporting
 * success would make a library believe its conversions work while musl
 * rejects the format with EINVAL at call time.  libquadmath, for example,
 * registers %Qe/%Qf/%Qg/%Qa for __float128 in its constructor.
 *
 * These entry points therefore validate their arguments the way glibc
 * does and then refuse a would-be registration with ENOSYS.  libquadmath
 * treats -1 from register_printf_type or register_printf_modifier as
 * "printf extensions unavailable" and returns without registering any
 * specifier (verified with a dlopen probe against libquadmath.so.0), so
 * glibc libraries still load.  Custom specifier formatting stays
 * explicitly unsupported instead of silently producing wrong output:
 * musl's printf rejects an unregistered conversion with -1/EINVAL.
 *
 * There is deliberately no registry.  Since no registration can succeed,
 * storing handlers would only mislead later queries.  Every function is
 * stateless, hence trivially thread-safe; the argument arrays are never
 * written.
 *
 * Related glibc 2.41 exports: parse_printf_format is implemented in
 * gnu_misc2.c; printf_size and printf_size_info are formatting callbacks
 * that only make sense when dispatch exists and are not provided.  In
 * glibc the register_printf_* symbols are weak; here they are ordinary
 * strong definitions.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <wchar.h>

/*
 * The callback types from glibc's <printf.h>.  musl does not provide
 * that header, and struct printf_info is only ever passed through, so it
 * stays an incomplete type here.
 */
struct printf_info;

typedef int printf_function(FILE *, const struct printf_info *,
			    const void *const *);
typedef int printf_arginfo_size_function(const struct printf_info *, size_t,
					int *, int *);
typedef int printf_arginfo_function(const struct printf_info *, size_t, int *);
typedef void printf_va_arg_function(void *, va_list *);

/* No conversion handler can be reached from musl's printf. */
static int printf_ext_unsupported(void)
{
	errno = ENOSYS;
	return -1;
}

G2M_EXPORT int register_printf_specifier(int spec, printf_function *converter,
					printf_arginfo_size_function *arginfo)
{
	(void)converter;
	(void)arginfo;
	/* glibc validates the conversion character before allocating. */
	if (spec < 0 || spec > UCHAR_MAX) {
		errno = EINVAL;
		return -1;
	}
	return printf_ext_unsupported();
}

/*
 * Obsolete interface: glibc forwards it to register_printf_specifier with
 * a cast for the smaller arginfo callback.  No callback can be dispatched
 * here, so validate the conversion character and report the same failure
 * without the incompatible function-pointer cast.
 */
G2M_EXPORT int register_printf_function(int spec, printf_function *converter,
				       printf_arginfo_function *arginfo)
{
	(void)converter;
	(void)arginfo;
	if (spec < 0 || spec > UCHAR_MAX) {
		errno = EINVAL;
		return -1;
	}
	return printf_ext_unsupported();
}

G2M_EXPORT int register_printf_modifier(const wchar_t *str)
{
	const wchar_t *p;

	/*
	 * glibc dereferences str unconditionally; reject NULL instead of
	 * crashing, and otherwise apply glibc's checks: non-empty and every
	 * character representable as a single narrow byte.
	 */
	if (!str) {
		errno = EINVAL;
		return -1;
	}
	for (p = str; *p; p++)
		if (*p < 0 || *p > (wchar_t)UCHAR_MAX) {
			errno = EINVAL;
			return -1;
		}
	if (p == str) {
		errno = EINVAL;
		return -1;
	}
	return printf_ext_unsupported();
}

G2M_EXPORT int register_printf_type(printf_va_arg_function *fct)
{
	(void)fct;
	return printf_ext_unsupported();
}
