/* SPDX-License-Identifier: LGPL-3.0-or-later */

#ifndef G2M_ARCH_H
#define G2M_ARCH_H

/*
 * Architecture ABI axes of the glibc ABI that glibc2musl mirrors.
 *
 * G2M_WORDSIZE is the target word size: 64 on x86-64 (LP64), 32 on
 * i386 (ILP32).
 *
 * G2M_TIME_BITS is the width of glibc's time_t.  x86-64 glibc always
 * has 64-bit time_t.  i386 glibc defaults to the historic 32-bit
 * time_t, which is what prebuilt 32-bit glibc binaries use, so i386
 * defaults to 32; a build for _TIME_BITS=64 callers may override it
 * with -DG2M_TIME_BITS=64.
 *
 * A layout that differs between the targets is written as
 *   #if G2M_WORDSIZE == 64
 *   ...x86-64 values...
 *   #else
 *   ...i386 values...
 *   #endif
 * (G2M_ASSERT_ARCH is the one-line form for static asserts).
 */
#if defined(__LP64__)
# define G2M_WORDSIZE 64
#else
# define G2M_WORDSIZE 32
#endif

#if !defined(G2M_TIME_BITS)
# if G2M_WORDSIZE == 64
#  define G2M_TIME_BITS 64
# else
#  define G2M_TIME_BITS 32
# endif
#endif

#if G2M_TIME_BITS != 32 && G2M_TIME_BITS != 64
# error "G2M_TIME_BITS must be 32 or 64"
#endif
#if G2M_WORDSIZE == 64 && G2M_TIME_BITS != 64
# error "x86-64 glibc only has 64-bit time_t (G2M_TIME_BITS must be 64)"
#endif

/* Assert C64 on x86-64 and C32 on i386. */
#if G2M_WORDSIZE == 64
# define G2M_ASSERT_ARCH(c64, c32) _Static_assert(c64, #c64)
#else
# define G2M_ASSERT_ARCH(c64, c32) _Static_assert(c32, #c32)
#endif

#endif /* G2M_ARCH_H */
