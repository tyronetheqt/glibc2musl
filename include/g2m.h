/* SPDX-License-Identifier: LGPL-3.0-or-later */

#ifndef G2M_H
#define G2M_H

/*
 * glibc2musl mirrors glibc's Linux x86 ABI.  x86-64 uses the LP64 data
 * model (Elf64 program headers, 64-bit off_t); i386 uses ILP32 with
 * Elf32 program headers and 32-bit words.  Building the shim for any
 * other target would silently produce something that compiles but
 * cannot work, so reject it once, here, instead of failing deep inside
 * a shim.
 */
#if !defined(__linux__)
# error "glibc2musl supports only Linux targets (__linux__ is not defined)"
#elif defined(__x86_64__)
# if !defined(__LP64__)
#  error "glibc2musl supports only the LP64 data model on x86-64 (__LP64__ is not defined)"
# endif
#elif defined(__i386__)
# if defined(__LP64__)
#  error "glibc2musl i386 requires the ILP32 data model (__LP64__ is defined)"
# endif
#else
# error "glibc2musl supports only x86-64 targets and i386 (neither __x86_64__ nor __i386__ is defined)"
#endif

#include "g2m-arch.h"

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#ifdef __GNUC__
#define G2M_EXPORT __attribute__((visibility("default")))
#define G2M_WEAK __attribute__((weak))
#else
#define G2M_EXPORT
#define G2M_WEAK
#endif

/* glibc version we advertise to applications. */
#ifndef G2M_GLIBC_VERSION
#define G2M_GLIBC_VERSION "2.36"
#endif

#endif
