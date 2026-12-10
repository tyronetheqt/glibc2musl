/* SPDX-License-Identifier: LGPL-3.0-or-later */

#ifndef G2M_H
#define G2M_H

/*
 * glibc2musl is an x86-64 Linux LP64 compatibility layer: it mirrors
 * glibc's x86-64 ABI (Elf64 program headers, pointer-sized registers,
 * 64-bit off_t).  Building the shim for another target would silently
 * produce something that compiles but cannot work, so reject it once,
 * here, instead of failing deep inside a shim.
 */
#if !defined(__linux__)
# error "glibc2musl supports only Linux targets (__linux__ is not defined)"
#elif !defined(__x86_64__)
# error "glibc2musl supports only x86-64 targets (__x86_64__ is not defined)"
#elif !defined(__LP64__)
# error "glibc2musl supports only the LP64 data model (__LP64__ is not defined)"
#endif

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
