#ifndef G2M_H
#define G2M_H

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
