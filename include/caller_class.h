/*
 * caller_class.h -- glibc-vs-musl caller classification.
 *
 * A return address is classified by the ELF object that contains it: the
 * object counts as glibc when its DT_NEEDED list names libc.so.6, the same
 * rule used by the shim's per-module ABI bridges.  The object is located
 * through /proc/self/maps rather than dl_iterate_phdr, because musl's
 * loader may hold its lock while calling an interposed function during
 * dlopen, and taking that lock again would deadlock.
 *
 * This is a heuristic used for ABI dispatch, not a proof of the caller's
 * origin.  Static binaries have no DT_NEEDED, and a glibc binary that does
 * not link libc.so.6 (or a call that originates inside libc.so.6 itself)
 * cannot be distinguished this way.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#ifndef G2M_CALLER_CLASS_H
#define G2M_CALLER_CLASS_H

#ifdef __cplusplus
extern "C" {
#endif

/* Values returned by g2m_caller_is_glibc(). */
#define G2M_CALLER_GLIBC   1
#define G2M_CALLER_MUSL    0
#define G2M_CALLER_UNKNOWN (-1)

/*
 * Classify the caller identified by RETURN_ADDRESS, usually
 * __builtin_return_address(0).
 *
 * RETURN_ADDRESS is expected to be a code address: a return address (or
 * any address) inside a mapped ELF object.  Results for data pointers --
 * heap, globals, stack objects, mmap'd files -- are unspecified: such
 * memory can lie inside the mapping of any loaded object (libc's data
 * segment, a sanitizer runtime, a DSO), and the answer then describes that
 * object rather than where the pointer came from.  Do not use this
 * function to classify arbitrary pointers.  NULL is always UNKNOWN, as is
 * an address that is not in a file mapping (for example anonymous or
 * stack memory).
 *
 * Returns G2M_CALLER_GLIBC when the containing ELF object lists
 * libc.so.6 in DT_NEEDED, G2M_CALLER_MUSL for any other ELF object
 * (musl, the shim itself, a non-glibc DSO), and G2M_CALLER_UNKNOWN when
 * the address is NULL, unmapped, in an anonymous or non-ELF mapping, or
 * when /proc is unavailable.  Unknown results are not cached.
 *
 * Safe to call from multiple threads.  The lookup opens and reads
 * /proc/self/maps, so it is not async-signal-safe.
 */
int g2m_caller_is_glibc(const void *return_address);

/*
 * Drop all cached classifications and start a new cache generation.
 * Call it after dlopen/dlclose or any other change to the address space
 * that could reuse an address for a different ELF object.  It may also
 * be used as the initialization entry point; it is safe to call at any
 * time, concurrently with classification and with itself.
 */
void g2m_caller_class_reset(void);

#ifdef __cplusplus
}
#endif

#endif /* G2M_CALLER_CLASS_H */
