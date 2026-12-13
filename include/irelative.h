/*
 * irelative.h -- private interface of the IRELATIVE/IFUNC DSO rewriter.
 *
 * The rewriter interposes dlopen() (see src/lib/irelative.c) and loads
 * a private, in-memory copy of a glibc DSO whose relocation tables musl
 * cannot process.  The copy is served from an anonymous memfd, so the
 * name musl records for the object is /proc/self/fd/N.  dl.c asks this
 * module to translate that name back to the path the caller used before
 * reporting it through dlinfo(RTLD_DI_ORIGIN), dladdr() or
 * _dl_find_object().
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#ifndef G2M_IRELATIVE_H
#define G2M_IRELATIVE_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Map a loader-visible object name back to the canonical path that was
 * dlopen()ed.  NAME is returned unchanged when it does not name an image
 * produced by the rewriter (including NULL).  The returned string is
 * owned by the rewriter and valid for the lifetime of the process.
 *
 * This is called from inside dl_iterate_phdr() callbacks and dlinfo(),
 * where musl's loader lock is held, so it never takes a lock: the name
 * registry is published with atomic pointer stores and never freed.
 */
const char *g2m_irel_original_path(const char *name);

/*
 * Test hook (tests/irelative.c): report the cached state for PATH without
 * building anything.  1 means a rewritten image is cached, 0 a clean
 * pass-through was cached, -1 means PATH was never prepared or cannot be
 * inspected.  Safe to call outside the loader.
 */
int g2m_test_irel_prepared(const char *path);

/*
 * Test hook: number of trampolines generated for the cached image of
 * PATH, or -1 when nothing is cached.  Used to check IRELATIVE slot
 * deduplication and IFUNC symbol rewriting.
 */
long g2m_test_irel_trampolines(const char *path);

/*
 * Test hook: run the hardened ELF parser and planner over PATH without
 * building an image or calling dlopen().  Returns 0 when the file is
 * accepted and -1 when it is refused.  Lets the regression test feed
 * malformed images to the parser that musl's own loader might crash on.
 */
int g2m_test_irel_validate(const char *path);

#ifdef __cplusplus
}
#endif

#endif /* G2M_IRELATIVE_H */
