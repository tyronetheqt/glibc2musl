/*
 * obstack.h -- object stacks with the glibc x86_64 ABI.
 *
 * The structure layout below must stay identical to the one in glibc's
 * public <obstack.h>: binaries compiled against glibc allocate the
 * structure themselves and pass it to _obstack_begin()/_obstack_newchunk().
 *
 * Adapted from the GNU C Library's <malloc/obstack.h>.
 * Modified for glibc2musl on 2026-12-06.
 *
 * Copyright (C) 1988-2025 Free Software Foundation, Inc.
 * This file is part of the GNU C Library.
 *
 * The GNU C Library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * The GNU C Library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with the GNU C Library; if not, see
 * <https://www.gnu.org/licenses/>.
 *
 * glibc2musl as a whole is distributed under LGPL-3.0-or-later; the
 * material adapted from the GNU C Library remains available under
 * LGPL-2.1-or-later.  See THIRD_PARTY_NOTICES.md in the source root.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#ifndef _OBSTACK_H
#define _OBSTACK_H 1

#include <stddef.h>
#include <stdarg.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

struct _obstack_chunk
{
	char *limit;			/* one past the end of this chunk */
	struct _obstack_chunk *prev;	/* previous chunk or NULL */
	char contents[4];		/* objects start here */
};

struct obstack
{
	size_t chunk_size;		/* preferred chunk size */
	struct _obstack_chunk *chunk;	/* current chunk */
	char *object_base;		/* start of the object being built */
	char *next_free;		/* next free byte in the chunk */
	char *chunk_limit;		/* one past the end of the chunk */
	union
	{
		size_t i;
		void *p;
	} temp;				/* scratch slot for some macros */
	size_t alignment_mask;		/* alignment for objects, minus one */

	/* Chunk allocator/free function, with or without an extra argument. */
	union
	{
		void *(*plain) (size_t);
		void *(*extra) (void *, size_t);
	} chunkfun;
	union
	{
		void (*plain) (void *);
		void (*extra) (void *, void *);
	} freefun;

	void *extra_arg;
	unsigned use_extra_arg : 1;
	unsigned maybe_empty_object : 1;
	unsigned alloc_failed : 1;
};

/* Entry points used by code compiled with glibc's macro-based header. */
extern void _obstack_newchunk (struct obstack *, size_t);
extern void _obstack_free (struct obstack *, void *);
extern int _obstack_begin (struct obstack *, size_t, size_t,
			  void *(*)(size_t), void (*)(void *));
extern int _obstack_begin_1 (struct obstack *, size_t, size_t,
			    void *(*)(void *, size_t),
			    void (*)(void *, void *), void *);
extern int _obstack_allocated_p (struct obstack *, void *);
extern size_t _obstack_memory_used (struct obstack *);

extern void (*obstack_alloc_failed_handler) (void);
extern int obstack_exit_failure;

/* Function interface (usable even without GNU C statement expressions). */
extern void obstack_init (struct obstack *);
extern void obstack_begin (struct obstack *, size_t);
extern void obstack_specify_allocation (struct obstack *, size_t, size_t,
				       void *(*)(size_t), void (*)(void *));
extern void obstack_specify_allocation_with_arg (struct obstack *, size_t,
						size_t,
						void *(*)(void *, size_t),
						void (*)(void *, void *), void *);
extern void *obstack_alloc (struct obstack *, size_t);
extern void obstack_free (struct obstack *, void *);
extern void obstack_blank (struct obstack *, size_t);
extern void obstack_grow (struct obstack *, const void *, size_t);
extern void obstack_grow0 (struct obstack *, const void *, size_t);
extern void obstack_1grow (struct obstack *, int);
extern void obstack_ptr_grow (struct obstack *, const void *);
extern void obstack_int_grow (struct obstack *, int);
extern void *obstack_finish (struct obstack *);
extern void *obstack_copy (struct obstack *, const void *, size_t);
extern void *obstack_copy0 (struct obstack *, const void *, size_t);
extern void obstack_1grow_fast (struct obstack *, int);
extern void obstack_blank_fast (struct obstack *, size_t);
extern void obstack_ptr_grow_fast (struct obstack *, const void *);
extern void obstack_int_grow_fast (struct obstack *, int);
extern void obstack_make_room (struct obstack *, size_t);
extern int obstack_printf (struct obstack *restrict, const char *restrict,
			   ...)
	__attribute__ ((format (printf, 2, 3)));
extern int obstack_vprintf (struct obstack *restrict, const char *restrict,
			    va_list)
	__attribute__ ((format (printf, 2, 0)));

#ifndef G2M_OBSTACK_NO_MACROS
# ifndef obstack_chunk_alloc
#  include <stdlib.h>
#  define obstack_chunk_alloc malloc
# endif
# ifndef obstack_chunk_free
#  include <stdlib.h>
#  define obstack_chunk_free free
# endif

# define obstack_base(h) ((void *) (h)->object_base)
# define obstack_chunk_size(h) ((h)->chunk_size)
# define obstack_next_free(h) ((void *) (h)->next_free)
# define obstack_alignment_mask(h) ((h)->alignment_mask)
# define obstack_memory_used(h) _obstack_memory_used (h)
# define obstack_object_size(h) \
	((size_t) ((h)->next_free - (h)->object_base))
# define obstack_room(h) \
	((size_t) ((h)->chunk_limit - (h)->next_free))

# define obstack_init(h)						\
	_obstack_begin ((h), 0, 0,					\
			(void *(*)(size_t)) obstack_chunk_alloc,		\
			(void (*)(void *)) obstack_chunk_free)
# define obstack_begin(h, size)						\
	_obstack_begin ((h), (size), 0,					\
			(void *(*)(size_t)) obstack_chunk_alloc,		\
			(void (*)(void *)) obstack_chunk_free)
# define obstack_specify_allocation(h, size, alignment, chunkfun, freefun) \
	_obstack_begin ((h), (size), (alignment),			\
			(void *(*)(size_t)) (chunkfun),			\
			(void (*)(void *)) (freefun))
# define obstack_specify_allocation_with_arg(h, size, alignment,	\
					    chunkfun, freefun, arg)	\
	_obstack_begin_1 ((h), (size), (alignment),			\
			  (void *(*)(void *, size_t)) (chunkfun),	\
			  (void (*)(void *, void *)) (freefun), (arg))
# define obstack_chunkfun(h, newchunkfun)				\
	((void) ((h)->chunkfun.extra =					\
		 (void *(*)(void *, size_t)) (newchunkfun)))
# define obstack_freefun(h, newfreefun)					\
	((void) ((h)->freefun.extra =					\
		 (void (*)(void *, void *)) (newfreefun)))

# define obstack_1grow_fast(h, achar) \
	((void) (*(h)->next_free++ = (char) (achar)))
# define obstack_blank_fast(h, n) ((void) ((h)->next_free += (n)))
# define obstack_ptr_grow_fast(h, aptr)					\
	((void) (*(const void **) (h)->next_free = (aptr),		\
		 (h)->next_free += sizeof (void *)))
# define obstack_int_grow_fast(h, aint)					\
	((void) (*(int *) (h)->next_free = (aint),			\
		 (h)->next_free += sizeof (int)))

# define obstack_empty_p(h)						\
	((h)->chunk->prev == NULL					\
	 && (h)->next_free ==						\
	    (char *) (((size_t) (h)->chunk->contents +			\
		       (h)->alignment_mask) & ~(size_t) (h)->alignment_mask))
#endif /* !G2M_OBSTACK_NO_MACROS */

#ifdef __cplusplus
}
#endif

#endif /* _OBSTACK_H */
