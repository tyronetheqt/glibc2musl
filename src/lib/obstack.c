/*
 * obstack.c -- glibc-compatible object stacks.
 *
 * The public structure layout lives in <obstack.h>; this file provides the
 * ABI entry points glibc binaries link against (_obstack_begin,
 * _obstack_newchunk, _obstack_free, ...) plus a plain function interface for
 * the rest of the obstack API.
 *
 * Adapted from the GNU C Library's <malloc/obstack.c>.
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
#include "g2m.h"

#define G2M_OBSTACK_NO_MACROS 1
#include <obstack.h>

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <limits.h>

#define G2M_DEFAULT_CHUNK_SIZE 4096u
#define G2M_DEFAULT_ALIGNMENT ((size_t) _Alignof (max_align_t))

/* Align PTR upwards to a multiple of MASK + 1.  Chunks from malloc are
   suitably aligned themselves, so aligning the absolute address is enough
   (this matches what glibc does on hosts where a pointer is at least as
   wide as ptrdiff_t). */
static char *g2m_align (char *ptr, size_t mask)
{
	return (char *) (((uintptr_t) ptr + mask) & ~(uintptr_t) mask);
}

static void *g2m_chunk_alloc (struct obstack *h, size_t size)
{
	if (h->use_extra_arg)
		return h->chunkfun.extra (h->extra_arg, size);
	return h->chunkfun.plain (size);
}

static void g2m_chunk_free (struct obstack *h, void *chunk)
{
	if (h->use_extra_arg)
		h->freefun.extra (h->extra_arg, chunk);
	else
		h->freefun.plain (chunk);
}

static void g2m_out_of_memory (void)
{
	obstack_alloc_failed_handler ();
}

static void g2m_print_and_abort (void)
{
	fputs ("memory exhausted\n", stderr);
	exit (obstack_exit_failure);
}

G2M_EXPORT void (*obstack_alloc_failed_handler) (void) = g2m_print_and_abort;
G2M_EXPORT int obstack_exit_failure = EXIT_FAILURE;

G2M_EXPORT int _obstack_begin (struct obstack *h, size_t size,
			      size_t alignment,
			      void *(*chunkfun) (size_t),
			      void (*freefun) (void *))
{
	struct _obstack_chunk *chunk;

	if (alignment == 0)
		alignment = G2M_DEFAULT_ALIGNMENT;
	if (size == 0)
		size = G2M_DEFAULT_CHUNK_SIZE;

	h->chunkfun.plain = chunkfun;
	h->freefun.plain = freefun;
	h->extra_arg = NULL;
	h->use_extra_arg = 0;
	h->chunk_size = size;
	h->alignment_mask = alignment - 1;

	chunk = h->chunk = (struct _obstack_chunk *) g2m_chunk_alloc (h, size);
	if (chunk == NULL)
		{
			g2m_out_of_memory ();
			return 0;
		}

	h->next_free = h->object_base =
		g2m_align (chunk->contents, h->alignment_mask);
	h->chunk_limit = chunk->limit = (char *) chunk + size;
	chunk->prev = NULL;
	h->maybe_empty_object = 0;
	h->alloc_failed = 0;
	return 1;
}

G2M_EXPORT int _obstack_begin_1 (struct obstack *h, size_t size,
				size_t alignment,
				void *(*chunkfun) (void *, size_t),
				void (*freefun) (void *, void *),
				void *arg)
{
	struct _obstack_chunk *chunk;

	if (alignment == 0)
		alignment = G2M_DEFAULT_ALIGNMENT;
	if (size == 0)
		size = G2M_DEFAULT_CHUNK_SIZE;

	h->chunkfun.extra = chunkfun;
	h->freefun.extra = freefun;
	h->extra_arg = arg;
	h->use_extra_arg = 1;
	h->chunk_size = size;
	h->alignment_mask = alignment - 1;

	chunk = h->chunk = (struct _obstack_chunk *) g2m_chunk_alloc (h, size);
	if (chunk == NULL)
		{
			g2m_out_of_memory ();
			return 0;
		}

	h->next_free = h->object_base =
		g2m_align (chunk->contents, h->alignment_mask);
	h->chunk_limit = chunk->limit = (char *) chunk + size;
	chunk->prev = NULL;
	h->maybe_empty_object = 0;
	h->alloc_failed = 0;
	return 1;
}

G2M_EXPORT void _obstack_newchunk (struct obstack *h, size_t length)
{
	struct _obstack_chunk *old_chunk = h->chunk;
	struct _obstack_chunk *new_chunk;
	size_t obj_size = (size_t) (h->next_free - h->object_base);
	size_t new_size;

	/* Grow geometrically-ish: enough for the pending request plus a
	   little slack, and never smaller than the preferred chunk size.
	   Refuse a size that would wrap: the memcpy below trusts it. */
	if (__builtin_add_overflow (obj_size, length, &new_size)
	    || __builtin_add_overflow (new_size, obj_size >> 3, &new_size)
	    || __builtin_add_overflow (new_size, h->alignment_mask, &new_size)
	    || __builtin_add_overflow (new_size, 100, &new_size))
		{
			g2m_out_of_memory ();
			return;
		}
	if (new_size < h->chunk_size)
		new_size = h->chunk_size;

	new_chunk = (struct _obstack_chunk *) g2m_chunk_alloc (h, new_size);
	if (new_chunk == NULL)
		{
			g2m_out_of_memory ();
			return;
		}

	h->chunk = new_chunk;
	new_chunk->prev = old_chunk;
	new_chunk->limit = h->chunk_limit = (char *) new_chunk + new_size;

	{
		char *object_base = g2m_align (new_chunk->contents,
					       h->alignment_mask);

		memcpy (object_base, h->object_base, obj_size);

		/* If the old chunk contained nothing but the object being
		   moved, release it -- unless it may hold an empty object. */
		if (!h->maybe_empty_object
		    && h->object_base == g2m_align (old_chunk->contents,
						    h->alignment_mask))
			{
				new_chunk->prev = old_chunk->prev;
				g2m_chunk_free (h, old_chunk);
			}

		h->object_base = object_base;
		h->next_free = object_base + obj_size;
	}
	h->maybe_empty_object = 0;
}

G2M_EXPORT int _obstack_allocated_p (struct obstack *h, void *obj)
{
	struct _obstack_chunk *lp = h->chunk;

	while (lp != NULL
	       && ((void *) lp >= obj || (void *) lp->limit < obj))
		lp = lp->prev;
	return lp != NULL;
}

G2M_EXPORT void _obstack_free (struct obstack *h, void *obj)
{
	struct _obstack_chunk *lp = h->chunk;

	while (lp != NULL
	       && ((void *) lp >= obj || (void *) lp->limit < obj))
		{
			struct _obstack_chunk *prev = lp->prev;
			g2m_chunk_free (h, lp);
			lp = prev;
			/* We cannot know whether the chunk we just switched
			   to contains an empty object, so assume it may. */
			h->maybe_empty_object = 1;
		}

	if (lp != NULL)
		{
			h->object_base = h->next_free = (char *) obj;
			h->chunk_limit = lp->limit;
			h->chunk = lp;
		}
	else if (obj != NULL)
		abort ();
	else
		{
			h->chunk = NULL;
			h->chunk_limit = NULL;
			h->object_base = h->next_free = NULL;
		}
}

G2M_EXPORT size_t _obstack_memory_used (struct obstack *h)
{
	struct _obstack_chunk *lp;
	size_t total = 0;

	for (lp = h->chunk; lp != NULL; lp = lp->prev)
		total += (size_t) (lp->limit - (char *) lp);
	return total;
}

/* ------------------------------------------------------------------ */
/* Plain function interface.                                          */

static void g2m_ensure_room (struct obstack *h, size_t len)
{
	if ((size_t) (h->chunk_limit - h->next_free) < len)
		_obstack_newchunk (h, len);
}

G2M_EXPORT void obstack_init (struct obstack *h)
{
	_obstack_begin (h, 0, 0, malloc, free);
}

G2M_EXPORT void obstack_begin (struct obstack *h, size_t size)
{
	_obstack_begin (h, size, 0, malloc, free);
}

G2M_EXPORT void obstack_specify_allocation (struct obstack *h, size_t size,
					    size_t alignment,
					    void *(*chunkfun) (size_t),
					    void (*freefun) (void *))
{
	_obstack_begin (h, size, alignment, chunkfun, freefun);
}

G2M_EXPORT void
obstack_specify_allocation_with_arg (struct obstack *h, size_t size,
				    size_t alignment,
				    void *(*chunkfun) (void *, size_t),
				    void (*freefun) (void *, void *),
				    void *arg)
{
	_obstack_begin_1 (h, size, alignment, chunkfun, freefun, arg);
}

G2M_EXPORT void obstack_blank (struct obstack *h, size_t length)
{
	g2m_ensure_room (h, length);
	h->next_free += length;
}

G2M_EXPORT void obstack_grow (struct obstack *h, const void *where,
			      size_t length)
{
	g2m_ensure_room (h, length);
	memcpy (h->next_free, where, length);
	h->next_free += length;
}

G2M_EXPORT void obstack_grow0 (struct obstack *h, const void *where,
			       size_t length)
{
	size_t room;

	if (__builtin_add_overflow (length, 1, &room))
		{
			g2m_out_of_memory ();
			return;
		}
	g2m_ensure_room (h, room);
	memcpy (h->next_free, where, length);
	h->next_free += length;
	*h->next_free++ = '\0';
}

G2M_EXPORT void obstack_1grow (struct obstack *h, int datum)
{
	g2m_ensure_room (h, 1);
	*h->next_free++ = (char) datum;
}

G2M_EXPORT void obstack_ptr_grow (struct obstack *h, const void *datum)
{
	g2m_ensure_room (h, sizeof (void *));
	memcpy (h->next_free, &datum, sizeof (void *));
	h->next_free += sizeof (void *);
}

G2M_EXPORT void obstack_int_grow (struct obstack *h, int datum)
{
	g2m_ensure_room (h, sizeof (int));
	memcpy (h->next_free, &datum, sizeof (int));
	h->next_free += sizeof (int);
}

G2M_EXPORT void *obstack_finish (struct obstack *h)
{
	void *value = h->object_base;

	if (h->next_free == h->object_base)
		h->maybe_empty_object = 1;
	h->next_free = g2m_align (h->next_free, h->alignment_mask);
	if ((size_t) (h->next_free - (char *) h->chunk)
	    > (size_t) (h->chunk_limit - (char *) h->chunk))
		h->next_free = h->chunk_limit;
	h->object_base = h->next_free;
	return value;
}

G2M_EXPORT void *obstack_alloc (struct obstack *h, size_t length)
{
	obstack_blank (h, length);
	return obstack_finish (h);
}

G2M_EXPORT void *obstack_copy (struct obstack *h, const void *where,
			       size_t length)
{
	obstack_grow (h, where, length);
	return obstack_finish (h);
}

G2M_EXPORT void *obstack_copy0 (struct obstack *h, const void *where,
				size_t length)
{
	obstack_grow0 (h, where, length);
	return obstack_finish (h);
}

G2M_EXPORT void obstack_free (struct obstack *h, void *obj)
{
	if (h->chunk != NULL && obj > (void *) h->chunk
	    && obj < (void *) h->chunk_limit)
		h->next_free = h->object_base = (char *) obj;
	else
		_obstack_free (h, obj);
}

G2M_EXPORT void obstack_1grow_fast (struct obstack *h, int datum)
{
	*h->next_free++ = (char) datum;
}

G2M_EXPORT void obstack_blank_fast (struct obstack *h, size_t length)
{
	h->next_free += length;
}

G2M_EXPORT void obstack_ptr_grow_fast (struct obstack *h, const void *datum)
{
	memcpy (h->next_free, &datum, sizeof (void *));
	h->next_free += sizeof (void *);
}

G2M_EXPORT void obstack_int_grow_fast (struct obstack *h, int datum)
{
	memcpy (h->next_free, &datum, sizeof (int));
	h->next_free += sizeof (int);
}

G2M_EXPORT void obstack_make_room (struct obstack *h, size_t length)
{
	g2m_ensure_room (h, length);
}

/* ---- small formatter for the common printf subset ------------------- */

/*
 * Formats made only of literal text and the bare conversions %d %i %u %s
 * %c %% carry no flags, width, precision or length to interpret, so they
 * can be expanded directly into the obstack.  Anything else keeps the full
 * vsnprintf path: this is a fast path, never a semantic replacement.
 */
static int g2m_simple_format (const char *fmt)
{
	for (; *fmt; fmt++)
		{
			if (*fmt != '%')
				continue;
			fmt++;
			switch (*fmt)
				{
				case '%': case 'c': case 's':
				case 'd': case 'i': case 'u':
					break;
				default:
					return 0;
				}
			if (*fmt == '\0')
				return 0;
		}
	return 1;
}

/* Append N bytes, growing the obstack when needed.  Returns nonzero when the
   bytes could not be stored (the allocation-failure handler is expected to
   abort, as everywhere else in this file). */
static int g2m_put_mem (struct obstack *h, const char *p, size_t n)
{
	if ((size_t) (h->chunk_limit - h->next_free) < n)
		{
			_obstack_newchunk (h, n);
			if ((size_t) (h->chunk_limit - h->next_free) < n)
				return -1;
		}
	memcpy (h->next_free, p, n);
	h->next_free += n;
	return 0;
}

/* Append V in decimal; returns the number of digits written. */
static int g2m_put_uint (struct obstack *h, unsigned long long v)
{
	char tmp[24];
	size_t i = sizeof tmp;

	do {
		tmp[--i] = (char) ('0' + (int) (v % 10));
		v /= 10;
	} while (v);
	g2m_put_mem (h, tmp + i, sizeof tmp - i);
	return (int) (sizeof tmp - i);
}

/* printf returns int; refuse to wrap it for pathologically large output. */
static int g2m_add_len (int *n, size_t add)
{
	if (add > (size_t) (INT_MAX - *n))
		{
			errno = EOVERFLOW;
			return -1;
		}
	*n += (int) add;
	return 0;
}

static int g2m_simple_vprintf (struct obstack *h, const char *fmt,
			      va_list ap)
{
	const char *lit = fmt;
	int n = 0;

	for (; *fmt; fmt++)
		{
			int c, digits;
			unsigned u;
			const char *s;
			size_t l;

			if (*fmt != '%')
				continue;
			if (fmt > lit)
				{
					l = (size_t) (fmt - lit);
					if (g2m_add_len (&n, l)
					    || g2m_put_mem (h, lit, l))
						return -1;
				}
			fmt++;
			switch (*fmt)
				{
				case '%':
					if (g2m_put_mem (h, "%", 1))
						return -1;
					n++;
					break;
				case 'c':
					c = va_arg (ap, int);
					{
						char ch = (char) (unsigned char) c;

						if (g2m_put_mem (h, &ch, 1))
							return -1;
					}
					n++;
					break;
				case 's':
					s = va_arg (ap, const char *);
					if (s == NULL)
						s = "(null)";
					l = strlen (s);
					if (g2m_add_len (&n, l)
					    || g2m_put_mem (h, s, l))
						return -1;
					break;
				case 'd':
				case 'i':
					c = va_arg (ap, int);
					if (c < 0)
						{
							if (g2m_put_mem (h, "-", 1))
								return -1;
							n++;
							digits = g2m_put_uint (h,
								(unsigned long long)
								-(long long) c);
						}
					else
						digits = g2m_put_uint (h,
							(unsigned long long) c);
					if (g2m_add_len (&n, (size_t) digits))
						return -1;
					break;
				case 'u':
					u = va_arg (ap, unsigned int);
					digits = g2m_put_uint (h, u);
					if (g2m_add_len (&n, (size_t) digits))
						return -1;
					break;
				}
			lit = fmt + 1;
		}
	if (fmt > lit)
		{
			size_t l = (size_t) (fmt - lit);

			if (g2m_add_len (&n, l) || g2m_put_mem (h, lit, l))
				return -1;
		}
	return n;
}

G2M_EXPORT int obstack_vprintf (struct obstack *h, const char *format,
				va_list ap)
{
	va_list ap2;
	int n;
	size_t room = (size_t)(h->chunk_limit - h->next_free);

	if (g2m_simple_format (format))
		{
			va_copy (ap2, ap);
			n = g2m_simple_vprintf (h, format, ap2);
			va_end (ap2);
			return n;
		}

	/*
	 * Common case: the formatted result fits in the current chunk, so
	 * format once directly into the obstack instead of measuring with
	 * vsnprintf(NULL, 0, ...) and formatting a second time.  A failed
	 * attempt only leaves truncated bytes past next_free, which the
	 * retry overwrites.
	 */
	if (room > 0) {
		va_copy (ap2, ap);
		n = vsnprintf (h->next_free, room, format, ap2);
		va_end (ap2);
		if (n >= 0 && (size_t) n < room) {
			h->next_free += n;
			return n;
		}
	}

	va_copy (ap2, ap);
	n = vsnprintf (NULL, 0, format, ap2);
	va_end (ap2);
	if (n < 0)
		return n;

	g2m_ensure_room (h, (size_t) n + 1);
	vsnprintf (h->next_free, (size_t) n + 1, format, ap);
	h->next_free += n;
	return n;
}

G2M_EXPORT int obstack_printf (struct obstack *h, const char *format, ...)
{
	va_list ap;
	int n;

	va_start (ap, format);
	n = obstack_vprintf (h, format, ap);
	va_end (ap);
	return n;
}

G2M_EXPORT int __obstack_vprintf_chk(struct obstack *h, int flag,
				    const char *format, va_list ap)
{
	(void)flag;
	return obstack_vprintf(h, format, ap);
}

G2M_EXPORT int __obstack_printf_chk(struct obstack *h, int flag,
				   const char *format, ...)
{
	va_list ap;
	int result;

	va_start(ap, format);
	result = __obstack_vprintf_chk(h, flag, format, ap);
	va_end(ap);
	return result;
}
