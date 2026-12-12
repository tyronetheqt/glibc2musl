/*
 * libc_alloc.c -- glibc-internal buffer, dynarray and scratch helpers.
 *
 * These are small, self-contained data structures which glibc exports (or
 * uses internally) and which glibc-built libraries may reference:
 *
 *   - struct scratch_buffer (on-stack default, heap growth)
 *   - struct alloc_buffer (bump allocator over a fixed region)
 *   - struct dynarray_header (type-erased growing array)
 *   - __libc_allocate_once_slow (thread-safe one-time publication)
 *
 * Adapted from the GNU C Library 2.41 (malloc/scratch_buffer_*.c,
 * malloc/alloc_buffer_*.c, malloc/dynarray_*.c, include/alloc_buffer.h,
 * include/scratch_buffer.h, malloc/dynarray.h, misc/allocate_once.c).
 * Modified for glibc2musl on 2026-12-08.
 *
 * Copyright (C) 2015-2025 Free Software Foundation, Inc.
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

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>

/*
 * Netlink is a Linux kernel ABI and is stable, but the UAPI header is not
 * part of a minimal musl development environment (for example Alpine's
 * build-base).  Use <linux/netlink.h> when the toolchain has it and fall
 * back to the ABI definitions this file needs otherwise.
 */
#if defined(__has_include)
# if __has_include(<linux/netlink.h>)
#  include <linux/netlink.h>
#  define G2M_HAVE_LINUX_NETLINK_H 1
# endif
#endif
#ifndef G2M_HAVE_LINUX_NETLINK_H
struct sockaddr_nl {
	sa_family_t nl_family;
	unsigned short nl_pad;
	uint32_t nl_pid;
	uint32_t nl_groups;
};
struct nlmsghdr {
	uint32_t nlmsg_len;
	uint16_t nlmsg_type;
	uint16_t nlmsg_flags;
	uint32_t nlmsg_seq;
	uint32_t nlmsg_pid;
};
struct nlmsgerr {
	int error;
	struct nlmsghdr msg;
};
# define NLMSG_ERROR 2
# define NLMSG_ALIGNTO 4U
# define NLMSG_ALIGN(len) \
	(((len) + NLMSG_ALIGNTO - 1) & ~(NLMSG_ALIGNTO - 1))
# define NLMSG_HDRLEN ((int)NLMSG_ALIGN(sizeof(struct nlmsghdr)))
# define NLMSG_DATA(nlh) ((void *)((char *)(nlh) + NLMSG_HDRLEN))
#endif
_Static_assert(sizeof(struct nlmsghdr) == 16,
	       "netlink header ABI");
_Static_assert(sizeof(struct nlmsgerr) == 20, "netlink error ABI");

/* ------------------------------------------------------------------ */
/* local helpers                                                      */
/* ------------------------------------------------------------------ */

/*
 * glibc's fatal path is __libc_fatal, which is not available under musl
 * (and glibc's libc.so.6 is not loaded at run time).  Print the same kind
 * of message and abort, matching the observable behaviour.
 */
static void __attribute__ ((noreturn))
g2m_fatal (const char *message)
{
	fputs (message, stderr);
	abort ();
}

/* ------------------------------------------------------------------ */
/* scratch buffers                                                    */
/* ------------------------------------------------------------------ */

/*
 * Layout from glibc's include/scratch_buffer.h.  The union keeps the
 * inline area aligned for any type and 1024 bytes large.
 *
 * glibc's max_align_t on i386 has alignment 16 because GCC's <stddef.h>
 * adds a __float128 member on that target; musl's own max_align_t only
 * has alignment 8.  The inline area is therefore forced to 16-byte
 * alignment so the mirror matches glibc (1040 bytes, __space at 16) on
 * both targets instead of silently moving __space to 8 on i386.
 */
struct scratch_buffer
{
	void *data;
	size_t length;
	union
	{
		max_align_t __align;
		char __c[1024];
	} __space __attribute__ ((aligned (16)));
};

_Static_assert (offsetof (struct scratch_buffer, data) == 0,
		"scratch_buffer data offset");
#if G2M_WORDSIZE == 64
_Static_assert (offsetof (struct scratch_buffer, length) == 8,
		"glibc x86-64 scratch_buffer length offset");
_Static_assert (offsetof (struct scratch_buffer, __space) == 16,
		"glibc x86-64 scratch_buffer space offset");
#else
/* i386: data 0, length 4, then the 16-aligned 1024-byte inline area. */
_Static_assert (offsetof (struct scratch_buffer, length) == 4,
		"glibc i386 scratch_buffer length offset");
_Static_assert (offsetof (struct scratch_buffer, __space) == 16,
		"glibc i386 scratch_buffer space offset");
#endif
_Static_assert (sizeof (struct scratch_buffer) == 1040,
		"glibc scratch_buffer size");

static void
scratch_buffer_init (struct scratch_buffer *buffer)
{
	buffer->data = buffer->__space.__c;
	buffer->length = sizeof (buffer->__space);
}

static void
scratch_buffer_free (struct scratch_buffer *buffer)
{
	if (buffer->data != buffer->__space.__c)
		free (buffer->data);
}

G2M_EXPORT bool
__libc_scratch_buffer_grow (struct scratch_buffer *buffer)
{
	void *new_ptr;
	size_t new_length = buffer->length * 2;

	scratch_buffer_free (buffer);

	/* Check for overflow.  */
	if (new_length >= buffer->length)
		new_ptr = malloc (new_length);
	else
		{
			errno = ENOMEM;
			new_ptr = NULL;
		}

	if (new_ptr == NULL)
		{
			/* The buffer must remain valid to free.  */
			scratch_buffer_init (buffer);
			return false;
		}

	buffer->data = new_ptr;
	buffer->length = new_length;
	return true;
}

G2M_EXPORT bool
__libc_scratch_buffer_grow_preserve (struct scratch_buffer *buffer)
{
	size_t new_length = 2 * buffer->length;
	void *new_ptr;

	if (buffer->data == buffer->__space.__c)
		{
			/* Move the buffer to the heap.  No overflow is possible
			   because the old length describes the small stack
			   buffer.  */
			new_ptr = malloc (new_length);
			if (new_ptr == NULL)
				return false;
			memcpy (new_ptr, buffer->__space.__c, buffer->length);
		}
	else
		{
			/* The buffer is already on the heap: check for
			   overflow, then grow it in place if possible.  */
			if (new_length >= buffer->length)
				new_ptr = realloc (buffer->data, new_length);
			else
				{
					errno = ENOMEM;
					new_ptr = NULL;
				}

			if (new_ptr == NULL)
				{
					/* Deallocate, but the buffer must remain
					   valid to free.  */
					free (buffer->data);
					scratch_buffer_init (buffer);
					return false;
				}
		}

	buffer->data = new_ptr;
	buffer->length = new_length;
	return true;
}

G2M_EXPORT bool
__libc_scratch_buffer_set_array_size (struct scratch_buffer *buffer,
				     size_t nelem, size_t size)
{
	size_t new_length = nelem * size;
	char *new_ptr;

	/* Avoid the overflow check if both values are small.  */
	if ((nelem | size) >> (sizeof (size_t) * CHAR_BIT / 2) != 0
	    && nelem != 0 && size != new_length / nelem)
		{
			/* Overflow: discard the old buffer, but it must remain
			   valid to free.  */
			scratch_buffer_free (buffer);
			scratch_buffer_init (buffer);
			errno = ENOMEM;
			return false;
		}

	if (new_length <= buffer->length)
		return true;

	scratch_buffer_free (buffer);

	new_ptr = malloc (new_length);
	if (new_ptr == NULL)
		{
			/* The buffer must remain valid to free.  */
			scratch_buffer_init (buffer);
			return false;
		}

	buffer->data = new_ptr;
	buffer->length = new_length;
	return true;
}

/* ------------------------------------------------------------------ */
/* allocation buffers                                                 */
/* ------------------------------------------------------------------ */

/*
 * Layout from glibc's include/alloc_buffer.h: the current write pointer
 * and the end of the region, both as uintptr_t.  A failed buffer has both
 * members set to zero.
 */
struct alloc_buffer
{
	uintptr_t __alloc_buffer_current;
	uintptr_t __alloc_buffer_end;
};

_Static_assert (offsetof (struct alloc_buffer, __alloc_buffer_current) == 0,
		"alloc_buffer current offset");
#if G2M_WORDSIZE == 64
_Static_assert (offsetof (struct alloc_buffer, __alloc_buffer_end) == 8,
		"glibc x86-64 alloc_buffer end offset");
_Static_assert (sizeof (struct alloc_buffer) == 16, "glibc x86-64 alloc_buffer size");
#else
/* i386: two uintptr_t fields are 4 bytes each. */
_Static_assert (offsetof (struct alloc_buffer, __alloc_buffer_end) == 4,
		"glibc i386 alloc_buffer end offset");
_Static_assert (sizeof (struct alloc_buffer) == 8, "glibc i386 alloc_buffer size");
#endif

#define G2M_ALLOC_BUFFER_INVALID_POINTER ((uintptr_t) 0)

static void
alloc_buffer_mark_failed (struct alloc_buffer *buf)
{
	buf->__alloc_buffer_current = G2M_ALLOC_BUFFER_INVALID_POINTER;
	buf->__alloc_buffer_end = G2M_ALLOC_BUFFER_INVALID_POINTER;
}

static size_t
alloc_buffer_size (const struct alloc_buffer *buf)
{
	return buf->__alloc_buffer_end - buf->__alloc_buffer_current;
}

static void *
alloc_buffer_alloc_bytes (struct alloc_buffer *buf, size_t length)
{
	if (length <= alloc_buffer_size (buf))
		{
			void *result = (void *) buf->__alloc_buffer_current;

			buf->__alloc_buffer_current += length;
			return result;
		}

	alloc_buffer_mark_failed (buf);
	return NULL;
}

G2M_EXPORT __attribute__ ((noreturn)) void
__libc_alloc_buffer_create_failure (void *start, size_t size)
{
	char message[200];

	(void) start;
	snprintf (message, sizeof (message),
		  "Fatal glibc error: invalid allocation buffer of size %zu\n",
		  size);
	g2m_fatal (message);
}

G2M_EXPORT struct alloc_buffer
__libc_alloc_buffer_allocate (size_t size, void **pptr)
{
	struct alloc_buffer result;

	*pptr = malloc (size);
	if (*pptr == NULL)
		{
			result.__alloc_buffer_current =
				G2M_ALLOC_BUFFER_INVALID_POINTER;
			result.__alloc_buffer_end = G2M_ALLOC_BUFFER_INVALID_POINTER;
			return result;
		}

	/* alloc_buffer_create: check that start + size does not wrap.  */
	result.__alloc_buffer_current = (uintptr_t) *pptr;
	result.__alloc_buffer_end = (uintptr_t) *pptr + size;
	if (result.__alloc_buffer_end < result.__alloc_buffer_current)
		__libc_alloc_buffer_create_failure (*pptr, size);
	return result;
}

G2M_EXPORT void *
__libc_alloc_buffer_alloc_array (struct alloc_buffer *buf,
				 size_t element_size, size_t align,
				 size_t count)
{
	uintptr_t current = buf->__alloc_buffer_current;
	/* The caller asserts that align is a power of two.  */
	uintptr_t aligned = (current + align - 1) & ~(uintptr_t) (align - 1);
	size_t size;
	bool overflow = __builtin_mul_overflow (element_size, count, &size);
	uintptr_t new_current = aligned + size;

	if (!overflow                /* Multiplication did not overflow.  */
	    && aligned >= current    /* No overflow in align step.  */
	    && new_current >= size   /* No overflow in size computation.  */
	    && new_current <= buf->__alloc_buffer_end) /* Room in buffer.  */
		{
			buf->__alloc_buffer_current = new_current;
			return (void *) aligned;
		}

	alloc_buffer_mark_failed (buf);
	return NULL;
}

G2M_EXPORT struct alloc_buffer
__libc_alloc_buffer_copy_bytes (struct alloc_buffer buf,
			       const void *src, size_t len)
{
	void *ptr = alloc_buffer_alloc_bytes (&buf, len);

	if (ptr != NULL)
		memcpy (ptr, src, len);
	return buf;
}

G2M_EXPORT struct alloc_buffer
__libc_alloc_buffer_copy_string (struct alloc_buffer buf, const char *src)
{
	return __libc_alloc_buffer_copy_bytes (buf, src, strlen (src) + 1);
}

/* ------------------------------------------------------------------ */
/* dynamic arrays                                                     */
/* ------------------------------------------------------------------ */

/* Layout from glibc's malloc/dynarray.h.  */
struct dynarray_header
{
	size_t used;
	size_t allocated;
	void *array;
};

struct dynarray_finalize_result
{
	void *array;
	size_t length;
};

_Static_assert (offsetof (struct dynarray_header, used) == 0,
		"dynarray_header used offset");
#if G2M_WORDSIZE == 64
_Static_assert (offsetof (struct dynarray_header, allocated) == 8,
		"glibc x86-64 dynarray_header allocated offset");
_Static_assert (offsetof (struct dynarray_header, array) == 16,
		"glibc x86-64 dynarray_header array offset");
_Static_assert (sizeof (struct dynarray_header) == 24,
		"glibc x86-64 dynarray_header size");
_Static_assert (sizeof (struct dynarray_finalize_result) == 16,
		"glibc x86-64 dynarray_finalize_result size");
#else
/* i386: size_t and pointers are 4 bytes. */
_Static_assert (offsetof (struct dynarray_header, allocated) == 4,
		"glibc i386 dynarray_header allocated offset");
_Static_assert (offsetof (struct dynarray_header, array) == 8,
		"glibc i386 dynarray_header array offset");
_Static_assert (sizeof (struct dynarray_header) == 12,
		"glibc i386 dynarray_header size");
_Static_assert (sizeof (struct dynarray_finalize_result) == 8,
		"glibc i386 dynarray_finalize_result size");
#endif

static bool
dynarray_error (struct dynarray_header *list)
{
	return list->allocated == (size_t) -1;
}

G2M_EXPORT bool
__libc_dynarray_resize (struct dynarray_header *list, size_t size,
			void *scratch, size_t element_size)
{
	size_t new_size_bytes;
	void *new_array;

	/* The existing allocation provides sufficient room.  */
	if (size <= list->allocated)
		{
			list->used = size;
			return true;
		}

	/* Use SIZE as the new allocation size: the caller provides the final
	   size of the array, so there is no over-allocation here.  */
	if (__builtin_mul_overflow (size, element_size, &new_size_bytes))
		{
			errno = ENOMEM;
			return false;
		}

	if (list->array == scratch)
		{
			/* The previous array was not heap-allocated.  */
			new_array = malloc (new_size_bytes);
			if (new_array != NULL && list->array != NULL)
				memcpy (new_array, list->array,
					list->used * element_size);
		}
	else
		new_array = realloc (list->array, new_size_bytes);
	if (new_array == NULL)
		return false;
	list->array = new_array;
	list->allocated = size;
	list->used = size;
	return true;
}

G2M_EXPORT bool
__libc_dynarray_resize_clear (struct dynarray_header *list, size_t size,
			     void *scratch, size_t element_size)
{
	size_t old_size = list->used;
	char *array;

	if (!__libc_dynarray_resize (list, size, scratch, element_size))
		return false;
	/* __libc_dynarray_resize already checked for overflow.  A shrink
	   must not clear anything: SIZE - OLD_SIZE would wrap.  */
	if (size > old_size)
		{
			array = list->array;
			memset (array + old_size * element_size, 0,
				(size - old_size) * element_size);
		}
	return true;
}

G2M_EXPORT bool
__libc_dynarray_emplace_enlarge (struct dynarray_header *list,
				void *scratch, size_t element_size)
{
	size_t new_allocated;
	size_t new_size;
	void *new_array;

	if (list->allocated == 0)
		{
			/* No scratch buffer provided: choose a reasonable
			   default size.  */
			if (element_size < 4)
				new_allocated = 16;
			else if (element_size < 8)
				new_allocated = 8;
			else
				new_allocated = 4;
		}
	else
		{
			/* Exponential growth.  */
			new_allocated = list->allocated + list->allocated / 2 + 1;
			if (new_allocated <= list->allocated)
				{
					errno = ENOMEM;
					return false;
				}
		}

	if (__builtin_mul_overflow (new_allocated, element_size, &new_size))
		{
			errno = ENOMEM;
			return false;
		}

	if (list->array == scratch)
		{
			/* The previous array was not heap-allocated.  */
			new_array = malloc (new_size);
			if (new_array != NULL && list->array != NULL)
				memcpy (new_array, list->array,
					list->used * element_size);
		}
	else
		new_array = realloc (list->array, new_size);
	if (new_array == NULL)
		return false;
	list->array = new_array;
	list->allocated = new_allocated;
	return true;
}

G2M_EXPORT bool
__libc_dynarray_finalize (struct dynarray_header *list, void *scratch,
			 size_t element_size,
			 struct dynarray_finalize_result *result)
{
	size_t used = list->used;
	size_t allocation_size;
	void *heap_array;

	if (dynarray_error (list))
		/* The caller will report the deferred error.  */
		return false;

	if (used == 0)
		{
			/* An empty list could still be backed by a
			   heap-allocated array.  */
			if (list->array != scratch)
				free (list->array);
			result->array = NULL;
			result->length = 0;
			return true;
		}

	if (__builtin_mul_overflow (used, element_size, &allocation_size))
		{
			errno = ENOMEM;
			return false;
		}

	heap_array = malloc (allocation_size);
	if (heap_array == NULL)
		/* The caller performs the freeing operation.  */
		return false;

	/* The new array takes ownership of the contents.  */
	if (list->array != NULL)
		memcpy (heap_array, list->array, allocation_size);
	if (list->array != scratch)
		free (list->array);
	result->array = heap_array;
	result->length = used;
	return true;
}

G2M_EXPORT _Noreturn void
__libc_dynarray_at_failure (size_t size, size_t index)
{
	char message[200];

	snprintf (message, sizeof (message),
		  "Fatal glibc error: array index %zu not less than "
		  "array length %zu\n", index, size);
	g2m_fatal (message);
}

/* ------------------------------------------------------------------ */
/* one-time allocation                                                */
/* ------------------------------------------------------------------ */

/*
 * Contract from glibc's include/allocate_once.h: allocate CLOSURE, then
 * publish the result in *PLACE with an acquire-release CAS.  If another
 * thread won the race, undo the allocation (deallocate or free) and return
 * the published value.  Returns NULL only if allocate itself returned
 * NULL, and does not modify *PLACE in that case.
 */
G2M_EXPORT void *
__libc_allocate_once_slow (void **place,
			   void *(*allocate) (void *closure),
			   void (*deallocate) (void *closure, void *ptr),
			   void *closure)
{
	void *result = allocate (closure);

	if (result == NULL)
		return NULL;

	/* Strong CAS on *place, with acquire-release MO, built from a weak
	   CAS with relaxed failure ordering.  */
	for (;;)
		{
			void *expected = NULL;

			if (__atomic_compare_exchange_n (place, &expected, result,
							1, __ATOMIC_RELEASE,
							__ATOMIC_RELAXED))
				return result;

			/* The failed CAS has relaxed MO; load again with
			   acquire MO.  */
			void *other_result = __atomic_load_n (place,
							     __ATOMIC_ACQUIRE);

			if (other_result == NULL)
				/* Spurious failure: try again.  */
				continue;

			/* We lost the race: undo our allocation and return
			   the winner's value.  */
			if (deallocate == NULL)
				free (result);
			else
				deallocate (closure, result);
			return other_result;
		}
}

/* ------------------------------------------------------------------ */
/* real-time signals                                                  */
/* ------------------------------------------------------------------ */

/*
 * musl provides SIGRTMIN/SIGRTMAX but no reserved real-time signal pool
 * that a library may hand out.  glibc uses this to reserve signals for
 * cancellation and other internal purposes; returning -1 makes callers
 * fall back.  ENOSYS documents that the facility is unavailable here.
 */
G2M_EXPORT int
__libc_allocate_rtsig (int high)
{
	(void) high;
	errno = ENOSYS;
	return -1;
}

/* ------------------------------------------------------------------ */
/* unwinder linkage                                                   */
/* ------------------------------------------------------------------ */

/*
 * Under glibc this returns a descriptor for a separately loaded libgcc_s.
 * musl links (or dlopens) the unwinder through its own path, so there is
 * no glibc unwind-link object to hand out.  NULL tells glibc callers that
 * the unwinder is unavailable, which is the documented failure result.
 */
struct unwind_link;

G2M_EXPORT struct unwind_link *
__libc_unwind_link_get (void)
{
	return NULL;
}

/* ------------------------------------------------------------------ */
/* netlink response validation                                        */
/* ------------------------------------------------------------------ */

/*
 * Read a pending netlink acknowledgement without blocking.  Returns true
 * and stores the NLMSG_ERROR code if one is present.  The success ack has
 * code 0; a negative code is a kernel error.
 */
static bool
g2m_netlink_read_ack (int fd, int *error_out)
{
	char buf[4096];
	struct sockaddr_nl sa;
	struct iovec iov;
	struct msghdr msg;
	struct nlmsghdr *nlh;
	struct nlmsgerr *err;
	ssize_t n;

	memset (&sa, 0, sizeof (sa));
	memset (&msg, 0, sizeof (msg));
	iov.iov_base = buf;
	iov.iov_len = sizeof (buf);
	msg.msg_name = &sa;
	msg.msg_namelen = sizeof (sa);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;

	n = recvmsg (fd, &msg, MSG_DONTWAIT);
	if (n < (ssize_t) sizeof (struct nlmsghdr))
		return false;

	nlh = (struct nlmsghdr *) buf;
	if (nlh->nlmsg_type != NLMSG_ERROR
	    || (size_t) n < NLMSG_HDRLEN + sizeof (struct nlmsgerr))
		return false;

	err = (struct nlmsgerr *) NLMSG_DATA (nlh);
	*error_out = err->error;
	return true;
}

/*
 * Validate a recvmsg result for a netlink socket.  On an error result
 * (other than EAGAIN) a pending NLMSG_ERROR ack is consumed: a success ack
 * is accepted, a nonzero kernel error is fatal.  With no ack available the
 * original error is reported the way glibc does.  A short successful
 * response is always fatal.
 */
G2M_EXPORT void
__netlink_assert_response (int fd, ssize_t result)
{
	if (result < 0)
		{
			int error_code = errno;
			int ack_error;

			/* EAGAIN and EWOULDBLOCK can be the same value; guard
			   the second comparison so -Wlogical-op stays quiet.  */
			if (error_code == EAGAIN ||
			    (EWOULDBLOCK != EAGAIN && error_code == EWOULDBLOCK))
				{
					/* A non-blocking socket which is not
					   ours also reports EAGAIN.  */
					int mode = fcntl (fd, F_GETFL, 0);

					if (mode < 0 || (mode & O_NONBLOCK) != 0)
						{
							char message[200];

							snprintf (message,
								  sizeof (message),
								  "Unexpected error %d on netlink descriptor %d.\n",
								  error_code, fd);
							g2m_fatal (message);
						}
					errno = error_code;
					return;
				}

			if (g2m_netlink_read_ack (fd, &ack_error))
				{
					if (ack_error == 0)
						return;
					{
						char message[200];

						snprintf (message,
							  sizeof (message),
							  "Fatal glibc error: netlink error %d on descriptor %d\n",
							  ack_error, fd);
						g2m_fatal (message);
					}
				}

			{
				char message[200];
				struct sockaddr_storage sa;
				socklen_t sa_len = sizeof (sa);
				int family = -1;

				if (getsockname (fd, (struct sockaddr *) &sa,
						 &sa_len) == 0)
					family = sa.ss_family;
				if (family < 0)
					snprintf (message, sizeof (message),
						  "Unexpected error %d on netlink descriptor %d.\n",
						  error_code, fd);
				else
					snprintf (message, sizeof (message),
						  "Unexpected error %d on netlink descriptor %d (address family %d).\n",
						  error_code, fd, family);
				g2m_fatal (message);
			}
		}
	else if (result < (ssize_t) sizeof (struct nlmsghdr))
		{
			char message[200];
			struct sockaddr_storage sa;
			socklen_t sa_len = sizeof (sa);
			int family = -1;

			if (getsockname (fd, (struct sockaddr *) &sa,
					 &sa_len) == 0)
				family = sa.ss_family;
			if (family < 0)
				snprintf (message, sizeof (message),
					  "Unexpected netlink response of size %zd on descriptor %d\n",
					  result, fd);
			else
				snprintf (message, sizeof (message),
					  "Unexpected netlink response of size %zd on descriptor %d (address family %d)\n",
					  result, fd, family);
			g2m_fatal (message);
		}
}

/* ------------------------------------------------------------------ */
/* process and loader hooks                                          */
/* ------------------------------------------------------------------ */

/*
 * Called by glibc's startup to finish libc initialization.  musl has
 * already completed its own initialization before preloaded objects run,
 * so there is nothing left to do here.
 */
G2M_EXPORT void
__libc_early_init (_Bool initial)
{
	(void) initial;
}

/*
 * Called by glibc's startup to remember the command line.  The shim does
 * not export glibc's __libc_argc/__libc_argv, and musl already owns
 * __environ, so there is no state to record and nothing to initialize.
 */
G2M_EXPORT void
__libc_init_first (int argc, char **argv, char **envp)
{
	(void) argc;
	(void) argv;
	(void) envp;
}

/* ------------------------------------------------------------------ */
/* IFUNC implementation enumeration                                   */
/* ------------------------------------------------------------------ */

/*
 * Layout from glibc's include/ifunc-impl-list.h.  This shim does not
 * provide multiple IFUNC variants, so the list is always empty.
 */
struct libc_ifunc_impl
{
	const char *name;
	void (*fn) (void);
	bool usable;
};

G2M_EXPORT size_t
__libc_ifunc_impl_list (const char *name, struct libc_ifunc_impl *array,
			size_t max)
{
	(void) name;
	(void) array;
	(void) max;
	return 0;
}
