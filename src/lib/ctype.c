/*
 * Legacy ctype globals and helpers.  Modern code uses __ctype_b_loc etc.
 * (musl provides those); very old binaries reference the pointer
 * variables, and a few programs still call the non-macro helpers.
 *
 * glibc's exported ctype objects are pointer variables (8 bytes each),
 * not arrays:
 *
 *   const unsigned short int *__ctype_b;
 *   const uint32_t           *__ctype32_b;
 *   const int32_t            *__ctype_tolower;
 *   const int32_t            *__ctype_toupper;
 *   const uint32_t           *__ctype32_tolower;
 *   const uint32_t           *__ctype32_toupper;
 *
 * __ctype_b/tolower/toupper point into musl's 384-entry, +128-biased
 * tables.  musl's 16-bit table is bit-for-bit glibc's C-locale class
 * table, so __isctype() with the glibc _IS* masks classifies exactly as
 * glibc does for the supported range [-128, 255].
 *
 * glibc's __ctype32_b is indexed by unsigned char (0..255, no bias) and
 * its entries are the 16-bit class bits shifted into the high half of a
 * 32-bit word: class32[c] == (uint32_t)class[c] << 16.  That is how the
 * narrow _IS* bits map onto the wide _ISw* bits.
 *
 * musl only implements the C locale for ctype, so these tables are fixed
 * for the life of the process; setlocale() does not change them.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <ctype.h>
#include <stdint.h>

/* musl's <ctype.h> defines these as macros; we provide real functions. */
#undef _tolower
#undef _toupper

extern const unsigned short **__ctype_b_loc(void);
extern const int32_t **__ctype_tolower_loc(void);
extern const int32_t **__ctype_toupper_loc(void);

G2M_EXPORT const unsigned short int *__ctype_b;
G2M_EXPORT const uint32_t *__ctype32_b;
G2M_EXPORT const int32_t *__ctype_tolower;
G2M_EXPORT const int32_t *__ctype_toupper;
G2M_EXPORT const uint32_t *__ctype32_tolower;
G2M_EXPORT const uint32_t *__ctype32_toupper;

#define G2M_CTYPE8_ENTRIES 256

static uint32_t g2m_ctype32_b[G2M_CTYPE8_ENTRIES];
static int g2m_ctype_ready;

/*
 * Populate the exported pointers.  Idempotent: every store publishes the
 * same, immutable musl tables, so racing callers only repeat identical
 * writes.  The ready flag is published last with release semantics.
 */
G2M_EXPORT void __ctype_init(void)
{
	const unsigned short int *b;
	const int32_t *lower, *upper;
	int i;

	if (__atomic_load_n(&g2m_ctype_ready, __ATOMIC_ACQUIRE))
		return;

	b = *__ctype_b_loc();
	lower = *__ctype_tolower_loc();
	upper = *__ctype_toupper_loc();

	for (i = 0; i < G2M_CTYPE8_ENTRIES; i++)
		g2m_ctype32_b[i] = (uint32_t)b[i] << 16;

	__atomic_store_n(&__ctype_b, b, __ATOMIC_RELEASE);
	__atomic_store_n(&__ctype32_b, g2m_ctype32_b, __ATOMIC_RELEASE);
	__atomic_store_n(&__ctype_tolower, lower, __ATOMIC_RELEASE);
	__atomic_store_n(&__ctype32_tolower, (const uint32_t *)lower,
			 __ATOMIC_RELEASE);
	__atomic_store_n(&__ctype_toupper, upper, __ATOMIC_RELEASE);
	__atomic_store_n(&__ctype32_toupper, (const uint32_t *)upper,
			 __ATOMIC_RELEASE);
	__atomic_store_n(&g2m_ctype_ready, 1, __ATOMIC_RELEASE);
}

static void g2m_ctype_ctor(void) __attribute__((constructor));

static void g2m_ctype_ctor(void)
{
	__ctype_init();
}

/*
 * glibc indexes the +128-biased class table without a range check, so
 * every value in [-128, 255] (and EOF) is well defined.  isctype is a
 * weak alias of __isctype in glibc.
 */
G2M_EXPORT int __isctype(int c, int mask)
{
	return __ctype_b[c] & mask;
}

G2M_EXPORT int isctype(int c, int mask) __attribute__((weak,
						      alias("__isctype")));

/*
 * glibc's _tolower/_toupper index the +128-biased conversion table with
 * no range check.  For the negative half of that table glibc's C locale
 * stores the byte value itself, with EOF (-1) preserved; musl's table
 * has zeros there.  Mirror glibc for the well-defined [-128, 255] range
 * and keep the historical unchecked access outside it.
 */
G2M_EXPORT int _tolower(int c)
{
	if (c < 0 && c >= -128)
		return c == -1 ? -1 : (unsigned char)c;
	return __ctype_tolower[c];
}

G2M_EXPORT int _toupper(int c)
{
	if (c < 0 && c >= -128)
		return c == -1 ? -1 : (unsigned char)c;
	return __ctype_toupper[c];
}
