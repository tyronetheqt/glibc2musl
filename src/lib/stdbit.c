/*
 * C23 <stdbit.h> generic bit utilities.
 *
 * glibc exports one function per standard unsigned integer type and
 * operation (stdc_*_{uc,us,ui,ul,ull}).  A C23 compiler usually inlines
 * them through <stdbit.h>, but the real symbols are part of the ABI for
 * programs that take their address or are built by an older compiler.
 *
 * The operations are implemented once over uint64_t for a given type
 * width, then instantiated for each type.  Values are always masked to
 * the type width by the caller's cast, and zero is handled explicitly:
 * leading_zeros(0) is the width, bit_width(0) and bit_floor(0) are 0,
 * bit_ceil(0) is 1, and the first_* functions return 0 when no such bit
 * exists.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <limits.h>
#include <stdbool.h>
#include <stdint.h>

#define G2M_WIDTH(type) ((unsigned int)(sizeof(type) * CHAR_BIT))

/* Width-bit mask; avoid shifting by the full 64-bit width. */
static uint64_t g2m_mask(unsigned int w)
{
	return w == 64 ? UINT64_MAX : ((UINT64_C(1) << w) - 1);
}

static unsigned int g2m_leading_zeros(uint64_t v, unsigned int w)
{
	if (v == 0)
		return w;
	return (unsigned int)__builtin_clzll((unsigned long long)v)
		- (64u - w);
}

static unsigned int g2m_leading_ones(uint64_t v, unsigned int w)
{
	return g2m_leading_zeros(~v & g2m_mask(w), w);
}

static unsigned int g2m_trailing_zeros(uint64_t v, unsigned int w)
{
	if (v == 0)
		return w;
	return (unsigned int)__builtin_ctzll((unsigned long long)v);
}

static unsigned int g2m_trailing_ones(uint64_t v, unsigned int w)
{
	return g2m_trailing_zeros(~v & g2m_mask(w), w);
}

static unsigned int g2m_first_leading_zero(uint64_t v, unsigned int w)
{
	unsigned int n = g2m_leading_ones(v, w);

	return n == w ? 0 : n + 1;
}

static unsigned int g2m_first_leading_one(uint64_t v, unsigned int w)
{
	unsigned int n = g2m_leading_zeros(v, w);

	return n == w ? 0 : n + 1;
}

static unsigned int g2m_first_trailing_zero(uint64_t v, unsigned int w)
{
	unsigned int n = g2m_trailing_ones(v, w);

	return n == w ? 0 : n + 1;
}

static unsigned int g2m_first_trailing_one(uint64_t v, unsigned int w)
{
	unsigned int n = g2m_trailing_zeros(v, w);

	return n == w ? 0 : n + 1;
}

static unsigned int g2m_count_ones(uint64_t v)
{
#if G2M_WORDSIZE == 32
	/*
	 * i386 gcc lowers __builtin_popcountll to __popcountsi2, which the
	 * 32-bit libgcc runtime used for the i386 port does not provide.
	 * Sum the byte popcounts with the classic SWAR reduction instead;
	 * the final adds never carry out of the low byte because the total
	 * is at most 64.
	 */
	v = v - ((v >> 1) & UINT64_C(0x5555555555555555));
	v = (v & UINT64_C(0x3333333333333333))
	    + ((v >> 2) & UINT64_C(0x3333333333333333));
	v = (v + (v >> 4)) & UINT64_C(0x0f0f0f0f0f0f0f0f);
	v += v >> 32;
	v += v >> 16;
	v += v >> 8;
	return (unsigned int)(v & 0xff);
#else
	return (unsigned int)__builtin_popcountll((unsigned long long)v);
#endif
}

static unsigned int g2m_count_zeros(uint64_t v, unsigned int w)
{
	return w - g2m_count_ones(v);
}

static unsigned int g2m_has_single_bit(uint64_t v)
{
	return v != 0 && (v & (v - 1)) == 0;
}

static unsigned int g2m_bit_width(uint64_t v, unsigned int w)
{
	return w - g2m_leading_zeros(v, w);
}

static uint64_t g2m_bit_floor(uint64_t v, unsigned int w)
{
	unsigned int bw = g2m_bit_width(v, w);

	return bw == 0 ? 0 : UINT64_C(1) << (bw - 1);
}

static uint64_t g2m_bit_ceil(uint64_t v, unsigned int w)
{
	unsigned int bw;

	if (v <= 1)
		return 1;
	/* C23 leaves bit_ceil undefined when the result is not
	 * representable; report 0 there rather than shifting out of range. */
	bw = g2m_bit_width(v - 1, w);
	return bw >= w ? 0 : UINT64_C(1) << bw;
}

#define G2M_STDBIT_TYPE(sfx, type)					\
G2M_EXPORT unsigned int stdc_leading_zeros_##sfx(type x)		\
{									\
	return g2m_leading_zeros((uint64_t)x, G2M_WIDTH(type));		\
}									\
G2M_EXPORT unsigned int stdc_leading_ones_##sfx(type x)			\
{									\
	return g2m_leading_ones((uint64_t)x, G2M_WIDTH(type));		\
}									\
G2M_EXPORT unsigned int stdc_trailing_zeros_##sfx(type x)		\
{									\
	return g2m_trailing_zeros((uint64_t)x, G2M_WIDTH(type));	\
}									\
G2M_EXPORT unsigned int stdc_trailing_ones_##sfx(type x)		\
{									\
	return g2m_trailing_ones((uint64_t)x, G2M_WIDTH(type));		\
}									\
G2M_EXPORT unsigned int stdc_first_leading_zero_##sfx(type x)		\
{									\
	return g2m_first_leading_zero((uint64_t)x, G2M_WIDTH(type));	\
}									\
G2M_EXPORT unsigned int stdc_first_leading_one_##sfx(type x)		\
{									\
	return g2m_first_leading_one((uint64_t)x, G2M_WIDTH(type));	\
}									\
G2M_EXPORT unsigned int stdc_first_trailing_zero_##sfx(type x)		\
{									\
	return g2m_first_trailing_zero((uint64_t)x, G2M_WIDTH(type));	\
}									\
G2M_EXPORT unsigned int stdc_first_trailing_one_##sfx(type x)		\
{									\
	return g2m_first_trailing_one((uint64_t)x, G2M_WIDTH(type));	\
}									\
G2M_EXPORT unsigned int stdc_count_zeros_##sfx(type x)			\
{									\
	return g2m_count_zeros((uint64_t)x, G2M_WIDTH(type));		\
}									\
G2M_EXPORT unsigned int stdc_count_ones_##sfx(type x)			\
{									\
	return g2m_count_ones((uint64_t)x);				\
}									\
G2M_EXPORT bool stdc_has_single_bit_##sfx(type x)			\
{									\
	return g2m_has_single_bit((uint64_t)x) != 0;			\
}									\
G2M_EXPORT unsigned int stdc_bit_width_##sfx(type x)			\
{									\
	return g2m_bit_width((uint64_t)x, G2M_WIDTH(type));		\
}									\
G2M_EXPORT type stdc_bit_floor_##sfx(type x)				\
{									\
	return (type)g2m_bit_floor((uint64_t)x, G2M_WIDTH(type));	\
}									\
G2M_EXPORT type stdc_bit_ceil_##sfx(type x)				\
{									\
	return (type)g2m_bit_ceil((uint64_t)x, G2M_WIDTH(type));	\
}

G2M_STDBIT_TYPE(uc, unsigned char)
G2M_STDBIT_TYPE(us, unsigned short)
G2M_STDBIT_TYPE(ui, unsigned int)
G2M_STDBIT_TYPE(ul, unsigned long)
G2M_STDBIT_TYPE(ull, unsigned long long)
