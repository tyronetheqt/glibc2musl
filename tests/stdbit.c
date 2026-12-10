/*
 * Tests for the <stdbit.h> generic functions provided by the shim.
 *
 * glibc's <stdbit.h> may define function-like macros for these names, so
 * this test declares the underlying symbols itself and calls them
 * directly.  Expected values are computed by a bit-by-bit reference
 * implementation (not with compiler builtins), with a few hard-coded
 * spot checks for the tricky boundary cases.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#define DECL_TYPE(sfx, type)						\
extern unsigned int stdc_leading_zeros_##sfx(type);			\
extern unsigned int stdc_leading_ones_##sfx(type);			\
extern unsigned int stdc_trailing_zeros_##sfx(type);			\
extern unsigned int stdc_trailing_ones_##sfx(type);			\
extern unsigned int stdc_first_leading_zero_##sfx(type);		\
extern unsigned int stdc_first_leading_one_##sfx(type);		\
extern unsigned int stdc_first_trailing_zero_##sfx(type);		\
extern unsigned int stdc_first_trailing_one_##sfx(type);		\
extern unsigned int stdc_count_zeros_##sfx(type);			\
extern unsigned int stdc_count_ones_##sfx(type);			\
extern bool stdc_has_single_bit_##sfx(type);				\
extern unsigned int stdc_bit_width_##sfx(type);				\
extern type stdc_bit_floor_##sfx(type);					\
extern type stdc_bit_ceil_##sfx(type);

DECL_TYPE(uc, unsigned char)
DECL_TYPE(us, unsigned short)
DECL_TYPE(ui, unsigned int)
DECL_TYPE(ul, unsigned long)
DECL_TYPE(ull, unsigned long long)

static int failures;

#define CHECK(sfx, fn, x, got, want)					\
do {									\
	if ((uint64_t)(got) != (uint64_t)(want)) {			\
		printf("FAIL stdc_%s_%s(0x%llx): got 0x%llx, want 0x%llx\n", \
		       #fn, #sfx, (unsigned long long)(x),		\
		       (unsigned long long)(got), (unsigned long long)(want)); \
		failures++;						\
	}								\
} while (0)

static uint64_t ref_mask(unsigned int w)
{
	return w == 64 ? UINT64_MAX : ((UINT64_C(1) << w) - 1);
}

static unsigned int ref_leading_zeros(uint64_t v, unsigned int w)
{
	unsigned int n = 0;
	int i;

	for (i = (int)w - 1; i >= 0; i--) {
		if (v & (UINT64_C(1) << i))
			break;
		n++;
	}
	return n;
}

static unsigned int ref_leading_ones(uint64_t v, unsigned int w)
{
	unsigned int n = 0;
	int i;

	for (i = (int)w - 1; i >= 0; i--) {
		if (!(v & (UINT64_C(1) << i)))
			break;
		n++;
	}
	return n;
}

static unsigned int ref_trailing_zeros(uint64_t v, unsigned int w)
{
	unsigned int n = 0;
	unsigned int i;

	for (i = 0; i < w; i++) {
		if (v & (UINT64_C(1) << i))
			break;
		n++;
	}
	return n;
}

static unsigned int ref_trailing_ones(uint64_t v, unsigned int w)
{
	unsigned int n = 0;
	unsigned int i;

	for (i = 0; i < w; i++) {
		if (!(v & (UINT64_C(1) << i)))
			break;
		n++;
	}
	return n;
}

static unsigned int ref_first_leading_zero(uint64_t v, unsigned int w)
{
	unsigned int p;

	for (p = 1; p <= w; p++)
		if (!(v & (UINT64_C(1) << (w - p))))
			return p;
	return 0;
}

static unsigned int ref_first_leading_one(uint64_t v, unsigned int w)
{
	unsigned int p;

	for (p = 1; p <= w; p++)
		if (v & (UINT64_C(1) << (w - p)))
			return p;
	return 0;
}

static unsigned int ref_first_trailing_zero(uint64_t v, unsigned int w)
{
	unsigned int p;

	for (p = 1; p <= w; p++)
		if (!(v & (UINT64_C(1) << (p - 1))))
			return p;
	return 0;
}

static unsigned int ref_first_trailing_one(uint64_t v, unsigned int w)
{
	unsigned int p;

	for (p = 1; p <= w; p++)
		if (v & (UINT64_C(1) << (p - 1)))
			return p;
	return 0;
}

static unsigned int ref_count_ones(uint64_t v, unsigned int w)
{
	unsigned int n = 0;
	unsigned int i;

	for (i = 0; i < w; i++)
		if (v & (UINT64_C(1) << i))
			n++;
	return n;
}

static unsigned int ref_bit_width(uint64_t v, unsigned int w)
{
	int i;

	for (i = (int)w - 1; i >= 0; i--)
		if (v & (UINT64_C(1) << i))
			return (unsigned int)i + 1;
	return 0;
}

static uint64_t ref_bit_floor(uint64_t v, unsigned int w)
{
	unsigned int bw = ref_bit_width(v, w);

	return bw == 0 ? 0 : UINT64_C(1) << (bw - 1);
}

static uint64_t ref_bit_ceil(uint64_t v, unsigned int w)
{
	uint64_t p = 1;

	if (v <= 1)
		return 1;
	while (p < v) {
		if (p > UINT64_MAX / 2)
			return 0;
		p <<= 1;
	}
	if (w < 64 && p >= (UINT64_C(1) << w))
		return 0;
	return p;
}

#define TEST_TYPE(sfx, type)						\
static void test_##sfx(void)						\
{									\
	const unsigned int w = (unsigned int)(sizeof(type) * CHAR_BIT);	\
	const uint64_t mask = ref_mask(w);				\
	const uint64_t max = mask;					\
	const uint64_t vals[] = {					\
		0, 1, 2, 3, 4, max, max - 1,				\
		UINT64_C(1) << (w - 1), UINT64_C(1) << (w / 2),		\
		mask & UINT64_C(0xAAAAAAAAAAAAAAAA),			\
		mask & UINT64_C(0x5555555555555555),			\
		mask & UINT64_C(0xF0F0F0F0F0F0F0F0),			\
		mask & UINT64_C(0x0123456789ABCDEF),			\
	};								\
	size_t i;							\
									\
	for (i = 0; i < sizeof(vals) / sizeof(vals[0]); i++) {		\
		uint64_t v = vals[i];					\
		type x = (type)v;					\
									\
		CHECK(sfx, leading_zeros, x,				\
		      stdc_leading_zeros_##sfx(x),			\
		      ref_leading_zeros(v, w));				\
		CHECK(sfx, leading_ones, x,				\
		      stdc_leading_ones_##sfx(x),			\
		      ref_leading_ones(v, w));				\
		CHECK(sfx, trailing_zeros, x,				\
		      stdc_trailing_zeros_##sfx(x),			\
		      ref_trailing_zeros(v, w));			\
		CHECK(sfx, trailing_ones, x,				\
		      stdc_trailing_ones_##sfx(x),			\
		      ref_trailing_ones(v, w));				\
		CHECK(sfx, first_leading_zero, x,			\
		      stdc_first_leading_zero_##sfx(x),			\
		      ref_first_leading_zero(v, w));			\
		CHECK(sfx, first_leading_one, x,			\
		      stdc_first_leading_one_##sfx(x),			\
		      ref_first_leading_one(v, w));			\
		CHECK(sfx, first_trailing_zero, x,			\
		      stdc_first_trailing_zero_##sfx(x),			\
		      ref_first_trailing_zero(v, w));			\
		CHECK(sfx, first_trailing_one, x,			\
		      stdc_first_trailing_one_##sfx(x),			\
		      ref_first_trailing_one(v, w));			\
		CHECK(sfx, count_zeros, x,				\
		      stdc_count_zeros_##sfx(x),				\
		      w - ref_count_ones(v, w));				\
		CHECK(sfx, count_ones, x,				\
		      stdc_count_ones_##sfx(x),				\
		      ref_count_ones(v, w));				\
		CHECK(sfx, has_single_bit, x,				\
		      stdc_has_single_bit_##sfx(x),			\
		      ref_count_ones(v, w) == 1);			\
		CHECK(sfx, bit_width, x,				\
		      stdc_bit_width_##sfx(x),				\
		      ref_bit_width(v, w));				\
		CHECK(sfx, bit_floor, x,				\
		      stdc_bit_floor_##sfx(x),				\
		      ref_bit_floor(v, w));				\
		CHECK(sfx, bit_ceil, x,					\
		      stdc_bit_ceil_##sfx(x),				\
		      ref_bit_ceil(v, w));				\
	}								\
}

TEST_TYPE(uc, unsigned char)
TEST_TYPE(us, unsigned short)
TEST_TYPE(ui, unsigned int)
TEST_TYPE(ul, unsigned long)
TEST_TYPE(ull, unsigned long long)

static void test_spot(void)
{
	CHECK(uc, leading_zeros, 0x01, stdc_leading_zeros_uc(0x01), 7);
	CHECK(uc, leading_ones, 0xFF, stdc_leading_ones_uc(0xFF), 8);
	CHECK(uc, trailing_zeros, 0x80, stdc_trailing_zeros_uc(0x80), 7);
	CHECK(uc, trailing_ones, 0x0F, stdc_trailing_ones_uc(0x0F), 4);
	CHECK(uc, first_leading_zero, 0xFF,
	      stdc_first_leading_zero_uc(0xFF), 0);
	CHECK(uc, first_leading_one, 0x0F,
	      stdc_first_leading_one_uc(0x0F), 5);
	CHECK(uc, first_trailing_zero, 0x0F,
	      stdc_first_trailing_zero_uc(0x0F), 5);
	CHECK(uc, first_trailing_one, 0x80,
	      stdc_first_trailing_one_uc(0x80), 8);
	CHECK(uc, count_zeros, 0xF0, stdc_count_zeros_uc(0xF0), 4);
	CHECK(ui, count_ones, 0xFFFFFFFFU,
	      stdc_count_ones_ui(0xFFFFFFFFU), 32);
	CHECK(ull, has_single_bit, 1ULL << 63,
	      stdc_has_single_bit_ull(1ULL << 63), 1);
	CHECK(us, bit_width, 0x8000, stdc_bit_width_us(0x8000), 16);
	CHECK(ul, bit_floor, 0x1234UL, stdc_bit_floor_ul(0x1234UL), 0x1000UL);
	CHECK(ull, bit_ceil, 0x100000001ULL,
	      stdc_bit_ceil_ull(0x100000001ULL), 0x200000000ULL);
	CHECK(uc, leading_zeros, 0, stdc_leading_zeros_uc(0), 8);
	CHECK(uc, first_leading_one, 0,
	      stdc_first_leading_one_uc(0), 0);
	CHECK(uc, bit_width, 0, stdc_bit_width_uc(0), 0);
	CHECK(uc, bit_floor, 0, stdc_bit_floor_uc(0), 0);
	CHECK(uc, bit_ceil, 0, stdc_bit_ceil_uc(0), 1);
}

int main(void)
{
	test_uc();
	test_us();
	test_ui();
	test_ul();
	test_ull();
	test_spot();

	if (failures != 0) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	printf("stdbit: all checks passed\n");
	return 0;
}
