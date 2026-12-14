/*
 * glibc-linked branch tests for parse_printf_format() in src/lib/gnu_misc2.c:
 * every flag, length modifier (including C23 wN), positional width/precision
 * form, overflowed positional index, and the bounds checks on the output
 * array.
 *
 * Expected values follow glibc's documented printf.h contract (PA_* types),
 * cross-checked against glibc's own printf-parsemb.c.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <printf.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int failures;

#define CANARY 0x5a5a5a5a
#define SLOTS 8

static void check_one(const char *fmt, size_t n, size_t want_n,
		      const int *want)
{
	int types[SLOTS];
	size_t i, got_n;

	for (i = 0; i < SLOTS; i++)
		types[i] = CANARY;
	got_n = parse_printf_format(fmt, n, types);
	if (got_n != want_n) {
		printf("FAIL parse_printf_format(\"%s\", %zu) = %zu, want %zu\n",
		       fmt, n, got_n, want_n);
		failures++;
	}
	for (i = 0; i < n && i < SLOTS; i++) {
		int w = want ? want[i] : CANARY;

		if (types[i] != w) {
			printf("FAIL parse_printf_format(\"%s\") slot %zu = %#x,"
			       " want %#x\n", fmt, i, types[i], w);
			failures++;
		}
	}
	for (i = n; i < SLOTS; i++) {
		if (types[i] != CANARY) {
			printf("FAIL parse_printf_format(\"%s\") wrote past n"
			       " at slot %zu\n", fmt, i);
			failures++;
		}
	}
}

/* Convenience: no argument types are expected to be written. */
static void check_none(const char *fmt, size_t want_n)
{
	check_one(fmt, SLOTS, want_n, NULL);
}

static void test_flags_and_widths(void)
{
	static const char *const flags[] = {
		"% d", "%+d", "%-d", "%#x", "%0d", "%'d", "%Id",
	};
	size_t i;

	check_none("%%", 0);
	check_none("%m", 0);
	check_none("%Q", 0);
	check_none("%0$d", 0);
	for (i = 0; i < sizeof flags / sizeof flags[0]; i++)
		check_one(flags[i], 1, 1, (const int[1]) { PA_INT });
	check_one("%12d", 1, 1, (const int[1]) { PA_INT });
	check_one("%.5d", 1, 1, (const int[1]) { PA_INT });
	check_one("%.d", 1, 1, (const int[1]) { PA_INT });
	check_one("%b", 1, 1, (const int[1]) { PA_INT });
	check_one("%B", 1, 1, (const int[1]) { PA_INT });
}

static void test_positional(void)
{
	static const int two_ints[2] = { PA_INT, PA_INT };

	check_one("%*d", 2, 2, two_ints);
	check_one("%.*d", 2, 2, two_ints);
	check_one("%*2$d", 2, 2, two_ints);
	check_one("%2$*1$d", 2, 2, two_ints);
	check_one("%2$.*1$s", 2, 2, (const int[2]) { PA_INT, PA_STRING });
	check_one("%.*2$d", 2, 2, (const int[2]) { PA_INT, PA_INT });
	check_one("%*.*f", 3, 3,
		  (const int[3]) { PA_INT, PA_INT, PA_DOUBLE });

	/* Width/precision digits without a following '$' are a plain
	 * width, not a positional reference. */
	check_one("%*2d", 2, 1, (const int[2]) { PA_INT, CANARY });
	check_one("%*0$d", 1, 1, (const int[1]) { PA_INT });
	check_one("%.*5d", 2, 1, (const int[2]) { PA_INT, CANARY });
	/* An overflowed positional index falls back to a sequential arg. */
	check_one("%*99999999999999999999$d", 2, 1,
		  (const int[2]) { PA_INT, CANARY });
	check_one("%.*99999999999999999999$d", 2, 1,
		  (const int[2]) { PA_INT, CANARY });
	/* Positional width/precision/data beyond n are not written. */
	check_one("%*5$d", 1, 5, (const int[1]) { PA_INT });
	check_one("%2$.*5$d", 1, 5, (const int[1]) { CANARY });

	/* Highest reference wins over the sequential count. */
	check_one("%2$d", 2, 2, (const int[2]) { CANARY, PA_INT });
	check_one("%1$d", 1, 1, (const int[1]) { PA_INT });
	check_one("%5$d", SLOTS, 5,
		  (const int[SLOTS]) { CANARY, CANARY, CANARY, CANARY,
				       PA_INT, CANARY, CANARY, CANARY });
	/* A small n truncates the writes, not the return value. */
	check_one("%5$d", 2, 5, (const int[2]) { CANARY, CANARY });
	check_one("%4$d", 2, 4, (const int[2]) { CANARY, CANARY });
	/* NULL array: only the count is computed. */
	if (parse_printf_format("%5$d", 0, NULL) != 5) {
		printf("FAIL parse_printf_format(\"%%5$d\", 0, NULL)\n");
		failures++;
	}
	/* A positional index that overflows long is ignored, and the
	 * conversion consumes the next sequential argument. */
	check_one("%99999999999999999999$d", 4, 1,
		  (const int[4]) { PA_INT, CANARY, CANARY, CANARY });
}

static void test_length_modifiers(void)
{
	check_one("%hhd", 1, 1, (const int[1]) { PA_CHAR });
	check_one("%hd", 1, 1, (const int[1]) { PA_INT | PA_FLAG_SHORT });
	check_one("%ld", 1, 1, (const int[1]) { PA_INT | PA_FLAG_LONG });
	/* On LP64 both are PA_FLAG_LONG: glibc's long-long branch is only
	 * compiled when long is narrower than long long. */
	check_one("%lld", 1, 1, (const int[1]) { PA_INT | PA_FLAG_LONG });
	check_one("%Lf", 1, 1,
		  (const int[1]) { PA_DOUBLE | PA_FLAG_LONG_DOUBLE });
	check_one("%zd", 1, 1, (const int[1]) { PA_INT | PA_FLAG_LONG });
	check_one("%Zd", 1, 1, (const int[1]) { PA_INT | PA_FLAG_LONG });
	check_one("%td", 1, 1, (const int[1]) { PA_INT | PA_FLAG_LONG });
	check_one("%jd", 1, 1, (const int[1]) { PA_INT | PA_FLAG_LONG });
	check_one("%qd", 1, 1, (const int[1]) { PA_INT });

	/* C23 bit-precise modifiers. */
	check_one("%wd", 1, 1, (const int[1]) { PA_INT });
	check_one("%wfd", 1, 1, (const int[1]) { PA_INT });
	check_one("%w8d", 1, 1, (const int[1]) { PA_CHAR });
	check_one("%w16d", 1, 1, (const int[1]) { PA_INT | PA_FLAG_SHORT });
	check_one("%w32d", 1, 1, (const int[1]) { PA_INT });
	check_one("%w64d", 1, 1, (const int[1]) { PA_INT | PA_FLAG_LONG });
	check_one("%wf8d", 1, 1, (const int[1]) { PA_CHAR });
	check_one("%wf16d", 1, 1, (const int[1]) { PA_INT | PA_FLAG_LONG });
	check_one("%wf64d", 1, 1, (const int[1]) { PA_INT | PA_FLAG_LONG });
}

static void test_conversions(void)
{
	check_one("%s", 1, 1, (const int[1]) { PA_STRING });
	check_one("%S", 1, 1, (const int[1]) { PA_WSTRING });
	check_one("%c", 1, 1, (const int[1]) { PA_CHAR });
	check_one("%C", 1, 1, (const int[1]) { PA_WCHAR });
	check_one("%p", 1, 1, (const int[1]) { PA_POINTER });
	check_one("%n", 1, 1, (const int[1]) { PA_INT | PA_FLAG_PTR });
	check_one("%f", 1, 1, (const int[1]) { PA_DOUBLE });
	check_one("%a", 1, 1, (const int[1]) { PA_DOUBLE });
}

int main(void)
{
	test_flags_and_widths();
	test_positional();
	test_length_modifiers();
	test_conversions();

	if (failures != 0) {
		printf("%d FAILURE(S)\n", failures);
		return 1;
	}
	printf("all printf_format_edges checks passed\n");
	return 0;
}
