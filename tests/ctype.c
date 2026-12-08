#define _GNU_SOURCE
#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <wctype.h>

/* The glibc headers define these as macros; the shim exports functions. */
#undef __isctype
#undef _tolower
#undef _toupper

extern const unsigned short int *__ctype_b;
extern const uint32_t *__ctype32_b;
extern const int32_t *__ctype_tolower;
extern const int32_t *__ctype_toupper;
extern const uint32_t *__ctype32_tolower;
extern const uint32_t *__ctype32_toupper;
extern int __isctype(int, int);
extern int isctype(int, int);
extern int _tolower(int);
extern int _toupper(int);
extern void __ctype_init(void);

/* These older data symbols have no default version in modern glibc. */
__asm__(".symver __ctype_b,__ctype_b@GLIBC_2.2.5");
__asm__(".symver __ctype32_b,__ctype32_b@GLIBC_2.2.5");
__asm__(".symver __ctype_tolower,__ctype_tolower@GLIBC_2.2.5");
__asm__(".symver __ctype_toupper,__ctype_toupper@GLIBC_2.2.5");
__asm__(".symver __ctype32_tolower,__ctype32_tolower@GLIBC_2.2.5");
__asm__(".symver __ctype32_toupper,__ctype32_toupper@GLIBC_2.2.5");

static int failures;

static void check(int ok, const char *what, int c)
{
	if (!ok) {
		printf("FAIL: %s (c=%d)\n", what, c);
		failures++;
	}
}

#define CHECK_CLASS(c, mask, fn, name) \
	check(!!__isctype((c), (mask)) == !!(fn)((c)), name, (c))

int main(void)
{
	int c;

	/* Existing checks, kept intact. */
	check(__ctype_b && __ctype_b == *__ctype_b_loc(), "__ctype_b", 0);
	check(__ctype_tolower && __ctype_tolower == *__ctype_tolower_loc(),
	      "__ctype_tolower", 0);
	check(__ctype_toupper && __ctype_toupper == *__ctype_toupper_loc(),
	      "__ctype_toupper", 0);
	check(__ctype_toupper['a'] == 'A', "__ctype_toupper['a']", 'a');
	check(__ctype_tolower['Z'] == 'z', "__ctype_tolower['Z']", 'Z');
	check((isalpha)('A') && (isdigit)('5') && !(isalpha)('5'),
	      "isalpha/isdigit", '5');

	/* __isctype must agree with the public classifiers for every mask. */
	for (c = 0; c < 256; c++) {
		CHECK_CLASS(c, _ISupper, isupper, "isupper");
		CHECK_CLASS(c, _ISlower, islower, "islower");
		CHECK_CLASS(c, _ISalpha, isalpha, "isalpha");
		CHECK_CLASS(c, _ISdigit, isdigit, "isdigit");
		CHECK_CLASS(c, _ISxdigit, isxdigit, "isxdigit");
		CHECK_CLASS(c, _ISspace, isspace, "isspace");
		CHECK_CLASS(c, _ISprint, isprint, "isprint");
		CHECK_CLASS(c, _ISgraph, isgraph, "isgraph");
		CHECK_CLASS(c, _ISblank, isblank, "isblank");
		CHECK_CLASS(c, _IScntrl, iscntrl, "iscntrl");
		CHECK_CLASS(c, _ISpunct, ispunct, "ispunct");
		CHECK_CLASS(c, _ISalnum, isalnum, "isalnum");
	}

	/* __ctype32_b is the wide-mask form of the 8-bit class table. */
	for (c = 0; c < 256; c++) {
		check((__ctype32_b[c] >> 16) == __ctype_b[c],
		      "__ctype32_b high half == __ctype_b", c);
		if (c < 128) {
			check(!!(__ctype32_b[c] & _ISwalpha) == !!(isalpha)(c),
			      "__ctype32_b isalpha", c);
			check(!!(__ctype32_b[c] & _ISwdigit) == !!(isdigit)(c),
			      "__ctype32_b isdigit", c);
		}
	}

	/* Case-conversion helpers and tables. */
	check(_tolower('A') == 'a', "_tolower('A')", 'A');
	check(_toupper('a') == 'A', "_toupper('a')", 'a');
	check(_tolower(-1) == -1, "_tolower(EOF)", -1);
	check(_toupper(-1) == -1, "_toupper(EOF)", -1);
	check(__ctype_tolower['A'] == 'a', "__ctype_tolower['A']", 'A');
	check(__ctype_toupper['a'] == 'A', "__ctype_toupper['a']", 'a');
	check(__ctype32_tolower['A'] == 'a', "__ctype32_tolower['A']", 'A');
	check(__ctype32_toupper['a'] == 'A', "__ctype32_toupper['a']", 'a');
	check(isctype('A', _ISalpha) == _ISalpha, "isctype('A')", 'A');
	check(isctype('5', _ISdigit) == _ISdigit, "isctype('5')", '5');

	/* Everything must be non-NULL after an explicit (idempotent) init. */
	__ctype_init();
	check(__ctype_b && __ctype32_b && __ctype_tolower &&
	      __ctype_toupper && __ctype32_tolower && __ctype32_toupper,
	      "__ctype_init populated every pointer", 0);

	if (failures) {
		printf("%d ctype check(s) failed\n", failures);
		return 1;
	}
	puts("ctype OK");
	return 0;
}
