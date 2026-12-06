#define _GNU_SOURCE
#include <ctype.h>
#include <stdio.h>

extern const unsigned short int *__ctype_b;
extern const int *__ctype_tolower;
extern const int *__ctype_toupper;

/* These older data symbols have no default version in modern glibc. */
__asm__(".symver __ctype_b,__ctype_b@GLIBC_2.2.5");
__asm__(".symver __ctype_tolower,__ctype_tolower@GLIBC_2.2.5");
__asm__(".symver __ctype_toupper,__ctype_toupper@GLIBC_2.2.5");

int main(void)
{
	if (!__ctype_b || __ctype_b != *__ctype_b_loc()) return 1;
	if (!__ctype_tolower || __ctype_tolower != *__ctype_tolower_loc()) return 2;
	if (!__ctype_toupper || __ctype_toupper != *__ctype_toupper_loc()) return 3;
	if (__ctype_toupper['a'] != 'A') return 4;
	if (__ctype_tolower['Z'] != 'z') return 5;
	if (!isalpha('A') || !isdigit('5') || isalpha('5')) return 6;
	puts("ctype OK");
	return 0;
}
