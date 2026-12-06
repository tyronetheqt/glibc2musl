#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>

extern long __isoc23_strtol(const char *, char **, int);
extern unsigned long __isoc23_strtoul(const char *, char **, int);
extern int __isoc23_sscanf(const char *, const char *, ...);

int main(void)
{
	char *e;
	long v = __isoc23_strtol("0b101", &e, 0);
	unsigned long u;
	int x = 0;

	if (v != 5 || *e) return 1;
	if (__isoc23_strtol("-0b10", NULL, 2) != -2) return 2;
	u = __isoc23_strtoul("0B111", NULL, 0);
	if (u != 7) return 3;
	if (__isoc23_sscanf("123", "%d", &x) != 1 || x != 123) return 4;
	puts("isoc23 OK");
	return 0;
}
