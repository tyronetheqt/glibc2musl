#define _GNU_SOURCE
#include <resolv.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
	struct __res_state st;

	if (__res_init() != 0) return 1;
	memset(&st, 0, sizeof st);
	if (res_ninit(&st) != 0) return 2;
	res_nclose(&st);
	puts("resolv OK");
	return 0;
}
