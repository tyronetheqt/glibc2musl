#define _GNU_SOURCE
#include <execinfo.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

__attribute__((noinline)) int show_trace(void)
{
	void *buf[32];
	int n = backtrace(buf, 32);
	char **syms;
	int named;

	if (n < 2) return 1;
	syms = backtrace_symbols(buf, n);
	if (!syms) return 2;
	named = strstr(syms[0], "(show_trace+") != NULL &&
		strstr(syms[1], "(main+") != NULL;
	printf("backtrace: %s\n", syms[0]);
	free(syms);
	backtrace_symbols_fd(buf, n, STDERR_FILENO);
	return named ? 0 : 3;
}

int main(void)
{
	int status = show_trace();
	if (status != 0) return status;
	puts("backtrace OK");
	return 0;
}
