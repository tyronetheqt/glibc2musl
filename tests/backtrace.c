/*
 * backtrace() through the shim.
 *
 * Built with the default optimization (so the compiler omits frame
 * pointers) and without libgcc_s in DT_NEEDED: the shim has to load the
 * unwinder lazily.  The nested noinline functions make the expected
 * frames unambiguous.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <execinfo.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Prevent tail calls so every level really gets a stack frame. */
static int keep(int value)
{
	__asm__ volatile("" : "+r"(value));
	return value;
}

__attribute__((noinline)) int innermost(void **buf)
{
	return keep(backtrace(buf, 32));
}

__attribute__((noinline)) int middle(void **buf)
{
	return keep(innermost(buf));
}

__attribute__((noinline)) int outermost(void **buf)
{
	return keep(middle(buf));
}

static int named(char **symbols, int n, const char *name)
{
	int i;

	for (i = 0; i < n; i++)
		if (symbols[i] && strstr(symbols[i], name))
			return 1;
	return 0;
}

int main(void)
{
	void *buf[32];
	char **symbols;
	void *unwinder;
	int n, i, failed = 0;

	/*
	 * backtrace() loads the unwinder lazily.  If the host has no
	 * usable libgcc_s, there is nothing to unwind with, so skip: the
	 * frame-pointer fallback cannot promise a full trace.
	 */
	unwinder = dlopen("libgcc_s.so.1", RTLD_LAZY | RTLD_LOCAL);
	if (unwinder == NULL ||
	    dlsym(unwinder, "_Unwind_Backtrace") == NULL ||
	    dlsym(unwinder, "_Unwind_GetIP") == NULL) {
		printf("SKIP: no usable unwinder: %s\n",
		       unwinder ? "libgcc_s lacks _Unwind_*" : dlerror());
		return 77;
	}

	n = outermost(buf);
	printf("backtrace: %d frame(s)\n", n);
	if (n < 3) {
		printf("FAIL: expected at least 3 frames, got %d\n", n);
		dlclose(unwinder);
		return 1;
	}

	symbols = backtrace_symbols(buf, n);
	if (symbols == NULL) {
		printf("FAIL: backtrace_symbols returned NULL\n");
		dlclose(unwinder);
		return 2;
	}
	for (i = 0; i < n; i++)
		printf("  [%d] %s\n", i, symbols[i]);

	if (!named(symbols, n, "innermost") ||
	    !named(symbols, n, "middle") ||
	    !named(symbols, n, "outermost") ||
	    !named(symbols, n, "main")) {
		printf("FAIL: expected function names missing\n");
		failed = 1;
	}

	free(symbols);
	dlclose(unwinder);
	if (failed)
		return 3;
	puts("backtrace OK");
	return 0;
}
