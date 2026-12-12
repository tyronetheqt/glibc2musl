/* SPDX-License-Identifier: LGPL-3.0-or-later */

#define _GNU_SOURCE
#include <stdio.h>
#include <ucontext.h>

static ucontext_t main_ctx, child_ctx;
static int steps;
static int sum;

/* Eight int arguments: more than the six x86-64 register slots, so the
 * last two travel on the new stack (on i386 every argument is on the
 * stack).  This exercises the arch-specific makecontext() argument
 * layout. */
static void child(int a, int b, int c, int d, int e, int f, int g, int h)
{
	sum = a + b + c + d + e + f + g + h;
	steps++;
	swapcontext(&child_ctx, &main_ctx);
	steps++;
}

int main(void)
{
	static char stack[64 * 1024];

	if (getcontext(&child_ctx) != 0) return 1;
	child_ctx.uc_stack.ss_sp = stack;
	child_ctx.uc_stack.ss_size = sizeof stack;
	child_ctx.uc_link = &main_ctx;
	makecontext(&child_ctx, (void (*)())child, 8, 1, 2, 3, 4, 5, 6, 7, 8);

	if (swapcontext(&main_ctx, &child_ctx) != 0) return 2;
	if (steps != 1) return 3;
	if (sum != 36) return 4;
	if (swapcontext(&main_ctx, &child_ctx) != 0) return 5;
	if (steps != 2) return 6;

	puts("ucontext OK");
	return 0;
}
