/* SPDX-License-Identifier: LGPL-3.0-or-later */

#define _GNU_SOURCE
#include <stdio.h>
#include <ucontext.h>

static ucontext_t main_ctx, child_ctx;
static int steps;

static void child(void)
{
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
	makecontext(&child_ctx, child, 0);

	if (swapcontext(&main_ctx, &child_ctx) != 0) return 2;
	if (steps != 1) return 3;
	if (swapcontext(&main_ctx, &child_ctx) != 0) return 4;
	if (steps != 2) return 5;

	puts("ucontext OK");
	return 0;
}
