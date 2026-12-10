/*
 * Raw clone entry for the glibc-compatible clone() interposer.
 *
 * long g2m_clone_raw(unsigned long flags, void *stack, pid_t *parent_tid,
 *                    pid_t *child_tid, void *tls,
 *                    int (*fn)(void *), void *arg);
 *
 * x86-64 SysV: rdi flags, rsi stack, rdx parent_tid, rcx child_tid,
 * r8 tls, r9 fn, [rsp+8] arg.  The kernel wants:
 * rdi flags, rsi stack, rdx parent_tid, r10 child_tid, r8 tls.
 *
 * The child starts on the caller-provided stack (glibc semantics, with or
 * without CLONE_VM).  As in glibc's clone.S, fn and arg are placed at the
 * top of that stack and the child calls fn(arg) before exiting with the
 * returned value.  The parent path returns the kernel's pid/-errno.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
	.text
	.globl g2m_clone_raw
	.type g2m_clone_raw, @function
g2m_clone_raw:
	/* Align the child stack to 16 bytes and lay out fn/arg. */
	andq	$-16, %rsi
	subq	$16, %rsi
	movq	%r9, 0(%rsi)
	movq	8(%rsp), %rax
	movq	%rax, 8(%rsi)

	/* Kernel argument order. */
	movq	%rcx, %r10		/* child_tid */
	movl	$56, %eax		/* SYS_clone (x86-64) */
	syscall
	testq	%rax, %rax
	jz	.Lchild
	ret

.Lchild:
	/* New stack, possibly new TLS: no frame pointer, no return. */
	xorl	%ebp, %ebp
	popq	%rax			/* fn */
	popq	%rdi			/* arg */
	call	*%rax
	movq	%rax, %rdi		/* exit status = fn's return */
	movl	$60, %eax		/* SYS_exit, like glibc's clone.S */
	syscall
	hlt
	.size g2m_clone_raw, .-g2m_clone_raw

	.section .note.GNU-stack, "", @progbits
