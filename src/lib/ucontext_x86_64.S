/*
 * glibc-compatible ucontext primitives for x86_64.
 *
 * This file implements the machine-dependent parts of getcontext(),
 * setcontext() and swapcontext(), plus the trampoline that makecontext()
 * plants on a new stack.  The C part lives in ucontext.c.
 *
 * The layout below is glibc's public x86_64 ucontext_t ABI:
 *
 *   offset  field
 *   0       unsigned long uc_flags
 *   8       struct ucontext_t *uc_link
 *   16      stack_t uc_stack            (ss_sp, ss_flags, ss_size)
 *   40      mcontext_t uc_mcontext
 *   40        gregset_t gregs          (23 * 8 bytes, glibc's REG_* order)
 *   224       fpregset_t fpregs
 *   232       unsigned long long __reserved1[8]
 *   296     sigset_t uc_sigmask        (128 bytes)
 *   424     struct _libc_fpstate __fpregs_mem
 *   936     unsigned long long __ssp[4]   (CET shadow stack; not supported)
 *
 * musl's <signal.h> describes the same prefix (it stops after
 * __fpregs_mem), so a context filled in here is understood by both libcs.
 * The numbers must be kept in sync with the asserts in ucontext.c.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#define UC_MCONTEXT	40
#define UC_GREGS	UC_MCONTEXT
#define UC_FPREGS	(UC_GREGS + 23*8)	/* 224 */
#define UC_RESERVED1	(UC_FPREGS + 8)		/* 232 */
#define UC_SIGMASK	(UC_RESERVED1 + 64)	/* 296 */
#define UC_FPSTATE	(UC_SIGMASK + 128)	/* 424 */
#define UC_FP_MXCSR	24			/* mxcsr within fpstate */

/* glibc's greg indices (x86_64), shared with ucontext.c. */
#define G_R8	0
#define G_R9	1
#define G_R10	2
#define G_R11	3
#define G_R12	4
#define G_R13	5
#define G_R14	6
#define G_R15	7
#define G_RDI	8
#define G_RSI	9
#define G_RBP	10
#define G_RBX	11
#define G_RDX	12
#define G_RAX	13
#define G_RCX	14
#define G_RSP	15
#define G_RIP	16
#define G_RFL	17
#define G_CS	18
#define G_ERR	19
#define G_TRAPNO 20
#define G_OLDMASK 21
#define G_CR2	22

#define GREG(n)	(UC_GREGS + (n)*8)

#define SIG_BLOCK	0
#define SIG_SETMASK	2
#define SYS_rt_sigprocmask 14
#define NSIG8		8

/*
 * Store the errno value left (negated) in %eax and return -1.
 * Clobbers %rax, %rdx and the caller-saved registers used by the call.
 * The stack is at function-entry alignment (8 mod 16) on entry.
 */
	.macro	SET_ERRNO
	negl	%eax
	pushq	%rax
	.cfi_adjust_cfa_offset 8
	call	__errno_location@PLT
	popq	%rdx
	.cfi_adjust_cfa_offset -8
	movl	%edx, (%rax)
	movl	$-1, %eax
	.endm

/*
 * Restore the register state saved in the context at \base and transfer
 * control to it.  This never returns.  \base must not be one of the
 * registers restored from the context (r11 is used by both callers).
 */
	.macro	RESTORE_CONTEXT base
	movq	UC_FPREGS(\base), %rcx
	testq	%rcx, %rcx
	jz	1f
	fldenv	(%rcx)
	ldmxcsr	UC_FP_MXCSR(%rcx)
1:
	/* From here on the registers belong to the resumed context, so tell
	 * the unwinder to recover them from the context block itself: the
	 * CFA is \base and each saved register sits at its greg offset. */
	.cfi_def_cfa \base, 0
	.cfi_offset %rbx, GREG(G_RBX)
	.cfi_offset %rbp, GREG(G_RBP)
	.cfi_offset %r12, GREG(G_R12)
	.cfi_offset %r13, GREG(G_R13)
	.cfi_offset %r14, GREG(G_R14)
	.cfi_offset %r15, GREG(G_R15)
	.cfi_offset %rsp, GREG(G_RSP)
	.cfi_offset %rip, GREG(G_RIP)
	movq	GREG(G_RIP)(\base), %r10
	movq	GREG(G_RSP)(\base), %rsp
	/* Leave the return address on the stack exactly as getcontext
	 * recorded it, then "return" into the restored context. */
	pushq	%r10
	movq	GREG(G_RBX)(\base), %rbx
	movq	GREG(G_RBP)(\base), %rbp
	movq	GREG(G_R12)(\base), %r12
	movq	GREG(G_R13)(\base), %r13
	movq	GREG(G_R14)(\base), %r14
	movq	GREG(G_R15)(\base), %r15
	movq	GREG(G_RDI)(\base), %rdi
	movq	GREG(G_RSI)(\base), %rsi
	movq	GREG(G_RDX)(\base), %rdx
	movq	GREG(G_RCX)(\base), %rcx
	movq	GREG(G_R8)(\base), %r8
	movq	GREG(G_R9)(\base), %r9
	xorl	%eax, %eax		/* getcontext() "returns" 0 */
	ret
	.endm

/*
 * int getcontext (ucontext_t *ucp)
 */
	.text
	.globl	getcontext
	.type	getcontext,@function
getcontext:
	.cfi_startproc
	movq	%rbx, GREG(G_RBX)(%rdi)
	movq	%rbp, GREG(G_RBP)(%rdi)
	movq	%r12, GREG(G_R12)(%rdi)
	movq	%r13, GREG(G_R13)(%rdi)
	movq	%r14, GREG(G_R14)(%rdi)
	movq	%r15, GREG(G_R15)(%rdi)

	movq	%rdi, GREG(G_RDI)(%rdi)
	movq	%rsi, GREG(G_RSI)(%rdi)
	movq	%rdx, GREG(G_RDX)(%rdi)
	movq	%rcx, GREG(G_RCX)(%rdi)
	movq	%r8,  GREG(G_R8)(%rdi)
	movq	%r9,  GREG(G_R9)(%rdi)

	movq	(%rsp), %rcx		/* return address */
	movq	%rcx, GREG(G_RIP)(%rdi)
	leaq	8(%rsp), %rcx		/* caller's stack pointer */
	movq	%rcx, GREG(G_RSP)(%rdi)

	/* Floating point environment: x87 env + mxcsr live in
	 * ucp->__fpregs_mem, and uc_mcontext.fpregs points at them. */
	leaq	UC_FPSTATE(%rdi), %rcx
	movq	%rcx, UC_FPREGS(%rdi)
	fnstenv	(%rcx)
	fldenv	(%rcx)
	stmxcsr	UC_FP_MXCSR(%rcx)

	/* Save the signal mask: rt_sigprocmask(SIG_BLOCK, NULL, &ucp->uc_sigmask,
	 * sizeof(kernel sigset)).  Zero the full sigset_t first so the unused
	 * bits are deterministic. */
	leaq	UC_SIGMASK(%rdi), %rdx
	movq	%rdx, %r8
	xorl	%eax, %eax
	movl	$16, %ecx		/* 128 bytes / 8 */
	movq	%r8, %rdi
	rep stosq
	movq	%r8, %rdx
	xorl	%esi, %esi
	xorl	%edi, %edi		/* SIG_BLOCK */
	movl	$NSIG8, %r10d
	movl	$SYS_rt_sigprocmask, %eax
	syscall
	cmpq	$-4095, %rax
	jae	1f
	xorl	%eax, %eax
	ret
1:
	SET_ERRNO
	ret
	.cfi_endproc
	.size	getcontext, .-getcontext

/*
 * int setcontext (const ucontext_t *ucp)
 */
	.globl	setcontext
	.type	setcontext,@function
setcontext:
	.cfi_startproc
	/* r8 survives the syscall; r11 does not. */
	movq	%rdi, %r8
	leaq	UC_SIGMASK(%r8), %rsi
	xorl	%edx, %edx
	movl	$SIG_SETMASK, %edi
	movl	$NSIG8, %r10d
	movl	$SYS_rt_sigprocmask, %eax
	syscall
	cmpq	$-4095, %rax
	jae	.Lsetcontext_err

	movq	%r8, %r11
	RESTORE_CONTEXT %r11
	.cfi_endproc
.Lsetcontext_err:
	/* Separate FDE: the context switch above never returns. */
	.cfi_startproc
	SET_ERRNO
	ret
	.cfi_endproc
	.size	setcontext, .-setcontext

/*
 * int swapcontext (ucontext_t *oucp, const ucontext_t *ucp)
 */
	.globl	swapcontext
	.type	swapcontext,@function
swapcontext:
	.cfi_startproc
	/* Save the current context in oucp, same as getcontext(). */
	movq	%rbx, GREG(G_RBX)(%rdi)
	movq	%rbp, GREG(G_RBP)(%rdi)
	movq	%r12, GREG(G_R12)(%rdi)
	movq	%r13, GREG(G_R13)(%rdi)
	movq	%r14, GREG(G_R14)(%rdi)
	movq	%r15, GREG(G_R15)(%rdi)

	movq	%rdi, GREG(G_RDI)(%rdi)
	movq	%rsi, GREG(G_RSI)(%rdi)
	movq	%rdx, GREG(G_RDX)(%rdi)
	movq	%rcx, GREG(G_RCX)(%rdi)
	movq	%r8,  GREG(G_R8)(%rdi)
	movq	%r9,  GREG(G_R9)(%rdi)

	movq	(%rsp), %rcx
	movq	%rcx, GREG(G_RIP)(%rdi)
	leaq	8(%rsp), %rcx
	movq	%rcx, GREG(G_RSP)(%rdi)

	leaq	UC_FPSTATE(%rdi), %rcx
	movq	%rcx, UC_FPREGS(%rdi)
	fnstenv	(%rcx)
	fldenv	(%rcx)
	stmxcsr	UC_FP_MXCSR(%rcx)

	/* Atomically save the old signal mask into oucp and install ucp's.
	 * r8 survives the syscall, so it carries the new context. */
	movq	%rsi, %r8
	leaq	UC_SIGMASK(%r8), %rsi
	leaq	UC_SIGMASK(%rdi), %rdx
	movl	$SIG_SETMASK, %edi
	movl	$NSIG8, %r10d
	movl	$SYS_rt_sigprocmask, %eax
	syscall
	cmpq	$-4095, %rax
	jae	.Lswapcontext_err

	movq	%r8, %r11
	RESTORE_CONTEXT %r11
	.cfi_endproc
.Lswapcontext_err:
	/* Separate FDE: the context switch above never returns. */
	.cfi_startproc
	SET_ERRNO
	ret
	.cfi_endproc
	.size	swapcontext, .-swapcontext

/*
 * void __g2m_start_context (void)
 *
 * Trampoline planted by makecontext() at the base of the new stack:
 *
 *      +-----------------------+
 *      | uc_link               |  <- rbx
 *      +-----------------------+
 *      | argument 7..n         |
 *      +-----------------------+
 *      | __g2m_start_context   |  <- rsp at function entry
 *      +-----------------------+
 *
 * When the context function returns, its return address is
 * __g2m_start_context; rbx points at the uc_link slot.  If uc_link is
 * NULL the process exits with status 0, like glibc.
 */
	.globl	__g2m_start_context
	.hidden	__g2m_start_context
	.type	__g2m_start_context,@function
__g2m_start_context:
	.cfi_startproc
	movq	%rbx, %rsp
	/* The trampoline is reached through func's ret, so there is no caller
	 * frame to recover: stop the unwinder here rather than claiming a CFA
	 * that would only be right for a particular argument count. */
	.cfi_undefined %rip
	movq	(%rsp), %rdi
	testq	%rdi, %rdi
	jz	1f
	andq	$-16, %rsp
	call	setcontext
	movq	%rax, %rdi
1:
	andq	$-16, %rsp
	call	exit@PLT
	hlt
	.cfi_endproc
	.size	__g2m_start_context, .-__g2m_start_context

	.section .note.GNU-stack,"",@progbits
