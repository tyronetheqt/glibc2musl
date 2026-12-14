/*
 * glibc-compatible ucontext primitives for i386.
 *
 * This file implements getcontext(), setcontext(), swapcontext(),
 * makecontext() and the trampoline that makecontext() plants on a new
 * stack.  The C part lives in ucontext.c.
 *
 * The layout below is the Linux i386 ABI shared by glibc and musl:
 *
 *   offset  field
 *   0       unsigned long uc_flags
 *   4       struct ucontext *uc_link
 *   8       stack_t uc_stack            (ss_sp, ss_flags, ss_size)
 *   20      mcontext_t uc_mcontext
 *   20        gregset_t gregs          (19 * 4 bytes, REG_GS..REG_SS)
 *   96        fpregset_t fpregs       (pointer to __fpregs_mem)
 *   100       unsigned long oldmask
 *   104       unsigned long cr2
 *   108     sigset_t uc_sigmask        (128 bytes; kernel uses the first 8)
 *   236     struct _libc_fpstate __fpregs_mem (112 bytes, x87 env in front)
 *
 * glibc's Linux header (sysdeps/unix/sysv/linux/x86/sys/ucontext.h) adds a
 * trailing 16-byte CET shadow-stack area, __ssp[4], for a total of 364
 * bytes; musl's ucontext_t is 348 bytes and stops after __fpregs_mem.
 * Everything this file touches lies in the shared 348-byte prefix, so one
 * context object serves both libcs and __ssp is deliberately never
 * written (the same approach as the x86_64 implementation).  The 624-byte
 * layout in sysdeps/i386/sys/ucontext.h is the Hurd definition, not the
 * Linux one: glibc's own i386 getcontext.S requires the __fpregs_mem
 * member and treats fpregs as a pointer, which only the Linux header
 * provides.
 *
 * The i386 kernel fpstate is the 112-byte x87 environment (fnstenv writes
 * 28 bytes: cw, sw, tag, ipoff, cssel, dataoff, datasel), not the x86-64
 * FXSAVE layout, and glibc's i386 getcontext does not save MXCSR, so
 * neither do we.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#if defined(__i386__)

#define UC_LINK		4
#define UC_SS_SP	8
#define UC_SS_SIZE	16
#define UC_MCONTEXT	20
#define UC_GREGS	UC_MCONTEXT
#define UC_FPREGS	(UC_GREGS + 19*4)	/* 96 */
#define UC_OLDMASK	(UC_FPREGS + 4)		/* 100 */
#define UC_CR2		(UC_OLDMASK + 4)	/* 104 */
#define UC_SIGMASK	(UC_CR2 + 4)		/* 108 */
#define UC_FPSTATE	(UC_SIGMASK + 128)	/* 236 */

/* These must match the _Static_asserts in ucontext.c, which check the
 * values against the musl headers (and the same prefix is the glibc Linux
 * i386 ABI).  The offset table used to be off by four bytes here. */
.if UC_SIGMASK != 108
.error "UC_SIGMASK must be offsetof(ucontext_t, uc_sigmask) == 108"
.endif
.if UC_FPSTATE != 236
.error "UC_FPSTATE must be offsetof(ucontext_t, __fpregs_mem) == 236"
.endif

/* glibc's greg indices (i386), shared with ucontext.c. */
#define G_GS	0
#define G_FS	1
#define G_ES	2
#define G_DS	3
#define G_EDI	4
#define G_ESI	5
#define G_EBP	6
#define G_ESP	7
#define G_EBX	8
#define G_EDX	9
#define G_ECX	10
#define G_EAX	11
#define G_TRAPNO 12
#define G_ERR	13
#define G_EIP	14
#define G_CS	15
#define G_EFL	16
#define G_UESP	17
#define G_SS	18

#define GREG(n)	(UC_GREGS + (n)*4)

#define SIG_BLOCK	0
#define SIG_SETMASK	2
#define SYS_rt_sigprocmask 175
#define KERNEL_SIGSET	8	/* rt_sigprocmask sigsetsize */
#define SIGSET_WORDS	32	/* 128 bytes / 4 */

/*
 * Store the errno value left (negated) in %eax and return -1.
 * The stack is at function-entry alignment (12 mod 16) here, so reserve
 * 12 bytes to reach the 0 mod 16 alignment a call requires.
 */
	.macro	SET_ERRNO
	negl	%eax
	subl	$12, %esp
	.cfi_adjust_cfa_offset 12
	movl	%eax, (%esp)
	call	__errno_location@PLT
	movl	(%esp), %edx
	addl	$12, %esp
	.cfi_adjust_cfa_offset -12
	movl	%edx, (%eax)
	movl	$-1, %eax
	.endm

/*
 * Restore the machine state saved in the context at %eax and transfer
 * control to it.  This never returns.  %eax must not be one of the
 * registers restored from the context (glibc's setcontext does the
 * same).  The caller has already restored the signal mask.
 */
	.macro	RESTORE_CONTEXT
	movl	UC_FPREGS(%eax), %ecx
	testl	%ecx, %ecx
	jz	1f
	fldenv	(%ecx)
1:
	/* Restore the FS segment register.  Like glibc, GS (the TLS
	 * segment on i386) is left alone. */
	movl	GREG(G_FS)(%eax), %ecx
	movw	%cx, %fs
	/* Fetch the address to return to and switch stacks. */
	movl	GREG(G_EIP)(%eax), %ecx
	.cfi_def_cfa %eax, 0
	.cfi_offset %edi, GREG(G_EDI)
	.cfi_offset %esi, GREG(G_ESI)
	.cfi_offset %ebp, GREG(G_EBP)
	.cfi_offset %ebx, GREG(G_EBX)
	movl	GREG(G_ESP)(%eax), %esp
	pushl	%ecx
	movl	GREG(G_EDI)(%eax), %edi
	movl	GREG(G_ESI)(%eax), %esi
	movl	GREG(G_EBP)(%eax), %ebp
	movl	GREG(G_EBX)(%eax), %ebx
	xorl	%eax, %eax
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
	movl	4(%esp), %eax

	/* Save the preserved registers and the return address. */
	movl	%edi, GREG(G_EDI)(%eax)
	movl	%esi, GREG(G_ESI)(%eax)
	movl	%ebp, GREG(G_EBP)(%eax)
	movl	(%esp), %ecx
	movl	%ecx, GREG(G_EIP)(%eax)
	leal	4(%esp), %ecx		/* exclude the return address */
	movl	%ecx, GREG(G_ESP)(%eax)
	movl	%ebx, GREG(G_EBX)(%eax)

	/* Save FS; GS is the thread pointer and must not be touched. */
	xorl	%edx, %edx
	movw	%fs, %dx
	movl	%edx, GREG(G_FS)(%eax)

	/* The x87 environment lives in __fpregs_mem; fpregs points at it.
	 * Reload the environment because fnstenv masks all exceptions. */
	leal	UC_FPSTATE(%eax), %ecx
	movl	%ecx, UC_FPREGS(%eax)
	fnstenv	(%ecx)
	fldenv	(%ecx)

	/* Zero the full sigset_t, then let the kernel fill the live part:
	 * rt_sigprocmask(SIG_BLOCK, NULL, &ucp->uc_sigmask, 8). */
	pushl	%ebx
	.cfi_adjust_cfa_offset 4
	.cfi_offset %ebx, -8
	pushl	%esi
	.cfi_adjust_cfa_offset 4
	.cfi_offset %esi, -12
	pushl	%edi
	.cfi_adjust_cfa_offset 4
	.cfi_offset %edi, -16
	pushl	%eax
	.cfi_adjust_cfa_offset 4
	leal	UC_SIGMASK(%eax), %edi
	xorl	%eax, %eax
	movl	$SIGSET_WORDS, %ecx
	rep stosl
	popl	%eax
	.cfi_adjust_cfa_offset -4
	leal	UC_SIGMASK(%eax), %edx
	xorl	%ebx, %ebx		/* SIG_BLOCK */
	xorl	%ecx, %ecx		/* set = NULL */
	movl	$KERNEL_SIGSET, %esi
	movl	$SYS_rt_sigprocmask, %eax
	int	$0x80
	popl	%edi
	.cfi_adjust_cfa_offset -4
	.cfi_restore %edi
	popl	%esi
	.cfi_adjust_cfa_offset -4
	.cfi_restore %esi
	popl	%ebx
	.cfi_adjust_cfa_offset -4
	.cfi_restore %ebx
	cmpl	$-4095, %eax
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
.Lsetcontext_local:
	.cfi_startproc
	movl	4(%esp), %eax

	/* rt_sigprocmask(SIG_SETMASK, &ucp->uc_sigmask, NULL, 8). */
	pushl	%ebx
	.cfi_adjust_cfa_offset 4
	.cfi_offset %ebx, -8
	pushl	%esi
	.cfi_adjust_cfa_offset 4
	.cfi_offset %esi, -12
	leal	UC_SIGMASK(%eax), %ecx
	xorl	%edx, %edx
	movl	$SIG_SETMASK, %ebx
	movl	$KERNEL_SIGSET, %esi
	movl	$SYS_rt_sigprocmask, %eax
	int	$0x80
	popl	%esi
	.cfi_adjust_cfa_offset -4
	.cfi_restore %esi
	popl	%ebx
	.cfi_adjust_cfa_offset -4
	.cfi_restore %ebx
	cmpl	$-4095, %eax
	jae	.Lsetcontext_err

	movl	4(%esp), %eax
	RESTORE_CONTEXT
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
	movl	4(%esp), %eax		/* oucp */

	/* Save the current context in oucp, like getcontext(). */
	movl	%edi, GREG(G_EDI)(%eax)
	movl	%esi, GREG(G_ESI)(%eax)
	movl	%ebp, GREG(G_EBP)(%eax)
	movl	(%esp), %ecx
	movl	%ecx, GREG(G_EIP)(%eax)
	leal	4(%esp), %ecx
	movl	%ecx, GREG(G_ESP)(%eax)
	movl	%ebx, GREG(G_EBX)(%eax)
	xorl	%edx, %edx
	movw	%fs, %dx
	movl	%edx, GREG(G_FS)(%eax)
	leal	UC_FPSTATE(%eax), %ecx
	movl	%ecx, UC_FPREGS(%eax)
	fnstenv	(%ecx)

	/* Atomically save the old mask in oucp and install ucp's:
	 * rt_sigprocmask(SIG_SETMASK, &ucp->uc_sigmask,
	 *                &oucp->uc_sigmask, 8). */
	movl	8(%esp), %ecx		/* ucp */
	pushl	%ebx
	.cfi_adjust_cfa_offset 4
	.cfi_offset %ebx, -8
	pushl	%esi
	.cfi_adjust_cfa_offset 4
	.cfi_offset %esi, -12
	leal	UC_SIGMASK(%eax), %edx
	leal	UC_SIGMASK(%ecx), %ecx
	movl	$SIG_SETMASK, %ebx
	movl	$KERNEL_SIGSET, %esi
	movl	$SYS_rt_sigprocmask, %eax
	int	$0x80
	popl	%esi
	.cfi_adjust_cfa_offset -4
	.cfi_restore %esi
	popl	%ebx
	.cfi_adjust_cfa_offset -4
	.cfi_restore %ebx
	cmpl	$-4095, %eax
	jae	.Lswapcontext_err

	movl	8(%esp), %eax		/* ucp */
	RESTORE_CONTEXT
	.cfi_endproc
.Lswapcontext_err:
	/* Separate FDE: the context switch above never returns. */
	.cfi_startproc
	SET_ERRNO
	ret
	.cfi_endproc
	.size	swapcontext, .-swapcontext

/*
 * void makecontext (ucontext_t *ucp, void (*func) (), int argc, ...)
 *
 * Adapted from glibc's sysdeps/unix/sysv/linux/i386/makecontext.S.
 * Arguments are 4 bytes each on i386; all of them are placed on the new
 * stack (the i386 ABI passes no arguments in registers).  The layout at
 * the new stack pointer is
 *
 *      [esp]                  return address == __g2m_start_context
 *      [esp+4] .. [esp+4+4*argc]   arguments
 *      [esp+4+4*argc]         uc_link
 *
 * and %ebx holds argc, which __g2m_start_context uses to find uc_link.
 */
	.globl	makecontext
	.type	makecontext,@function
makecontext:
	.cfi_startproc
	movl	4(%esp), %eax		/* ucp */
	movl	8(%esp), %ecx		/* func */
	movl	UC_SS_SP(%eax), %edx
	movl	%ecx, GREG(G_EIP)(%eax)
	addl	UC_SS_SIZE(%eax), %edx
	movl	12(%esp), %ecx		/* argc */
	movl	%ecx, GREG(G_EBX)(%eax)

	/* Reserve room for the arguments, the return address and the
	 * uc_link pointer, then align the stack to 16 bytes and subtract
	 * one pointer size, so that the function entered through
	 * setcontext sees the standard i386 frame. */
	negl	%ecx
	leal	-4(%edx,%ecx,4), %edx
	negl	%ecx
	andl	$0xfffffff0, %edx
	subl	$4, %edx
	movl	%edx, GREG(G_ESP)(%eax)

	/* Store uc_link just past the arguments. */
	movl	UC_LINK(%eax), %eax
	movl	%eax, 4(%edx,%ecx,4)

	/* Copy the parameters. */
	jecxz	2f
1:
	movl	12(%esp,%ecx,4), %eax
	movl	%eax, (%edx,%ecx,4)
	decl	%ecx
	jnz	1b
2:
	/* Plant the trampoline as the function's return address.  The
	 * PIC-safe address computation is glibc's. */
	call	1f
1:
	popl	%ecx
	addl	$__g2m_start_context-1b, %ecx
	movl	%ecx, (%edx)
	ret
	.cfi_endproc
	.size	makecontext, .-makecontext

	.globl	__makecontext
	.set	__makecontext, makecontext

/*
 * void __g2m_start_context (void)
 *
 * Trampoline planted by makecontext().  It is reached through func's
 * ret, with %esp pointing at the first argument and %ebx holding argc:
 *
 *      [esp] .. [esp+4*argc-4]   arguments
 *      [esp+4*argc]             uc_link
 *
 * If uc_link is non-NULL, switch to it; otherwise exit with status 0,
 * like glibc.  There is no caller frame to recover, so no FDE is
 * emitted for this code: the unwinder stops here.
 *
 * %ebx holds argc here, which is *not* the PIC GOT register of the
 * caller.  Any call that could go through the PLT must therefore avoid
 * the GOT: setcontext is called through a local label and exit through
 * the hidden C helper __g2m_context_exit(), whose prologue sets up its
 * own GOT base.  (glibc gets away with HIDDEN_JUMPTARGET for the same
 * reason.)
 */
	.globl	__g2m_start_context
	.hidden	__g2m_start_context
	.type	__g2m_start_context,@function
__g2m_start_context:
	leal	(%esp,%ebx,4), %esp
	movl	(%esp), %eax
	testl	%eax, %eax
	jz	2f
	/* %esp is 16-byte aligned here, as at a normal call site. */
	call	.Lsetcontext_local
	/* Only reached if the context could not be installed. */
	jmp	3f
2:
	xorl	%eax, %eax
3:
	andl	$-16, %esp
	subl	$12, %esp
	pushl	%eax
	call	__g2m_context_exit
	hlt
	.size	__g2m_start_context, .-__g2m_start_context

#endif /* __i386__ */

/* Emitted on both targets: on x86-64 this file is empty, but the object
 * must still mark the stack non-executable for the linker. */
	.section .note.GNU-stack,"",@progbits
