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
 * i386 cdecl: all seven arguments are on the stack (4..28(%esp) at entry).
 * The kernel's old-style clone wants ebx flags, ecx stack, edx parent_tid,
 * esi tls, edi child_tid, and (unlike x86-64) tls is a struct user_desc
 * pointer for set_thread_area, not a thread pointer.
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

#if defined(__x86_64__)

g2m_clone_raw:
	.cfi_startproc
	/* Align the child stack to 16 bytes and lay out fn/arg. */
	andq	$-16, %rsi
	subq	$16, %rsi
	movq	%r9, 0(%rsi)
	movq	8(%rsp), %rax
	movq	%rax, 8(%rsi)

	/* Kernel argument order. */
	movq	%rcx, %r10		/* child_tid */
	movl	$56, %eax		/* SYS_clone (x86-64) */
	/* End the FDE before the stack switch: the child below starts a new
	 * one on a different stack. */
	.cfi_endproc
	syscall
	testq	%rax, %rax
	jz	.Lchild
	ret

.Lchild:
	.cfi_startproc
	/* New stack, possibly new TLS: no frame pointer, and no caller frame
	 * the unwinder could recover. */
	.cfi_undefined %rip
	xorl	%ebp, %ebp
	popq	%rax			/* fn */
	popq	%rdi			/* arg */
	call	*%rax
	movq	%rax, %rdi		/* exit status = fn's return */
	movl	$60, %eax		/* SYS_exit, like glibc's clone.S */
	syscall
	hlt
	.cfi_endproc
	.size g2m_clone_raw, .-g2m_clone_raw

#elif defined(__i386__)

g2m_clone_raw:
	.cfi_startproc
	/* The kernel ABI uses these callee-saved registers. */
	pushl	%ebx
	.cfi_adjust_cfa_offset 4
	.cfi_rel_offset %ebx, 0
	pushl	%esi
	.cfi_adjust_cfa_offset 4
	.cfi_rel_offset %esi, 0
	pushl	%edi
	.cfi_adjust_cfa_offset 4
	.cfi_rel_offset %edi, 0

	/* cdecl arguments, 12 bytes higher after the pushes:
	 * 16 flags, 20 stack, 24 parent_tid, 28 child_tid, 32 tls,
	 * 36 fn, 40 arg.  */
	movl	20(%esp), %ecx
	andl	$-16, %ecx
	/* Reserve three words for the child's pops and one for arg; the
	 * remaining 12 bytes make fn enter with the 16-byte stack alignment
	 * the i386 ABI requires (after the pops and the call's
	 * return-address push, esp % 16 == 12). */
	subl	$28, %ecx
	movl	36(%esp), %eax
	movl	%eax, 8(%ecx)		/* fn: the child pops it into ebx */
	movl	40(%esp), %eax
	movl	%eax, 12(%ecx)		/* arg: fn's first stack argument */
	movl	$0, 4(%ecx)		/* child's esi; it zeroes ebp */
	movl	32(%esp), %esi		/* tls (struct user_desc on i386) */
	movl	24(%esp), %edx		/* parent_tid */
	movl	16(%esp), %ebx		/* flags */
	movl	28(%esp), %edi		/* child_tid */
	movl	%ebx, (%ecx)		/* child's edi; discarded */
	movl	$120, %eax		/* SYS_clone, old-style i386 ABI */
	/* End the FDE before the stack switch: in the child the unwind info
	 * describes the parent's stack. */
	.cfi_endproc
	int	$0x80

	testl	%eax, %eax
	jz	.Lchild

	/* Parent: eax is the child pid or -errno.  Restore the caller
	 * frame; this FDE covers only the pops and the return. */
	.cfi_startproc
	.cfi_def_cfa %esp, 16
	.cfi_offset %ebx, -8
	.cfi_offset %esi, -12
	.cfi_offset %edi, -16
	popl	%edi
	.cfi_adjust_cfa_offset -4
	.cfi_restore %edi
	popl	%esi
	.cfi_adjust_cfa_offset -4
	.cfi_restore %esi
	popl	%ebx
	.cfi_adjust_cfa_offset -4
	.cfi_restore %ebx
	ret
	.cfi_endproc

.Lchild:
	.cfi_startproc
	/* New stack, possibly new TLS: no caller frame the unwinder could
	 * recover.  The three pops consume the words laid out above; fn ends
	 * up in ebx and arg at 0(%esp). */
	.cfi_undefined %eip
	xorl	%ebp, %ebp
	popl	%edi
	popl	%esi
	popl	%ebx
	call	*%ebx
	movl	%eax, %ebx		/* exit status = fn's return */
	movl	$1, %eax		/* SYS_exit, like glibc's clone.S */
	int	$0x80
	hlt
	.cfi_endproc
	.size g2m_clone_raw, .-g2m_clone_raw

#else
# error "clone_compat.S: unsupported architecture"
#endif

	.section .note.GNU-stack, "", @progbits
