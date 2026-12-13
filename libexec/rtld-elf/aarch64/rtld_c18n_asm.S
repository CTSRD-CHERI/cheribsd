/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2021-2023 Dapeng Gao
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#include <machine/asm.h>
#define	IN_ASM
#include "rtld_c18n_machdep.h"
#undef IN_ASM

/*
 * See rtld_c18n.h for an overview of the design.
 */

/*
 * The _rtld_sighandler function is the actual signal handler passed to the
 * kernel when the user calls sigaction. It dispatches the signal to the
 * appropriate handler registered by the user.
 */
ENTRY(_rtld_sighandler)
	/*
	 * Get the interrupted compartment's current stack top and TCB.
	 */
	get_untrusted_stk	c3
	get_tcb			c4
	/*
	 * The function is executing on an unknown untrusted stack. Switch to
	 * RTLD's stack and TCB.
	 */
	get_rtld_stk_tcb	c5, c6
#ifdef __ARM_MORELLO_PURECAP_BENCHMARK_ABI
	/*
	 * Allocate a sigframe on RTLD's stack.
	 */
	sub	c5, c5, #SIG_FRAME_SIZE
#endif
	set_untrusted_stk	c5
	set_tcb			c6
	b	_rtld_sighandler_impl
END(_rtld_sighandler)

.macro save_arguments
	/* Save the callee and the return address */
	str	c30, [csp, #-CAP_WIDTH]!

	/* Save floating point arguments */
	stp	q6, q7, [csp, #-(16 * 2)]
	stp	q4, q5, [csp, #-(16 * 4)]
	stp	q2, q3, [csp, #-(16 * 6)]
	stp	q0, q1, [csp, #-(16 * 8)]!

	/* Save argument registers */
	stp	c8, c9, [csp, #-(CAP_WIDTH * 2)]
	stp	c6, c7, [csp, #-(CAP_WIDTH * 4)]
	stp	c4, c5, [csp, #-(CAP_WIDTH * 6)]
	stp	c2, c3, [csp, #-(CAP_WIDTH * 8)]
	stp	c0, c1, [csp, #-(CAP_WIDTH * 10)]!
.endmacro

.macro restore_arguments
	/* Restore argument registers */
	ldp	c0, c1, [csp], #(CAP_WIDTH * 10)
	ldp	c2, c3, [csp, #-(CAP_WIDTH * 8)]
	ldp	c4, c5, [csp, #-(CAP_WIDTH * 6)]
	ldp	c6, c7, [csp, #-(CAP_WIDTH * 4)]
	ldp	c8, c9, [csp, #-(CAP_WIDTH * 2)]

	/* Restore floating point arguments */
	ldp	q0, q1, [csp], #(16 * 8)
	ldp	q2, q3, [csp, #-(16 * 6)]
	ldp	q4, q5, [csp, #-(16 * 4)]
	ldp	q6, q7, [csp, #-(16 * 2)]

	/* Restore the callee and the return address */
	ldr	c30, [csp], #CAP_WIDTH
.endmacro

/*
 * The create_untrusted_stack function has non-standard ABI and is only called
 * by trampolines when the destination compartment's stack has not been
 * allocated yet.
 */
ENTRY(create_untrusted_stk)
	/*
	 * NON-STANDARD CALLING CONVENTION
	 *
	 * w13: Callee's compartment ID
	 * c26: Callee to be tail-called
	 *
	 * The function resolves the callee's stack, installs it, and tail-calls
	 * the callee.
	 *
	 * All argument registers must be preserved. All temporary registers and
	 * callee-saved registers must be cleared.
	 */

	/*
	 * The execution stack is still the caller's stack. Switch to RTLD's
	 * stack and TCB.
	 */
	get_rtld_stk_tcb	c10, c11
	set_untrusted_stk	c10
	set_tcb			c11

	save_arguments

	mov	w0, w13
	bl	resolve_untrusted_stk_impl
	mov	c10, c0
	mov	c11, c1

	restore_arguments

	set_untrusted_stk	c10
	set_tcb			c11

	/*
	 * Clear temporary registers, except:
	 * c10: Callee's stack
	 * c11: Callee's TCB
	 */
	mov	x12, xzr
	mov	x13, xzr
	mov	x14, xzr
	mov	x15, xzr
	mov	x16, xzr
	mov	x17, xzr
	mov	x18, xzr

	/*
	 * All callee-saved registers are safe except c20 and c28
	 */
	mov	x20, xzr
	mov	x28, xzr

#ifdef __ARM_MORELLO_PURECAP_BENCHMARK_ABI
	br	x26
#else
	brr	c26
#endif
END(create_untrusted_stk)

/*
 * The tramp_hook function has non-standard ABI and is only called by
 * trampolines to trace compartment transitions.
 */
ENTRY(tramp_hook)
	/*
	 * NON-STANDARD CALLING CONVENTION
	 *
	 * c10-c11 hold the first two arguments of tramp_hook.
	 *
	 * All argument registers, callee-saved registers, and arguments used
	 * by the stack resolver must be preserved.
	 */

	save_arguments

	/*
	 * Save arguments used by the stack resolver.
	 */
	mov	w19, w13

	mov	c0, c10
	mov	c1, c11
	mrs	c2, TRUSTED_STACK
	bl	tramp_hook_impl

	/*
	 * Restore arguments used by the stack resolver.
	 */
	mov	w13, w19

	restore_arguments

#ifdef __ARM_MORELLO_PURECAP_BENCHMARK_ABI
	RETURN
#else
	retr	c30
#endif
END(tramp_hook)

/*
 * The trampoline templates are assembly code sequences used to construct
 * trampolines by tramp_compile. They are code but reside in rodata. Hence a new
 * macro is defined to describe them.
 */
#define TRAMP(sym)							\
	.section .rodata; .globl sym; .type sym,#object; sym:

#define TRAMPEND(sym)							\
	end_##sym:							\
	EEND(sym);							\
	.section .rodata; .globl size_##sym; .align 3;			\
	.type size_##sym,#object; .size size_##sym, 8; size_##sym:	\
	.quad	end_##sym - sym

#define	PATCH_POINT(tramp, name, label)					\
	.section .rodata; .globl patch_##tramp##_##name; .align 2;	\
	.type patch_##tramp##_##name,#object;				\
	.size patch_##tramp##_##name, 4; patch_##tramp##_##name:	\
	.word	label - end_##tramp

#define	TRUSTED_STACK_C		c18

.equ	TRAMP_MODE_INLINE,	0
.equ	TRAMP_MODE_POLY,	1
.equ	TRAMP_MODE_HYBRID,	2

.macro	tramp_load_ids shared, cid_label
	mrs	TRUSTED_STACK_C, TRUSTED_STACK

	/*
	 * Load the caller's compartment ID and the landing address from the
	 * previous trusted frame.
	 */
	ldp	x10, x11, [TRUSTED_STACK_C, #TRUSTED_FRAME_CALLER]
	/*
	 * Extract the caller's compartment ID.
	 */
	ubfx	x12, x10, #32, #16
	/*
	 * Get the callee's compartment ID.
	 */
.if \shared
	ldrh	w13, [c14, #TRAMP_HEADER_CALLEE]
.else
\cid_label:
	movz	w13, #0			/* To be patched at runtime */
.endif
.endm

.macro	tramp_fast_path shared, slow_label
	tramp_load_ids \shared, 1

	/*
	 * Tail-call the target if the caller's and callee's compartment IDs
	 * match. Otherwise, go to the slow path.
	 *
	 * In shared mode, use subs instead of cmp to clear a capability tag.
	 */
.if \shared
	subs	w18, w12, w13
.else
	cmp	w12, w13
.endif
	b.ne	\slow_label
	/*
	 * Load the target capability and overwrite c14 (shared) or c18.
	 */
.if \shared
	ldr	c14, [c14, #TRAMP_HEADER_TARGET]
#ifdef __ARM_MORELLO_PURECAP_BENCHMARK_ABI
	br	x14
#else
	brr	c14
#endif
.else
2:	ldr	c18, #0			/* To be patched at runtime */
#ifdef __ARM_MORELLO_PURECAP_BENCHMARK_ABI
	br	x18
#else
	brr	c18
#endif
.endif
.endm

.macro	tramp_push_body mode
	/*
	 * Get the stack lookup table.
	 */
	mrs	STACK_TABLE_C, STACK_TABLE
	/*
	 * Load the caller's old stack top from the stack lookup table.
	 */
	ldr	c16, [STACK_TABLE_C, w12, uxtw #0]

	stp	c19, c20, [TRUSTED_STACK_C, #(-CAP_WIDTH * TRUSTED_FRAME_SIZE + CAP_WIDTH * 2)]
	/*
	 * Get the caller's current stack top and rederive it from the old
	 * stack top to inductively guarantee that the stack has not been
	 * swapped (e.g. for an executable sentry).
	 */
	get_untrusted_stk	c20
	scvalue	c20, c16, x20
	/*
	 * Store the caller's current stack top in the stack lookup table.
	 */
	str	c20, [STACK_TABLE_C, w12, uxtw #0]
	/*
	 * Get the length of the stack lookup table.
	 */
.if \mode == TRAMP_MODE_INLINE
	gclen	x14, STACK_TABLE_C
	/*
	 * Use subs instead of cmp to clear a capability tag.
	 */
	subs	x19, x14, x13
.else
	gclen	x19, STACK_TABLE_C
	cmp	x19, x13
.endif
	/*
	 * If the stack lookup table index is out-of-bounds, set it to zero.
	 * Load the callee's stack and TCB if the stack lookup table index is
	 * within bounds. Otherwise the resolver will be loaded.
	 */
.if \mode == TRAMP_MODE_HYBRID
	csel	w19, w13, wzr, hi
	add	STACK_TABLE_C, STACK_TABLE_C, x19
.else
	csel	w15, w13, wzr, hi
	add	STACK_TABLE_C, STACK_TABLE_C, x15
.endif
	ldp	c17, c19, [STACK_TABLE_C]
	/*
	 * The tag of the return capability is set iff the condition flag is cs.
	 * Compare the return address to the landing address. The call is a
	 * tail-call iff the condition flag is eq.
	 */
.if \mode == TRAMP_MODE_HYBRID
	chktgd	c15
	ccmp	x15, x11, #0, cs
.else
	chktgd	c30
	ccmp	x30, x11, #0, cs
.endif

	stp	c21, c22, [TRUSTED_STACK_C, #(-CAP_WIDTH * TRUSTED_FRAME_SIZE + CAP_WIDTH * 4)]
	/*
	 * Get the offset to the next trusted frame.
	 */
	mov	x21, #-(CAP_WIDTH * TRUSTED_FRAME_SIZE)
	/*
	 * If the call is a tail-call, do not bump the trusted stack pointer.
	 */
	csel	x22, xzr, x21, eq

	stp	c23, c24, [TRUSTED_STACK_C, #(-CAP_WIDTH * TRUSTED_FRAME_SIZE + CAP_WIDTH * 6)]
	/*
	 * If the call is a tail-call, get the number of return value registers
	 * of the caller.
	 */
	csinv	x23, x10, xzr, eq
	/*
	 * Get the landing address.
	 */
.if \mode == TRAMP_MODE_HYBRID
	add	x24, x30, #4
.else
6:	adr	c24, #0			/* To be patched at runtime */
.endif

	stp	c25, c26, [TRUSTED_STACK_C, #(-CAP_WIDTH * TRUSTED_FRAME_SIZE + CAP_WIDTH * 8)]
	/*
	 * Compute the number of return value registers. If the call is a tail-
	 * call, it is the minimum of that of the caller and the callee.
	 *
	 * Load the target capability.
	 */
.if \mode == TRAMP_MODE_INLINE
7:	ubfm	x25, x23, #48, #0	/* To be patched at runtime */
8:	ldr	c26, #0			/* To be patched at runtime */
.else
	ldr	c26, [c14, #TRAMP_HEADER_TARGET]
	ldrh	w14, [c14, #TRAMP_HEADER_SIG_DECOMPRESSED]
	and	x25, x14, x23, lsr #48
.endif

	/*
	 * Save the caller's current stack top and old stack top.
	 */
	stp	c20, c16, [TRUSTED_STACK_C, #(-CAP_WIDTH * TRUSTED_FRAME_SIZE + TRUSTED_FRAME_SP_OSP)]
	/*
	 * Get the permissions of the loaded value.
	 */
	gcperm	x16, c17

	stp	c27, c28, [TRUSTED_STACK_C, #(-CAP_WIDTH * TRUSTED_FRAME_SIZE + CAP_WIDTH * 10)]
	/*
	 * The resolver is loaded iff the condition flag is ne.
	 */
	ands	x27, x16, #(1 << 15)
	/*
	 * If the resolver is loaded, keep the stack unchanged. Otherwise,
	 * install the callee's stack.
	 */
	csel	c20, c20, c17, ne
	/*
	 * If the resolver is loaded, set the branch target to it. Otherwise,
	 * install the callee.
	 */
	csel	c28, c17, c26, ne

	/*
	 * Save the address of the previous trusted frame and the compartment ID
	 * of the caller.
	 */
	stp	TRUSTED_STACK_C, c12, [TRUSTED_STACK_C, #(-CAP_WIDTH * TRUSTED_FRAME_SIZE + TRUSTED_FRAME_PREV)]

.if \mode == TRAMP_MODE_HYBRID
	stp	c29, c15, [TRUSTED_STACK_C, #(-CAP_WIDTH * TRUSTED_FRAME_SIZE)]
.else
	stp	c29, c30, [TRUSTED_STACK_C, #(-CAP_WIDTH * TRUSTED_FRAME_SIZE)]
.endif
	/*
	 * Bump the trusted stack pointer if the call is not a tail-call. The
	 * callee-related portion of the trsuted stack must be written after
	 * this so that the topmost trusted frame contains the correct
	 * information about the callee regardless of whether the call is a
	 * tail-call.
	 */
	add	TRUSTED_STACK_C, TRUSTED_STACK_C, x22

	/*
	 * Save the landing address.
	 */
	str	x24, [TRUSTED_STACK_C, #TRUSTED_FRAME_LANDING]
	/*
	 * Combine and save the callee's compartment ID and the number of
	 * return value registers.
	 */
.if \mode == TRAMP_MODE_HYBRID
	orr	w15, w13, w25, lsl #16
	str	w15, [TRUSTED_STACK_C, #TRUSTED_FRAME_CALLEE]
.else
	orr	w24, w13, w25, lsl #16
	str	w24, [TRUSTED_STACK_C, #TRUSTED_FRAME_CALLEE]
.endif

	msr	TRUSTED_STACK, TRUSTED_STACK_C

	/*
	 * Install the callee's stack.
	 *
	 * Note: If an interrupt occurs between this instruction and the
	 * previous store instruction, the callee as identified by the topmost
	 * trusted frame would be inconsistent with the untrusted stack.
	 */
	set_untrusted_stk	c20
	/*
	 * Install the TCB.
	 */
	set_tcb	c19
.endm

TRAMP(tramp_push_frame)
	tramp_fast_path 0, 5f
	/*
	 * Entry point of the slow path.
	 */
3:	tramp_load_ids 0, 4
5:	tramp_push_body TRAMP_MODE_INLINE
TRAMPEND(tramp_push_frame)

PATCH_POINT(tramp_push_frame, cid_fast, 1b)
PATCH_POINT(tramp_push_frame, target_fast, 2b)
PATCH_POINT(tramp_push_frame, cid, 4b)
PATCH_POINT(tramp_push_frame, landing, 6b)
PATCH_POINT(tramp_push_frame, n_rets, 7b)
PATCH_POINT(tramp_push_frame, target, 8b)

.section	.rodata
.globl	c18n_tramp_entry_slow_offset
.balign	8
.type	c18n_tramp_entry_slow_offset,%object
c18n_tramp_entry_slow_offset:
	.quad	3b - tramp_push_frame
.size	c18n_tramp_entry_slow_offset, . - c18n_tramp_entry_slow_offset

/*
 * Save the address of the current frame to c29 so that unwinders can locate it.
 * When transitioning to Restricted mode code, its tag must be cleared.
 */
TRAMP(tramp_update_fp)
	mov	c29, TRUSTED_STACK_C
TRAMPEND(tramp_update_fp)

TRAMP(tramp_update_fp_untagged)
	clrtag	c29, TRUSTED_STACK_C
TRAMPEND(tramp_update_fp_untagged)

TRAMP(tramp_count_entry)
1:	ldr	c24, #0		/* To be patched at runtime */
	movz	w25, #1
	stadd	w25, [c24]
TRAMPEND(tramp_count_entry)

PATCH_POINT(tramp_count_entry, counter, 1b)

TRAMP(tramp_call_hook)
1:	ldr	c12, #0		/* To be patched at runtime */

2:	mov	w10, #0		/* To be patched at runtime */
3:	adr	c11, #0		/* To be patched at runtime */
#ifdef __ARM_MORELLO_PURECAP_BENCHMARK_ABI
	blr	x12
#else
	blr	c12
#endif
TRAMPEND(tramp_call_hook)

PATCH_POINT(tramp_call_hook, function, 1b)
PATCH_POINT(tramp_call_hook, event, 2b)
PATCH_POINT(tramp_call_hook, header, 3b)

TRAMP(tramp_clear_mem_args)
	mov	x9, xzr
TRAMPEND(tramp_clear_mem_args)

TRAMP(tramp_clear_ret_args_indirect)
	mov	x8, xzr
TRAMPEND(tramp_clear_ret_args_indirect)

TRAMP(tramp_clear_ret_args)
	mov	x7, xzr
	mov	x6, xzr
	mov	x5, xzr
	mov	x4, xzr
	mov	x3, xzr
	mov	x2, xzr
	mov	x1, xzr
	mov	x0, xzr
TRAMPEND(tramp_clear_ret_args)

TRAMP(tramp_invoke)
	clrtag	TRUSTED_STACK_C, TRUSTED_STACK_C

#ifdef __ARM_MORELLO_PURECAP_BENCHMARK_ABI
	blr	x28
#else
	blrr	c28
#endif
TRAMPEND(tramp_invoke)

TRAMP(tramp_count_return)
	stadd	w25, [c24]
TRAMPEND(tramp_count_return)

TRAMP(tramp_pop_frame)
	mrs	TRUSTED_STACK_C, TRUSTED_STACK

	/*
	 * Load the address of the previous trusted frame, the compartment ID of
	 * the caller, and the number of return value registers.
	 */
	ldp	c17, c10, [TRUSTED_STACK_C, #TRUSTED_FRAME_PREV]

	/*
	 * Load the caller's current stack top and old stack top.
	 */
	ldp	c11, c12, [TRUSTED_STACK_C, #TRUSTED_FRAME_SP_OSP]

	/*
	 * Restore callee-saved registers.
	 */
	ldp	c27, c28, [TRUSTED_STACK_C, #(CAP_WIDTH * 10)]
	ldp	c25, c26, [TRUSTED_STACK_C, #(CAP_WIDTH * 8)]
	ldp	c23, c24, [TRUSTED_STACK_C, #(CAP_WIDTH * 6)]
	ldp	c21, c22, [TRUSTED_STACK_C, #(CAP_WIDTH * 4)]
	ldp	c19, c20, [TRUSTED_STACK_C, #(CAP_WIDTH * 2)]
	ldp	c29, c30, [TRUSTED_STACK_C]

	/*
	 * Install the caller's stack.
	 *
	 * Note: If an interrupt occurs between this instruction and the next,
	 * the callee as identified by the topmost trusted frame would be
	 * inconsistent with the untrusted stack.
	 */
	set_untrusted_stk	c11
	/*
	 * Bump the trusted stack pointer.
	 */
	msr	TRUSTED_STACK, c17

	/*
	 * Get the stack lookup table.
	 */
	mrs	STACK_TABLE_C, STACK_TABLE
	/*
	 * Store the caller's old stack top in the stack lookup table.
	 */
	mov	w13, w10
	add	STACK_TABLE_C, STACK_TABLE_C, x13
	str	c12, [STACK_TABLE_C]

	/*
	 * Install the caller's TCB.
	 */
	ldr	c14, [STACK_TABLE_C, #CAP_WIDTH]
	set_tcb	c14

	/*
	 * Extract the number of return value registers.
	 */
	ubfx	x15, x10, #50, #2
	/*
	 * Clear unused return value registers. The registers to clear are
	 * encoded as follows:
	 * - None:	0b11
	 * - c1 only:	0b01
	 * - c0 and c1:	0b00
	 * Use comparison and csel to avoid branching.
	 *
	 * Use subs instead of cmp to clear a capability tag.
	 */
	subs	w16, w15, #0b01
	csel	c0, czr, c0, lo
	csel	c1, czr, c1, ls

	/*
	 * Clear temporary registers.
	 */
	mov	x2, xzr
	mov	x3, xzr
	mov	x4, xzr
	mov	x5, xzr
	mov	x6, xzr
	mov	x7, xzr
	mov	x8, xzr
	mov	x9, xzr
	mov	x17, xzr
	mov	x18, xzr

#ifdef __ARM_MORELLO_PURECAP_BENCHMARK_ABI
	RETURN
#else
	retr	c30
#endif
TRAMPEND(tramp_pop_frame)

/*
 * Shared trampoline templates (LD_C18N_SHARED_TRAMP).
 */
TRAMP(tramp_poly_push_frame)
	tramp_fast_path 1, 3f
3:	tramp_load_ids 1, 4
	tramp_push_body TRAMP_MODE_POLY
TRAMPEND(tramp_poly_push_frame)

PATCH_POINT(tramp_poly_push_frame, landing, 6b)

.section	.rodata
.globl	c18n_tramp_poly_body_slow_offset
.balign	8
.type	c18n_tramp_poly_body_slow_offset,%object
c18n_tramp_poly_body_slow_offset:
	.quad	3b - tramp_poly_push_frame
.size	c18n_tramp_poly_body_slow_offset, . - c18n_tramp_poly_body_slow_offset

TRAMP(tramp_clear_args_dynamic)
	tst	w14, #(1 << 13)
	csel	c9, c9, czr, eq
	tst	w14, #(1 << 12)
	csel	c8, c8, czr, eq
	tst	w14, #(1 << 11)
	csel	c7, c7, czr, eq
	tst	w14, #(1 << 10)
	csel	c6, c6, czr, eq
	tst	w14, #(1 << 9)
	csel	c5, c5, czr, eq
	tst	w14, #(1 << 8)
	csel	c4, c4, czr, eq
	tst	w14, #(1 << 7)
	csel	c3, c3, czr, eq
	tst	w14, #(1 << 6)
	csel	c2, c2, czr, eq
	tst	w14, #(1 << 5)
	csel	c1, c1, czr, eq
	tst	w14, #(1 << 4)
	csel	c0, c0, czr, eq
TRAMPEND(tramp_clear_args_dynamic)

TRAMP(tramp_poly_stub)
1:	adr	c14, #0			/* To be patched: header */
2:	b	.			/* To be patched: shared fast */
3:	adr	c14, #0			/* To be patched: header */
4:	b	.			/* To be patched: shared slow */
TRAMPEND(tramp_poly_stub)

PATCH_POINT(tramp_poly_stub, header_fast, 1b)
PATCH_POINT(tramp_poly_stub, branch_fast, 2b)
PATCH_POINT(tramp_poly_stub, header_slow, 3b)
PATCH_POINT(tramp_poly_stub, branch_slow, 4b)

.section	.rodata
.globl	c18n_tramp_poly_entry_slow_offset
.balign	8
.type	c18n_tramp_poly_entry_slow_offset,%object
c18n_tramp_poly_entry_slow_offset:
	.quad	3b - tramp_poly_stub
.size	c18n_tramp_poly_entry_slow_offset, . - c18n_tramp_poly_entry_slow_offset

TRAMP(tramp_hybrid_push_slow)
	tramp_load_ids 1, 4
	tramp_push_body TRAMP_MODE_HYBRID
TRAMPEND(tramp_hybrid_push_slow)

TRAMP(tramp_hybrid_ret)
	clrtag	TRUSTED_STACK_C, TRUSTED_STACK_C
#ifdef __ARM_MORELLO_PURECAP_BENCHMARK_ABI
	RETURN
#else
	ret	c30
#endif
TRAMPEND(tramp_hybrid_ret)

TRAMP(tramp_hybrid_stub)
	tramp_fast_path 0, 3f
3:	mov	c15, c30
4:	adr	c14, #0			/* To be patched: header */
5:	bl	.			/* To be patched: shared push */
#ifdef __ARM_MORELLO_PURECAP_BENCHMARK_ABI
	blr	x28
#else
	blrr	c28
#endif
6:	b	.			/* To be patched: shared pop */
TRAMPEND(tramp_hybrid_stub)

PATCH_POINT(tramp_hybrid_stub, cid_fast, 1b)
PATCH_POINT(tramp_hybrid_stub, target_fast, 2b)
PATCH_POINT(tramp_hybrid_stub, header_slow, 4b)
PATCH_POINT(tramp_hybrid_stub, branch_slow, 5b)
PATCH_POINT(tramp_hybrid_stub, branch_pop, 6b)
