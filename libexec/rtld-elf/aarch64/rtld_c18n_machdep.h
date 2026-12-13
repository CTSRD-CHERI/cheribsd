/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2024 Dapeng Gao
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

#ifndef RTLD_C18N_MACHDEP_H
#define RTLD_C18N_MACHDEP_H

#include <sys/cdefs.h>

#define	TRUSTED_FRAME_SIZE		16
#define	TRUSTED_FRAME_SP_OSP		(16 * 12)
#define	TRUSTED_FRAME_PREV		(16 * 14)
#define	TRUSTED_FRAME_CALLER		(16 * 15)
#define	TRUSTED_FRAME_CALLEE		(16 * 15 + 4)
#define	TRUSTED_FRAME_LANDING		(16 * 15 + 8)

#define	TRAMP_HEADER_TARGET		0
#define	TRAMP_HEADER_CALLEE		16

#define	TRAMP_POLY_STUB_SIZE		16

#define	SIG_FRAME_SIZE			1360

#define	INST_ALIGN		4

#ifdef __ARM_MORELLO_PURECAP_BENCHMARK_ABI
#define	TRUSTED_STACK		rddc_el0
#define	UNTRUSTED_STACK		csp
#define	STACK_TABLE		rctpidr_el0
#define	TCB			ctpidr_el0
#else
#define	TRUSTED_STACK		ddc
#define	UNTRUSTED_STACK		rcsp_el0
#define	STACK_TABLE		ctpidr_el0
#define	TCB			rctpidr_el0
#endif
#define	STACK_TABLE_N		17
#define	STACK_TABLE_C		__CONCAT(c, STACK_TABLE_N)
#define	STACK_TABLE_RTLD	48

#ifdef IN_ASM

#ifdef __ARM_MORELLO_PURECAP_BENCHMARK_ABI
.macro	get_untrusted_stk	reg
	mov	\reg, UNTRUSTED_STACK
.endmacro

.macro	set_untrusted_stk	reg
	mov	UNTRUSTED_STACK, \reg
.endmacro

.macro	br_res			num
	br	x\num
.endmacro

.macro	blr_res			num
	blr	x\num
.endmacro

.macro	blr_exe			num
	blr	x\num
.endmacro

.macro	ret_res
	RETURN
.endmacro

.macro	ret_exe
	RETURN
.endmacro
#else
.macro	get_untrusted_stk	reg
	mrs	\reg, UNTRUSTED_STACK
.endmacro

.macro	set_untrusted_stk	reg
	msr	UNTRUSTED_STACK, \reg
.endmacro

.macro	br_res			num
	brr	c\num
.endmacro

.macro	blr_res			num
	blrr	c\num
.endmacro

.macro	blr_exe			num
	blr	c\num
.endmacro

.macro	ret_res
	retr	c30
.endmacro

.macro	ret_exe
	ret	c30
.endmacro
#endif

.macro	get_rtld_stk_tcb	reg1, reg2
	mrs	STACK_TABLE_C, STACK_TABLE
	ldp	\reg1, \reg2, [STACK_TABLE_C, #STACK_TABLE_RTLD]
.endmacro

.macro	get_tcb			reg
	mrs	\reg, TCB
.endmacro

.macro	set_tcb			reg
	msr	TCB, \reg
.endmacro

#else

#define	SIG_DECOMPRESSED_INVALID	(1U << 15)

/*
 * Decompress a function signature into a 16-bit mask readily usable by
 * trampolines:
 * - bits [3:0]:  4-bit return-value-register mask (0b1111 >> ret_args)
 * - bits [13:4]: clear-mask for argument registers c0..c9
 * - bit 15:      set when signature is invalid
 */
static inline uint16_t
func_sig_decompress(struct func_sig sig)
{
	uint16_t n_rets, args;

	if (!sig.valid)
		return (SIG_DECOMPRESSED_INVALID | 0xfU);

	n_rets = 0xfU >> sig.ret_args;
	args = (1U << sig.reg_args) - 1;
	if (sig.ret_args == INDIRECT)
		args |= 1U << 8;
	if (sig.mem_args)
		args |= 1U << 9;
	args = (~args) & 0x3ffU;

	return ((args << 4) | n_rets);
}

static inline void *
get_trusted_tp(void)
{
	void *ptr;

	asm volatile ("mrs	%0, ctpidr_el0" : "=C" (ptr));
	return (ptr);
}

static inline struct stk_table *
get_stk_table(void)
{
	struct stk_table *table;

	asm volatile ("mrs	%0, " __XSTRING(STACK_TABLE) : "=C" (table));
	return (table);
}

static inline void
set_stk_table(const struct stk_table *table)
{
	asm ("msr	" __XSTRING(STACK_TABLE) ", %0" :: "C" (table));
}

static inline struct trusted_frame *
get_trusted_stk(void)
{
	struct trusted_frame *tf;

	asm volatile ("mrs	%0, " __XSTRING(TRUSTED_STACK) : "=C" (tf));
	return (tf);
}

static inline void
set_trusted_stk(const struct trusted_frame *tf)
{
	asm ("msr	" __XSTRING(TRUSTED_STACK) ", %0" :: "C" (tf));
}

#ifndef __ARM_MORELLO_PURECAP_BENCHMARK_ABI
static inline void
set_untrusted_stk(const void *sp)
{
	asm ("msr	" __XSTRING(UNTRUSTED_STACK) ", %0" :: "C" (sp));
}
#endif
#endif
#endif
