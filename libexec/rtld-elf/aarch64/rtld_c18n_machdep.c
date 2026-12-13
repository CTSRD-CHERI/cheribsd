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

#include <sys/cdefs.h>

#include <sys/param.h>
#include <sys/mman.h>

#include <cheri/c18n.h>

#include <stdlib.h>

#include "debug.h"
#include "rtld.h"
#include "rtld_c18n.h"
#include "rtld_libc.h"
#include "rtld_utrace.h"

#define IMPORT(template)				\
	extern const uint32_t tramp_##template[];	\
	extern const size_t size_tramp_##template

#define	COPY_VALUE(val)	({				\
	size_t _old_size = size;			\
	*(typeof(val) *)(buf + size) = val;		\
	size += sizeof(val);				\
	_old_size;					\
})

#define	COPY(template)					\
	do {						\
		memcpy(buf + size, tramp_##template,	\
		    size_tramp_##template);		\
		size += size_tramp_##template;		\
	} while(0)

#define	PATCH_INS(offset)	((uint32_t *)(buf + (offset)))

#define	PATCH_OFF(tramp, name)	({					\
		extern const int32_t patch_tramp_##tramp##_##name;	\
		size + patch_tramp_##tramp##_##name;			\
	})

#define PATCH_MOV(tramp, name, value)					\
	do {								\
		uint32_t _value = (value);				\
		_value = ((_value & 0xffff) << 5);			\
		*PATCH_INS(PATCH_OFF(tramp, name)) |= _value;		\
	} while (0)

#define	PATCH_UBFM(tramp, name, value)					\
	do {								\
		uint32_t _value = (value);				\
		_value = ((_value & 0x3f) << 10);			\
		*PATCH_INS(PATCH_OFF(tramp, name)) |= _value;		\
	} while (0)

#define	PATCH_LDR_IMM(tramp, name, target)				\
	do {								\
		int32_t _offset = PATCH_OFF(tramp, name);		\
		int32_t _value = (target) - _offset;			\
		_value =						\
		    (roundup2(_value, sizeof(void *)) & 0x1ffff0) << 1;	\
		*PATCH_INS(_offset) |= _value;				\
	} while(0)

#define	PATCH_ADR(offset, target)					\
	do {								\
		int32_t _offset = (offset);				\
		int32_t _value = (target) - _offset;			\
		_value =						\
		    ((_value & 0x3) << 29) |				\
		    ((_value & 0x1ffffc) << 3);				\
		*PATCH_INS(_offset) |= _value;				\
	} while (0)

#define	PATCH_BRANCH(tramp, name, target)				\
	do {								\
		uint32_t *_ins = PATCH_INS(PATCH_OFF(tramp, name));	\
		ptrdiff_t _disp = (target) - (ptraddr_t)_ins;		\
		assert((_disp & 3) == 0);				\
		assert(_disp >= -(1 << 27) && _disp < (1 << 27));	\
		*_ins &= 0xfc000000U;					\
		*_ins |= ((uint32_t)_disp >> 2) & 0x03ffffffU;		\
	} while (0)

size_t
tramp_pg_init_shared(struct tramp_pg_shared *shared, char *buf)
{
	IMPORT(poly_push_frame);
	IMPORT(hybrid_push_slow);
	IMPORT(update_fp);
	IMPORT(update_fp_untagged);
	IMPORT(count_entry);
	IMPORT(clear_args_dynamic);
	IMPORT(invoke);
	IMPORT(hybrid_ret);
	IMPORT(count_return);
	IMPORT(pop_frame);
	extern const size_t c18n_tramp_poly_body_slow_offset;

	enum tramp_shared_mode mode = tramp_shared_mode;
	bool count = ld_c18n_switch_count != NULL;
	size_t size = 0, count_off = 0, landing_off;

	*shared = (struct tramp_pg_shared) {};
	if (mode == TRAMP_INLINE)
		return (0);

	if (count)
		count_off = COPY_VALUE(&c18n_stats->rcs_switch);

	if (mode == TRAMP_SHARED_POLY) {
		shared->poly_fast = (ptraddr_t)(buf + size);
		shared->poly_slow = (ptraddr_t)(buf + size +
		    c18n_tramp_poly_body_slow_offset);
		COPY(poly_push_frame);
		landing_off = PATCH_OFF(poly_push_frame, landing);
		if (ld_c18n_unwind != NULL)
			COPY(update_fp);
		else
			COPY(update_fp_untagged);
		if (count) {
			COPY(count_entry);
			PATCH_LDR_IMM(count_entry, counter, count_off);
		}
		COPY(clear_args_dynamic);
		COPY(invoke);
		PATCH_ADR(landing_off, size + 1);
	} else {
		shared->hybrid_slow = (ptraddr_t)(buf + size);
		COPY(hybrid_push_slow);
		if (ld_c18n_unwind != NULL)
			COPY(update_fp);
		else
			COPY(update_fp_untagged);
		if (count) {
			COPY(count_entry);
			PATCH_LDR_IMM(count_entry, counter, count_off);
		}
		COPY(clear_args_dynamic);
		COPY(hybrid_ret);

		shared->hybrid_pop = (ptraddr_t)(buf + size);
	}
	if (count)
		COPY(count_return);
	COPY(pop_frame);

	return (size);
}

void
tramp_patch_shared(struct tramp_header *header,
    const struct tramp_pg_shared *shared)
{
	IMPORT(poly_stub);
	IMPORT(hybrid_stub);

	enum tramp_shared_mode mode = tramp_shared_mode;
	char *buf = (char *)header->entry;
	size_t size;

	if (mode == TRAMP_SHARED_POLY) {
		size = size_tramp_poly_stub;
		PATCH_BRANCH(poly_stub, branch_fast, shared->poly_fast);
		PATCH_BRANCH(poly_stub, branch_slow, shared->poly_slow);
	} else if (mode == TRAMP_SHARED_HYBRID) {
		size = size_tramp_hybrid_stub;
		PATCH_BRANCH(hybrid_stub, branch_slow, shared->hybrid_slow);
		PATCH_BRANCH(hybrid_stub, branch_pop, shared->hybrid_pop);
	}
}

/*
 * Trampolines
 */
size_t
tramp_compile(char **entry, const struct tramp_data *data)
{
	IMPORT(push_frame);
	IMPORT(update_fp);
	IMPORT(update_fp_untagged);
	IMPORT(count_entry);
	IMPORT(call_hook);
	IMPORT(clear_mem_args);
	IMPORT(clear_ret_args_indirect);
	IMPORT(clear_ret_args);
	IMPORT(invoke);
	IMPORT(count_return);
	IMPORT(pop_frame);
	IMPORT(poly_stub);
	IMPORT(hybrid_stub);

	size_t size = 0;
	char *buf = *entry;
	size_t hook_off, count_off;
	size_t header_off, target_off, landing_off, unused_regs;
	compart_id_t callee;
	enum tramp_shared_mode mode = tramp_shared_mode;
	bool count = ld_c18n_switch_count != NULL;
	bool hook = ld_c18n_utrace != NULL ||
	    ld_c18n_overhead != NULL;

	if (mode == TRAMP_INLINE) {
		if (hook)
			hook_off = COPY_VALUE(&tramp_hook);

		if (count)
			count_off = COPY_VALUE(&c18n_stats->rcs_switch);
	}

	callee = compart_id_for_address(data->defobj, (ptraddr_t)data->target);
	*(struct tramp_header *)(buf + size) = (struct tramp_header) {
		.target = data->target,
		.defobj = data->defobj,
		.symnum = data->def == NULL ?
		    0 : data->def - data->defobj->symtab,
		.sig_decompressed = func_sig_decompress(data->sig),
		.callee = cid_to_index(callee)
	};
	header_off = size;
	target_off = size + offsetof(struct tramp_header, target);
	*entry = buf + size;
	size += offsetof(struct tramp_header, entry);

	if (mode == TRAMP_SHARED_POLY) {
		COPY(poly_stub);
		PATCH_ADR(PATCH_OFF(poly_stub, header_fast), header_off);
		PATCH_ADR(PATCH_OFF(poly_stub, header_slow), header_off);
		return (size);
	} else if (mode == TRAMP_SHARED_HYBRID) {
		COPY(hybrid_stub);
		PATCH_MOV(hybrid_stub, cid_fast, cid_to_index(callee).val);
		PATCH_LDR_IMM(hybrid_stub, target_fast, target_off);
		PATCH_ADR(PATCH_OFF(hybrid_stub, header_slow), header_off);
		return (size);
	}

	COPY(push_frame);
	PATCH_MOV(push_frame, cid_fast, cid_to_index(callee).val);
	PATCH_LDR_IMM(push_frame, target_fast, target_off);
	PATCH_MOV(push_frame, cid, cid_to_index(callee).val);
	landing_off = PATCH_OFF(push_frame, landing);
	/*
	 * The trampoline computes the number of return value registers and
	 * stores it in the trusted frame, encoded as follows:
	 * - TWO:	0b1111
	 * - ONE:	0b0111
	 * - NONE:	0b0011
	 * - INDIRECT:	0b0001
	 *
	 * The computation starts with bits [51:48] of a mask, which encodes the
	 * maximum number of return value registers that can be used. This is
	 * usually 0b1111 but can be different if the call is a tail-call.
	 *
	 * We then compute the minumum of this number and the number of return
	 * value registers actually used by the callee. In the trampoline, this
	 * is done by a ubfm instruction that extracts a suffix from bits
	 * [51:48] of the mask.
	 */
	PATCH_UBFM(push_frame, n_rets,
	    51 - (data->sig.valid ? data->sig.ret_args : 0));
	PATCH_LDR_IMM(push_frame, target, target_off);

	if (ld_c18n_unwind != NULL)
		COPY(update_fp);
	else
		COPY(update_fp_untagged);

	if (count) {
		COPY(count_entry);
		PATCH_LDR_IMM(count_entry, counter, count_off);
	}

	if (hook) {
		COPY(call_hook);
		PATCH_LDR_IMM(call_hook, function, hook_off);
		PATCH_MOV(call_hook, event, UTRACE_COMPARTMENT_ENTER);
		PATCH_ADR(PATCH_OFF(call_hook, header), header_off);
	}

	if (data->sig.valid) {
		if (!data->sig.mem_args)
			COPY(clear_mem_args);

		if (data->sig.ret_args != INDIRECT)
			COPY(clear_ret_args_indirect);

		unused_regs = sizeof(*tramp_clear_ret_args) *
		    (8 - data->sig.reg_args);

		memcpy(buf + size, tramp_clear_ret_args, unused_regs);
		size += unused_regs;
	}
	COPY(invoke);
	/*
	 * Add 1 to set the LSB of the landing address so that it matches the
	 * address generated by a branch-and-link instruction in C64 mode.
	 */
	PATCH_ADR(landing_off, size + 1);

	if (count)
		COPY(count_return);

	if (hook) {
		COPY(call_hook);
		PATCH_LDR_IMM(call_hook, function, hook_off);
		PATCH_MOV(call_hook, event, UTRACE_COMPARTMENT_LEAVE);
		PATCH_ADR(PATCH_OFF(call_hook, header), header_off);
	}

	COPY(pop_frame);

	return (size);
}
