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

#ifndef RTLD_C18N_H
#define RTLD_C18N_H

#include <sys/param.h>

#include <machine/c18n.h>

#include <stdint.h>

/*
 * Global symbols
 */
#ifdef CHERI_LIB_C18N_NO_OTYPE
#define	c18n_seal(cap, sealer)			cap
#define	c18n_unseal(cap, sealer)		cap
#define	c18n_seal_subset(cap, sealer)		cheri_sentry_create(cap)
#define	c18n_unseal_subset(cap, sealer, super)	(			\
	cheri_tag_get(cap) ?						\
	cheri_cap_build(super, (uintptr_t)cap) : cap			\
)
#else
#define	c18n_seal(cap, sealer)			cheri_seal(cap, sealer)
#define	c18n_unseal(cap, sealer)		cheri_unseal(cap, sealer)
#define	c18n_seal_subset(cap, sealer)		cheri_seal(cap, sealer)
#define	c18n_unseal_subset(cap, sealer, super)	cheri_unseal(cap, sealer)

extern uintptr_t sealer_pltgot;
#endif
extern const char *ld_c18n_disable_env;
extern const char *ld_c18n_enable_env;
extern const char *ld_c18n_no_fast_path;
extern const char *ld_c18n_shared_tramp;
extern const char *ld_c18n_overhead;
extern const char *ld_c18n_stats;
extern const char *ld_c18n_switch_count;
extern const char *ld_c18n_utrace;
extern const char *ld_c18n_policy;
extern const char *ld_c18n_sig;
extern const char *ld_c18n_unwind;
extern struct rtld_c18n_stats *c18n_stats;

/*
 * Policies
 */
/*
 * RTLD and system libraries are the first two compartments.
 */
#define	RTLD_COMPART_ID		0
#define	SYSLIB_COMPART_ID	1

typedef uint16_t compart_id_t;
#define	C18N_COMPART_ID_FORMAT	"%hu"
/*
 * Define another type for the stack table index to avoid confusion.
 */
typedef struct { uint16_t val; } stk_table_index;

compart_id_t compart_id_allocate(const char *, int);
void c18n_free_obj(Obj_Entry *);
compart_id_t compart_id_for_address(const Obj_Entry *, Elf_Addr);

/*
 * Stack switching
 */
struct stk_table_stk_info {
	size_t size;
	void *begin;
	/*
	 * RTLD-private writable handle for a compartment's TCB and DTV.
	 * Embedding struct tcb as the first member allows passing &ctcb->header
	 * through the existing TLS resolution slow path. The compartment itself
	 * only receives read-only capabilities to tcb and tcb->tcb_dtv.
	 *
	 * Keep this handle at a stable address until thread exit. The stack
	 * table can grow while the TLS resolver is using the embedded header.
	 */
	struct compart_tcb {
		struct tcb header __attribute__((cheri_no_subobject_bounds));
		struct tcb *tcb;
		compart_id_t cid;
	} *ctcb;
};

/*
 * This structure serves four purposes:
 * - libthr partially fills the TCB header during thread creation, so it needs a
 *   pointer to the TCB. To avoiding exposing the rest of the TCB to libthr,
 *   give it a fake TCB and, upon thread start, copy its header to the real TCB.
 * - The sealed pointer to the real TCB piggybacks on the fake TCB to reach the
 *   new thread.
 * - The sealed pointer to the stack lookup table also piggybacks on the fake
 *   TCB because it is unsafe to use RTLD's malloc to create it in the new
 *   thread.
 * - After thread start, this structure holds the canonical TCB.
 */
struct tcb_wrapper {
	struct tcb header __attribute__((cheri_no_subobject_bounds));
	struct tcb *tcb;
	struct stk_table *table;
};

struct stk_table_metadata {
	size_t capacity;
	struct tcb_wrapper *wrap;
	/*
	 * This field and the next array record the base and length of the
	 * trusted stack and each compartment stack. This information is used to
	 * unmap the stacks when the thread exits.
	 */
	struct stk_table_stk_info trusted_stk;
	struct stk_table_stk_info compart_stk[];
};

#define	STK_TABLE_UNALLOCATED	((void *)(uintptr_t)1)

struct stk_table {
	struct stk_table_entry {
		void *stack;
		struct tcb *tcb;
	} resolver;
	/*
	 * This field points to a structure containing metadata about the table.
	 * The metadata is not stored in-line so that the frequently-accessed
	 * items of the table are densely packed to reduce cache pressure.
	 */
	struct stk_table_metadata *meta;
	/*
	 * The i-th entry contains the current stack top and TCB of compartment
	 * i.
	 */
	struct stk_table_entry entries[];
};

#define	cid_to_index_raw(cid)						\
	offsetof(struct stk_table, entries[cid].stack)

#define	cid_to_index(cid)	((stk_table_index) { cid_to_index_raw(cid) })

#define	index_to_cid(index)						\
	(((index).val -							\
	offsetof(struct stk_table, entries) -				\
	offsetof(struct stk_table_entry, stack)) /			\
	sizeof(struct stk_table_entry))

#define	COMPART_ID_MAX		index_to_cid((stk_table_index) { -1 })

struct trusted_frame {
	/*
	 * Architecture-specific callee-saved registers, including fp, sp, and
	 * the return address
	 */
	struct dl_c18n_compart_state state;
	/*
	 * Pointer to the previous trusted frame
	 */
	struct trusted_frame *previous;
	/*
	 * Stack table index of the caller, derived from its compartment ID
	 */
	stk_table_index caller;
	/*
	 * This padding space must be filled with zeros so that an optimised
	 * trampoline can use a wide load to load multiple fields of the trusted
	 * frame and then use a word-sized register to extract the caller field.
	 */
	uint16_t zeros;
	/*
	 * Stack table index of the callee, derived from its compartment ID
	 */
	stk_table_index callee;
	/*
	 * Number of return value registers with architecture-specific encoding
	 */
	uint16_t n_rets;
	/*
	 * This field contains the code address in the trampoline that the
	 * callee should return to. This is used by trampolines to detect cross-
	 * compartment tail-calls.
	 */
	ptraddr_t landing;
};

struct tcb_wrapper *c18n_allocate_tcb(struct tcb *);
struct tcb *c18n_free_tcb(struct tcb_wrapper *);

/*
 * Stack unwinding
 */
int c18n_is_tramp(uintptr_t, const struct trusted_frame *);

/*
 * Trampolines
 */
#define	DT_CHERI_C18N_SIG	0x60000100	/* function signature (c18n) */

/* Must not be reordered */
enum tramp_ret_args {
	TWO,
	ONE,
	NONE,
	INDIRECT
};

struct func_sig {
	unsigned char ret_args : 2; /* enum tramp_ret_args */
	unsigned char mem_args : 1;
	unsigned char reg_args : 4;
	unsigned char valid : 1;
};

#include "rtld_c18n_machdep.h"

struct tramp_data {
	void *target;
	const Obj_Entry *defobj;
	const Elf_Sym *def;
	struct func_sig sig;
};

struct tramp_header {
	/*
	 * The target is atomic because it may be modified, after trampoline
	 * creation, from an untagged value to a tagged value. Atomicity ensures
	 * that the tagged value is visible to the trampoline when it is run.
	 */
	_Atomic(void *) target;
	/*
	 * Place callee, zeros, and sig_decompressed in one 8-byte-aligned word
	 * so shared trampolines can load callee (in w13) and sig_decompressed
	 * (in bits [47:32] of x13) with a single load.
	 */
	stk_table_index callee;
	uint16_t zeros;
	uint16_t sig_decompressed;
	uint16_t stub_off;
	Elf32_Word symnum;
	_Alignas(INST_ALIGN) uint8_t entry[];
};

struct tramp_code {
	size_t pre_len;
	size_t code_len;
};

enum tramp_shared_mode {
	TRAMP_INLINE,
	TRAMP_SHARED_POLY,
	TRAMP_SHARED_HYBRID,
};

struct tramp_pg_shared {
	union {
		struct {
			ptraddr_t poly_fast;
			ptraddr_t poly_slow;
		};
		struct {
			ptraddr_t hybrid_slow;
			ptraddr_t hybrid_pop;
		};
	};
};
/*
 * Assembly function with non-standard ABI.
 */
void tramp_hook(void);

extern enum tramp_shared_mode tramp_shared_mode;
size_t tramp_pg_init_shared(struct tramp_pg_shared *, char *);
struct tramp_code tramp_emit_code(char *, const struct tramp_header *,
    struct func_sig);
void tramp_patch(struct tramp_header *, uint8_t *,
    const struct tramp_pg_shared *);

#define	TRAMP_POLY_BLK_ENTRIES	(CACHE_LINE_SIZE / TRAMP_POLY_STUB_SIZE)

struct tramp_poly_blk {
	struct tramp_header headers[TRAMP_POLY_BLK_ENTRIES];
	uint8_t stubs[TRAMP_POLY_BLK_ENTRIES][TRAMP_POLY_STUB_SIZE];
};

_Static_assert(CACHE_LINE_SIZE % TRAMP_POLY_STUB_SIZE == 0,
    "CACHE_LINE_SIZE must be a multiple of TRAMP_POLY_STUB_SIZE");
_Static_assert(sizeof(struct tramp_header) % TRAMP_POLY_STUB_SIZE == 0,
    "struct tramp_header size must be a multiple of TRAMP_POLY_STUB_SIZE");

void *tramp_intern(const Plt_Entry *, compart_id_t, const struct tramp_data *);
struct tramp_header *tramp_get_header(const void *);
struct func_sig sigtab_get(const Obj_Entry *, unsigned long);

static inline bool
func_sig_legal(struct func_sig sig)
{
	return (!sig.valid || sig.reg_args <= 8);
}

/*
 * APIs
 */
void *c18n_malloc(size_t);
void *c18n_calloc(size_t, size_t);
void *c18n_realloc(void *, size_t);
void c18n_free(void *);
char *c18n_strdup(const char *);
void *c18n_malloc_aligned(size_t, size_t, size_t);

void c18n_init(Obj_Entry *, Elf_Auxinfo *[]);
void c18n_init2(Obj_Entry *);
void c18n_init3(void);
#if defined(TLS_TGOT) && !defined(TLS_TGOT_COMPAT)
void *tls_get_addr_compart(struct tcb *, int, size_t);

extern void *compart_tcb_marker;

static inline bool
is_compart_tcb(const struct tcb *tcb)
{
	return (cheri_is_equal_exact(tcb->tcb_thread, compart_tcb_marker));
}

static inline void *
c18n_make_ro(void *ptr)
{
	return (cheri_perms_clear(ptr, CHERI_PERM_STORE));
}
#endif
#endif
