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

/*
 * Design overview of compartmentalisation (c18n)
 *
 * When RTLD is relocating function symbols (during startup for GOT entries and
 * during program execution for lazily-bound symbols), tramp_intern is called to
 * create a trampoline that wraps the resolved function.
 *
 * Exactly one trampoline is constructed for each resolved function, where
 * uniqueness is guaranteed by a hash-table. When a cross-compartment function
 * call takes place, the trampoline intercepts the control-flow and performs a
 * domain transition from the caller's compartment to the callee's. A domain
 * transition consists of switching the execution stack and clearing non-
 * argument registers so that no capability leaks to the callee that is not
 * passed as an argument.
 *
 * During a domain transition, the trampoline uses a stack lookup table of type
 * 'struct stk_table' to record and retrieve the current stack top of each
 * compartment. In addition, the trampoline pushes a trusted frame of type
 * 'struct trusted_frame' to a trusted stack that records the path of domain
 * transitions. When the callee returns, control-flow is passed again to the
 * trampoline, which reverses the domain transition and pops the topmost trusted
 * frame from the trusted stack.
 *
 * Stack unwinding due to either setjmp/longjmp or C++ exceptions is supported.
 * The relevant parts of libc and libunwind have been modified so that when
 * attempting to save/restore the program state, RTLD hooks are called to update
 * state related to compartmentalisation such as the contents of the trusted
 * stack and the stack lookup table.
 *
 * Compartmentalisation integrates well with the POSIX signal mechanism. When
 * the user registers a signal handler, RTLD (or libthr, if multi-threading is
 * enabled) instead registers _rtld_sighandler on their behalf. When a signal
 * arrives, _rtld_sighandler dispatches the signal to the registered handler to
 * be run in its own compartment.
 */

#include <sys/param.h>
#include <sys/ktrace.h>
#include <sys/mman.h>
#include <sys/signalvar.h>
#include <sys/stat.h>

#include <machine/sigframe.h>

#include <cheri/c18n.h>
#include <cheri/sealcap.h>

#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdlib.h>

#include "debug.h"
#include "rtld.h"
#include "rtld_c18n.h"
#include "rtld_libc.h"
#include "rtld_utrace.h"

_Static_assert(
    TRUSTED_FRAME_SIZE * sizeof(uintptr_t) == sizeof(struct trusted_frame),
    "Unexpected struct trusted_frame size");
_Static_assert(
    TRUSTED_FRAME_SP_OSP == offsetof(struct trusted_frame, state.sp),
    "Unexpected struct trusted_frame member offset");
_Static_assert(
    TRUSTED_FRAME_PREV == offsetof(struct trusted_frame, previous),
    "Unexpected struct trusted_frame member offset");
_Static_assert(
    TRUSTED_FRAME_CALLER == offsetof(struct trusted_frame, caller),
    "Unexpected struct trusted_frame member offset");
_Static_assert(
    TRUSTED_FRAME_CALLEE == offsetof(struct trusted_frame, callee),
    "Unexpected struct trusted_frame member offset");
_Static_assert(
    TRUSTED_FRAME_LANDING == offsetof(struct trusted_frame, landing),
    "Unexpected struct trusted_frame member offset");

_Static_assert(
    STACK_TABLE_RTLD == cid_to_index_raw(RTLD_COMPART_ID),
    "Unexpected struct stk_table member offset");

_Static_assert(sizeof(struct func_sig) == 1,
    "Unexpected func_sig size");

_Static_assert(
    SIG_FRAME_SIZE == sizeof(struct sigframe),
    "Unexpected struct sigframe size");

_Static_assert(
    TRAMP_HEADER_TARGET == offsetof(struct tramp_header, target),
    "Unexpected tramp_header target offset");
_Static_assert(
    TRAMP_HEADER_CALLEE == offsetof(struct tramp_header, callee),
    "Unexpected tramp_header callee offset");
_Static_assert(
    TRAMP_HEADER_CALLEE % sizeof(uint64_t) == 0,
    "tramp_header callee must be 8-byte aligned");
_Static_assert(
    offsetof(struct tramp_header, zeros) == TRAMP_HEADER_CALLEE + 2,
    "Unexpected tramp_header zeros offset");
_Static_assert(
    offsetof(struct tramp_header, sig_decompressed) == TRAMP_HEADER_CALLEE + 4,
    "Unexpected tramp_header sig_decompressed offset");

/*
 * Sealers for RTLD privileged information
 */
#ifndef CHERI_LIB_C18N_NO_OTYPE
static uintptr_t sealer_tcb;
static uintptr_t sealer_trusted_stk;

uintptr_t sealer_pltgot;
#endif

/*
 * Enable/disable compartmentalisation
 */
const char *ld_c18n_disable_env;
const char *ld_c18n_enable_env;
bool ld_c18n_enable;

/*
 * Performance and tracing analysis
 */

/* Simulate overhead during compartment transitions */
const char *ld_c18n_overhead;

/* Do not use the fast paths in trampolines for self-transitions */
const char *ld_c18n_no_fast_path;

/* Export compartmentalisation statistics to a file */
const char *ld_c18n_stats;

/* Export count of compartment switches to statistics */
const char *ld_c18n_switch_count;

/* Use utrace() to log compartmentalisation-related events */
const char *ld_c18n_utrace;

/*
 * Experimental features
 */

/* Path of the compartmentalisation policy */
const char *ld_c18n_policy;

/* Read the .c18n.signature ELF section */
const char *ld_c18n_sig;

/* Expose tagged frame pointers to trusted frames */
const char *ld_c18n_unwind;

/* Share trampoline push/pop code per trampoline page */
const char *ld_c18n_shared_tramp;
enum tramp_shared_mode tramp_shared_mode;

/*
 * Compartmentalisation information exported to the kernel
 */
static struct cheri_c18n_info *c18n_info;
struct rtld_c18n_stats *c18n_stats;

/*
 * Token marking a compartment TCB.
 */
void *compart_tcb_marker = &compart_tcb_marker;

/* Offset of a trampoline's slow path entry point relative to the fast path */
extern const size_t c18n_tramp_entry_slow_offset;
extern const size_t c18n_tramp_poly_entry_slow_offset;

#define	INC_NUM_COMPART		(c18n_stats->rcs_compart++, comparts.size++)
#define	INC_NUM_BYTES(n)						\
	atomic_fetch_add_explicit(&c18n_stats->rcs_bytes_total, (n),	\
	    memory_order_relaxed)

void *
c18n_malloc(size_t n)
{
	void *buf = xmalloc(n);

	INC_NUM_BYTES(cheri_length_get(buf));
	return (buf);
}

void *
c18n_calloc(size_t number, size_t size)
{
	void *buf = xcalloc(number, size);

	INC_NUM_BYTES(cheri_length_get(buf));
	return (buf);
}

void *
c18n_realloc(void *buf, size_t new)
{
	size_t old = buf == NULL ? 0 : cheri_length_get(buf);

	buf = realloc(buf, new);
	if (buf == NULL)
		rtld_fatal("realloc failed");
	new = cheri_length_get(buf);
	INC_NUM_BYTES(new - old);
	return (buf);
}

void
c18n_free(void *buf)
{
	size_t old = buf == NULL ? 0 : cheri_length_get(buf);

	free(buf);
	INC_NUM_BYTES(-old);
}

char *
c18n_strdup(const char *s)
{
	char *buf = xstrdup(s);

	INC_NUM_BYTES(cheri_length_get(buf));
	return (buf);
}

void *
c18n_malloc_aligned(size_t size, size_t align, size_t offset)
{
	void *buf = xmalloc_aligned(size, align, offset);

	INC_NUM_BYTES(cheri_length_get(buf));
	return (buf);
}

static void *
c18n_mmap(void *addr, size_t len, int prot, int flags, int fd, off_t offset)
{
	void *ret;

	ret = mmap(addr, len, prot, flags, fd, offset);
	if (ret == MAP_FAILED) {
		rtld_fdprintf(STDERR_FILENO,
		    "c18n: mmap(%#p, %zu, %#x, %#x, %d, %ld) = %s\n",
		    addr, len, prot, flags, fd, offset, rtld_strerror(errno));
		abort();
	}

	return (ret);
}

static int
c18n_munmap(void *addr, size_t len)
{
	int ret;

	ret = munmap(addr, len);
	if (ret != 0) {
		rtld_fdprintf(STDERR_FILENO, "c18n: munmap(%#p, %zu) = %s\n",
		    addr, len, rtld_strerror(errno));
		abort();
	}

	return (ret);
}

/*
 * Policies
 */
typedef size_t string_handle;

struct string_base {
	char *buf;
	string_handle size;
	string_handle capacity;
};

#define	C18N_STRING_BASE_INIT	32

static void
string_base_expand(struct string_base *sb, size_t capacity)
{
	sb->buf = c18n_realloc(sb->buf, capacity);
	sb->capacity = capacity;
}

static void
string_base_push(struct string_base *sb, const char *str)
{
	string_handle cap;
	size_t len;

	len = strlen(str) + 1;
	if (sb->size + len > sb->capacity) {
		cap = MAX(C18N_STRING_BASE_INIT, sb->capacity * 2);
		while (sb->size + len > cap)
			cap *= 2;

		string_base_expand(sb, cap);
	}
	memcpy(sb->buf + sb->size, str, len);
	sb->size += len;
}

static bool
string_base_search(const struct string_base *sb, const char *str)
{
	const char *cp, *end;

	cp = sb->buf;
	end = cp + sb->size;
	while (cp < end) {
		if (strcmp(cp, str) == 0)
			return (true);
		cp = strchr(cp, '\0') + 1;
	}

	return (false);
}

struct compart {
	/*
	 * Compartment information exposed to the kernel.
	 */
	struct rtld_c18n_compart info;
	/*
	 * Name of the compartment.
	 */
	const char *name;
	/*
	 * Names of libraries that belong to the compartment
	 */
	struct string_base libs;
	/*
	 * Symbols trusted by the library.
	 */
	struct string_base trusts;
};

extern int _compart_size;
int _compart_size = sizeof(struct compart);

extern struct r_debug r_debug;

void
r_debug_comparts_state(struct r_debug *, struct compart *);
void
r_debug_comparts_state(struct r_debug *rd __unused, struct compart *m __unused)
{
	/*
	 * See r_debug_state().
	 */
	__compiler_membar();
}

#define GDB_COMPARTS_STATE(s,m)				\
	r_debug.r_comparts_state = s; r_debug_comparts_state(&r_debug, m);

/*
 * A pseudo-compartment that encompasses all compartments.
 */
static struct compart uni_compart;

static struct {
	struct compart *data;
	compart_id_t size;
	compart_id_t capacity;
} comparts;

static void
expand_comparts_data(compart_id_t capacity)
{
	struct compart *data;

	atomic_fetch_add_explicit(&c18n_info->comparts_gen, 1,
	    memory_order_acq_rel);

	data = c18n_realloc(comparts.data, sizeof(*data) * capacity);
	comparts.data = c18n_info->comparts = r_debug.r_comparts = data;
	comparts.capacity = capacity;

	atomic_fetch_add_explicit(&c18n_info->comparts_gen, 1,
	    memory_order_acq_rel);
}

static struct compart *
add_comparts_data(const char *name)
{
	compart_id_t i;
	struct compart *com;
	char *c_name;

	rtld_require(comparts.size <= COMPART_ID_MAX,
	    "c18n: Compartment ID overflow for %s", name);

	c_name = c18n_strdup(name);

	if (comparts.size == comparts.capacity)
		expand_comparts_data(comparts.capacity * 2);

	atomic_fetch_add_explicit(&c18n_info->comparts_gen, 1,
	    memory_order_acq_rel);
	GDB_COMPARTS_STATE(RCT_ADD, NULL);

	i = INC_NUM_COMPART;
	com = &comparts.data[i];
	*com = (struct compart) {
		.info = (struct rtld_c18n_compart) {
			.rcc_name = c_name,
			.rcc_id = i
		},
		.name = c_name
	};
	c18n_info->comparts_size = r_debug.r_comparts_size = comparts.size;

	atomic_fetch_add_explicit(&c18n_info->comparts_gen, 1,
	    memory_order_acq_rel);
	GDB_COMPARTS_STATE(RCT_CONSISTENT, com);

	return (com);
}

compart_id_t
compart_id_allocate(const char *lib, int flags)
{
	compart_id_t i;
	struct compart *com;

	/*
	 * Start searching from the first compartment
	 */
	for (i = RTLD_COMPART_ID; i < comparts.size; ++i) {
		com = &comparts.data[i];
		if (string_base_search(&com->libs, lib))
			goto out;
	}

	com = add_comparts_data(lib);
	string_base_push(&com->libs, lib);

out:
	com->info.rcc_dlopened_explicitly |= (flags & RTLD_LO_DLOPEN_TOP) != 0;
	com->info.rcc_dlopened |= (flags & RTLD_LO_DLOPEN) != 0;
	return (i);
}

static compart_id_t
compart_name_to_id(const char *name)
{
	compart_id_t i;

	/*
	 * Start searching from the first compartment
	 */
	for (i = RTLD_COMPART_ID; i < comparts.size; ++i)
		if (strcmp(comparts.data[i].name, name) == 0)
			return (i);

	rtld_fatal("c18n: Cannot find compartment ID for %s", name);
}

struct rule_action {
	compart_id_t caller;
	SLIST_ENTRY(rule_action) link;
};

struct rule {
	compart_id_t callee;
	struct string_base symbols;
	SLIST_HEAD(, rule_action) action;
	SLIST_ENTRY(rule) link;
};

static SLIST_HEAD(, rule) rules = SLIST_HEAD_INITIALIZER(rules);

struct cursor {
	const char *buf;
	const size_t size;
	size_t pos;
};

static bool
eat(struct cursor *cur, const char *token)
{
	size_t pos = cur->pos;

	while (*token != '\0')
		if (pos >= cur->size || cur->buf[pos++] != *token++)
			return (false);

	cur->pos = pos;

	return (true);
}

static bool
eat_token(struct cursor *cur, char delim, char *buf, size_t size)
{
	char c;
	size_t pos = cur->pos;

	while (size > 0 && pos < cur->size) {
		c = cur->buf[pos++];
		if (c == delim) {
			*buf = '\0';
			cur->pos = pos;
			return (true);
		}
		*buf++ = c;
		--size;
	}

	return (false);
}

static void
policy_error(const struct cursor *cur)
{
	size_t li = 1;
	size_t ch = 1;
	size_t pos = 0;

	while (pos < cur->pos) {
		if (cur->buf[pos++] == '\n') {
			++li;
			ch = 1;
		} else
			++ch;
	}

	rtld_fatal("c18n: Policy error at line %lu, character %lu", li, ch);
}

#define	C18N_POLICY_TOKEN_MAX	128

static void
parse_policy(const char *pol, size_t size)
{
	compart_id_t id;
	struct cursor cur = {
		.buf = pol,
		.size = size
	};
	struct rule_action *act;
	struct rule *rule;
	struct compart *com;
	struct string_base *symbols;
	char buf[C18N_POLICY_TOKEN_MAX];

	if (!eat(&cur, "Version 1\n"))
		policy_error(&cur);

	while (cur.pos < cur.size) {
		while (eat(&cur, "\n"))
			;

		if (eat(&cur, "compartment ")) {
			if (eat_token(&cur, '\n', buf, sizeof(buf)))
				com = add_comparts_data(buf);
			else
				policy_error(&cur);

			while (eat(&cur, "\t"))
				if (eat_token(&cur, '\n', buf, sizeof(buf)))
					string_base_push(&com->libs, buf);
				else
					policy_error(&cur);

		} else if (eat(&cur, "caller ")) {
			if (eat(&cur, "*\n"))
				com = &uni_compart;
			else if (eat_token(&cur, '\n', buf, sizeof(buf))) {
				id = compart_name_to_id(buf);
				com = &comparts.data[id];
			} else
				policy_error(&cur);

			if (eat(&cur, "trust\n"))
				symbols = &com->trusts;
			else
				policy_error(&cur);

			while (eat(&cur, "\t"))
				if (eat_token(&cur, '\n', buf, sizeof(buf)))
					string_base_push(symbols, buf);
				else
					policy_error(&cur);

		} else if (eat(&cur, "callee ")) {
			if (eat_token(&cur, '\n', buf, sizeof(buf))) {
				id = compart_name_to_id(buf);
				rule = c18n_malloc(sizeof(*rule));
				*rule = (struct rule) {
					.callee = id,
					.action = SLIST_HEAD_INITIALIZER()
				};
			} else
				policy_error(&cur);

			while (eat(&cur, "export to "))
				if (eat_token(&cur, '\n', buf, sizeof(buf))) {
					id = compart_name_to_id(buf);
					act = c18n_malloc(sizeof(*act));
					*act = (struct rule_action) {
						.caller = id,
					};
					SLIST_INSERT_HEAD(&rule->action, act,
					    link);
				} else
					policy_error(&cur);

			while (eat(&cur, "\t"))
				if (eat_token(&cur, '\n', buf, sizeof(buf)))
					string_base_push(&rule->symbols, buf);
				else
					policy_error(&cur);

			SLIST_INSERT_HEAD(&rules, rule, link);
		} else
			policy_error(&cur);
	}
}

static bool
evaluate_rules(compart_id_t caller, compart_id_t callee, const char *sym)
{
	struct rule *cur;
	struct rule_action *act;

	SLIST_FOREACH(cur, &rules, link) {
		if (cur->callee != callee ||
		    !string_base_search(&cur->symbols, sym))
			continue;
		SLIST_FOREACH(act, &cur->action, link) {
			if (act->caller == caller)
				return (true);
		}
		return (false);
	}

	return (true);
}

static bool
tramp_should_include(const Plt_Entry *plt, compart_id_t caller,
    const struct tramp_data *data)
{
	compart_id_t callee;
	const char *sym;

	if (data->def == NULL)
		return (true);

	if (data->def == &sym_zero)
		return (false);

	sym = strtab_value(data->defobj, data->def->st_name);

	if (string_base_search(&uni_compart.trusts, sym))
		return (false);

	callee = compart_id_for_address(data->defobj, (ptraddr_t)data->target);

	/*
	 * Jump slots within the same compartment do not require a
	 * trampoline.
	 */
	if (plt != NULL && caller == callee)
		return (false);

	if (string_base_search(&comparts.data[caller].trusts, sym))
		return (false);

	if (evaluate_rules(caller, callee, sym))
		return (true);

	rtld_fatal("c18n: Policy violation: %s is not allowed to access symbol "
	    "%s defined by %s",
	    comparts.data[caller].name, sym,
	    comparts.data[callee].name);
}

/*
 * Stack switching
 */
/*
 * Assembly function with non-standard ABI.
 */
void create_untrusted_stk(void);

/*
 * The initial thread has no TCB wrapper and libthr skips it during garbage
 * collection. If it exits while other threads are running, leave its stack
 * table here for the next c18n_free_tcb() to free under the bind lock.
 */
static _Atomic(struct stk_table *) dead_init_stk_table;

static struct stk_table *
expand_stk_table(struct stk_table *old, size_t capacity)
{
	struct stk_table *table;
	size_t old_capacity = 0;

	table = c18n_malloc(sizeof(*table) +
	    sizeof(*table->entries) * capacity);

	/*
	 * Trampolines check the capability bounds, which may round up.
	 * Initialize every complete slot they can address.
	 */
	capacity = cheri_length_get(table) - cheri_offset_get(table);
	capacity -= offsetof(typeof(*table), entries);
	capacity /= sizeof(*table->entries);

	table->resolver = (struct stk_table_entry) {
		.stack = create_untrusted_stk,
		.tcb = STK_TABLE_UNALLOCATED,
	};
	table->meta = c18n_malloc(sizeof(*table->meta) +
	    sizeof(*table->meta->compart_stk) * capacity);

	if (old != NULL) {
		old_capacity = old->meta->capacity;
		rtld_require(old_capacity <= capacity,
		    "c18n: Unexpected stack table capacity");
		memcpy(table->meta, old->meta, sizeof(*old->meta) +
		    sizeof(*old->meta->compart_stk) * old_capacity);
		memcpy(table->entries, old->entries,
		    sizeof(*old->entries) * old_capacity);
	} else {
		table->meta->wrap = NULL;
		table->meta->trusted_stk = (struct stk_table_stk_info) {};
	}
	table->meta->capacity = capacity;

	for (size_t i = old_capacity; i < capacity; ++i) {
		table->meta->compart_stk[i] = (struct stk_table_stk_info) {};
		table->entries[i] = (struct stk_table_entry) {
			.stack = create_untrusted_stk,
			.tcb = STK_TABLE_UNALLOCATED,
		};
	}

	/*
	 * Publish the new table before freeing the old one.
	 */
	if (old != NULL) {
		set_stk_table(table);
		c18n_free(old->meta);
		c18n_free(old);
	}

	return (table);
}

struct tcb_wrapper *
c18n_allocate_tcb(struct tcb *tcb)
{
	struct stk_table *table;
	struct tcb_wrapper *wrap;

	table = expand_stk_table(NULL, comparts.size);

	wrap = table->meta->wrap = c18n_malloc(sizeof(*wrap));
	*wrap = (struct tcb_wrapper) {
		.header = *tcb,
		.tcb = c18n_seal(tcb, sealer_tcb),
		.table = c18n_seal(table, sealer_tcb)
	};

	return (wrap);
}

static void
free_stk_table(struct stk_table *table)
{
#if defined(TLS_TGOT) && !defined(TLS_TGOT_COMPAT)
	/*
	 * Skip freeing system libraries' TCB because it is the canonical TCB
	 * whose lifetime is managed by libthr.
	 */
	for (size_t i = SYSLIB_COMPART_ID + 1; i < table->meta->capacity; ++i)
		free_compart_tls(table->meta->compart_stk[i].ctcb);
#endif

	c18n_free(table->meta);
	c18n_free(table);
}

struct tcb *
c18n_free_tcb(struct tcb_wrapper *wrap)
{
	struct stk_table *table;
	struct tcb *tcb;

	table = atomic_exchange_explicit(&dead_init_stk_table, NULL,
	    memory_order_acquire);
	if (table != NULL)
		free_stk_table(table);

	/*
	 * libthr garbage-collects the wrapper after the thread exits. If thread
	 * creation itself failed, the wrapper still holds the original unused
	 * table.
	 */
	table = c18n_unseal(wrap->table, sealer_tcb);
	free_stk_table(table);

	tcb = c18n_unseal(wrap->tcb, sealer_tcb);
	c18n_free(wrap);

	return (tcb);
}

static void *
create_stk(size_t size, const char *name)
{
	char *stk;

	stk = c18n_mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_STACK, -1, 0);
	(void)msetname(stk, size, name);
	return (stk + size);
}

#define	C18N_TRUSTED_STACK_SIZE		(128 * 1024)

/*
 * When entering the RTLD without a trampoline (e.g., during stack resolution),
 * a dummy trusted frame indicating that the current compartment is RTLD must be
 * pushed.
 */
static struct trusted_frame *
push_dummy_rtld_trusted_frame(struct trusted_frame *tf)
{
	*--tf = (struct trusted_frame) {
		.callee = cid_to_index(RTLD_COMPART_ID)
	};
	set_trusted_stk(tf);
	return (tf);
}

static struct trusted_frame *
pop_dummy_rtld_trusted_frame(struct trusted_frame *tf)
{
	assert(get_trusted_stk() == tf);
	set_trusted_stk(++tf);
	return (tf);
}

static void
init_stk_table(struct stk_table *table, struct tcb *tcb)
{
	char *sp;
	size_t size;
	struct trusted_frame *tf;

	/*
	 * Create a trusted stack.
	 */
	size = C18N_TRUSTED_STACK_SIZE;
	tf = create_stk(size, "rtld:c18n:trusted_stack");

	/*
	 * Record the trusted stack in the stack lookup table.
	 */
	table->meta->trusted_stk = (struct stk_table_stk_info) {
		.size = size,
		.begin = (char *)tf - size
	};

	/*
	 * Record RTLD's stack in the stack lookup table.
	 */
#ifdef __ARM_MORELLO_PURECAP_BENCHMARK_ABI
	sp = cheri_offset_set(cheri_stack_get(), 0);
#else
	/*
	 * RTLD's actual stack is the Executive stack which does not need to be
	 * stored in the stack lookup table. Instead, fill the table entry with
	 * a minimal dummy stack.
	 *
	 * Note that NULL cannot be used here because a compartment can then
	 * pretend to be RTLD when a signal is delivered. Nor can a zero-length
	 * stack be used because the signal handler uses the recorded size of
	 * the stack to determine whether it has been allocated.
	 */
	static _Alignas(16) char dummy_stk[16];
	sp = dummy_stk;
	set_untrusted_stk(sp);
#endif
	size = cheri_length_get(sp);
	assert(size > 0);
	table->meta->compart_stk[RTLD_COMPART_ID] = (struct stk_table_stk_info)
	{
		.size = size,
		.begin = sp
	};
	table->entries[RTLD_COMPART_ID] = (struct stk_table_entry) {
		.stack = sp + size,
		.tcb = tcb
	};

	/*
	 * Push a dummy trusted frame indicating that the 'root' compartment is
	 * RTLD.
	 */
	tf = push_dummy_rtld_trusted_frame(tf);

	/*
	 * Install the stack lookup table.
	 */
	set_stk_table(table);
}

#define	C18N_STACK_SIZE		(4 * 1024 * 1024)

static struct stk_table_entry
get_or_create_untrusted_stk(compart_id_t cid, struct stk_table **tablep)
{
	char *stk;
	char name[128];
	size_t size;
	struct tcb *tcb;
	struct stk_table_entry ret;
	RtldLockState lockstate;
	struct stk_table *table = *tablep;

	if (table->meta->capacity <= cid) {
		/*
		 * If the compartment ID exceeds the capacity of the stack
		 * lookup table, then new libraries must have been loaded.
		 *
		 * Acquire a lock first to ensure that the compartment size does
		 * not change and then expand the stack lookup table.
		 */
		wlock_acquire(rtld_bind_lock, &lockstate);
		*tablep = table = expand_stk_table(table, comparts.size);
		lock_release(rtld_bind_lock, &lockstate);
	} else if (table->meta->compart_stk[cid].size > 0)
		return (table->entries[cid]);

	size = C18N_STACK_SIZE;
	rtld_snprintf(name, sizeof(name), "rtld:c18n:stack:%s",
	    comparts.data[cid].name);
	stk = create_stk(size, name);

	table->meta->compart_stk[cid] = (struct stk_table_stk_info) {
		.size = size,
		.begin = stk - size,
	};

	tcb = table->entries[RTLD_COMPART_ID].tcb;
#if defined(TLS_TGOT) && !defined(TLS_TGOT_COMPAT)
	/*
	 * System libraries directly use the canonical TCB to avoid taking a
	 * lock, which causes infinite recursion when calling into libthr.
	 */
	if (cid > SYSLIB_COMPART_ID) {
		wlock_acquire(rtld_bind_lock, &lockstate);
		tcb = allocate_compart_tls(cid,
		    &table->meta->compart_stk[cid].ctcb,
		    TLS_TCB_SIZE, TLS_TCB_ALIGN, &lockstate);
		lock_release(rtld_bind_lock, &lockstate);
	}
#endif

	ret = table->entries[cid] = (struct stk_table_entry) {
		.stack = cheri_perms_clear(stk, CHERI_PERM_SW_VMEM),
		.tcb = tcb
	};

	atomic_fetch_add_explicit(&c18n_stats->rcs_ustack, 1,
	    memory_order_relaxed);

	return (ret);
}

struct stk_table_entry resolve_untrusted_stk_impl(stk_table_index);

struct stk_table_entry
resolve_untrusted_stk_impl(stk_table_index index)
{
	struct stk_table_entry ret;
	sigset_t nset, oset;
	struct stk_table *table;
	struct trusted_frame *tf;

	/*
	 * Push a dummy trusted frame indicating that the current compartment is
	 * RTLD.
	 */
	tf = push_dummy_rtld_trusted_frame(get_trusted_stk());

	/*
	 * Make the function re-entrant by blocking all signals and re-check
	 * whether the stack needs to be allocated.
	 */
	SIGFILLSET(nset);
	sigprocmask(SIG_SETMASK, &nset, &oset);

	table = get_stk_table();
	ret = get_or_create_untrusted_stk(index_to_cid(index), &table);

	sigprocmask(SIG_SETMASK, &oset, NULL);

	tf = pop_dummy_rtld_trusted_frame(tf);

	return (ret);
}

/*
 * Stack unwinding
 *
 * APIs exposed to stack unwinders (e.g., libc setjmp/longjmp and libunwind)
 */
int
c18n_is_tramp(uintptr_t pc, const struct trusted_frame *tf)
{
	if (!cheri_tag_get(pc))
		return (0);
	return (pc == tf->landing);
}

void *
dl_c18n_get_trusted_stack(uintptr_t pc)
{
	/*
	 * Return a sealed capability to the caller's trusted frame (which is
	 * the previous trusted frame unless we were not called via a
	 * trampoline). But if the caller is entered via a trampoline and a
	 * return capability to said trampoline is passed as the argument,
	 * return a sealed capability to the trusted frame of the caller's own
	 * caller.
	 */

	struct trusted_frame *tf;

	if (!C18N_ENABLED)
		return (NULL);

	tf = get_trusted_stk();
	if (c18n_is_tramp((uintptr_t)__builtin_return_address(0), tf))
		tf = tf->previous;

	if (c18n_is_tramp(pc, tf))
		tf = tf->previous;

	return (c18n_seal_subset(tf, sealer_trusted_stk));
}

void
dl_c18n_unwind_trusted_stack(void *rcsp, void *target)
{
	/*
	 * Traverse the trusted stack and unwind the untrusted stack of each
	 * compartment until reaching the target compartment. Then return to the
	 * target compartment while installing the untrusted stack passed by the
	 * argument.
	 */

	void **ospp;
	compart_id_t cid;
	stk_table_index index;
	struct stk_table *table;
	struct trusted_frame *cur, *tf;
	sigset_t nset, oset;

	if (!C18N_ENABLED)
		return;

	/*
	 * Make the function re-entrant by blocking all signals.
	 */
	SIGFILLSET(nset);
	sigprocmask(SIG_SETMASK, &nset, &oset);

	tf = get_trusted_stk();
	target = c18n_unseal_subset(target, sealer_trusted_stk, tf);

	/*
	 * If the trusted frame is not a subset of the target, abort.
	 */
	if (!cheri_is_subset(target, tf)) {
		rtld_fdprintf(STDERR_FILENO,
		    "c18n: Illegal unwind from %#p to %#p\n", tf, target);
		abort();
	}

	/*
	 * Unwind each frame before the target frame.
	 */
	cur = tf;
	table = get_stk_table();
	while ((ptraddr_t)cur < (ptraddr_t)target) {
		index = cur->caller;
		cid = index_to_cid(index);
		ospp = &table->entries[cid].stack;

		if ((ptraddr_t)*ospp > (ptraddr_t)cur->state.osp) {
			rtld_fdprintf(STDERR_FILENO,
			    "c18n: Cannot unwind %s from %#p to %#p\n",
			    comparts.data[cid].name, *ospp, cur->state.osp);
			abort();
		}

		*ospp = cur->state.osp;
		cur = cur->previous;
	}

	if ((ptraddr_t)cur != (ptraddr_t)target) {
		rtld_fdprintf(STDERR_FILENO,
		    "c18n: Illegal unwind from %#p to %#p\n", cur, target);
		abort();
	}

	/*
	 * If we were called via a trampoline, link the topmost trusted frame
	 * to the target frame and modify it to restore the untrusted stack
	 * when it is popped.
	 *
	 * If we were not called via a trampoline, directly set the trusted
	 * stack to the target frame and let the caller restore the untrusted
	 * stack.
	 */
	if (c18n_is_tramp((uintptr_t)__builtin_return_address(0), tf)) {
		/*
		 * Since we were called via a trampoline, the topmost trusted
		 * frame should be at least one frame away from the target
		 * frame, which ensures that ospp is initialised.
		 */
		if ((ptraddr_t)tf == (ptraddr_t)cur ||
		    (ptraddr_t)rcsp > (ptraddr_t)*ospp) {
			rtld_fdprintf(STDERR_FILENO,
			    "c18n: Cannot complete unwind %s from %#p to %#p, ",
			    "tf: %#p -> %#p\n",
			    comparts.data[cid].name, rcsp, *ospp, tf, target);
			abort();
		}

		tf->state.sp = rcsp;
		tf->state.osp = *ospp;
		tf->previous = cur;
		tf->caller = index;
	} else
		set_trusted_stk(cur);

	sigprocmask(SIG_SETMASK, &oset, NULL);
}

int
dl_c18n_is_trampoline(uintptr_t pc, void *tfs)
{
	struct trusted_frame *tf;

	if (!C18N_ENABLED)
		return (0);


	tf = c18n_unseal_subset(tfs, sealer_trusted_stk, get_trusted_stk());
	if (!cheri_tag_get(tf))
		return (0);

	return (c18n_is_tramp(pc, tf));
}

void *
dl_c18n_pop_trusted_stack(struct dl_c18n_compart_state *state, void *tfs)
{
	struct trusted_frame *tf;

	if (!C18N_ENABLED)
		return (NULL);

	tf = c18n_unseal_subset(tfs, sealer_trusted_stk, get_trusted_stk());
	*state = tf->state;
	return (c18n_seal_subset(tf->previous, sealer_trusted_stk));
}

/*
 * Trampolines
 */
struct tramp_pg {
	LIST_ENTRY(tramp_pg) link;
	struct tramp_pg *obj_next;
	size_t base;	/* Start offset of allocatable slots in trampolines[] */
	size_t used;	/* Linear: bytes from base; blocked: slots allocated */
	struct tramp_pg_shared shared;
	_Alignas(CACHE_LINE_SIZE) char trampolines[];
};

struct tramp_slot {
	char *pre;
	struct tramp_header *header;
	uint8_t *code;
};

struct tramp_pg_ops {
	size_t slow_offset;
	void (*init)(struct tramp_pg *);
	bool (*alloc)(struct tramp_pg *, size_t, size_t, struct tramp_slot *);
	struct tramp_header *(*reflect)(struct tramp_pg *, const void *);
};

static LIST_HEAD(, tramp_pg) tramp_pgs = LIST_HEAD_INITIALIZER(tramp_pgs);
static struct tramp_pg *tramp_pgs_global;
static size_t tramp_pg_size;
static const struct tramp_pg_ops *tramp_ops;

static inline size_t
tramp_pg_capacity(void)
{
	return (tramp_pg_size - offsetof(struct tramp_pg, trampolines));
}

static void
tramp_pg_linear_init(struct tramp_pg *pg)
{
	size_t shared_len;

	shared_len = tramp_pg_init_shared(&pg->shared, pg->trampolines);
	if (shared_len > 0)
		__clear_cache(pg->trampolines, pg->trampolines + shared_len);
	pg->base = shared_len;
}

static bool
tramp_pg_linear_alloc(struct tramp_pg *pg, size_t pre_len, size_t code_len,
    struct tramp_slot *slot)
{
	struct tramp_header *header;
	char *base, *tramp;
	size_t len, used;

	if (pg == NULL)
		return (false);
	len = pre_len + offsetof(struct tramp_header, entry) + code_len;
	base = pg->trampolines + pg->base;
	tramp = roundup2(base + pg->used, _Alignof(struct tramp_header));
	used = tramp + len - base;
	if (pg->base + used > tramp_pg_capacity())
		return (false);
	pg->used = used;

	/*
	 * In shared-trampoline modes, stubs branch PC-relatively into the
	 * shared bodies at the start of the trampoline page, so PCC must
	 * retain the page's bounds rather than being narrowed to the stub.
	 */
	if (tramp_shared_mode == TRAMP_INLINE)
		tramp = cheri_bounds_set_exact(tramp, len);
	assert(cheri_tag_get(tramp));

	header = (struct tramp_header *)(tramp + pre_len);
	*slot = (struct tramp_slot) {
		.pre = tramp,
		.header = header,
		.code = header->entry
	};
	return (true);
}

static struct tramp_header *
tramp_pg_linear_reflect(struct tramp_pg *pg, const void *p)
{
	struct tramp_header *ret;

	if ((uintptr_t)p < (uintptr_t)pg->trampolines + pg->base +
	    offsetof(struct tramp_header, entry))
		return (NULL);
	ret = __containerof(__DECONST(void *, p), struct tramp_header, entry);
	/*
	 * INVARIANT: The rederived pointer never points to before the actual
	 * trampoline header.
	 */
	if (__is_aligned(ret, _Alignof(typeof(*ret))) &&
	    cheri_tag_get(atomic_load_explicit(&ret->target,
	    memory_order_relaxed)))
		/*
		 * If the rederived pointer is correctly aligned and the
		 * `target` field is tagged, then it must point to the actual
		 * trampoline header.
		 */
		return (ret);
	return (NULL);
}

static struct tramp_pg_ops tramp_pg_ops_linear = {
	.init = tramp_pg_linear_init,
	.alloc = tramp_pg_linear_alloc,
	.reflect = tramp_pg_linear_reflect,
};

static void
tramp_pg_blocked_init(struct tramp_pg *pg)
{
	size_t shared_len;

	shared_len = tramp_pg_init_shared(&pg->shared, pg->trampolines);
	if (shared_len > 0)
		__clear_cache(pg->trampolines, pg->trampolines + shared_len);
	pg->base = roundup2(shared_len, CACHE_LINE_SIZE);
	pg->used = 0;
}

static bool
tramp_pg_blocked_alloc(struct tramp_pg *pg, size_t pre_len, size_t code_len,
    struct tramp_slot *slot)
{
	struct tramp_poly_blk *blk;
	size_t n, idx;

	assert(pre_len == 0);
	assert(code_len == TRAMP_POLY_STUB_SIZE);
	if (pg == NULL || (pg->used % TRAMP_POLY_BLK_ENTRIES == 0 &&
	    pg->base + (pg->used / TRAMP_POLY_BLK_ENTRIES + 1) * sizeof(*blk) >
	    tramp_pg_capacity()))
		return (false);

	n = pg->used++;
	blk = (struct tramp_poly_blk *)(pg->trampolines + pg->base) +
	    n / TRAMP_POLY_BLK_ENTRIES;
	idx = n % TRAMP_POLY_BLK_ENTRIES;

	assert(cheri_tag_get(&blk->headers[idx]));
	assert(cheri_tag_get(&blk->stubs[idx]));

	*slot = (struct tramp_slot) {
		.header = &blk->headers[idx],
		.code = blk->stubs[idx]
	};
	return (true);
}

static struct tramp_header *
tramp_pg_blocked_reflect(struct tramp_pg *pg, const void *p)
{
	struct tramp_poly_blk *blk;
	ptraddr_t base = (ptraddr_t)(pg->trampolines + pg->base);
	ptraddr_t addr = (ptraddr_t)p;
	size_t rel, blk_idx, blk_off, idx;
	struct tramp_header *ret;

	if (addr < base)
		return (NULL);
	rel = addr - base;
	blk_idx = rel / sizeof(*blk);
	blk_off = rel % sizeof(*blk);
	if (blk_off < offsetof(struct tramp_poly_blk, stubs) ||
	    (blk_off - offsetof(struct tramp_poly_blk, stubs)) %
	    TRAMP_POLY_STUB_SIZE != 0)
		return (NULL);
	idx = (blk_off - offsetof(struct tramp_poly_blk, stubs)) /
	    TRAMP_POLY_STUB_SIZE;
	if (blk_idx * TRAMP_POLY_BLK_ENTRIES + idx >= pg->used)
		return (NULL);
	blk = (struct tramp_poly_blk *)(pg->trampolines + pg->base) + blk_idx;
	ret = &blk->headers[idx];
	if (cheri_tag_get(atomic_load_explicit(&ret->target,
	    memory_order_relaxed)))
		return (ret);
	return (NULL);
}

static struct tramp_pg_ops tramp_pg_ops_blocked = {
	.init = tramp_pg_blocked_init,
	.alloc = tramp_pg_blocked_alloc,
	.reflect = tramp_pg_blocked_reflect,
};

static struct tramp_pg *
tramp_pg_new(struct tramp_pg **head)
{
	struct tramp_pg *pg;

	pg = c18n_mmap(NULL, tramp_pg_size, PROT_READ | PROT_WRITE | PROT_EXEC,
	    MAP_ANON | MAP_ALIGNED_SUPER, -1, 0);
	(void)msetname(pg, tramp_pg_size, "rtld:c18n:tramp");
	pg->base = 0;
	pg->used = 0;
	if (tramp_ops->init != NULL)
		tramp_ops->init(pg);
	pg->obj_next = *head;
	*head = pg;
	LIST_INSERT_HEAD(&tramp_pgs, pg, link);

	atomic_fetch_add_explicit(&c18n_stats->rcs_tramp_page, 1,
	    memory_order_relaxed);

	return (pg);
}

struct tramp_node {
	struct tramp_header *header;
	struct tramp_node *bucket_next;
	struct tramp_node *obj_next;
};

static struct {
	size_t size;
	size_t capacity;
	struct tramp_node **buckets;
} tramp_table;

/* Public domain. Taken from https://github.com/skeeto/hash-prospector */
static uint32_t
hash_pointer(ptraddr_t key)
{
	uint32_t x = key ^ (key >> 32);

	x ^= x >> 16;
	x *= 0x21f0aaadU;
	x ^= x >> 15;
	x *= 0xd35a2d97U;
	x ^= x >> 15;
	return (x);
}

static ptraddr_t
tramp_header_key(const struct tramp_header *header)
{
	return ((ptraddr_t)atomic_load_explicit(&header->target,
	    memory_order_relaxed));
}

static struct tramp_header *
tramp_table_find(ptraddr_t target, uint32_t hash)
{
	struct tramp_node *node;

	for (node = tramp_table.buckets[hash & (tramp_table.capacity - 1)];
	    node != NULL; node = node->bucket_next) {
		if (tramp_header_key(node->header) == target)
			return (node->header);
	}
	return (NULL);
}

/* Must be called with exclusive access to the table */
static void
resize_table(size_t capacity)
{
	struct tramp_node **buckets, *node, *next;
	size_t map_size, slot;

	rtld_require(capacity <= (UINT32_C(1) << 31),
	    "c18n: Trampoline table capacity overflow");
	map_size = capacity * sizeof(*buckets);
	buckets = c18n_mmap(NULL, map_size, PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_ALIGNED_SUPER, -1, 0);
	(void)msetname(buckets, map_size, "rtld:c18n:tramp_table");
	for (size_t i = 0; i < tramp_table.capacity; ++i) {
		for (node = tramp_table.buckets[i]; node != NULL; node = next) {
			next = node->bucket_next;
			slot = hash_pointer(tramp_header_key(node->header));
			slot &= capacity - 1;
			node->bucket_next = buckets[slot];
			buckets[slot] = node;
		}
	}
	if (tramp_table.buckets != NULL)
		c18n_munmap(tramp_table.buckets,
		    tramp_table.capacity * sizeof(*buckets));
	tramp_table.buckets = buckets;
	tramp_table.capacity = capacity;
}

static void
tramp_table_remove(struct tramp_node *node)
{
	struct tramp_node **link;
	uint32_t hash;

	hash = hash_pointer(tramp_header_key(node->header));
	link = &tramp_table.buckets[hash & (tramp_table.capacity - 1)];
	while (*link != node) {
		rtld_require(*link != NULL,
		    "c18n: Missing trampoline during unload");
		link = &(*link)->bucket_next;
	}
	*link = node->bucket_next;
	tramp_table.size--;
	atomic_fetch_sub_explicit(&c18n_stats->rcs_tramp, 1,
	    memory_order_relaxed);
}

static void
tramp_free_obj(Obj_Entry *obj)
{
	struct tramp_node *node;
	struct tramp_pg *page;
	RtldLockState lockstate;
	sigset_t mask, oldmask;

	if (obj->c18n_tramp_pages == NULL && obj->c18n_tramp_nodes == NULL)
		return;

	SIGFILLSET(mask);
	sigprocmask(SIG_BLOCK, &mask, &oldmask);
	wlock_acquire(rtld_tramp_lock, &lockstate);
	while ((node = obj->c18n_tramp_nodes) != NULL) {
		obj->c18n_tramp_nodes = node->obj_next;
		tramp_table_remove(node);
		c18n_free(node);
	}

	while ((page = obj->c18n_tramp_pages) != NULL) {
		obj->c18n_tramp_pages = page->obj_next;
		LIST_REMOVE(page, link);
		c18n_munmap(page, tramp_pg_size);
		atomic_fetch_sub_explicit(&c18n_stats->rcs_tramp_page, 1,
		    memory_order_relaxed);
	}
	lock_release(rtld_tramp_lock, &lockstate);
	sigprocmask(SIG_SETMASK, &oldmask, NULL);
}

void
c18n_free_obj(Obj_Entry *obj)
{
	if (C18N_ENABLED)
		tramp_free_obj(obj);
}

void
tramp_hook_impl(int, const struct tramp_header *, const struct trusted_frame *);

void
tramp_hook_impl(int event, const struct tramp_header *hdr,
    const struct trusted_frame *tf)
{
	const char *sym;
	const char *callee;
	const char *caller;
	struct utrace_c18n ut;

	if (ld_c18n_utrace != NULL) {
		if (hdr->symnum == 0) {
			sym = "<unknown>";
			strlcpy(ut.symbol, sym, sizeof(ut.symbol));
		} else {
			const Obj_Entry *obj;
			RtldLockState lockstate;
			const void *target;

			target = atomic_load_explicit(&hdr->target,
			    memory_order_relaxed);
			rlock_acquire(rtld_bind_lock, &lockstate);
			obj = obj_from_addr(target);
			sym = obj != NULL ? symname(obj, hdr->symnum) :
			    "<unknown>";
			strlcpy(ut.symbol, sym, sizeof(ut.symbol));
			lock_release(rtld_bind_lock, &lockstate);
		}
		callee = comparts.data[index_to_cid(tf->callee)].name;
		caller = comparts.data[index_to_cid(tf->caller)].name;

		memcpy(ut.sig, C18N_UTRACE_SIG, C18N_UTRACE_SIG_SZ);
		ut.event = event;
		ut.symnum = hdr->symnum;
		ut.pc = tf->state.pc;
		ut.sp = tf->state.sp;
		ut.osp = tf->state.osp;
		ut.previous = tf->previous;
		strlcpy(ut.callee, callee, sizeof(ut.callee));
		strlcpy(ut.caller, caller, sizeof(ut.caller));
		utrace(&ut, sizeof(ut));
	}
	if (ld_c18n_overhead != NULL)
		getpid();
}

static struct tramp_header *
tramp_pgs_alloc(Obj_Entry *obj, const struct tramp_header *header,
    const char buf[], struct tramp_code code)
{
	struct tramp_pg **head, *pg;
	struct tramp_slot slot;

	head = obj->dlopened && !obj->z_nodelete ?
	    &obj->c18n_tramp_pages : &tramp_pgs_global;
	pg = *head;
	if (!tramp_ops->alloc(pg, code.pre_len, code.code_len, &slot)) {
		pg = tramp_pg_new(head);
		if (!tramp_ops->alloc(pg, code.pre_len, code.code_len, &slot))
			rtld_fatal("c18n: Failed to allocate trampoline slot");
	}

	if (code.pre_len > 0)
		memcpy(slot.pre, buf, code.pre_len);
	*slot.header = *header;
	slot.header->stub_off = (ptraddr_t)slot.code - (ptraddr_t)slot.header;
	memcpy(slot.code,
	    buf + code.pre_len + offsetof(struct tramp_header, entry),
	    code.code_len);
	tramp_patch(slot.header, slot.code, &pg->shared);

	/*
	 * Ensure i- and d-cache coherency after writing executable code. The
	 * __clear_cache procedure rounds the addresses to cache-line-aligned
	 * addresses. Derive the start address from pg so that it has
	 * sufficiently large bounds to contain these rounded addresses.
	 */
	__clear_cache(cheri_address_copy(pg, slot.code),
	    slot.code + code.code_len);

	return (slot.header);
}

static void
tramp_check_found(struct tramp_header *found, const Obj_Entry *reqobj,
    const struct tramp_data *data)
{
	void *found_target;

	rtld_require(!data->sig.valid ||
	    (found->sig_decompressed & SIG_DECOMPRESSED_INVALID) != 0 ||
	    (func_sig_decompress(data->sig) & ~found->sig_decompressed) == 0,
	    "Incompatible signatures for function %s: %s requests %" PRIx16
	    " but %s provides %" PRIx16,
	    symname(data->defobj, found->symnum),
	    reqobj != NULL ? reqobj->path : "", func_sig_decompress(data->sig),
	    data->defobj->path, found->sig_decompressed);

	if (!cheri_tag_get(data->target))
		return;

	found_target = atomic_load_explicit(&found->target,
	    memory_order_acquire);
	while (!cheri_tag_get(found_target)) {
		if (atomic_compare_exchange_weak_explicit(&found->target,
		    &found_target, data->target,
		    memory_order_acquire, memory_order_acquire)) {
			/*
			 * Issue a release fence so that the store to
			 * found->target is ordered before any subsequent store
			 * that publishes the returned trampoline pointer to
			 * other threads. On the consumer side, calling the
			 * trampoline creates an address dependency from the
			 * published trampoline pointer to the PC-relative load
			 * of found->target, preserving visibility on Morello
			 * and RISC-V without an acquire load in the trampoline.
			 */
			atomic_thread_fence(memory_order_release);
			return;
		}
	}

	rtld_require(cheri_is_equal_exact(found_target, data->target),
	    "c18n: Incompatible capability metadata for function %s: "
	    "found %#p, requested %#p",
	    symname(data->defobj, found->symnum), found_target, data->target);
}

#define	C18N_MAX_TRAMP_SIZE	768

static struct tramp_header *
tramp_create(const struct tramp_data *data)
{
	struct tramp_header header;
	struct tramp_code code;
	struct func_sig sig = data->sig;
	compart_id_t callee;
	/* A capability-aligned buffer large enough to hold a trampoline */
	_Alignas(_Alignof(struct tramp_header)) char buf[C18N_MAX_TRAMP_SIZE];

	if (!sig.valid && data->def != NULL)
		sig = sigtab_get(data->defobj,
		    data->def - data->defobj->symtab);

	callee = compart_id_for_address(data->defobj, (ptraddr_t)data->target);
	header = (struct tramp_header) {
		.target = data->target,
		.symnum = data->def == NULL ?
		    0 : data->def - data->defobj->symtab,
		.sig_decompressed = func_sig_decompress(sig),
		.callee = cid_to_index(callee)
	};
	code = tramp_emit_code(buf, &header, sig);
	return (tramp_pgs_alloc(__DECONST(Obj_Entry *, data->defobj), &header,
	    buf, code));
}

static void *
tramp_make_entry(struct tramp_header *header, bool slow)
{
	uint8_t *entry = (uint8_t *)header + header->stub_off;

	if (ld_c18n_no_fast_path != NULL || slow)
		entry += tramp_ops->slow_offset;
	entry = cheri_perms_clear(entry, FUNC_PTR_REMOVE_PERMS);
#ifndef __ARM_MORELLO_PURECAP_BENCHMARK_ABI
	entry = cheri_capmode(entry);
#endif

	return (cheri_sentry_create(entry));
}

void *
tramp_intern(const Plt_Entry *plt, compart_id_t caller,
    const struct tramp_data *data)
{
	RtldLockState lockstate;
	bool masked = false;
	sigset_t mask, oldmask;
	void *tramp_entry;
	struct tramp_header *header;
	ptraddr_t target = (ptraddr_t)data->target;
	const uint32_t hash = hash_pointer(target);
	size_t slot;

	if (!C18N_ENABLED)
		return (data->target);

	/*
	 * INVARIANT: The defobj of each trampoline is tagged.
	 */
	assert(cheri_tag_get(data->defobj));
	if (data->def == NULL)
		/*
		 * Currently, the decision to elide the trampoline or not is
		 * coupled with the decision of whether the symbol should be
		 * made accessible to the requesting object. This is insecure.
		 */
		assert(plt == NULL);
	else if (data->def == &sym_zero)
		assert(data->target == NULL);
	else
		assert(data->defobj->symtab <= data->def &&
		    data->def < data->defobj->symtab +
		    data->defobj->dynsymcount);
	assert(func_sig_legal(data->sig));

	if (!tramp_should_include(plt, caller, data))
		return (data->target);

	rlock_acquire(rtld_tramp_lock, &lockstate);
	header = tramp_table_find(target, hash);
	if (header == NULL) {
		lock_release(rtld_tramp_lock, &lockstate);
		SIGFILLSET(mask);
		sigprocmask(SIG_BLOCK, &mask, &oldmask);
		masked = true;
		wlock_acquire(rtld_tramp_lock, &lockstate);
		/* Lock and double-check. */
		header = tramp_table_find(target, hash);
		if (header == NULL) {
			Obj_Entry *obj = __DECONST(Obj_Entry *, data->defobj);
			struct tramp_node *node;

			header = tramp_create(data);
			node = c18n_malloc(sizeof(*node));
			slot = hash & (tramp_table.capacity - 1);
			*node = (struct tramp_node) {
				.header = header,
				.bucket_next = tramp_table.buckets[slot],
				.obj_next = obj->c18n_tramp_nodes,
			};
			tramp_table.buckets[slot] = node;
			obj->c18n_tramp_nodes = node;
			atomic_fetch_add_explicit(&c18n_stats->rcs_tramp, 1,
			    memory_order_relaxed);
			if (++tramp_table.size == tramp_table.capacity)
				resize_table(tramp_table.capacity * 2);
		}
	}

	/*
	 * Check that the found trampoline matches the expected signature (if
	 * any) of the requester. Also fill out the trampoline target if the
	 * trampoline is partially constructed from a previous untagged target.
	 */
	tramp_check_found(header, plt != NULL ? plt->obj : NULL, data);

	/*
	 * Defensive programming: if the requester supplies an untagged target
	 * capability, return an untagged trampoline.
	 */
	tramp_entry = tramp_make_entry(header, plt != NULL);
	if (!cheri_tag_get(data->target))
		tramp_entry = cheri_tag_clear(tramp_entry);

	lock_release(rtld_tramp_lock, &lockstate);
	if (masked)
		sigprocmask(SIG_SETMASK, &oldmask, NULL);

	return (tramp_entry);
}

struct func_sig
sigtab_get(const Obj_Entry *obj, unsigned long symnum)
{
	if (symnum >= obj->dynsymcount) {
		rtld_fdprintf(STDERR_FILENO,
		    "c18n: Invalid symbol number %lu for %s\n",
		    symnum, obj->path);
		abort();
	}

	if (obj->sigtab == NULL)
		return ((struct func_sig) { .valid = false });

	return (obj->sigtab[symnum]);
}

struct tramp_header *
tramp_get_header(const void *data)
{
	struct tramp_header *header = NULL;
	struct tramp_pg *page;
	const void *p;
	RtldLockState lockstate;

	if (!cheri_tag_get(data) || !cheri_is_sealed(data) ||
	    cheri_type_get(data) != CHERI_OTYPE_SENTRY ||
	    (cheri_perms_get(data) & CHERI_PERM_LOAD) == 0 ||
	    (cheri_perms_get(data) & CHERI_PERM_EXECUTE) == 0 ||
	    (cheri_perms_get(data) & CHERI_PERM_EXECUTIVE) == 0)
		return (NULL);

	data = cheri_perms_clear(data, CHERI_PERM_EXECUTE);
#ifndef __ARM_MORELLO_PURECAP_BENCHMARK_ABI
	data = (const char *)data - 1;
#endif
	/*
	 * INVARIANT: The pointer being inspected never points to before the
	 * function pointer entry point of the trampoline.
	 *
	 * When the fast path is enabled, the function pointer entry point is
	 * the first instruction of the trampoline. Otherwise, the function
	 * pointer entry point is `tramp_ops->slow_offset` bytes after the first
	 * instruction of the trampoline, and the fast path is never exposed.
	 * The return entry point is after either function pointer entry point.
	 */
	if (ld_c18n_no_fast_path != NULL)
		data = (const char *)data - tramp_ops->slow_offset;
	rlock_acquire(rtld_tramp_lock, &lockstate);
	LIST_FOREACH(page, &tramp_pgs, link) {
		p = cheri_cap_build(page, (uintptr_t)data);
		if (!cheri_tag_get(p))
			continue;
		header = tramp_ops->reflect(page, p);
		break;
	}
	lock_release(rtld_tramp_lock, &lockstate);
	return (header);
}

uintptr_t dl_c18n_get_trampoline_target(const void *);

uintptr_t
dl_c18n_get_trampoline_target(const void *addr)
{
	struct tramp_header *header;

	if (!C18N_ENABLED)
		return (0);

	header = tramp_get_header(addr);
	if (header == NULL)
		return (0);

	return ((uintptr_t)cheri_tag_clear(
	    atomic_load_explicit(&header->target, memory_order_relaxed)));
}

/*
 * APIs
 */
bool _rtld_c18n_is_enabled(void);

bool
_rtld_c18n_is_enabled(void)
{
	return (C18N_ENABLED);
}

static void *
make_restricted(void *fptr)
{
	fptr = cheri_perms_clear(fptr, CHERI_PERM_EXECUTIVE);
	fptr = cheri_cap_build(cheri_pcc_get(), (uintptr_t)fptr);
	return (cheri_sentry_create(fptr));
}

/* Called before loading objects */
void
c18n_init(Obj_Entry *obj_rtld, Elf_Auxinfo *aux_info[])
{
	extern const char c18n_default_policy[];
	extern const size_t c18n_default_policy_size;

	int fd;
	char *file;
	struct stat st;

	if (ld_c18n_shared_tramp != NULL && ld_c18n_utrace == NULL &&
	    ld_c18n_overhead == NULL) {
		if (strcmp(ld_c18n_shared_tramp, "poly") == 0)
			tramp_shared_mode = TRAMP_SHARED_POLY;
		else
			tramp_shared_mode = TRAMP_SHARED_HYBRID;
	}

	/*
	 * Create memory mapping for compartmentalisation statistics.
	 */
	if (ld_c18n_stats == NULL)
		fd = -1;
	else {
		fd = open(ld_c18n_stats, O_RDWR | O_TRUNC | O_CREAT,
		    0666);
		if (fd == -1)
			rtld_fatal("c18n: Cannot open file (%s)",
			    rtld_strerror(errno));
		if (ftruncate(fd, sizeof(*c18n_stats)) == -1)
			rtld_fatal("c18n: Cannot truncate file (%s)",
			    rtld_strerror(errno));
	}

	c18n_stats = c18n_mmap(NULL, sizeof(*c18n_stats),
	    PROT_READ | PROT_WRITE, fd == -1 ? MAP_ANON : MAP_SHARED, fd, 0);
	(void)msetname(c18n_stats, sizeof(*c18n_stats), "rtld:c18n:stats");
	atomic_store_explicit(&c18n_stats->version, RTLD_C18N_STATS_VERSION,
	    memory_order_release);

	if (aux_info[AT_CHERI_C18N] != NULL) {
		c18n_info = aux_info[AT_CHERI_C18N]->a_un.a_ptr;
		*c18n_info = (struct cheri_c18n_info) {
			.stats_size = sizeof(*c18n_stats),
			.stats = c18n_stats,
			.comparts_entry_size = sizeof(*comparts.data)
		};
		atomic_store_explicit(&c18n_info->version,
		    CHERI_C18N_INFO_VERSION, memory_order_release);
	}

	/*
	 * Initialise compartment table, add the RTLD compartment, load the
	 * default policy, and load the user-supplied policy.
	 */
	expand_comparts_data(8);

	string_base_push(&add_comparts_data("[RTLD]")->libs, obj_rtld->path);

	parse_policy(c18n_default_policy, c18n_default_policy_size);

	if (ld_c18n_policy != NULL) {
		if ((fd = open(ld_c18n_policy, O_RDONLY)) == -1)
			rtld_fatal("c18n: Cannot open policy file");

		if (fstat(fd, &st) == -1)
			rtld_fatal("c18n: Cannot obtain policy file size");

		file = c18n_malloc(st.st_size);
		if (read(fd, file, st.st_size) != st.st_size)
			rtld_fatal("c18n: Cannot read policy file");

		parse_policy(file, st.st_size);

		c18n_free(file);
		if (close(fd) != 0)
			rtld_fatal("c18n: Cannot close policy file");
	}
}

/*
 * Trampoline pages should be large to minimise pressure on the TLB, but not too
 * large. 4MB is a reasonable threshold.
 */
#define	MAX_TRAMP_PG_SIZE		(4 * 1024 * 1024)

/* Called before relocations */
void
c18n_init2(Obj_Entry *obj_rtld)
{
#ifndef CHERI_LIB_C18N_NO_OTYPE
	/*
	 * Allocate otypes for RTLD use
	 */
	if (cheri_sealcap_alloc(&sealer_pltgot) != 0)
		rtld_fatal("cheri_sealcap_alloc(&sealer_pltgot)");

	if (cheri_sealcap_alloc(&sealer_tcb) != 0)
		rtld_fatal("cheri_sealcap_alloc(&sealer_tcb)");

	if (cheri_sealcap_alloc(&sealer_trusted_stk) != 0)
		rtld_fatal("cheri_sealcap_alloc(&sealer_trusted_stk)");
#endif

	/*
	 * Create a trampoline table with 2^9 = 512 entries.
	 */
	resize_table(512);

	/*
	 * Find a suitable page size and create the first trampoline page.
	 */
	for (int n = npagesizes - 1; n >= 0; --n) {
		if (pagesizes[n] <= MAX_TRAMP_PG_SIZE) {
			tramp_pg_size = pagesizes[n];
			break;
		}
	}
	assert(tramp_pg_size > 0);
	tramp_pg_ops_linear.slow_offset = c18n_tramp_entry_slow_offset;
	tramp_pg_ops_blocked.slow_offset = c18n_tramp_poly_entry_slow_offset;
	tramp_ops = tramp_shared_mode == TRAMP_SHARED_POLY ?
	    &tramp_pg_ops_blocked : &tramp_pg_ops_linear;

	/*
	 * Turn function pointers to be inserted into objects' GOTs into
	 * Restricted mode capabilities.
	 */
	rtld_bind_start_fptr = make_restricted(rtld_bind_start_fptr);
#if !defined(TLS_TGOT) || defined(TLS_TGOT_COMPAT)
	rtld_tlsdesc_static_fptr = make_restricted(rtld_tlsdesc_static_fptr);
	rtld_tlsdesc_undef_fptr = make_restricted(rtld_tlsdesc_undef_fptr);
	rtld_tlsdesc_dynamic_fptr = make_restricted(rtld_tlsdesc_dynamic_fptr);
#endif
#ifdef TLS_TGOT
	rtld_tgot_tlsdesc_static_fptr =
	    make_restricted(rtld_tgot_tlsdesc_static_fptr);
	rtld_tgot_tlsdesc_dynamic_fptr =
	    make_restricted(rtld_tgot_tlsdesc_dynamic_fptr);
#endif

	/*
	 * Wrap RTLD function pointers that are called by user code in
	 * trampolines.
	 */
	rtld_bind_fptr = tramp_intern(NULL, RTLD_COMPART_ID,
	    &(struct tramp_data) {
		.target = rtld_bind_fptr,
		.defobj = obj_rtld,
		.sig = (struct func_sig) {
			.valid = true,
			.reg_args = 2, .mem_args = false, .ret_args = ONE
		}
	});

#if defined(TLS_TGOT) && !defined(TLS_TGOT_COMPAT)
	tls_get_addr_common_fptr = tls_get_addr_compart;
#endif
	tls_get_addr_common_fptr = tramp_intern(NULL, RTLD_COMPART_ID,
	    &(struct tramp_data) {
		.target = tls_get_addr_common_fptr,
		.defobj = obj_rtld,
		.sig = (struct func_sig) {
			.valid = true,
			.reg_args = 3, .mem_args = false, .ret_args = ONE
		}
	});

#ifdef TLS_TGOT_COMPAT
	tls_get_addr_common_compat_fptr = tramp_intern(NULL, RTLD_COMPART_ID,
	    &(struct tramp_data) {
		.target = tls_get_addr_common_compat_fptr,
		.defobj = obj_rtld,
		.sig = (struct func_sig) {
			.valid = true,
			.reg_args = 3, .mem_args = false, .ret_args = ONE
		}
	});
#endif
}

/* Called before init functions */
void
c18n_init3(void)
{
	/*
	 * All libraries have been loaded. Create and initialise a stack lookup
	 * table with the same size as the number of compartments.
	 */
	init_stk_table(expand_stk_table(NULL, comparts.size), _tcb_get());
}

/*
 * libthr support
 */
static void (*thr_thread_start)(struct pthread *);

void _rtld_thread_start_init(void (*)(struct pthread *));
void _rtld_thread_start(struct pthread *);
void _rtld_thr_exit(long *);

void
_rtld_thread_start_init(void (*p)(struct pthread *))
{
	assert(!C18N_ENABLED ||
	    (cheri_perms_get(p) & CHERI_PERM_EXECUTIVE) != 0);
	assert(thr_thread_start == NULL);
	thr_thread_start = p;
}

void
_rtld_thread_start(struct pthread *curthread)
{
	struct tcb *tcb;
	struct stk_table *table;
	struct tcb_wrapper *wrap;

	if (C18N_ENABLED) {
		/*
		 * The thread pointer register contains the fake tcb upon
		 * entering the new thread. Extract and install the actual tcb
		 * and stack lookup table.
		 */
		tcb = get_trusted_tp();
		wrap = __containerof(tcb, struct tcb_wrapper, header);

		tcb = c18n_unseal(wrap->tcb, sealer_tcb);
		*tcb = wrap->header;
		_tcb_set(tcb);

		table = c18n_unseal(wrap->table, sealer_tcb);
		init_stk_table(table, tcb);
	}

	thr_thread_start(curthread);
}

static bool
identify_untrusted_stk(void *canonical, void *untrusted)
{
	canonical = cheri_perms_clear(canonical, CHERI_PERM_SW_VMEM);
	return (cheri_is_subset(untrusted, canonical));
}

void
_rtld_thr_exit(long *state)
{
	size_t i;
	sigset_t nset;
	struct stk_table_stk_info *data;
	struct stk_table *table;

	if (!C18N_ENABLED)
		goto out;

	/*
	 * Block all signals before destroying thread-specific data structures.
	 */
	SIGFILLSET(nset);
	sigprocmask(SIG_SETMASK, &nset, NULL);

	/*
	 * Uninstall the trusted stack and the stack lookup table.
	 */
	table = get_stk_table();
	set_stk_table(NULL);
	set_trusted_stk(NULL);

	/*
	 * Clear RTLD's stack lookup table entry.
	 */
	i = RTLD_COMPART_ID;
	table->meta->compart_stk[i] = (struct stk_table_stk_info) {};

	/*
	 * Unmap each compartment's stack.
	 */
	for (i = i + 1; i < table->meta->capacity; ++i) {
		data = &table->meta->compart_stk[i];
		if (data->size == 0)
			continue;
		if (!identify_untrusted_stk(
		    data->begin, table->entries[i].stack)) {
			rtld_fdprintf(STDERR_FILENO,
			    "c18n: Untrusted stack %#p of %s is not derived "
			    "from %#p\n", table->entries[i].stack,
			    comparts.data[i].name, data->begin);
			abort();
		}
		c18n_munmap(data->begin, data->size);
		atomic_fetch_sub_explicit(&c18n_stats->rcs_ustack, 1,
		    memory_order_relaxed);
	}

	/*
	 * Unmap the trusted stack.
	 */
	data = &table->meta->trusted_stk;
	c18n_munmap(data->begin, data->size);

	if (table->meta->wrap != NULL)
		/*
		 * Attach stack lookup table for garbage collection by libthr.
		 */
		table->meta->wrap->table = c18n_seal(table, sealer_tcb);
	else {
		table = atomic_exchange_explicit(&dead_init_stk_table, table,
		    memory_order_release);
		if (table != NULL) {
			rtld_fdprintf(STDERR_FILENO,
			    "c18n: Unexpected initial table\n");
			abort();
		}
	}

out:
	__sys_thr_exit(state);
}

/*
 * Signal support
 */
static struct sigaction sigactions[_SIG_MAXSIG];

void _rtld_sighandler_init(__siginfohandler_t *);
void _rtld_sighandler(int, siginfo_t *, void *);
void _rtld_siginvoke(int, siginfo_t *, ucontext_t *, const struct sigaction *);

static void
sigdispatch(int sig, siginfo_t *info, void *_ucp)
{
	ucontext_t *ucp = _ucp;
	struct sigaction act = sigactions[sig - 1];

	/*
	 * Compute the signals to be blocked for the duration of the signal
	 * handler.
	 */
	SIGSETOR(act.sa_mask, ucp->uc_sigmask);
	if ((act.sa_flags & SA_NODEFER) == 0)
		SIGADDSET(act.sa_mask, sig);

	_rtld_siginvoke(sig, info, ucp, &act);
}

static __siginfohandler_t *signal_dispatcher = sigdispatch;

void
_rtld_sighandler_init(__siginfohandler_t *handler)
{
	assert(!C18N_ENABLED ||
	    (cheri_perms_get(handler) & CHERI_PERM_EXECUTIVE) != 0);
	assert(signal_dispatcher == sigdispatch);
	signal_dispatcher = handler;
}

#ifdef __ARM_MORELLO_PURECAP_BENCHMARK_ABI
void _rtld_sighandler_impl(int, siginfo_t *, ucontext_t *, void *,
    struct tcb *, struct sigframe *);

void
_rtld_sighandler_impl(int sig, siginfo_t *info, ucontext_t *ucp, void *nsp,
    struct tcb *tcb, struct sigframe *sf)
#else
void _rtld_sighandler_impl(int, siginfo_t *, ucontext_t *, void *,
    struct tcb *);

void
_rtld_sighandler_impl(int sig, siginfo_t *info, ucontext_t *ucp, void *nsp,
    struct tcb *tcb)
#endif
{
	struct stk_table *table;
	struct trusted_frame *tf;
	stk_table_index intr_idx;
	compart_id_t intr;

	void *osp;
	struct trusted_frame *ntf;
	uintptr_t *table_reg;

	table = get_stk_table();

#ifdef __ARM_MORELLO_PURECAP_BENCHMARK_ABI
	/*
	 * Move the sigframe to RTLD's stack.
	 */
	*sf = (struct sigframe) {
		.sf_si = *info,
		.sf_uc = *ucp
	};

	/*
	 * Zero the sigframe on the interrupted compartment's stack.
	 */
	memset(info, 0, sizeof(*info));
	memset(ucp, 0, sizeof(*ucp));

	info = &sf->sf_si;
	ucp = &sf->sf_uc;
#endif

	tf = get_trusted_stk();
	/*
	 * Usually, nsp is actually the interrupted compartment's stack top.
	 */
	intr_idx = tf->callee;
	intr = index_to_cid(intr_idx);
	if (intr < table->meta->capacity &&
	    table->meta->compart_stk[intr].size > 0 &&
	    identify_untrusted_stk(table->meta->compart_stk[intr].begin, nsp))
		goto found;
	/*
	 * If the interrupt occured at a point in the trampoline while a
	 * tail-call is taking place, where the callee has been updated but the
	 * callee's stack has not been installed yet, nsp would refer to the
	 * stack top of the compartment identified as the caller in a partially
	 * constructed frame above the topmost frame.
	 */
	intr_idx = tf[-1].caller;
	intr = index_to_cid(intr_idx);
	if (intr < table->meta->capacity &&
	    table->meta->compart_stk[intr].size > 0 &&
	    identify_untrusted_stk(table->meta->compart_stk[intr].begin, nsp))
		goto found_trusted;
	/*
	 * If the interrupt occurred at a point in the trampoline where a new
	 * frame has been pushed but the callee's stack has not been installed
	 * yet, nsp would refer to the stack top of the caller of the
	 * interrupted compartment.
	 *
	 * Or, if the interrupt occurred at a point in the return path of a
	 * trampoline where the caller's stack is installed but the topmost
	 * frame has not been popped yet, nsp would refer to the caller's stack.
	 *
	 * Or, if the interrupt occurred at a point in the trampoline where
	 * stack resolution is taking place, nsp would remain the caller's stack
	 * top.
	 */
	intr_idx = tf->caller;
	intr = index_to_cid(intr_idx);
	if (identify_untrusted_stk(table->meta->compart_stk[intr].begin, nsp))
		goto found_trusted;
	/*
	 * Lazy binding, thread-local storage, and stack resolution all involve
	 * switching to RTLD's stack. In this case, nsp would refer to RTLD's
	 * stack top.
	 */
	intr_idx = cid_to_index(RTLD_COMPART_ID);
	intr = RTLD_COMPART_ID;
	if (identify_untrusted_stk(table->meta->compart_stk[intr].begin, nsp))
		goto found_trusted;
	rtld_fdprintf(STDERR_FILENO,
	    "c18n: Cannot resolve inconsistent untrusted stack %#p. "
	    "Please file a bug report!\n", nsp);
	abort();
found_trusted:
#ifndef __ARM_MORELLO_PURECAP_BENCHMARK_ABI
	/*
	 * The untrusted stack can only become temporarily inconsistent when
	 * running code in Executive mode. This performs a quick sanity check.
	 */
	if ((cheri_perms_get(ucp->uc_mcontext.mc_capregs.cap_elr) &
	    CHERI_PERM_EXECUTIVE) == 0) {
		rtld_fdprintf(STDERR_FILENO,
		    "c18n: Cannot resolve inconsistent untrusted stack %#p in "
		    "Restricted Mode. Please file a bug report!\n", nsp);
		abort();
	}
#endif
found:

	/*
	 * Emulate a compartment transition from the interrupted compartment to
	 * RTLD.
	 *
	 * Update the stack lookup table with the interrupted compartment's
	 * current stack top and get its old stack top.
	 */
	osp = table->entries[intr].stack;
	table->entries[intr].stack = nsp;

	/*
	 * Push a dummy frame onto the trusted stack that would restore the
	 * interrupted compartment's stack top during an unwind.
	 *
	 * Skip over a frame because the interrupted code might be constructing
	 * a frame.
	 */
	ntf = tf - 2;
	*ntf = (struct trusted_frame) {
		.state = (struct dl_c18n_compart_state) {
			.sp = nsp,
			.osp = osp
		},
		.previous = tf,
		.caller = intr_idx,
		/*
		 * This field is used by the next trampoline to determine the
		 * current compartment.
		 */
		.callee = cid_to_index(RTLD_COMPART_ID)
	};
	set_trusted_stk(ntf);

	/*
	 * If the interrupted code has loaded the stack lookup table, it would
	 * be located in register STACK_TABLE_N. Check if this is the case.
	 */
	table_reg = &ucp->uc_mcontext.mc_capregs.cap_x[STACK_TABLE_N];
	if (cheri_is_equal_exact(cheri_offset_set(table, 0),
	    cheri_offset_set(*table_reg, 0)))
		table = (struct stk_table *)*table_reg;
	else
		table_reg = NULL;

	signal_dispatcher(sig, info, ucp);

	/*
	 * Check whether the table is still there.
	 */
	if (table_reg != NULL && !cheri_is_equal_exact(table, *table_reg))
		table_reg = NULL;

	/*
	 * The stack lookup table may have been expanded after the signal
	 * dispatcher returns. This would happen if new libraries have been
	 * loaded previously and the signal handler calls into one of them.
	 */
	table = get_stk_table();

	/*
	 * Update the register containing the stack lookup table if needed,
	 * preserving any in-flight entry offset.
	 */
	if (table_reg != NULL)
		*table_reg = (uintptr_t)cheri_offset_set(table,
		    cheri_offset_get(*table_reg));

	/*
	 * Emulate a compartment return from RTLD to the interrupted
	 * compartment. Pop the dummy frame from the trusted stack.
	 */
	assert(get_trusted_stk() == ntf);
	table->entries[index_to_cid(ntf->caller)].stack = ntf->state.osp;
	set_trusted_stk(ntf->previous);
	/*
	 * Under the benchmark ABI, do not set the untrusted stack because the
	 * sigframe has been moved to RTLD's stack. Instead, return from RTLD's
	 * stack and let the kernel install the stack of the interrupted
	 * compartment.
	 */
#ifndef __ARM_MORELLO_PURECAP_BENCHMARK_ABI
	set_untrusted_stk(ntf->state.sp);
#endif
	_tcb_set(tcb);
}

void
_rtld_siginvoke(int sig, siginfo_t *info, ucontext_t *ucp,
    const struct sigaction *act)
{
	bool siginfo;
	void *sigfunc;
	struct tramp_header *header;
	compart_id_t callee;
	stk_table_index callee_idx;
	struct stk_table *table;
	struct sigframe *osp, *nsp;
	struct trusted_frame *tf, *ntf;
	sigset_t oset;

	siginfo = (act->sa_flags & SA_SIGINFO) != 0;
	if (siginfo)
		sigfunc = act->sa_sigaction;
	else
		sigfunc = act->sa_handler;

	header = tramp_get_header(sigfunc);

	/*
	 * The signal handler must be wrapped by a trampoline if function
	 * pointer wrapping is enabled.
	 */
	if (header == NULL) {
		rtld_fdprintf(STDERR_FILENO,
		    "c18n: Invalid handler %#p for signal %d\n",
		    sigfunc, sig);
		abort();
	}

	/*
	 * If the signal handler is not already wrapped by a trampoline, wrap it
	 * in one.
	 */
	callee = index_to_cid(header->callee);
	callee_idx = cid_to_index(callee);

	/*
	 * Get the stack of the signal handler's compartment.
	 */
	table = get_stk_table();
	osp = get_or_create_untrusted_stk(callee, &table).stack;
	nsp = osp - 1;
	*nsp = (struct sigframe) {
		.sf_si = *info,
		.sf_uc = *ucp
	};
	table->entries[callee].stack = nsp;

	/*
	 * Push a dummy frame onto the trusted stack that would restore the
	 * stack top of the signal handler's compartment during an unwind.
	 */
	tf = get_trusted_stk();
	ntf = tf - 1;
	*ntf = (struct trusted_frame) {
		.state = (struct dl_c18n_compart_state) {
			.osp = osp,
		},
		.previous = tf,
		.caller = callee_idx,
		/*
		 * This field is used by the next trampoline to determine the
		 * current compartment.
		 */
		.callee = cid_to_index(RTLD_COMPART_ID)
	};
	set_trusted_stk(ntf);

	/*
	 * Restore the user-supplied signal mask before invoking the handler.
	 */
	sigprocmask(SIG_SETMASK, &act->sa_mask, &oset);

	if (siginfo)
		((__siginfohandler_t *)sigfunc)(sig, &nsp->sf_si, &nsp->sf_uc);
	else
		((__sighandler_t *)sigfunc)(sig);

	/*
	 * Restore the signal mask of RTLD's signal handler.
	 */
	sigprocmask(SIG_SETMASK, &oset, NULL);

	/*
	 * Copy the modified user context back to the original one.
	 * XXX DG: Need to sanitise the modified user context.
	 */
	*ucp = nsp->sf_uc;

	/*
	 * The stack lookup table may have been expanded after the signal
	 * dispatcher returns. This would happen if new libraries have been
	 * loaded previously and the signal handler calls into one of them.
	 */
	table = get_stk_table();

	/*
	 * Pop the dummy frame from the trusted stack.
	 */
	assert(get_trusted_stk() == ntf);
	table->entries[index_to_cid(ntf->caller)].stack = ntf->state.osp;
	set_trusted_stk(ntf->previous);
}

/*
 * Returns 0 on success, or -errno on failure so callers in another compartment
 * do not lose the error stored in RTLD's private errno.
 */
int _rtld_sigaction(int, const struct sigaction *, struct sigaction *);

int
_rtld_sigaction(int sig, const struct sigaction *act, struct sigaction *oact)
{
	struct sigaction act2, oact2, nact, *slot;
	const struct sigaction *nactp = act;
	sigset_t nset, oset;
	int ret;

	if (!C18N_ENABLED) {
		ret = __sys_sigaction(sig, act, oact);
		return (ret == 0 ? 0 : -errno);
	}

	/*
	 * Make the function re-entrant by blocking all signals.
	 */
	SIGFILLSET(nset);
	sigprocmask(SIG_SETMASK, &nset, &oset);

	if (act != NULL) {
		act2 = *act;
		if (act2.sa_handler != SIG_DFL && act2.sa_handler != SIG_IGN) {
			nact = act2;
			nactp = &nact;

			nact.sa_sigaction = _rtld_sighandler;
			/* XXX: Ignore sigaltstack for now */
			nact.sa_flags &= ~SA_ONSTACK;
			nact.sa_flags &= ~SA_NODEFER;
			nact.sa_flags |= SA_SIGINFO;
			SIGFILLSET(nact.sa_mask);
		}
	}

	ret = __sys_sigaction(sig, nactp, &oact2);
	if (ret == 0) {
		slot = &sigactions[sig - 1];
		if (oact != NULL) {
			if (oact2.sa_handler == SIG_DFL ||
			    oact2.sa_handler == SIG_IGN)
				*oact = oact2;
			else
				*oact = *slot;
		}
		if (act != NULL)
			*slot = act2;
	} else
		ret = -errno;

	sigprocmask(SIG_SETMASK, &oset, NULL);

	return (ret);
}
