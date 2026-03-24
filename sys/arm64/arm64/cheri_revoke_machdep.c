/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2019 Nathaniel Filardo
 *
 * This software was developed by SRI International and the University of
 * Cambridge Computer Laboratory (Department of Computer Science and
 * Technology) under DARPA contract HR0011-18-C-0016 ("ECATS"), as part of the
 * DARPA SSITH research programme.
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
__FBSDID("$FreeBSD$");

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/malloc.h>
#include <sys/unistd.h>
#include <sys/proc.h>

#include <machine/_inttypes.h>
#include <cheri/cheri.h>
#include <cheri/cheric.h>
#include <cheri/revoke.h>
#include <machine/pcb.h>

#include <vm/vm.h>
#include <vm/vm_extern.h>
#include <vm/pmap.h>
#include <vm/vm_kern.h>
#include <vm/vm_map.h>
#include <vm/vm_object.h>
#include <vm/vm_page.h>
#include <vm/vm_param.h>
#include <vm/vm_cheri_revoke.h>

#ifdef CHERI_CAPREVOKE_KERNEL
#include <machine/pte.h>
#endif

/*
 * Revocation test predicates
 */

/*
 * Here's a wildly dangerous thing to do: we know the shadow is inside a
 * completely valid map... so even if this faults, the usual ZFOD handling
 * will kick in.
 *
 * We can therefore install this somewhat dubious function as the fault
 * handler before we sweep a page, which we do physically, so that we can
 * access the virtual pages of the shadow bitmap.  YIKES!
 *
 * Why do this?  Because it beats installing and uninstalling the
 * ->pcb_onfault for every capability we find in the page.
 *
 * Why only for each page?  Because a large amount of kernel code runs
 * between each page scanned and while, in principle, none of that should be
 * accessing user maps... I would much rather a performance hit than
 * accidentally leave an onfault handler registered when we went back to
 * userland!
 */
static void
vm_cheri_revoke_tlb_fault(void)
{
	panic("%s; try rebuilding without CHERI_CAPREVOKE_FAST_COPYIN",
	    __func__);
}

/*
 * VM internal support for revocation
 */

static int
vm_do_cheri_revoke(int *res, const struct vm_cheri_revoke_cookie *crc,
    const uint8_t * __capability crshadow, vm_cheri_revoke_test_fn ctp,
    uintcap_t * __capability cutp, uintcap_t cut, vm_offset_t start,
    vm_offset_t end)
{
	int perms = cheri_perms_get(cut);
	CHERI_REVOKE_STATS_FOR(crst, crc);

	if (perms == 0) {
		/* For revoked or permissionless caps, do nothing. */

		/*
		 * XXX technically, a sealed permissionless thing is a
		 * bearer token, but that's not really something we use.  We
		 * should probably insist that people don't; keep one sw bit
		 * set or something.
		 */

		CHERI_REVOKE_STATS_BUMP(crst, caps_found_revoked);
	} else if (cheri_tag_get(cut) && ctp(crshadow, cut, perms, start, end)) {
		void * __capability cscratch;
		int stxr_status = 1;

		uintcap_t cutr = cheri_revoke_cap(cut);

		CHERI_REVOKE_STATS_BUMP(crst, caps_found);

		/*
		 * Load-link the position under test; verify that it matches
		 * our previous load; store conditionally the revoked
		 * version back.  If the verification fails, don't try
		 * anything fancy, just modify the return value to flag the
		 * page as dirty.
		 *
		 * It's possible that this CAS will fail because the pointer
		 * has changed during our test.  That's fine, if this is not
		 * a stop-the-world scan; we'll catch it in the next go
		 * around.  However, because CAS can fail for reasons other
		 * than an actual data failure, return an indicator that the
		 * page should not be considered clean.
		 *
		 * Because revoked capabilities are still tagged, one might
		 * worry that this would reset the capdirty bits.  That's
		 * not true, tho', because we're storing via the direct
		 * mapping of physical memory.
		 */

		__asm__ __volatile__ (
#ifndef __CHERI_PURE_CAPABILITY__
			"bx #4\n\t"
			".code c64\n\t"
#endif
			"0: ldxr %[cscratch], [%[cutp]]\n\t"
			"cmp %[cscratch], %[cut]\n\t"
			"bne 1f\n\t"
			"stxr %w[stxr_status], %[cutr], [%[cutp]]\n\t"
			"cbnz %w[stxr_status], 0b\n\t"
			"1:\n\t"
#ifndef __CHERI_PURE_CAPABILITY__
			"bx #4\n\t"
			".code a64\n\t"
#endif
		  : [stxr_status] "+&r" (stxr_status),
		    [cscratch] "=&C" (cscratch), [cutr] "+C" (cutr)
		  : [cut] "C" (cut), [cutp] "C" (cutp)
		  : "memory");

		/* stxr returns 0 on success */
		if (__predict_true(stxr_status == 0)) {
			CHERI_REVOKE_STATS_BUMP(crst, caps_cleared);
			/* Don't count a revoked cap as HASCAPS */
		} else if (!cheri_tag_get(cscratch)) {
			/* Data; don't sweat it */
		} else if (cheri_revoke_is_revoked(cscratch)) {
			/* Revoked cap; don't worry about it */
		} else {
			/*
			 * An unexpected capability - stxr_status was neither 0
			 * nor 1, which means that the stxr wasn't executed and
			 * so the capability at cutp has changed.
			 */
			*res |= VM_CHERI_REVOKE_PAGE_DIRTY |
			    VM_CHERI_REVOKE_PAGE_HASCAPS;
		}
	} else {
		CHERI_REVOKE_STATS_BUMP(crst, caps_found);

		/*
		 * Even though it might actually be un-tagged, that's a very
		 * narrow race and this a very common case, so don't bother
		 * testing.  We'll find it clear next time, maybe.
		 */
		*res |= VM_CHERI_REVOKE_PAGE_HASCAPS;
	}

	return (0);
}

static inline void
enable_user_memory_access(void)
{
	/* Set PSTATE.PAN to 0 */
	__asm __volatile("msr pan, #0");
}

static inline void
disable_user_memory_access(void)
{
	/* Set PSTATE.PAN to 1 */
	__asm __volatile("msr pan, #1");
}

// TODO: cloadtags stride (copy from mips)

// TODO: CPREFETCH()

static inline int
vm_cheri_revoke_page_iter(const struct vm_cheri_revoke_cookie *crc,
    int (*cb)(int *, const struct vm_cheri_revoke_cookie *,
	const uint8_t * __capability, vm_cheri_revoke_test_fn,
	uintcap_t * __capability, uintcap_t, vm_offset_t, vm_offset_t),
    uintcap_t * __capability mvu, vm_offset_t mve)
{
	int res = 0;
	vm_offset_t start, end;

	if (crc->map->rev_entry != NULL) {
		start = crc->map->rev_entry->start;
		end = crc->map->rev_entry->end;
	} else
		start = end = 0;

	/* Load once up front, which is almost as good as const */
	vm_cheri_revoke_test_fn ctp = crc->map->vm_cheri_revoke_test;
	const uint8_t * __capability crshadow = crc->crshadow;

#ifdef CHERI_CAPREVOKE_FAST_COPYIN
	vm_pointer_t prev_onfault = curthread->td_pcb->pcb_onfault;
	curthread->td_pcb->pcb_onfault = (vm_offset_t)vm_cheri_revoke_tlb_fault;
	enable_user_memory_access();
#endif

	for (; cheri_address_get(mvu) < mve; mvu++) {
		uintcap_t cut = *mvu;

		if (cheri_tag_get(cut)) {
			if (cb(&res, crc, crshadow, ctp, mvu, cut, start, end))
				goto out;
		}
	}

out:
#ifdef CHERI_CAPREVOKE_FAST_COPYIN
	disable_user_memory_access();
	curthread->td_pcb->pcb_onfault = prev_onfault;
#endif
	return (res);
}

int
vm_cheri_revoke_test(const struct vm_cheri_revoke_cookie *crc, uintcap_t cut)
{
	if (cheri_tag_get(cut)) {
		int res;
		vm_offset_t start, end;

		if (crc->map->rev_entry != NULL) {
			start = crc->map->rev_entry->start;
			end = crc->map->rev_entry->end;
		} else
			start = end = 0;

#ifdef CHERI_CAPREVOKE_FAST_COPYIN
		vm_pointer_t prev_onfault = curthread->td_pcb->pcb_onfault;
		curthread->td_pcb->pcb_onfault =
		    (vm_offset_t)vm_cheri_revoke_tlb_fault;
		enable_user_memory_access();
#endif
		res = crc->map->vm_cheri_revoke_test(crc->crshadow, cut,
		    cheri_perms_get(cut), start, end);
#ifdef CHERI_CAPREVOKE_FAST_COPYIN
		disable_user_memory_access();
		curthread->td_pcb->pcb_onfault = prev_onfault;
#endif
		return (res);
	}

	return (0);
}

int
vm_cheri_revoke_page_rw(const struct vm_cheri_revoke_cookie *crc, vm_page_t m)
{
#ifdef CHERI_CAPREVOKE_STATS
	CHERI_REVOKE_STATS_FOR(crst, crc);
	uint32_t cyc_start = get_cyclecount();
#endif
	vm_offset_t mva;
	vm_offset_t mve;
	uintcap_t * __capability mvu;
	/*
	 * XXX NWF
	 * This isn't what we really want, but we want to be able to fake up a
	 * a capability to the DMAP area somehow.
	 */
	void * __capability kdc = swap_restore_cap;
	int res;

	vm_page_assert_busied(m);

	mva = PHYS_TO_DMAP(VM_PAGE_TO_PHYS(m));
	mve = mva + PAGE_SIZE;

	mvu = cheri_bounds_set(cheri_address_set(kdc, mva), PAGE_SIZE);

	res = vm_cheri_revoke_page_iter(crc, vm_do_cheri_revoke, mvu, mve);

	/*
	 * stxr in vm_do_cheri_revoke is always a relaxed atomic.
	 * Flush our store buffer before we update anything about this page
	 */
	wmb();

#ifdef CHERI_CAPREVOKE_STATS
	uint32_t cyc_end = get_cyclecount();
	CHERI_REVOKE_STATS_INC(crst, page_scan_cycles, cyc_end - cyc_start);
#endif

	return (res);
}

static inline int
vm_cheri_revoke_page_ro_adapt(int *res,
    const struct vm_cheri_revoke_cookie *vmcrc,
    const uint8_t * __capability crshadow, vm_cheri_revoke_test_fn ctp,
    uintcap_t * __capability cutp, uintcap_t cut, vm_offset_t start,
    vm_offset_t end)
{
	(void)cutp;

	/*
	 * Being untagged would imply mutation, but we're visiting this page
	 * under the assumption that it's read-only.
	 */
	KASSERT(cheri_tag_get(cut), ("vm_cheri_revoke_page_ro_adapt untagged"));

	/* If the thing has no permissions, we don't need to scan it later */
	if ((cheri_tag_get(cut) == 0) || (cheri_perms_get(cut) == 0))
		return (0);

	*res |= VM_CHERI_REVOKE_PAGE_HASCAPS;

	if (ctp(crshadow, cut, cheri_perms_get(cut), start, end)) {
		*res |= VM_CHERI_REVOKE_PAGE_DIRTY;

		/* One dirty answer is as good as any other; stop early */
		return (1);
	}

	return (0);
}

/*
 * Like vm_cheri_revoke_page, but does not write to the page in question
 *
 * VM_CHERI_REVOKE_PAGE_DIRTY in the result means that we would like to store
 * back, but can't, rather than that we lost a LL/SC race.  We will return
 * early if this becomes set: there's no reason to continue probing once we
 * know the answer.
 *
 * VM_CHERI_REVOKE_PAGE_HASCAPS continues to mean what it meant before: we
 * saw at least one, permission-bearing capability on this page.
 */
int
vm_cheri_revoke_page_ro(const struct vm_cheri_revoke_cookie *crc, vm_page_t m)
{
#ifdef CHERI_CAPREVOKE_STATS
	uint32_t cyc_start = get_cyclecount();
	CHERI_REVOKE_STATS_FOR(crst, crc);
#endif

	vm_offset_t mva;
	vm_offset_t mve;
	uintcap_t * __capability mvu;
	void * __capability kdc = swap_restore_cap;
	int res = 0;

	mva = PHYS_TO_DMAP(VM_PAGE_TO_PHYS(m));
	mve = mva + pagesizes[0];

	mvu = cheri_bounds_set(cheri_address_set(kdc, mva), pagesizes[0]);

	res = vm_cheri_revoke_page_iter(crc, vm_cheri_revoke_page_ro_adapt, mvu,
	    mve);

	/*
	 * Unlike vm_cheri_revoke_page, we don't need to do a fence here: either
	 * we haven't written to the page, and so there's nothing relevant in
	 * our store buffer, or we're bailing out to upgrade the page to
	 * writeable status.
	 */

#ifdef CHERI_CAPREVOKE_STATS
	uint32_t cyc_end = get_cyclecount();
	crst->page_scan_cycles += cyc_end - cyc_start;
#endif

	return (res);
}

#ifdef CHERI_CAPREVOKE_KERNEL
/*
 * Static .bss storage for the CPU0 revocation trap handler state.
 */
static char _Alignas(PAGE_SIZE) kmem_revoke_pcpu0_store[PAGE_SIZE];

/*
 * Paint the first word of the shadow bitmap corresponding to an object
 * to be revoked.
 *
 * The shadow argument points to the first word of the kernel shadow bitmap
 * that is occupied by the revoked object.
 * The mem argument is the capability for the object to be revoked.
 * The mask argument is the mask to apply to the first word of the shadow
 * bitmap, in order to paint it.
 *
 * This is borrowed from libcheri_caprevoke, probably should be unified.
 */
bool
kmem_shadow_set_first_word(uint64_t *shadow, void *obj, uint64_t mask)
{
	uint64_t shadow_bits, scratch;
	int stxr_status = 1;

	__asm__ __volatile__ (
		"1:\n\t"
		/* Load reserve first word */
		"ldxr %[shadow_bits], [%[s]]\n\t"

		/* Jump out if shadow set */
		"ands %[scratch], %[shadow_bits], %[mask]\n\t"
		"bne 2f\n\t"

		/* Jump out if object detagged */
		"gctag %[scratch], %[obj]\n\t"
		"cbz %[scratch], 2f\n\t"

		/* Jump out if zero perms */
		"gcperm %[scratch], %[obj]\n\t"
		"cbz %[scratch], 2f\n\t"

		/* bitwise or in the mask */
		"orr %[shadow_bits], %[shadow_bits], %[mask]\n\t"

		/* SC the updated mask - status nonzero on failure */
		"stxr %w[stxr_status], %[shadow_bits], [%[s]]\n\t"
		"cbnz %w[stxr_status], 1b\n\t"
		"2:\n\t"
	: /* outputs */
		[stxr_status] "+&r" (stxr_status),
		[shadow_bits] "=&r" (shadow_bits),
		[scratch] "=&r" (scratch)
	: /* inputs */
		[obj] "C" (obj),
		[s] "C" (shadow),
		[mask] "r" (mask)
	: /* clobbers */
		"memory"
	);

	return (stxr_status == 0);
}

/*
 * Allocate a page for the revoker per-CPU state and initialize it.
 *
 * The per-CPU state is used to bootstrap a small non-faulting environment
 * for the kernel CLG fault handler.
 * This also (re)initializes the ctpidr_el1 register with the DMAP capability
 * to the revoker per-CPU state.
 *
 * Note: this must be called after vm_page_startup().
 */
struct kmem_revoke_pcpu *
kmem_revoke_md_alloc_pcpu(int domain, struct pcpu *pcpup)
{
	struct kmem_revoke_pcpu *pcpu_state;
	vm_page_t m;
	vm_paddr_t paddr;

	m = vm_page_alloc_noobj_domain(domain, VM_ALLOC_ZERO |
	    VM_ALLOC_NOFREE | M_WAITOK);
	if (m == NULL) {
		/* Fall back to any domain */
		m = vm_page_alloc_noobj(VM_ALLOC_ZERO | VM_ALLOC_NOFREE |
		    M_WAITOK);
		if (m == NULL)
			panic("Can not allocate pcpu kmem revoke state");
	}

	paddr = VM_PAGE_TO_PHYS(m);
	pcpu_state = (struct kmem_revoke_pcpu *)PHYS_TO_DMAP_LEN(
	    paddr + PAGE_SIZE - sizeof(*pcpu_state), sizeof(*pcpu_state));

	pcpu_state->pcpup = pcpup;
	pcpu_state->dmap_cap = dmap_capability;
	pcpu_state->dmap_phys_base = dmap_phys_base;
	pcpu_state->shadow_cap = kernel_shadow_root_cap;
	pcpu_state->clg_fault_kstack = (void *)PHYS_TO_DMAP_LEN(paddr,
	    PAGE_SIZE - sizeof(*pcpu_state));
	pcpup->pc_kmem_revoke_state = pcpu_state;

	return (pcpu_state);
}

/*
 * Initialize the boot CPU revoker state.
 *
 * We can't allocate a page because vm_page is not yet bootstrapped,
 * use a pre-allocated page instead.
 * XXX-AM: We could steal a page from an appropriate physmem segment,
 * this is more complicated but likely it would be a cleaner
 * thing to do.
 */
struct kmem_revoke_pcpu *
kmem_revoke_md_init_pcpu0(struct pcpu *pcpup)
{
	struct kmem_revoke_pcpu *pcpu_state;
	vm_paddr_t paddr;

	paddr = pmap_kextract((ptraddr_t)kmem_revoke_pcpu0_store);
	pcpu_state = (struct kmem_revoke_pcpu *)PHYS_TO_DMAP_LEN(
	    paddr + PAGE_SIZE - sizeof(*pcpu_state), sizeof(*pcpu_state));

	pcpu_state->pcpup = pcpup;
	pcpu_state->dmap_cap = dmap_capability;
	pcpu_state->dmap_phys_base = dmap_phys_base;
	pcpu_state->shadow_cap = kernel_shadow_root_cap;
	pcpu_state->clg_fault_kstack = cheri_address_set(
	    (void *)PHYS_TO_DMAP_LEN(paddr, PAGE_SIZE - sizeof(*pcpu_state)),
	    (ptraddr_t)pcpu_state);
	pcpup->pc_kmem_revoke_state = pcpu_state;

	return (pcpu_state);
}

#define PHYS_TO_DMAP_NOGOT(pcpu_state, pa)				\
	((vm_pointer_t)pcpu_state->dmap_cap +				\
	    ((pa) - pcpu_state->dmap_phys_base))

static int
kmem_revoke_md_shadow_probe(const uint8_t *kshadow, uintptr_t cut)
{
	uint8_t bmbits;
	const uint8_t *bmloc;

	ptraddr_t va = cheri_base_get(cut);
	int perms = cheri_perms_get(cut);

	bmloc = kshadow + (va / CHERI_REVOKE_KSHADOW_GRANULE / 8);
	/*
	 * May race with painting, but this should not be a problem because we
	 * will pick it up again in the next epoch.
	 */
	bmbits = *bmloc;
	if (bmbits == 0) {
		return (0);
	}

	if (bmbits & (1 << ((va / CHERI_REVOKE_KSHADOW_GRANULE) % 8))) {
		if (__builtin_expect(perms & CHERI_PERM_SW_VMEM, 0)) {
			return (0);
		}
		return (perms & CHERI_PERMS_HWALL_MEMORY) != 0;
	}
	return (0);
}

/*
 * Handle kernel CLG faults.
 * Note: this function runs with some important restrictions:
 *
 * 1. Interrupts are disabled
 * 2. The kernel stack is substituted with a non-CLG faulting stack for this CPU.
 * there must not be a context switch happening while in this state.
 * 3. The stack space is limited to < PAGE_SIZE
 * 4. No capabilities can be loaded from normal kernel memory, this includes
 * global pointers from the GOT.
 *
 * We need to replicate some of the pmap PTE walking logic, because
 * the pmap functions use the DMAP via the DMAP macros, and those perform
 * GOT loads.
 */
int
do_kmem_fault_revoke(struct kmem_revoke_pcpu *pcpu_state)
{
	pd_entry_t *table;
	pt_entry_t *pte;
#ifdef NOTYET
	uintptr_t *cutp, *endp;
#endif
	pd_entry_t tpde;
	pt_entry_t tpte;
	uint64_t far;
	vm_paddr_t paddr;
	int lvl;
	int pte_clg;
	int sclg;

#ifdef INVARIANTS
	if (pcpu_state->in_kmem_fault_handler) {
		panic("Recursive kmem revoke fault");
	}
	pcpu_state->in_kmem_fault_handler = true;
#endif

	far = READ_SPECIALREG(far_el1);
	if (!ADDR_IS_KERNEL(far)) {
		panic("Invalid kernel revoke fault");
	}

	/* Moral equivalent of caploadgen_update() */
	/* XXX-AM: Do I need to lock the kernel_pmap? */
	/* XXX-AM: Do I need to wire the page? */

	/*
	 * XXX-AM: We could load the global kernel pmap pointer
	 * from the GOT via the DMAP.
	 * This can rely on the fact that the .text section is
	 * contiguous in DMAP as well.
	 * However this is fairly involved because we need to
	 * fetch the GOT va, kextract the GOT PA and tranlsate
	 * that to a pointer into the DMAP.
	 *
	 * Instead of using pmap, we grab ttbr1_el1 and perform the
	 * PT walk manually.
	 */
	paddr = READ_SPECIALREG(ttbr1_el1) & TTBR_BADDR;
	table = (pd_entry_t *)PHYS_TO_DMAP_NOGOT(pcpu_state, paddr);
	tpde = table[pmap_l0_index(far)];
	if ((tpde & ATTR_DESCR_MASK) != L0_TABLE) {
		panic("Invalid L0 PTE");
	}

	table = (pd_entry_t *)PHYS_TO_DMAP_NOGOT(pcpu_state, PTE_TO_PHYS(tpde));
	tpde = table[pmap_l1_index(far)];
	if ((tpde & ATTR_DESCR_MASK) != L1_TABLE) {
		panic("Invalid L1 PTE");
	}

	table = (pd_entry_t *)PHYS_TO_DMAP_NOGOT(pcpu_state, PTE_TO_PHYS(tpde));
	tpde = table[pmap_l2_index(far)];
	if ((tpde & ATTR_DESCR_MASK) != L2_TABLE) {
		lvl = 2;
		paddr = PTE_TO_PHYS(tpde);
		pte = &table[pmap_l2_index(far)];
		tpte = tpde;
	} else {
		pte = (pt_entry_t *)PHYS_TO_DMAP_NOGOT(pcpu_state,
		    PTE_TO_PHYS(tpde));
		pte = &pte[pmap_l3_index(far)];
		tpte = *pte;
		if ((tpte & ATTR_DESCR_MASK) != L3_PAGE) {
			    panic("Invalid L3 PTE");
		}
		if ((tpte & ATTR_CONTIGUOUS) != 0) {
			lvl = 1;
		} else {
			lvl = 0;
		}
		paddr = PTE_TO_PHYS(tpte);
	}

	/* Check PTE bits before sweeping unnecessarily */
	switch (tpte & ATTR_LC_MASK) {
	case ATTR_LC_DISABLED:
	case ATTR_LC_ENABLED:
		/*
		 * Always ok or always disable, defer to the general
		 * fault handler.
		 * XXX-AM: Horribly reuse pmap caploadgen return codes.
		 */
		return PMAP_CAPLOADGEN_UNABLE;
	case ATTR_LC_GEN0:
	case ATTR_LC_GEN1:
		break;
	}

	/* Could read this from kernel_pmap, but must bypass the GOT */
	sclg = (READ_SPECIALREG(cctlr_el1) & CCTLR_EL1_TGEN1_MASK) != 0;
	pte_clg = (tpte & ATTR_LC_GEN_MASK) != 0;
	if (pte_clg == sclg) {
		/*
		 * Keep this fence for consistency with pmap_caploadgen_update
		 * XXX-AM: It is unclear to me why we fence here.
		 */
		__asm __volatile("tlbi vaale1is, %0" : : "r" (far));
#ifdef INVARIANTS
		pcpu_state->in_kmem_fault_handler = false;
#endif
		return PMAP_CAPLOADGEN_ALREADY;
	}

#ifdef NOTYET
	/*
	 * Do the actual sweep.
	 * XXX-AM: Duplicates logic in vm_do_cheri_revoke. Ideally we could
	 * converge it but we don't want to use the kernel_pmap or
	 * PHYS_TO_DMAP, both of which cause GOT accesses.
	 */
	cutp = (uintptr_t *)PHYS_TO_DMAP_NOGOT(pcpu_state, paddr);
	cutp = cheri_setboundsexact(cutp, pagesizes[lvl]);
	endp = cutp + pagesizes[lvl] / sizeof(uintptr_t);
	/* dirty = false; */
	for (; cutp < endp; cutp++) {
		uintptr_t cut = *cutp;
		void *cscratch;
		int perms = cheri_getperm(cut);
		int stxr_status = 1;
		/*
		 * Technically checking the address is not enough, because
		 * a kernel capability may have its address out of bounds.
		 * XXX-AM: In practice I don't think this matters because
		 * we can't paint the shadow bitmap below MIN_KERNEL_ADDR
		 * so we can't revoke user-spanning capabilities with this.
		 */
		if (!ADDR_IS_KERNEL(cut) || !cheri_gettag(cut) || perms == 0) {
			// XXX log stats: found already revoked cap
			continue;
		}

		/* Check the shadow bitmap and revoke */
		if (kmem_revoke_md_shadow_probe(pcpu_state->shadow_cap, cut)) {
			uintptr_t cutr = cheri_revoke_cap(cut);

			__asm__ __volatile__ (
				"0: ldxr %[cscratch], [%[cutp]]\n\t"
				"cmp %[cscratch], %[cut]\n\t"
				"bne 1f\n\t"
				"stxr %w[stxr_status], %[cutr], [%[cutp]]\n\t"
				"cbnz %w[stxr_status], 0b\n\t"
				"1:\n\t"
				: [stxr_status] "+&r" (stxr_status),
				  [cscratch] "=&C" (cscratch), [cutr] "+C" (cutr)
				: [cut] "C" (cut), [cutp] "C" (cutp)
				: "memory");

			/* stxr returns 0 on success */
			if (__predict_true(stxr_status == 0)) {
				// XXX log stats: caps_cleared
				/* CHERI_REVOKE_STATS_BUMP(crst, caps_cleared); */
			} else if (!cheri_gettag(cscratch) ||
			    cheri_revoke_is_revoked(cscratch)) {
				/* Data or revoked cap, nothing to do */
			} else {
				/* Unexpected capability at cutp */
				/* dirty = true; */
			}
		} else {
			/* dirty = true; */
		}
	}
#else
	(void)lvl;
#endif

	/* Moral equivalent of caploadgen_update() without idling logic */
	/* Again, ignore all the locks... */
	if (sclg) {
		atomic_set_64(pte, ATTR_LC_GEN_MASK);
	} else {
		atomic_clear_64(pte, ATTR_LC_GEN_MASK);
	}
	dsb(ishst);
	__asm __volatile__("TLBI vaae1is, %0" : : "r" (far >> 12));
	dsb(ish);
	isb();

#ifdef INVARIANTS
	pcpu_state->in_kmem_fault_handler = false;
#endif
	return (PMAP_CAPLOADGEN_OK);
}
#endif
