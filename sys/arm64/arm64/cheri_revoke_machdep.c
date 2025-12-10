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

/*
 * Handle kernel CLG.
 * Note: this function runs with some important restrictions:
 *
 * 1. Interrupts are disabled
 * 2. The kernel stack is substituted with a non-CLG faulting stack for this CPU.
 * there must not be a context switch happening while in this state.
 * 3. The stack space is limited to < PAGE_SIZE
 * 4. No capabilities can be loaded from normal kernel memory, this includes
 * global pointers from the GOT.
 */
int
do_kmem_fault_revoke(struct kmem_revoke_pcpu *pcpu_state)
{
	uintptr_t *cutp, *endp;
	uint64_t vaddr;
	vm_paddr_t paddr;
	pmap_krevoke_res_t res;
	int lvl;
	bool dirty = false;

#ifdef INVARIANTS
	if (pcpu_state->in_kmem_fault_handler) {
		panic("Recursive kmem revoke fault");
	}
	pcpu_state->in_kmem_fault_handler = true;
#endif

	vaddr = READ_SPECIALREG(far_el1);
	if (!ADDR_IS_KERNEL(vaddr)) {
		panic("kmem_fault_revoke !ADDR_IS_KERNEL");
	}

	res = pmap_krevoke_acquire_page(vaddr, pcpu_state, &paddr, &lvl);
	if (res != PMAP_KREVOKE_RES_OK) {
	    goto done;
	}

	/*
	 * Do the actual sweep.
	 * XXX-AM: Duplicates logic in vm_do_cheri_revoke. Ideally we could
	 * converge it but I don't want to use the kernel_pmap or
	 * PHYS_TO_DMAP, both of which cause GOT accesses.
	 */
	cutp = (uintptr_t *)((uintptr_t)pcpu_state->dmap_cap +
	    (paddr - pcpu_state->dmap_phys_base));
	cutp = cheri_bounds_set_exact(cutp, pagesizes[lvl]);
	endp = cutp + pagesizes[lvl] / sizeof(uintptr_t);
	for (; cutp < endp; cutp++) {
		uintptr_t cut = *cutp;
		void *cscratch;
		ptraddr_t va = cheri_base_get(cut);
		int perms = cheri_perms_get(cut);
		int stxr_status = 1;
		/*
		 * Note: checking the address is not enough, because
		 * a kernel capability may have its address out of bounds.
		 * This is a real problem because a sufficiently oob adderss
		 * may cause the probe function to access an unmapped shadow
		 * page and panic the kernel.
		 */
		if (!ADDR_IS_KERNEL(va) || !cheri_tag_get(cut) || perms == 0
		    || (va >= CHERI_REVOKE_KSHADOW_MIN
			&& va < CHERI_REVOKE_KSHADOW_MAX)
		    || (va >=  DMAP_MIN_ADDRESS && va < DMAP_MAX_ADDRESS)) {
			/* XXX log stats: found data or already revoked cap */
			continue;
		}

		/* Check the shadow bitmap and revoke.
		 * Note that the probe may cause a page fault if the
		 * shadow has never been mapped.
		 * These are hard to handle as a nested fault here, so
		 * it will be emulated as zero read for now.
		 */
		if (kmem_shadow_probe(pcpu_state->shadow_cap, cut)) {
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
			} else if (!cheri_tag_get(cscratch) ||
			    cheri_revoke_is_revoked(cscratch)) {
				/* Data or revoked cap, nothing to do */
				// XXX log stats?
			} else {
				/* Unexpected capability at cutp */
				// XXX log stats?
				dirty = true;
			}
		} else {
			dirty = true;
		}
	}
	pmap_krevoke_release_page(vaddr, pcpu_state);

	// XXX log dirty-ness
	(void)dirty;
done:
#ifdef INVARIANTS
	pcpu_state->in_kmem_fault_handler = false;
#endif
	return (0);
}

#endif /* CHERI_CAPREVOKE_KERNEL */
