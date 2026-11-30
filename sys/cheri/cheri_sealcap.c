/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2020 Jessica Clarke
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

#include <sys/param.h>
#include <sys/proc.h>
#include <sys/syscallsubr.h>
#include <sys/sysctl.h>
#include <sys/sysproto.h>
#include <sys/systm.h>

#if __has_feature(capabilities)
#include "opt_cheri.h"
#include <cheri/cheri.h>
#endif

#include <vm/vm_extern.h>

#ifdef HAS_CHERI_PERM_SEAL

/* Set to -1 to prevent it from being zeroed with the rest of BSS */
void * __capability userspace_root_sealcap = (void * __capability)(intcap_t)-1;

#ifdef CHERI_INSECURE_USERSPACE_ROOT_CAPS
SYSCTL_CAPABILITY(_security_cheri, OID_AUTO, sealcap, CTLFLAG_RD | CTLFLAG_PTROUT,
    &userspace_root_sealcap, 0, "CHERI sealing root capability");
#endif

int
sys_cheri_sealcap_alloc(struct thread *td, struct cheri_sealcap_alloc_args *uap)
{
	return (kern_cheri_sealcap_alloc(td, uap->sealcapp));
}

int
kern_cheri_sealcap_alloc(struct thread *td, uintcap_t * __capability sealcapp)
{
	int type;
	uintcap_t sealcap;

	type = vmspace_sealtype_alloc(td->td_proc->p_vmspace);
	if (type == -1)
		return (ENOMEM);
	sealcap = (uintcap_t)cheri_bounds_set(
	    cheri_address_set(userspace_root_sealcap, type), 1);

	KASSERT(cheri_tag_get(sealcap), ("untagged sealcap allocated"));

	if (sucap(sealcapp, sealcap) == -1)
		return (EFAULT);
	return (0);
}

#else /* !defined (HAS_CHERI_PERM_SEAL) */

int
sys_cheri_sealcap_alloc(struct thread *td, struct cheri_sealcap_alloc_args *uap)
{
	return (ENOSYS);
}

#endif /* !defined (HAS_CHERI_PERM_SEAL) */
