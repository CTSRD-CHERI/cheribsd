/*-
 * Copyright (c) 2018 Robert N. M. Watson
 * All rights reserved.
 *
 * This software was developed by SRI International and the University of
 * Cambridge Computer Laboratory under DARPA/AFRL contract (FA8750-10-C-0237)
 * ("CTSRD"), as part of the DARPA CRASH research programme.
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

#include <sys/sysctl.h>

#include <cheri/sealcap.h>

#include <unistd.h>

#include "cheribsdtest.h"

#ifdef HAS_CHERI_PERM_SEAL

static const char *
skip_need_userspace_root_caps(const struct cheri_test *ctp __unused)
{
	if (!feature_present("userspace_root_caps"))
		return ("Kernel does not expose userspace roots");
	return (NULL);
}

static void * __capability
get_sealcap_sysctl(void)
{
	void * __capability sealcap;
	size_t sealcap_size;

	sealcap_size = sizeof(sealcap);
	CHERIBSDTEST_CHECK_SYSCALL(sysctlbyname("security.cheri.sealcap",
	    &sealcap, &sealcap_size, NULL, 0));

	return (sealcap);
}

static void * __capability
get_sealcap(void)
{
	__uintcap_t sealcap;

	CHERIBSDTEST_CHECK_SYSCALL(cheri_sealcap_alloc(&sealcap));

	return ((void * __capability)sealcap);
}

CHERIBSDTEST(sealcap_sysctl, "Retrieve sealcap using sysctl(3)",
    .ct_check_skip = skip_need_userspace_root_caps)
{
	void * __capability sealcap;
	u_register_t v;

	sealcap = get_sealcap_sysctl();

	/* Base. */
	v = cheri_base_get(sealcap);
	if (v != CHERI_SEALCAP_USERSPACE_BASE)
		cheribsdtest_failure_errx("base %jx (expected %jx)", v,
		    (uintmax_t)CHERI_SEALCAP_USERSPACE_BASE);

	/* Length. */
	v = cheri_length_get(sealcap);
	if (v != CHERI_SEALCAP_USERSPACE_LENGTH)
		cheribsdtest_failure_errx("length 0x%jx (expected 0x%jx)", v,
		    (uintmax_t)CHERI_SEALCAP_USERSPACE_LENGTH);

	/* Offset. */
	v = cheri_offset_get(sealcap);
	if (v != CHERI_SEALCAP_USERSPACE_OFFSET)
		cheribsdtest_failure_errx("offset %jx (expected %jx)", v,
		    (uintmax_t)CHERI_SEALCAP_USERSPACE_OFFSET);

	/* Type -- should have unsealed type. */
	v = cheri_type_get(sealcap);
	if (v != (u_register_t)CHERI_OTYPE_UNSEALED)
		cheribsdtest_failure_errx("otype %jx (expected %jx)", v,
		    (uintmax_t)CHERI_OTYPE_UNSEALED);

	/* Permissions. */
	v = cheri_perms_get(sealcap);
	if (v != CHERI_SEALCAP_USERSPACE_PERMS)
		cheribsdtest_failure_errx("perms %jx (expected %jx)", v,
		    (uintmax_t)CHERI_SEALCAP_USERSPACE_PERMS);

	/*
	 * More overt tests for permissions that should -- or should not -- be
	 * there, regardless of consistency with the kernel headers.
	 */
	if ((v & CHERI_PERM_GLOBAL) == 0)
		cheribsdtest_failure_errx("perms %jx (global missing)", v);

	if ((v & CHERI_PERM_EXECUTE) != 0)
		cheribsdtest_failure_errx("perms %jx (execute present)", v);

	if ((v & CHERI_PERM_LOAD) != 0)
		cheribsdtest_failure_errx("perms %jx (load present)", v);

	if ((v & CHERI_PERM_STORE) != 0)
		cheribsdtest_failure_errx("perms %jx (store present)", v);

#ifdef HAS_CHERI_PERM_LOAD_STORE_CAP
	if ((v & CHERI_PERM_LOAD_CAP) != 0)
		cheribsdtest_failure_errx("perms %jx (loadcap present)", v);
	if ((v & CHERI_PERM_STORE_CAP) != 0)
		cheribsdtest_failure_errx("perms %jx (storecap present)", v);
#endif
#ifdef HAS_CHERI_PERM_CAP
        if ((v & CHERI_PERM_CAP) != 0)
		cheribsdtest_failure_errx("perms %jx (cap permission present)", v);
#endif

	if ((v & CHERI_PERM_STORE_LOCAL_CAP) != 0)
		cheribsdtest_failure_errx("perms %jx (store_local_cap present)",
		    v);

	if ((v & CHERI_PERM_SEAL) == 0)
		cheribsdtest_failure_errx("perms %jx (seal missing)", v);

	if ((v & CHERI_PERM_INVOKE) != 0)
		cheribsdtest_failure_errx("perms %jx (invoke present)", v);

	if ((v & CHERI_PERM_UNSEAL) == 0)
		cheribsdtest_failure_errx("perms %jx (unseal missing)", v);

	if ((v & CHERI_PERM_SYSTEM_REGS) != 0)
		cheribsdtest_failure_errx("perms %jx (system_regs present)", v);

#ifdef HAS_CHERI_PERM_EXECUTIVE
	if ((v & CHERI_PERM_EXECUTIVE) != 0)
		cheribsdtest_failure_errx("perms %jx (executive present)", v);
#endif
#ifdef HAS_CHERI_PERM_LOAD_MUTABLE
	if ((v & CHERI_PERM_LOAD_MUTABLE) != 0)
		cheribsdtest_failure_errx("perms %jx (mutable_load present)", v);
#endif

	if ((v & CHERI_PERMS_SWALL) != 0)
		cheribsdtest_failure_errx("perms %jx (swperms present)", v);

	/* Sealed bit. */
	v = cheri_is_sealed(sealcap);
	if (v != 0)
		cheribsdtest_failure_errx("sealed %jx (expected 0)", v);

	/* Tag bit. */
	v = cheri_tag_get(sealcap);
	if (v != 1)
		cheribsdtest_failure_errx("tag %jx (expected 1)", v);
	cheribsdtest_success();
}

CHERIBSDTEST(sealcap_alloc, "Retrieve sealcap using cheri_sealcap_alloc(2)")
{
	void * __capability sealcap;
	u_register_t v;

	sealcap = get_sealcap();

	/* Base. */
	v = cheri_base_get(sealcap);
	if (v < CHERI_SEALCAP_USERSPACE_BASE ||
	    v >= CHERI_SEALCAP_USERSPACE_BASE + CHERI_SEALCAP_USERSPACE_LENGTH)
		cheribsdtest_failure_errx("base %jx out of range (%jx - %jx)", v,
		    (uintmax_t)CHERI_SEALCAP_USERSPACE_BASE,
		    (uintmax_t)CHERI_SEALCAP_USERSPACE_BASE +
		    CHERI_SEALCAP_USERSPACE_LENGTH - 1);

	/* Length. */
	v = cheri_length_get(sealcap);
	if (v != 1)
		cheribsdtest_failure_errx("length 0x%jx (expected 1)", v);

	/* Offset. */
	v = cheri_offset_get(sealcap);
	if (v != 0)
		cheribsdtest_failure_errx("offset %jx (expected 0)", v);

	/* Type -- should have unsealed type. */
	v = cheri_type_get(sealcap);
	if (v != (u_register_t)CHERI_OTYPE_UNSEALED)
		cheribsdtest_failure_errx("otype %jx (expected %jx)", v,
		    (uintmax_t)CHERI_OTYPE_UNSEALED);

	/* Permissions. */
	v = cheri_perms_get(sealcap);
	if (v != CHERI_SEALCAP_USERSPACE_PERMS)
		cheribsdtest_failure_errx("perms %jx (expected %jx)", v,
		    (uintmax_t)CHERI_SEALCAP_USERSPACE_PERMS);

	/*
	 * More overt tests for permissions that should -- or should not -- be
	 * there, regardless of consistency with the kernel headers.
	 */
	if ((v & CHERI_PERM_GLOBAL) == 0)
		cheribsdtest_failure_errx("perms %jx (global missing)", v);

	if ((v & CHERI_PERM_EXECUTE) != 0)
		cheribsdtest_failure_errx("perms %jx (execute present)", v);

	if ((v & CHERI_PERM_LOAD) != 0)
		cheribsdtest_failure_errx("perms %jx (load present)", v);

	if ((v & CHERI_PERM_STORE) != 0)
		cheribsdtest_failure_errx("perms %jx (store present)", v);

#ifdef HAS_CHERI_PERM_LOAD_STORE_CAP
	if ((v & CHERI_PERM_LOAD_CAP) != 0)
		cheribsdtest_failure_errx("perms %jx (loadcap present)", v);
	if ((v & CHERI_PERM_STORE_CAP) != 0)
		cheribsdtest_failure_errx("perms %jx (storecap present)", v);
#endif
#ifdef HAS_CHERI_PERM_CAP
        if ((v & CHERI_PERM_CAP) != 0)
		cheribsdtest_failure_errx("perms %jx (cap permission present)", v);
#endif

	if ((v & CHERI_PERM_STORE_LOCAL_CAP) != 0)
		cheribsdtest_failure_errx("perms %jx (store_local_cap present)",
		    v);

	if ((v & CHERI_PERM_SEAL) == 0)
		cheribsdtest_failure_errx("perms %jx (seal missing)", v);

	if ((v & CHERI_PERM_INVOKE) != 0)
		cheribsdtest_failure_errx("perms %jx (invoke present)", v);

	if ((v & CHERI_PERM_UNSEAL) == 0)
		cheribsdtest_failure_errx("perms %jx (unseal missing)", v);

	if ((v & CHERI_PERM_SYSTEM_REGS) != 0)
		cheribsdtest_failure_errx("perms %jx (system_regs present)", v);

#ifdef HAS_CHERI_PERM_EXECUTIVE
	if ((v & CHERI_PERM_EXECUTIVE) != 0)
		cheribsdtest_failure_errx("perms %jx (executive present)", v);
#endif
#ifdef HAS_CHERI_PERM_LOAD_MUTABLE
	if ((v & CHERI_PERM_LOAD_MUTABLE) != 0)
		cheribsdtest_failure_errx("perms %jx (mutable_load present)", v);
#endif

	if ((v & CHERI_PERMS_SWALL) != 0)
		cheribsdtest_failure_errx("perms %jx (swperms present)", v);

	/* Sealed bit. */
	v = cheri_is_sealed(sealcap);
	if (v != 0)
		cheribsdtest_failure_errx("sealed %jx (expected 0)", v);

	/* Tag bit. */
	v = cheri_tag_get(sealcap);
	if (v != 1)
		cheribsdtest_failure_errx("tag %jx (expected 1)", v);
	cheribsdtest_success();
}

static uint8_t sealdata[4096] __attribute__ ((aligned(4096)));

CHERIBSDTEST(sealcap_seal, "Use sealcap to seal a capability")
{
	void * __capability sealdatap;
	void * __capability sealcap;
	void * __capability sealed;
	u_register_t v;

	sealcap = get_sealcap();

	sealdatap = &sealdata;
	sealed = cheri_seal(sealdatap, sealcap);

	/* Base. */
	v = cheri_base_get(sealed);
	if (v != cheri_base_get(sealdatap))
		cheribsdtest_failure_errx("base %jx (expected %jx)", v,
		    (uintmax_t)cheri_base_get(sealdatap));

	/* Length. */
	v = cheri_length_get(sealed);
	if (v != cheri_length_get(sealdatap))
		cheribsdtest_failure_errx("length 0x%jx (expected 0x%jx)", v,
		    (uintmax_t)cheri_length_get(sealdatap));

	/* Offset. */
	v = cheri_offset_get(sealed);
	if (v != cheri_offset_get(sealdatap))
		cheribsdtest_failure_errx("offset %jx (expected %jx)", v,
		    (uintmax_t)cheri_offset_get(sealdatap));

	/* Type. */
	v = cheri_type_get(sealed);
	if (v != cheri_address_get(sealcap))
		cheribsdtest_failure_errx("otype %jx (expected %jx)", v,
		    (uintmax_t)cheri_address_get(sealcap));

	/* Sealed bit. */
	v = cheri_is_sealed(sealed);
	if (v != 1)
		cheribsdtest_failure_errx("sealed %jx (expected 0)", v);

	/* Tag bit. */
	v = cheri_tag_get(sealed);
	if (v != 1)
		cheribsdtest_failure_errx("tag %jx (expected 1)", v);

	/* Permissions. */
	v = cheri_perms_get(sealed);
	if (v != cheri_perms_get(sealdatap))
		cheribsdtest_failure_errx("perms %jx (expected %jx)", v,
		    (uintmax_t)cheri_perms_get(sealdatap));

	cheribsdtest_success();
}

CHERIBSDTEST(sealcap_seal_unseal,
    "Use sealcap to seal and unseal a capability")
{
	void * __capability sealdatap;
	void * __capability sealcap;
	void * __capability sealed;
	void * __capability unsealed;
	u_register_t v;

	sealcap = get_sealcap();

	sealdatap = &sealdata;
	sealed = cheri_seal(sealdatap, sealcap);
	unsealed = cheri_unseal(sealed, sealcap);

	/* Base. */
	v = cheri_base_get(unsealed);
	if (v != cheri_base_get(sealdatap))
		cheribsdtest_failure_errx("base %jx (expected %jx)", v,
		    (uintmax_t)cheri_base_get(sealdatap));

	/* Length. */
	v = cheri_length_get(unsealed);
	if (v != cheri_length_get(sealdatap))
		cheribsdtest_failure_errx("length 0x%jx (expected 0x%jx)", v,
		    (uintmax_t)cheri_length_get(sealdatap));

	/* Offset. */
	v = cheri_offset_get(unsealed);
	if (v != cheri_offset_get(sealdatap))
		cheribsdtest_failure_errx("offset %jx (expected %jx)", v,
		    (uintmax_t)cheri_offset_get(sealdatap));

	/* Type -- should have unsealed type. */
	v = cheri_type_get(unsealed);
	if (v != (u_register_t)CHERI_OTYPE_UNSEALED)
		cheribsdtest_failure_errx("otype %jx (expected %jx)", v,
		    (uintmax_t)CHERI_OTYPE_UNSEALED);

	/* Sealed bit. */
	v = cheri_is_sealed(unsealed);
	if (v != 0)
		cheribsdtest_failure_errx("sealed %jx (expected 0)", v);

	/* Tag bit. */
	v = cheri_tag_get(unsealed);
	if (v != 1)
		cheribsdtest_failure_errx("tag %jx (expected 1)", v);

	/* Permissions. */
	v = cheri_perms_get(unsealed);
	if (v != cheri_perms_get(sealdatap))
		cheribsdtest_failure_errx("perms %jx (expected %jx)", v,
		    (uintmax_t)cheri_perms_get(sealdatap));

	cheribsdtest_success();
}
#endif /* defined(HAS_CHERI_PERM_SEAL) */
