/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sys/cdefs.h>

#include <errno.h>
#include <signal.h>
#include <stddef.h>

#include "libc_private.h"

#ifdef CHERI_LIB_C18N
#pragma weak _rtld_sigaction

/*
 * _rtld_sigaction() returns 0 on success or -errno on failure.
 */
int
__libsys_sigaction_c18n(int sig, const struct sigaction *act,
    struct sigaction *oact)
{
	int ret;

	if (_rtld_sigaction != NULL) {
		ret = _rtld_sigaction(sig, act, oact);
		if (ret < 0) {
			errno = -ret;
			ret = -1;
		}
		return (ret);
	}
	return (__sys_sigaction(sig, act, oact));
}
#endif
