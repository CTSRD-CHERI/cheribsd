/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2024 SRI International
 */

#include <sys/cdefs.h>
#include <sys/auxv.h>

#define STUB_FUNC(ret, f, ...)	\
    ret (f)(__VA_ARGS__) { __builtin_trap(); __builtin_unreachable(); }

STUB_FUNC(int, elf_aux_info, int aux __unused, void *buf __unused,
    int buflen __unused);
