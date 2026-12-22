// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 \xx
 *
 * This file is a downstream extension and NOT affiliated, endorsed by,
 * or maintained by the official KernelSU developers.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2 as
 * published by the Free Software Foundation.
 *
 */
#pragma once
#ifndef __KSU_H_ARM64_BL_PATCH
#define __KSU_H_ARM64_BL_PATCH

#include <linux/types.h>

struct arm64_branch_patch_site {
	uintptr_t callsite;
	uint32_t orig_insn;
	uint32_t new_insn;
	bool patched;
};

#define ARM64_BRANCH_BATCH_MAX	8

#define BRANCH_TYPE_B		1
#define BRANCH_TYPE_BL		2
#define BRANCH_TYPE_B_OR_BL	3

/**
 * arm64_branch_patch_record(): hunt and patch first b or bl insn found with target
 *
 * @target_callsite: callsite on where to start scanning for (ptr / fn_ptr)
 * @target_width: how far to scan for (bytes / ptrdiff)
 * @symbol_addr: symbol being called to look for at the site (fn_ptr)
 * @hook_addr: symbol to redirect "b symbol_addr" to (fn_ptr)
 * @type: branch type to look for. 1: b, 2: bl, 3: b or bl
 * @site: filled on success so the caller can restore the insn later, may be NULL
 *
 * CONTEXT:
 * - do NOT call inside atomic context! (aarch64_insn_patch_text calls stop_machine)
 * - safe to run early or within kernel threads.
 *
 * NOTES:
 * - do NOT use directly! use helpers below!
 * - both symbol_addr and hook_addr must be inside +/-128MB ptrdiff to callsite! else ret -ERANGE
 * - if target bl not found within target_width, ret -ENOENT
 * - returns 0 on success.
 * - preserves instruction type (e.g., 'BL' becomes a 'BL' to the hook, and 'B' becomes a 'B' to the hook).
 *
 */
int arm64_branch_patch_record(uintptr_t target_callsite, ptrdiff_t target_width, uintptr_t symbol_addr, uintptr_t hook_addr, uint8_t type, struct arm64_branch_patch_site *site);

/**
 * arm64_branch_unpatch() - restore the insn saved in @site.
 *
 * Leaves the text alone and returns -EBUSY if the insn is no longer the one we wrote.
 */
int arm64_branch_unpatch(struct arm64_branch_patch_site *site);

/**
 * arm64_branch_find_ret() - find the only exit of @func.
 *
 * Fails with -EINVAL unless the symbol has exactly one plain "ret" and no tail call.
 */
int arm64_branch_find_ret(uintptr_t func, uintptr_t *callsite);

/**
 * arm64_branch_find_bl() - find the only "bl @symbol_addr" within @func.
 */
int arm64_branch_find_bl(uintptr_t func, uintptr_t symbol_addr, uintptr_t *callsite);

/**
 * arm64_branch_prepare() - describe a branch to @hook_addr at @callsite without writing it.
 * @link: generate "bl" rather than "b"
 *
 * Returns -ERANGE if @hook_addr is out of reach.
 */
int arm64_branch_prepare(struct arm64_branch_patch_site *site, uintptr_t callsite, uintptr_t hook_addr, bool link);

/**
 * arm64_branch_set_sites() - patch or restore up to ARM64_BRANCH_BATCH_MAX sites in one stop_machine.
 * @want: per site, true for the prepared branch and false for the original insn
 *
 * Nothing is written, and -EBUSY is returned, if any site that has to change
 * does not hold the insn we expect there.
 */
int arm64_branch_set_sites(struct arm64_branch_patch_site *const sites[], const bool want[], int cnt);

static inline int arm64_branch_patch(uintptr_t target_callsite, ptrdiff_t target_width, uintptr_t symbol_addr, uintptr_t hook_addr, uint8_t type)
{
	return arm64_branch_patch_record(target_callsite, target_width, symbol_addr, hook_addr, type, NULL);
}

/**
 * arm64_b_patch() - hunt and patch the first b insn targeting @symbol_addr.
 * @target_callsite: callsite on where to start scanning for (ptr / fn_ptr)
 * @target_width: how far to scan for (bytes / ptrdiff)
 * @symbol_addr: symbol being called to look for at the site (fn_ptr)
 * @hook_addr: symbol to redirect "b symbol_addr" to (fn_ptr)
 */
static inline int arm64_b_patch(uintptr_t target_callsite, ptrdiff_t target_width, uintptr_t symbol_addr, uintptr_t hook_addr)
{
	return arm64_branch_patch(target_callsite, target_width, symbol_addr, hook_addr, BRANCH_TYPE_B);
}

/**
 * arm64_bl_patch() - hunt and patch the first bl insn targeting @symbol_addr.
 * @target_callsite: callsite on where to start scanning for (ptr / fn_ptr)
 * @target_width: how far to scan for (bytes / ptrdiff)
 * @symbol_addr: symbol being called to look for at the site (fn_ptr)
 * @hook_addr: symbol to redirect "b symbol_addr" to (fn_ptr)
 */
static inline int arm64_bl_patch(uintptr_t target_callsite, ptrdiff_t target_width, uintptr_t symbol_addr, uintptr_t hook_addr)
{
	return arm64_branch_patch(target_callsite, target_width, symbol_addr, hook_addr, BRANCH_TYPE_BL);
}

static inline int arm64_bl_patch_save(uintptr_t target_callsite, ptrdiff_t target_width, uintptr_t symbol_addr, uintptr_t hook_addr, struct arm64_branch_patch_site *site)
{
	return arm64_branch_patch_record(target_callsite, target_width, symbol_addr, hook_addr, BRANCH_TYPE_BL, site);
}

/**
 * arm64_b_or_bl_patch() - hunt and patch the first 'b' or 'bl' insn targeting @symbol_addr.
 * @target_callsite: callsite on where to start scanning for (ptr / fn_ptr)
 * @target_width: how far to scan for (bytes / ptrdiff)
 * @symbol_addr: symbol being called to look for at the site (fn_ptr)
 * @hook_addr: symbol to redirect "b symbol_addr" to (fn_ptr)
 */
static inline int arm64_b_or_bl_patch(uintptr_t target_callsite, ptrdiff_t target_width, uintptr_t symbol_addr, uintptr_t hook_addr)
{
	return arm64_branch_patch(target_callsite, target_width, symbol_addr, hook_addr, BRANCH_TYPE_B_OR_BL);
}

#endif // __KSU_H_ARM64_BL_PATCH
