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
#include <linux/version.h>
#include <linux/cpu.h>
#include <linux/kallsyms.h>
#include <linux/sizes.h>
#include <linux/uaccess.h>
#include <asm/insn.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
#include <asm/text-patching.h>
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 14, 0)
#include <asm/patching.h>
#endif

#include "klog.h" // IWYU pragma: keep
#include "hook/arm64/branch_insn.h"

#define ARM64_INSN_RET		0xd65f03c0U
#define ARM64_FUNC_SCAN_MAX	SZ_64K

#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 2, 0)
__weak s32 aarch64_get_branch_offset(u32 insn)
{
	// 26-bit signed relative jump offset
	// FC, D, E, F, so 3
	s32 imm26 = insn & 0x03FFFFFF;

	// in case of backward jumps
	if (imm26 & 0x02000000)
		imm26 |= 0xFC000000;

	// 4-byte word count to byte delta
	return imm26 * 4;
}
#endif

static int arm64_branch_patch_insns(void *addrs[], uint32_t insns[], int cnt)
{
	int res;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 13, 0)
	cpus_read_lock();
#endif
	res = aarch64_insn_patch_text(addrs, insns, cnt);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 13, 0)
	cpus_read_unlock();
#endif
	return res;
}

static int arm64_branch_read_insn(uintptr_t addr, uint32_t *insn)
{
	return copy_from_kernel_nofault(insn, (void *)addr, sizeof(*insn)) ? -EFAULT : 0;
}

int arm64_branch_prepare(struct arm64_branch_patch_site *site, uintptr_t callsite, uintptr_t hook_addr, bool link)
{
	const long max_delta = (1L << 25) * sizeof(uint32_t); // 26 bits signed * insn size
	long delta = (long)(hook_addr - callsite);
	int res;

	if (delta < -max_delta || delta >= max_delta) {
		pr_info("%s: callsite 0x%lx to hook 0x%lx out of range! (delta: %ld bytes)\n", __func__, callsite, hook_addr, delta);
		return -ERANGE;
	}

	res = arm64_branch_read_insn(callsite, &site->orig_insn);
	if (res)
		return res;

	site->callsite = callsite;
	site->new_insn = aarch64_insn_gen_branch_imm(callsite, hook_addr, link ? AARCH64_INSN_BRANCH_LINK : AARCH64_INSN_BRANCH_NOLINK);
	site->patched = false;
	return 0;
}

int arm64_branch_set_sites(struct arm64_branch_patch_site *const sites[], const bool want[], int cnt)
{
	struct arm64_branch_patch_site *changed[ARM64_BRANCH_BATCH_MAX];
	void *addrs[ARM64_BRANCH_BATCH_MAX];
	uint32_t insns[ARM64_BRANCH_BATCH_MAX];
	uint32_t cur;
	int i, n = 0, res;

	if (cnt > ARM64_BRANCH_BATCH_MAX)
		return -EINVAL;

	might_sleep();

	for (i = 0; i < cnt; i++) {
		struct arm64_branch_patch_site *site = sites[i];
		uint32_t expected = want[i] ? site->orig_insn : site->new_insn;

		if (!site->callsite || site->patched == want[i])
			continue;

		res = arm64_branch_read_insn(site->callsite, &cur);
		if (res)
			return res;
		if (cur != expected) {
			pr_err("%s: 0x%lx holds 0x%08x, expected 0x%08x\n", __func__, site->callsite, cur, expected);
			return -EBUSY;
		}

		changed[n] = site;
		addrs[n] = (void *)site->callsite;
		insns[n] = want[i] ? site->new_insn : site->orig_insn;
		n++;
	}

	if (!n)
		return 0;

	res = arm64_branch_patch_insns(addrs, insns, n);

	// a failed batch may have been written partially, so trust the text only
	for (i = 0; i < n; i++) {
		if (arm64_branch_read_insn(changed[i]->callsite, &cur))
			cur = 0;
		changed[i]->patched = cur == changed[i]->new_insn;
		if (cur != insns[i] && !res)
			res = -EIO;
	}

	pr_info("%s: wrote %d insn(s), ret: %d\n", __func__, n, res);
	return res;
}

static int arm64_branch_func_range(uintptr_t func, uintptr_t *end)
{
	unsigned long size = 0, offset = 0;

	if (!func || !kallsyms_lookup_size_offset(func, &size, &offset))
		return -ENOENT;
	if (offset || !size || size > ARM64_FUNC_SCAN_MAX)
		return -EINVAL;

	*end = func + size;
	return 0;
}

int arm64_branch_find_ret(uintptr_t func, uintptr_t *callsite)
{
	uintptr_t addr, end, target, found = 0;
	uint32_t insn;
	int res = arm64_branch_func_range(func, &end);

	if (res)
		return res;

	for (addr = func; addr < end; addr += sizeof(insn)) {
		res = arm64_branch_read_insn(addr, &insn);
		if (res)
			return res;

		if (insn == ARM64_INSN_RET) {
			if (found)
				return -EINVAL;
			found = addr;
		} else if (aarch64_insn_is_ret(insn) || aarch64_insn_is_ret_auth(insn)) {
			return -EINVAL;
		} else if (aarch64_insn_is_b(insn)) {
			target = addr + aarch64_get_branch_offset(insn);
			if (target < func || target >= end)
				return -EINVAL;
		}
	}

	if (!found)
		return -EINVAL;

	*callsite = found;
	return 0;
}

int arm64_branch_find_bl(uintptr_t func, uintptr_t symbol_addr, uintptr_t *callsite)
{
	uintptr_t addr, end, found = 0;
	uint32_t insn;
	int res = arm64_branch_func_range(func, &end);

	if (res)
		return res;

	for (addr = func; addr < end; addr += sizeof(insn)) {
		res = arm64_branch_read_insn(addr, &insn);
		if (res)
			return res;
		if (!aarch64_insn_is_bl(insn) || addr + aarch64_get_branch_offset(insn) != symbol_addr)
			continue;
		if (found)
			return -EINVAL;
		found = addr;
	}

	if (!found)
		return -ENOENT;

	*callsite = found;
	return 0;
}

int arm64_branch_patch_record(uintptr_t target_callsite, ptrdiff_t target_width, uintptr_t symbol_addr, uintptr_t hook_addr, uint8_t type, struct arm64_branch_patch_site *site)
{
	struct arm64_branch_patch_site tmp = { 0 };
	struct arm64_branch_patch_site *sites[] = { &tmp };
	const bool want[] = { true };
	uintptr_t curr_addr;
	uint32_t raw_instruction; // arm64 wordsize
	bool is_b, is_bl;
	int res;

	if (!target_callsite || !symbol_addr) {
		pr_info("%s: no callsite or symbol addr specified!\n", __func__);
		return -EINVAL;
	}

	if (type < BRANCH_TYPE_B || type > BRANCH_TYPE_B_OR_BL)
		return -EINVAL;

	might_sleep();

	for (curr_addr = target_callsite; curr_addr < target_callsite + target_width; curr_addr += sizeof(uint32_t)) {
		if (arm64_branch_read_insn(curr_addr, &raw_instruction))
			continue;

		// aarch64_insn_is_##abbr, arch/arm64/include/asm/insn.h
		is_b = (type & BRANCH_TYPE_B) && aarch64_insn_is_b(raw_instruction);
		is_bl = (type & BRANCH_TYPE_BL) && aarch64_insn_is_bl(raw_instruction);
		if (!is_b && !is_bl)
			continue;

		if (curr_addr + aarch64_get_branch_offset(raw_instruction) != symbol_addr)
			continue;

		pr_info("%s: found call site at 0x%lx\n", __func__, curr_addr);

		res = arm64_branch_prepare(&tmp, curr_addr, hook_addr, is_bl);
		if (res)
			return res;

		res = arm64_branch_set_sites(sites, want, 1);
		pr_info("%s: patched callsite: 0x%lx ret: %d\n", __func__, curr_addr, res);
		if (!res && site)
			*site = tmp;
		return res;
	}

	pr_info("%s: callsite instruction not found!\n", __func__);
	return -ENOENT;
}

int arm64_branch_unpatch(struct arm64_branch_patch_site *site)
{
	struct arm64_branch_patch_site *sites[] = { site };
	const bool want[] = { false };
	int res;

	if (!site || !site->patched || !site->callsite)
		return 0;

	res = arm64_branch_set_sites(sites, want, 1);
	pr_info("%s: restored callsite: 0x%lx ret: %d\n", __func__, site->callsite, res);
	if (!res)
		memset(site, 0, sizeof(*site));

	return res;
}
