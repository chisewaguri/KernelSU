/* SPDX-License-Identifier: GPL-2.0-only */
#include <linux/linkage.h>
#include <linux/version.h>
#include <asm/assembler.h>

#include "ksu_asm_offsets.h"

/* "/system/bin/su\0" as two overlapping little endian words, at +0 and +7 */
#define SU_PATH_HEAD	0x2f6d65747379732f	/* "/system/" */
#define SU_PATH_TAIL	0x0075732f6e69622f	/* "/bin/su\0" */

	.macro	ksu_uaccess_extable, insn, fixup
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 0, 0)
	_asm_extable_uaccess	\insn, \fixup
#else
	_asm_extable	\insn, \fixup
#endif
	.endm

/*
 * Reached from the patched "ret" of a path syscall: x0 is its result, x30
 * still points at its caller. Only x9-x17 may be clobbered.
 *
 * Pagefaults stay disabled around the user reads, so a stub never sleeps and
 * synchronize_rcu_tasks() alone proves that nobody is left inside. A fault
 * goes to the C handler, which can sleep and read the path again.
 */
	.macro	ksu_path_ret_stub, name, cold
SYM_CODE_START(\name)
	cmn	w0, #KSU_ENOENT
	ccmn	w0, #KSU_EACCES, #4, ne
	b.eq	.Lfailed_\@
	ret

.Lfailed_\@:
	mrs	x9, sp_el0
	ldr	x10, [x9, #KSU_TSK_TI_FLAGS]
	tbnz	x10, #KSU_TIF_MARK, .Lmarked_\@
	ret

.Lmarked_\@:
	tbnz	x10, #KSU_TIF_32BIT, .Lout_\@
	ldr	x11, [x9, #KSU_TSK_STACK]
	ldr	x13, [x11, #KSU_STACK_USER_X1]
	/* bit 55 picks TTBR1, whatever the tag in the top byte says */
	tbnz	x13, #55, .Lout_\@

	ldr	w14, [x9, #KSU_TSK_PAGEFAULT_DISABLED]
	add	w15, w14, #1
	str	w15, [x9, #KSU_TSK_PAGEFAULT_DISABLED]

.Lhead_\@:
	ldtr	x16, [x13]
	mov_q	x17, SU_PATH_HEAD
	cmp	x16, x17
	b.ne	.Lmiss_\@
.Ltail_\@:
	ldtr	x16, [x13, #7]
	mov_q	x17, SU_PATH_TAIL
	cmp	x16, x17
	b.ne	.Lmiss_\@

.Lcold_\@:
	str	w14, [x9, #KSU_TSK_PAGEFAULT_DISABLED]
	b	\cold

.Lmiss_\@:
	str	w14, [x9, #KSU_TSK_PAGEFAULT_DISABLED]
.Lout_\@:
	ret

	ksu_uaccess_extable	.Lhead_\@, .Lcold_\@
	ksu_uaccess_extable	.Ltail_\@, .Lcold_\@
SYM_CODE_END(\name)
	.endm

	.text
	.align	6
	ksu_path_ret_stub	ksu_stub_faccessat, ksu_cold_faccessat
	.align	6
	ksu_path_ret_stub	ksu_stub_newfstatat, ksu_cold_newfstatat

/*
 * Replaces the callee of "bl do_execveat_common": x0-x6 are its arguments and
 * have to survive, x1 is the struct filename.
 */
	.align	6
SYM_CODE_START(ksu_stub_execveat_common)
	mrs	x9, sp_el0
	ldr	x10, [x9, #KSU_TSK_TI_FLAGS]
	tbz	x10, #KSU_TIF_MARK, .Lexec_orig
	tbnz	x10, #KSU_TIF_EXEC_BYPASS, .Lexec_orig

	/* becomes "b .Lexec_cold" while sulog records every root exec */
SYM_INNER_LABEL(ksu_stub_exec_slow_site, SYM_L_GLOBAL)
	tbnz	x10, #KSU_TIF_EXEC_SLOW, .Lexec_cold

	/* carry out means IS_ERR_OR_NULL(x1) */
	sub	x11, x1, #1
	cmn	x11, #1, lsl #12
	b.cs	.Lexec_orig

	ldr	x12, [x1, #KSU_FILENAME_NAME]
	ldur	x13, [x12, #7]
	mov_q	x14, SU_PATH_TAIL
	cmp	x13, x14
	b.ne	.Lexec_orig
	ldr	x13, [x12]
	mov_q	x14, SU_PATH_HEAD
	cmp	x13, x14
	b.ne	.Lexec_orig

.Lexec_cold:
SYM_INNER_LABEL(ksu_stub_exec_cold, SYM_L_GLOBAL)
	b	ksu_cold_execveat_common

	/* becomes "b do_execveat_common" before any call site is redirected */
.Lexec_orig:
SYM_INNER_LABEL(ksu_stub_exec_orig, SYM_L_GLOBAL)
	b	.
SYM_CODE_END(ksu_stub_execveat_common)
