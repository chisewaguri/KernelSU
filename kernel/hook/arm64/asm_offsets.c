// SPDX-License-Identifier: GPL-2.0-only
// Compiled to assembly only, Kbuild turns the output into ksu_asm_offsets.h
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/kbuild.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/thread_info.h>
#include <asm/memory.h>

#include "hook/tp_marker.h"

int main(void)
{
    DEFINE(KSU_ENOENT, ENOENT);
    DEFINE(KSU_EACCES, EACCES);
    BLANK();
    DEFINE(KSU_TIF_32BIT, TIF_32BIT);
    DEFINE(KSU_TIF_MARK, TIF_KSU_SYSCALL_TRACEPOINT_REDIRECT);
    DEFINE(KSU_TIF_EXEC_SLOW, TIF_KSU_EXEC_SLOW);
    DEFINE(KSU_TIF_EXEC_BYPASS, TIF_KSU_EXEC_BYPASS);
    BLANK();
    DEFINE(KSU_TSK_TI_FLAGS, offsetof(struct task_struct, thread_info.flags));
    DEFINE(KSU_TSK_STACK, offsetof(struct task_struct, stack));
    DEFINE(KSU_TSK_PAGEFAULT_DISABLED, offsetof(struct task_struct, pagefault_disabled));
    BLANK();
    // task_pt_regs(current)->regs[1], relative to current->stack
    DEFINE(KSU_STACK_USER_X1, THREAD_SIZE - sizeof(struct pt_regs) + offsetof(struct pt_regs, regs[1]));
    DEFINE(KSU_FILENAME_NAME, offsetof(struct filename, name));
    return 0;
}
