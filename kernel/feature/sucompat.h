#ifndef __KSU_H_SUCOMPAT
#define __KSU_H_SUCOMPAT
#include <asm/ptrace.h>
#include <linux/types.h>

extern bool ksu_su_compat_enabled;

void ksu_sucompat_init(void);
void ksu_sucompat_exit(void);

// Handler functions exported for hook_manager
long ksu_handle_faccessat_sucompat(int orig_nr, struct pt_regs *regs);
long ksu_handle_stat_sucompat(int orig_nr, struct pt_regs *regs);
long ksu_handle_execve_sucompat(int orig_nr, struct pt_regs *regs);

// @is_su: the caller already knows that the path is su
bool ksu_try_execve_sucompat(struct pt_regs *regs, bool execveat, bool is_su, long *retp);

#ifdef __aarch64__
// Called after syscall @nr failed with @ret. Returns what userspace should see.
long ksu_retry_path_sucompat(int nr, struct pt_regs *regs, long ret);
#endif

#endif
