#ifndef __KSU_H_DIRECT_HOOK
#define __KSU_H_DIRECT_HOOK

#include <linux/init.h>
#include <linux/types.h>

#ifdef __aarch64__
#include <linux/atomic.h>
#include <linux/compat.h>
#include <linux/fs.h>

// same layout as the one private to fs/exec.c
struct ksu_user_arg_ptr {
#ifdef CONFIG_COMPAT
    bool is_compat;
#endif
    union {
        const char __user *const __user *native;
#ifdef CONFIG_COMPAT
        const compat_uptr_t __user *compat;
#endif
    } ptr;
};

typedef int (*ksu_do_execveat_common_fn)(int fd, struct filename *filename, struct ksu_user_arg_ptr argv,
                                         struct ksu_user_arg_ptr envp, int flags);
extern ksu_do_execveat_common_fn ksu_orig_do_execveat_common;

// tasks inside a C handler, which may sleep there. unload waits for them.
extern atomic_t ksu_cold_inflight;

// Hook the syscalls without the sys_enter tracepoint. On failure nothing is
// left hooked and the caller has to use the tracepoint.
int ksu_direct_hook_init(void);
void ksu_direct_hook_exit(void);

// Patch or restore the call sites after a feature they serve was toggled.
// Does nothing in tracepoint mode.
int ksu_direct_hook_refresh(void);
#else
static inline int ksu_direct_hook_init(void)
{
    return -EOPNOTSUPP;
}
static inline void ksu_direct_hook_exit(void)
{
}
static inline int ksu_direct_hook_refresh(void)
{
    return 0;
}
#endif

#endif
