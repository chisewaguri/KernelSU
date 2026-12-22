#include "linux/compiler.h"
#include "linux/cred.h"
#include "linux/jump_label.h"
#include "linux/printk.h"
#include "selinux/selinux.h"
#include <asm/syscall.h>
#include <linux/fcntl.h>
#include <linux/ptrace.h>
#include <linux/static_key.h>

#include "arch.h"
#include "klog.h" // IWYU pragma: keep
#include "hook/tp_marker.h"
#include "feature/sucompat.h"
#include "hook/setuid_hook.h"
#include "policy/app_profile.h"
#include "runtime/ksud.h"
#include "sulog/event.h"
#include "hook/direct_hook.h"
#include "hook/syscall_hook.h"
#include "hook/syscall_event_bridge.h"
#include "feature/adb_root.h"
#include "preinit/preinit.h"

static int ksu_handle_init_mark_tracker(const char __user **filename_user)
{
    char path[64];
    unsigned long addr;
    const char __user *fn;
    long ret;

    if (unlikely(!filename_user))
        return 0;

    addr = untagged_addr((unsigned long)*filename_user);
    fn = (const char __user *)addr;
    ret = strncpy_from_user(path, fn, sizeof(path));
    if (ret < 0)
        return 0;

    path[sizeof(path) - 1] = '\0';
    if (unlikely(strcmp(path, KSUD_PATH) == 0)) {
        escape_to_root_for_init();
    } else if (likely(strstr(path, "/app_process") == NULL && strstr(path, "/adbd") == NULL &&
                      strstr(path, "/stub_zygote") == NULL)) {
        ksu_unmark_current();
    }

    return 0;
}

long __nocfi ksu_hook_newfstatat(int orig_nr, const struct pt_regs *regs)
{
    if (!ksu_su_compat_enabled)
        return ksu_syscall_orig(orig_nr)(regs);

    return ksu_handle_stat_sucompat(orig_nr, (struct pt_regs *)regs);
}

long __nocfi ksu_hook_faccessat(int orig_nr, const struct pt_regs *regs)
{
    if (!ksu_su_compat_enabled)
        return ksu_syscall_orig(orig_nr)(regs);

    return ksu_handle_faccessat_sucompat(orig_nr, (struct pt_regs *)regs);
}

DEFINE_STATIC_KEY_TRUE(ksud_execve_key);

void ksu_stop_ksud_execve_hook()
{
    static_branch_disable(&ksud_execve_key);
}

static long __nocfi ksu_hook_execve_common(int orig_nr, const struct pt_regs *regs, bool execveat)
{
    const char __user **filename_user =
        execveat ? (const char __user **)&PT_REGS_PARM2(regs) : (const char __user **)&PT_REGS_SYSCALL_PARM1(regs);
    const char __user *const __user *argv_user = execveat ? (const char __user *const __user *)PT_REGS_PARM3(regs) :
                                                            (const char __user *const __user *)PT_REGS_PARM2(regs);
    bool current_is_init = is_init(current_cred());
    struct ksu_sulog_pending_event *pending_root_execve = NULL;
    long ret;

    if (static_branch_unlikely(&ksud_execve_key)) {
        if (execveat) {
            ksu_execveat_hook_ksud(regs);
        } else {
            ksu_execve_hook_ksud(regs);
        }
    }

    /*
     * Newer Android releases' init execs selinux_setup with execveat()
     * rather than execve(). Only an AT_EMPTY_PATH exec of an fd has no
     * path for preinit to swap.
     */
    if (unlikely(current->pid == 1) && (!execveat || !(PT_REGS_PARM5(regs) & AT_EMPTY_PATH)) &&
        ksu_preinit_handle_execve(filename_user, argv_user, orig_nr, (struct pt_regs *)regs, &ret))
        return ret;

    if (current_euid().val == 0)
        pending_root_execve = ksu_sulog_capture_root_execve(*filename_user, argv_user, GFP_KERNEL);

    if (current->pid != 1 && current_is_init) {
        ksu_handle_init_mark_tracker(filename_user);
        ret = execveat ? ksu_adb_root_handle_execveat((struct pt_regs *)regs) :
                         ksu_adb_root_handle_execve((struct pt_regs *)regs);
        if (ret) {
            pr_err("adb root failed: %ld\n", ret);
        }
    } else if (ksu_su_compat_enabled) {
        ret = ksu_handle_execve_sucompat(orig_nr, (struct pt_regs *)regs);
        ksu_sulog_emit_pending(pending_root_execve, ret, GFP_KERNEL);
        return ret;
    }

    ret = ksu_syscall_orig(orig_nr)(regs);
    ksu_sulog_emit_pending(pending_root_execve, ret, GFP_KERNEL);
    return ret;
}

long __nocfi ksu_hook_execve(int orig_nr, const struct pt_regs *regs)
{
    return ksu_hook_execve_common(orig_nr, regs, false);
}

long __nocfi ksu_hook_execveat(int orig_nr, const struct pt_regs *regs)
{
    return ksu_hook_execve_common(orig_nr, regs, true);
}

#ifdef __aarch64__
// Stands in for do_execveat_common() when its stub finds something to do: the
// path is su, sulog wants every root exec, or TIF_KSU_EXEC_SLOW is set. Owns
// @filename like the original does.
noinline __used int __nocfi ksu_cold_execveat_common(int fd, struct filename *filename, struct ksu_user_arg_ptr argv,
                                                     struct ksu_user_arg_ptr envp, int flags)
{
    struct pt_regs *regs = task_pt_regs(current);
    int nr = regs->syscallno;
    bool execveat = nr == __NR_execveat;
    const char __user **filename_user =
        execveat ? (const char __user **)&PT_REGS_PARM2(regs) : (const char __user **)&PT_REGS_SYSCALL_PARM1(regs);
    const char __user *const __user *argv_user = argv.ptr.native;
    struct ksu_sulog_pending_event *pending_root_execve = NULL;
    bool current_is_init;
    bool replayed = false;
    long ret;

    atomic_inc(&ksu_cold_inflight);
    current_is_init = is_init(current_cred());

    if (IS_ERR_OR_NULL(filename) || (nr != __NR_execve && !execveat))
        goto do_exec;

    if (static_branch_unlikely(&ksud_execve_key)) {
        if (execveat)
            ksu_execveat_hook_ksud(regs);
        else
            ksu_execve_hook_ksud(regs);
    }

    if (unlikely(current->pid == 1) && !(flags & AT_EMPTY_PATH)) {
        set_thread_flag(TIF_KSU_EXEC_BYPASS);
        replayed = ksu_preinit_handle_execve(filename_user, argv_user, nr, regs, &ret);
        clear_thread_flag(TIF_KSU_EXEC_BYPASS);
        if (replayed)
            goto out_putname;
    }

    if (current_euid().val == 0)
        pending_root_execve = ksu_sulog_capture_root_execve(*filename_user, argv_user, GFP_KERNEL);

    if (current->pid != 1 && current_is_init) {
        ksu_handle_init_mark_tracker(filename_user);
        ret = execveat ? ksu_adb_root_handle_execveat(regs) : ksu_adb_root_handle_execve(regs);
        if (ret)
            pr_err("adb root failed: %ld\n", ret);
        // adb root moves the environment
        envp.ptr.native =
            (const char __user *const __user *)(execveat ? PT_REGS_SYSCALL_PARM4(regs) : PT_REGS_PARM3(regs));
    } else if (ksu_su_compat_enabled && !strcmp(filename->name, "/system/bin/su")) {
        set_thread_flag(TIF_KSU_EXEC_BYPASS);
        replayed = ksu_try_execve_sucompat(regs, execveat, true, &ret);
        clear_thread_flag(TIF_KSU_EXEC_BYPASS);
        if (replayed)
            goto out_putname;
    }

do_exec:
    ret = ksu_orig_do_execveat_common(fd, filename, argv, envp, flags);
    goto out;

out_putname:
    putname(filename);
out:
    ksu_sulog_emit_pending(pending_root_execve, ret, GFP_KERNEL);
    // init's child may try another path after a failed exec
    if (current->pid != 1 && (ret >= 0 || !current_is_init))
        clear_thread_flag(TIF_KSU_EXEC_SLOW);
    atomic_dec(&ksu_cold_inflight);
    return ret;
}
#endif

long __nocfi ksu_hook_setresuid(int orig_nr, const struct pt_regs *regs)
{
    uid_t old_uid = current_uid().val;
    long ret = ksu_syscall_orig(orig_nr)(regs);

    if (ret < 0)
        return ret;

    ksu_handle_setresuid(old_uid, current_uid().val);
    return ret;
}
