#include "linux/file.h"
#include "linux/fcntl.h"
#include "linux/namei.h"
#include <linux/compiler_types.h>
#include <linux/preempt.h>
#include <linux/printk.h>
#include <linux/mm.h>
#include <linux/pgtable.h>
#include <linux/uaccess.h>
#include <asm/current.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/types.h>
#include <linux/version.h>
#include <linux/sched/task_stack.h>
#include <linux/ptrace.h>

#include "arch.h"
#include "policy/allowlist.h"
#include "policy/feature.h"
#include "klog.h" // IWYU pragma: keep
#include "runtime/ksud.h"
#include "feature/sucompat.h"
#include "policy/app_profile.h"
#include "hook/direct_hook.h"
#include "hook/syscall_hook.h"
#include "supercall/supercall.h"
#include "sulog/event.h"
#include "sulog/tiny_sulog.h"
#include "ksu.h"
#include "util.h"

#define SU_PATH "/system/bin/su"
#define SH_PATH "/system/bin/sh"

bool ksu_su_compat_enabled __read_mostly = true;

static int su_compat_feature_get(u64 *value)
{
    *value = ksu_su_compat_enabled ? 1 : 0;
    return 0;
}

static int su_compat_feature_set(u64 value)
{
    bool enable = value != 0;
    int ret;

    ksu_su_compat_enabled = enable;
    ret = ksu_direct_hook_refresh();
    // the handlers check the flag themselves, so only enabling can fail
    if (ret && enable) {
        ksu_su_compat_enabled = false;
        return ret;
    }
    pr_info("su_compat: set to %d\n", enable);
    return 0;
}

static const struct ksu_feature_handler su_compat_handler = {
    .feature_id = KSU_FEATURE_SU_COMPAT,
    .name = "su_compat",
    .get_handler = su_compat_feature_get,
    .set_handler = su_compat_feature_set,
};

static char __user *ksud_user_path(void)
{
    static const char ksud_path[] = KSUD_PATH;

    return userspace_stack_buffer(ksud_path, sizeof(ksud_path));
}

static char __user *empty_user_path(void)
{
    return userspace_stack_buffer("", sizeof(""));
}

static const char su_path[] = SU_PATH;

static bool is_ksud_exists()
{
    struct path path;

    if (kern_path(KSUD_PATH, 0, &path) < 0) {
        return false;
    }
    path_put(&path);
    return true;
}

static __always_inline bool ksu_is_user_string_su(const char __user **filename_user)
{
	uintptr_t buf;
	const char su[16] = SU_PATH;

	if (unlikely(!filename_user || !*filename_user))
		return false;

	// sugar prep
	uintptr_t *su_p = (uintptr_t *)su;
	uintptr_t __user *fn_p = (uintptr_t __user *)untagged_addr(*(char **)filename_user);

	// assert /system/bin/su\0 = 15 bytes.
	BUILD_BUG_ON(sizeof(SU_PATH) + 1 != 16);

	/*
	 * it seems this is actually the slowest part, so we peek last word first to speed it up
	 * NOTE: get_user rets EFAULT on err, so if we are copying a pointer
	 * that goes to nothing, we also detect that and ret fast
	 *
	 * first read overreads, reading 8 bytes, "bin/su\0?" /  4 bytes, "su\0?" when we only need 7/3
	 * but this is fine as we are guaranteed alignment, hardware provides trailing garbeg
	 * if it is specially crafted and hits a page guard, we just get EFAULT anyway
	 *
	 * on 64-bit we do this in 2 word compare, 4 on 32-bit, little endian only!
	 *
	 */

#if defined(__aarch64__)
	// last 8 of the 15 bytes, so a path ending right at a page end still matches
	if (get_user(buf, (uintptr_t __user *)((char __user *)fn_p + 7)))
		return false;

	if (likely(buf != *(uintptr_t *)(su + 7)))
		return false;

#elif defined(CONFIG_64BIT)
	if (get_user(buf, &fn_p[1]))
		return false;

	if (likely((buf & 0x00FFFFFFFFFFFFFFUL) != (su_p[1] & 0x00FFFFFFFFFFFFFFUL)))
		return false;

#else
	if (get_user(buf, &fn_p[3]))
		return false;

	if (likely((buf & 0x00FFFFFFUL) != (su_p[3] & 0x00FFFFFFUL)))
		return false;

	if (unlikely(get_user(buf, &fn_p[2])))
		return false;

	if (buf != su_p[2])
		return false;

	if (unlikely(get_user(buf, &fn_p[1])))
		return false;

	if (unlikely(buf != su_p[1]))
		return false;
#endif
	// last word
	if (unlikely(get_user(buf, &fn_p[0])))
		return false;

	if (unlikely(buf != su_p[0]))
		return false;
	
	return true;
}

// Issue path syscall @nr on ksud instead of su. Returns false, with nothing
// changed, if that is not possible.
static bool ksu_redirect_su_path(int nr, struct pt_regs *regs, long *ret)
{
    const char __user **filename_user = (const char __user **)&PT_REGS_PARM2(regs);
    const char __user *orig_filename = *filename_user, *ksud_path;
    const struct cred *old_cred;
    bool redirected = false;

    old_cred = override_creds(ksu_cred);
    if (!is_ksud_exists())
        goto out;

    ksud_path = ksud_user_path();
    if (!ksud_path)
        goto out;

    write_sulog(nr == __NR_faccessat ? 'a' : 's');
    pr_info("%s su->ksud!\n", nr == __NR_faccessat ? "faccessat" : "newfstatat");
    *filename_user = ksud_path;
    *ret = ksu_syscall_orig(nr)(regs);
    *filename_user = orig_filename;
    redirected = true;

out:
    revert_creds(old_cred);
    return redirected;
}

static long ksu_handle_path_sucompat(int orig_nr, struct pt_regs *regs)
{
    long ret;

    if (ksu_is_allow_uid_for_current(current_uid().val) &&
        ksu_is_user_string_su((const char __user **)&PT_REGS_PARM2(regs)) && ksu_redirect_su_path(orig_nr, regs, &ret))
        return ret;

    return ksu_syscall_orig(orig_nr)(regs);
}

long ksu_handle_faccessat_sucompat(int orig_nr, struct pt_regs *regs)
{
    return ksu_handle_path_sucompat(orig_nr, regs);
}

long ksu_handle_stat_sucompat(int orig_nr, struct pt_regs *regs)
{
    return ksu_handle_path_sucompat(orig_nr, regs);
}

#ifdef __aarch64__
long ksu_retry_path_sucompat(int nr, struct pt_regs *regs, long ret)
{
    char path[sizeof(su_path) + 1];
    long len;

    if (!ksu_su_compat_enabled || !ksu_is_allow_uid_for_current(current_uid().val))
        return ret;

    // not untagged: the syscall itself just accepted this pointer, and MTE
    // would refuse it without its tag
    len = strncpy_from_user(path, (const char __user *)PT_REGS_PARM2(regs), sizeof(path));
    if (len != sizeof(su_path) - 1 || memcmp(path, su_path, sizeof(su_path)))
        return ret;

    ksu_redirect_su_path(nr, regs, &ret);
    return ret;
}
#endif

// Run ksud with the root profile instead of su. Returns false if this exec is
// not for su or cannot be redirected, and the caller has to issue it as it is.
bool ksu_try_execve_sucompat(struct pt_regs *regs, bool execveat, bool is_su, long *retp)
{
    const char __user **filename_user =
        execveat ? (const char __user **)&PT_REGS_PARM2(regs) : (const char __user **)&PT_REGS_SYSCALL_PARM1(regs);
    const char __user *const __user *argv_user = execveat ? (const char __user *const __user *)PT_REGS_PARM3(regs) :
                                                            (const char __user *const __user *)PT_REGS_PARM2(regs);
    unsigned long envp = execveat ? PT_REGS_SYSCALL_PARM4(regs) : PT_REGS_PARM3(regs);
    struct ksu_sulog_pending_event *pending_sucompat = NULL;
    long ret, orig_regs[5];
    int su_fd = -1;
    int tmp_fd;
    struct file *ksud_file;
    const struct cred *old_cred;

    if (execveat && ((int)PT_REGS_SYSCALL_PARM1(regs) != AT_FDCWD || (int)PT_REGS_PARM5(regs) != 0))
        return false;

    if (!ksu_is_allow_uid_for_current(current_uid().val))
        return false;

    if (!is_su && !ksu_is_user_string_su(filename_user))
        return false;

    write_sulog('x');
    pr_info("sys_execve su found\n");

    tmp_fd = get_unused_fd_flags(O_CLOEXEC);
    if (tmp_fd < 0) {
        pr_err("alloc tmp fd err: %d\n", tmp_fd);
        return false;
    }

    old_cred = override_creds(ksu_cred);
    ksud_file = filp_open(KSUD_PATH, O_PATH, 0);
    revert_creds(old_cred);
    if (IS_ERR(ksud_file)) {
        pr_err("open ksud err: %ld\n", PTR_ERR(ksud_file));
        put_unused_fd(tmp_fd);
        return false;
    }

    fd_install(tmp_fd, ksud_file);

    pending_sucompat = ksu_sulog_capture_sucompat(*filename_user, argv_user, GFP_KERNEL);
    // execve(file, argv, environ)
    // execveat(fd, file, argv, environ, flags)
    orig_regs[0] = PT_REGS_SYSCALL_PARM1(regs);
    orig_regs[1] = regs->__PT_PARM2_REG;
    orig_regs[2] = regs->__PT_PARM3_REG;
    orig_regs[3] = regs->__PT_SYSCALL_PARM4_REG;
    orig_regs[4] = regs->__PT_PARM5_REG;
    regs->__PT_PARM5_REG = AT_EMPTY_PATH;
    regs->__PT_SYSCALL_PARM4_REG = envp;
    regs->__PT_PARM3_REG = (unsigned long)argv_user;
    regs->__PT_PARM2_REG = empty_user_path();
    PT_REGS_SYSCALL_PARM1(regs) = tmp_fd;

    ret = escape_with_root_profile();
    if (ret) {
        pr_err("escape_with_root_profile failed: %ld\n", ret);
    }
    ksu_sulog_emit_pending(pending_sucompat, ret, GFP_KERNEL);

    ret = ksu_syscall_orig(__NR_execveat)(regs);
    if (ret < 0) {
        ksu_close_fd(tmp_fd);
        PT_REGS_SYSCALL_PARM1(regs) = orig_regs[0];
        regs->__PT_PARM2_REG = orig_regs[1];
        regs->__PT_PARM3_REG = orig_regs[2];
        regs->__PT_SYSCALL_PARM4_REG = orig_regs[3];
        regs->__PT_PARM5_REG = orig_regs[4];
    } else {
        // Only grant the scoped driver capability after the selected root
        // profile has been applied successfully.
        su_fd = ksu_install_su_fd();
        if (su_fd < 0) {
            pr_warn("install su session fd failed: %d\n", su_fd);
        }
    }
    *retp = ret;
    return true;
}

long ksu_handle_execve_sucompat(int orig_nr, struct pt_regs *regs)
{
    long ret;

    if (ksu_try_execve_sucompat(regs, orig_nr == __NR_execveat, false, &ret))
        return ret;
    return ksu_syscall_orig(orig_nr)(regs);
}

// sucompat: permitted process can execute 'su' to gain root access.
void __init ksu_sucompat_init()
{
    if (ksu_register_feature_handler(&su_compat_handler)) {
        pr_err("Failed to register su_compat feature handler\n");
    }
}

void __exit ksu_sucompat_exit()
{
    ksu_unregister_feature_handler(KSU_FEATURE_SU_COMPAT);
}
