#ifdef __aarch64__

#include <linux/cred.h>
#include <linux/delay.h>
#include <linux/err.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/task_stack.h>
#include <linux/security.h>
#include <asm/cpufeature.h>
#include <asm/syscall.h>

#include "feature/adb_root.h"
#include "feature/sucompat.h"
#include "feature/sulog.h"
#include "hook/arm64/branch_insn.h"
#include "hook/direct_hook.h"
#include "hook/lsm_hook.h"
#include "hook/setuid_hook.h"
#include "hook/syscall_event_bridge.h"
#include "hook/syscall_hook.h"
#include "hook/tp_marker.h"
#include "infra/symbol_resolver.h"
#include "klog.h" // IWYU pragma: keep
#include "runtime/ksud_boot.h"

#define AARCH64_INSN_B_SELF 0x14000000U

// declared as data: taking the address of a function would yield a CFI jump table entry
extern const u32 ksu_stub_faccessat[];
extern const u32 ksu_stub_newfstatat[];
extern const u32 ksu_stub_execveat_common[];
extern const u32 ksu_stub_exec_slow_site[];
extern const u32 ksu_stub_exec_cold[];
extern const u32 ksu_stub_exec_orig[];

enum ksu_direct_mode {
    KSU_DIRECT_NONE,
    KSU_DIRECT_INSN,
    KSU_DIRECT_TABLE,
};

enum ksu_direct_site {
    SITE_FACCESSAT,
    SITE_NEWFSTATAT,
    SITE_EXECVE,
    SITE_EXECVEAT,
    SITE_EXEC_SLOW,
    SITE_COUNT,
};

static DEFINE_MUTEX(direct_hook_lock);
static enum ksu_direct_mode direct_mode;
static bool exec_hooked;
static bool path_hooked;
static bool setresuid_in_table;
static bool module_pinned;

static struct arm64_branch_patch_site direct_sites[SITE_COUNT];
static struct arm64_branch_patch_site exec_orig_site;

ksu_do_execveat_common_fn ksu_orig_do_execveat_common;
atomic_t ksu_cold_inflight = ATOMIC_INIT(0);

// The stubs branch here once a marked task got -ENOENT or -EACCES for su, or
// when the path could not be read with pagefaults disabled.
noinline __used long ksu_cold_faccessat(long ret)
{
    atomic_inc(&ksu_cold_inflight);
    ret = ksu_retry_path_sucompat(__NR_faccessat, task_pt_regs(current), ret);
    atomic_dec(&ksu_cold_inflight);
    return ret;
}

noinline __used long ksu_cold_newfstatat(long ret)
{
    atomic_inc(&ksu_cold_inflight);
    ret = ksu_retry_path_sucompat(__NR_newfstatat, task_pt_regs(current), ret);
    atomic_dec(&ksu_cold_inflight);
    return ret;
}

static int __nocfi ksu_task_fix_setuid(struct cred *new, const struct cred *old, int flags);

static struct ksu_lsm_hook task_fix_setuid_hook =
    KSU_LSM_HOOK_INIT(task_fix_setuid, "cap_task_fix_setuid", ksu_task_fix_setuid, 0);

// Runs before commit_creds(), so current_cred() is still the caller's old one
static int __nocfi ksu_task_fix_setuid(struct cred *new, const struct cred *old, int flags)
{
    int (*orig)(struct cred *, const struct cred *, int) = READ_ONCE(task_fix_setuid_hook.original);
    int ret = orig(new, old, flags);

    if (ret || flags != LSM_SETID_RES || !ksu_task_marked(current))
        return ret;

    atomic_inc(&ksu_cold_inflight);
    ksu_handle_setresuid(old->uid.val, new->uid.val);
    atomic_dec(&ksu_cold_inflight);
    return 0;
}

#define KSU_TABLE_HOOK(name)                                                                                           \
    static long __nocfi ksu_table_##name(const struct pt_regs *regs)                                                   \
    {                                                                                                                  \
        if (!ksu_task_marked(current))                                                                                 \
            return ksu_syscall_orig(__NR_##name)(regs);                                                                \
        return ksu_hook_##name(__NR_##name, regs);                                                                     \
    }

KSU_TABLE_HOOK(setresuid)
KSU_TABLE_HOOK(faccessat)
KSU_TABLE_HOOK(newfstatat)
KSU_TABLE_HOOK(execve)
KSU_TABLE_HOOK(execveat)

static int table_hook(int nr, syscall_fn_t fn)
{
    if (!ksu_syscall_table)
        return -ENOENT;

    ksu_syscall_table_hook(nr, fn, NULL);
    if (READ_ONCE(ksu_syscall_table[nr]) == fn)
        return 0;

    ksu_syscall_table_unhook(nr);
    return -EIO;
}

static int table_hook_pair(int nr1, syscall_fn_t fn1, int nr2, syscall_fn_t fn2)
{
    int ret = table_hook(nr1, fn1);

    if (ret)
        return ret;
    ret = table_hook(nr2, fn2);
    if (ret)
        ksu_syscall_table_unhook(nr1);
    return ret;
}

// A task can sleep below a table hook, and nothing tracks when it returns
static int pin_module(void)
{
    if (module_pinned)
        return 0;
    if (!try_module_get(THIS_MODULE))
        return -ENODEV;
    module_pinned = true;
    return 0;
}

static bool want_exec_hook(void)
{
    return ksu_su_compat_enabled || ksu_adb_root_is_enabled() || ksu_sulog_is_enabled() || !ksu_boot_completed;
}

static int refresh_table(bool path, bool exec)
{
    int ret = 0;

    if (path && !path_hooked) {
        ret = table_hook_pair(__NR_faccessat, ksu_table_faccessat, __NR_newfstatat, ksu_table_newfstatat);
        if (ret)
            return ret;
    } else if (!path && path_hooked) {
        ksu_syscall_table_unhook(__NR_faccessat);
        ksu_syscall_table_unhook(__NR_newfstatat);
    }
    path_hooked = path;

    if (exec && !exec_hooked) {
        ret = table_hook_pair(__NR_execve, ksu_table_execve, __NR_execveat, ksu_table_execveat);
        if (ret)
            return ret;
    } else if (!exec && exec_hooked) {
        ksu_syscall_table_unhook(__NR_execve);
        ksu_syscall_table_unhook(__NR_execveat);
    }
    exec_hooked = exec;
    return 0;
}

static int refresh_insn(bool path, bool exec, bool log_exec)
{
    struct arm64_branch_patch_site *sites[SITE_COUNT];
    const bool want[SITE_COUNT] = {
        [SITE_FACCESSAT] = path, [SITE_NEWFSTATAT] = path,    [SITE_EXECVE] = exec,
        [SITE_EXECVEAT] = exec,  [SITE_EXEC_SLOW] = log_exec,
    };
    int i, ret;

    for (i = 0; i < SITE_COUNT; i++)
        sites[i] = &direct_sites[i];

    ret = arm64_branch_set_sites(sites, want, SITE_COUNT);
    path_hooked = direct_sites[SITE_FACCESSAT].patched;
    exec_hooked = direct_sites[SITE_EXECVE].patched;
    return ret;
}

static int refresh_locked(void)
{
    bool path = ksu_su_compat_enabled;
    bool exec = want_exec_hook();

    // init's children keep its mark until their first exec is seen, so marks
    // go stale while exec is not hooked
    if (exec && !exec_hooked)
        ksu_mark_running_process();

    if (direct_mode == KSU_DIRECT_TABLE)
        return refresh_table(path, exec);
    return refresh_insn(path, exec, ksu_sulog_is_enabled());
}

int ksu_direct_hook_refresh(void)
{
    int ret = 0;

    mutex_lock(&direct_hook_lock);
    if (direct_mode != KSU_DIRECT_NONE)
        ret = refresh_locked();
    mutex_unlock(&direct_hook_lock);

    if (ret)
        pr_err("direct_hook: refresh failed: %d\n", ret);
    return ret;
}

static int __init prepare_ret_site(enum ksu_direct_site id, const char *name, const u32 *stub)
{
    uintptr_t callsite;
    int ret = arm64_branch_find_ret(find_kernel_symbol_exact(name), &callsite);

    if (!ret)
        ret = arm64_branch_prepare(&direct_sites[id], callsite, (uintptr_t)stub, false);
    if (ret)
        pr_warn("direct_hook: no usable ret in %s: %d\n", name, ret);
    return ret;
}

static int __init prepare_bl_site(enum ksu_direct_site id, const char *name, uintptr_t callee)
{
    uintptr_t callsite;
    int ret = arm64_branch_find_bl(find_kernel_symbol_exact(name), callee, &callsite);

    if (!ret)
        ret = arm64_branch_prepare(&direct_sites[id], callsite, (uintptr_t)ksu_stub_execveat_common, true);
    if (ret)
        pr_warn("direct_hook: no usable call in %s: %d\n", name, ret);
    return ret;
}

static int __init init_insn_mode(void)
{
    static const char *const callee_name[] = { "do_execveat_common" };
    struct arm64_branch_patch_site *orig_site = &exec_orig_site;
    const bool enable = true;
    unsigned long callee = 0;
    int ret;

    // the stubs read user memory with ldtr, which always faults while the
    // software PAN keeps TTBR0 pointed at the empty page table
    if (system_uses_ttbr0_pan())
        return -EOPNOTSUPP;
    if (!ksu_syscall_table)
        return -ENOENT;

    ret = prepare_ret_site(SITE_FACCESSAT, "__arm64_sys_faccessat", ksu_stub_faccessat);
    if (ret)
        return ret;
    ret = prepare_ret_site(SITE_NEWFSTATAT, "__arm64_sys_newfstatat", ksu_stub_newfstatat);
    if (ret)
        return ret;

    ret = ksu_lookup_kernel_symbols(callee_name, &callee, 1);
    if (ret < 0)
        return ret;
    if (!callee)
        return -ENOENT;
    ret = prepare_bl_site(SITE_EXECVE, "__arm64_sys_execve", callee);
    if (ret)
        return ret;
    ret = prepare_bl_site(SITE_EXECVEAT, "__arm64_sys_execveat", callee);
    if (ret)
        return ret;
    ret = arm64_branch_prepare(&direct_sites[SITE_EXEC_SLOW], (uintptr_t)ksu_stub_exec_slow_site,
                               (uintptr_t)ksu_stub_exec_cold, false);
    if (ret)
        return ret;

    ret = arm64_branch_prepare(&exec_orig_site, (uintptr_t)ksu_stub_exec_orig, callee, false);
    if (ret)
        return ret;
    if (exec_orig_site.orig_insn != AARCH64_INSN_B_SELF)
        return -EINVAL;
    ksu_orig_do_execveat_common = (ksu_do_execveat_common_fn)callee;
    ret = arm64_branch_set_sites(&orig_site, &enable, 1);
    if (ret)
        return ret;

    direct_mode = KSU_DIRECT_INSN;
    ret = refresh_locked();
    if (ret) {
        refresh_insn(false, false, false);
        direct_mode = KSU_DIRECT_NONE;
    }
    return ret;
}

static int __init init_table_mode(void)
{
    int ret = pin_module();

    if (ret)
        return ret;

    direct_mode = KSU_DIRECT_TABLE;
    ret = refresh_locked();
    if (ret) {
        refresh_table(false, false);
        direct_mode = KSU_DIRECT_NONE;
    }
    return ret;
}

static int __init init_setresuid(void)
{
    int ret;

    // set before the hook is published, other CPUs may call it right away
    task_fix_setuid_hook.original = ksu_resolve_symbol_for_functable_hook("cap_task_fix_setuid");
    ret = task_fix_setuid_hook.original ? ksu_lsm_hook(&task_fix_setuid_hook) : -ENOENT;
    if (!ret)
        return 0;

    pr_warn("direct_hook: no task_fix_setuid hook: %d, using the syscall table\n", ret);
    ret = pin_module();
    if (!ret)
        ret = table_hook(__NR_setresuid, ksu_table_setresuid);
    setresuid_in_table = !ret;
    return ret;
}

static void exit_setresuid(void)
{
    if (setresuid_in_table)
        ksu_syscall_table_unhook(__NR_setresuid);
    else
        ksu_lsm_unhook(&task_fix_setuid_hook);
    setresuid_in_table = false;
}

int __init ksu_direct_hook_init(void)
{
    int ret;

    mutex_lock(&direct_hook_lock);
    ret = init_setresuid();
    if (ret)
        goto out;

    ret = init_insn_mode();
    if (ret) {
        pr_warn("direct_hook: cannot patch call sites: %d, using the syscall table\n", ret);
        ret = init_table_mode();
    }
    if (ret)
        exit_setresuid();

out:
    mutex_unlock(&direct_hook_lock);
    if (ret)
        pr_err("direct_hook: unavailable: %d\n", ret);
    else
        pr_info("direct_hook: active, mode %d\n", direct_mode);
    return ret;
}

static void synchronize_text_users(void)
{
#ifdef CONFIG_TASKS_RCU
    synchronize_rcu_tasks();
#else
    synchronize_rcu();
#endif
}

void __exit ksu_direct_hook_exit(void)
{
    int i;

    mutex_lock(&direct_hook_lock);
    if (direct_mode == KSU_DIRECT_NONE) {
        mutex_unlock(&direct_hook_lock);
        return;
    }

    if (direct_mode == KSU_DIRECT_TABLE) {
        refresh_table(false, false);
    } else if (refresh_insn(false, false, false)) {
        // one site that somebody else changed must not keep the others patched
        for (i = 0; i < SITE_COUNT; i++) {
            if (arm64_branch_unpatch(&direct_sites[i]))
                pr_alert("direct_hook: site %d still points into the module!\n", i);
        }
    }
    exit_setresuid();
    direct_mode = KSU_DIRECT_NONE;
    mutex_unlock(&direct_hook_lock);

    // The first wait drains the stubs, and with them every task about to enter
    // a C handler. The last one covers the return path of those handlers.
    synchronize_text_users();
    while (atomic_read(&ksu_cold_inflight))
        msleep(10);
    synchronize_text_users();
    ksu_unmark_all_process();
    pr_info("direct_hook: removed\n");
}

#endif /* __aarch64__ */
