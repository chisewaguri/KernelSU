#ifndef __KSU_H_TP_MARKER
#define __KSU_H_TP_MARKER

#include <linux/sched.h>
#include <linux/thread_info.h>

// Keep KSU marks separate from the syscall flag shared by all tracepoint users
#define TIF_KSU_SYSCALL_TRACEPOINT_REDIRECT 62
// Next exec has to reach the C handler whatever its path is. Set on init and
// inherited by its children, which drop it with their first exec.
#define TIF_KSU_EXEC_SLOW 61
// Set while a handler replays an exec, which must not be handled again
#define TIF_KSU_EXEC_BYPASS 60

// False when the syscalls are hooked directly. The marks above are maintained
// either way, the syscall tracepoint flag only when this is set.
extern bool ksu_tracepoint_active;

static inline bool ksu_task_marked(struct task_struct *t)
{
    return test_tsk_thread_flag(t, TIF_KSU_SYSCALL_TRACEPOINT_REDIRECT);
}

void ksu_mark_task(struct task_struct *t, bool mark);
void ksu_unmark_current(void);
void ksu_mark_all_process(void);
void ksu_unmark_all_process(void);
void ksu_mark_running_process(void);

int ksu_get_task_mark(pid_t pid);
int ksu_set_task_mark(pid_t pid, bool mark);

void ksu_tp_marker_lock(unsigned long *flags);
void ksu_tp_marker_unlock(unsigned long *flags);
void ksu_set_only_listener_locked(bool only_listener);

#endif
