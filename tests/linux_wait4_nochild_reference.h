/* SPDX-License-Identifier: GPL-2.0-only
 * Exact kernel_wait4 body from gregkh/linux at
 * 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d, kernel/exit.c.
 *
 * This header is a C FRONT-END reference in an explicitly EMPTY-child model.
 * The kernel task/wait scheduler is not built or executed. do_wait is the
 * documented empty-child result (-ECHILD); no copyout is expected.
 * The only body change is an added static storage specifier. Preprocessor
 * aliases supply fixture-local names and LP64 C types around the exact body.
 */
#ifndef HEPTAKERNEL_WAIT4_NOCHILD_REFERENCE_H
#define HEPTAKERNEL_WAIT4_NOCHILD_REFERENCE_H
#include <stdint.h>
#include <limits.h>
#include <stddef.h>

_Static_assert(sizeof(int) == 4 && INT_MIN == (-2147483647 - 1), "32-bit Linux int");
_Static_assert(sizeof(long) == 8 && sizeof(void *) == 8, "LP64 host");
/* The isolated fixture owns these macro names; remove any host-header spelling. */
#undef EINVAL
#undef ESRCH
#undef EFAULT
#undef WNOHANG
#undef WUNTRACED
#undef WEXITED
#undef WCONTINUED
#undef __WNOTHREAD
#undef __WALL
#undef __WCLONE
#define EINVAL 22
#define ESRCH 3
#define EFAULT 14
#define WNOHANG 0x00000001
#define WUNTRACED 0x00000002
#define WEXITED 0x00000004
#define WCONTINUED 0x00000008
#define __WNOTHREAD 0x20000000
#define __WALL 0x40000000
#define __WCLONE 0x80000000
enum pid_type { PIDTYPE_PID, PIDTYPE_TGID, PIDTYPE_PGID, PIDTYPE_SID, PIDTYPE_MAX };
struct pid { unsigned identity; };
struct rusage;
struct wait_opts {
    enum pid_type wo_type;
    struct pid *wo_pid;
    int wo_flags;
    void *wo_info;
    int wo_stat;
    struct rusage *wo_rusage;
};
static struct pid pinned_pid_one = {1};
static uint64_t pinned_empty_wait_calls, pinned_forbidden_copyouts;
static struct pid *pinned_find_get_pid(int32_t value)
{
    return value == 1 ? &pinned_pid_one : NULL;
}
static struct pid *pinned_get_task_pid(void *task, enum pid_type type)
{
    (void)task; (void)type;
    return &pinned_pid_one;
}
static void pinned_put_pid(struct pid *value) { (void)value; }
static long pinned_empty_do_wait(struct wait_opts *wo)
{
    (void)wo;
    ++pinned_empty_wait_calls;
    return -10;
}
static int pinned_forbidden_put_user(int value, int *address)
{
    (void)value; (void)address;
    ++pinned_forbidden_copyouts;
    return 1;
}
#define pid_t int32_t
#define __user
#define kernel_wait4 pinned_linux_kernel_wait4
#define current ((void *)0)
#define find_get_pid pinned_find_get_pid
#define get_task_pid pinned_get_task_pid
#define put_pid pinned_put_pid
#define do_wait pinned_empty_do_wait
#define put_user pinned_forbidden_put_user

static long kernel_wait4(pid_t upid, int __user *stat_addr, int options,
		  struct rusage *ru)
{
	struct wait_opts wo;
	struct pid *pid = NULL;
	enum pid_type type;
	long ret;

	if (options & ~(WNOHANG|WUNTRACED|WCONTINUED|
			__WNOTHREAD|__WCLONE|__WALL))
		return -EINVAL;

	/* -INT_MIN is not defined */
	if (upid == INT_MIN)
		return -ESRCH;

	if (upid == -1)
		type = PIDTYPE_MAX;
	else if (upid < 0) {
		type = PIDTYPE_PGID;
		pid = find_get_pid(-upid);
	} else if (upid == 0) {
		type = PIDTYPE_PGID;
		pid = get_task_pid(current, PIDTYPE_PGID);
	} else /* upid > 0 */ {
		type = PIDTYPE_PID;
		pid = find_get_pid(upid);
	}

	wo.wo_type	= type;
	wo.wo_pid	= pid;
	wo.wo_flags	= options | WEXITED;
	wo.wo_info	= NULL;
	wo.wo_stat	= 0;
	wo.wo_rusage	= ru;
	ret = do_wait(&wo);
	put_pid(pid);
	if (ret > 0 && stat_addr && put_user(wo.wo_stat, stat_addr))
		ret = -EFAULT;

	return ret;
}

#undef pid_t
#undef __user
#undef kernel_wait4
#undef current
#undef find_get_pid
#undef get_task_pid
#undef put_pid
#undef do_wait
#undef put_user
#undef EINVAL
#undef ESRCH
#undef EFAULT
#undef WNOHANG
#undef WUNTRACED
#undef WEXITED
#undef WCONTINUED
#undef __WNOTHREAD
#undef __WALL
#undef __WCLONE
#endif
