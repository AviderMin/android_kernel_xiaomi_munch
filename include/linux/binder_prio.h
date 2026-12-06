/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_BINDER_PRIO_H
#define _LINUX_BINDER_PRIO_H

#include <linux/sched.h>
#include <linux/types.h>

#ifdef CONFIG_BINDER_PRIO
bool binder_prio_skip_rt_to_normal(struct task_struct *task);
void binder_prio_set_priority(struct task_struct *from_task,
			      struct task_struct *to_task,
			      unsigned int flags,
			      unsigned int node_policy,
			      int node_prio,
			      struct task_struct *task);
void binder_prio_trans(struct task_struct *target_tsk,
		       unsigned int *target_def_policy,
		       int *target_def_prio,
		       bool has_sync_stack);
#else
static inline bool binder_prio_skip_rt_to_normal(struct task_struct *task)
{
	return false;
}
static inline void binder_prio_set_priority(struct task_struct *from_task,
					    struct task_struct *to_task,
					    unsigned int flags,
					    unsigned int node_policy,
					    int node_prio,
					    struct task_struct *task)
{
}
static inline void binder_prio_trans(struct task_struct *target_tsk,
				     unsigned int *target_def_policy,
				     int *target_def_prio,
				     bool has_sync_stack)
{
}
#endif

#endif /* _LINUX_BINDER_PRIO_H */
