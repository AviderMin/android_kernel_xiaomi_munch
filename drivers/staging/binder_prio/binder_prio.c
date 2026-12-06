// SPDX-License-Identifier: GPL-2.0
#include <linux/binder_prio.h>
#include <linux/module.h>
#include <linux/sched/prio.h>
#include <linux/sched/rt.h>
#include <linux/string.h>
#include <uapi/linux/android/binder.h>
#include <uapi/linux/sched/types.h>

/* For vendor.qti.hardware.display.composer-service */
static uint __read_mostly set_rt_hwc;
module_param(set_rt_hwc, uint, 0644);
#ifdef CONFIG_BINDER_PRIO_DEBUG
static uint __read_mostly debug;
module_param(debug, uint, 0644);
#endif

static unsigned int home_saved_policy = SCHED_NORMAL;
static int home_saved_prio = 120;

static const char * const task_name[] = {
	"com.miui.home",
	".globallauncher",  /* com.mi.android.globallauncher */
	"ndroid.systemui",  /* com.android.systemui */
	"cameraserver",
	"rsonalassistant",  /* com.miui.personalassistant */
};

static inline bool bp_fair_policy(unsigned int policy)
{
	return policy == SCHED_NORMAL || policy == SCHED_BATCH;
}

static inline bool bp_rt_policy(unsigned int policy)
{
	return policy == SCHED_FIFO || policy == SCHED_RR;
}

static int to_userspace_prio(unsigned int policy, int kernel_priority)
{
	if (bp_fair_policy(policy))
		return PRIO_TO_NICE(kernel_priority);
	else
		return MAX_USER_RT_PRIO - 1 - kernel_priority;
}

static bool set_binder_rt_task(struct task_struct *from_task,
			       struct task_struct *to_task,
			       unsigned int flags)
{
	int i;

	if (from_task && to_task && !(flags & TF_ONE_WAY)) {
		const char *from_task_comm = from_task->comm;
		const char *from_task_gl_comm = from_task->group_leader->comm;

		if (!bp_rt_policy(from_task->policy)) {
			if (set_rt_hwc &&
			    !strncmp(from_task_gl_comm, "composer-servic", strlen("composer-servic")))
				goto yes_and_exit;
			return false;
		}

		if (!strncmp(from_task_gl_comm, "com.miui.home", strlen("com.miui.home")) &&
		    !strncmp(from_task_comm, "RenderThread", strlen("RenderThread")) &&
		    !strncmp(to_task->comm, "surfaceflinger", strlen("surfaceflinger")))
			goto yes_and_exit;
		if (!strncmp(from_task_gl_comm, "surfaceflinger", strlen("surfaceflinger")) &&
		    !strncmp(from_task_comm, "passBlur", strlen("passBlur")))
			goto yes_and_exit;
		if (!strncmp(from_task_gl_comm, "cameraserver", strlen("cameraserver")) &&
		    !strncmp(from_task_comm, "C3Dev-", strlen("C3Dev-")) &&
		    strstr(from_task_comm, "-ReqQ"))
			goto yes_and_exit;
		/*
		 * `wmshell.main` and `wmshell.splashscreen` threads are defined in
		 * `com.android.wm.shell.dagger.WMShellConcurrencyModule` in the Android source code.
		 */
		if (!strncmp(from_task_comm, "wmshell.main", strlen("wmshell.main")) ||
		    !strncmp(from_task_comm, "ll.splashscreen", strlen("ll.splashscreen")))
			goto yes_and_exit;
		if (from_task->pid == from_task->tgid) {
			for (i = 0; i < ARRAY_SIZE(task_name); i++)
				if (strncmp(from_task_comm, task_name[i], strlen(task_name[i])) == 0)
					goto yes_and_exit;
		}

		return false;

yes_and_exit:
#ifdef CONFIG_BINDER_PRIO_DEBUG
		if (debug)
			pr_info("binder_prio: %s: tid: %d, from_task: %s, from_task_gl: %s; to_task: %s\n",
				__func__, from_task->pid,
				from_task->comm, from_task->group_leader->comm, to_task->comm);
#endif
		return true;
	}
	return false;
}

bool binder_prio_skip_rt_to_normal(struct task_struct *task)
{
	return task && bp_rt_policy(task->policy);
}

void binder_prio_set_priority(struct task_struct *from_task,
			      struct task_struct *to_task,
			      unsigned int flags,
			      unsigned int node_policy,
			      int node_prio,
			      struct task_struct *task)
{
	struct sched_param params;
	unsigned int policy = node_policy;
	int prio = node_prio;

	if (set_binder_rt_task(from_task, to_task, flags)) {
		policy = SCHED_FIFO;
		prio = 98;
	}
	if (bp_rt_policy(policy) && task->policy != policy) {
		params.sched_priority = to_userspace_prio(policy, prio);
		sched_setscheduler_nocheck(task, policy | SCHED_RESET_ON_FORK, &params);
	}
}

void binder_prio_trans(struct task_struct *target_tsk,
		       unsigned int *target_def_policy,
		       int *target_def_prio,
		       bool has_sync_stack)
{
	if (!target_tsk || !target_def_policy || !target_def_prio)
		return;

	if (strncmp(target_tsk->comm, "surfaceflinger", strlen("surfaceflinger")) == 0) {
		if (has_sync_stack) {
			*target_def_policy = SCHED_FIFO;
			*target_def_prio = 98;
		}
	} else if (strncmp(target_tsk->comm, "com.miui.home", strlen("com.miui.home")) == 0) {
		if (bp_rt_policy(target_tsk->policy)) {
			if (!bp_rt_policy(*target_def_policy)) {
				home_saved_policy = *target_def_policy;
				home_saved_prio = *target_def_prio;
				*target_def_policy = SCHED_FIFO;
				*target_def_prio = 98;
			}
		} else {
			if (bp_rt_policy(*target_def_policy)) {
				*target_def_policy = home_saved_policy;
				*target_def_prio = home_saved_prio;
			}
		}
	}
}
