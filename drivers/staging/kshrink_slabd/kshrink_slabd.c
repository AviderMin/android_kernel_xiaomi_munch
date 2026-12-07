// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2024 Xiaomi Ltd.
 */
#define pr_fmt(fmt) "shrink_async: " fmt

#include <linux/swap.h>
#include <linux/proc_fs.h>
#include <linux/gfp.h>
#include <linux/types.h>
#include <linux/cpufreq.h>
#include <linux/freezer.h>
#include <linux/wait.h>
#include <linux/errno.h>
#include <linux/time.h>
#include <linux/stat.h>
#include <linux/init.h>
#include <linux/kthread.h>
#include <linux/memcontrol.h>
#include <linux/sched.h>
#include <linux/sched/loadavg.h>
#include <linux/sched/stat.h>
#include <linux/module.h>
#include <linux/kshrink_slabd.h>

#define SHRINK_SLABD_NAME "kshrink_slabd"

static struct task_struct *shrink_slabd_tsk;
static bool async_shrink_slabd_setup;
static wait_queue_head_t shrink_slabd_wait;

static struct async_slabd_parameter {
	struct mem_cgroup *shrink_slabd_memcg;
	gfp_t shrink_slabd_gfp_mask;
	atomic_t shrink_slabd_runnable;
	int shrink_slabd_nid;
	int priority;
} asp;

static inline bool is_shrink_slabd_task(struct task_struct *tsk)
{
	return shrink_slabd_tsk && (shrink_slabd_tsk->pid == tsk->pid);
}

static bool wakeup_shrink_slabd(gfp_t gfp_mask, int nid,
				struct mem_cgroup *memcg,
				int priority)
{
	if (atomic_read(&asp.shrink_slabd_runnable) == 1)
		return false;

	if (memcg && !css_tryget_online(&memcg->css))
		return false;

	if (atomic_cmpxchg(&asp.shrink_slabd_runnable, 0, 2) != 0) {
		if (memcg)
			css_put(&memcg->css);
		return false;
	}

	asp.shrink_slabd_gfp_mask = gfp_mask;
	asp.shrink_slabd_nid = nid;
	asp.shrink_slabd_memcg = memcg;
	asp.priority = priority;
	atomic_set_release(&asp.shrink_slabd_runnable, 1);

	wake_up_interruptible(&shrink_slabd_wait);

	return true;
}

static void set_async_slabd_cpus(void)
{
	struct cpumask mask;
	struct cpumask prime_mask;
	pg_data_t *pgdat = NODE_DATA(0);
	unsigned int cpu = 0, cpufreq_max_tmp = 0;
	bool found_max = false;
	static bool set_slabd_cpus_success;

	if (likely(set_slabd_cpus_success))
		return;

	cpumask_clear(&prime_mask);
	for_each_possible_cpu(cpu) {
		struct cpufreq_policy *policy = cpufreq_cpu_get(cpu);

		if (!policy)
			continue;

		if (policy->cpuinfo.max_freq >= cpufreq_max_tmp) {
			cpufreq_max_tmp = policy->cpuinfo.max_freq;
			cpumask_copy(&prime_mask, policy->related_cpus);
			found_max = true;
		}
		cpufreq_cpu_put(policy);
	}

	if (!found_max)
		return;

	cpumask_copy(&mask, cpumask_of_node(pgdat->node_id));
	cpumask_andnot(&mask, &mask, &prime_mask);

	if (!cpumask_empty(&mask)) {
		set_cpus_allowed_ptr(shrink_slabd_tsk, &mask);
		set_slabd_cpus_success = true;
	}
}

static int kshrink_slabd_func(void *p)
{
	struct mem_cgroup *memcg;
	gfp_t gfp_mask;
	int nid, priority;

	current->flags |= PF_MEMALLOC | PF_KSWAPD;
	set_freezable();

	asp.shrink_slabd_gfp_mask = 0;
	asp.shrink_slabd_nid = 0;
	asp.shrink_slabd_memcg = NULL;
	atomic_set(&asp.shrink_slabd_runnable, 0);
	asp.priority = 0;

	while (!kthread_should_stop()) {
		wait_event_freezable(shrink_slabd_wait,
				     atomic_read_acquire(&asp.shrink_slabd_runnable) == 1 ||
				     kthread_should_stop());

		if (kthread_should_stop())
			break;

		set_async_slabd_cpus();

		nid = asp.shrink_slabd_nid;
		gfp_mask = asp.shrink_slabd_gfp_mask;
		priority = asp.priority;
		memcg = asp.shrink_slabd_memcg;

		shrink_slab(gfp_mask, nid, memcg, priority);

		if (memcg)
			css_put(&memcg->css);
		atomic_set_release(&asp.shrink_slabd_runnable, 0);
	}
	current->flags &= ~(PF_MEMALLOC | PF_KSWAPD);

	return 0;
}

bool should_shrink_slabd_async(gfp_t gfp_mask, int nid,
			       struct mem_cgroup *memcg, int priority)
{
	static unsigned long prev_jiffies;
	unsigned long curr_jiffies;
	unsigned long diff_jiffies;

	if (unlikely(!async_shrink_slabd_setup))
		return false;

	if (is_shrink_slabd_task(current))
		return false;

	curr_jiffies = jiffies;
	diff_jiffies = curr_jiffies - prev_jiffies;
	if (diff_jiffies < HZ)
		return false;

	prev_jiffies = curr_jiffies;
	return wakeup_shrink_slabd(gfp_mask, nid, memcg, priority);
}

static int __init shrink_async_init(void)
{
	init_waitqueue_head(&shrink_slabd_wait);

	shrink_slabd_tsk = kthread_run(kshrink_slabd_func, NULL, SHRINK_SLABD_NAME);
	if (IS_ERR_OR_NULL(shrink_slabd_tsk)) {
		pr_err("Failed to start shrink_slabd on node 0\n");
		shrink_slabd_tsk = NULL;
		return -ENOMEM;
	}

	async_shrink_slabd_setup = true;
	pr_info("kshrink_slabd init succeed!\n");
	return 0;
}

module_init(shrink_async_init);

MODULE_LICENSE("GPL v2");
