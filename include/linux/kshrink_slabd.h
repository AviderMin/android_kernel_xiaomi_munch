/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_KSHRINK_SLABD_H
#define _LINUX_KSHRINK_SLABD_H

#include <linux/types.h>
#include <linux/gfp.h>

struct mem_cgroup;

#ifdef CONFIG_KSHRINK_SLABD
bool should_shrink_slabd_async(gfp_t gfp_mask, int nid,
			       struct mem_cgroup *memcg, int priority);
unsigned long shrink_slab(gfp_t gfp_mask, int nid,
			  struct mem_cgroup *memcg, int priority);
#else
static inline bool should_shrink_slabd_async(gfp_t gfp_mask, int nid,
					     struct mem_cgroup *memcg,
					     int priority)
{
	return false;
}
#endif

#endif /* _LINUX_KSHRINK_SLABD_H */
