/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_EXTEND_RECLAIM_H
#define _LINUX_EXTEND_RECLAIM_H

#ifdef CONFIG_EXTEND_RECLAIM
void extend_reclaim_tune_scan_type(int *pscan_type);
#else
static inline void extend_reclaim_tune_scan_type(int *pscan_type)
{
}
#endif

#endif /* _LINUX_EXTEND_RECLAIM_H */
