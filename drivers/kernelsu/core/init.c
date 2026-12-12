// SPDX-License-Identifier: GPL-2.0-only
#include <linux/cred.h>
#include <linux/kernelsu.h>
#include <linux/module.h>

#include "feature/kernel_umount.h"
#include "feature/shell_su_adb_only.h"
#include "feature/sulog.h"
#include "include/ksu.h"
#include "policy/allowlist.h"
#include "policy/feature.h"
#include "manager/throne_tracker.h"
#include "runtime/ksud_boot.h"
#include "selinux/selinux.h"
#include "supercall/supercall.h"

struct cred *ksu_cred;
bool ksu_policy_ready;
bool ksu_late_loaded;
bool allow_shell;
bool ksu_no_custom_rc;
bool ksu_module_mounted;
bool ksu_boot_completed;

void on_module_mounted(void)
{
	WRITE_ONCE(ksu_module_mounted, true);
}

void on_boot_completed(void)
{
	WRITE_ONCE(ksu_boot_completed, true);
}

bool ksu_is_fastbootd_requested(void)
{
	return false;
}

extern void ksu_sucompat_init(void);

static int __init kernelsu_init(void)
{
	ksu_cred = prepare_kernel_cred(NULL);
	if (!ksu_cred)
		return -ENOMEM;

	ksu_feature_init();
	ksu_sulog_init();
	ksu_shell_su_adb_only_init();
	ksu_kernel_umount_init();
	ksu_sucompat_init();
	ksu_allowlist_init();
	ksu_throne_tracker_init();
	return 0;
}

module_init(kernelsu_init);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("KowSU for NijikaX");
