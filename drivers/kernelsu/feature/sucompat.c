// SPDX-License-Identifier: GPL-2.0-only
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/kernelsu.h>
#include <linux/namei.h>
#include <linux/uaccess.h>

#include "policy/allowlist.h"
#include "policy/app_profile.h"
#include "policy/feature.h"
#include "runtime/ksud.h"
#include "manager/manager_identity.h"
#include "selinux/selinux.h"
#include "ksu.h"

#define SU_PATH "/system/bin/su"
#define SH_PATH "/system/bin/sh"

static bool ksu_su_compat_enabled = true;

static int su_compat_get(u64 *value)
{
	*value = READ_ONCE(ksu_su_compat_enabled);
	return 0;
}

static int su_compat_set(u64 value)
{
	WRITE_ONCE(ksu_su_compat_enabled, value != 0);
	return 0;
}

static const struct ksu_feature_handler su_compat_handler = {
	.feature_id = KSU_FEATURE_SU_COMPAT,
	.name = "su_compat",
	.get_handler = su_compat_get,
	.set_handler = su_compat_set,
};

void __init ksu_sucompat_init(void)
{
	ksu_register_feature_handler(&su_compat_handler);
}

static bool ksu_su_allowed(void)
{
	return smp_load_acquire(&ksu_policy_ready) &&
	       current_user_ns() == &init_user_ns &&
	       READ_ONCE(ksu_su_compat_enabled) &&
	       (is_manager() || ksu_is_allow_uid_for_current(current_uid().val));
}

int ksu_su_exec(struct filename **name)
{
	struct filename *replacement;
	const struct cred *old;
	struct path daemon;
	int ret;

	if (strcmp((*name)->name, SU_PATH) || !ksu_su_allowed())
		return 0;

	old = override_creds(ksu_cred);
	ret = kern_path(KSUD_PATH, LOOKUP_FOLLOW, &daemon);
	revert_creds(old);
	if (ret)
		return ret;
	path_put(&daemon);

	replacement = getname_kernel(KSUD_PATH);
	if (IS_ERR(replacement))
		return PTR_ERR(replacement);

	ret = escape_with_root_profile();
	if (ret) {
		putname(replacement);
		return ret;
	}

	putname(*name);
	*name = replacement;
	return 1;
}

int ksu_user_path_at(int dfd, const char __user *name, unsigned int flags,
		     struct path *path)
{
	char buf[sizeof(SU_PATH)];

	if (ksu_su_allowed() &&
	    strncpy_from_user(buf, name, sizeof(buf)) == sizeof(buf) - 1 &&
	    !strcmp(buf, SU_PATH))
		return kern_path(SH_PATH, flags, path);

	return user_path_at(dfd, name, flags, path);
}

void ksu_init_exec(const struct filename *name)
{
	if (smp_load_acquire(&ksu_policy_ready) && task_tgid_nr(current) != 1 &&
	    uid_eq(current_uid(), GLOBAL_ROOT_UID) &&
	    !strcmp(name->name, KSUD_PATH) && is_init(current_cred()))
		escape_to_root_for_init();
}
