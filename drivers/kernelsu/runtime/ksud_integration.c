#include "manager/manager_observer.h"
#include <asm/current.h>
#include <linux/compat.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/version.h>
#include <linux/input-event-codes.h>
#include <linux/printk.h>
#include <linux/types.h>
#include <linux/uio.h>
#include <linux/uaccess.h>
#include <linux/kernelsu.h>
#include <linux/mutex.h>

#include "policy/allowlist.h"
#include "klog.h" // IWYU pragma: keep
#include "runtime/ksud.h"
#include "runtime/ksud_boot.h"
#include "policy/feature.h"
#include "ksu.h"
#include "manager/throne_tracker.h"
#include "selinux/selinux.h"

static const char KERNEL_SU_RC[] =
	"\n"

	"on post-fs-data\n"
	"    start logd\n"
	// We should wait for the post-fs-data finish
	"    exec " KERNEL_SU_CONTEXT " root -- " KSUD_PATH " post-fs-data\n"
	"\n"

	"on nonencrypted\n"
	"    exec " KERNEL_SU_CONTEXT " root -- " KSUD_PATH " services\n"
	"\n"

	"on property:vold.decrypt=trigger_restart_framework\n"
	"    exec " KERNEL_SU_CONTEXT " root -- " KSUD_PATH " services\n"
	"\n"

	"on property:sys.boot_completed=1\n"
	"    exec " KERNEL_SU_CONTEXT " root -- " KSUD_PATH " boot-completed\n"
	"\n"

	"\n";

static DEFINE_MUTEX(post_fs_data_lock);
static bool boot_exec_pending = true;
static atomic_t safe_mode_presses = ATOMIC_INIT(0);
static bool watch_volume_key = true;
static bool init_rc_done;

void on_post_fs_data(void)
{
	static bool done;

	mutex_lock(&post_fs_data_lock);
	if (smp_load_acquire(&ksu_policy_ready) && !done) {
		const struct cred *old = override_creds(ksu_cred);

		ksu_load_allow_list();
		ksu_observer_init();
		revert_creds(old);
		track_throne(false);
		WRITE_ONCE(watch_volume_key, false);
		done = true;
	}
	mutex_unlock(&post_fs_data_lock);
}

void ksu_boot_exec(const char *filename, const char __user *arg1)
{
	char stage[16];

	if (!READ_ONCE(boot_exec_pending))
		return;
	if (task_tgid_nr(current) == 1) {
		if (IS_ERR_OR_NULL(arg1) ||
		    strncpy_from_user(stage, arg1, sizeof(stage)) <= 0)
			return;
		if (!smp_load_acquire(&ksu_policy_ready) &&
		    ((!strcmp(filename, "/system/bin/init") &&
		     !strncmp(stage, "second_stage", sizeof(stage))) ||
		    (!strcmp(filename, "/init") &&
		     !strncmp(stage, "--second-stage", sizeof(stage))))) {
			if (apply_kernelsu_rules() || setup_ksu_cred())
				return;
			cache_sid();
			smp_store_release(&ksu_policy_ready, true);
			ksu_feature_apply_forced();
		}
	} else if (uid_eq(current_uid(), GLOBAL_ROOT_UID) &&
		   task_ppid_nr(current) == 1 &&
		   strstarts(filename, "/system/bin/app_process")) {
		on_post_fs_data();
		WRITE_ONCE(boot_exec_pending, false);
	}
}

size_t ksu_init_rc_extra_size(const struct path *file_path)
{
	char path[64];
	const char *name;

	if (task_tgid_nr(current) != 1 || READ_ONCE(init_rc_done) ||
	    !smp_load_acquire(&ksu_policy_ready) ||
	    !d_is_reg(file_path->dentry))
		return 0;

	name = d_path(file_path, path, sizeof(path));
	if (IS_ERR(name) || strcmp(name, "/system/etc/init/atrace.rc"))
		return 0;

	return sizeof(KERNEL_SU_RC) - 1;
}

ssize_t ksu_read_init_rc(struct file *file, char __user *buf, size_t count,
			loff_t *pos)
{
	size_t len;
	loff_t offset;

	if (!count)
		return 0;

	len = ksu_init_rc_extra_size(&file->f_path);
	if (!len)
		return 0;

	offset = *pos - i_size_read(file_inode(file));
	if (offset < 0 || offset >= (loff_t)len)
		return 0;

	count = min(count, len - (size_t)offset);
	if (copy_to_user(buf, KERNEL_SU_RC + offset, count))
		return -EFAULT;

	*pos += count;
	if ((size_t)offset + count == len)
		WRITE_ONCE(init_rc_done, true);
	return count;
}

ssize_t ksu_readv_init_rc(struct file *file, struct iov_iter *iter, loff_t *pos)
{
	size_t len, count;
	loff_t offset;

	len = ksu_init_rc_extra_size(&file->f_path);
	if (!len)
		return 0;

	offset = *pos - i_size_read(file_inode(file));
	if (offset < 0 || offset >= (loff_t)len)
		return 0;

	count = copy_to_iter(KERNEL_SU_RC + offset, len - (size_t)offset, iter);
	*pos += count;
	if ((size_t)offset + count == len)
		WRITE_ONCE(init_rc_done, true);
	return count;
}

void ksu_input_event(unsigned int type, unsigned int code, int value)
{
	if (READ_ONCE(watch_volume_key) && type == EV_KEY &&
	    code == KEY_VOLUMEDOWN && value == 1)
		atomic_inc(&safe_mode_presses);
}

bool ksu_is_safe_mode(void)
{
	WRITE_ONCE(watch_volume_key, false);
	return atomic_read(&safe_mode_presses) >= 3;
}
