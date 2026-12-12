#include <linux/anon_inodes.h>
#include <linux/err.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/pid.h>
#include <linux/slab.h>
#include <linux/syscalls.h>
#include <linux/uaccess.h>
#include <linux/kernelsu.h>
#include <linux/version.h>

#include "uapi/supercall.h"
#include "supercall/internal.h"
#include "klog.h" // IWYU pragma: keep
#include "manager/manager_identity.h"
#include "policy/allowlist.h"
#include "selinux/selinux.h"
#include "feature/kernel_umount.h"
#include "ksu.h"

#define KSU_DRIVER_PERMISSION_SU_SESSION (1UL << 0)

struct ksu_driver_context {
    unsigned long permissions;
};

static int anon_ksu_release(struct inode *inode, struct file *filp)
{
    kfree(filp->private_data);
    pr_info("ksu fd released\n");
    return 0;
}

static long anon_ksu_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
    if (current_user_ns() != &init_user_ns)
        return -EPERM;
    return ksu_supercall_handle_ioctl(filp, cmd, (void __user *)arg);
}

static const struct file_operations anon_ksu_fops = {
    .owner = THIS_MODULE,
    .unlocked_ioctl = anon_ksu_ioctl,
    .compat_ioctl = anon_ksu_ioctl,
    .release = anon_ksu_release,
};

static int ksu_install_fd_with_permissions(unsigned int fd_flags, unsigned long permissions)
{
    struct ksu_driver_context *context;
    struct file *filp;
    const char *name;
    int fd;

    context = kzalloc(sizeof(*context), GFP_KERNEL);
    if (!context)
        return -ENOMEM;

    context->permissions = permissions;
    name = permissions & KSU_DRIVER_PERMISSION_SU_SESSION ? "[ksu_driver_su]" : "[ksu_driver]";

    fd = get_unused_fd_flags(fd_flags);
    if (fd < 0) {
        pr_err("ksu_install_fd: failed to get unused fd\n");
        kfree(context);
        return fd;
    }

    filp = anon_inode_getfile(name, &anon_ksu_fops, context, O_RDWR);
    if (IS_ERR(filp)) {
        pr_err("ksu_install_fd: failed to create anon inode file\n");
        put_unused_fd(fd);
        kfree(context);
        return PTR_ERR(filp);
    }

    fd_install(fd, filp);
    pr_info("ksu fd installed: %d for pid %d\n", fd, current->pid);
    return fd;
}

int ksu_install_fd(void)
{
    return ksu_install_fd_with_permissions(O_CLOEXEC, 0);
}

int ksu_install_su_fd(void)
{
    // This descriptor must be installed after the exec into ksud.
    return ksu_install_fd_with_permissions(O_CLOEXEC, KSU_DRIVER_PERMISSION_SU_SESSION);
}

bool ksu_is_su_session_fd(const struct file *filp)
{
    const struct ksu_driver_context *context = filp->private_data;

    return context && (context->permissions & KSU_DRIVER_PERMISSION_SU_SESSION);
}

/* Handle the KowSU driver handshake without entering the reboot path. */
int ksu_reboot_request(int magic1, int magic2, unsigned int cmd, int __user *out)
{
	int fd;

	if (magic1 != KSU_INSTALL_MAGIC1 || magic2 != KSU_INSTALL_MAGIC2 || cmd)
		return -ENOIOCTLCMD;
	if (!smp_load_acquire(&ksu_policy_ready) || current_user_ns() != &init_user_ns ||
	    !(uid_eq(current_uid(), GLOBAL_ROOT_UID) || is_manager() ||
	      ksu_is_allow_uid_for_current(current_uid().val)))
		return -EPERM;

	fd = ksu_install_fd();
	if (fd < 0)
		return fd;
	if (put_user(fd, out)) {
		__close_fd(current->files, fd);
		return -EFAULT;
	}
	return 0;
}

void ksu_setresuid_done(uid_t old_uid)
{
	uid_t uid = current_uid().val;

	if (!smp_load_acquire(&ksu_policy_ready) || current_user_ns() != &init_user_ns || uid == old_uid)
		return;
	if (old_uid == 0 && is_manager()) {
		ksu_install_fd();
		return;
	}
	ksu_handle_umount(old_uid, uid);
}

void ksu_finish_exec(bool su_session)
{
	if (!smp_load_acquire(&ksu_policy_ready) || current_user_ns() != &init_user_ns)
		return;
	if (su_session)
		ksu_install_su_fd();
	else if (is_manager())
		/* The Manager's native daemon is executed with close-on-exec fds. */
		ksu_install_fd();
}
