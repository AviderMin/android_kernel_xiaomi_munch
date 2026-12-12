// SPDX-License-Identifier: GPL-2.0-only
#ifndef _LINUX_KERNELSU_H
#define _LINUX_KERNELSU_H

#include <linux/types.h>

struct file;
struct filename;
struct path;
struct iov_iter;

void ksu_clear_seccomp(void);
void ksu_boot_exec(const char *filename, const char __user *arg1);
int ksu_su_exec(struct filename **name);
void ksu_finish_exec(bool su_session);
int ksu_reboot_request(int magic1, int magic2, unsigned int cmd, int __user *out);
void ksu_setresuid_done(uid_t old_uid);
int ksu_make_mounts_private(struct path *root);
void ksu_init_exec(const struct filename *name);
int ksu_user_path_at(int dfd, const char __user *name, unsigned int flags,
		     struct path *path);
size_t ksu_init_rc_extra_size(const struct path *file_path);
ssize_t ksu_read_init_rc(struct file *file, char __user *buf, size_t count,
			loff_t *pos);
ssize_t ksu_readv_init_rc(struct file *file, struct iov_iter *iter, loff_t *pos);
void ksu_input_event(unsigned int type, unsigned int code, int value);

#endif
