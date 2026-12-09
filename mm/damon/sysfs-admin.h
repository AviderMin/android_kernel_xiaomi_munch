/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _DAMON_SYSFS_ADMIN_H
#define _DAMON_SYSFS_ADMIN_H

#include <linux/init.h>

struct kobject;

int __init damon_sysfs_admin_init(struct kobject *root);

#endif
