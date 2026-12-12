# SPDX-License-Identifier: GPL-2.0-only
# KOWX712/KernelSU 5d2d39aec1bc (30000 + 2795 upstream commits).
obj-$(CONFIG_KSU) += kernelsu.o

kernelsu-y := core/init.o feature/kernel_umount.o feature/shell_su_adb_only.o \
	      feature/sucompat.o feature/sulog.o infra/event_queue.o \
	      infra/su_mount_ns.o manager/apk_sign.o \
	      manager/pkg_observer.o manager/throne_tracker.o policy/allowlist.o \
	      policy/app_profile.o policy/feature.o policy/uid_policy.o \
	      runtime/ksud_integration.o \
	      selinux/rules.o selinux/selinux.o selinux/sepolicy.o \
	      sulog/event.o sulog/fd.o sulog/tiny_sulog.o \
	      supercall/dispatch.o supercall/perm.o supercall/supercall.o

KSU_DIR := $(srctree)/$(src)
ccflags-y += -I$(KSU_DIR) -I$(KSU_DIR)/include
ccflags-y += -I$(srctree)/security/selinux -I$(srctree)/security/selinux/include
ccflags-y += -I$(objtree)/security/selinux
ccflags-y += -DKSU_VERSION=32795 -DKSU_IS_PR_BUILD=0
ccflags-y += -DKSU_PACKAGE_NAME=\"com.kowx712.supermanager\"
ccflags-y += -DEXPECTED_SIZE=0x375
ccflags-y += -DEXPECTED_HASH=\"484fcba6e6c43b1fb09700633bf2fb4758f13cb0b2f4457b80d075084b26c588\"
ccflags-y += -Wno-strict-prototypes -Wno-declaration-after-statement

$(addprefix $(obj)/,$(kernelsu-y)): $(objtree)/security/selinux/flask.h

$(objtree)/security/selinux/flask.h: scripts/selinux/genheaders/genheaders
	$(Q)$(MAKE) $(build)=security/selinux security/selinux/flask.h
