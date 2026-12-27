/*
 * Audit and filter SELinux access queries that probe Magisk contexts.
 *
 * Transaction queries are filtered at the direct selinuxfs write handlers,
 * where /sys/fs/selinux/access and /sys/fs/selinux/context still have the
 * original query text.  procattr writes are filtered at selinux_setprocattr().
 * Returning -EINVAL for Magisk contexts matches the clean-policy behavior
 * where the Magisk type/context does not exist.
 */

#include <linux/kernel.h>
#include <linux/printk.h>
#include <linux/sched.h>
#include <linux/fs.h>
#include <linux/err.h>
#include <asm/current.h>
#include <asm-generic/rwonce.h>
#include <uapi/asm-generic/errno.h>
#include <uapi/asm-generic/fcntl.h>
#include <uapi/linux/fs.h>
#include <security.h>
#include <ksyms.h>
#include <hook.h>
#include <kpmodule.h>
#include <kputils.h>
#include "selinux_policy.h"

KPM_NAME("selinux_maf_fork");
KPM_VERSION("2.1.1");
KPM_LICENSE("GPL v3");
KPM_AUTHOR("Admire, 741afb7, mengyu");
KPM_DESCRIPTION("SukiSU companion: backup-policy redirect, clean status and stats; standalone BTF layout");

#define ACCESS_SAMPLE_MAX 256
#define ACCESS_PROBE_SLOTS 32
#define CLEAN_POLICYDB_ALLOC_SIZE 0x8000
#define SELINUX_LEGACY_BLOB_QUERY_MAX VERSION(4, 15, 0)
#define contains_case_literal(s, lit) contains_case_lit((s), sizeof(lit) - 1, (lit), sizeof(lit) - 1)
#define ACCESS_SAMPLE_MAX 256
#define ACCESS_PROBE_SLOTS 32
#define CLEAN_POLICYDB_ALLOC_SIZE 0x8000
#define SELINUX_LEGACY_BLOB_QUERY_MAX VERSION(4, 15, 0)
#define MAGISK_POLICY_PATH "/.magisk/selinux/load"
#define MAGISK_POLICY_REL_PATH ".magisk/selinux/load"
#define MAGISK_POLICY_MAX_SIZE (8 * 1024 * 1024)
#define CLEAN_EVAL_SCOPE_SLOTS 8
#define SELINUX_STATUS_SIZE 20
#define SELINUX_STATUS_CLEAN_SEQUENCE 4
#define SELINUX_STATUS_CLEAN_POLICYLOAD 1
#define KP_AVD_CLEAN_SEQNO 1
#define NEWLINE_PROCATTR_WORK_BYTES 44
#define selinux_hook_dbg(fmt, ...) pr_info(fmt, ##__VA_ARGS__)
