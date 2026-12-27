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

KPM_NAME("selinux_hide_kpm");
KPM_VERSION("2.1.1");
KPM_LICENSE("GPL v3");
KPM_AUTHOR("Admire, 741afb7, mengyu");
KPM_DESCRIPTION("SukiSU companion: backup-policy redirect, clean status and stats; standalone BTF layout");

#define ACCESS_SAMPLE_MAX 256
#define ACCESS_PROBE_SLOTS 32
#define CLEAN_POLICYDB_ALLOC_SIZE 0x8000
#define SELINUX_LEGACY_BLOB_QUERY_MAX VERSION(4, 15, 0)
#define contains_case_literal(s, len, lit) contains_case_lit((s), (len), (lit), sizeof(lit) - 1)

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

typedef enum {
    SEL_HOOK_STATE_NORMAL = 0,
    SEL_HOOK_STATE_POLICYDB_REQ,
    SEL_HOOK_STATE_UNSUPORRT
} sel_hook_state_t;

static void *g_funcs[40];
static void *g_hook_befores[40];
static void *g_hook_afters[40];
static int g_hooks;
static long (*copy_from_kernel_nofault_fn)(void *dst, const void *src, size_t size);
static int (*security_load_policy_fn)(void *data, size_t len, struct selinux_load_state *load_state);
static int (*security_context_to_sid_fn)(const char *scontext, u32 scontext_len, u32 *out_sid, gfp_t gfp);
static int (*security_context_to_sid_compat_fn)(void *state, const char *scontext, u32 scontext_len,
                                                u32 *out_sid, gfp_t gfp);
struct policydb;
struct policy_file {
    char *data;
    size_t len;
};

static int (*policydb_read_fn)(struct policydb *policydb, struct policy_file *fp);
static void (*policydb_destroy_fn)(struct policydb *policydb);
static unsigned long selinux_inode_setxattr_addr;
static unsigned long context_to_sid_core_addr;
static unsigned long context_to_sid_addr;
static void *(*vmalloc_fn)(unsigned long size);
static void *(*vmalloc_to_page_fn)(const void *addr);
static void (*vfree_fn)(const void *addr);
static struct file *(*filp_open_fn)(const char *filename, int flags, umode_t mode);
static int (*filp_close_fn)(struct file *filp, fl_owner_t id);
static ssize_t (*kernel_read_fn)(struct file *file, void *buf, size_t count, loff_t *pos);
static loff_t (*vfs_llseek_fn)(struct file *file, loff_t offset, int whence);
static void *g_selinux_state;

static bool g_selinux_ready;
static bool g_dirty_policy_seen;
static void *g_first_policydb;
static u32 g_clean_access_count;
static void *g_clean_policy_blob;
static size_t g_clean_policy_len;
static bool g_clean_policy_has_magisk;
static bool g_clean_policydb_direct;
static void *g_clean_policydb;
static u32 g_clean_eval_depth;
static u32 g_selinux_setprocattr_probe_count;
static bool g_policy_capture_in_progress;

struct access_probe {
    u32 id;
    uid_t uid;
    const char *node;
    char query[ACCESS_SAMPLE_MAX];
};

struct clean_eval_scope {
    void *task;
    u32 depth;
    u32 inode_depth;
};

static struct access_probe g_probes[ACCESS_PROBE_SLOTS];
static struct clean_eval_scope g_clean_eval_scopes[CLEAN_EVAL_SCOPE_SLOTS];
static unsigned char g_clean_status_bytes[SELINUX_STATUS_SIZE];
static void *g_fake_status_page;
static void *g_fake_status_page_struct;
static bool g_status_page_redirect_hooked;
static bool g_status_open_hooked;
static long g_file_private_data_off = -1;
static long g_file_f_op_off = -1;
static bool g_sukisu_backup_active;
static unsigned long g_sukisu_backup_sym;
static void *g_sukisu_backup_policy;
static bool g_backup_keep_hook_hooked;
static bool g_backup_lost_warned;
static void *g_sel_avc_cache_stats_ops;
static void *g_sel_avc_hash_stats_ops;
static void *g_sel_sidtab_hash_stats_ops;
static bool g_stats_sidtab_hooked;
static bool g_stats_avc_hash_hooked;
static bool g_stats_avc_cache_hooked;

struct sh_layout {
    long selinux_policy_policydb;
    long selinux_policy_sidtab;
    long selinux_policy_latest_granting;
    long selinux_state_policy;
    long file_private_data;
    long file_f_op;
    long file_operations_open;
    long file_operations_read;
    long sidtab_context_to_sid;
    long sidtab_buckets;
    long sidtab_entry_list;
    long sidtab_entry_context;
    long context_type;
    long context_len;
    long policydb_types_nprim;
    long policydb_roles_nprim;
    long policydb_users_nprim;
    long avc_lookups;
    long avc_misses;
    long avc_allocations;
    long avc_reclaims;
    long avc_frees;
};

static struct sh_layout g_layout = {
    .selinux_policy_policydb = -1,
    .selinux_policy_sidtab = -1,
    .selinux_policy_latest_granting = -1,
    .selinux_state_policy = -1,
    .file_private_data = -1,
    .file_f_op = -1,
    .file_operations_open = -1,
    .file_operations_read = -1,
    .sidtab_context_to_sid = -1,
    .sidtab_buckets = 512,
    .sidtab_entry_list = -1,
    .sidtab_entry_context = -1,
    .context_type = -1,
    .context_len = -1,
    .policydb_types_nprim = -1,
    .policydb_roles_nprim = -1,
    .policydb_users_nprim = -1,
    .avc_lookups = -1,
    .avc_misses = -1,
    .avc_allocations = -1,
    .avc_reclaims = -1,
    .avc_frees = -1,
};

/* Spinlock guards for the scope arrays.  We do not use DEFINE_SPINLOCK +
 * spin_lock() because the running kernel on this device does not export
 * _raw_spin_lock/_raw_spin_unlock through the kfunc ksymtab; the wrapper
 * expands to kf__raw_spin_lock/unknown.  Resolve the raw helpers via
 * kallsyms at init (mirroring vmalloc/vfree/etc.) and call them through
 * a function pointer, matching the convention used elsewhere in this
 * module. */
typedef void (*raw_spin_lock_fn_t)(raw_spinlock_t *lock);
typedef void (*raw_spin_unlock_fn_t)(raw_spinlock_t *lock);
static raw_spin_lock_fn_t g_raw_spin_lock_fn;
static raw_spin_unlock_fn_t g_raw_spin_unlock_fn;
static raw_spinlock_t g_scopes_lock = { .raw_lock = ATOMIC_INIT(0) };

static bool contains_magisk(const char *s, size_t len);
static bool contains_case_lit(const char *s, size_t len, const char *lit, size_t lit_len);
static bool should_bypass_clean_filter(uid_t uid);
static const char *current_comm(void);
static bool use_legacy_clean_blob_query(void);
static bool clean_policydb_redirect_supported(void);
static bool selinux_state_arg_required(void);
static bool selinux_compat_call_needed(void);
static void resolve_required_symbols_once(void);
static void *lookup_name_optional_suffix(const char *base);
static void log_symbol_addr(const char *name, const void *addr);
static void zero_bytes(void *dst, size_t len);
static bool snapshot_magisk_policy_file(const char *reason, bool try_relative);
static bool finish_deferred_policy_capture(hook_fargs4_t *a, const char *stage, bool allow_fallback);
static void before_security_load_policy(hook_fargs4_t *a, void *u);
static void after_security_load_policy(hook_fargs4_t *a, void *u);
static void try_load_clean_policydb_from_blob(const char *reason);
static bool enter_clean_eval_scope(void);
static bool enter_inode_clean_eval_scope(void);
static void leave_clean_eval_scope(void);
static void leave_inode_clean_eval_scope(void);
static bool current_in_clean_eval_scope(void);
static bool current_in_inode_clean_eval_scope(void);
static int install_write_op_hooks(void);
static void record_inline_hook(void *func, void *before, void *after);
static void uninstall_inline_hooks(void);
static void before_selinux_kernel_status_page(hook_fargs4_t *a, void *u);
static bool install_status_page_redirect(void);
static void before_inode_setxattr_old(hook_fargs5_t *a, void *u);
static void before_inode_setxattr_new(hook_fargs6_t *a, void *u);
static void after_inode_setxattr(hook_fargs6_t *a, void *u);
static void before_context_to_sid_core_state(hook_fargs7_t *a, void *u);
static void before_context_to_sid_core_nostate(hook_fargs6_t *a, void *u);
static void before_context_to_sid_state(hook_fargs5_t *a, void *u);
static void before_context_to_sid_nostate(hook_fargs4_t *a, void *u);
static bool install_inode_setxattr_hook(void);
static bool install_context_to_sid_hook(void);
static bool try_activate_sukisu_backup(const char *reason);
static bool sh_sukisu_backup_alive(void);
static void before_ksu_selinux_hide_drop_backup(hook_fargs0_t *a, void *u);
static bool install_sukisu_backup_keep_hook(void);
static bool install_status_open_hook(void);
static void after_status_open(hook_fargs2_t *a, void *u);
static bool install_sukisu_stats_hooks(void);

/*
 * Patch the seqno field (5th whitespace-separated token, formatted as "%u")
 * in a /sys/fs/selinux/access response buffer to new_seqno.
 * Format: "%x %x %x %x %u %x"
 * Returns the new length (may differ if decimal widths differ).
 */
static ssize_t patch_response_seqno(char *buf, ssize_t ret, u32 new_seqno)
{
    char *p = buf;
    char *end = buf + ret;
    char *tok_start;
    char new_str[12];
    int ns_len;
    int tok;
    ssize_t diff;

    if (ret <= 0 || !buf)
        return ret;

    /* Skip 4 space-separated tokens to reach the 5th (seqno) */
    for (tok = 0; tok < 4; tok++) {
        while (p < end && *p == ' ') p++;
        while (p < end && *p != ' ') p++;
    }
    while (p < end && *p == ' ') p++;
    tok_start = p;
    while (p < end && *p != ' ' && *p != '\0' && *p != '\n') p++;

    if (tok_start >= p)
        return ret;

    /* Render new_seqno as decimal */
    {
        u32 v = new_seqno;
        int i = 0;
        char tmp[12];
        if (v == 0) {
            new_str[0] = '0';
            ns_len = 1;
        } else {
            while (v > 0) { tmp[i++] = '0' + (v % 10); v /= 10; }
            for (ns_len = 0; ns_len < i; ns_len++)
                new_str[ns_len] = tmp[i - 1 - ns_len];
        }
    }

    diff = (ssize_t)ns_len - (ssize_t)(p - tok_start);
    if (diff != 0) {
        /* Shift the remainder of the string left or right */
        char *dst = tok_start + ns_len;
        char *src = p;
        size_t move = (size_t)(end - src);
        int j;
        if (diff < 0) {
            for (j = 0; j < (int)move; j++) dst[j] = src[j];
        } else {
            for (j = (int)move - 1; j >= 0; j--) dst[j] = src[j];
        }
        ret += diff;
    }

    {
        int k;
        for (k = 0; k < ns_len; k++)
            tok_start[k] = new_str[k];
    }
    return ret;
}

static void copy_bytes(void *dst, const void *src, size_t len)
{
    size_t i;
    volatile char *d = (volatile char *)dst;
    const volatile char *s = (const volatile char *)src;

    if (!d || !s)
        return;

    for (i = 0; i < len; i++)
        d[i] = s[i];
}

static void zero_bytes(void *dst, size_t len)
{
    size_t i;
    volatile char *d = (volatile char *)dst;

    if (!d)
        return;

    for (i = 0; i < len; i++)
        d[i] = 0;
}
