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

static size_t runtime_page_size(void)
{
    uint64_t tcr_el1;
    uint64_t tg1;

    /* Match KernelPatch's runtime page-size detection for the TTBR1 range. */
    asm volatile("mrs %0, tcr_el1" : "=r"(tcr_el1));
    tg1 = (tcr_el1 >> 30) & 0x3;

    if (tg1 == 1)
        return 16 * 1024;
    if (tg1 == 3)
        return 64 * 1024;
    return 4 * 1024;
}

static void put_u32_le(unsigned char *dst, u32 value)
{
    if (!dst)
        return;

    dst[0] = (unsigned char)(value & 0xff);
    dst[1] = (unsigned char)((value >> 8) & 0xff);
    dst[2] = (unsigned char)((value >> 16) & 0xff);
    dst[3] = (unsigned char)((value >> 24) & 0xff);
}

static u32 get_u32_le(const unsigned char *src)
{
    if (!src)
        return 0;

    return (u32)src[0] |
           ((u32)src[1] << 8) |
           ((u32)src[2] << 16) |
           ((u32)src[3] << 24);
}

static void fill_clean_status_bytes(unsigned char *status)
{
    u32 seq, pload;

    if (!status)
        return;

    /* kernel >= 6.6: detection expects sequence=4 policyload=1
     * kernel <  6.6: detection expects sequence=0 policyload=0
     * (Java isNewKernel() uses >= 6.10 as threshold, we use 6.6 to
     *  be safe and avoid false positives on kernels in between)
     */
    if (kver >= VERSION(6, 10, 0)) {
        seq   = SELINUX_STATUS_CLEAN_SEQUENCE;
        pload = SELINUX_STATUS_CLEAN_POLICYLOAD;
    } else {
        seq   = 0;
        pload = 0;
    }

    zero_bytes(status, SELINUX_STATUS_SIZE);
    put_u32_le(status + 0,  1);
    put_u32_le(status + 4,  seq);
    put_u32_le(status + 8,  1);    /* enforcing — always 1 */
    put_u32_le(status + 12, pload);
    put_u32_le(status + 16, 1);
}

static bool buffer_contains_magisk(const char *buf, size_t len)
{
    return contains_magisk(buf, len);
}

static bool ascii_lower_eq(char a, char b)
{
    if (a >= 'A' && a <= 'Z')
        a = a - 'A' + 'a';
    if (b >= 'A' && b <= 'Z')
        b = b - 'A' + 'a';
    return a == b;
}

static bool str_eq_lit(const char *s, const char *lit)
{
    size_t i;

    if (!s || !lit)
        return false;

    for (i = 0; lit[i]; i++) {
        if (s[i] != lit[i])
            return false;
    }

    return s[i] == '\0';
}

static const char *current_comm(void)
{
    if (task_struct_offset.comm_offset <= 0)
        return "?";

    return get_task_comm(current) ?: "?";
}

static bool should_bypass_clean_filter(uid_t uid)
{
    if (uid < 10000)
        return true;

    return false;
}

static bool use_legacy_clean_blob_query(void)
{
    return kver < SELINUX_LEGACY_BLOB_QUERY_MAX;
}

static bool clean_policydb_redirect_supported(void)
{
    /*
     * 4.14 reference basis:
     *   - https://github.com/balgxmr/kernel_xiaomi_cepheus/tree/sixteen
     *   - https://github.com/LineageOS/android_kernel_xiaomi_sm8150/tree/lineage-22.2
     *   - https://android.googlesource.com/kernel/common/+/refs/heads/deprecated/android-4.14-stable
     *
     * Relevant source paths:
     *   - security/selinux/ss/services.c
     *       context_struct_compute_av(struct policydb *policydb, ...)
     *       security_context_to_sid(struct selinux_state *state, ...)
     *       security_load_policy(struct selinux_state *state, ...)
     *   - security/selinux/selinuxfs.c
     *       sel_write_access(), sel_write_context()
     *
     * 这里的 4.14 适配不是单纯按 kver 猜 ABI，而是用上述 cepheus/sm8150
      * 4.14 源码确认 SELinux helper 的真实签名。只要运行时能解析到
      * selinux_state，就认为它符合这组 4.14 stateful SELinux 布局；否则
      * policydb redirect 保持关闭，避免把参数强套到未知布局上。
     *
     * The Xiaomi sm8150/cepheus 4.14 lineage keeps selinux_state and also uses
     * the policydb-argument context_struct_compute_av() signature.  Therefore
     * selinux_state is the runtime confidence signal for using the 4.14
     * stateful SELinux helper signatures and the 6-argument policydb redirect
      * path. Kernels older than this baseline do not install policydb hooks.
     */
    return !use_legacy_clean_blob_query() || g_selinux_state;
}

static bool selinux_compat_call_needed(void)
{
    /*
     * 4.14 参考源码里的 security_context_to_sid() 需要
     * struct selinux_state * 作为第一个参数。这里用 selinux_state
     * 作为运行时信号，避免在没有 stateful ABI 的旧内核上误传参数。
     *
     * security_context_to_sid() is stateful on the 4.14 sources listed above.
     * Keep the state argument through the Android common stateful era, and stop
     * before the newer 6.4+ LSM refactors where this KPM has not been audited.
     */
	return g_selinux_state && selinux_state_arg_required();
}

static bool selinux_state_arg_required(void)
{
    return kver >= VERSION(4, 14, 0) && kver < VERSION(6, 4, 0);
}

struct symbol_cache_entry {
    const char *base;
    size_t len;
    unsigned long addr;
    bool exact;
    bool suffixed;
};

typedef int (*kallsyms_on_each_symbol_nomod_fn)(int (*fn)(void *, const char *, unsigned long),
                                                void *data);

#define SYMBOL_CACHE_ENTRY(name) { name, 0, 0, false, false }

static struct symbol_cache_entry g_symbol_cache[] = {
    SYMBOL_CACHE_ENTRY("_raw_spin_lock"),
    SYMBOL_CACHE_ENTRY("_raw_spin_unlock"),
    SYMBOL_CACHE_ENTRY("copy_from_kernel_nofault"),
    SYMBOL_CACHE_ENTRY("probe_kernel_read"),
    SYMBOL_CACHE_ENTRY("vmalloc"),
    SYMBOL_CACHE_ENTRY("vmalloc_noprof"),
    SYMBOL_CACHE_ENTRY("vmalloc_to_page"),
    SYMBOL_CACHE_ENTRY("vfree"),
    SYMBOL_CACHE_ENTRY("filp_open"),
    SYMBOL_CACHE_ENTRY("filp_close"),
    SYMBOL_CACHE_ENTRY("kernel_read"),
    SYMBOL_CACHE_ENTRY("vfs_llseek"),
    SYMBOL_CACHE_ENTRY("selinux_state"),
    SYMBOL_CACHE_ENTRY("security_load_policy"),
    SYMBOL_CACHE_ENTRY("security_context_to_sid"),
    SYMBOL_CACHE_ENTRY("security_context_to_sid_core"),
    SYMBOL_CACHE_ENTRY("selinux_inode_setxattr"),
    SYMBOL_CACHE_ENTRY("policydb_read"),
    SYMBOL_CACHE_ENTRY("policydb_destroy"),
    SYMBOL_CACHE_ENTRY("flex_array_get"),
    SYMBOL_CACHE_ENTRY("avtab_search_node"),
    SYMBOL_CACHE_ENTRY("avtab_search_node_next"),
    SYMBOL_CACHE_ENTRY("cond_compute_av"),
    SYMBOL_CACHE_ENTRY("constraint_expr_eval"),
    SYMBOL_CACHE_ENTRY("type_attribute_bounds_av"),
    SYMBOL_CACHE_ENTRY("selinux_kernel_status_page"),
    SYMBOL_CACHE_ENTRY("selinux_setprocattr"),
    SYMBOL_CACHE_ENTRY("sel_write_access"),
    SYMBOL_CACHE_ENTRY("sel_write_context"),
    SYMBOL_CACHE_ENTRY("context_struct_compute_av"),
    SYMBOL_CACHE_ENTRY("string_to_context_struct"),
    SYMBOL_CACHE_ENTRY("selinux_complete_init"),
    SYMBOL_CACHE_ENTRY("selinux_policy_commit"),
    SYMBOL_CACHE_ENTRY("backup_sepolicy"),
    SYMBOL_CACHE_ENTRY("write_op"),
    SYMBOL_CACHE_ENTRY("sel_handle_status_ops"),
    SYMBOL_CACHE_ENTRY("sel_read_handle_status"),
    SYMBOL_CACHE_ENTRY("sel_mmap_handle_status"),
    SYMBOL_CACHE_ENTRY("sel_open_handle_status"),
    SYMBOL_CACHE_ENTRY("sel_sidtab_hash_stats_ops"),
    SYMBOL_CACHE_ENTRY("sel_avc_cache_stats_ops"),
    SYMBOL_CACHE_ENTRY("sel_open_avc_cache_stats"),
    SYMBOL_CACHE_ENTRY("sel_avc_hash_stats_ops"),
    SYMBOL_CACHE_ENTRY("sel_read_sidtab_hash_stats"),
    SYMBOL_CACHE_ENTRY("sel_read_avc_hash_stats"),
    SYMBOL_CACHE_ENTRY("sel_read_avc_cache_stats"),
    SYMBOL_CACHE_ENTRY("seq_read"),
    SYMBOL_CACHE_ENTRY("simple_read_from_buffer"),
    SYMBOL_CACHE_ENTRY("avc_get_hash_stats"),
    SYMBOL_CACHE_ENTRY("avc_get_cache_threshold"),
    SYMBOL_CACHE_ENTRY("avc_cache_stats"),
    SYMBOL_CACHE_ENTRY("nr_cpu_ids"),
    SYMBOL_CACHE_ENTRY("__per_cpu_offset"),
    SYMBOL_CACHE_ENTRY("ksu_type_is_original"),
    SYMBOL_CACHE_ENTRY("security_sidtab_hash_stats"),
    SYMBOL_CACHE_ENTRY("my_write_access"),
    SYMBOL_CACHE_ENTRY("my_write_context"),
    SYMBOL_CACHE_ENTRY("my_setprocattr"),
    SYMBOL_CACHE_ENTRY("my_inode_setxattr"),
    SYMBOL_CACHE_ENTRY("my_sel_open_handle_status"),
    SYMBOL_CACHE_ENTRY("policydb_load_isids"),
    SYMBOL_CACHE_ENTRY("string_to_context_struct"),
    SYMBOL_CACHE_ENTRY("sidtab_context_to_sid"),
    SYMBOL_CACHE_ENTRY("sidtab_destroy"),
};

#define SYMBOL_CACHE_COUNT (sizeof(g_symbol_cache) / sizeof(g_symbol_cache[0]))

static bool g_symbol_cache_resolved;
static bool g_symbol_cache_walk_complete;

static size_t str_len_safe(const char *s)
{
    const volatile char *p;
    size_t len = 0;

    if (!s)
        return 0;

    /* Keep this as an explicit byte walk so clang/gcc does not fold it into an
     * out-of-line strlen() libcall, which is unavailable in the KPM loader. */
    p = (const volatile char *)s;
    while (p[len])
        len++;
    return len;
}

static bool suffix_contains_cfi(const char *suffix)
{
    size_t i;

    if (!suffix)
        return false;

    for (i = 0; suffix[i]; i++) {
        if (suffix[i] == 'c' && suffix[i + 1] == 'f' && suffix[i + 2] == 'i' &&
            (i == 0 || suffix[i - 1] == '.' || suffix[i - 1] == '$') &&
            (!suffix[i + 3] || suffix[i + 3] == '.' || suffix[i + 3] == '$'))
            return true;
    }
    return false;
}

static bool symbol_name_matches(const char *name, const char *base, size_t len)
{
    size_t i;

    if (!name || !base)
        return false;

    for (i = 0; i < len; i++) {
        if (name[i] != base[i])
            return false;
    }

    return name[len] == '\0';
}

static bool symbol_has_compiler_suffix(const char *name, const char *base, size_t len)
{
    size_t i;

    if (!name || !base || !len)
        return false;

    for (i = 0; i < len; i++) {
        if (name[i] != base[i])
            return false;
    }

    if (!(name[len] == '.' || name[len] == '$') || !name[len + 1])
        return false;

    /* Skip CFI stub variants; they redirect to the real function */
    if (suffix_contains_cfi(name + len + 1))
        return false;

    return true;
}

static void prepare_symbol_cache(void)
{
    size_t i;

    for (i = 0; i < SYMBOL_CACHE_COUNT; i++)
        g_symbol_cache[i].len = str_len_safe(g_symbol_cache[i].base);
}

static void cache_symbol_match(const char *name, unsigned long addr)
{
    size_t i;

    if (!name || !addr)
        return;

    for (i = 0; i < SYMBOL_CACHE_COUNT; i++) {
        struct symbol_cache_entry *entry = &g_symbol_cache[i];

        if (!entry->base || !entry->len || entry->exact)
            continue;

        if (symbol_name_matches(name, entry->base, entry->len)) {
            entry->addr = addr;
            entry->exact = true;
            entry->suffixed = false;
            continue;
        }

        if (!entry->addr &&
            symbol_has_compiler_suffix(name, entry->base, entry->len)) {
            entry->addr = addr;
            entry->suffixed = true;
        }
    }
}

static int cache_symbol_cb(void *data, const char *name,
                           struct module *module, unsigned long addr)
{
    (void)data;
    (void)module;

    cache_symbol_match(name, addr);
    return 0;
}

static int cache_symbol_cb_nomod(void *data, const char *name, unsigned long addr)
{
    (void)data;

    cache_symbol_match(name, addr);
    return 0;
}

static void resolve_required_symbols_once(void)
{
    size_t i;
    u32 found = 0;
    u32 suffixed = 0;
    u32 missing = 0;
    int walk_rc = -ENOENT;
    bool walk_complete = false;

    if (READ_ONCE(g_symbol_cache_resolved))
        return;

    prepare_symbol_cache();

    if (!kallsyms_on_each_symbol) {
        pr_warn("[selinux_hook] kallsyms_on_each_symbol missing; falling back to exact symbol lookups only\n");
        for (i = 0; i < SYMBOL_CACHE_COUNT; i++) {
            unsigned long addr;

            addr = (unsigned long)kallsyms_lookup_name(g_symbol_cache[i].base);
            if (addr) {
                g_symbol_cache[i].addr = addr;
                g_symbol_cache[i].exact = true;
            }
        }
    } else if (kver <= VERSION(6, 1, 0)) {
        walk_rc = kallsyms_on_each_symbol(cache_symbol_cb, NULL);
    } else {
        kallsyms_on_each_symbol_nomod_fn on_each_symbol;

        on_each_symbol = (kallsyms_on_each_symbol_nomod_fn)kallsyms_on_each_symbol;
        walk_rc = on_each_symbol(cache_symbol_cb_nomod, NULL);
    }

	for (i = 0; i < SYMBOL_CACHE_COUNT; i++) {
        if (g_symbol_cache[i].addr) {
            found++;
            if (g_symbol_cache[i].suffixed)
                suffixed++;
        }
    }
    walk_complete = walk_rc == 0 && found > 0;

    if (found == 0 && kallsyms_on_each_symbol) {
        pr_warn("[selinux_hook] kallsyms_on_each_symbol returned no symbols, falling back to kallsyms_lookup_name\n");
        for (i = 0; i < SYMBOL_CACHE_COUNT; i++) {
            unsigned long addr;
            addr = (unsigned long)kallsyms_lookup_name(g_symbol_cache[i].base);
            if (addr) {
                g_symbol_cache[i].addr = addr;
                g_symbol_cache[i].exact = true;
            }
        }
    }

    found = 0;
    suffixed = 0;
    missing = 0;
    for (i = 0; i < SYMBOL_CACHE_COUNT; i++) {
        if (g_symbol_cache[i].addr) {
            found++;
            if (g_symbol_cache[i].suffixed)
                suffixed++;
        } else {
            missing++;
        }
    }

    WRITE_ONCE(g_symbol_cache_walk_complete, walk_complete);
    WRITE_ONCE(g_symbol_cache_resolved, true);
    pr_info("[selinux_hook] symbol cache resolved in one pass: found=%u suffixed=%u missing=%u\n",
            found, suffixed, missing);
}

static struct symbol_cache_entry *find_cached_symbol(const char *base)
{
    size_t i;

    if (!base)
        return NULL;

    for (i = 0; i < SYMBOL_CACHE_COUNT; i++) {
        if (str_eq_lit(base, g_symbol_cache[i].base))
            return &g_symbol_cache[i];
    }

    return NULL;
}

static void *lookup_name_optional_suffix(const char *base)
{
    struct symbol_cache_entry *entry;
    unsigned long addr;

    if (!base)
        return NULL;

    resolve_required_symbols_once();

    entry = find_cached_symbol(base);
    if (entry && entry->addr)
        return (void *)entry->addr;

    addr = (unsigned long)kallsyms_lookup_name(base);
    if (addr && entry) {
        entry->addr = addr;
        entry->exact = true;
        entry->suffixed = false;
    }

    return (void *)addr;
}

unsigned long selinux_hook_lookup_symbol(const char *name)
{
    return (unsigned long)lookup_name_optional_suffix(name);
}

/*
 * Some LTO kernels expose context_struct_compute_av only as a numbered local
 * symbol (for example context_struct_compute_av.72).  Keep this expensive
 * fallback out of the generic lookup path: when kallsyms_on_each_symbol is
 * unusable, probing 256 names for every missing cache entry can stall the
 * synchronous pre-kernel-init KPM loader.
 */
static void *lookup_name_numbered_suffix(const char *base)
{
    struct symbol_cache_entry *entry;
    unsigned long addr;
    char name[64];
    volatile char *name_bytes = (volatile char *)name;
    const volatile char *base_bytes = (const volatile char *)base;
    size_t base_len;
    size_t i;
    size_t pos;
    u32 n;

    if (!base)
        return NULL;

    resolve_required_symbols_once();

    if (READ_ONCE(g_symbol_cache_walk_complete))
        return NULL;

    base_len = str_len_safe(base);
    /* Dot, up to three decimal digits, and the trailing NUL. */
    if (!base_len || base_len + 5 > sizeof(name))
        return NULL;

    /* Volatile byte copies keep clang from lowering this into an unresolved
     * out-of-line memcpy() call in the freestanding KPM image. */
    for (i = 0; i < base_len; i++)
        name_bytes[i] = base_bytes[i];

    for (n = 0; n < 256; n++) {
        pos = base_len;
        name[pos++] = '.';
        if (n >= 100)
            name[pos++] = '0' + (n / 100) % 10;
        if (n >= 10)
            name[pos++] = '0' + (n / 10) % 10;
        name[pos++] = '0' + n % 10;
        name[pos] = '\0';

        addr = (unsigned long)kallsyms_lookup_name(name);
        if (addr) {
            entry = find_cached_symbol(base);
            if (entry) {
                entry->addr = addr;
                entry->exact = false;
                entry->suffixed = true;
            }
            pr_info("[selinux_hook] resolved %s as %s addr=%px\n",
                    base, name, (void *)addr);
            return (void *)addr;
        }
    }

    return NULL;
}

static void log_symbol_addr(const char *name, const void *addr)
{
    pr_info("[selinux_hook] symbol %-36s %s addr=%px\n",
            name ?: "(null)", addr ? "found" : "missing", addr);
}

static ssize_t call_kernel_read_file(struct file *file, void *buf, size_t count, loff_t *pos)
{
    if (!kernel_read_fn)
        return -ENOENT;

    if (kver < VERSION(4, 14, 0)) {
        loff_t offset = pos ? *pos : 0;
        int (*kernel_read_legacy)(struct file *file, loff_t offset, char *addr,
                                  unsigned long count) =
            (void *)kernel_read_fn;
        int rc = kernel_read_legacy(file, offset, (char *)buf,
                                    (unsigned long)count);

        if (pos && rc > 0)
            *pos = offset + rc;
        return rc;
    }

    return kernel_read_fn(file, buf, count, pos);
}

static bool snapshot_policy_file_path(const char *path, const char *source,
                                      const char *reason)
{
    struct file *filp;
    void *data;
    loff_t len;
    loff_t pos;
    ssize_t nread;

    if (!vmalloc_fn)
        return false;
    if (!filp_open_fn || !filp_close_fn || !kernel_read_fn || !vfs_llseek_fn) {
        pr_warn("[selinux_hook] CLEAN Magisk policy file read disabled reason=%s open=%px close=%px read=%px llseek=%px\n",
                reason ?: "(null)", filp_open_fn, filp_close_fn,
                kernel_read_fn, vfs_llseek_fn);
        return false;
    }

    filp = filp_open_fn(path, O_RDONLY, 0);
    if (!filp || IS_ERR(filp)) {
        pr_warn("[selinux_hook] CLEAN Magisk policy open failed reason=%s source=%s path=%s rc=%ld\n",
                reason ?: "(null)", source ?: "unknown", path,
                filp ? PTR_ERR(filp) : -ENOENT);
        return false;
    }

    len = vfs_llseek_fn(filp, 0, SEEK_END);
    if (len <= 0 || len > MAGISK_POLICY_MAX_SIZE) {
        pr_warn("[selinux_hook] CLEAN Magisk policy bad len reason=%s source=%s path=%s len=%lld\n",
                reason ?: "(null)", source ?: "unknown", path, len);
        filp_close_fn(filp, 0);
        return false;
    }
    vfs_llseek_fn(filp, 0, SEEK_SET);

    data = vmalloc_fn((unsigned long)len);
    if (!data) {
        pr_warn("[selinux_hook] CLEAN Magisk policy alloc failed reason=%s source=%s len=%lld\n",
                reason ?: "(null)", source ?: "unknown", len);
        filp_close_fn(filp, 0);
        return false;
    }

    pos = 0;
    nread = call_kernel_read_file(filp, data, (size_t)len, &pos);
    filp_close_fn(filp, 0);
    if (nread != len || pos != len) {
        pr_warn("[selinux_hook] CLEAN Magisk policy read failed reason=%s source=%s read=%ld pos=%lld len=%lld\n",
                reason ?: "(null)", source ?: "unknown", (long)nread, pos, len);
        if (vfree_fn)
            vfree_fn(data);
        return false;
    }

    WRITE_ONCE(g_clean_policy_has_magisk, buffer_contains_magisk(data, (size_t)len));
    WRITE_ONCE(g_clean_policy_len, (size_t)len);
    WRITE_ONCE(g_clean_policy_blob, data);
    pr_info("[selinux_hook] CLEAN Magisk policy snapshot saved reason=%s source=%s path=%s blob=%px len=%zu has_magisk=%d\n",
            reason ?: "(null)", source ?: "unknown", path, data,
            READ_ONCE(g_clean_policy_len), READ_ONCE(g_clean_policy_has_magisk));
    return true;
}

static bool snapshot_magisk_policy_file(const char *reason, bool try_relative)
{
    if (snapshot_policy_file_path(MAGISK_POLICY_PATH, "magisk_file_abs", reason))
        return true;
    if (try_relative &&
        snapshot_policy_file_path(MAGISK_POLICY_REL_PATH, "magisk_file_rel", reason))
        return true;
    return false;
}

static void try_load_clean_policydb_from_blob(const char *reason)
{
    struct policy_file fp;
    struct policydb *policydb;
    void *blob = READ_ONCE(g_clean_policy_blob);
    size_t len = READ_ONCE(g_clean_policy_len);
    int rc;

    if (READ_ONCE(g_clean_policydb))
        return;
    if (!blob || !len)
        return;
    if (!policydb_read_fn || !policydb_destroy_fn || !vmalloc_fn)
        return;

    policydb = (struct policydb *)vmalloc_fn(CLEAN_POLICYDB_ALLOC_SIZE);
    if (!policydb) {
        pr_warn("[selinux_hook] CLEAN policydb_read alloc failed reason=%s size=%u\n",
                reason ?: "(null)", CLEAN_POLICYDB_ALLOC_SIZE);
        return;
    }
    zero_bytes(policydb, CLEAN_POLICYDB_ALLOC_SIZE);

    fp.data = (char *)blob;
    fp.len = len;
    rc = policydb_read_fn(policydb, &fp);
    if (rc) {
        pr_warn("[selinux_hook] CLEAN policydb_read failed reason=%s rc=%d policydb=%px blob=%px len=%zu\n",
                reason ?: "(null)", rc, policydb, blob, len);
        if (policydb_destroy_fn)
            policydb_destroy_fn(policydb);
        if (vfree_fn)
            vfree_fn(policydb);
        return;
    }

    WRITE_ONCE(g_clean_policydb, policydb);
    WRITE_ONCE(g_clean_policydb_direct, true);
    if (!selinux_policy_backend_set(policydb))
        pr_warn("[selinux_hook] CLEAN context backend unavailable; inode relabel hook will stay transparent\n");
    pr_info("[selinux_hook] CLEAN policydb_read saved reason=%s policydb=%px blob=%px len=%zu alloc=%u\n",
            reason ?: "(null)", policydb, blob, len, CLEAN_POLICYDB_ALLOC_SIZE);
}

static void activate_clean_policy_blob(const char *reason)
{
    if (READ_ONCE(g_clean_policy_blob) && READ_ONCE(g_clean_policy_len))
        try_load_clean_policydb_from_blob(reason);
}

/* -------------------------------------------------------------------------
 * Standalone kernel BTF layout resolver.
 *
 * The KPM no longer needs a userspace btf-offsets helper or a config blob.
 * Raw BTF is located either through the kernel's __start_BTF/__stop_BTF
 * symbols, through the btf_vmlinux pointer, or by reading
 * /sys/kernel/btf/vmlinux directly from kernel context.
 * ------------------------------------------------------------------------- */
#define SH_BTF_MAGIC 0xeb9f
#define SH_BTF_KIND_INT 1
#define SH_BTF_KIND_PTR 2
#define SH_BTF_KIND_ARRAY 3
#define SH_BTF_KIND_STRUCT 4
#define SH_BTF_KIND_UNION 5
#define SH_BTF_KIND_ENUM 6
#define SH_BTF_KIND_FWD 7
#define SH_BTF_KIND_TYPEDEF 8
#define SH_BTF_KIND_VOLATILE 9
#define SH_BTF_KIND_CONST 10
#define SH_BTF_KIND_RESTRICT 11
#define SH_BTF_KIND_FUNC 12
#define SH_BTF_KIND_FUNC_PROTO 13
#define SH_BTF_KIND_VAR 14
#define SH_BTF_KIND_DATASEC 15
#define SH_BTF_KIND_FLOAT 16
#define SH_BTF_KIND_DECL_TAG 17
#define SH_BTF_KIND_TYPE_TAG 18
#define SH_BTF_KIND_ENUM64 19
#define SH_BTF_MAX_BLOB (128U * 1024U * 1024U)

struct sh_btf_header {
    u16 magic;
    u8 version;
    u8 flags;
    u32 hdr_len;
    u32 type_off;
    u32 type_len;
    u32 str_off;
    u32 str_len;
};

struct sh_btf_state {
    const u8 *base;
    const u8 *types;
    const char *strs;
    u32 type_len;
    u32 str_len;
    void *owned;
    bool ready;
};

static struct sh_btf_state g_btf;

static void sh_btf_copy_small(void *dst, const void *src, size_t n)
{
    u8 *d = (u8 *)dst;
    const u8 *s = (const u8 *)src;

    while (n--)
        *d++ = *s++;
}

static u32 sh_btf_get_u32(const void *p)
{
    const u8 *b = (const u8 *)p;

    return (u32)b[0] | ((u32)b[1] << 8) |
           ((u32)b[2] << 16) | ((u32)b[3] << 24);
}

static bool sh_btf_streq(const char *a, const char *b)
{
    if (!a || !b)
        return false;
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

static const char *sh_btf_name(u32 off)
{
    if (!g_btf.ready || off >= g_btf.str_len)
        return "";
    return g_btf.strs + off;
}

static unsigned long sh_btf_rec_size(const u8 *p, const u8 *end)
{
    u32 info, kind, vlen;
    u64 extra, total;

    if (!p || p > end || (size_t)(end - p) < 12)
        return 0;
    info = sh_btf_get_u32(p + 4);
    kind = (info >> 24) & 0x1f;
    vlen = info & 0xffff;
    switch (kind) {
    case SH_BTF_KIND_INT:
    case SH_BTF_KIND_VAR:
    case SH_BTF_KIND_DECL_TAG:
        extra = 4;
        break;
    case SH_BTF_KIND_ARRAY:
        extra = 12;
        break;
    case SH_BTF_KIND_STRUCT:
    case SH_BTF_KIND_UNION:
    case SH_BTF_KIND_DATASEC:
    case SH_BTF_KIND_ENUM64:
        extra = (u64)vlen * 12;
        break;
    case SH_BTF_KIND_ENUM:
    case SH_BTF_KIND_FUNC_PROTO:
        extra = (u64)vlen * 8;
        break;
    default:
        extra = 0;
        break;
    }
    total = 12 + extra;
    if (total > (u64)(end - p))
        return 0;
    return (unsigned long)total;
}

static const u8 *sh_btf_type_by_id(u32 id)
{
    const u8 *p, *end;
    unsigned long sz;
    u32 cur = 1;

    if (!g_btf.ready || !id)
        return NULL;
    p = g_btf.types;
    end = p + g_btf.type_len;
    while ((sz = sh_btf_rec_size(p, end)) != 0) {
        if (cur == id)
            return p;
        p += sz;
        cur++;
    }
    return NULL;
}

static const u8 *sh_btf_type_by_name(const char *name, int want_kind)
{
    const u8 *p, *end;
    unsigned long sz;
    u32 info, kind;
    u32 name_off;

    if (!g_btf.ready || !name)
        return NULL;
    p = g_btf.types;
    end = p + g_btf.type_len;
    while ((sz = sh_btf_rec_size(p, end)) != 0) {
        info = sh_btf_get_u32(p + 4);
        kind = (info >> 24) & 0x1f;
        name_off = sh_btf_get_u32(p);
        if ((want_kind < 0 || kind == (u32)want_kind ||
             (want_kind == SH_BTF_KIND_STRUCT && kind == SH_BTF_KIND_UNION)) &&
            name_off && sh_btf_streq(sh_btf_name(name_off), name))
            return p;
        p += sz;
    }
    return NULL;
}

static const u8 *sh_btf_skip_mods(const u8 *t, int depth)
{
    while (t && depth-- > 0) {
        u32 info = sh_btf_get_u32(t + 4);
        u32 kind = (info >> 24) & 0x1f;

        if (kind != SH_BTF_KIND_TYPEDEF && kind != SH_BTF_KIND_VOLATILE &&
            kind != SH_BTF_KIND_CONST && kind != SH_BTF_KIND_RESTRICT &&
            kind != SH_BTF_KIND_TYPE_TAG)
            break;
        t = sh_btf_type_by_id(sh_btf_get_u32(t + 8));
    }
    return t;
}

static long sh_btf_find_member(const u8 *t, const char *member, int depth)
{
    u32 info, kind, vlen, kflag;
    const u8 *m;
    u32 i;

    if (!t || !member || depth <= 0)
        return -1;
    info = sh_btf_get_u32(t + 4);
    kind = (info >> 24) & 0x1f;
    if (kind != SH_BTF_KIND_STRUCT && kind != SH_BTF_KIND_UNION)
        return -1;
    vlen = info & 0xffff;
    kflag = (info >> 31) & 1;
    m = t + 12;
    for (i = 0; i < vlen; i++) {
        u32 name_off = sh_btf_get_u32(m + i * 12);
        u32 mtype = sh_btf_get_u32(m + i * 12 + 4);
        u32 raw_off = sh_btf_get_u32(m + i * 12 + 8);
        u32 bitoff = kflag ? (raw_off & 0xffffff) : raw_off;

        if (name_off && sh_btf_streq(sh_btf_name(name_off), member))
            return (long)(bitoff >> 3);
        if (!name_off) {
            const u8 *sub = sh_btf_skip_mods(sh_btf_type_by_id(mtype), 16);
            long r = sh_btf_find_member(sub, member, depth - 1);

            if (r >= 0)
                return (long)(bitoff >> 3) + r;
        }
    }
    return -1;
}

static long sh_btf_member_offset(const char *struct_name, const char *member)
{
    const u8 *t;

    if (!g_btf.ready || !struct_name || !member)
        return -1;
    t = sh_btf_type_by_name(struct_name, SH_BTF_KIND_STRUCT);
    return sh_btf_find_member(t, member, 16);
}

static long sh_btf_top_member(const char *struct_name, const char *member,
                              u32 *type_out)
{
    const u8 *t;
    u32 info, kind, vlen, kflag, i;
    const u8 *m;

    if (!g_btf.ready || !struct_name || !member)
        return -1;
    t = sh_btf_type_by_name(struct_name, SH_BTF_KIND_STRUCT);
    if (!t)
        return -1;
    info = sh_btf_get_u32(t + 4);
    kind = (info >> 24) & 0x1f;
    if (kind != SH_BTF_KIND_STRUCT && kind != SH_BTF_KIND_UNION)
        return -1;
    vlen = info & 0xffff;
    kflag = (info >> 31) & 1;
    m = t + 12;
    for (i = 0; i < vlen; i++) {
        u32 name_off = sh_btf_get_u32(m + i * 12);
        u32 mtype = sh_btf_get_u32(m + i * 12 + 4);
        u32 raw_off = sh_btf_get_u32(m + i * 12 + 8);
        u32 bitoff = kflag ? (raw_off & 0xffffff) : raw_off;

        if (name_off && sh_btf_streq(sh_btf_name(name_off), member)) {
            if (type_out)
                *type_out = mtype;
            return (long)(bitoff >> 3);
        }
    }
    return -1;
}

static long sh_btf_type_size_id(u32 id)
{
    const u8 *t;

    if (!g_btf.ready || !id)
        return -1;
    t = sh_btf_skip_mods(sh_btf_type_by_id(id), 16);
    if (!t)
        return -1;
    return (long)sh_btf_get_u32(t + 8);
}

static int sh_btf_array_info(u32 id, u32 *elem_type, u32 *nelems)
{
    const u8 *t;

    if (!g_btf.ready || !id)
        return -1;
    t = sh_btf_skip_mods(sh_btf_type_by_id(id), 16);
    if (!t || ((sh_btf_get_u32(t + 4) >> 24) & 0x1f) != SH_BTF_KIND_ARRAY)
        return -1;
    if (elem_type)
        *elem_type = sh_btf_get_u32(t + 12);
    if (nelems)
        *nelems = sh_btf_get_u32(t + 20);
    return 0;
}

static long sh_btf_symtab_nprim(int index)
{
    u32 symtab_type = 0, elem_type = 0, nelems = 0;
    long symtab_off, symtab_size, nprim_off;

    symtab_off = sh_btf_top_member("policydb", "symtab", &symtab_type);
    if (symtab_off < 0 || !symtab_type)
        return -1;
    if (sh_btf_array_info(symtab_type, &elem_type, &nelems) < 0)
        return -1;
    symtab_size = sh_btf_type_size_id(elem_type);
    if (symtab_size <= 0)
        return -1;
    nprim_off = sh_btf_member_offset("symtab", "nprim");
    if (nprim_off < 0)
        return -1;
    return symtab_off + (long)index * symtab_size + nprim_off;
}
