static void uninstall_inline_hooks(void)
{
    int i;

    for (i = 0; i < g_hooks; i++)
        hook_unwrap(g_funcs[i], g_hook_befores[i], g_hook_afters[i]);
    g_hooks = 0;
}

/* Do a fixed, bounded input-dependent pass whose result cannot be optimized
 * away. Short writes are zero-padded; long writes never increase this cost. */
static void account_newline_procattr_payload(const char *value, size_t size)
{
    u32 checksum = 0;
    volatile u32 sink;
    size_t i;

    for (i = 0; i < NEWLINE_PROCATTR_WORK_BYTES; i++) {
        const u8 byte = i < size ? (u8)value[i] : 0;

        checksum = (checksum << 5) - checksum + byte;
    }
    sink = checksum;
}

/* Hook: selinux_setprocattr(name, value, size) clean-policy wrapper */
static void before_selinux_setprocattr_clean_eval(hook_fargs3_t *a, void *u)
{
    const char *name = (const char *)a->arg0;
    const char *value = (const char *)a->arg1;
    size_t size = (size_t)a->arg2;
    uid_t uid = current_uid();
    u32 n;

    a->local.data0 = 0;

    n = READ_ONCE(g_selinux_setprocattr_probe_count);
    if (n < 16) {
        n++;
        WRITE_ONCE(g_selinux_setprocattr_probe_count, n);
        pr_info("[selinux_hook] PROBE selinux_setprocattr #%u uid=%d comm=%s arg0=%px arg1=%px arg2=%zu\n",
                n, current_uid(), current_comm(), (void *)a->arg0,
                (void *)a->arg1, (size_t)a->arg2);
    }

    if (should_bypass_clean_filter(uid) || !str_eq_lit(name, "current"))
        return;

    if (!enter_clean_eval_scope())
        return;
    a->local.data0 = 1;

    /* Apply the same bounded work to newline-prefixed current writes, without
     * scaling with attacker-controlled payload length or changing SELinux results. */
    if (selinux_policy_backend_ready() && value && size && value[0] == '\n')
        account_newline_procattr_payload(value, size);
}

static void after_selinux_setprocattr_clean_eval(hook_fargs3_t *a, void *u)
{
    if (a->local.data0)
        leave_clean_eval_scope();
}

static void before_inode_setxattr_old(hook_fargs5_t *a, void *u)
{
    const char *name = (const char *)a->arg1;

    a->local.data0 = 0;
    if (should_bypass_clean_filter(current_uid()) || !name || !str_eq_lit(name, "security.selinux"))
        return;
    if (enter_inode_clean_eval_scope())
        a->local.data0 = 1;
}

static void before_inode_setxattr_new(hook_fargs6_t *a, void *u)
{
    const char *name = (const char *)a->arg2;

    a->local.data0 = 0;
    if (should_bypass_clean_filter(current_uid()) || !name || !str_eq_lit(name, "security.selinux"))
        return;
    if (enter_inode_clean_eval_scope())
        a->local.data0 = 1;
}

static void after_inode_setxattr(hook_fargs6_t *a, void *u)
{
    if (a->local.data0)
        leave_inode_clean_eval_scope();
}

static void before_context_to_sid_common(hook_fargs7_t *a, const char *context,
                                         u32 context_len, u32 *out_sid,
                                         gfp_t gfp, bool force)
{
    u32 clean_sid = 0;
    int rc;

    if (!current_in_inode_clean_eval_scope() || force ||
        !selinux_policy_backend_ready() || !sh_sukisu_backup_alive())
        return;
    rc = selinux_policy_context_to_sid(context, context_len, &clean_sid, gfp);
    if (rc) {
        a->skip_origin = 1;
        /* The hide contract intentionally collapses all clean-policy lookup
         * failures (including an unknown type/context) to EINVAL.  This is
         * distinct from a backend-unavailable case, which is handled above by
         * leaving the original live-policy call untouched. */
        a->ret = (uint64_t)(long)-EINVAL;
    }
    (void)out_sid;
}

static void before_context_to_sid_core_state(hook_fargs7_t *a, void *u)
{
    before_context_to_sid_common(a, (const char *)a->arg1, (u32)a->arg2,
                                 (u32 *)a->arg3, (gfp_t)a->arg5,
                                 (bool)a->arg6);
}

static void before_context_to_sid_core_nostate(hook_fargs6_t *a, void *u)
{
    before_context_to_sid_common((hook_fargs7_t *)a, (const char *)a->arg0,
                                 (u32)a->arg1, (u32 *)a->arg2,
                                 (gfp_t)a->arg4, (bool)a->arg5);
}

static void before_context_to_sid_state(hook_fargs5_t *a, void *u)
{
    before_context_to_sid_common((hook_fargs7_t *)a, (const char *)a->arg1,
                                 (u32)a->arg2, (u32 *)a->arg3,
                                 (gfp_t)a->arg4, false);
}

static void before_context_to_sid_nostate(hook_fargs4_t *a, void *u)
{
    before_context_to_sid_common((hook_fargs7_t *)a, (const char *)a->arg0,
                                 (u32)a->arg1, (u32 *)a->arg2,
                                 (gfp_t)a->arg3, false);
}

/*
 * Return a clean backing page when an app opens /sys/fs/selinux/status.
 * sel_open_handle_status() stores selinux_kernel_status_page()'s return value
 * in filp->private_data, so redirecting the page factory covers both the read
 * and mmap paths without relying on any private structure offsets.
 */
static void before_selinux_kernel_status_page(hook_fargs4_t *a, void *u)
{
    void *page;

    if (should_bypass_clean_filter(current_uid()))
        return;

    if (!g_fake_status_page || !vmalloc_to_page_fn)
        return;

    page = vmalloc_to_page_fn(g_fake_status_page);
    if (!page)
        return;

    a->ret = (uint64_t)page;
    a->skip_origin = 1;
}

static void before_sel_read_handle_status(hook_fargs4_t *a, void *u)
{
    unsigned long buf = (unsigned long)a->arg1;
    size_t count = (size_t)a->arg2;
    loff_t *ppos = (loff_t *)a->arg3;
    loff_t pos = ppos ? *ppos : 0;
    size_t n;

    if (should_bypass_clean_filter(current_uid()))
        return;

    if (pos < 0)
        pos = 0;
    if (pos >= (loff_t)SELINUX_STATUS_SIZE) {
        a->ret = 0;
        a->skip_origin = 1;
        return;
    }
    n = count;
    if (n > (size_t)(SELINUX_STATUS_SIZE - pos))
        n = (size_t)(SELINUX_STATUS_SIZE - pos);
    if (compat_copy_to_user((void *)buf, g_clean_status_bytes + pos, (int)n) != 0) {
        a->ret = (uint64_t)-EFAULT;
        a->skip_origin = 1;
        return;
    }
    if (ppos)
        *ppos = pos + (loff_t)n;
    a->ret = (uint64_t)n;
    a->skip_origin = 1;
}

static void after_status_open(hook_fargs2_t *a, void *u)
{
    void *filp;
    long off;

    if (should_bypass_clean_filter(current_uid()))
        return;
    if ((long)a->ret != 0 || !g_fake_status_page_struct)
        return;
    filp = (void *)a->arg1;
    if (!filp)
        return;
    off = g_file_private_data_off;
    if (off < 0)
        off = READ_ONCE(g_layout.file_private_data);
    if (off < 0)
        off = sh_btf_member_offset("file", "private_data");
    if (off <= 0 || off > 0x4000)
        return;
    WRITE_ONCE(g_file_private_data_off, off);
    WRITE_ONCE(*(void **)((char *)filp + off), g_fake_status_page_struct);
}

static bool install_status_open_hook(void)
{
    unsigned long addrs[2];
    int i;

    if (READ_ONCE(g_status_open_hooked))
        return true;

    addrs[0] = (unsigned long)lookup_name_optional_suffix("my_sel_open_handle_status");
    addrs[1] = (unsigned long)lookup_name_optional_suffix("sel_open_handle_status");
    for (i = 0; i < 2; i++) {
        hook_err_t err;

        if (!addrs[i] || write_hook_present((void *)addrs[i]))
            continue;
        if (g_hooks >= (int)(sizeof(g_funcs) / sizeof(g_funcs[0])))
            break;
        err = hook_wrap((void *)addrs[i], 2, NULL, after_status_open, NULL);
        if (err != HOOK_NO_ERR) {
            pr_warn("[selinux_hook] status open hook at %px failed err=%d\n",
                    (void *)addrs[i], (int)err);
            continue;
        }
        record_inline_hook((void *)addrs[i], NULL, after_status_open);
        WRITE_ONCE(g_status_open_hooked, true);
        pr_info("[selinux_hook] hooked status open handler at %px\n", (void *)addrs[i]);
    }
    return READ_ONCE(g_status_open_hooked);
}

static bool install_status_page_redirect(void)
{
    unsigned long addr;
    hook_err_t err;
    void *page;
    size_t fake_page_size = runtime_page_size();
    int installed = 0;

    if (READ_ONCE(g_status_page_redirect_hooked))
        return true;

    if (!vmalloc_fn || !vmalloc_to_page_fn) {
        pr_warn("[selinux_hook] status page redirect unavailable vmalloc=%px vmalloc_to_page=%px\n",
                vmalloc_fn, vmalloc_to_page_fn);
        return false;
    }

    if (!g_fake_status_page) {
        g_fake_status_page = vmalloc_fn(fake_page_size);
        if (!g_fake_status_page) {
            pr_warn("[selinux_hook] fake status page allocation failed size=%zu\n",
                    fake_page_size);
            return false;
        }
        zero_bytes(g_fake_status_page, fake_page_size);
        copy_bytes(g_fake_status_page, g_clean_status_bytes,
                   sizeof(g_clean_status_bytes));
    }

    page = vmalloc_to_page_fn(g_fake_status_page);
    if (!page) {
        pr_warn("[selinux_hook] cannot translate fake status page to struct page\n");
        return false;
    }
    WRITE_ONCE(g_fake_status_page_struct, page);

    /* Feature 4 off: intercept the stock page factory. */
    addr = (unsigned long)lookup_name_optional_suffix("selinux_kernel_status_page");
    if (addr && !write_hook_present((void *)addr)) {
        err = hook_wrap((void *)addr, 1, before_selinux_kernel_status_page,
                        NULL, NULL);
        if (err == HOOK_NO_ERR) {
            record_inline_hook((void *)addr, before_selinux_kernel_status_page, NULL);
            installed++;
        } else {
            pr_warn("[selinux_hook] hook selinux_kernel_status_page failed err=%d\n",
                    (int)err);
        }
    }

    /* Feature 4 on: SukiSU swaps the open handler; override read directly and
     * (when BTF is available) point filp->private_data at our clean page so
     * mmap also returns it. */
    addr = (unsigned long)lookup_name_optional_suffix("sel_read_handle_status");
    if (addr && !write_hook_present((void *)addr)) {
        err = hook_wrap((void *)addr, 4, before_sel_read_handle_status, NULL, NULL);
        if (err == HOOK_NO_ERR) {
            record_inline_hook((void *)addr, before_sel_read_handle_status, NULL);
            installed++;
        } else {
            pr_warn("[selinux_hook] hook sel_read_handle_status failed err=%d\n",
                    (int)err);
        }
    }

    if (install_status_open_hook())
        installed++;

    if (!installed) {
        pr_warn("[selinux_hook] no status handler could be hooked\n");
        return false;
    }
    WRITE_ONCE(g_status_page_redirect_hooked, true);
    pr_info("[selinux_hook] status redirect installed hooks=%d fake_page=%px backing=%px size=%zu\n",
            installed, g_fake_status_page, page, fake_page_size);
    return true;
}

static bool install_inode_setxattr_hook(void)
{
    unsigned long addr;
    hook_err_t err;
    bool modern;
    void *before;
    int argc;

    addr = (unsigned long)lookup_name_optional_suffix("selinux_inode_setxattr");
    selinux_inode_setxattr_addr = addr;
    modern = kver >= VERSION(5, 12, 0);
    before = modern ? (void *)before_inode_setxattr_new
                    : (void *)before_inode_setxattr_old;
    argc = modern ? 6 : 5;

    pr_info("[selinux_hook] inode_setxattr ABI=%s argc=%d addr=%px\n",
            modern ? "new" : "old", argc, (void *)addr);
    if (!addr) {
        pr_warn("[selinux_hook] inode_setxattr unavailable: selinux_inode_setxattr unresolved\n");
        return false;
    }
    if (g_hooks >= (int)(sizeof(g_funcs) / sizeof(g_funcs[0]))) {
        pr_warn("[selinux_hook] inode_setxattr unavailable: hook record slots exhausted\n");
        return false;
    }

    err = modern
        ? hook_wrap((void *)addr, 6, before_inode_setxattr_new,
                    after_inode_setxattr, NULL)
        : hook_wrap((void *)addr, 5, before_inode_setxattr_old,
                    after_inode_setxattr, NULL);
    if (err != HOOK_NO_ERR) {
        pr_warn("[selinux_hook] inode_setxattr unavailable: hook install failed err=%d\n",
                (int)err);
        return false;
    }
    record_inline_hook((void *)addr, before, after_inode_setxattr);
    pr_info("[selinux_hook] inode_setxattr installed ABI=%s addr=%px\n",
            modern ? "new" : "old", (void *)addr);
    return true;
}

static bool install_context_to_sid_hook(void)
{
    unsigned long addr;
    hook_err_t err;
    bool stateful;
    bool core;
    int argc;
    void *before;
    const char *symbol;

    if (kver < VERSION(5, 5, 0)) {
        pr_info("[selinux_hook] context-to-SID hook: legacy string_to_context_struct path\n");
        return false;
    }
    if (g_hooks >= (int)(sizeof(g_funcs) / sizeof(g_funcs[0]))) {
        pr_warn("[selinux_hook] context-to-SID hook unavailable: hook record slots exhausted\n");
        return false;
    }

    stateful = selinux_state_arg_required();
    addr = (unsigned long)lookup_name_optional_suffix("security_context_to_sid_core");
    core = addr != 0;
    if (core) {
        context_to_sid_core_addr = addr;
        argc = stateful ? 7 : 6;
        before = stateful ? (void *)before_context_to_sid_core_state
                          : (void *)before_context_to_sid_core_nostate;
        symbol = "security_context_to_sid_core";
        err = stateful
            ? hook_wrap((void *)addr, 7, before_context_to_sid_core_state, NULL, NULL)
            : hook_wrap((void *)addr, 6, before_context_to_sid_core_nostate, NULL, NULL);
    } else {
        addr = (unsigned long)lookup_name_optional_suffix("security_context_to_sid");
        context_to_sid_addr = addr;
        if (!addr) {
            pr_warn("[selinux_hook] context-to-SID hook unavailable: core and wrapper symbols missing\n");
            return false;
        }
        argc = stateful ? 5 : 4;
        before = stateful ? (void *)before_context_to_sid_state
                          : (void *)before_context_to_sid_nostate;
        symbol = "security_context_to_sid";
        err = stateful
            ? hook_wrap((void *)addr, 5, before_context_to_sid_state, NULL, NULL)
            : hook_wrap((void *)addr, 4, before_context_to_sid_nostate, NULL, NULL);
    }

    pr_info("[selinux_hook] context-to-SID candidate symbol=%s ABI=%s argc=%d addr=%px\n",
            symbol, stateful ? "state" : "nostate", argc, (void *)addr);
    if (err != HOOK_NO_ERR) {
        pr_warn("[selinux_hook] context-to-SID hook unavailable: %s install failed err=%d\n",
                symbol, (int)err);
        return false;
    }
    record_inline_hook((void *)addr, before, NULL);
    pr_info("[selinux_hook] context-to-SID hook installed symbol=%s ABI=%s addr=%px\n",
            symbol, stateful ? "state" : "nostate", (void *)addr);
    return true;
}


/* -------------------------------------------------------------------------
 * SELinux stats companions (ported from YukiSU's selinux_hide additions)
 *
 * With SukiSU feature 4 enabled, /access and /context are already answered
 * from backup_sepolicy.  YukiSU additionally masks live-policy artifacts in:
 *   /sys/fs/selinux/avc/cache_stats
 *   /sys/fs/selinux/ss/sidtab_hash_stats
 * The offsets used below are generated at install time from the running
 * kernel's BTF by bin/btf-offsets and passed in the KPM config blob.
 * ------------------------------------------------------------------------- */

#define SH_AVC_MAX_CPUS 64
#define SH_AVC_FILP_SLOTS 16

static u64 g_avc_last_reclaims[SH_AVC_MAX_CPUS];
static void *g_avc_tracked_filps[SH_AVC_FILP_SLOTS];
static unsigned g_avc_tracked_next;
static char g_stats_page[4096];

static size_t sh_app_str(char *out, size_t cap, size_t pos, const char *str)
{
    while (*str && pos + 1 < cap)
        out[pos++] = *str++;
    if (cap)
        out[pos < cap ? pos : cap - 1] = '\0';
    return pos;
}

static size_t sh_app_u32(char *out, size_t cap, size_t pos, u32 v)
{
    char tmp[12];
    int n = 0;

    if (!v) {
        if (pos + 1 < cap)
            out[pos++] = '0';
        if (cap)
            out[pos < cap ? pos : cap - 1] = '\0';
        return pos;
    }
    while (v && n < (int)sizeof(tmp)) {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    }
    while (n > 0 && pos + 1 < cap)
        out[pos++] = tmp[--n];
    if (cap)
        out[pos < cap ? pos : cap - 1] = '\0';
    return pos;
}

static bool sh_override_user_read(hook_fargs4_t *a, const char *data, size_t len)
{
    loff_t *ppos = (loff_t *)a->arg3;
    loff_t pos = ppos ? *ppos : 0;
    size_t count = (size_t)a->arg2;
    size_t n;

    if (pos < 0) {
        a->ret = (uint64_t)-EINVAL;
        a->skip_origin = 1;
        return true;
    }
    if (pos >= (loff_t)len) {
        a->ret = 0;
        a->skip_origin = 1;
        return true;
    }
    n = count;
    if (n > len - (size_t)pos)
        n = len - (size_t)pos;
    if (n && compat_copy_to_user((void *)a->arg1, data + pos, (int)n) != 0) {
        a->ret = (uint64_t)-EFAULT;
        a->skip_origin = 1;
        return true;
    }
    if (ppos)
        *ppos = pos + (loff_t)n;
    a->ret = (uint64_t)n;
    a->skip_origin = 1;
    return true;
}

struct sh_avc_snap {
    unsigned int cpu;
    u32 lookups, misses, allocations, reclaims, frees;
    u64 base, rem_gap;
};

static long sh_format_avc_cache_stats(char *out, size_t cap)
{
    struct sh_avc_snap snaps[SH_AVC_MAX_CPUS];
    unsigned long avc_stats_addr, per_cpu_off_addr, nr_cpu_addr;
    unsigned long *per_cpu_off;
    u64 tot_misses = 0, tot_allocs = 0, tot_reclaims = 0, tot_frees = 0;
    u64 deficit = 0, base_added = 0, tot_rem_gap = 0, rem_deficit = 0;
    u64 cum_gap = 0, prev_target_cum = 0;
    int nr_cpus, n = 0, cpu;
    size_t pos = 0;
    long loff, moff, aoff, roff, foff;

    avc_stats_addr = (unsigned long)lookup_name_optional_suffix("avc_cache_stats");
    per_cpu_off_addr = (unsigned long)lookup_name_optional_suffix("__per_cpu_offset");
    nr_cpu_addr = (unsigned long)lookup_name_optional_suffix("nr_cpu_ids");
    if (!avc_stats_addr || !per_cpu_off_addr || !nr_cpu_addr)
        return -1;

    nr_cpus = *(int *)nr_cpu_addr;
    if (nr_cpus <= 0 || nr_cpus > SH_AVC_MAX_CPUS)
        nr_cpus = nr_cpus > SH_AVC_MAX_CPUS ? SH_AVC_MAX_CPUS : 0;
    if (!nr_cpus)
        return -1;
    per_cpu_off = (unsigned long *)per_cpu_off_addr;

    loff = g_layout.avc_lookups >= 0 ? g_layout.avc_lookups : 0;
    moff = g_layout.avc_misses >= 0 ? g_layout.avc_misses : 4;
    aoff = g_layout.avc_allocations >= 0 ? g_layout.avc_allocations : 8;
    roff = g_layout.avc_reclaims >= 0 ? g_layout.avc_reclaims : 12;
    foff = g_layout.avc_frees >= 0 ? g_layout.avc_frees : 16;

    for (cpu = 0; cpu < nr_cpus; cpu++) {
        char *st = (char *)avc_stats_addr + per_cpu_off[cpu];
        struct sh_avc_snap *s = &snaps[n++];

        if (!st)
            continue;
        s->cpu = (unsigned int)cpu;
        s->lookups = *(u32 *)(st + loff);
        s->misses = *(u32 *)(st + moff);
        s->allocations = *(u32 *)(st + aoff);
        s->reclaims = *(u32 *)(st + roff);
        s->frees = *(u32 *)(st + foff);
        tot_misses += s->misses;
        tot_allocs += s->allocations;
        tot_reclaims += s->reclaims;
        tot_frees += s->frees;
    }

    if (tot_misses + tot_frees > tot_reclaims + tot_allocs)
        deficit = (tot_misses + tot_frees) - (tot_reclaims + tot_allocs);

    for (cpu = 0; cpu < n; cpu++) {
        struct sh_avc_snap *s = &snaps[cpu];
        u64 ceil_v = s->misses > s->reclaims ? s->misses : s->reclaims;

        if (g_avc_last_reclaims[s->cpu] > ceil_v)
            g_avc_last_reclaims[s->cpu] = s->reclaims;
        s->base = s->reclaims > g_avc_last_reclaims[s->cpu] ?
                  s->reclaims : g_avc_last_reclaims[s->cpu];
        base_added += s->base - s->reclaims;
        s->rem_gap = s->misses > s->base ? (u64)s->misses - s->base : 0;
        tot_rem_gap += s->rem_gap;
    }
    if (deficit > base_added) {
        u64 d = deficit - base_added;
        rem_deficit = d < tot_rem_gap ? d : tot_rem_gap;
    }
    for (cpu = 0; cpu < n; cpu++) {
        struct sh_avc_snap *s = &snaps[cpu];
        u64 inc_adj = 0, cand;

        if (rem_deficit && tot_rem_gap && s->rem_gap) {
            u64 next_cum_gap = cum_gap + s->rem_gap;
            u64 target_cum = (rem_deficit * next_cum_gap) / tot_rem_gap;

            inc_adj = target_cum - prev_target_cum;
            prev_target_cum = target_cum;
            cum_gap = next_cum_gap;
        }
        cand = s->base + inc_adj;
        g_avc_last_reclaims[s->cpu] = cand;
        s->reclaims = (u32)cand;
    }

    pos = sh_app_str(out, cap, pos, "lookups hits misses allocations reclaims frees\n");
    for (cpu = 0; cpu < n; cpu++) {
        struct sh_avc_snap *s = &snaps[cpu];
        u32 hits = s->lookups - s->misses;

        pos = sh_app_u32(out, cap, pos, s->lookups); pos = sh_app_str(out, cap, pos, " ");
        pos = sh_app_u32(out, cap, pos, hits); pos = sh_app_str(out, cap, pos, " ");
        pos = sh_app_u32(out, cap, pos, s->misses); pos = sh_app_str(out, cap, pos, " ");
        pos = sh_app_u32(out, cap, pos, s->allocations); pos = sh_app_str(out, cap, pos, " ");
        pos = sh_app_u32(out, cap, pos, s->reclaims); pos = sh_app_str(out, cap, pos, " ");
        pos = sh_app_u32(out, cap, pos, s->frees); pos = sh_app_str(out, cap, pos, "\n");
    }
    return (long)pos;
}

static void after_open_avc_cache_stats(hook_fargs2_t *a, void *u)
{
    void *filp;

    if (should_bypass_clean_filter(current_uid()))
        return;
    if ((long)a->ret != 0)
        return;
    filp = (void *)a->arg1;
    if (!filp)
        return;
    WRITE_ONCE(g_avc_tracked_filps[g_avc_tracked_next % SH_AVC_FILP_SLOTS], filp);
    g_avc_tracked_next++;
}

static bool sh_filp_tracked_as_avc(void *filp)
{
    unsigned i;

    for (i = 0; i < SH_AVC_FILP_SLOTS; i++) {
        if (READ_ONCE(g_avc_tracked_filps[i]) == filp)
            return true;
    }
    return false;
}

static void before_seq_read(hook_fargs4_t *a, void *u)
{
    void *filp = (void *)a->arg0;
    long len;

    if (should_bypass_clean_filter(current_uid()))
        return;
    if (!filp || !sh_filp_tracked_as_avc(filp))
        return;
    len = sh_format_avc_cache_stats(g_stats_page, sizeof(g_stats_page));
    if (len <= 0)
        return;
    sh_override_user_read(a, g_stats_page, (size_t)len);
}

static long sh_format_sidtab_hash_stats(char *out, size_t cap)
{
    unsigned long state_addr, backup_sym, state_policy_off, backup;
    long state_pol_off_signed;
    char *policy, *backup_policy, *live_db, *backup_db, *sidtab;
    u32 *orig_typesp, *orig_usersp, *orig_rolesp;
    u32 orig_types, orig_users, orig_roles;
    unsigned long hash_off, list_off, ctx_off, type_off, len_off;
    unsigned long buckets, i;
    int entries = 0, slots_used = 0, max_chain = 0;
    size_t pos = 0;

    state_addr = (unsigned long)lookup_name_optional_suffix("selinux_state");
    backup_sym = (unsigned long)lookup_name_optional_suffix("backup_sepolicy");
    state_pol_off_signed = g_layout.selinux_state_policy;
    state_policy_off = (unsigned long)state_pol_off_signed;
    if (!state_addr || !backup_sym || state_pol_off_signed < 0 ||
        !g_layout.selinux_policy_sidtab ||
        !g_layout.selinux_policy_policydb || !g_layout.selinux_policy_latest_granting ||
        !g_layout.sidtab_context_to_sid || !g_layout.sidtab_entry_list ||
        !g_layout.sidtab_entry_context || !g_layout.context_type ||
        !g_layout.context_len || !g_layout.policydb_types_nprim ||
        !g_layout.policydb_users_nprim || !g_layout.policydb_roles_nprim)
        return -1;
    policy = READ_ONCE(*(char **)(state_addr + state_policy_off));
    backup = READ_ONCE(*(unsigned long *)backup_sym);
    if (!policy || !backup)
        return -1;
    backup_policy = (char *)backup;
    live_db = policy + g_layout.selinux_policy_policydb;
    backup_db = backup_policy + g_layout.selinux_policy_policydb;
    sidtab = READ_ONCE(*(char **)(policy + g_layout.selinux_policy_sidtab));
    if (!sidtab)
        return -1;

    orig_typesp = (u32 *)(backup_db + g_layout.policydb_types_nprim);
    orig_usersp = (u32 *)(backup_db + g_layout.policydb_users_nprim);
    orig_rolesp = (u32 *)(backup_db + g_layout.policydb_roles_nprim);
    orig_types = orig_typesp ? *orig_typesp : 0;
    orig_users = orig_usersp ? *orig_usersp : 0;
    orig_roles = orig_rolesp ? *orig_rolesp : 0;
    if (!orig_types)
        return -1;

    hash_off = (unsigned long)g_layout.sidtab_context_to_sid;
    list_off = (unsigned long)g_layout.sidtab_entry_list;
    ctx_off = (unsigned long)g_layout.sidtab_entry_context;
    type_off = (unsigned long)g_layout.context_type;
    len_off = (unsigned long)g_layout.context_len;
    buckets = g_layout.sidtab_buckets > 0 && g_layout.sidtab_buckets <= 65536 ?
              (unsigned long)g_layout.sidtab_buckets : 512;

    (void)live_db;
    for (i = 0; i < buckets; i++) {
        char *node = READ_ONCE(*(char **)(sidtab + hash_off + i * sizeof(void *)));
        int chain = 0;

        while (node) {
            char *entry = node - list_off;
            char *ctx = entry + ctx_off;
            u32 len = *(u32 *)(ctx + len_off);
            u32 type = *(u32 *)(ctx + type_off);

            if (!len && type && type <= orig_types)
                entries++;
            chain++;
            node = READ_ONCE(*(char **)node);
        }
        if (chain) {
            slots_used++;
            if (chain > max_chain)
                max_chain = chain;
        }
    }
    (void)orig_users;
    (void)orig_roles;

    pos = sh_app_str(out, cap, pos, "entries: ");
    pos = sh_app_u32(out, cap, pos, (u32)entries);
    pos = sh_app_str(out, cap, pos, "\nbuckets used: ");
    pos = sh_app_u32(out, cap, pos, (u32)slots_used);
    pos = sh_app_str(out, cap, pos, "/");
    pos = sh_app_u32(out, cap, pos, (u32)buckets);
    pos = sh_app_str(out, cap, pos, "\nlongest chain: ");
    pos = sh_app_u32(out, cap, pos, (u32)max_chain);
    pos = sh_app_str(out, cap, pos, "\n");
    return (long)pos;
}

static void before_sel_read_sidtab_hash_stats(hook_fargs4_t *a, void *u)
{
    long len;

    if (should_bypass_clean_filter(current_uid()))
        return;
    len = sh_format_sidtab_hash_stats(g_stats_page, sizeof(g_stats_page));
    if (len <= 0)
        return;
    sh_override_user_read(a, g_stats_page, (size_t)len);
}

/*
 * Returns true when at least one stats hook was installed.  Missing BTF config
 * only disables the filtered sidtab output; core hide/status hooks stay up.
 */
static bool install_sukisu_stats_hooks(void)
{
    unsigned long addr;
    void *before;
    int argc;
    hook_err_t err;

    /* /avc/cache_stats: track opens and replace seq_read output for that file. */
    if (!READ_ONCE(g_stats_avc_cache_hooked)) {
        addr = (unsigned long)lookup_name_optional_suffix("sel_open_avc_cache_stats");
        if (addr && !write_hook_present((void *)addr)) {
            err = hook_wrap((void *)addr, 2, NULL, after_open_avc_cache_stats, NULL);
            if (err == HOOK_NO_ERR) {
                record_inline_hook((void *)addr, NULL, after_open_avc_cache_stats);
                WRITE_ONCE(g_stats_avc_cache_hooked, true);
            }
        }
        addr = (unsigned long)lookup_name_optional_suffix("seq_read");
        if (addr && !write_hook_present((void *)addr)) {
            err = hook_wrap((void *)addr, 4, before_seq_read, NULL, NULL);
            if (err == HOOK_NO_ERR) {
                record_inline_hook((void *)addr, before_seq_read, NULL);
                WRITE_ONCE(g_stats_avc_cache_hooked, true);
            } else {
                pr_warn("[selinux_hook] hook seq_read failed err=%d\n", (int)err);
            }
        }
    }

    /* /ss/sidtab_hash_stats */
    if (!READ_ONCE(g_stats_sidtab_hooked)) {
        addr = (unsigned long)lookup_name_optional_suffix("sel_read_sidtab_hash_stats");
        if (!addr) {
            before = NULL;
            argc = 4;
        } else if (!write_hook_present((void *)addr)) {
            before = (void *)before_sel_read_sidtab_hash_stats;
            argc = 4;
            err = hook_wrap((void *)addr, argc, before, NULL, NULL);
            if (err == HOOK_NO_ERR) {
                record_inline_hook((void *)addr, before, NULL);
                WRITE_ONCE(g_stats_sidtab_hooked, true);
            } else {
                pr_warn("[selinux_hook] hook sel_read_sidtab_hash_stats failed err=%d\n", (int)err);
            }
        }
    }
    return READ_ONCE(g_stats_avc_cache_hooked) || READ_ONCE(g_stats_sidtab_hooked);
}

static long init(const char *args, const char *event, void *__user r)
{
    unsigned long addr;
    int rc;

    selinux_hook_dbg("[selinux_hook] init event=%s\n", event ?: "(null)");
    (void)args;

    /* Initialize clean status bytes based on kernel version */
    fill_clean_status_bytes(g_clean_status_bytes);
    selinux_hook_dbg("[selinux_hook] clean status: kver=%u.%u seq=%u pload=%u\n",
                     (unsigned)(kver >> 16), (unsigned)((kver >> 8) & 0xff),
                     get_u32_le(g_clean_status_bytes + 4),
                     get_u32_le(g_clean_status_bytes + 12));
    pr_info("[selinux_hook] kernel kver=%x legacy_blob_abi=%d\n",
            kver, use_legacy_clean_blob_query() ? 1 : 0);
    resolve_required_symbols_once();

    /* Raw spinlock helpers — kfunc wrappers are not exported on this kernel,
     * so resolve through kallsyms and call via function pointer.  The locks
     * become no-ops if resolution fails, which is acceptable for these
     * scope arrays (they only see per-task scope entry/exit pairs that
     * are also serialized against themselves). */
    g_raw_spin_lock_fn = (raw_spin_lock_fn_t)lookup_name_optional_suffix("_raw_spin_lock");
    g_raw_spin_unlock_fn = (raw_spin_unlock_fn_t)lookup_name_optional_suffix("_raw_spin_unlock");
    if (!g_raw_spin_lock_fn || !g_raw_spin_unlock_fn)
        pr_warn("[selinux_hook] raw_spin_lock/unlock unresolved: lock=%px unlock=%px; scope/cache lock will be a no-op\n",
                g_raw_spin_lock_fn, g_raw_spin_unlock_fn);

    copy_from_kernel_nofault_fn = (void *)lookup_name_optional_suffix("copy_from_kernel_nofault");
    if (!copy_from_kernel_nofault_fn)
        copy_from_kernel_nofault_fn = (void *)lookup_name_optional_suffix("probe_kernel_read");
    vmalloc_fn = (void *)lookup_name_optional_suffix("vmalloc");
    if (!vmalloc_fn)
        vmalloc_fn = (void *)lookup_name_optional_suffix("vmalloc_noprof");
    vmalloc_to_page_fn = (void *)lookup_name_optional_suffix("vmalloc_to_page");
    vfree_fn = (void *)lookup_name_optional_suffix("vfree");
    filp_open_fn = (void *)lookup_name_optional_suffix("filp_open");
    filp_close_fn = (void *)lookup_name_optional_suffix("filp_close");
    kernel_read_fn = (void *)lookup_name_optional_suffix("kernel_read");
    vfs_llseek_fn = (void *)lookup_name_optional_suffix("vfs_llseek");
    g_selinux_state = lookup_name_optional_suffix("selinux_state");
    if (!filp_open_fn || !filp_close_fn || !kernel_read_fn || !vfs_llseek_fn)
        pr_warn("[selinux_hook] cannot find file-read symbols: filp_open=%px filp_close=%px kernel_read=%px vfs_llseek=%px\n",
                filp_open_fn, filp_close_fn, kernel_read_fn, vfs_llseek_fn);
    sh_load_layout();
    security_load_policy_fn = (void *)lookup_name_optional_suffix("security_load_policy");
    security_context_to_sid_fn = (void *)lookup_name_optional_suffix("security_context_to_sid");
    security_context_to_sid_compat_fn = (void *)security_context_to_sid_fn;
    policydb_read_fn = (void *)lookup_name_optional_suffix("policydb_read");
    policydb_destroy_fn = (void *)lookup_name_optional_suffix("policydb_destroy");
    log_symbol_addr("selinux_state", g_selinux_state);
    log_symbol_addr("security_context_to_sid", (void *)security_context_to_sid_fn);
    log_symbol_addr("security_load_policy", (void *)security_load_policy_fn);
    log_symbol_addr("policydb_read", (void *)policydb_read_fn);
    log_symbol_addr("policydb_destroy", (void *)policydb_destroy_fn);
    pr_info("[selinux_hook] compat route: state_calls=%d policydb_redirect=%d\n",
            selinux_compat_call_needed() ? 1 : 0,
            clean_policydb_redirect_supported() ? 1 : 0);
    if (selinux_compat_call_needed())
        pr_info("[selinux_hook] SELinux compat calls enabled kver=%x state=%px\n",
                kver, g_selinux_state);
    /* Feature 4 off: SukiSU drops backup_sepolicy at boot_completed.  Pin it
     * first so our clean backend never points at freed policy memory. */
    install_sukisu_backup_keep_hook();
    /* Keep the clean policy snapshot available to redirect-capable hooks. */
    snapshot_clean_policy("module_init");
    if (!security_context_to_sid_fn)
        pr_warn("[selinux_hook] cannot find security_context_to_sid, procattr clean-policy redirect unavailable\n");
    if (!policydb_read_fn || !policydb_destroy_fn)
        pr_warn("[selinux_hook] cannot find policydb_read/policydb_destroy, clean policydb redirect disabled\n");
    pr_info("[selinux_hook] CLEAN context backend ready=%d\n",
            selinux_policy_backend_ready() ? 1 : 0);

    /* These hooks are deliberately best-effort.  A missing symbol or an ABI
     * mismatch must leave the stock SELinux path available and must not abort
     * the rest of the module. */
    install_inode_setxattr_hook();
    if (kver >= VERSION(5, 5, 0))
        install_context_to_sid_hook();

    bool status_page_redirect = false;
    status_page_redirect = install_status_page_redirect();
    if (status_page_redirect) pr_info("[selinux_hook] status page redirect successfully\n");
    else pr_warn("[selinux_hook] status page redirect failed\n");
    /* On failure, leave the kernel's native status mmap path untouched. */

    if (!security_load_policy_fn) {
        pr_warn("[selinux_hook] cannot find security_load_policy, deferred clean policy capture disabled\n");
    } else if (!READ_ONCE(g_clean_policy_blob)) {
        int argc = selinux_compat_call_needed() ? 4 : 3;

        record_inline_hook((void *)security_load_policy_fn,
                           before_security_load_policy,
                           after_security_load_policy);
        pr_info("[selinux_hook] hook security_load_policy argc=%d for deferred Magisk policy capture\n", argc);
        hook_wrap((void *)security_load_policy_fn, argc,
                  before_security_load_policy, after_security_load_policy, NULL);
    } else {
        selinux_hook_dbg("[selinux_hook] security_load_policy capture skipped; clean policy already loaded\n");
    }

    if (clean_policydb_redirect_supported()) {
        addr = (unsigned long)lookup_name_optional_suffix("selinux_setprocattr");
        if (addr) {
            record_inline_hook((void *)addr, before_selinux_setprocattr_clean_eval,
                               after_selinux_setprocattr_clean_eval);
            selinux_hook_dbg("[selinux_hook] hook selinux_setprocattr argc=3 clean-eval\n");
            hook_wrap((void *)addr, 3, before_selinux_setprocattr_clean_eval,
                      after_selinux_setprocattr_clean_eval, NULL);
        } else {
            pr_warn("[selinux_hook] cannot find selinux_setprocattr\n");
        }
    } else {
        selinux_hook_dbg("[selinux_hook] skip selinux_setprocattr clean-eval; policydb redirect unsupported\n");
    }

    if (clean_policydb_redirect_supported()) {
        rc = install_write_op_hooks();
        if (rc == -EOPNOTSUPP) {
            pr_warn("[selinux_hook] direct selinuxfs write hooks unavailable; continuing without access/context redirect\n");
        } else if (rc) {
            uninstall_inline_hooks();
            return rc;
        }
    } else {
        selinux_hook_dbg("[selinux_hook] skip /access and /context hooks; policydb redirect unsupported\n");
    }

    /* Policydb redirect hooks / policydb 重定向 hooks. */
	addr = (unsigned long)lookup_name_optional_suffix("context_struct_compute_av");
	if (!addr)
		addr = (unsigned long)lookup_name_numbered_suffix("context_struct_compute_av");
    if (addr && clean_policydb_redirect_supported()) {
        record_inline_hook((void *)addr, before_policydb_arg0, NULL);
        pr_info("[selinux_hook] hook context_struct_compute_av argc=6\n");
        hook_wrap((void *)addr, 6, before_policydb_arg0, NULL, NULL);
    } else if (!addr) {
        pr_warn("[selinux_hook] cannot find context_struct_compute_av\n");
    } else {
        selinux_hook_dbg("[selinux_hook] skip context_struct_compute_av; policydb redirect unsupported\n");
    }

    addr = (unsigned long)lookup_name_optional_suffix("string_to_context_struct");
    if (addr) {
        if (clean_policydb_redirect_supported()) {
            record_inline_hook((void *)addr, before_policydb_arg0, NULL);
            pr_info("[selinux_hook] hook string_to_context_struct argc=5\n");
            hook_wrap((void *)addr, 5, before_policydb_arg0, NULL, NULL);
        }
    } else {
        pr_warn("[selinux_hook] cannot find string_to_context_struct\n");
    }

    addr = (unsigned long)lookup_name_optional_suffix("selinux_complete_init");
    if (addr) {
        record_inline_hook((void *)addr, NULL, after_selinux_complete_init);
        pr_info("[selinux_hook] hook selinux_complete_init argc=0\n");
        hook_wrap((void *)addr, 0, NULL, after_selinux_complete_init, NULL);
    } else {
        pr_warn("[selinux_hook] cannot find selinux_complete_init\n");
    }

    addr = (unsigned long)lookup_name_optional_suffix("selinux_policy_commit");
    if (addr) {
        int argc = selinux_compat_call_needed() ? 2 : 1;

        record_inline_hook((void *)addr, NULL, after_selinux_policy_commit);
        pr_info("[selinux_hook] hook selinux_policy_commit argc=%d mode=%s\n",
                argc, selinux_compat_call_needed() ? "state+load_state" : "load_state");
        hook_wrap((void *)addr, argc, NULL, after_selinux_policy_commit, NULL);
    } else {
        pr_warn("[selinux_hook] cannot find selinux_policy_commit\n");
    }

    install_sukisu_stats_hooks();
    if (READ_ONCE(g_stats_avc_cache_hooked) || READ_ONCE(g_stats_sidtab_hooked))
        pr_info("[selinux_hook] stats hooks avc_cache=%d sidtab=%d\n",
                READ_ONCE(g_stats_avc_cache_hooked) ? 1 : 0,
                READ_ONCE(g_stats_sidtab_hooked) ? 1 : 0);

    selinux_hook_dbg("[selinux_hook] %d hooks installed\n", g_hooks);
    return 0;
}

static long exit_(void *__user r)
{
    uninstall_inline_hooks();

    /* The backend owns an independent sidtab but borrows the parsed policydb;
     * tear it down before releasing that policydb. */
    selinux_policy_backend_destroy();

    /*
     * The fake page is returned through selinux_kernel_status_page() and may
     * still be referenced by already-open status files or VMAs.  Freeing it
     * here prevents a persistent vmalloc leak, but deliberately accepts the
     * resulting stale-reference/UAF risk during module unload.
     */
    if (g_fake_status_page) {
        /*
         * Already-open status files/VMAs may still reference this page.
         * Leak the single 4K page instead of risking a UAF on module unload;
         * the page is fresh again on the next boot.
         */
        pr_info("[selinux_hook] leaving fake status page %px allocated to avoid stale VMA/file UAF\n",
                g_fake_status_page);
        g_fake_status_page = NULL;
        g_fake_status_page_struct = NULL;
        WRITE_ONCE(g_status_open_hooked, false);
        WRITE_ONCE(g_status_page_redirect_hooked, false);
    }

    g_policy_capture_in_progress = false;

    if (READ_ONCE(g_clean_policydb_direct) && g_clean_policydb) {
        if (policydb_destroy_fn)
            policydb_destroy_fn((struct policydb *)g_clean_policydb);
        if (vfree_fn)
            vfree_fn(g_clean_policydb);
        WRITE_ONCE(g_clean_policydb, NULL);
        WRITE_ONCE(g_clean_policydb_direct, false);
    } else {
        /* Borrowed SukiSU backup: never freed here, just drop our pointer. */
        WRITE_ONCE(g_clean_policydb, NULL);
        WRITE_ONCE(g_sukisu_backup_active, false);
    }

    if (g_clean_policy_blob) {
        if (vfree_fn)
            vfree_fn(g_clean_policy_blob);
        g_clean_policy_blob = NULL;
        g_clean_policy_len = 0;
    }

    sh_btf_release();

    selinux_hook_dbg("[selinux_hook] exited\n");
    return 0;
}

static sel_hook_state_t module_get_working_mode(void) // Used to identify the working mode
{
    bool redirect_supported = clean_policydb_redirect_supported();
    bool has_clean_policydb = READ_ONCE(g_clean_policydb) != NULL;

    if (!redirect_supported)
        return SEL_HOOK_STATE_UNSUPORRT;
    if (!has_clean_policydb)
        return SEL_HOOK_STATE_POLICYDB_REQ;
    return SEL_HOOK_STATE_NORMAL;
}

static long control(const char* args, char* __user out_msg, int outlen)
{
    sel_hook_state_t state;
    const char *state_str;
    int copied;
    size_t len;

    if (!args || !out_msg || outlen <= 0)
        return -EINVAL;

    if (str_eq_lit(args, "mode")) {
        state = module_get_working_mode();
        switch (state) {
        case SEL_HOOK_STATE_NORMAL:
            state_str = "NORMAL";
            break;
        case SEL_HOOK_STATE_POLICYDB_REQ:
            state_str = "POLICYDB_REQ";
            break;
        case SEL_HOOK_STATE_UNSUPORRT:
            state_str = "UNSUPORRT";
            break;
        default:
            state_str = "UNKNOWN";
            break;
        }

        len = str_len_safe(state_str);
        if (outlen < len)
            return -EINVAL;
        
        copied = compat_copy_to_user(out_msg, state_str, (int)len);
        if (copied != (int)len)
            return -EFAULT;
        
        return 0;
    }
    
    return -EINVAL;
}

KPM_INIT(init);
KPM_CTL0(control);
KPM_EXIT(exit_);
