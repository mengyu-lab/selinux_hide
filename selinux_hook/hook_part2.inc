static bool sh_btf_set_base(const void *base, size_t known_len, void *owned)
{
    struct sh_btf_header h;
    u64 need;
    const u8 *hb;
    const char *strs;

    if (!base)
        return false;
    if (known_len) {
        sh_btf_copy_small(&h, base, sizeof(h));
    } else {
        if (!copy_from_kernel_nofault_fn ||
            copy_from_kernel_nofault_fn(&h, base, sizeof(h)) != 0)
            return false;
    }
    if (h.magic != SH_BTF_MAGIC || h.version != 1 || h.flags != 0 ||
        h.hdr_len < sizeof(h) || h.hdr_len > 256)
        return false;
    if (!h.type_len || !h.str_len ||
        h.type_len > SH_BTF_MAX_BLOB || h.str_len > SH_BTF_MAX_BLOB)
        return false;
    if ((u64)h.type_off + h.type_len > h.str_off)
        return false;
    need = (u64)h.hdr_len + (u64)h.str_off + h.str_len;
    if (known_len) {
        if (need > known_len)
            return false;
    } else if (need > SH_BTF_MAX_BLOB) {
        return false;
    }
    hb = (const u8 *)base;
    strs = (const char *)(hb + h.hdr_len + h.str_off);
    if (known_len && (strs[0] != '\0' || strs[h.str_len - 1] != '\0'))
        return false;

    g_btf.base = hb;
    g_btf.types = hb + h.hdr_len + h.type_off;
    g_btf.strs = strs;
    g_btf.type_len = h.type_len;
    g_btf.str_len = h.str_len;
    g_btf.owned = owned;
    g_btf.ready = true;
    return true;
}

static bool sh_btf_init_symbols(void)
{
    unsigned long start, stop, sym;
    void *btf = NULL;
    size_t off;

    if (!copy_from_kernel_nofault_fn)
        return false;

    start = (unsigned long)lookup_name_optional_suffix("__start_BTF");
    stop = (unsigned long)lookup_name_optional_suffix("__stop_BTF");
    if (start && stop > start && stop - start < SH_BTF_MAX_BLOB) {
        if (sh_btf_set_base((const void *)start, (size_t)(stop - start), NULL)) {
            pr_info("[selinux_hook] BTF found via __start_BTF len=%lu\n", stop - start);
            return true;
        }
    }

    sym = (unsigned long)lookup_name_optional_suffix("btf_vmlinux");
    if (!sym)
        return false;
    if (copy_from_kernel_nofault_fn(&btf, (const void *)sym, sizeof(btf)) != 0 ||
        !btf) {
        pr_info("[selinux_hook] btf_vmlinux symbol found but pointer is empty\n");
        return false;
    }
    /* struct btf has data as its first member on supported kernels; scanning
     * the first few pointer slots keeps us safe across minor layout changes. */
    for (off = 0; off <= 64; off += sizeof(void *)) {
        void *cand = NULL;
        struct sh_btf_header h;

        if (copy_from_kernel_nofault_fn(&cand, (char *)btf + off, sizeof(cand)) != 0 ||
            !cand)
            continue;
        if (copy_from_kernel_nofault_fn(&h, cand, sizeof(h)) != 0)
            continue;
        if (h.magic != SH_BTF_MAGIC)
            continue;
        if (sh_btf_set_base(cand, 0, NULL)) {
            pr_info("[selinux_hook] BTF found via btf_vmlinux+%zu\n", off);
            return true;
        }
    }
    pr_info("[selinux_hook] btf_vmlinux found but raw BTF data pointer was not located\n");
    return false;
}

static bool sh_btf_init_file(void)
{
    static const char path[] = "/sys/kernel/btf/vmlinux";
    struct file *filp;
    loff_t len, pos = 0;
    void *buf;
    int tries = 0;

    if (!filp_open_fn || !filp_close_fn || !kernel_read_fn ||
        !vfs_llseek_fn || !vmalloc_fn || !vfree_fn)
        return false;
    filp = filp_open_fn(path, O_RDONLY, 0);
    if (!filp || IS_ERR(filp)) {
        pr_warn("[selinux_hook] BTF open %s failed rc=%ld\n", path,
                filp ? PTR_ERR(filp) : -ENOENT);
        return false;
    }
    len = vfs_llseek_fn(filp, 0, SEEK_END);
    if (len < 64 || len > (loff_t)SH_BTF_MAX_BLOB) {
        pr_warn("[selinux_hook] BTF bad file len=%lld\n", len);
        filp_close_fn(filp, 0);
        return false;
    }
    vfs_llseek_fn(filp, 0, SEEK_SET);
    buf = vmalloc_fn((unsigned long)len);
    if (!buf) {
        pr_warn("[selinux_hook] BTF vmalloc failed len=%lld\n", len);
        filp_close_fn(filp, 0);
        return false;
    }
    while (pos < len && tries++ < 64) {
        ssize_t n = call_kernel_read_file(filp, (char *)buf + pos,
                                          (size_t)(len - pos), &pos);

        if (n <= 0)
            break;
    }
    filp_close_fn(filp, 0);
    if (pos != len) {
        pr_warn("[selinux_hook] BTF read failed pos=%lld len=%lld\n", pos, len);
        vfree_fn(buf);
        return false;
    }
    if (!sh_btf_set_base(buf, (size_t)len, buf)) {
        pr_warn("[selinux_hook] BTF file has invalid header\n");
        vfree_fn(buf);
        return false;
    }
    pr_info("[selinux_hook] BTF loaded from %s len=%lld\n", path, len);
    return true;
}

static bool sh_btf_init(void)
{
    if (g_btf.ready)
        return true;
    if (sh_btf_init_symbols())
        return true;
    return sh_btf_init_file();
}

static int sh_btf_fill_layout(void)
{
    u32 mt = 0, nelems = 0;
    long v;
    int n = 0;

#define SH_BTF_SET(field, sname, mname) do { \
        v = sh_btf_member_offset((sname), (mname)); \
        if (v >= 0) { g_layout.field = v; n++; } \
    } while (0)

    SH_BTF_SET(selinux_policy_policydb, "selinux_policy", "policydb");
    SH_BTF_SET(selinux_policy_sidtab, "selinux_policy", "sidtab");
    SH_BTF_SET(selinux_policy_latest_granting, "selinux_policy", "latest_granting");
    SH_BTF_SET(selinux_state_policy, "selinux_state", "policy");
    SH_BTF_SET(file_private_data, "file", "private_data");
    SH_BTF_SET(file_f_op, "file", "f_op");
    SH_BTF_SET(file_operations_open, "file_operations", "open");
    SH_BTF_SET(file_operations_read, "file_operations", "read");
    SH_BTF_SET(sidtab_entry_list, "sidtab_entry", "list");
    SH_BTF_SET(sidtab_entry_context, "sidtab_entry", "context");
    SH_BTF_SET(context_type, "context", "type");
    SH_BTF_SET(context_len, "context", "len");
    SH_BTF_SET(avc_lookups, "avc_cache_stats", "lookups");
    SH_BTF_SET(avc_misses, "avc_cache_stats", "misses");
    SH_BTF_SET(avc_allocations, "avc_cache_stats", "allocations");
    SH_BTF_SET(avc_reclaims, "avc_cache_stats", "reclaims");
    SH_BTF_SET(avc_frees, "avc_cache_stats", "frees");
#undef SH_BTF_SET

    v = sh_btf_top_member("sidtab", "context_to_sid", &mt);
    if (v >= 0) {
        g_layout.sidtab_context_to_sid = v;
        n++;
        if (sh_btf_array_info(mt, NULL, &nelems) == 0 &&
            nelems > 0 && nelems <= 65536) {
            g_layout.sidtab_buckets = (long)nelems;
            n++;
        }
    }
    v = sh_btf_symtab_nprim(3 /* types */);
    if (v >= 0) {
        g_layout.policydb_types_nprim = v;
        n++;
    }
    v = sh_btf_symtab_nprim(2 /* roles */);
    if (v >= 0) {
        g_layout.policydb_roles_nprim = v;
        n++;
    }
    v = sh_btf_symtab_nprim(4 /* users */);
    if (v >= 0) {
        g_layout.policydb_users_nprim = v;
        n++;
    }
    return n;
}

static void sh_load_layout(void)
{
    int n;

    if (!sh_btf_init()) {
        pr_warn("[selinux_hook] kernel BTF unavailable; layout offsets remain fallback values\n");
        return;
    }
    n = sh_btf_fill_layout();
    pr_info("[selinux_hook] layout from BTF filled=%d policy_db=%ld sidtab=%ld lg=%ld state_pol=%ld file_priv=%ld file_fop=%ld sidtab_hash=%ld buckets=%ld entry_list=%ld entry_ctx=%ld ctx_type=%ld ctx_len=%ld nprim(t/r/u)=%ld/%ld/%ld\n",
            n,
            g_layout.selinux_policy_policydb, g_layout.selinux_policy_sidtab,
            g_layout.selinux_policy_latest_granting, g_layout.selinux_state_policy,
            g_layout.file_private_data, g_layout.file_f_op,
            g_layout.sidtab_context_to_sid, g_layout.sidtab_buckets,
            g_layout.sidtab_entry_list, g_layout.sidtab_entry_context,
            g_layout.context_type, g_layout.context_len,
            g_layout.policydb_types_nprim, g_layout.policydb_roles_nprim,
            g_layout.policydb_users_nprim);
}

static void sh_btf_release(void)
{
    if (g_btf.owned && vfree_fn)
        vfree_fn(g_btf.owned);
    g_btf.base = NULL;
    g_btf.types = NULL;
    g_btf.strs = NULL;
    g_btf.type_len = 0;
    g_btf.str_len = 0;
    g_btf.owned = NULL;
    g_btf.ready = false;
}

/*
 * SukiSU keeps a deep-copied pre-KernelSU policy in the global
 * backup_sepolicy pointer.  That is the clean policy YukiSU's selinux_hide
 * evaluates against, so prefer it over Magisk's policy file.  The policydb
 * member offset is queried through KernelPatch BTF at runtime; fall back to
 * the historical struct layout (sidtab pointer first).
 */
static bool try_activate_sukisu_backup(const char *reason)
{
    unsigned long sym;
    void *policy;
    void *policydb;
    long off;

    if (READ_ONCE(g_clean_policydb))
        return true;

    sym = (unsigned long)lookup_name_optional_suffix("backup_sepolicy");
    if (!sym) {
        selinux_hook_dbg("[selinux_hook] backup_sepolicy symbol not found\n");
        return false;
    }
    policy = READ_ONCE(*(void **)sym);
    if (!policy) {
        pr_warn("[selinux_hook] backup_sepolicy is NULL at %s\n", reason ?: "?");
        return false;
    }

    off = READ_ONCE(g_layout.selinux_policy_policydb);
    if (off < 0)
        off = sh_btf_member_offset("selinux_policy", "policydb");
    if (off < 0 || off > 0x1000)
        off = (long)sizeof(void *);
    policydb = (void *)((char *)policy + off);

    WRITE_ONCE(g_sukisu_backup_sym, sym);
    WRITE_ONCE(g_sukisu_backup_policy, policy);
    WRITE_ONCE(g_clean_policydb, policydb);
    WRITE_ONCE(g_clean_policydb_direct, false);
    WRITE_ONCE(g_sukisu_backup_active, true);

    if (!selinux_policy_backend_set(policydb))
        pr_warn("[selinux_hook] SukiSU backup policydb set but context backend unavailable\n");
    pr_info("[selinux_hook] CLEAN policy from SukiSU backup_sepolicy=%px policydb=%px off=%ld reason=%s\n",
            policy, policydb, off, reason ?: "?");
    return true;
}

/*
 * SukiSU frees backup_sepolicy at boot_completed when feature 4 has never
 * been enabled.  Our clean backend borrows that policydb, so keep the backup
 * alive while this KPM is loaded; the alternative is a use-after-free once
 * the boot completes and an app queries /access or /context.
 */
static bool sh_sukisu_backup_alive(void)
{
    unsigned long sym;
    void *cur;

    if (!READ_ONCE(g_sukisu_backup_active))
        return true;
    sym = READ_ONCE(g_sukisu_backup_sym);
    if (!sym)
        return true;
    cur = READ_ONCE(*(void **)sym);
    if (cur && cur == READ_ONCE(g_sukisu_backup_policy))
        return true;
    if (!READ_ONCE(g_backup_lost_warned)) {
        WRITE_ONCE(g_backup_lost_warned, true);
        pr_warn("[selinux_hook] SukiSU backup_sepolicy disappeared (now=%px); disabling clean-policy redirect\n", cur);
    }
    return false;
}

static void before_ksu_selinux_hide_drop_backup(hook_fargs0_t *a, void *u)
{
    unsigned long sym = READ_ONCE(g_sukisu_backup_sym);
    void *policy = NULL;

    if (!sym)
        sym = (unsigned long)lookup_name_optional_suffix("backup_sepolicy");
    if (sym)
        policy = READ_ONCE(*(void **)sym);
    if (!policy)
        return;
    a->skip_origin = 1;
    pr_info("[selinux_hook] kept SukiSU backup_sepolicy=%px alive (feature 4 off)\n", policy);
}

static bool install_sukisu_backup_keep_hook(void)
{
    unsigned long keep_sym;
    unsigned long addr;
    hook_err_t err;

    if (READ_ONCE(g_backup_keep_hook_hooked))
        return true;
    /* Cheapest path: flip SukiSU's own keep_backup flag so its boot_completed
     * cleanup leaves backup_sepolicy alone even if the cleanup symbol is LTO'd. */
    keep_sym = (unsigned long)lookup_name_optional_suffix("ksu_selinux_hide_keep_backup");
    if (keep_sym) {
        WRITE_ONCE(*(bool *)keep_sym, true);
        WRITE_ONCE(g_backup_keep_hook_hooked, true);
        pr_info("[selinux_hook] set ksu_selinux_hide_keep_backup=true at %px\n", (void *)keep_sym);
        return true;
    }
    addr = (unsigned long)lookup_name_optional_suffix("ksu_selinux_hide_drop_backup_if_unused");
    if (!addr) {
        pr_warn("[selinux_hook] ksu_selinux_hide_drop_backup_if_unused not found; backup lifetime guard only\n");
        return false;
    }
    if (g_hooks >= (int)(sizeof(g_funcs) / sizeof(g_funcs[0])))
        return false;
    err = hook_wrap((void *)addr, 0, before_ksu_selinux_hide_drop_backup, NULL, NULL);
    if (err != HOOK_NO_ERR) {
        pr_warn("[selinux_hook] hook ksu_selinux_hide_drop_backup_if_unused failed err=%d\n", (int)err);
        return false;
    }
    record_inline_hook((void *)addr, before_ksu_selinux_hide_drop_backup, NULL);
    WRITE_ONCE(g_backup_keep_hook_hooked, true);
    pr_info("[selinux_hook] hooked ksu_selinux_hide_drop_backup_if_unused at %px\n", (void *)addr);
    return true;
}

static void snapshot_clean_policy(const char *reason)
{
    if (READ_ONCE(g_clean_policydb))
        return;

    if (try_activate_sukisu_backup(reason))
        return;

    if (READ_ONCE(g_clean_policy_blob))
        return;
    if (READ_ONCE(g_dirty_policy_seen))
        return;

    if (!snapshot_magisk_policy_file(reason, true))
        return;

    activate_clean_policy_blob(reason);
}

static bool finish_deferred_policy_capture(hook_fargs4_t *a, const char *stage,
                                           bool allow_fallback)
{
    void *data = NULL;
    size_t len = 0;

    if (READ_ONCE(g_clean_policy_blob))
        return true;
    if (READ_ONCE(g_dirty_policy_seen))
        return false;

    if (snapshot_magisk_policy_file(stage, true)) {
        activate_clean_policy_blob(stage);
        return READ_ONCE(g_clean_policy_blob) != NULL;
    }

    if (!allow_fallback) {
        selinux_hook_dbg("[selinux_hook] CLEAN Magisk policy unavailable during %s; waiting for after security_load_policy\n",
                         stage ?: "before");
        return false;
    }

    if (!a)
        return false;

    if (selinux_compat_call_needed()) {
        data = (void *)a->arg1;
        len = (size_t)a->arg2;
    } else {
        data = (void *)a->arg0;
        len = (size_t)a->arg1;
		if (len > MAGISK_POLICY_MAX_SIZE || !len || !data)
		{
			/* Some devices use stateful layouts but do not export the `selinux_state` symbol; 
			 * this execution branch is intended to address this situation. */
			data = (void *)a->arg1;
			len = (size_t)a->arg2;
		}
    }

    if (!data || !len || len > MAGISK_POLICY_MAX_SIZE || !vmalloc_fn) {
        pr_warn("[selinux_hook] CLEAN security_load_policy fallback rejected stage=%s data=%px len=%zu vmalloc=%px\n",
                stage ?: "after", data, len, vmalloc_fn);
        return false;
    }

    {
        void *src = data;
        void *copy = vmalloc_fn((unsigned long)len);

        if (!copy) {
            pr_warn("[selinux_hook] CLEAN security_load_policy fallback alloc failed stage=%s len=%zu\n",
                    stage ?: "after", len);
            return false;
        }
        copy_bytes(copy, src, len);
        data = copy;
    }
    if (!data) {
        pr_warn("[selinux_hook] CLEAN security_load_policy fallback alloc failed stage=%s len=%zu\n",
                stage ?: "after", len);
        return false;
    }

    WRITE_ONCE(g_clean_policy_has_magisk, buffer_contains_magisk(data, len));
    WRITE_ONCE(g_clean_policy_len, len);
    WRITE_ONCE(g_clean_policy_blob, data);
    pr_warn("[selinux_hook] CLEAN policy captured from security_load_policy args stage=%s blob=%px len=%zu has_magisk=%d\n",
            stage ?: "after", data, len, READ_ONCE(g_clean_policy_has_magisk));
    activate_clean_policy_blob(stage ?: "security_load_policy");
    return true;
}

static void before_security_load_policy(hook_fargs4_t *a, void *u)
{
    if (READ_ONCE(g_clean_policy_blob) || g_policy_capture_in_progress)
        return;

    g_policy_capture_in_progress = true;
    finish_deferred_policy_capture(a, "before_security_load_policy", false);
    g_policy_capture_in_progress = false;
}

static void after_security_load_policy(hook_fargs4_t *a, void *u)
{
    if (READ_ONCE(g_clean_policy_blob) || g_policy_capture_in_progress)
        return;
    if (a && (long)a->ret)
        return;

    g_policy_capture_in_progress = true;
    finish_deferred_policy_capture(a, "after_security_load_policy", true);
    g_policy_capture_in_progress = false;
}

static bool contains_magisk(const char *s, size_t len)
{
    return contains_case_literal(s, len, "magisk");
}

static bool contains_case_lit(const char *s, size_t len, const char *lit, size_t lit_len)
{
    size_t i;
    size_t j;

    if (!s || !lit || !lit_len || len < lit_len)
        return false;

    for (i = 0; i + lit_len <= len; i++) {
        for (j = 0; j < lit_len; j++) {
            if (!ascii_lower_eq(s[i + j], lit[j]))
                break;
        }
        if (j == lit_len)
            return true;
    }

    return false;
}

static size_t sanitize_query_sample(char *dst, size_t size)
{
    size_t i;

    if (!dst)
        return 0;

    for (i = 0; i < size && i < ACCESS_SAMPLE_MAX - 1; i++) {
        char c = dst[i];

        if (!c)
            break;
        if (c == '\n' || c == '\r' || c == '\t')
            c = ' ';
        dst[i] = c;
    }

    dst[i] = '\0';
    return i;
}

static size_t copy_query_sample(char *dst, const char *src, size_t size)
{
    size_t limit;
    long copied;

    if (!dst || !src)
        return 0;

    limit = size;
    if (!limit || limit > ACCESS_SAMPLE_MAX - 1)
        limit = ACCESS_SAMPLE_MAX - 1;

    dst[0] = '\0';

    if (copy_from_kernel_nofault_fn &&
        copy_from_kernel_nofault_fn(dst, src, limit) == 0) {
        dst[limit] = '\0';
        return sanitize_query_sample(dst, limit);
    }

    copied = compat_strncpy_from_user(dst, (const char __user *)src, limit + 1);
    if (copied <= 0) {
        dst[0] = '\0';
        return 0;
    }

    if ((size_t)copied > limit)
        copied = limit;
    return sanitize_query_sample(dst, (size_t)copied);
}

static bool enter_clean_eval_scope(void)
{
    void *task = current;
    int empty = -1;
    int i;
    u32 depth;
    bool entered = false;

    if (!clean_policydb_redirect_supported())
        return false;
    if (!READ_ONCE(g_clean_policydb) || !sh_sukisu_backup_alive())
        return false;

    if (g_raw_spin_lock_fn)
        g_raw_spin_lock_fn(&g_scopes_lock);
    for (i = 0; i < CLEAN_EVAL_SCOPE_SLOTS; i++) {
        if (g_clean_eval_scopes[i].task == task) {
            depth = g_clean_eval_scopes[i].depth + 1;
            g_clean_eval_scopes[i].depth = depth;
            WRITE_ONCE(g_clean_eval_depth, READ_ONCE(g_clean_eval_depth) + 1);
            entered = true;
            break;
        }
        if (empty < 0 && !g_clean_eval_scopes[i].task)
            empty = i;
    }

    if (!entered) {
        if (empty < 0) {
            if (g_raw_spin_unlock_fn)
        g_raw_spin_unlock_fn(&g_scopes_lock);
            pr_warn("[selinux_hook] clean eval scope slots exhausted task=%px comm=%s\n",
                    task, current_comm());
            return false;
        }
        g_clean_eval_scopes[empty].task = task;
        g_clean_eval_scopes[empty].depth = 1;
        g_clean_eval_scopes[empty].inode_depth = 0;
        WRITE_ONCE(g_clean_eval_depth, READ_ONCE(g_clean_eval_depth) + 1);
        entered = true;
    }
    if (g_raw_spin_unlock_fn)
        g_raw_spin_unlock_fn(&g_scopes_lock);
    return true;
}

static bool enter_inode_clean_eval_scope(void)
{
    void *task = current;
    int empty = -1;
    int i;

    if (!clean_policydb_redirect_supported() || !READ_ONCE(g_clean_policydb) ||
        !selinux_policy_backend_ready() || !sh_sukisu_backup_alive())
        return false;

    if (g_raw_spin_lock_fn)
        g_raw_spin_lock_fn(&g_scopes_lock);
    for (i = 0; i < CLEAN_EVAL_SCOPE_SLOTS; i++) {
        if (g_clean_eval_scopes[i].task == task) {
            g_clean_eval_scopes[i].depth++;
            g_clean_eval_scopes[i].inode_depth++;
            WRITE_ONCE(g_clean_eval_depth, READ_ONCE(g_clean_eval_depth) + 1);
            if (g_raw_spin_unlock_fn)
                g_raw_spin_unlock_fn(&g_scopes_lock);
            return true;
        }
        if (empty < 0 && !g_clean_eval_scopes[i].task)
            empty = i;
    }
    if (empty < 0) {
        if (g_raw_spin_unlock_fn)
            g_raw_spin_unlock_fn(&g_scopes_lock);
        pr_warn("[selinux_hook] inode clean eval scope slots exhausted task=%px comm=%s\n",
                task, current_comm());
        return false;
    }

    g_clean_eval_scopes[empty].task = task;
    g_clean_eval_scopes[empty].depth = 1;
    g_clean_eval_scopes[empty].inode_depth = 1;
    WRITE_ONCE(g_clean_eval_depth, READ_ONCE(g_clean_eval_depth) + 1);
    if (g_raw_spin_unlock_fn)
        g_raw_spin_unlock_fn(&g_scopes_lock);
    return true;
}

static void leave_clean_eval_scope(void)
{
    void *task = current;
    int i;
    u32 depth;

    if (g_raw_spin_lock_fn)
        g_raw_spin_lock_fn(&g_scopes_lock);
    for (i = 0; i < CLEAN_EVAL_SCOPE_SLOTS; i++) {
        if (g_clean_eval_scopes[i].task != task)
            continue;

        depth = g_clean_eval_scopes[i].depth;
        if (depth > 1) {
            g_clean_eval_scopes[i].depth = depth - 1;
        } else {
            g_clean_eval_scopes[i].depth = 0;
            g_clean_eval_scopes[i].inode_depth = 0;
            g_clean_eval_scopes[i].task = NULL;
        }
        if (READ_ONCE(g_clean_eval_depth))
            WRITE_ONCE(g_clean_eval_depth, READ_ONCE(g_clean_eval_depth) - 1);
        if (g_raw_spin_unlock_fn)
        g_raw_spin_unlock_fn(&g_scopes_lock);
        return;
    }
    if (g_raw_spin_unlock_fn)
        g_raw_spin_unlock_fn(&g_scopes_lock);
}

static void leave_inode_clean_eval_scope(void)
{
    void *task = current;
    int i;

    if (g_raw_spin_lock_fn)
        g_raw_spin_lock_fn(&g_scopes_lock);
    for (i = 0; i < CLEAN_EVAL_SCOPE_SLOTS; i++) {
        if (g_clean_eval_scopes[i].task != task ||
            !g_clean_eval_scopes[i].inode_depth)
            continue;
        g_clean_eval_scopes[i].inode_depth--;
        if (g_clean_eval_scopes[i].depth > 1) {
            g_clean_eval_scopes[i].depth--;
        } else {
            g_clean_eval_scopes[i].depth = 0;
            g_clean_eval_scopes[i].inode_depth = 0;
            g_clean_eval_scopes[i].task = NULL;
        }
        if (READ_ONCE(g_clean_eval_depth))
            WRITE_ONCE(g_clean_eval_depth, READ_ONCE(g_clean_eval_depth) - 1);
        if (g_raw_spin_unlock_fn)
            g_raw_spin_unlock_fn(&g_scopes_lock);
        return;
    }
    if (g_raw_spin_unlock_fn)
        g_raw_spin_unlock_fn(&g_scopes_lock);
}

static bool current_in_clean_eval_scope(void)
{
    void *task = current;
    int i;
    bool in_scope = false;

    if (g_raw_spin_lock_fn)
        g_raw_spin_lock_fn(&g_scopes_lock);
    for (i = 0; i < CLEAN_EVAL_SCOPE_SLOTS; i++) {
        if (g_clean_eval_scopes[i].task == task &&
            g_clean_eval_scopes[i].depth) {
            in_scope = true;
            break;
        }
    }
    if (g_raw_spin_unlock_fn)
        g_raw_spin_unlock_fn(&g_scopes_lock);
    return in_scope;
}

static bool current_in_inode_clean_eval_scope(void)
{
    void *task = current;
    int i;
    bool in_scope = false;

    if (g_raw_spin_lock_fn)
        g_raw_spin_lock_fn(&g_scopes_lock);
    for (i = 0; i < CLEAN_EVAL_SCOPE_SLOTS; i++) {
        if (g_clean_eval_scopes[i].task == task &&
            g_clean_eval_scopes[i].inode_depth) {
            in_scope = true;
            break;
        }
    }
    if (g_raw_spin_unlock_fn)
        g_raw_spin_unlock_fn(&g_scopes_lock);
    return in_scope;
}

/* Hook: selinux_complete_init */
static void after_selinux_complete_init(hook_fargs0_t *a, void *u)
{
    WRITE_ONCE(g_selinux_ready, true);
    selinux_hook_dbg("[selinux_hook] SELinux complete_init done\n");
    snapshot_clean_policy("complete_init");
}

/* Hook: selinux_policy_commit */
static void after_selinux_policy_commit(hook_fargs2_t *a, void *u)
{
    WRITE_ONCE(g_selinux_ready, true);
    selinux_hook_dbg("[selinux_hook] SELinux policy committed, first policydb=%px clean policydb=%px\n",
                     g_first_policydb, READ_ONCE(g_clean_policydb));
    snapshot_clean_policy("policy_commit");
}

static void before_policydb_arg0(hook_fargs6_t *a, void *u)
{
    void *policydb = (void *)a->arg0;
    void *clean_policydb = READ_ONCE(g_clean_policydb);
    bool bypass = should_bypass_clean_filter(current_uid());

    if (!clean_policydb_redirect_supported())
        return;

    if (bypass)
        return;

    /*
     * Only calls running in an explicit clean-eval scope may redirect policydb
     * input.  The scope is tied to current so unrelated callers on other tasks
     * remain observational and keep using the live policydb.
     */
    if (current_in_clean_eval_scope() && clean_policydb &&
        sh_sukisu_backup_alive()) {
        a->arg0 = (uint64_t)clean_policydb;
        return;
    }

    if (!policydb)
        return;

    if (!READ_ONCE(g_selinux_ready)) {
        WRITE_ONCE(g_selinux_ready, true);
        selinux_hook_dbg("[selinux_hook] SELinux ready inferred from context_struct_compute_av\n");
    }

    if (!READ_ONCE(g_first_policydb)) {
        WRITE_ONCE(g_first_policydb, policydb);
        selinux_hook_dbg("[selinux_hook] SAVED first policydb @ %px\n", g_first_policydb);
        snapshot_clean_policy("first_compute_av");
        return;
    }

    if (!READ_ONCE(g_dirty_policy_seen) &&
        policydb != READ_ONCE(g_first_policydb) &&
        policydb != READ_ONCE(g_clean_policydb)) {
        WRITE_ONCE(g_dirty_policy_seen, true);
        selinux_hook_dbg("[selinux_hook] policydb changed %px -> %px, Magisk access probes will hit clean-policy EINVAL\n",
                         g_first_policydb, policydb);
    }
}

/* Hook: /sys/fs/selinux/access write handler */
static void before_sel_write_access(hook_fargs4_t *a, void *u)
{
    // if (current_uid() < 10000 || current_is_policy_manager()) {
    //     return; 
    // }
    // pr_info("[selinux_hook] before_sel_write_access called uid=%u\n", current_uid());
    const char *query = (const char *)a->arg1;
    size_t size = (size_t)a->arg2;
    char sample[ACCESS_SAMPLE_MAX];
    u32 slot;
    u32 n;
    uid_t uid;

    a->local.data0 = 0;

    uid = current_uid();
    copy_query_sample(sample, query, size);

    if (should_bypass_clean_filter(uid))
        return;

    n = READ_ONCE(g_clean_access_count) + 1;
    WRITE_ONCE(g_clean_access_count, n);

    /* Run the original selinuxfs write handler under the current task's clean scope. */
    a->local.data0 = 3;
    a->local.data1 = n;
    slot = n & (ACCESS_PROBE_SLOTS - 1);
    a->local.data2 = slot;
    g_probes[slot].id = n;
    g_probes[slot].uid = uid;
    g_probes[slot].node = "access";
    copy_bytes(g_probes[slot].query, sample, ACCESS_SAMPLE_MAX);
    if (enter_clean_eval_scope()) {
        a->local.data3 = 1;
    } else {
        a->local.data0 = 0;
    }
}

/* Hook: /sys/fs/selinux/context write handler */
static void before_sel_write_context(hook_fargs4_t *a, void *u)
{
    const char *query = (const char *)a->arg1;
    size_t size = (size_t)a->arg2;
    char sample[ACCESS_SAMPLE_MAX];
    u32 slot;
    u32 n;
    uid_t uid;

    a->local.data0 = 0;

    uid = current_uid();
    copy_query_sample(sample, query, size);

    if (should_bypass_clean_filter(uid))
        return;

    n = READ_ONCE(g_clean_access_count) + 1;
    WRITE_ONCE(g_clean_access_count, n);

    a->local.data1 = n;
    slot = n & (ACCESS_PROBE_SLOTS - 1);
    a->local.data2 = slot;
    g_probes[slot].id = n;
    g_probes[slot].uid = uid;
    g_probes[slot].node = "context";
    copy_bytes(g_probes[slot].query, sample, ACCESS_SAMPLE_MAX);

    a->local.data0 = 3;
    if (enter_clean_eval_scope()) {
        a->local.data3 = 1;
    } else {
        a->local.data0 = 0;
    }
}

static void after_sel_write_common(hook_fargs4_t *a, void *u)
{
    long live_ret;
    struct access_probe *probe;
    u32 id;
    u32 slot;

    if (!a->local.data0)
        return;

    id = (u32)a->local.data1;
    slot = (u32)a->local.data2;
    if (a->local.data3)
        leave_clean_eval_scope();

    probe = &g_probes[slot];
    if (probe->id != id)
        return;

    live_ret = (long)a->ret;

    /* Patch seqno in the access response buffer to match /sys/fs/selinux/status */
    if (live_ret > 0 && probe->node && probe->node[0] == 'a') {
        char *rbuf = (char *)a->arg1;
        ssize_t new_ret = patch_response_seqno(rbuf, live_ret, KP_AVD_CLEAN_SEQNO);
        if (new_ret > 0) {
            live_ret = new_ret;
            a->ret = (uint64_t)new_ret;
        }
    }
}

static bool write_hook_present(void *addr)
{
    int i;

    for (i = 0; i < g_hooks; i++) {
        if (g_funcs[i] == addr)
            return true;
    }
    return false;
}

static int add_write_hook(void *addr, const char *label, void *before, void *after)
{
    hook_err_t err;

    if (!addr)
        return 0;
    if (write_hook_present(addr)) {
        pr_info("[selinux_hook] write hook %s already installed at %px\n", label, addr);
        return 0;
    }
    if (g_hooks >= (int)(sizeof(g_funcs) / sizeof(g_funcs[0])))
        return -ENOSPC;

    err = hook_wrap(addr, 3, before, after, NULL);
    if (err != HOOK_NO_ERR) {
        pr_warn("[selinux_hook] hook %s at %px failed err=%d\n", label, addr, (int)err);
        return (int)err;
    }
    record_inline_hook(addr, before, after);
    pr_info("[selinux_hook] hooked write handler %s at %px\n", label, addr);
    return 0;
}

static int install_write_op_hooks(void)
{
    void **table;
    void *stock_access, *stock_context;
    void *my_access = NULL, *my_context = NULL;
    void *cur_access = NULL, *cur_context = NULL;
    int rc = 0;

    table = (void **)lookup_name_optional_suffix("write_op");
    stock_access = lookup_name_optional_suffix("sel_write_access");
    stock_context = lookup_name_optional_suffix("sel_write_context");

    if (table) {
        cur_context = READ_ONCE(table[5]); /* SEL_CONTEXT */
        cur_access = READ_ONCE(table[6]);  /* SEL_ACCESS */
    }
    my_access = lookup_name_optional_suffix("my_write_access");
    my_context = lookup_name_optional_suffix("my_write_context");

    log_symbol_addr("write_op", table);
    log_symbol_addr("write_op[SEL_CONTEXT]", cur_context);
    log_symbol_addr("write_op[SEL_ACCESS]", cur_access);
    log_symbol_addr("sel_write_context", stock_context);
    log_symbol_addr("sel_write_access", stock_access);
    log_symbol_addr("my_write_context", my_context);
    log_symbol_addr("my_write_access", my_access);

    /*
     * SukiSU replaces write_op[SEL_ACCESS/CONTEXT] with my_write_* when
     * feature 4 is enabled.  Hook the live table entries first; also hook the
     * stock and explicit my_* symbols so toggling feature 4 after module load
     * keeps the clean-eval scope working.
     */
    rc = add_write_hook(cur_access, "access(live)", before_sel_write_access,
                        after_sel_write_common);
    if (rc)
        pr_warn("[selinux_hook] live access handler hook failed err=%d; continuing\n", rc);
    rc = add_write_hook(cur_context, "context(live)", before_sel_write_context,
                        after_sel_write_common);
    if (rc)
        pr_warn("[selinux_hook] live context handler hook failed err=%d; continuing\n", rc);

    if (stock_access && stock_access != cur_access)
        add_write_hook(stock_access, "sel_write_access", before_sel_write_access,
                       after_sel_write_common);
    if (stock_context && stock_context != cur_context)
        add_write_hook(stock_context, "sel_write_context", before_sel_write_context,
                       after_sel_write_common);
    if (my_access && my_access != cur_access)
        add_write_hook(my_access, "my_write_access", before_sel_write_access,
                       after_sel_write_common);
    if (my_context && my_context != cur_context)
        add_write_hook(my_context, "my_write_context", before_sel_write_context,
                       after_sel_write_common);

    return 0;
}

static void record_inline_hook(void *func, void *before, void *after)
{
    g_funcs[g_hooks] = func;
    g_hook_befores[g_hooks] = before;
    g_hook_afters[g_hooks] = after;
    g_hooks++;
}
