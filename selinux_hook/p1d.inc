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
