/* Per-vCPU, one-entry cache of definite exclusions. A strict hit must
 * recheck the loader roots, links, mapping and the *actual* UTF-16 name
 * of the excluding module. Unknown identities are never cached. */
#ifndef ANCHOR_CONTEXT_FILTER_H
#define ANCHOR_CONTEXT_FILTER_H

typedef struct {
    PebKey key;
    PebModuleEntry *entry;
    uint64_t segments[3];
    gint64 checked, refreshed;
    bool process, stable_segments;
} CryptoExclusion;
static struct qemu_plugin_scoreboard *filter_slots;

static void clear_exclusion(unsigned vcpu)
{
    CryptoExclusion *e = qemu_plugin_scoreboard_find(filter_slots, vcpu);
    g_clear_pointer(&e->entry, g_free);
    *e = (CryptoExclusion){0};
}

static bool filter_segments(RegisterCache *regs, uint64_t values[3])
{
    const RegEntry *segments[] = { reg_fs, reg_gs, reg_kernel_gs };
    for (unsigned i = 0; i < G_N_ELEMENTS(segments); i++) {
        values[i] = 0;
        if (segments[i] && !read_reg(segments[i], regs, &values[i])) return false;
    }
    return true;
}

static bool excluded_region(const CryptoExclusion *e, uint64_t pc)
{
    return e->process || (pc >= e->entry->base && pc - e->entry->base < e->entry->size);
}

static bool filter_cached(CryptoExclusion *e, GuestContext *ctx, uint64_t space)
{
    if (!e->entry || e->key.cr3 != (space & ~UINT64_C(1)) || !excluded_region(e, ctx->rip))
        return false;
    gint64 now = g_get_monotonic_time(), age = now - e->checked;
    if (age < 0 || age >= peb_cfg.ttl_us) return false;
    if (crypto_filter_ttl && e->stable_segments && now - e->refreshed < crypto_filter_ttl) {
        uint64_t segments[3];
        if (filter_segments(ctx->regs, segments) && !memcmp(segments, e->segments, sizeof(segments))) {
            if (profiler_enabled) STAT_ADD(profile_filter_fast, 1);
            return true;
        }
    }
    identify_guest(ctx);
    if (!same_peb_key(&ctx->peb, &e->key) || !module_current(e->entry)) return false;
    if (profiler_enabled) STAT_ADD(profile_filter_checked, 1);
    /* A full validation can renew the short optional fast interval.
     * Keep the hard PEB deadline measured from the original resolution. */
    if (crypto_filter_ttl) {
        e->stable_segments = filter_segments(ctx->regs, e->segments);
        e->refreshed = now;
    }
    return true;
}

static void filter_remember(CryptoExclusion *e, GuestContext *ctx, bool process)
{
    if (!e || !ctx->peb.cr3) return;
    uint64_t pc = process ? ctx->image_base : ctx->rip;
    const PebModuleEntry *m = lookup_module_in_array(ctx->modules, pc);
    if (!m || (process && m->base != pc)) return;
    e->key = ctx->peb;
    e->process = process;
    if (!e->entry) e->entry = g_malloc(sizeof(*m) + LOADER_NAME_MAX);
    memcpy(e->entry, m, sizeof(*m) + m->name_len);
    e->entry->name = e->entry->folded = NULL;
    e->stable_segments = crypto_filter_ttl && filter_segments(ctx->regs, e->segments);
    e->checked = e->refreshed = g_get_monotonic_time();
}

#endif
