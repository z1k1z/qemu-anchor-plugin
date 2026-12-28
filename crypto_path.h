/* Optional, per-vCPU execution paths. Only immutable copies of public
 * instruction metadata survive translation. There is no guest data here.
 * A trail is eligible only after reaching each TB's final instruction. */
#ifndef ANCHOR_CRYPTO_PATH_H
#define ANCHOR_CRYPTO_PATH_H

enum { PATH_WINDOW_MAX = 256, PATH_BLOCKS = PATH_WINDOW_MAX, PATH_CACHE_SETS = 128,
       PATH_CACHE_WAYS = 4, PATH_CACHE_MATCHES = 8 };
G_STATIC_ASSERT(PATH_BLOCKS <= UINT8_MAX + 1);
G_STATIC_ASSERT(PATH_CACHE_SETS > 1 && PATH_CACHE_SETS <= UINT8_MAX + 1);

typedef struct { unsigned rotations, lefts, rights, masks; } PathProbes;

static inline void path_update(PathProbes *total, const PathProbes *part, int sign)
{
    total->rotations += sign * part->rotations;
    total->lefts += sign * part->lefts;
    total->rights += sign * part->rights;
    total->masks += sign * part->masks;
}

struct PathFragment {
    uint64_t pc, next, target;
    uint32_t count;
    PathProbes probes;
    bool conditional, stop, decoded;
    uint8_t bucket;
    const char *symbol;
    /* Validated consecutive instructions. Store size, actual bytes and
     * optionally a NUL-terminated disassembly. PCs are implicit. */
    uint8_t payload[];
};

typedef struct {
    CryptoSite *sites[PATH_CACHE_MATCHES];
    uint8_t first[PATH_CACHE_MATCHES];
} PathFindings;

typedef struct {
    uint16_t length, capacity;
    unsigned matches;
    uint64_t stamp;
    const PathFragment **blocks;
    PathFindings *findings; /* Allocate only when a path actually matches. */
} PathCache;

typedef struct {
    uint64_t connected, space;
    unsigned length, count;
    PathProbes probes;
    const PathFragment *blocks[PATH_BLOCKS];
    uint16_t tick, recent[256];
    uint64_t stamp, allocated;
    PathCache *cache[PATH_CACHE_SETS];
} CryptoTrail;

static GPtrArray *path_fragments;
static uint64_t path_bytes, path_overflow, path_scans, path_cached, path_undecoded;
static uint64_t path_peak, path_cache_peak;
static GMutex path_mutex;

/* The fragment budget is shared. The result cache is local to a vCPU.
 * Report its largest observed allocation separately from the fragments. */
static void path_cache_grew(CryptoTrail *trail, size_t size)
{
    trail->allocated += size;
    uint64_t old = STAT_LOAD(path_cache_peak);
    while (old < trail->allocated &&
           !__atomic_compare_exchange_n(&path_cache_peak, &old, trail->allocated, true,
                                        __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}
}

static void path_reset_vcpu(unsigned vcpu)
{
    CryptoTrail *trail = qemu_plugin_scoreboard_find(path_slots, vcpu);
    trail->connected = 0;
}

static void path_release_vcpu(unsigned vcpu)
{
    CryptoTrail *trail = qemu_plugin_scoreboard_find(path_slots, vcpu);
    for (unsigned i = 0; i < PATH_CACHE_SETS; i++) {
        if (!trail->cache[i]) continue;
        for (unsigned way = 0; way < PATH_CACHE_WAYS; way++) {
            g_free(trail->cache[i][way].blocks);
            g_free(trail->cache[i][way].findings);
        }
        g_free(trail->cache[i]);
    }
    memset(trail, 0, sizeof(*trail));
}

static void path_clear(void)
{
    int n = qemu_plugin_num_vcpus();
    for (int v = 0; v < n; v++) path_release_vcpu((unsigned)v);
}

static void path_reset_child(void)
{
    /* The translated fragments survive fork. The parent's executions
     * and high-water marks do not belong to the child. */
    path_clear();
    path_peak = path_bytes;
    path_cache_peak = path_scans = path_cached = path_overflow = path_undecoded = 0;
}

static void path_flush(void)
{
    /* QEMU quiesces all vCPUs before flushing translated code. Invalidate
     * cached pointers before destroying their fragments and CryptoSites. */
    path_clear();
    g_ptr_array_set_size(path_fragments, 0);
    __atomic_store_n(&path_bytes, 0, __ATOMIC_RELAXED);
}

static void append_path_statistics(GString *json)
{
    g_string_append_printf(json, ",\"crypto_path_used\":%llu,\"crypto_path_overflow\":%llu,"
                           "\"crypto_path_scans\":%llu,\"crypto_path_cached\":%llu,\"crypto_path_matches\":%llu",
                           (unsigned long long)STAT_LOAD(path_bytes), (unsigned long long)STAT_LOAD(path_overflow),
                           (unsigned long long)STAT_LOAD(path_scans), (unsigned long long)STAT_LOAD(path_cached),
                           (unsigned long long)STAT_LOAD(path_matches));
    g_string_append_printf(json, ",\"crypto_path_undecoded\":%llu,\"crypto_path_peak\":%llu,"
                           "\"crypto_path_cache_peak\":%llu", (unsigned long long)STAT_LOAD(path_undecoded),
                           (unsigned long long)STAT_LOAD(path_peak), (unsigned long long)STAT_LOAD(path_cache_peak));
}

typedef struct {
    unsigned vcpu, length;
    const CryptoInsn *ops;
    const uint8_t *origin;
    const PathFragment **fragments;
    PathCache *entry;
    CryptoTrail *trail;
    RegisterCache *regs;
    CryptoRules *rules;
} PathScan;

/* TB boundaries describe this execution, not the identity of a finding.
 * Retranslating the same bytes with a different split must not duplicate it. */
static void append_path_evidence(GString *json, const PathWitness *path)
{
    g_string_truncate(json, json->len-1);
    g_string_append_printf(json, ",\"path_blocks\":%u,\"tb_path\":[", path->last-path->first+1);
    for (unsigned i = path->first; i <= path->last; i++) {
        if (i != path->first) g_string_append_c(json, ',');
        json_hex_u64(json, path->blocks[i]->pc);
    }
    g_string_append(json, "]}");
}

static void path_emit(const CryptoMatch *match, void *data)
{
    PathScan *scan = data;
    if (!match->count || match->level != CRYPTO_STRONG) return;
    size_t start = (size_t)(match->evidence[0] - scan->ops);
    size_t end = (size_t)(match->evidence[match->count-1] - scan->ops);
    unsigned first = scan->origin[start], last = scan->origin[end];
    if (first == last || last+1 != scan->length || end-start >= crypto_window) return;
    if (scan->rules && crypto_duplicate(scan->rules, match->id)) return;
    CryptoSite *site = crypto_intern(match, scan->fragments[last]->symbol);
    if (!site) return;
    PathCache *entry = scan->entry;
    if (entry->matches < PATH_CACHE_MATCHES) {
        if (!entry->findings) {
            entry->findings = g_new(PathFindings, 1);
            path_cache_grew(scan->trail, sizeof(PathFindings));
        }
        entry->findings->first[entry->matches] = (uint8_t)first;
        entry->findings->sites[entry->matches++] = site;
    } else
        entry->length = 0; /* re-evaluate dense paths instead of dropping findings */
    PathWitness path = { scan->fragments, first, last };
    crypto_record(scan->vcpu, site, NULL, scan->regs, &path);
}

/* A set fills left to right. Its first unused slot is a guaranteed miss
 * and has priority over eviction from either set. Fragment identities
 * include translated bytes and survive until every vCPU cache is cleared. */
static inline PathCache *path_probe(CryptoTrail *trail, unsigned set, PathCache **victim)
{
    PathCache *ways = trail->cache[set];
    if (G_UNLIKELY(!ways)) {
        trail->cache[set] = ways = g_new0(PathCache, PATH_CACHE_WAYS);
        path_cache_grew(trail, PATH_CACHE_WAYS * sizeof(PathCache));
    }
    unsigned n = trail->length;
    const PathFragment **blocks = trail->blocks;
    for (unsigned way = 0; way < PATH_CACHE_WAYS; way++) {
        PathCache *item = &ways[way];
        if (!item->stamp) {
            *victim = item;
            break;
        }
        if (item->length == n && item->blocks[n-1] == blocks[n-1] &&
            !memcmp(item->blocks, blocks, n * sizeof(*blocks))) return item;
        if (!*victim || item->stamp < (*victim)->stamp) *victim = item;
    }
    return NULL;
}

static void path_scan(CryptoTrail *trail, unsigned vcpu, RegisterCache *regs)
{
    unsigned n = trail->length;
    const PathFragment **blocks = trail->blocks;
    /* Consecutive translations spread single-step loops across sets.
     * When many paths converge, use the prefix to choose a second set
     * only after the terminal set fills. Both probes verify every block. */
    unsigned set = blocks[n-1]->bucket;
    PathCache *entry = NULL;
    PathCache *hit = path_probe(trail, set, &entry);
    if (!hit && entry->stamp) {
        unsigned prefix = n;
        for (unsigned i = 0; i < n-1; i++) prefix = (prefix * 33) ^ blocks[i]->bucket;
        set = (set + 1 + prefix % (PATH_CACHE_SETS-1)) % PATH_CACHE_SETS;
        hit = path_probe(trail, set, &entry);
    }
    uint64_t stamp = ++trail->stamp;
    if (hit) {
        if (profiler_enabled) STAT_ADD(path_cached, 1);
        hit->stamp = stamp;
        for (unsigned i = 0; i < hit->matches; i++) {
            PathWitness path = { blocks, hit->findings->first[i], n-1 };
            crypto_record(vcpu, hit->findings->sites[i], NULL, regs, &path);
        }
        return;
    }
    entry->stamp = stamp;
    PROFILE_SCOPE(PROF_SCAN);
    STAT_ADD(path_scans, 1);
    /* A long single-step trace should not force every vCPU to reserve
     * full-length paths. Grow only the cache lines we actually use. */
    if (G_UNLIKELY(entry->capacity < n)) {
        unsigned capacity = MIN(PATH_BLOCKS, MAX(n, MAX(4u, 2u*entry->capacity)));
        path_cache_grew(trail, (capacity-entry->capacity) * sizeof(*entry->blocks));
        entry->capacity = capacity;
        entry->blocks = g_renew(const PathFragment *, entry->blocks, entry->capacity);
    }
    entry->length = n;
    entry->matches = 0;
    memcpy(entry->blocks, blocks, n * sizeof(*blocks));

    /* Cover every window straddling this boundary. A fixed half-window
     * misses long prefixes followed by one operation at the start of a
     * large TB. Check each match's actual span in path_emit. */
    unsigned previous = trail->count - blocks[n-1]->count;
    unsigned before = MIN(previous, crypto_window-1);
    unsigned limit = before + MIN(blocks[n-1]->count, crypto_window-1);
    if (!before) return;
    g_autofree CryptoInsn *ops = g_new0(CryptoInsn, limit);
    uint8_t origin[2*PATH_WINDOW_MAX];
#ifdef ANCHOR_WITH_CAPSTONE
    g_autoptr(DecodeSession) decoder_session = NULL;
    g_autoptr(GPtrArray) strings = NULL;
#endif
    unsigned skip = previous-before, used = 0;
    for (unsigned i = 0; i < n; i++) {
        const PathFragment *block = blocks[i];
        if (skip >= block->count) { skip -= block->count; continue; }
        const uint8_t *cursor = block->payload;
        uint64_t pc = block->pc;
        for (unsigned j = 0; j < block->count && used < limit; j++) {
            uint8_t size = *cursor++;
            const uint8_t *code = cursor;
            cursor += size;
            char *text = block->decoded ? (char *)cursor : NULL;
            if (text) cursor += strlen(text)+1;
            pc += size;
            if (j < skip) continue;
            ops[used].pc = pc-size;
            ops[used].size = size;
            memcpy(ops[used].bytes, code, size);
            ops[used].text = text;
#ifdef ANCHOR_WITH_CAPSTONE
            if (!text) {
                if (!decoder_session) {
                    decoder_session = decoder_acquire();
                    strings = g_ptr_array_new_with_free_func(g_free);
                }
                ops[used].text = decode_text(decoder_session, &ops[used]);
                if (!ops[used].text) {
                    STAT_ADD(path_undecoded, 1);
                    return;
                }
                g_ptr_array_add(strings, ops[used].text);
            }
#endif
            origin[used++] = (uint8_t)i;
        }
        skip = 0;
    }
    CryptoRules rules;
    rules.used = 0;
    PathScan scan = { vcpu, n, ops, origin, blocks, entry, trail, regs, crypto_compact ? &rules : NULL };
    crypto_software(ops, used, CRYPTO_STRONG, crypto_track_frame(ops, used), path_emit, &scan);
}

/* Only the most recent visit to a bucket can bound a repeated PC. If
 * that visit is still in the trail, check actual PCs from there back.
 * The 16-bit clock wraps far beyond a full trail. Stale or colliding tags
 * can cause an extra search, but cannot hide a PC in the active window. */
static inline unsigned path_loop_prefix(CryptoTrail *trail, uint64_t pc)
{
    unsigned slot = (pc ^ (pc >> 8)) % G_N_ELEMENTS(trail->recent);
    uint16_t distance = (uint16_t)(++trail->tick - trail->recent[slot]);
    trail->recent[slot] = trail->tick;
    if (!distance || distance > trail->length) return 0;
    const PathFragment **blocks = trail->blocks;
    for (unsigned i = trail->length + 1 - distance; i; i--)
        if (blocks[i-1]->pc == pc) return i;
    return 0;
}

static void path_exec(unsigned vcpu, void *data)
{
    if (G_UNLIKELY(g_atomic_int_get(&child_needs_reset))) reset_child_state();
    if (G_UNLIKELY(STAT_LOAD(crypto_matches) >= crypto_limit)) return;
    const PathFragment *block = data;
    CryptoTrail *trail = qemu_plugin_scoreboard_find(path_slots, vcpu);
    RegisterCache regs;
    regs.valid = 0;
    uint64_t space = 0;
    if (system_emulation) {
        uint64_t cr3;
        if (!read_reg(reg_cr3, &regs, &cr3)) { trail->connected = 0; return; }
        space = crypto_space(cr3);
    }
    if (trail->connected) {
        const PathFragment *prev = trail->blocks[trail->length-1];
        if (trail->space != space ||
            (block->pc != prev->next && (!prev->conditional || block->pc != prev->target)))
            trail->connected = 0;
    }
    if (!trail->connected) {
        trail->length = trail->count = 0;
        trail->probes = (PathProbes){0};
        trail->space = space;
    }
    /* A loop iteration is not a second copy of the same evidence. Retain
     * only the acyclic suffix, bounded by both instruction and TB limits. */
    unsigned drop = path_loop_prefix(trail, block->pc);
    const PathFragment **blocks = trail->blocks;
    unsigned discard = 0;
    while (discard < trail->length && (discard < drop || trail->length-discard >= PATH_BLOCKS ||
           trail->count - blocks[discard]->count >= crypto_window-1)) {
        const PathFragment *old = blocks[discard++];
        trail->count -= old->count;
        path_update(&trail->probes, &old->probes, -1);
    }
    if (discard) {
        trail->length -= discard;
        memmove(blocks, blocks+discard, trail->length * sizeof(*blocks));
    }
    blocks[trail->length++] = block;
    trail->count += block->count;
    path_update(&trail->probes, &block->probes, 1);
    trail->connected = !block->stop;
    const PathProbes *p = &trail->probes;
    if (trail->length > 1 && block->count && trail->count >= 4 &&
        (p->rotations + MIN(p->lefts,p->rights) >= 2 || p->masks >= 2))
        path_scan(trail, vcpu, &regs);
}

static void path_break(struct qemu_plugin_tb *tb)
{
    qemu_plugin_u64 slot = qemu_plugin_scoreboard_u64_in_struct(path_slots, CryptoTrail, connected);
    qemu_plugin_register_vcpu_tb_exec_inline_per_vcpu(tb, QEMU_PLUGIN_INLINE_STORE_U64, slot, 0);
}

/* Control transfers other than the verified direct branches below
 * invalidate the trail, including a call whose target is its fallthrough. */
static bool path_barrier(const CryptoRaw *op)
{
    for (unsigned i = 0; i < op->size; i++) {
        uint8_t c = op->bytes[i];
        if ((c >= 0x40 && c <= 0x4f && guest_max_addr == UINT64_MAX) ||
            c == 0x66 || c == 0x67 || c == 0xf2 || c == 0xf3 || c == 0xf0 || c == 0x64 ||
            c == 0x65 || c == 0x2e || c == 0x3e || c == 0x26 || c == 0x36) continue;
        if (c == 0xff && i+1 < op->size) {
            unsigned group = (op->bytes[i+1] >> 3) & 7;
            return group >= 2 && group <= 5;
        }
        if (c == 0x0f && i+1 < op->size) {
            uint8_t sub = op->bytes[i+1];
            return (sub >= 0x80 && sub <= 0x8f) || sub == 5 || sub == 7 || sub == 0x0b ||
                   sub == 0x34 || sub == 0x35 || sub == 0xaa;
        }
        return (c >= 0x70 && c <= 0x7f) || (c >= 0xe0 && c <= 0xe3) || (c >= 0xe8 && c <= 0xeb) ||
               (c >= 0xca && c <= 0xcf) || c == 0x9a || c == 0xc2 || c == 0xc3 || c == 0xf4 ||
               (c == 0xc7 && i+1 < op->size && op->bytes[i+1] == 0xf8);
    }
    return true;
}

static void path_instrument(struct qemu_plugin_tb *tb, CryptoInsn *ops, const CryptoRaw *raw, size_t count)
{
    if (!count) { path_break(tb); return; }
    const CryptoRaw *end = &raw[count-1];
    size_t body = count;
    PathFragment meta = { .pc = qemu_plugin_insn_vaddr(raw[0].insn),
        .next = (qemu_plugin_insn_vaddr(end->insn) + end->size) & guest_max_addr };
    if (end->size == 2 && (end->bytes[0] == 0xeb || (end->bytes[0] & 0xf0) == 0x70)) {
        meta.conditional = end->bytes[0] != 0xeb;
        meta.target = (meta.next + (int8_t)end->bytes[1]) & guest_max_addr;
        if (!meta.conditional) meta.next = meta.target;
        body--;
    } else if ((end->size == 5 && end->bytes[0] == 0xe9) ||
               (end->size == 6 && end->bytes[0] == 0x0f && (end->bytes[1] & 0xf0) == 0x80)) {
        meta.conditional = end->size == 6;
        meta.target = (meta.next + (int32_t)load_le(end->bytes+end->size-4,4)) & guest_max_addr;
        if (!meta.conditional) meta.next = meta.target;
        body--;
    } else if (path_barrier(end)) {
        meta.stop = true;
        body--;
    }
    if (!body && meta.stop) { path_break(tb); return; }
    const char *symbol = body ? qemu_plugin_insn_symbol(raw[body-1].insn) : NULL;
    size_t symbol_len = symbol && *symbol ? MIN(strlen(symbol), 512)+1 : 0;
    size_t bytes = sizeof(PathFragment) + symbol_len;
    meta.decoded = ops != NULL;
    uint64_t next = meta.pc;
    for (size_t i = 0; i < count; i++) {
        uint64_t pc = qemu_plugin_insn_vaddr(raw[i].insn);
        if ((ops && (!ops[i].text || !*ops[i].text)) || raw[i].size > 15 || !raw[i].size ||
            pc != next || pc < crypto_from || pc > crypto_to) {
            path_break(tb);
            return;
        }
        next = pc + raw[i].size;
        if (i < body) {
            bytes += 1 + raw[i].size;
            if (ops) bytes += strlen(ops[i].text)+1;
            meta.probes.rotations += raw[i].probe == CHECK_ROTATION;
            meta.probes.lefts += raw[i].probe == CHECK_LEFT;
            meta.probes.rights += raw[i].probe == CHECK_RIGHT;
            meta.probes.masks += raw[i].probe == CHECK_MASK;
        }
    }
    meta.count = (uint32_t)body;
    size_t budget = bytes + sizeof(gpointer);
    g_mutex_lock(&path_mutex);
    if (budget > crypto_path_budget - STAT_LOAD(path_bytes)) {
        g_mutex_unlock(&path_mutex);
        STAT_ADD(path_overflow, 1);
        path_break(tb);
        return;
    }
    uint64_t total = STAT_LOAD(path_bytes) + budget;
    __atomic_store_n(&path_bytes, total, __ATOMIC_RELAXED);
    if (total > STAT_LOAD(path_peak)) __atomic_store_n(&path_peak, total, __ATOMIC_RELAXED);
    PathFragment *fragment = g_malloc(bytes);
    *fragment = meta;
    fragment->bucket = path_fragments->len % PATH_CACHE_SETS;
    g_ptr_array_add(path_fragments, fragment);
    g_mutex_unlock(&path_mutex);
    uint8_t *cursor = fragment->payload;
    for (size_t i = 0; i < body; i++) {
        *cursor++ = raw[i].size;
        memcpy(cursor, raw[i].bytes, raw[i].size);
        cursor += raw[i].size;
        if (ops) cursor = (uint8_t *)g_stpcpy((char *)cursor, ops[i].text)+1;
    }
    if (symbol_len) {
        g_strlcpy((char *)cursor, symbol, symbol_len);
        fragment->symbol = (char *)cursor;
    }
    qemu_plugin_register_vcpu_insn_exec_cb(end->insn, path_exec,
        system_emulation || peb_cfg.enabled ? QEMU_PLUGIN_CB_R_REGS : QEMU_PLUGIN_CB_NO_REGS, fragment);
}

#endif
