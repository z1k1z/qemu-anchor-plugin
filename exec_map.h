/* Executed translation-block entries and consecutive transitions.
 * The address-only linux-user histogram is one inline increment per TB.
 * A full-system TB can run in multiple address spaces, so it needs a CR3
 * read at dispatch. The graph is opt-in and keeps separate vCPU cursors. */
#ifndef ANCHOR_EXEC_MAP_H
#define ANCHOR_EXEC_MAP_H

static bool map_enabled, map_edges, map_modules = true, map_recover = true;
static uint64_t map_limit = 8192, map_edge_limit = 16384, map_from, map_to = UINT64_MAX;
static uint64_t map_missed, edge_missed, map_slots_used, edge_slots_used;
static GHashTable *map_index, *edge_index;
static GMutex map_mutex;
static GStringChunk *map_labels;
static gint map_sealed, edges_sealed;
static char *map_checkpoint_path;
static uint64_t checkpoint_count, checkpoint_failed, map_recovered, map_unknown;
enum { MAP_ID_PAGE = 1024 };

static uint64_t map_inline_slots;
/* Bound scoreboard memory independently of the upper bound on unique PCs. */
enum { MAP_INLINE_MAX = 65536, MAP_SYSTEM_CACHE = 2048, MAP_EDGE_CACHE = 1024 };
static uint64_t map_inline_limit = MAP_INLINE_MAX;
static struct qemu_plugin_scoreboard *map_counters, *map_cursors;

typedef struct {
    uint64_t pc, space, visits;
    union {
        struct { uint64_t predicted_pc, deviations; }; /* linux-user */
        struct { uint64_t image_base; const char *process; }; /* system */
    };
    const char *label;
    uint32_t id, rva, pid, image_size;
} MapBlock;
typedef struct { MapBlock *src, *dst; uint64_t visits; } MapEdge;
/* Dense, append-only pages serve both as stable allocation pools and as
 * numeric indexes. No second pointer per record for a checkpoint. Only
 * the directories scale with the configured ceiling (one pointer/1K). */
static MapBlock **block_pages;
static MapEdge **edge_pages;

static inline MapBlock *map_block_at(uint32_t id)
{
    return &block_pages[id / MAP_ID_PAGE][id % MAP_ID_PAGE];
}

static inline MapEdge *map_edge_at(uint32_t id)
{
    return &edge_pages[id / MAP_ID_PAGE][id % MAP_ID_PAGE];
}

static void map_free_edge_pages(void)
{
    for (size_t i = 0; i < (edge_slots_used+MAP_ID_PAGE-1)/MAP_ID_PAGE; i++)
        g_clear_pointer(&edge_pages[i], g_free);
}

/* Amortize atomics on hot paths. A slot belongs to a single vCPU until
 * exit. Its totals are folded on eviction, vCPU retirement and shutdown. */
typedef struct {
    MapBlock *item;
    uint64_t count, pc, space;
} BlockSlot;
typedef struct { uint64_t pair, count; MapEdge *item; } EdgeSlot;
typedef struct {
    uint64_t connected, predicted;
    MapBlock *previous;
    GByteArray *reg_buffer;
    EdgeSlot *edges;
    BlockSlot blocks[];
} MapCursor;
static size_t map_cursor_size;
static MapBlock missing_block;

static guint block_hash(gconstpointer ptr)
{
    const MapBlock *b = ptr;
    uint64_t x = b->pc ^ (b->space >> 12) * UINT64_C(0x9e3779b97f4a7c15);
    return (guint)(x ^ (x >> 32) ^ (x >> 7));
}

static gboolean block_equal(gconstpointer a, gconstpointer b)
{
    const MapBlock *x = a, *y = b;
    return x->pc == y->pc && x->space == y->space;
}

static guint edge_hash(gconstpointer ptr)
{
    const MapEdge *e = ptr;
    return e->src->id * 2654435761U ^ e->dst->id;
}

static gboolean edge_equal(gconstpointer a, gconstpointer b)
{
    const MapEdge *x = a, *y = b;
    return x->src == y->src && x->dst == y->dst;
}

static void map_init(void)
{
    map_index = g_hash_table_new(block_hash, block_equal);
    block_pages = g_new0(MapBlock *, (map_limit+MAP_ID_PAGE-1)/MAP_ID_PAGE);
    map_labels = g_string_chunk_new(4096);
    if (!system_emulation && !map_checkpoint_path && map_inline_limit) {
        map_inline_slots = MIN(map_limit, map_inline_limit);
        map_counters = qemu_plugin_scoreboard_new(sizeof(uint64_t) * (map_inline_slots + 1));
    }
    if (system_emulation || map_edges) {
        map_cursor_size = sizeof(MapCursor) +
            (system_emulation ? MAP_SYSTEM_CACHE : 0) * sizeof(BlockSlot);
        map_cursors = qemu_plugin_scoreboard_new(map_cursor_size);
    }
    if (map_edges) {
        edge_index = g_hash_table_new(edge_hash, edge_equal);
        edge_pages = g_new0(MapEdge *, (map_edge_limit+MAP_ID_PAGE-1)/MAP_ID_PAGE);
    }
}

/* A hint only, verified against the next dispatched PC, including after
 * retranslation. Choosing a wrong hint costs one callback, never an edge.
 * Forward conditional jumps usually fall through, backward ones loop. */
static uint64_t map_successor_hint(struct qemu_plugin_tb *tb, uint64_t pc)
{
    size_t n = qemu_plugin_tb_n_insns(tb);
    if (!n) return pc;
    struct qemu_plugin_insn *last = qemu_plugin_tb_get_insn(tb, n - 1);
    uint8_t bytes[16];
    size_t len = qemu_plugin_insn_data(last, bytes, sizeof(bytes));
    uint64_t next = qemu_plugin_insn_vaddr(last) + len;
    int64_t disp;
    bool direct;
    if (len == 2 && (bytes[0] == 0xeb || (bytes[0] & 0xf0) == 0x70)) {
        disp = (int8_t)bytes[1];
        direct = bytes[0] == 0xeb;
    } else if ((len == 5 && (bytes[0] == 0xe9 || bytes[0] == 0xe8)) ||
               (len == 6 && bytes[0] == 0x0f && (bytes[1] & 0xf0) == 0x80)) {
        disp = (int32_t)load_le(bytes + len - 4, 4);
        direct = len == 5;
    } else {
        return next;
    }
    return direct || disp < 0 ? (next + disp) & guest_max_addr : next;
}

/* Entries stay put for the run. Once a table reaches its configured
 * capacity it is read-only, even for misses on other vCPUs. The creator
 * publishes the optional label after resolving it outside the lock. */
static MapBlock *map_find_block(const MapBlock *key, struct qemu_plugin_tb *tb, RegisterCache *regs)
{
    if (G_UNLIKELY(g_atomic_int_get(&map_sealed))) return g_hash_table_lookup(map_index, key);
    g_mutex_lock(&map_mutex);
    MapBlock *b = g_hash_table_lookup(map_index, key);
    bool create = !b && g_hash_table_size(map_index) < map_limit;
    if (create) {
        guint id = g_hash_table_size(map_index);
        if (!(id % MAP_ID_PAGE))
            block_pages[id / MAP_ID_PAGE] = g_new(MapBlock, MIN(MAP_ID_PAGE, map_limit-id));
        b = map_block_at(id);
        *b = *key;
        b->id = id;
        if (map_edges && map_counters) b->predicted_pc = map_successor_hint(tb, b->pc);
        g_hash_table_add(map_index, b);
        STAT_ADD(map_slots_used, 1);
        if (b->id + 1 == map_limit) g_atomic_int_set(&map_sealed, 1);
    }
    g_mutex_unlock(&map_mutex);
    if (!create) return b;
    const char *name = NULL;
    g_auto(GuestContext) ctx = { .rip = b->pc, .regs = regs };
    if (tb && qemu_plugin_tb_n_insns(tb)) {
        name = qemu_plugin_insn_symbol(qemu_plugin_tb_get_insn(tb, 0));
    } else if (regs && map_modules && peb_cfg.enabled) {
        resolve_guest_context(&ctx);
        name = ctx.module;
        b->rva = (uint32_t)ctx.rva;
        b->image_size = ctx.module_size;
        b->image_base = ctx.image_base;
    }
    if (regs && map_modules && peb_cfg.enabled && !name) STAT_ADD(map_unknown, 1);
    if ((name && *name) || (ctx.process && *ctx.process)) {
        g_autofree char *short_name = name && strlen(name) > 512 ? g_strndup(name, 512) : NULL;
        g_mutex_lock(&map_mutex);
        if (name && *name) {
            const char *label = g_string_chunk_insert_const(map_labels, short_name ? short_name : name);
            __atomic_store_n(&b->label, label, __ATOMIC_RELEASE);
        }
        if (ctx.process && *ctx.process) b->process = g_string_chunk_insert_const(map_labels, ctx.process);
        g_mutex_unlock(&map_mutex);
    }
    /* A non-zero PID publishes the process metadata to the checkpoint
     * reader. Module data has a separate publication point above. */
    if (ctx.pid) __atomic_store_n(&b->pid, (uint32_t)ctx.pid, __ATOMIC_RELEASE);
    return b;
}

static MapEdge *map_find_edge(const MapEdge *key)
{
    if (G_UNLIKELY(g_atomic_int_get(&edges_sealed))) return g_hash_table_lookup(edge_index, key);
    g_mutex_lock(&map_mutex);
    MapEdge *e = g_hash_table_lookup(edge_index, key);
    if (!e && g_hash_table_size(edge_index) < map_edge_limit) {
        guint id = g_hash_table_size(edge_index);
        if (!(id % MAP_ID_PAGE))
            edge_pages[id / MAP_ID_PAGE] = g_new(MapEdge, MIN(MAP_ID_PAGE, map_edge_limit-id));
        e = map_edge_at(id);
        *e = *key;
        g_hash_table_add(edge_index, e);
        STAT_ADD(edge_slots_used, 1);
        if (g_hash_table_size(edge_index) == map_edge_limit) g_atomic_int_set(&edges_sealed, 1);
    }
    g_mutex_unlock(&map_mutex);
    return e;
}

static inline void flush_block_slot(BlockSlot *cell)
{
    if (!cell->count) return;
    if (cell->item == &missing_block) STAT_ADD(map_missed, cell->count);
    else STAT_ADD(cell->item->visits, cell->count);
    cell->count = 0;
}

static inline void flush_edge_slot(EdgeSlot *cell)
{
    if (!cell->count) return;
    if (cell->item) STAT_ADD(cell->item->visits, cell->count);
    else {
        STAT_ADD(edge_missed, cell->count);
        /* Even a dropped, nonpredicted edge consumes a source visit. */
        if (map_counters) STAT_ADD(map_block_at((uint32_t)(cell->pair >> 32))->deviations, cell->count);
    }
    cell->count = 0;
}

static inline void map_transition(MapCursor *cursor, MapBlock *src, MapBlock *dst)
{
    /* Consecutive IDs are common. Mix both before taking the high bits,
     * and compare the complete pair, including the valid edge 0 -> 0. */
    uint64_t pair = ((uint64_t)src->id << 32) | (dst->id + 1U);
    size_t index = ((pair * UINT64_C(0x9e3779b97f4a7c15)) >> 32) % MAP_EDGE_CACHE;
    if (G_UNLIKELY(!cursor->edges)) cursor->edges = g_new0(EdgeSlot, MAP_EDGE_CACHE);
    EdgeSlot *cell = &cursor->edges[index];
    if (G_UNLIKELY(cell->pair != pair)) {
        flush_edge_slot(cell);
        cell->pair = pair;
        /* A full index never evicts, so the negative result is stable. */
        cell->item = map_find_edge(&(MapEdge){ .src = src, .dst = dst });
    }
    if (G_LIKELY(!map_checkpoint_path)) cell->count++;
    else if (cell->item) STAT_ADD(cell->item->visits, 1);
    else STAT_ADD(edge_missed, 1);
}

/* For linux-user the inline histogram counts all visits. For each
 * source we separately count departures which did not take its suggested
 * successor, including region breaks and the final visit of every vCPU.
 * The remainder is precisely the number of verified fast transitions. */
static inline void map_departure(MapCursor *cursor, MapBlock *actual)
{
    if (!cursor->connected) return;
    unsigned id = (unsigned)(cursor->connected-1);
    MapBlock *src = map_block_at(id);
    if (actual) map_transition(cursor, src, actual);
    else {
        STAT_ADD(src->deviations, 1);
        cursor->connected = 0;
    }
}

static void map_deviate(unsigned vcpu, void *data)
{
    if (G_UNLIKELY(g_atomic_int_get(&child_needs_reset))) reset_child_state();
    PROFILE_SCOPE(PROF_MAP);
    map_departure(qemu_plugin_scoreboard_find(map_cursors, vcpu), data);
}

static void map_system_exec(unsigned vcpu, void *data)
{
    PROFILE_SCOPE(PROF_MAP);
    MapCursor *cursor = qemu_plugin_scoreboard_find(map_cursors, vcpu);
    /* Reuse the buffer, never the register value. CR3 may change at
     * every TB entry. Only a cache miss needs a complete RegisterCache. */
    if (G_UNLIKELY(!cursor->reg_buffer)) cursor->reg_buffer = g_byte_array_sized_new(8);
    else g_byte_array_set_size(cursor->reg_buffer, 0);
    uint64_t raw;
    if (G_UNLIKELY(!reg_cr3 || !read_raw_reg(reg_cr3, cursor->reg_buffer, &raw))) {
        cursor->connected = 0;
        STAT_ADD(map_missed, 1);
        return;
    }
    uint64_t cr3 = (raw >> reg_cr3->shift) & reg_cr3->mask;
    MapBlock key = { .pc = (uintptr_t)data, .space = cr3 & UINT64_C(0x7ffffffffffff000) };
    BlockSlot *cell = &cursor->blocks[block_hash(&key) % MAP_SYSTEM_CACHE];
    MapBlock *b = cell->item;
    if (G_UNLIKELY(!b || cell->pc != key.pc || cell->space != key.space)) {
        flush_block_slot(cell);
        RegisterCache regs;
        regs.valid = 0;
        if (reg_cr3->slot < G_N_ELEMENTS(regs.raw)) {
            regs.valid = UINT64_C(1) << reg_cr3->slot;
            regs.raw[reg_cr3->slot] = raw;
        }
        b = map_find_block(&key, NULL, &regs);
        cell->item = b = b ? b : &missing_block;
        cell->pc = key.pc;
        cell->space = key.space;
    }
    if (G_LIKELY(!map_checkpoint_path)) cell->count++;
    else if (b != &missing_block) STAT_ADD(b->visits, 1);
    else STAT_ADD(map_missed, 1);
    if (b == &missing_block) { cursor->connected = 0; return; }
    if (map_edges) {
        if (cursor->connected && cursor->previous->space == b->space)
            map_transition(cursor, cursor->previous, b);
        cursor->previous = b;
        cursor->connected = 1;
    }
}

/* The checkpoint worker cannot read relocating QEMU scoreboards. Live
 * counters and excess PCs instead use stable, per-entry atomic totals. */
static inline void map_add_visit(MapBlock *b)
{
    if (G_UNLIKELY(g_atomic_int_get(&child_needs_reset))) reset_child_state();
    if (b) STAT_ADD(b->visits, 1);
    else STAT_ADD(map_missed, 1);
}

static void map_count_visit(unsigned vcpu, void *data)
{
    (void)vcpu;
    PROFILE_SCOPE(PROF_MAP);
    map_add_visit(data);
}

static void map_live_exec(unsigned vcpu, void *data)
{
    PROFILE_SCOPE(PROF_MAP);
    map_add_visit(data);
    MapCursor *cursor = qemu_plugin_scoreboard_find(map_cursors, vcpu);
    if (cursor->connected && data) map_transition(cursor, cursor->previous, data);
    cursor->connected = data != NULL;
    cursor->previous = data;
}

static inline qemu_plugin_u64 map_counter(uint64_t id)
{
    return (qemu_plugin_u64){ map_counters, id * sizeof(uint64_t) };
}

static void map_instrument(struct qemu_plugin_tb *tb)
{
    uint64_t pc = qemu_plugin_tb_vaddr(tb);
    bool tracked = pc >= map_from && pc <= map_to;
    qemu_plugin_u64 last = qemu_plugin_scoreboard_u64_in_struct(map_cursors, MapCursor, connected);
    if (system_emulation) {
        if (tracked)
            qemu_plugin_register_vcpu_tb_exec_cb(tb, map_system_exec, QEMU_PLUGIN_CB_R_REGS, (void *)(uintptr_t)pc);
        else if (map_edges)
            qemu_plugin_register_vcpu_tb_exec_inline_per_vcpu(tb, QEMU_PLUGIN_INLINE_STORE_U64, last, 0);
        return;
    }
    MapBlock *b = NULL;
    if (tracked) {
        b = map_find_block(&(MapBlock){ .pc = pc }, tb, NULL);
        if (map_counters && (!b || b->id < map_inline_slots))
            qemu_plugin_register_vcpu_tb_exec_inline_per_vcpu(tb, QEMU_PLUGIN_INLINE_ADD_U64,
                                                            map_counter(b ? b->id : map_inline_slots), 1);
        else
            qemu_plugin_register_vcpu_tb_exec_cb(tb, !map_counters && map_edges ? map_live_exec : map_count_visit,
                                                 QEMU_PLUGIN_CB_NO_REGS, b);
    }
    if (!map_edges) return;
    if (!map_counters) {
        if (!tracked) qemu_plugin_register_vcpu_tb_exec_inline_per_vcpu(tb, QEMU_PLUGIN_INLINE_STORE_U64, last, 0);
        return;
    }
    if (!b) {
        /* Break the edge before traversing any untracked blocks. */
        qemu_plugin_register_vcpu_tb_exec_cond_cb(tb, map_deviate, QEMU_PLUGIN_CB_NO_REGS,
                                                 QEMU_PLUGIN_COND_NE, last, 0, NULL);
        return;
    }
    qemu_plugin_u64 predicted = qemu_plugin_scoreboard_u64_in_struct(map_cursors, MapCursor, predicted);
    qemu_plugin_register_vcpu_tb_exec_cond_cb(tb, map_deviate, QEMU_PLUGIN_CB_NO_REGS,
                                             QEMU_PLUGIN_COND_NE, predicted, pc, b);
    qemu_plugin_register_vcpu_tb_exec_inline_per_vcpu(tb, QEMU_PLUGIN_INLINE_STORE_U64, last, b->id + 1U);
    qemu_plugin_register_vcpu_tb_exec_inline_per_vcpu(tb, QEMU_PLUGIN_INLINE_STORE_U64, predicted, b->predicted_pc);
}

static void map_reset_vcpu(unsigned vcpu)
{
    MapCursor *cursor = qemu_plugin_scoreboard_find(map_cursors, vcpu);
    if (map_counters) map_departure(cursor, NULL);
    unsigned slots = system_emulation ? MAP_SYSTEM_CACHE : 0;
    for (unsigned i = 0; i < slots; i++) flush_block_slot(&cursor->blocks[i]);
    if (cursor->edges) {
        for (unsigned i = 0; i < MAP_EDGE_CACHE; i++) flush_edge_slot(&cursor->edges[i]);
        g_free(cursor->edges);
    }
    g_clear_pointer(&cursor->reg_buffer, g_byte_array_unref);
    memset(cursor, 0, map_cursor_size);
}

static void map_reset_child(void)
{
    int n = qemu_plugin_num_vcpus();
    for (int v = 0; v < n; v++) {
        if (map_cursors) {
            MapCursor *cursor = qemu_plugin_scoreboard_find(map_cursors, (unsigned)v);
            g_free(cursor->edges);
            memset(cursor, 0, map_cursor_size);
        }
        if (map_counters)
            memset(qemu_plugin_scoreboard_find(map_counters, (unsigned)v), 0,
                   (map_inline_slots + 1) * sizeof(uint64_t));
    }
    if (edge_index) g_hash_table_remove_all(edge_index);
    map_free_edge_pages();
    g_atomic_int_set(&edges_sealed, 0);
    map_missed = edge_missed = edge_slots_used = 0;
    checkpoint_count = checkpoint_failed = 0;
    for (guint i = 0; i < map_slots_used; i++) {
        MapBlock *b = map_block_at(i);
        b->visits = b->deviations = 0;
    }
}

/* Windows enters e.g. ntdll before its loader has linked the module.
 * Keep these addresses as observations. Only at clean shutdown can we
 * annotate them from a unique later PEB range in the same process. Never
 * use these inferred names for filtering, matching or guest reads. */
typedef struct {
    uint32_t pid;
    uint64_t image_base;
    const char *process;
    bool conflict;
    GArray *ranges;
} MapImages;

static void map_images_free(gpointer data)
{
    MapImages *images = data;
    g_clear_pointer(&images->ranges, g_array_unref);
    g_free(images);
}

static inline uint64_t map_base(const MapBlock *b)
{
    return b->pc - b->rva;
}

static guint map_upper_bound(const GArray *ranges, uint64_t pc)
{
    guint left = 0, right = ranges->len;
    while (left < right) {
        guint mid = left + (right-left)/2;
        if (map_base(g_array_index(ranges, MapBlock *, mid)) <= pc) left = mid+1;
        else right = mid;
    }
    return left;
}

static void map_remember_image(MapImages *images, MapBlock *b)
{
    if (images->conflict || !b->pid) return;
    if (images->pid != b->pid || (images->image_base && b->image_base &&
        images->image_base != b->image_base) ||
        (images->process && b->process && g_ascii_strcasecmp(images->process, b->process))) {
        images->conflict = true;
        return;
    }
    if (b->image_base) images->image_base = b->image_base;
    if (b->process) images->process = b->process;
    if (!images->ranges || !b->label || !b->image_size) return;
    GArray *ranges = images->ranges;
    uint64_t base = map_base(b);
    guint pos = map_upper_bound(ranges, base);
    if (pos) {
        const MapBlock *prev = g_array_index(ranges, MapBlock *, pos-1);
        if (base == map_base(prev)) {
            if (prev->image_size != b->image_size || g_ascii_strcasecmp(prev->label, b->label))
                images->conflict = true;
            else if (b->id > prev->id) g_array_index(ranges, MapBlock *, pos-1) = b;
            return;
        }
        if (base - map_base(prev) < prev->image_size) images->conflict = true;
    }
    if (ranges->len >= MAX_PEB_MODULES ||
        (pos < ranges->len && map_base(g_array_index(ranges, MapBlock *, pos)) - base < b->image_size))
        images->conflict = true;
    if (!images->conflict) g_array_insert_val(ranges, pos, b);
}

static GHashTable *map_catalog(guint count, bool ranges)
{
    GHashTable *catalog = g_hash_table_new_full(g_int64_hash, g_int64_equal, NULL, map_images_free);
    for (guint i = 0; i < count; i++) {
        MapBlock *b = map_block_at(i);
        if (!__atomic_load_n(&b->pid, __ATOMIC_ACQUIRE) || !b->space) continue;
        MapImages *images = g_hash_table_lookup(catalog, &b->space);
        if (!images) {
            images = g_new0(MapImages, 1);
            images->pid = b->pid;
            if (ranges) images->ranges = g_array_new(FALSE, FALSE, sizeof(MapBlock *));
            g_hash_table_insert(catalog, &b->space, images);
        }
        map_remember_image(images, b);
    }
    return catalog;
}

static void map_resolve_early_blocks(GHashTable *catalog)
{
    for (guint i = 0; i < map_slots_used; i++) {
        MapBlock *b = map_block_at(i);
        if (b->label || !b->pid) continue;
        const MapImages *images = g_hash_table_lookup(catalog, &b->space);
        if (!images || images->conflict || images->pid != b->pid) continue;
        guint pos = map_upper_bound(images->ranges, b->pc);
        if (!pos) continue;
        const MapBlock *ref = g_array_index(images->ranges, MapBlock *, pos-1);
        uint64_t offset = b->pc - map_base(ref);
        if (ref->id <= b->id || offset >= ref->image_size) continue;
        b->rva = (uint32_t)offset;
        b->label = ref->label;
        map_recovered++;
        map_unknown--;
    }
}

/* One stable name per address space avoids repeating it in every block
 * record. Never guess a process name from an arbitrary DLL. */
static bool map_append_space(GString *line, uint64_t space, const MapImages *images)
{
    if (images->conflict || !images->process || !images->image_base) return false;
    g_string_append_printf(line, "{\"event\":\"exec_space\",\"schema_version\":2,"
                           "\"cr3\":\"0x%llx\",\"pid\":%u,\"process_base\":\"0x%llx\"",
                           (unsigned long long)space, images->pid,
                           (unsigned long long)images->image_base);
    json_string(line, "process", images->process);
    g_string_append_c(line, '}');
    return true;
}

static void map_publish_spaces(void)
{
    g_autoptr(GHashTable) catalog = map_catalog((guint)map_slots_used, map_recover);
    if (map_recover) map_resolve_early_blocks(catalog);
    g_autoptr(GString) line = g_string_sized_new(192);
    gpointer space, item;
    GHashTableIter it;
    g_hash_table_iter_init(&it, catalog);
    while (g_hash_table_iter_next(&it, &space, &item)) {
        if (map_append_space(line, *(uint64_t *)space, item)) log_json_line(line->str);
        g_string_truncate(line, 0);
    }
}

static void append_map_stats(GString *json, bool snapshot)
{
    g_string_append_printf(json, ",\"map_slots\":%llu,\"map_edges\":%llu,\"map_missed\":%llu,"
                           "\"map_edges_missed\":%llu",
                           (unsigned long long)STAT_LOAD(map_slots_used),
                           (unsigned long long)STAT_LOAD(edge_slots_used),
                           (unsigned long long)STAT_LOAD(map_missed),
                           (unsigned long long)STAT_LOAD(edge_missed));
    if (system_emulation && map_modules && peb_cfg.enabled)
        g_string_append_printf(json, ",\"map_recovered\":%llu,\"map_unknown\":%llu",
                               (unsigned long long)STAT_LOAD(map_recovered),
                               (unsigned long long)STAT_LOAD(map_unknown));
    if (map_checkpoint_path)
        g_string_append_printf(json, ",\"map_checkpoints\":%llu,\"map_checkpoint_errors\":%llu",
                               (unsigned long long)STAT_LOAD(checkpoint_count) + snapshot,
                               (unsigned long long)STAT_LOAD(checkpoint_failed));
}

#define MAP_BLOCK_PREFIX "{\"event\":\"exec_block\",\"schema_version\":2,"
#define MAP_EDGE_PREFIX  "{\"event\":\"exec_edge\",\"schema_version\":2,"

static void map_append_block(GString *line, const MapBlock *b, uint64_t count)
{
    g_string_append_printf(line, MAP_BLOCK_PREFIX
                    "\"id\":%u,\"visits\":%llu,\"pc\":\"0x%llx\",\"cr3\":\"0x%llx\"",
                    b->id, (unsigned long long)count, (unsigned long long)b->pc,
                    (unsigned long long)b->space);
    if (!system_emulation) g_string_append_printf(line, ",\"host_pid\":%d", (int)host_pid);
    const char *label = __atomic_load_n(&b->label, __ATOMIC_ACQUIRE);
    if (label) json_string(line, system_emulation ? "module" : "symbol", label);
    if (system_emulation) {
        uint32_t pid = STAT_LOAD(b->pid);
        if (pid) g_string_append_printf(line, ",\"pid\":%u", pid);
    }
    if (label && system_emulation) {
        if (!b->image_size) json_string(line, "module_source", "peb_range");
        g_string_append(line, ",\"rva\":");
        json_hex_u64(line, b->rva);
    }
    g_string_append_c(line, '}');
}

static void map_append_edge(GString *line, const MapEdge *e, uint64_t count)
{
    g_string_append_printf(line, MAP_EDGE_PREFIX
                    "\"src\":%u,\"dst\":%u,\"visits\":%llu",
                    e->src->id, e->dst->id, (unsigned long long)count);
    if (!system_emulation) g_string_append_printf(line, ",\"host_pid\":%d", (int)host_pid);
    g_string_append_c(line, '}');
}

#include "map_checkpoint.h"

/* One JSON object per JSONL line as before. In a self-contained HTML
 * report, thousands of script elements cost more than the map itself.
 * Share the common prefix within a bounded batch of a single type. */
typedef struct {
    GString *raw, *pack;
    guint records;
} MapOutput;

static void map_flush_output(MapOutput *out)
{
    if (!out->records) return;
    g_string_truncate(out->raw, out->raw->len-1);
    if (out->pack) g_string_append(out->pack, "]}");
    log_json_records(out->raw->str, out->pack ? out->pack->str : NULL);
    g_string_truncate(out->raw, 0);
    if (out->pack) g_string_truncate(out->pack, 0);
    out->records = 0;
}

static void map_record_output(MapOutput *out, size_t start, bool edge)
{
    if (out->pack) {
        if (!out->records)
            g_string_append_printf(out->pack, "{\"event\":\"exec_batch\",\"schema_version\":2,"
                                   "\"kind\":\"%s\",\"records\":[", edge ? "exec_edge" : "exec_block");
        else g_string_append_c(out->pack, ',');
        size_t body = start + (edge ? sizeof(MAP_EDGE_PREFIX) : sizeof(MAP_BLOCK_PREFIX)) - 1;
        g_string_append_c(out->pack, '{');
        g_string_append_len(out->pack, out->raw->str + body, out->raw->len - body);
    }
    g_string_append_c(out->raw, '\n');
    if (++out->records >= 1024 || out->raw->len >= 65536) map_flush_output(out);
}

static void map_publish(void)
{
    g_autoptr(GString) raw = g_string_sized_new(65536);
    g_autoptr(GString) pack = report_fd >= 0 ? g_string_sized_new(65536) : NULL;
    MapOutput out = { .raw = raw, .pack = pack };
    if (map_cursors) {
        int n = qemu_plugin_num_vcpus();
        for (int v = 0; v < n; v++) map_reset_vcpu((unsigned)v);
    }
    if (map_counters && map_edges) {
        /* All deviations to known destinations are already counted in the
         * graph. Aggregate them once, before inserting any predicted edges. */
        for (guint i = 0; i < edge_slots_used; i++) {
            const MapEdge *edge = map_edge_at(i);
            edge->src->deviations += edge->visits;
        }
    }
    if (map_counters) map_missed = qemu_plugin_u64_sum(map_counter(map_inline_slots));
    if (system_emulation && map_modules && peb_cfg.enabled) map_publish_spaces();
    for (guint i = 0; i < map_slots_used; i++) {
        MapBlock *b = map_block_at(i);
        uint64_t count = map_counters && b->id < map_inline_slots ?
                         qemu_plugin_u64_sum(map_counter(b->id)) : b->visits;
        if (!count) continue;
        if (map_counters && map_edges && count > b->deviations) {
            MapBlock *next = g_hash_table_lookup(map_index, &(MapBlock){ .pc = b->predicted_pc });
            MapEdge *fast = next ? map_find_edge(&(MapEdge){ .src = b, .dst = next }) : NULL;
            if (fast) fast->visits += count - b->deviations;
            else edge_missed += count - b->deviations;
        }
        size_t start = raw->len;
        map_append_block(raw, b, count);
        map_record_output(&out, start, false);
    }
    map_flush_output(&out);
    if (edge_index) {
        for (guint i = 0; i < edge_slots_used; i++) {
            const MapEdge *e = map_edge_at(i);
            if (!e->visits) continue;
            size_t start = raw->len;
            map_append_edge(raw, e, e->visits);
            map_record_output(&out, start, true);
        }
        map_flush_output(&out);
    }
    g_clear_pointer(&edge_index, g_hash_table_destroy);
    g_clear_pointer(&map_index, g_hash_table_destroy);
    map_free_edge_pages();
    g_clear_pointer(&edge_pages, g_free);
    for (size_t i = 0; i < (map_slots_used+MAP_ID_PAGE-1)/MAP_ID_PAGE; i++) g_free(block_pages[i]);
    g_clear_pointer(&block_pages, g_free);
    g_clear_pointer(&map_labels, g_string_chunk_free);
    if (map_cursors) qemu_plugin_scoreboard_free(map_cursors);
    if (map_counters) qemu_plugin_scoreboard_free(map_counters);
    map_cursors = map_counters = NULL;
}

#endif
