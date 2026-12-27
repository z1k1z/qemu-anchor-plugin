/* Executed translation-block entries and consecutive transitions.
 * The address-only linux-user histogram is one inline increment per TB.
 * A full-system TB can run in multiple address spaces, so it needs a CR3
 * read at dispatch. The graph is opt-in and keeps separate vCPU cursors. */
#ifndef ANCHOR_EXEC_MAP_H
#define ANCHOR_EXEC_MAP_H

static bool map_enabled, map_edges, map_modules = true;
static uint64_t map_limit = 8192, map_edge_limit = 16384, map_from, map_to = UINT64_MAX;
static uint64_t map_missed, edge_missed, map_slots_used, edge_slots_used;
static GHashTable *map_index, *edge_index;
static GMutex map_mutex;
static struct qemu_plugin_scoreboard *map_counters, *map_cursors;

typedef struct {
    uint64_t pc, space, visits, rva, predicted_pc;
    char *symbol, *module;
    unsigned id;
} MapBlock;
static MapBlock **map_by_id;
typedef struct { MapBlock *src, *dst; uint64_t visits; } MapEdge;
/* Amortize atomics on hot paths. A slot belongs to a single vCPU until
 * exit. Its totals are folded on eviction, vCPU retirement and shutdown. */
typedef struct {
    MapBlock *item;
    uint64_t count, missed_pc, missed_space;
    bool missed;
} BlockSlot;
typedef struct { MapEdge key, *item; } EdgeSlot;
typedef struct {
    uint64_t connected, predicted;
    MapBlock *previous;
    BlockSlot blocks[64];
    EdgeSlot edges[128];
} MapCursor;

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

static void block_free(gpointer ptr)
{
    MapBlock *b = ptr;
    g_free(b->symbol);
    g_free(b->module);
    g_free(b);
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
    map_index = g_hash_table_new_full(block_hash, block_equal, block_free, NULL);
    if (!system_emulation)
        map_counters = qemu_plugin_scoreboard_new(sizeof(uint64_t) * (map_limit + 1));
    if (system_emulation || map_edges)
        map_cursors = qemu_plugin_scoreboard_new(sizeof(MapCursor));
    if (map_edges) edge_index = g_hash_table_new_full(edge_hash, edge_equal, g_free, NULL);
    if (map_edges && !system_emulation) map_by_id = g_new0(MapBlock *, map_limit);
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

/* Index entries outlive translated code. Only the creating thread resolves
 * the label, and only the exit writer consumes it, after all vCPUs stop. */
static MapBlock *map_find_block(const MapBlock *key, struct qemu_plugin_tb *tb, RegisterCache *regs)
{
    g_mutex_lock(&map_mutex);
    MapBlock *b = g_hash_table_lookup(map_index, key);
    bool create = !b && g_hash_table_size(map_index) < map_limit;
    if (create) {
        b = g_new(MapBlock, 1);
        *b = *key;
        b->id = g_hash_table_size(map_index);
        if (map_by_id) {
            b->predicted_pc = map_successor_hint(tb, b->pc);
            map_by_id[b->id] = b;
        }
        g_hash_table_add(map_index, b);
        STAT_ADD(map_slots_used, 1);
    }
    g_mutex_unlock(&map_mutex);
    if (create && tb && qemu_plugin_tb_n_insns(tb)) {
        const char *name = qemu_plugin_insn_symbol(qemu_plugin_tb_get_insn(tb, 0));
        if (name && *name) b->symbol = g_strndup(name, 512);
    } else if (create && regs && map_modules && peb_cfg.enabled) {
        g_auto(GuestContext) ctx = { .rip = b->pc, .regs = regs };
        resolve_guest_context(&ctx);
        b->module = g_strdup(ctx.module);
        b->rva = ctx.rva;
    }
    return b;
}

static MapEdge *map_find_edge(const MapEdge *key)
{
    g_mutex_lock(&map_mutex);
    MapEdge *e = g_hash_table_lookup(edge_index, key);
    if (!e && g_hash_table_size(edge_index) < map_edge_limit) {
        e = g_new(MapEdge, 1);
        *e = *key;
        g_hash_table_add(edge_index, e);
        STAT_ADD(edge_slots_used, 1);
    }
    g_mutex_unlock(&map_mutex);
    return e;
}

static inline void flush_block_slot(BlockSlot *cell)
{
    if (!cell->count) return;
    if (cell->item) STAT_ADD(cell->item->visits, cell->count);
    else STAT_ADD(map_missed, cell->count);
    cell->count = 0;
}

static inline void flush_edge_slot(EdgeSlot *cell)
{
    if (!cell->key.visits) return;
    if (cell->item) STAT_ADD(cell->item->visits, cell->key.visits);
    else STAT_ADD(edge_missed, cell->key.visits);
    cell->key.visits = 0;
}

static inline void map_transition(MapCursor *cursor, MapBlock *src, MapBlock *dst)
{
    MapEdge key = { .src = src, .dst = dst };
    EdgeSlot *cell = &cursor->edges[edge_hash(&key) % G_N_ELEMENTS(cursor->edges)];
    if (G_UNLIKELY(!edge_equal(&cell->key, &key))) {
        flush_edge_slot(cell);
        cell->key = key;
        /* A full index never evicts, so the negative result is stable. */
        cell->item = map_find_edge(&key);
    }
    cell->key.visits++;
}

/* For linux-user the inline histogram counts all visits. For each
 * source we separately count departures which did not take its suggested
 * successor, including region breaks and the final visit of every vCPU.
 * The remainder is precisely the number of verified fast transitions. */
static inline void map_departure(MapCursor *cursor, MapBlock *actual)
{
    if (!cursor->connected) return;
    MapBlock *src = map_by_id[cursor->connected-1];
    BlockSlot *cell = &cursor->blocks[src->id % G_N_ELEMENTS(cursor->blocks)];
    if (G_UNLIKELY(cell->item != src)) {
        flush_block_slot(cell);
        cell->item = src;
    }
    cell->count++;
    if (actual) map_transition(cursor, src, actual);
    else cursor->connected = 0;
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
    RegisterCache regs;
    regs.valid = 0;
    uint64_t cr3;
    if (!read_reg(reg_cr3, &regs, &cr3)) {
        cursor->connected = 0;
        STAT_ADD(map_missed, 1);
        return;
    }
    MapBlock key = { .pc = (uintptr_t)data, .space = cr3 & UINT64_C(0x7ffffffffffff000) };
    BlockSlot *cell = &cursor->blocks[block_hash(&key) % G_N_ELEMENTS(cursor->blocks)];
    MapBlock *b = cell->item;
    if (G_UNLIKELY(b ? !block_equal(b, &key) : !cell->missed ||
                   key.pc != cell->missed_pc || key.space != cell->missed_space)) {
        flush_block_slot(cell);
        cell->item = b = map_find_block(&key, NULL, &regs);
        cell->missed = !b;
        cell->missed_pc = key.pc;
        cell->missed_space = key.space;
    }
    cell->count++;
    if (!b) { cursor->connected = 0; return; }
    if (map_edges) {
        if (cursor->connected && cursor->previous->space == b->space)
            map_transition(cursor, cursor->previous, b);
        cursor->previous = b;
        cursor->connected = 1;
    }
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
        qemu_plugin_register_vcpu_tb_exec_inline_per_vcpu(tb, QEMU_PLUGIN_INLINE_ADD_U64,
                                                        map_counter(b ? b->id : map_limit), 1);
    }
    if (!map_edges) return;
    if (!b) {
        /* Break the edge before traversing any untracked blocks. */
        qemu_plugin_register_vcpu_tb_exec_cond_cb(tb, map_deviate, QEMU_PLUGIN_CB_NO_REGS,
                                                 QEMU_PLUGIN_COND_NE, last, 0, NULL);
        return;
    }
    qemu_plugin_u64 predicted = qemu_plugin_scoreboard_u64_in_struct(map_cursors, MapCursor, predicted);
    qemu_plugin_register_vcpu_tb_exec_cond_cb(tb, map_deviate, QEMU_PLUGIN_CB_NO_REGS,
                                             QEMU_PLUGIN_COND_NE, predicted, pc, b);
    qemu_plugin_register_vcpu_tb_exec_inline_per_vcpu(tb, QEMU_PLUGIN_INLINE_STORE_U64, last, (uint64_t)b->id + 1);
    qemu_plugin_register_vcpu_tb_exec_inline_per_vcpu(tb, QEMU_PLUGIN_INLINE_STORE_U64, predicted, b->predicted_pc);
}

static void map_reset_vcpu(unsigned vcpu)
{
    MapCursor *cursor = qemu_plugin_scoreboard_find(map_cursors, vcpu);
    if (map_by_id) map_departure(cursor, NULL);
    for (unsigned i = 0; i < G_N_ELEMENTS(cursor->blocks); i++) flush_block_slot(&cursor->blocks[i]);
    for (unsigned i = 0; i < G_N_ELEMENTS(cursor->edges); i++) flush_edge_slot(&cursor->edges[i]);
    memset(cursor, 0, sizeof(*cursor));
}

static void map_reset_child(void)
{
    int n = qemu_plugin_num_vcpus();
    for (int v = 0; v < n; v++) {
        if (map_cursors) memset(qemu_plugin_scoreboard_find(map_cursors, (unsigned)v), 0, sizeof(MapCursor));
        if (map_counters)
            memset(qemu_plugin_scoreboard_find(map_counters, (unsigned)v), 0,
                   (map_limit + 1) * sizeof(uint64_t));
    }
    if (edge_index) g_hash_table_remove_all(edge_index);
    map_missed = edge_missed = edge_slots_used = 0;
    GHashTableIter it;
    gpointer item;
    g_hash_table_iter_init(&it, map_index);
    while (g_hash_table_iter_next(&it, &item, NULL)) ((MapBlock *)item)->visits = 0;
}

static void append_map_stats(GString *json)
{
    g_string_append_printf(json, ",\"map_slots\":%llu,\"map_edges\":%llu,\"map_missed\":%llu,"
                           "\"map_edges_missed\":%llu",
                           (unsigned long long)STAT_LOAD(map_slots_used),
                           (unsigned long long)STAT_LOAD(edge_slots_used),
                           (unsigned long long)STAT_LOAD(map_missed),
                           (unsigned long long)STAT_LOAD(edge_missed));
}

static void map_publish(void)
{
    GHashTableIter it;
    gpointer item;
    g_autoptr(GString) line = g_string_sized_new(240);
    if (map_cursors) {
        int n = qemu_plugin_num_vcpus();
        for (int v = 0; v < n; v++) map_reset_vcpu((unsigned)v);
    }
    if (map_counters) map_missed = qemu_plugin_u64_sum(map_counter(map_limit));
    g_hash_table_iter_init(&it, map_index);
    while (g_hash_table_iter_next(&it, &item, NULL)) {
        MapBlock *b = item;
        uint64_t count = map_counters ? qemu_plugin_u64_sum(map_counter(b->id)) : b->visits;
        if (!count) continue;
        if (map_counters && map_edges && count > b->visits) {
            MapBlock *next = g_hash_table_lookup(map_index, &(MapBlock){ .pc = b->predicted_pc });
            MapEdge *fast = next ? map_find_edge(&(MapEdge){ .src = b, .dst = next }) : NULL;
            if (fast) fast->visits += count - b->visits;
            else edge_missed += count - b->visits;
        }
        g_string_printf(line, "{\"event\":\"exec_block\",\"schema_version\":2,"
                        "\"id\":%u,\"visits\":%llu,\"pc\":\"0x%llx\",\"cr3\":\"0x%llx\"",
                        b->id, (unsigned long long)count, (unsigned long long)b->pc,
                        (unsigned long long)b->space);
        if (!system_emulation) g_string_append_printf(line, ",\"host_pid\":%d", (int)host_pid);
        if (b->symbol) json_string(line, "symbol", b->symbol);
        if (b->module) {
            json_string(line, "module", b->module);
            g_string_append(line, ",\"rva\":");
            json_hex_u64(line, b->rva);
        }
        g_string_append_c(line, '}');
        log_json_line(line->str);
    }
    if (edge_index) {
        g_hash_table_iter_init(&it, edge_index);
        while (g_hash_table_iter_next(&it, &item, NULL)) {
            const MapEdge *e = item;
            g_string_printf(line, "{\"event\":\"exec_edge\",\"schema_version\":2,"
                            "\"src\":%u,\"dst\":%u,\"visits\":%llu",
                            e->src->id, e->dst->id, (unsigned long long)e->visits);
            if (!system_emulation) g_string_append_printf(line, ",\"host_pid\":%d", (int)host_pid);
            g_string_append_c(line, '}');
            log_json_line(line->str);
        }
    }
    g_clear_pointer(&edge_index, g_hash_table_destroy);
    g_clear_pointer(&map_index, g_hash_table_destroy);
    g_clear_pointer(&map_by_id, g_free);
    if (map_cursors) qemu_plugin_scoreboard_free(map_cursors);
    if (map_counters) qemu_plugin_scoreboard_free(map_counters);
    map_cursors = map_counters = NULL;
}

#endif
