/* Optional, crash-tolerant progress files. No QEMU APIs in this worker.
 * Entries live in stable pages. Take both upper bounds under the index
 * lock, then traverse the published prefix without locking around I/O. */
#ifndef ANCHOR_MAP_CHECKPOINT_H
#define ANCHOR_MAP_CHECKPOINT_H

static GMutex checkpoint_io, checkpoint_timer;
static GCond checkpoint_wakeup;
static GThread *checkpoint_thread;
static bool checkpoint_stopping, checkpoint_interval_set;
static gint64 checkpoint_interval_us = 30 * G_TIME_SPAN_SECOND;

static void append_map_options(GString *json)
{
    g_string_append_printf(json, ",\"exec_map\":true,\"map_edges\":%s,\"map_modules\":%s,\"map_limit\":%llu,"
                           "\"map_edge_limit\":%llu,\"map_from\":\"0x%llx\",\"map_to\":\"0x%llx\"",
                           map_edges ? "true" : "false", map_modules ? "true" : "false",
                           (unsigned long long)map_limit, (unsigned long long)map_edge_limit,
                           (unsigned long long)map_from, (unsigned long long)map_to);
    if (!system_emulation)
        g_string_append_printf(json, ",\"map_inline_slots\":%llu", (unsigned long long)map_inline_slots);
    if (system_emulation && map_modules && peb_cfg.enabled)
        g_string_append_printf(json, ",\"map_recover\":%s", map_recover ? "true" : "false");
    if (map_checkpoint_path)
        g_string_append_printf(json, ",\"map_interval_us\":%lld", (long long)checkpoint_interval_us);
}

static bool checkpoint_flush(int fd, GString *buffer)
{
    size_t written = 0;
    if (!write_all(fd, (const uint8_t *)buffer->str, buffer->len, &written)) return false;
    g_string_truncate(buffer, 0);
    return true;
}

/* Capture the index boundaries together. Both blocks have a positive
 * counter before their edge is added. Totals can advance during a save,
 * so consumers must treat this as a partial run, never an exact cut. */
static bool checkpoint_records(int fd)
{
    g_autoptr(GString) batch = g_string_sized_new(65536);
    g_string_append_printf(batch, "{\"event\":\"plugin_start\",\"schema_version\":2,"
                           "\"map_snapshot\":true,\"ts\":%lld,\"pid\":%d",
                           (long long)g_get_real_time(), (int)host_pid);
    append_map_options(batch);
    g_string_append(batch, "}\n");
    g_mutex_lock(&map_mutex);
    guint sizes[] = { g_hash_table_size(map_index), edge_index ? g_hash_table_size(edge_index) : 0 };
    g_mutex_unlock(&map_mutex);
    if (system_emulation && map_modules && peb_cfg.enabled) {
        /* Direct process identities only. Inference from later image
         * ranges belongs to the final, quiescent report. */
        g_autoptr(GHashTable) catalog = map_catalog(sizes[0], false);
        gpointer space, item;
        GHashTableIter it;
        g_hash_table_iter_init(&it, catalog);
        while (g_hash_table_iter_next(&it, &space, &item)) {
            if (!map_append_space(batch, *(uint64_t *)space, item)) continue;
            g_string_append_c(batch, '\n');
            if (batch->len >= 65536 && !checkpoint_flush(fd, batch)) return false;
        }
    }
    for (unsigned group = 0; group < G_N_ELEMENTS(sizes); group++) {
        for (guint i = 0; i < sizes[group]; i++) {
            if (group) {
                const MapEdge *edge = map_edge_at(i);
                uint64_t count = STAT_LOAD(edge->visits);
                if (!count) continue;
                map_append_edge(batch, edge, count);
            } else {
                const MapBlock *block = map_block_at(i);
                uint64_t count = STAT_LOAD(block->visits);
                if (!count) continue;
                map_append_block(batch, block, count);
            }
            g_string_append_c(batch, '\n');
            if (batch->len >= 65536 && !checkpoint_flush(fd, batch)) return false;
        }
    }
    g_string_append_printf(batch, "{\"event\":\"map_checkpoint\",\"schema_version\":2,"
                           "\"ts\":%lld,\"partial\":true,\"sequence\":%llu",
                           (long long)g_get_real_time(), (unsigned long long)STAT_LOAD(checkpoint_count) + 1);
    append_map_stats(batch, true);
    g_string_append(batch, "}\n");
    return checkpoint_flush(fd, batch);
}

static bool save_map_checkpoint(void)
{
    if (!map_checkpoint_path || fork_child) return false;
    g_mutex_lock(&checkpoint_io);
    g_autofree char *dir = g_path_get_dirname(map_checkpoint_path);
    g_autofree char *tmp = g_build_filename(dir, ".anchor-map-XXXXXX", NULL);
    int fd = g_mkstemp_full(tmp, O_WRONLY | O_CLOEXEC, 0600);
    bool ok = fd >= 0;
    if (ok) {
        ok = checkpoint_records(fd) && !fsync(fd);
        int error = errno;
        if (close(fd) && ok) ok = false;
        else if (!ok) errno = error;
        if (ok) ok = !rename(tmp, map_checkpoint_path);
    }
    if (!ok) {
        int error = errno;
        if (fd >= 0) unlink(tmp);
        if (!STAT_LOAD(checkpoint_failed))
            fprintf(stderr, "[anchor] Cannot save map checkpoint %s: %s\n", map_checkpoint_path, g_strerror(error));
        STAT_ADD(checkpoint_failed, 1);
    } else {
        STAT_ADD(checkpoint_count, 1);
    }
    g_mutex_unlock(&checkpoint_io);
    return ok;
}

static gpointer checkpoint_main(gpointer unused)
{
    (void)unused;
    g_mutex_lock(&checkpoint_timer);
    while (!checkpoint_stopping) {
        gint64 deadline = g_get_monotonic_time() + checkpoint_interval_us;
        while (!checkpoint_stopping && g_cond_wait_until(&checkpoint_wakeup, &checkpoint_timer, deadline)) {}
        if (checkpoint_stopping) break;
        g_mutex_unlock(&checkpoint_timer);
        save_map_checkpoint();
        g_mutex_lock(&checkpoint_timer);
    }
    g_mutex_unlock(&checkpoint_timer);
    return NULL;
}

static void stop_checkpoints(void)
{
    if (!checkpoint_thread) return;
    g_mutex_lock(&checkpoint_timer);
    checkpoint_stopping = true;
    g_cond_signal(&checkpoint_wakeup);
    g_mutex_unlock(&checkpoint_timer);
    g_thread_join(checkpoint_thread);
    checkpoint_thread = NULL;
}

#endif
