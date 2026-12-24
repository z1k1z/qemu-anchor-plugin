#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <math.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <pthread.h>
#ifdef ANCHOR_WITH_ZSTD
#include <zstd.h>
#endif
#include <sys/socket.h>
#include <sys/un.h>
#include <glib.h>
#include <qemu-plugin.h>

enum {
    MAX_ANCHORS         = 32,
    MAX_SIG_LEN         = 128,
    MAX_EXPR_DEPTH      = 64,
    MAX_PEB_MODULES     = 256,
    STACK_TB_INSNS      = 256,
    SOCK_TIMEOUT_MS     = 50,
    CHUNK_SIZE          = (1 << 20),
    SUBCHUNK_SIZE       = (1 << 16),
    PAGE_SIZE_FALLBACK  = 4096,
    MAX_STACK_BYTES     = 4096,
    MAX_VALUES          = 64,
    PEB_CACHE_SLOTS     = 8,
    MAX_WRITE_RETRIES   = 10,
    MAX_PE_IMAGE_SIZE   = (512 << 20),
    MAX_RECORDED_HOLES  = 16,
    MAX_MODIFIED_RANGES = 64,
    MAX_WRITER_QUEUE    = 8,
    DEFAULT_QUEUE_BYTES = (128 << 20),
    DEFAULT_PEB_TTL_US  = 1000000
};

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

typedef enum {
    MODE_RAW = 0,
    MODE_PE  = 1
} DumpMode;

typedef struct {
    struct qemu_plugin_register *handle;
    char *name;
    uint64_t mask;
    int shift;
} RegEntry;

typedef struct Expr Expr;

typedef struct {
    size_t off;
    size_t len;
} ByteRange;

typedef struct {
    size_t len, read_len;
    size_t holes_count, holes_bytes;
    ByteRange holes[MAX_RECORDED_HOLES];
    uint8_t *data;
} Capture;

typedef enum { DIFF_OFF, DIFF_RANGES, DIFF_PAGES } DiffMode;
typedef enum { HOLES_ZERO, HOLES_TRIM, HOLES_LEGACY } HolePolicy;

typedef struct {
    char *name;
    Expr *expr;
} NamedValue;

typedef struct {
    uint64_t generation;
    uint64_t count;
} VcpuAttempts;

typedef struct {
    uint64_t candidates, filtered, cond_rejected, cond_eval_errors;
    uint64_t eligible, sampled_out, hits;
    uint64_t read_errors, write_errors, write_retries, partial_reads;
    uint64_t stored, duplicates, bytes_read, bytes_stored;
    uint64_t exec_us, processing_us;
} AnchorStats;

typedef struct {
    uint64_t va, cr3, hit, xxh64;
    size_t len;
    uint8_t *data;
    char *path, *sha256;
    double entropy;
    gint64 used;
} Snapshot;

typedef struct {
    char *basename;
    uint64_t hit;
} StoredDump;

typedef struct {
    int id;
    char *name;
    bool enabled;

    bool use_sig;
    uint8_t sig[MAX_SIG_LEN];
    uint8_t mask[MAX_SIG_LEN];
    size_t sig_len;

    bool use_va, use_rva;
    uint64_t target_va, target_rva;
    char *module, *process;
    uint64_t pid, tid;
    bool user_only;

    DumpMode mode;
    DiffMode diff;
    HolePolicy holes;
    bool compress;
    char *dumpva_expr, *dumplen_expr, *cond_expr;
    Expr *dumpva, *dumplen, *condition;
    bool dump_regs;
    char **selected_regs;
    GPtrArray *values;
    size_t stack_bytes;
    bool pause_on_hit, exit_on_hit;
    bool needs_context;

    uint64_t max_count, every_n;
    bool every_per_vcpu;
    double after_sec;

    uint64_t match_attempt, generation;
    struct qemu_plugin_scoreboard *vcpu_attempt;
    AnchorStats stats;
    GHashTable *seen;
    Snapshot prev;
    GMutex diff_mutex;
} AnchorConfig;

/* Only the execution callback reads QEMU state. Jobs own all buffers and
 * the unfinished JSON object until processing and (if needed) storage finish. */
typedef struct {
    AnchorConfig *ac;
    char *filepath;
    Capture capture;
    size_t req_len;
    uint64_t va, cr3, hit;
    GString *json;
    bool notify;
    bool pe;
    uint16_t magic, machine, sections, subsystem;
} WriteJob;

typedef struct {
    uint64_t rip, cr3, base, rva, image_base, pid, tid, walks;
    uint32_t module_size;
    char *module, *process;
} GuestContext;

typedef struct {
    uint32_t anchor_id;
    uint64_t insn_vaddr;
    uint64_t tb_vaddr;
    uint8_t bytes[16];
    size_t size;
    char *disas;
    char *symbol;
} CallsiteData;

typedef struct {
    bool enabled;
    int guest_bits;
    gint64 ttl_us;
    uint64_t teb_peb_off, teb_client_id_off, peb_image_off;
    uint64_t peb_ldr_off;
    uint64_t ldr_list_off;
    uint64_t ldr_base_off;
    uint64_t ldr_size_off;
    uint64_t ldr_name_off;
} PebWalkConfig;

typedef struct {
    uint64_t base;
    uint32_t size;
    char *name;
} PebModuleEntry;

static AnchorConfig anchors[MAX_ANCHORS];
static int num_anchors = 0;
static uint32_t active_anchors;
static uint32_t signature_anchors, configured_anchors;
static uint32_t by_first_byte[256];
static uint32_t by_address[256];
static bool system_emulation;

_Static_assert(MAX_ANCHORS <= 32, "anchor masks require at most 32 entries");

static PebWalkConfig peb_cfg = {
    .enabled      = true,
    .guest_bits   = 64,
    .ttl_us       = DEFAULT_PEB_TTL_US,
    .teb_peb_off  = 0x60,
    .teb_client_id_off = 0x40,
    .peb_image_off = 0x10,
    .peb_ldr_off  = 0x18,
    .ldr_list_off = 0x10,
    .ldr_base_off = 0x30,
    .ldr_size_off = 0x40,
    .ldr_name_off = 0x58
};

static char *dump_dir = NULL;
static char *log_path = NULL;
static char *notify_sock_path = NULL;
static int log_fd = -1;
static pid_t host_pid;
static bool fork_child;
static GMutex log_mutex;
static gint64 start_us;
static gint sock_err_logged = 0;

static bool dedup_enabled = true;
static bool opt_entropy = false;
static bool opt_sha256 = false;
static bool opt_fsync_every = false;
static bool opt_async_write = true;
#ifdef ANCHOR_WITH_ZSTD
static int zstd_level = 3;
#endif
static uint64_t queue_bytes_limit = DEFAULT_QUEUE_BYTES;
static uint64_t history_limit = MAX_PE_IMAGE_SIZE;
static uint64_t write_retries = 1;
static uint64_t retry_ms = 20;
static char *control_path;
static int control_fd = -1;
static struct stat control_stat;
static GThread *control_thread;
static gint control_stopping;
static GRWLock control_gate;

#define STAT_LOAD(x) __atomic_load_n(&(x), __ATOMIC_RELAXED)
#define STAT_ADD(x, amount) ((void)__atomic_fetch_add(&(x), (uint64_t)(amount), __ATOMIC_RELAXED))

static GMutex reg_init_mutex;
static gint regs_initialized = 0;
static GPtrArray *dump_reg_list = NULL;
static GHashTable *reg_by_name = NULL;

static GMutex callsite_mutex;
static GHashTable *callsite_pool = NULL;

static uint64_t history_bytes;

typedef struct {
    int bits;
    uint64_t peb, head, first, last, image_base;
} PebRoot;

typedef struct {
    uint64_t cr3;
    PebRoot roots[2];
    unsigned count;
} PebKey;

typedef struct {
    PebKey key;
    gint64 timestamp, used;
    GPtrArray *modules;
} PebCacheEntry;

static GMutex peb_cache_mutex;
static PebCacheEntry peb_cache[PEB_CACHE_SLOTS];
static uint64_t peb_walk_total = 0;

static GMutex writer_mutex;
static GCond writer_cond;
static GCond writer_done_cond;
static GQueue writer_queue = G_QUEUE_INIT;
static GThread *writer_thread = NULL;
static gint writer_running = 0;
static gint writer_inflight = 0;
static uint64_t writer_bytes, writer_peak_bytes;
static GMutex submit_mutex;

static inline uint64_t rotl64(uint64_t value, unsigned int shift)
{
    return (value << shift) | (value >> (64U - shift));
}

static inline uint64_t xxh64_round(uint64_t acc, uint64_t input)
{
    acc += input * 0xC2B2AE3D27D4EB4FULL;
    acc = rotl64(acc, 31);
    acc *= 0x9E3779B185EBCA87ULL;
    return acc;
}

static inline uint64_t xxh64_merge_round(uint64_t acc, uint64_t val)
{
    val = xxh64_round(0, val);
    acc ^= val;
    acc = acc * 0x9E3779B185EBCA87ULL + 0x85EBCA77C2B2AE63ULL;
    return acc;
}

static uint64_t calc_xxh64(const uint8_t data[], size_t len, uint64_t seed)
{
    const uint64_t p1 = 0x9E3779B185EBCA87ULL;
    const uint64_t p2 = 0xC2B2AE3D27D4EB4FULL;
    const uint64_t p3 = 0x165667B19E3779F9ULL;
    const uint64_t p4 = 0x85EBCA77C2B2AE63ULL;
    const uint64_t p5 = 0x27D4EB2F165667C5ULL;

    size_t pos = 0;
    uint64_t h64 = 0;

    if (len >= 32) {
        size_t limit = len - 32;
        uint64_t v1 = seed + p1 + p2;
        uint64_t v2 = seed + p2;
        uint64_t v3 = seed + 0;
        uint64_t v4 = seed - p1;
        do {
            uint64_t k1, k2, k3, k4;
            memcpy(&k1, data + pos, 8); v1 = xxh64_round(v1, GUINT64_FROM_LE(k1)); pos += 8;
            memcpy(&k2, data + pos, 8); v2 = xxh64_round(v2, GUINT64_FROM_LE(k2)); pos += 8;
            memcpy(&k3, data + pos, 8); v3 = xxh64_round(v3, GUINT64_FROM_LE(k3)); pos += 8;
            memcpy(&k4, data + pos, 8); v4 = xxh64_round(v4, GUINT64_FROM_LE(k4)); pos += 8;
        } while (pos <= limit);

        h64 = rotl64(v1, 1) + rotl64(v2, 7) + rotl64(v3, 12) + rotl64(v4, 18);
        h64 = xxh64_merge_round(h64, v1);
        h64 = xxh64_merge_round(h64, v2);
        h64 = xxh64_merge_round(h64, v3);
        h64 = xxh64_merge_round(h64, v4);
    } else {
        h64 = seed + p5;
    }

    h64 += (uint64_t)len;

    while (pos + 8 <= len) {
        uint64_t k1;
        memcpy(&k1, data + pos, 8);
        k1 = GUINT64_FROM_LE(k1) * p2;
        k1 = rotl64(k1, 31);
        k1 *= p1;
        h64 ^= k1;
        h64 = rotl64(h64, 27) * p1 + p4;
        pos += 8;
    }

    if (pos + 4 <= len) {
        uint32_t k1;
        memcpy(&k1, data + pos, 4);
        h64 ^= (uint64_t)GUINT32_FROM_LE(k1) * p1;
        h64 = rotl64(h64, 23) * p2 + p3;
        pos += 4;
    }

    while (pos < len) {
        uint64_t byte_val = data[pos];
        h64 ^= byte_val * p5;
        h64 = rotl64(h64, 11) * p1;
        pos++;
    }

    h64 ^= h64 >> 33;
    h64 *= p2;
    h64 ^= h64 >> 29;
    h64 *= p3;
    h64 ^= h64 >> 32;
    return h64;
}

static void append_json_escaped(GString *str, const char *s)
{
    if (!s) return;
    g_autofree char *fixed = g_utf8_validate(s, -1, NULL) ? NULL : g_utf8_make_valid(s, -1);
    if (fixed) s = fixed;
    for (size_t i = 0; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"' || c == '\\') {
            g_string_append_c(str, '\\');
            g_string_append_c(str, (char)c);
        } else if (c == '\n') {
            g_string_append(str, "\\n");
        } else if (c == '\r') {
            g_string_append(str, "\\r");
        } else if (c == '\t') {
            g_string_append(str, "\\t");
        } else if (c < 0x20 || c == 0x7f) {
            g_string_append_printf(str, "\\u%04x", c);
        } else {
            g_string_append_c(str, (char)c);
        }
    }
}

static void log_json_line(const char *json_str)
{
    static bool reported_error;
    g_mutex_lock(&log_mutex);
    if (log_fd >= 0) {
        /* One write per line in the usual case, including across a user-mode
         * fork where the processes share an open file description. */
        struct iovec parts[] = { { (void *)json_str, strlen(json_str) }, { (void *)"\n", 1 } };
        unsigned i = 0;
        while (i < G_N_ELEMENTS(parts)) {
            ssize_t n = writev(log_fd, parts + i, (int)G_N_ELEMENTS(parts) - (int)i);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) { if (!n) errno = EIO; break; }
            size_t consumed = (size_t)n;
            while (i < G_N_ELEMENTS(parts) && consumed >= parts[i].iov_len)
                consumed -= parts[i++].iov_len;
            if (i < G_N_ELEMENTS(parts)) {
                parts[i].iov_base = (char *)parts[i].iov_base + consumed;
                parts[i].iov_len -= consumed;
            }
        }
        if (i < G_N_ELEMENTS(parts) && !reported_error) {
            fprintf(stderr, "[anchor] Cannot write log %s: %s\n", log_path, strerror(errno));
            reported_error = true;
        }
    } else {
        qemu_plugin_outs(json_str);
        qemu_plugin_outs("\n");
    }
    g_mutex_unlock(&log_mutex);
}

static void json_string(GString *json, const char *key, const char *value)
{
    g_string_append_printf(json, ",\"%s\":\"", key);
    append_json_escaped(json, value);
    g_string_append_c(json, '"');
}

static bool write_all(int fd, const uint8_t *data, size_t len, size_t *written)
{
    while (len) {
        ssize_t n = write(fd, data, len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            if (!n) errno = EIO;
            return false;
        }
        *written += (size_t)n;
        data += n;
        len -= (size_t)n;
    }
    return true;
}

#ifdef ANCHOR_WITH_ZSTD
/* Emit a single stream, including for non-contiguous delta ranges. */
static bool compress_ranges(int fd, const uint8_t *data, const GArray *ranges, size_t *written)
{
    ZSTD_CStream *stream = ZSTD_createCStream();
    if (!stream) { errno = ENOMEM; return false; }
    size_t capacity = ZSTD_CStreamOutSize();
    uint8_t *tmp = g_try_malloc(capacity);
    bool ok = false;
    if (!tmp) { errno = ENOMEM; goto done; }
    if (ZSTD_isError(ZSTD_initCStream(stream, zstd_level))) { errno = EIO; goto done; }
    for (guint i = 0; i < ranges->len; i++) {
        ByteRange r = g_array_index(ranges, ByteRange, i);
        ZSTD_inBuffer in = { data + r.off, r.len, 0 };
        while (in.pos < in.size) {
            ZSTD_outBuffer out = { tmp, capacity, 0 };
            if (ZSTD_isError(ZSTD_compressStream(stream, &out, &in))) { errno = EIO; goto done; }
            if (!write_all(fd, tmp, out.pos, written)) goto done;
        }
    }
    for (;;) {
        ZSTD_outBuffer out = { tmp, capacity, 0 };
        size_t remaining = ZSTD_endStream(stream, &out);
        if (ZSTD_isError(remaining)) { errno = EIO; goto done; }
        if (!write_all(fd, tmp, out.pos, written)) goto done;
        if (!remaining) break;
    }
    ok = true;
done:
    g_free(tmp);
    ZSTD_freeCStream(stream);
    return ok;
}
#endif

static bool write_snapshot(const WriteJob *job, const GArray *ranges, bool sync, size_t *written)
{
    *written = 0;
    int fd = open(job->filepath, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    bool ok = true;
#ifdef ANCHOR_WITH_ZSTD
    if (job->ac->compress) {
        ok = compress_ranges(fd, job->capture.data, ranges, written);
    } else
#endif
    {
        for (guint i = 0; i < ranges->len && ok; i++) {
            ByteRange r = g_array_index(ranges, ByteRange, i);
            ok = write_all(fd, job->capture.data + r.off, r.len, written);
        }
    }
    if (ok && sync) {
        int rc;
        do { rc = fsync(fd); } while (rc < 0 && errno == EINTR);
        ok = rc == 0;
    }
    int error = ok ? 0 : errno;
    if (close(fd) != 0 && !error) error = errno;
    if (error) {
        unlink(job->filepath);
        errno = error;
        return false;
    }
    return true;
}

static void free_stored_dump(gpointer data)
{
    StoredDump *entry = data;
    g_free(entry->basename);
    g_free(entry);
}

static void finish_dump(WriteJob *job, bool force_sync);

static gpointer writer_thread_func(gpointer data)
{
    (void)data;
    for (;;) {
        g_mutex_lock(&writer_mutex);
        while (g_queue_is_empty(&writer_queue)) {
            g_cond_wait(&writer_cond, &writer_mutex);
        }
        WriteJob *job = g_queue_pop_head(&writer_queue);
        g_mutex_unlock(&writer_mutex);

        if (!job) break;
        size_t len = job->capture.len;
        finish_dump(job, false);

        g_mutex_lock(&writer_mutex);
        writer_inflight--;
        writer_bytes -= len;
        g_cond_broadcast(&writer_done_cond);
        g_mutex_unlock(&writer_mutex);
    }
    return NULL;
}

static void flush_writer_queue(void)
{
    if (!g_atomic_int_get(&writer_running)) return;
    g_mutex_lock(&writer_mutex);
    while (writer_inflight) g_cond_wait(&writer_done_cond, &writer_mutex);
    g_mutex_unlock(&writer_mutex);
}

/* Never overtake an earlier queued snapshot. Oversized captures are still
 * supported, synchronously, without exceeding the queue's memory budget. */
static void submit_dump_write(WriteJob *job, bool force_sync)
{
    g_mutex_lock(&submit_mutex);
    if (!g_atomic_int_get(&writer_running) || force_sync || job->capture.len > queue_bytes_limit) {
        flush_writer_queue();
        finish_dump(job, force_sync);
    } else {
        g_mutex_lock(&writer_mutex);
        while (writer_inflight >= MAX_WRITER_QUEUE ||
               writer_bytes > queue_bytes_limit - job->capture.len) {
            g_cond_wait(&writer_done_cond, &writer_mutex);
        }
        writer_inflight++;
        writer_bytes += job->capture.len;
        writer_peak_bytes = MAX(writer_peak_bytes, writer_bytes);
        g_queue_push_tail(&writer_queue, job);
        g_cond_signal(&writer_cond);
        g_mutex_unlock(&writer_mutex);
    }
    g_mutex_unlock(&submit_mutex);
}

static bool wait_fd_writable(int fd, int timeout_ms)
{
    struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
    int ret;
    do {
        ret = poll(&pfd, 1, timeout_ms);
    } while (ret < 0 && errno == EINTR);
    if (ret <= 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) {
        return false;
    }
    return (pfd.revents & POLLOUT) != 0;
}

static bool wait_fd_readable_or_hup(int fd, int timeout_ms)
{
    struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
    int ret;
    do {
        ret = poll(&pfd, 1, timeout_ms);
    } while (ret < 0 && errno == EINTR);
    if (ret <= 0 || (pfd.revents & (POLLERR | POLLNVAL))) {
        return false;
    }
    return (pfd.revents & (POLLIN | POLLHUP)) != 0;
}

static bool send_all_nonblock(int fd, const char *buf, size_t len, int timeout_ms)
{
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, MSG_NOSIGNAL);
        if (n > 0) {
            sent += (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (!wait_fd_writable(fd, timeout_ms)) {
                return false;
            }
        } else {
            return false;
        }
    }
    return true;
}

static void notify_external_orchestrator(const char *json_str)
{
    if (!notify_sock_path || notify_sock_path[0] == '\0') {
        return;
    }
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, notify_sock_path, strlen(notify_sock_path));

    bool ok = false;
    int res = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    if (res == 0) {
        ok = true;
    } else if (res < 0 && errno == EINPROGRESS) {
        if (wait_fd_writable(fd, SOCK_TIMEOUT_MS)) {
            int so_err = 0;
            socklen_t slen = sizeof(so_err);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err == 0) {
                ok = true;
            }
        }
    }

    if (ok) {
        ok = send_all_nonblock(fd, json_str, strlen(json_str), SOCK_TIMEOUT_MS) &&
             send_all_nonblock(fd, "\n", 1, SOCK_TIMEOUT_MS);
        if (ok && wait_fd_readable_or_hup(fd, SOCK_TIMEOUT_MS)) {
            char ack_buf[16];
            (void)recv(fd, ack_buf, sizeof(ack_buf), 0);
        }
    }

    if (!ok && g_atomic_int_compare_and_exchange(&sock_err_logged, 0, 1)) {
        fprintf(stderr, "[anchor] warn: orchestrator socket %s unreachable\n",
                notify_sock_path);
    }

    close(fd);
}

static bool parse_sig_hex(
    const char *hex,
    uint8_t sig[],
    uint8_t mask[],
    size_t out_len[1])
{
    size_t len = strlen(hex);
    if (len == 0 || (len % 2) != 0 || (len / 2) > MAX_SIG_LEN) {
        fprintf(stderr, "[anchor] sig must be non-empty even-length hex (max %d bytes)\n",
                MAX_SIG_LEN);
        return false;
    }
    size_t bytes = len / 2;
    for (size_t i = 0; i < bytes; i++) {
        char c1 = hex[i * 2];
        char c2 = hex[i * 2 + 1];
        if (c1 == '?' && c2 == '?') {
            sig[i] = 0x00;
            mask[i] = 0x00;
        } else if (c1 == '?' || c2 == '?') {
            fprintf(stderr,
                    "[anchor] wildcard masks in sig=%s must be specified as byte pairs '?" "?'\n",
                    hex);
            return false;
        } else if (isxdigit((unsigned char)c1) && isxdigit((unsigned char)c2)) {
            char buf[3] = { c1, c2, '\0' };
            sig[i] = (uint8_t)strtoul(buf, NULL, 16);
            mask[i] = 0xFF;
        } else {
            return false;
        }
    }
    out_len[0] = bytes;
    return true;
}

static bool should_skip_reg_in_dump(const char *name)
{
    if (g_str_has_prefix(name, "xmm") ||
        g_str_has_prefix(name, "ymm") ||
        g_str_has_prefix(name, "zmm") ||
        g_str_has_prefix(name, "st")  ||
        g_str_has_prefix(name, "mm")) {
        return true;
    }
    const char *skip_exact[] = {
        "rip", "eip", "fctrl", "fstat", "ftag",
        "fiseg", "fioff", "foseg", "fooff", "fop", "mxcsr"
    };
    for (size_t i = 0; i < G_N_ELEMENTS(skip_exact); i++) {
        if (g_strcmp0(name, skip_exact[i]) == 0) {
            return true;
        }
    }
    return false;
}

static void free_reg_entry(gpointer data)
{
    RegEntry *re = (RegEntry *)data;
    if (!re) return;
    g_free(re->name);
    g_free(re);
}

static void add_register_aliases(void);
static void check_anchor_registers(void);

static void vcpu_init_cb(unsigned int vcpu_index, void *userdata)
{
    (void)vcpu_index;
    (void)userdata;

    if (g_atomic_int_get(&regs_initialized)) {
        return;
    }

    g_mutex_lock(&reg_init_mutex);
    if (!g_atomic_int_get(&regs_initialized)) {
        dump_reg_list = g_ptr_array_new();
        reg_by_name = g_hash_table_new_full(g_str_hash, g_str_equal, NULL, free_reg_entry);

        g_autoptr(GArray) regs = qemu_plugin_get_registers();
        if (regs) {
            for (guint i = 0; i < regs->len; i++) {
                qemu_plugin_reg_descriptor *desc =
                    &g_array_index(regs, qemu_plugin_reg_descriptor, i);
                RegEntry *re = g_new0(RegEntry, 1);
                re->handle = desc->handle;
                re->name = g_ascii_strdown(desc->name, -1);
                re->mask = UINT64_MAX;
                if (g_hash_table_contains(reg_by_name, re->name)) {
                    free_reg_entry(re);
                    continue;
                }
                if (!should_skip_reg_in_dump(re->name)) {
                    g_ptr_array_add(dump_reg_list, re);
                }
                g_hash_table_insert(reg_by_name, re->name, re);
            }
            add_register_aliases();
        }
        check_anchor_registers();
        g_atomic_int_set(&regs_initialized, 1);
    }
    g_mutex_unlock(&reg_init_mutex);
}

typedef struct {
    const char *alias;
    const char *parent;
    uint64_t mask;
    int shift;
} SubRegMap;

static const SubRegMap x86_subreg_table[] = {
    { "eax",  "rax", 0xFFFFFFFFULL, 0 }, { "ebx",  "rbx", 0xFFFFFFFFULL, 0 },
    { "ecx",  "rcx", 0xFFFFFFFFULL, 0 }, { "edx",  "rdx", 0xFFFFFFFFULL, 0 },
    { "esi",  "rsi", 0xFFFFFFFFULL, 0 }, { "edi",  "rdi", 0xFFFFFFFFULL, 0 },
    { "ebp",  "rbp", 0xFFFFFFFFULL, 0 }, { "esp",  "rsp", 0xFFFFFFFFULL, 0 },
    { "r8d",  "r8",  0xFFFFFFFFULL, 0 }, { "r9d",  "r9",  0xFFFFFFFFULL, 0 },
    { "r10d", "r10", 0xFFFFFFFFULL, 0 }, { "r11d", "r11", 0xFFFFFFFFULL, 0 },
    { "r12d", "r12", 0xFFFFFFFFULL, 0 }, { "r13d", "r13", 0xFFFFFFFFULL, 0 },
    { "r14d", "r14", 0xFFFFFFFFULL, 0 }, { "r15d", "r15", 0xFFFFFFFFULL, 0 },
    { "ax",   "rax", 0xFFFFULL, 0 },     { "bx",   "rbx", 0xFFFFULL, 0 },
    { "cx",   "rcx", 0xFFFFULL, 0 },     { "dx",   "rdx", 0xFFFFULL, 0 },
    { "si",   "rsi", 0xFFFFULL, 0 },     { "di",   "rdi", 0xFFFFULL, 0 },
    { "bp",   "rbp", 0xFFFFULL, 0 },     { "sp",   "rsp", 0xFFFFULL, 0 },
    { "r8w",  "r8",  0xFFFFULL, 0 },     { "r9w",  "r9",  0xFFFFULL, 0 },
    { "r10w", "r10", 0xFFFFULL, 0 },     { "r11w", "r11", 0xFFFFULL, 0 },
    { "r12w", "r12", 0xFFFFULL, 0 },     { "r13w", "r13", 0xFFFFULL, 0 },
    { "r14w", "r14", 0xFFFFULL, 0 },     { "r15w", "r15", 0xFFFFULL, 0 },
    { "al",   "rax", 0xFFULL, 0 },       { "bl",   "rbx", 0xFFULL, 0 },
    { "cl",   "rcx", 0xFFULL, 0 },       { "dl",   "rdx", 0xFFULL, 0 },
    { "sil",  "rsi", 0xFFULL, 0 },       { "dil",  "rdi", 0xFFULL, 0 },
    { "bpl",  "rbp", 0xFFULL, 0 },       { "spl",  "rsp", 0xFFULL, 0 },
    { "r8b",  "r8",  0xFFULL, 0 },       { "r9b",  "r9",  0xFFULL, 0 },
    { "r10b", "r10", 0xFFULL, 0 },       { "r11b", "r11", 0xFFULL, 0 },
    { "r12b", "r12", 0xFFULL, 0 },       { "r13b", "r13", 0xFFULL, 0 },
    { "r14b", "r14", 0xFFULL, 0 },       { "r15b", "r15", 0xFFULL, 0 },
    { "ah",   "rax", 0xFFULL, 8 },       { "bh",   "rbx", 0xFFULL, 8 },
    { "ch",   "rcx", 0xFFULL, 8 },       { "dh",   "rdx", 0xFFULL, 8 },
    { "rflags", "eflags", UINT64_MAX, 0 }
};

static const char *known_full_regs[] = {
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
    "rip", "eip", "ip", "eflags", "rflags",
    "cs", "ds", "es", "fs", "gs", "ss",
    "fs_base", "gs_base", "k_gs_base",
    "es_base", "cs_base", "ss_base", "ds_base",
    "gdtr_base", "gdtr_limit", "idtr_base", "idtr_limit",
    "ldtr", "ldtr_base", "ldtr_limit", "tr", "tr_base", "tr_limit",
    "cr0", "cr2", "cr3", "cr4", "cr8", "efer",
    "dr0", "dr1", "dr2", "dr3", "dr6", "dr7", "pkru", "orig_rax", "orig_eax"
};

static void add_register_aliases(void)
{
    /* Some i386 targets expose only EAX..ESP. An explicit RAX..RSP in a
     * shared 32/64-bit config then reads the zero-extended 32-bit value. */
    for (size_t i = 0; i < 8; i++) {
        const SubRegMap *map = &x86_subreg_table[i];
        RegEntry *narrow = g_hash_table_lookup(reg_by_name, map->alias);
        if (!narrow || g_hash_table_contains(reg_by_name, map->parent)) continue;
        RegEntry *wide = g_new0(RegEntry, 1);
        wide->handle = narrow->handle;
        wide->name = g_strdup(map->parent);
        wide->mask = UINT32_MAX;
        g_hash_table_insert(reg_by_name, wide->name, wide);
    }
    for (size_t index = 0; index < G_N_ELEMENTS(x86_subreg_table); index++) {
        const SubRegMap *map = &x86_subreg_table[index];
        if (g_hash_table_contains(reg_by_name, map->alias)) continue;
        RegEntry *parent = g_hash_table_lookup(reg_by_name, map->parent);
        if (!parent && map->parent[0] == 'r' && strlen(map->parent) == 3) {
            char fallback[] = { 'e', map->parent[1], map->parent[2], '\0' };
            parent = g_hash_table_lookup(reg_by_name, fallback);
        }
        if (!parent) continue;
        RegEntry *alias = g_new0(RegEntry, 1);
        alias->handle = parent->handle;
        alias->name = g_strdup(map->alias);
        alias->mask = map->mask;
        alias->shift = map->shift;
        g_hash_table_insert(reg_by_name, alias->name, alias);
    }
}

static bool is_known_x86_reg_name(const char *name)
{
    g_autofree char *low = g_ascii_strdown(name, -1);
    for (size_t i = 0; i < G_N_ELEMENTS(known_full_regs); i++) {
        if (g_strcmp0(low, known_full_regs[i]) == 0) {
            return true;
        }
    }
    for (size_t i = 0; i < G_N_ELEMENTS(x86_subreg_table); i++) {
        if (g_strcmp0(low, x86_subreg_table[i].alias) == 0) {
            return true;
        }
    }
    if (g_atomic_int_get(&regs_initialized) && reg_by_name) {
        if (g_hash_table_contains(reg_by_name, low)) {
            return true;
        }
    }
    return false;
}

static GPrivate scratch_buffer = G_PRIVATE_INIT((GDestroyNotify)g_byte_array_unref);

static GByteArray *get_scratch_buffer(void)
{
    GByteArray *buf = g_private_get(&scratch_buffer);
    if (!buf) {
        buf = g_byte_array_sized_new(16);
        g_private_set(&scratch_buffer, buf);
    }
    g_byte_array_set_size(buf, 0);
    return buf;
}

static bool read_reg_entry_u64(const RegEntry *entry, uint64_t *result)
{
    GByteArray *buf = get_scratch_buffer();
    if (!qemu_plugin_read_register(entry->handle, buf) || !buf->len || buf->len > 8) {
        return false;
    }
    uint64_t value = 0;
    memcpy(&value, buf->data, buf->len);
    *result = (GUINT64_FROM_LE(value) >> entry->shift) & entry->mask;
    return true;
}

static bool read_reg_u64(const char *name, uint64_t val_out[1])
{
    if (!g_atomic_int_get(&regs_initialized)) return false;
    RegEntry *entry = g_hash_table_lookup(reg_by_name, name);
    return entry && read_reg_entry_u64(entry, val_out);
}

static bool is_wrapped_in_brackets(const char *s, size_t len, char open_c, char close_c)
{
    if (len < 2 || s[0] != open_c || s[len - 1] != close_c) {
        return false;
    }
    int depth = 0;
    for (size_t i = 0; i < len - 1; i++) {
        if (s[i] == open_c) depth++;
        else if (s[i] == close_c) {
            depth--;
            if (depth == 0) return false;
        }
    }
    return depth == 1;
}

static bool has_balanced_brackets(const char *s, size_t len)
{
    int paren = 0, bracket = 0;
    for (size_t i = 0; i < len; i++) {
        if (s[i] == '(') paren++;
        else if (s[i] == ')') { if (--paren < 0) return false; }
        else if (s[i] == '[') bracket++;
        else if (s[i] == ']') { if (--bracket < 0) return false; }
    }
    return paren == 0 && bracket == 0;
}

static size_t match_deref_func_prefix(const char *token, size_t len, size_t deref_size_out[1])
{
    deref_size_out[0] = 0;
    size_t pfx_len = 0;
    if (g_str_has_prefix(token, "u8(")) {
        deref_size_out[0] = 1;
        pfx_len = 2;
    } else if (g_str_has_prefix(token, "u16(")) {
        deref_size_out[0] = 2;
        pfx_len = 3;
    } else if (g_str_has_prefix(token, "u32(")) {
        deref_size_out[0] = 4;
        pfx_len = 3;
    } else if (g_str_has_prefix(token, "u64(")) {
        deref_size_out[0] = 8;
        pfx_len = 3;
    }
    if (pfx_len > 0 && is_wrapped_in_brackets(token + pfx_len, len - pfx_len, '(', ')')) {
        return pfx_len + 1;
    }
    deref_size_out[0] = 0;
    return 0;
}

typedef enum {
    EX_LITERAL, EX_IP, EX_REG, EX_LOAD, EX_NEG, EX_INVERT, EX_NOT,
    EX_MODULE_BASE, EX_MODULE_SIZE, EX_RVA, EX_PROCESS_BASE, EX_PID, EX_TID,
    EX_ADD, EX_SUB, EX_AND, EX_XOR, EX_OR,
    EX_EQ, EX_NE, EX_LT, EX_LE, EX_GT, EX_GE, EX_ALL, EX_ANY
} ExprOp;

struct Expr {
    ExprOp op;
    uint64_t value;
    char *reg;
    Expr *left;
    Expr *right;
};

static void free_expr(Expr *expr)
{
    if (!expr) return;
    free_expr(expr->left);
    free_expr(expr->right);
    g_free(expr->reg);
    g_free(expr);
}

static ExprOp context_op(const char *text)
{
    static const struct { const char *name; ExprOp op; } names[] = {
        { "module_base", EX_MODULE_BASE }, { "module_size", EX_MODULE_SIZE },
        { "rva", EX_RVA }, { "process_base", EX_PROCESS_BASE },
        { "pid", EX_PID }, { "tid", EX_TID }
    };
    for (size_t i = 0; i < G_N_ELEMENTS(names); i++)
        if (!g_ascii_strcasecmp(text, names[i].name)) return names[i].op;
    return EX_LITERAL;
}

static bool needs_guest_context(const Expr *expr)
{
    return expr && ((expr->op >= EX_MODULE_BASE && expr->op <= EX_TID) ||
                    needs_guest_context(expr->left) || needs_guest_context(expr->right));
}

static void check_register(int id, const char *reg)
{
    if (!strcmp(reg, "rip") || !strcmp(reg, "eip") || !strcmp(reg, "ip") ||
        g_hash_table_contains(reg_by_name, reg)) return;
    fprintf(stderr, "[anchor] warn: anchor #%d register '%s' unavailable on this vCPU\n", id, reg);
}

static void check_expr_registers(int id, const Expr *expr)
{
    if (!expr) return;
    if (expr->op == EX_REG) check_register(id, expr->reg);
    check_expr_registers(id, expr->left);
    check_expr_registers(id, expr->right);
}

static void check_anchor_registers(void)
{
    for (int i = 0; i < num_anchors; i++) {
        const AnchorConfig *ac = &anchors[i];
        check_expr_registers(i, ac->condition);
        check_expr_registers(i, ac->dumpva);
        check_expr_registers(i, ac->dumplen);
        for (guint j = 0; ac->values && j < ac->values->len; j++) {
            const NamedValue *v = g_ptr_array_index(ac->values, j);
            check_expr_registers(i, v->expr);
        }
        for (size_t j = 0; ac->selected_regs && ac->selected_regs[j]; j++)
            check_register(i, ac->selected_regs[j]);
    }
}

static void free_named_value(gpointer ptr)
{
    NamedValue *v = ptr;
    g_free(v->name);
    free_expr(v->expr);
    g_free(v);
}

typedef struct {
    const char *error;
    bool mixed_ops;
    bool negative_cmp;
} ParseInfo;

typedef struct {
    const char *token;
    ExprOp op;
    int precedence;
} BinaryOp;

static const BinaryOp binary_ops[] = {
    { "||", EX_ANY, 1 }, { "&&", EX_ALL, 2 },
    { "==", EX_EQ, 3 }, { "!=", EX_NE, 3 }, { "<=", EX_LE, 3 },
    { ">=", EX_GE, 3 }, { "<", EX_LT, 3 }, { ">", EX_GT, 3 },
    { "|", EX_OR, 4 }, { "^", EX_XOR, 5 }, { "&", EX_AND, 6 },
    { "+", EX_ADD, 7 }, { "-", EX_SUB, 7 }
};

static Expr *parse_expr(char *text, bool condition, unsigned depth, ParseInfo *info)
{
    if (depth > MAX_EXPR_DEPTH) {
        info->error = "expression exceeds maximum recursion depth";
        return NULL;
    }
    text = g_strstrip(text);
    size_t len = strlen(text);
    if (!len || !has_balanced_brackets(text, len)) {
        info->error = len ? "unbalanced brackets" : "empty operand";
        return NULL;
    }

    const BinaryOp *split = NULL;
    char *separator = NULL;
    int nesting = 0;
    bool additive = false, bitwise = false;
    for (char *cursor = text; *cursor; cursor++) {
        if (*cursor == '(' || *cursor == '[') nesting++;
        else if (*cursor == ')' || *cursor == ']') nesting--;
        if (nesting || !strchr("|&^+-!=<>", *cursor)) continue;
        if (*cursor == '-') {
            char *prev = cursor;
            while (prev > text && g_ascii_isspace(prev[-1])) prev--;
            if (prev == text || strchr("+-&|^~!=<>", prev[-1])) continue;
        }
        for (size_t index = 0; index < G_N_ELEMENTS(binary_ops); index++) {
            const BinaryOp *op = &binary_ops[index];
            if (!g_str_has_prefix(cursor, op->token)) continue;
            if (!condition && op->precedence <= 3) {
                info->error = "logical operators and comparisons require cond";
                return NULL;
            }
            if (!split || op->precedence < split->precedence ||
                (op->precedence == split->precedence && op->precedence > 3)) {
                split = op;
                separator = cursor;
            }
            additive |= op->precedence == 7;
            bitwise |= op->precedence >= 4 && op->precedence <= 6;
            if (op->token[1]) cursor++;
            break;
        }
    }

    if (!split && (is_wrapped_in_brackets(text, len, '(', ')') ||
                   is_wrapped_in_brackets(text, len, '[', ']'))) {
        text[len - 1] = '\0';
        return parse_expr(text + 1, condition && text[0] == '(', depth + 1, info);
    }
    Expr *node = g_new0(Expr, 1);
    if (condition && text[0] == '!' && text[1] != '=' && (!split || split->precedence > 2)) {
        node->op = EX_NOT;
        node->left = parse_expr(text + 1, true, depth + 1, info);
        if (!node->left) goto fail;
    } else if (split) {
        *separator = '\0';
        char *right = separator + strlen(split->token);
        bool logical = split->op == EX_ANY || split->op == EX_ALL;
        if (split->precedence > 3 && additive && bitwise) info->mixed_ops = true;
        node->op = split->op;
        node->left = parse_expr(text, logical, depth + 1, info);
        if (!node->left) goto fail;
        node->right = parse_expr(right, logical, depth + 1, info);
        if (!node->right) goto fail;
        if (split->precedence == 3 && (node->left->op == EX_NEG || node->right->op == EX_NEG)) {
            info->negative_cmp = true;
        }
    } else if (text[0] == '-' || text[0] == '~') {
        node->op = text[0] == '-' ? EX_NEG : EX_INVERT;
        node->left = parse_expr(text + 1, false, depth + 1, info);
        if (!node->left) goto fail;
    } else if (g_ascii_isdigit(text[0])) {
        char *end = NULL;
        errno = 0;
        node->op = EX_LITERAL;
        node->value = g_ascii_strtoull(text, &end, 0);
        if (errno || *end) {
            info->error = "invalid numeric literal";
            goto fail;
        }
    } else {
        size_t width = 0;
        size_t offset = match_deref_func_prefix(text, len, &width);
        ExprOp op = context_op(text);
        if (offset) {
            text[len - 1] = '\0';
            node->op = EX_LOAD;
            node->value = width;
            node->left = parse_expr(text + offset, false, depth + 1, info);
            if (!node->left) goto fail;
        } else if (op != EX_LITERAL) {
            node->op = op;
        } else if (!is_known_x86_reg_name(text)) {
            info->error = "unknown register or invalid token";
            goto fail;
        } else if (!g_ascii_strcasecmp(text, "rip") || !g_ascii_strcasecmp(text, "eip") ||
                   !g_ascii_strcasecmp(text, "ip")) {
            node->op = EX_IP;
            node->value = len == 2 ? UINT16_MAX : g_ascii_tolower(text[0]) == 'e' ? UINT32_MAX : UINT64_MAX;
        } else {
            node->op = EX_REG;
            node->reg = g_ascii_strdown(text, -1);
        }
    }
    return node;

fail:
    free_expr(node);
    return NULL;
}

static bool compile_expr(int anchor_id, const char *key, const char *text, Expr **result)
{
    if (!text) return true;
    ParseInfo info = { 0 };
    g_autofree char *copy = g_strdup(text);
    *result = parse_expr(copy, strcmp(key, "cond") == 0, 0, &info);
    if (!*result) {
        fprintf(stderr, "[anchor] Anchor #%d invalid %s='%s': %s\n", anchor_id, key, text, info.error);
        return false;
    }
    if (info.negative_cmp) {
        fprintf(stderr, "[anchor] warn: anchor #%d cond='%s': compare is unsigned u64\n", anchor_id, text);
    }
    if (info.mixed_ops) {
        fprintf(stderr, "[anchor] warn: anchor #%d %s='%s': +/- bind tighter than &|^, add parens\n",
                anchor_id, key, text);
    }
    return true;
}

static bool read_guest_value(uint64_t addr, size_t width, uint64_t *result)
{
    GByteArray *buf = get_scratch_buffer();
    if (addr > UINT64_MAX - (width - 1) || !qemu_plugin_read_memory_vaddr(addr, buf, width) ||
        buf->len < width) return false;
    uint64_t value = 0;
    memcpy(&value, buf->data, width);
    *result = GUINT64_FROM_LE(value);
    return true;
}

static bool eval_expr(const Expr *expr, const GuestContext *ctx, uint64_t *result)
{
    if (expr->op == EX_LITERAL) { *result = expr->value; return true; }
    if (expr->op == EX_IP) { *result = ctx->rip & expr->value; return true; }
    switch (expr->op) {
    case EX_MODULE_BASE: *result = ctx->base; return ctx->module != NULL;
    case EX_MODULE_SIZE: *result = ctx->module_size; return ctx->module != NULL;
    case EX_RVA: *result = ctx->rva; return ctx->module != NULL;
    case EX_PROCESS_BASE: *result = ctx->image_base; return ctx->image_base != 0;
    case EX_PID: *result = ctx->pid; return ctx->pid != 0;
    case EX_TID: *result = ctx->tid; return ctx->tid != 0;
    default: break;
    }
    if (expr->op == EX_REG) return read_reg_u64(expr->reg, result);

    uint64_t left = 0, right = 0;
    bool valid = eval_expr(expr->left, ctx, &left);
    if (expr->op == EX_ANY) {
        if (valid && left) { *result = 1; return true; }
        if (!eval_expr(expr->right, ctx, &right)) return false;
        *result = right != 0;
        return valid || right != 0;
    }
    if (!valid) return false;
    if (expr->op == EX_ALL && !left) { *result = 0; return true; }
    if (expr->right && !eval_expr(expr->right, ctx, &right)) return false;
    switch (expr->op) {
    case EX_LOAD: return read_guest_value(left, (size_t)expr->value, result);
    case EX_NEG: *result = 0ULL - left; break;
    case EX_INVERT: *result = ~left; break;
    case EX_NOT: *result = !left; break;
    case EX_ADD: *result = left + right; break;
    case EX_SUB: *result = left - right; break;
    case EX_AND: *result = left & right; break;
    case EX_XOR: *result = left ^ right; break;
    case EX_OR: *result = left | right; break;
    case EX_EQ: *result = left == right; break;
    case EX_NE: *result = left != right; break;
    case EX_LT: *result = left < right; break;
    case EX_LE: *result = left <= right; break;
    case EX_GT: *result = left > right; break;
    case EX_GE: *result = left >= right; break;
    case EX_ALL: *result = right != 0; break;
    default: return false;
    }
    return true;
}

static void free_peb_module_entry(gpointer data)
{
    PebModuleEntry *m = (PebModuleEntry *)data;
    if (!m) return;
    g_free(m->name);
    g_free(m);
}

static bool is_user_mode(void)
{
    if (!system_emulation) return true;
    uint64_t selector, control;
    return read_reg_u64("cs", &selector) && (selector & 3) == 3 &&
           read_reg_u64("cr0", &control) && (control & 1);
}

static bool is_valid_peb_ptr_bits(uint64_t addr, int bits)
{
    if (addr < 0x1000ULL) {
        return false;
    }
    if (bits == 32) {
        return addr < 0xFFFF0000ULL;
    }
    return (addr >> 47) == 0;
}

static bool read_guest_ptr_bits(uint64_t addr, int bits, uint64_t *result)
{
    return read_guest_value(addr, bits == 32 ? 4 : 8, result);
}

static bool read_guest_u32(uint64_t addr, uint32_t *result)
{
    uint64_t value;
    if (!read_guest_value(addr, 4, &value)) return false;
    *result = (uint32_t)value;
    return true;
}

static const PebModuleEntry *lookup_module_in_array(GPtrArray *mods, uint64_t va)
{
    if (!mods) return NULL;
    for (guint i = 0; i < mods->len; i++) {
        const PebModuleEntry *m = g_ptr_array_index(mods, i);
        if (va >= m->base && va < (m->base + m->size)) {
            return m;
        }
    }
    return NULL;
}

/* Read the changing parts of the TEB on every hit. A cached list of DLLs
 * belongs to a process, whereas ClientId.UniqueThread belongs to one TEB. */
static bool read_peb_root(const char *segment, int bits, PebRoot *root, GuestContext *ctx)
{
    uint64_t teb, peb, ldr, first;
    bool native = bits == peb_cfg.guest_bits;
    uint64_t peb_off = native ? peb_cfg.teb_peb_off : 0x30;
    uint64_t ldr_off = native ? peb_cfg.peb_ldr_off : 0x0c;
    uint64_t list_off = native ? peb_cfg.ldr_list_off : 0x0c;
    uint64_t id_off = native ? peb_cfg.teb_client_id_off : 0x20;
    uint64_t image_off = native ? peb_cfg.peb_image_off : 0x08;
    uint64_t width = bits == 32 ? 4 : 8;
    if (!read_reg_u64(segment, &teb) || !is_valid_peb_ptr_bits(teb, bits) ||
        !read_guest_ptr_bits(teb + peb_off, bits, &peb) || !is_valid_peb_ptr_bits(peb, bits) ||
        !read_guest_ptr_bits(peb + ldr_off, bits, &ldr) || !is_valid_peb_ptr_bits(ldr, bits) ||
        !read_guest_ptr_bits(ldr + list_off, bits, &first) || !is_valid_peb_ptr_bits(first, bits))
        return false;

    *root = (PebRoot){ .bits = bits, .peb = peb, .head = ldr + list_off, .first = first };
    read_guest_ptr_bits(root->head + width, bits, &root->last);
    read_guest_ptr_bits(peb + image_off, bits, &root->image_base);
    if (!is_valid_peb_ptr_bits(root->image_base, bits)) root->image_base = 0;
    uint64_t pid = 0, tid = 0;
    if (!ctx->pid && read_guest_ptr_bits(teb + id_off, bits, &pid) && pid && pid <= UINT32_MAX)
        ctx->pid = pid;
    if (!ctx->tid && read_guest_ptr_bits(teb + id_off + width, bits, &tid) && tid && tid <= UINT32_MAX)
        ctx->tid = tid;
    return true;
}

static void walk_loader_list(const PebRoot *root, GPtrArray *mods)
{
    int bits = root->bits;
    bool native = bits == peb_cfg.guest_bits;
    uint64_t ldr_base_off = native ? peb_cfg.ldr_base_off : 0x18;
    uint64_t ldr_size_off = native ? peb_cfg.ldr_size_off : 0x20;
    uint64_t ldr_name_off = native ? peb_cfg.ldr_name_off : 0x2c;
    uint64_t list_head = root->head;
    uint64_t flink = root->first;

    for (int i = 0; i < MAX_PEB_MODULES && flink != list_head; i++) {
        if (!is_valid_peb_ptr_bits(flink, bits)) {
            break;
        }
        uint64_t entry = flink;
        uint64_t dll_base = 0;
        uint32_t size_of_image = 0;

        if (!read_guest_ptr_bits(entry + ldr_base_off, bits, &dll_base) ||
            !read_guest_u32(entry + ldr_size_off, &size_of_image)) {
            break;
        }

        if (is_valid_peb_ptr_bits(dll_base, bits) &&
            size_of_image > 0 &&
            !lookup_module_in_array(mods, dll_base)) {

            uint32_t lengths;
            uint64_t name_buf_ptr = 0;
            size_t buf_ptr_off = (bits == 32) ? 4 : 8;

            if (!read_guest_u32(entry + ldr_name_off, &lengths)) lengths = 0;
            uint16_t name_len = (uint16_t)lengths, max_len = (uint16_t)(lengths >> 16);
            if (name_len > 0 && (name_len % 2) == 0 &&
                max_len >= name_len && name_len <= 512 &&
                read_guest_ptr_bits(entry + ldr_name_off + buf_ptr_off, bits, &name_buf_ptr) &&
                is_valid_peb_ptr_bits(name_buf_ptr, bits)) {

                GByteArray *u16_buf = get_scratch_buffer();
                if (qemu_plugin_read_memory_vaddr(name_buf_ptr, u16_buf, name_len) && u16_buf->len >= name_len) {
                    char *utf8 = g_convert((const char *)u16_buf->data, name_len, "UTF-8",
                                           "UTF-16LE", NULL, NULL, NULL);
                    if (utf8 && utf8[0] != '\0') {
                        PebModuleEntry *m = g_new0(PebModuleEntry, 1);
                        m->base = dll_base;
                        m->size = size_of_image;
                        m->name = utf8;
                        g_ptr_array_add(mods, m);
                    } else {
                        g_free(utf8);
                    }
                }
            }
        }

        uint64_t next_flink = 0;
        if (!read_guest_ptr_bits(flink, bits, &next_flink) || next_flink == flink) {
            break;
        }
        flink = next_flink;
    }
}

static bool same_peb_key(const PebKey *a, const PebKey *b)
{
    if (a->cr3 != b->cr3 || a->count != b->count) return false;
    for (unsigned i = 0; i < a->count; i++) {
        const PebRoot *x = &a->roots[i], *y = &b->roots[i];
        if (x->bits != y->bits || x->peb != y->peb || x->head != y->head ||
            x->first != y->first || x->last != y->last || x->image_base != y->image_base)
            return false;
    }
    return true;
}

static GPtrArray *cached_modules(const PebKey *key, uint64_t rip, gint64 now)
{
    GPtrArray *mods = NULL;
    g_mutex_lock(&peb_cache_mutex);
    for (size_t i = 0; i < G_N_ELEMENTS(peb_cache); i++) {
        PebCacheEntry *e = &peb_cache[i];
        if (!e->modules || !same_peb_key(&e->key, key)) continue;
        gint64 age = now - e->timestamp;
        /* Loader head changes invalidate immediately. A lookup miss also
         * prompts an early refresh, rate limited for anonymous code. */
        if (age < peb_cfg.ttl_us && (age < 10000 || lookup_module_in_array(e->modules, rip))) {
            mods = g_ptr_array_ref(e->modules);
            e->used = now;
        }
        break;
    }
    g_mutex_unlock(&peb_cache_mutex);
    return mods;
}

static void cache_modules(const PebKey *key, gint64 now, GPtrArray *mods)
{
    g_mutex_lock(&peb_cache_mutex);
    PebCacheEntry *slot = &peb_cache[0];
    for (size_t i = 0; i < G_N_ELEMENTS(peb_cache); i++) {
        PebCacheEntry *e = &peb_cache[i];
        if (e->modules && e->key.cr3 == key->cr3) {
            slot = e;
            break;
        }
        if (!e->modules || e->used < slot->used) slot = e;
    }
    if (!slot->modules || slot->timestamp <= now) {
        g_clear_pointer(&slot->modules, g_ptr_array_unref);
        *slot = (PebCacheEntry){ .key = *key, .timestamp = now, .used = now };
        if (mods->len) slot->modules = g_ptr_array_ref(mods);
    }
    g_mutex_unlock(&peb_cache_mutex);
}

static void resolve_guest_context(GuestContext *ctx)
{
    read_reg_u64("cr3", &ctx->cr3);
    if (!peb_cfg.enabled) return;
    PebKey key = { .cr3 = ctx->cr3 & 0x7FFFFFFFFFFFF000ULL };
    if (peb_cfg.guest_bits == 64) {
        bool have_gs = read_peb_root("gs_base", 64, &key.roots[0], ctx);
        if (!have_gs || key.roots[0].first == key.roots[0].head) {
            PebRoot alternate;
            GuestContext ids = { 0 };
            if (read_peb_root("k_gs_base", 64, &alternate, &ids) &&
                (!have_gs || alternate.first != alternate.head)) {
                key.roots[0] = alternate;
                ctx->pid = ids.pid;
                ctx->tid = ids.tid;
                have_gs = true;
            }
        }
        if (have_gs) key.count++;
    }
    if (read_peb_root("fs_base", 32, &key.roots[key.count], ctx)) key.count++;
    if (!key.count) return;

    bool cacheable = key.cr3 && peb_cfg.ttl_us > 0;
    gint64 now = g_get_monotonic_time();
    g_autoptr(GPtrArray) mods = cacheable ? cached_modules(&key, ctx->rip, now) : NULL;
    if (!mods) {
        STAT_ADD(peb_walk_total, 1);
        mods = g_ptr_array_new_with_free_func(free_peb_module_entry);
        for (unsigned i = 0; i < key.count; i++) walk_loader_list(&key.roots[i], mods);
        if (cacheable) cache_modules(&key, now, mods);
    }
    ctx->walks = STAT_LOAD(peb_walk_total);
    const PebModuleEntry *hit = lookup_module_in_array(mods, ctx->rip);
    if (hit) {
        ctx->module = g_strdup(hit->name);
        ctx->base = hit->base;
        ctx->module_size = hit->size;
        ctx->rva = ctx->rip - hit->base;
    }
    for (unsigned i = 0; i < key.count; i++) {
        uint64_t image = key.roots[i].image_base;
        if (!image) continue;
        if (!ctx->image_base) ctx->image_base = image;
        const PebModuleEntry *main_image = lookup_module_in_array(mods, image);
        if (main_image && main_image->base == image) {
            ctx->image_base = image;
            ctx->process = g_strdup(main_image->name);
            break;
        }
    }
}

static void clear_guest_context(GuestContext *ctx)
{
    g_free(ctx->module);
    g_free(ctx->process);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC(GuestContext, clear_guest_context)

static bool inspect_pe_header(
    uint64_t base_va,
    uint32_t size_of_image[1],
    uint16_t magic[1],
    uint16_t machine[1],
    uint16_t num_sections[1],
    uint16_t subsystem[1])
{
    GByteArray *dos = get_scratch_buffer();
    if (base_va > UINT64_MAX - 0x3f || !qemu_plugin_read_memory_vaddr(base_va, dos, 0x40) || dos->len < 0x40) {
        return false;
    }
    if (dos->data[0] != 'M' || dos->data[1] != 'Z') {
        return false;
    }
    uint32_t e_lfanew = 0;
    memcpy(&e_lfanew, dos->data + 0x3c, sizeof(uint32_t));
    e_lfanew = GUINT32_FROM_LE(e_lfanew);
    if (e_lfanew < 0x40 || e_lfanew > 0x100000 || base_va > UINT64_MAX - e_lfanew - 0x5f) {
        return false;
    }

    GByteArray *nth = get_scratch_buffer();
    if (!qemu_plugin_read_memory_vaddr(base_va + e_lfanew, nth, 0x60) || nth->len < 0x60) {
        return false;
    }
    if (memcmp(nth->data, "PE\0\0", 4) != 0) {
        return false;
    }

    uint16_t opt_magic = 0;
    memcpy(&opt_magic, nth->data + 0x18, sizeof(uint16_t));
    opt_magic = GUINT16_FROM_LE(opt_magic);
    if (opt_magic != 0x010b && opt_magic != 0x020b) {
        return false;
    }

    magic[0] = opt_magic;
    memcpy(machine, nth->data + 4, sizeof(uint16_t));
    memcpy(num_sections, nth->data + 6, sizeof(uint16_t));
    memcpy(size_of_image, nth->data + 0x50, sizeof(uint32_t));
    memcpy(subsystem, nth->data + 0x5c, sizeof(uint16_t));
    *machine = GUINT16_FROM_LE(*machine);
    *num_sections = GUINT16_FROM_LE(*num_sections);
    *size_of_image = GUINT32_FROM_LE(*size_of_image);
    *subsystem = GUINT16_FROM_LE(*subsystem);
    return (size_of_image[0] > 0 && size_of_image[0] <= (uint32_t)MAX_PE_IMAGE_SIZE);
}

static double calc_buffer_entropy(const uint8_t data[], size_t len)
{
    if (len == 0) return 0.0;
    uint64_t hist[256] = { 0 };
    for (size_t i = 0; i < len; i++) {
        hist[data[i]]++;
    }
    double ent = 0.0;
    double inv_total = 1.0 / (double)len;
    for (int i = 0; i < 256; i++) {
        if (hist[i] > 0) {
            double p = (double)hist[i] * inv_total;
            ent -= p * log2(p);
        }
    }
    return ent;
}

static void record_zero_hole(Capture *res, size_t off, size_t len)
{
    if (res->holes_count < MAX_RECORDED_HOLES) {
        res->holes[res->holes_count] = (ByteRange){ off, len };
    }
    res->holes_count++;
    res->holes_bytes += len;
}

/* Probe large runs first. On failure subdivide only the failed run, down to
 * guest page boundaries. A completely inaccessible range never becomes a
 * successful dump of zeros. */
static bool capture_guest_memory(uint64_t va, size_t total, HolePolicy policy, Capture *res)
{
    if (!total || va > UINT64_MAX - (total - 1)) return false;
    g_autoptr(GByteArray) buf = g_byte_array_new();
    size_t offset = 0, chunk_end = 0, sub_end = 0;
    while (offset < total) {
        size_t page_left = PAGE_SIZE_FALLBACK - ((va + offset) & (PAGE_SIZE_FALLBACK - 1));
        size_t request;
        if (offset >= chunk_end) {
            chunk_end = MIN(total, offset + CHUNK_SIZE);
            request = chunk_end - offset;
        } else if (offset >= sub_end) {
            sub_end = MIN(chunk_end, offset + SUBCHUNK_SIZE);
            request = sub_end - offset;
        } else {
            request = MIN(sub_end - offset, page_left);
        }
        g_byte_array_set_size(buf, 0);
        if (!qemu_plugin_read_memory_vaddr(va + offset, buf, request) || buf->len < request) {
            if (request > page_left) {
                if (request <= SUBCHUNK_SIZE) sub_end = offset + request;
                continue;
            }
            offset += request;
            if (policy == HOLES_LEGACY && (!res->len || offset - res->len >= (16U << 20))) break;
            continue;
        }
        if (!res->data && !offset && request == total) {
            res->data = g_byte_array_free(g_steal_pointer(&buf), FALSE);
            res->len = res->read_len = total;
            return true;
        }
        if (!res->data) {
            res->data = g_try_malloc0(total);
            if (!res->data) return false;
        }
        if (offset > res->len) record_zero_hole(res, res->len, offset - res->len);
        memcpy(res->data + offset, buf->data, request);
        res->read_len += request;
        offset += request;
        res->len = offset;
    }
    if (!res->read_len) return false;
    if (res->len < total) {
        if (policy == HOLES_ZERO) {
            record_zero_hole(res, res->len, total - res->len);
            res->len = total;
        } else {
            /* A trimmed buffer must not hide a large allocation from the queue. */
            uint8_t *smaller = g_try_realloc(res->data, res->len);
            if (smaller) res->data = smaller;
        }
    }
    return true;
}

static void append_ranges(GString *json, const char *name, const ByteRange *ranges, size_t count)
{
    g_string_append_printf(json, ",\"%s\":[", name);
    for (size_t i = 0; i < count; i++) {
        g_string_append_printf(json, "%s{\"off\":%zu,\"len\":%zu}",
                               i ? "," : "", ranges[i].off, ranges[i].len);
    }
    g_string_append_c(json, ']');
}

static void append_decimal(GString *json, const char *name, double value)
{
    char buf[G_ASCII_DTOSTR_BUF_SIZE];
    g_ascii_formatd(buf, sizeof(buf), "%.4f", value);
    g_string_append_printf(json, ",\"%s\":%s", name, buf);
}

static void clear_snapshot(Snapshot *prev)
{
    history_bytes -= prev->len;
    g_free(prev->data);
    g_free(prev->path);
    g_free(prev->sha256);
    *prev = (Snapshot){ 0 };
}

/* Keep at most one exact baseline per anchor. Eviction or a different
 * address space starts a new full snapshot, never an orphaned delta. */
static void remember_snapshot(WriteJob *job, const char *path, uint64_t hit,
                              uint64_t hash, const char *sha256, double entropy)
{
    AnchorConfig *ac = job->ac;
    Capture *c = &job->capture;
    if (ac->diff == DIFF_OFF && !(dedup_enabled && (opt_sha256 || opt_entropy))) return;
    clear_snapshot(&ac->prev);
    if (c->len > history_limit) return;
    while (history_bytes > history_limit - c->len) {
        Snapshot *oldest = NULL;
        for (int i = 0; i < num_anchors; i++) {
            Snapshot *p = &anchors[i].prev;
            if (p->data && (!oldest || p->used < oldest->used)) oldest = p;
        }
        if (!oldest) return;
        clear_snapshot(oldest);
    }
    ac->prev = (Snapshot){
        .va = job->va, .cr3 = job->cr3, .hit = hit, .xxh64 = hash,
        .len = c->len, .data = g_steal_pointer(&c->data),
        .path = g_strdup(path), .sha256 = g_strdup(sha256), .entropy = entropy,
        .used = g_get_monotonic_time()
    };
    history_bytes += c->len;
}

/* Page ranges are complete because they are the index for a .delta file.
 * Byte-level differences are a bounded diagnostic preview. */
static size_t changed_ranges(const Snapshot *prev, const Capture *c, bool same,
                             GArray *pages, GString *json)
{
    size_t changed = 0, modified = 0, runs = 0, end = 0;
    ByteRange bytes[MAX_MODIFIED_RANGES];
    for (size_t off = 0; !same && off < c->len; off += PAGE_SIZE_FALLBACK) {
        size_t len = MIN((size_t)PAGE_SIZE_FALLBACK, c->len - off);
        if (!memcmp(prev->data + off, c->data + off, len)) continue;
        changed += len;
        for (size_t i = off; i < off + len; i++) {
            if (prev->data[i] == c->data[i]) continue;
            if (!runs || i != end) {
                if (runs < MAX_MODIFIED_RANGES) bytes[runs] = (ByteRange){ i, 0 };
                runs++;
            }
            if (runs <= MAX_MODIFIED_RANGES) bytes[runs - 1].len++;
            modified++;
            end = i + 1;
        }
        if (pages->len) {
            ByteRange *last = &g_array_index(pages, ByteRange, pages->len - 1);
            if (last->off + last->len == off) {
                last->len += len;
                continue;
            }
        }
        ByteRange r = { off, len };
        g_array_append_val(pages, r);
    }
    g_string_append_printf(json, ",\"modified_bytes\":%zu,\"modified_ranges_count\":%zu",
                           modified, runs);
    append_ranges(json, "modified_ranges", runs ? bytes : NULL, MIN(runs, MAX_MODIFIED_RANGES));
    if (runs > MAX_MODIFIED_RANGES) g_string_append(json, ",\"modified_ranges_truncated\":true");
    return changed;
}

static void process_dump(WriteJob *job, bool force_sync)
{
    AnchorConfig *ac = job->ac;
    Capture *c = &job->capture;
    GString *json = job->json;
    Snapshot *prev = &ac->prev;
    bool comparable = prev->data && prev->va == job->va &&
                      prev->cr3 == job->cr3 && prev->len == c->len;
    bool same = comparable && memcmp(prev->data, c->data, c->len) == 0;
    uint64_t hash = same ? prev->xxh64 : calc_xxh64(c->data, c->len, 0);
    g_autofree char *sha256 = NULL;
    if (opt_sha256) {
        sha256 = same ? g_strdup(prev->sha256) :
                        g_compute_checksum_for_data(G_CHECKSUM_SHA256, c->data, c->len);
    }
    double entropy = 0;
    if (opt_entropy) entropy = same ? prev->entropy : calc_buffer_entropy(c->data, c->len);

    g_string_append_printf(json, ",\"captured_len\":%zu,\"read_len\":%zu,\"xxh64\":\"0x%016llx\"",
                           c->len, c->read_len, (unsigned long long)hash);
    if (sha256) json_string(json, "sha256", sha256);
    if (opt_entropy) append_decimal(json, "entropy", entropy);
    if (job->pe) {
        g_string_append_printf(json,
            ",\"pe\":{\"magic\":\"0x%x\",\"machine\":\"0x%x\",\"sections\":%u,"
            "\"subsystem\":%u,\"size_of_image\":%zu",
            job->magic, job->machine, job->sections, job->subsystem, job->req_len);
        if (opt_entropy) append_decimal(json, "entropy", entropy); /* legacy path */
        g_string_append_c(json, '}');
    }
    if (c->holes_count) {
        g_string_append_printf(json, ",\"zero_holes_count\":%zu,\"zero_holes_bytes\":%zu",
                               c->holes_count, c->holes_bytes);
        if (c->holes_count > MAX_RECORDED_HOLES)
            g_string_append(json, ",\"zero_holes_truncated\":true");
        append_ranges(json, "zero_holes", c->holes, MIN(c->holes_count, MAX_RECORDED_HOLES));
    }

    g_autoptr(GArray) spans = g_array_new(FALSE, FALSE, sizeof(ByteRange));
    size_t payload = c->len;
    bool delta = ac->diff == DIFF_PAGES && comparable;
    if (ac->diff != DIFF_OFF) {
        if (comparable) {
            size_t changed = changed_ranges(prev, c, same, spans, json);
            g_string_append_printf(json, ",\"base_hit\":%llu,\"changed_bytes\":%zu,"
                                   "\"changed_pages\":%zu,\"page_size\":%d",
                                   (unsigned long long)prev->hit, changed,
                                   (changed + PAGE_SIZE_FALLBACK - 1) / PAGE_SIZE_FALLBACK,
                                   PAGE_SIZE_FALLBACK);
            json_string(json, "base_path", prev->path);
            append_ranges(json, "changed_ranges", (ByteRange *)spans->data, spans->len);
            if (opt_entropy) append_decimal(json, "entropy_delta", entropy - prev->entropy);
            if (delta) payload = changed;
        } else {
            g_string_append(json, ",\"baseline\":true");
        }
    }
    if (!delta) {
        g_array_set_size(spans, 0);
        ByteRange full = { 0, c->len };
        g_array_append_val(spans, full);
    }

    g_autofree char *key = NULL;
    StoredDump *found = NULL;
    if (ac->seen) {
        key = g_strdup_printf("%zu:%016llx:%s", c->len, (unsigned long long)hash,
                              sha256 ? sha256 : "");
        found = g_hash_table_lookup(ac->seen, key);
    }
    if (found) {
        STAT_ADD(ac->stats.duplicates, 1);
        g_string_append_printf(json, ",\"dumped_len\":0,\"stored_len\":0,\"stored\":false,"
                               "\"dedup_skipped\":true,\"dedup_hit\":%llu",
                               (unsigned long long)found->hit);
        json_string(json, "dedup_of", found->basename);
        remember_snapshot(job, found->basename, found->hit, hash, sha256, entropy);
        return;
    }

    if (ac->diff != DIFF_OFF) json_string(json, "snapshot_kind", delta ? "delta" : "full");
    if (ac->compress) json_string(json, "compression", "zstd");
    if (delta || ac->compress) {
        char *path = g_strconcat(job->filepath, delta ? ".delta" : "",
                                 ac->compress ? ".zst" : "", NULL);
        g_free(job->filepath);
        job->filepath = path;
    }
    size_t written = 0;
    int error = 0;
    unsigned attempts = 0;
    do {
        if (attempts) {
            STAT_ADD(ac->stats.write_retries, 1);
            if (retry_ms) g_usleep((gulong)retry_ms * 1000);
        }
        attempts++;
        if (write_snapshot(job, spans, force_sync, &written)) { error = 0; break; }
        error = errno;
    } while (attempts <= write_retries && error != EEXIST);

    if (attempts > 1 || error) g_string_append_printf(json, ",\"write_attempts\":%u", attempts);
    if (error) {
        STAT_ADD(ac->stats.write_errors, 1);
        g_string_append_printf(json, ",\"dumped_len\":0,\"stored_len\":0,\"stored\":false,"
                               "\"dump_error\":\"write_file_failed\",\"write_errno\":%d", error);
        json_string(json, "write_error", g_strerror(error));
        return;
    }
    STAT_ADD(ac->stats.stored, 1);
    STAT_ADD(ac->stats.bytes_stored, written);
    g_string_append_printf(json, ",\"dumped_len\":%zu,\"stored_len\":%zu,\"stored\":true",
                           payload, written);
    json_string(json, "dump_path", job->filepath);
    g_autofree char *basename = g_path_get_basename(job->filepath);
    if (ac->seen) {
        StoredDump *entry = g_new0(StoredDump, 1);
        entry->basename = g_strdup(basename);
        entry->hit = job->hit;
        g_hash_table_insert(ac->seen, g_steal_pointer(&key), entry);
    }
    remember_snapshot(job, basename, job->hit, hash, sha256, entropy);
}

static void finish_dump(WriteJob *job, bool force_sync)
{
    gint64 started = g_get_monotonic_time();
    process_dump(job, force_sync);
    g_string_append_c(job->json, '}');
    log_json_line(job->json->str);
    STAT_ADD(job->ac->stats.processing_us, g_get_monotonic_time() - started);
    if (job->notify) notify_external_orchestrator(job->json->str);
    g_string_free(job->json, TRUE);
    g_free(job->capture.data);
    g_free(job->filepath);
    g_free(job);
}

static bool matches_name(const char *filter, const char *name)
{
    if (!filter) return true;
    if (!name) return false;
    g_autofree char *folded = g_utf8_casefold(name, -1);
    return !strcmp(filter, folded);
}

static bool select_hit(AnchorConfig *ac, unsigned int vcpu, GuestContext *ctx, uint64_t *hit)
{
    AnchorStats *stats = &ac->stats;
    STAT_ADD(stats->candidates, 1);
    if ((ac->after_sec > 0 && (double)(g_get_monotonic_time() - start_us) < ac->after_sec * 1e6) ||
        (ac->user_only && !is_user_mode())) {
        STAT_ADD(stats->filtered, 1);
        return false;
    }
    if (ac->needs_context) {
        resolve_guest_context(ctx);
        if (!matches_name(ac->module, ctx->module) || !matches_name(ac->process, ctx->process) ||
            (ac->use_rva && ctx->rva != ac->target_rva) ||
            (ac->pid && ctx->pid != ac->pid) || (ac->tid && ctx->tid != ac->tid)) {
            STAT_ADD(stats->filtered, 1);
            return false;
        }
    }
    if (ac->condition) {
        uint64_t matched;
        if (!eval_expr(ac->condition, ctx, &matched)) {
            STAT_ADD(stats->cond_eval_errors, 1);
            return false;
        }
        if (!matched) {
            STAT_ADD(stats->cond_rejected, 1);
            return false;
        }
    }
    STAT_ADD(stats->eligible, 1);
    if (ac->every_n > 1) {
        uint64_t attempt;
        if (ac->vcpu_attempt) {
            VcpuAttempts *cpu = qemu_plugin_scoreboard_find(ac->vcpu_attempt, vcpu);
            if (cpu->generation != ac->generation) *cpu = (VcpuAttempts){ ac->generation, 0 };
            attempt = cpu->count++;
        } else {
            attempt = __atomic_fetch_add(&ac->match_attempt, 1, __ATOMIC_RELAXED);
        }
        if (attempt % ac->every_n) {
            STAT_ADD(stats->sampled_out, 1);
            return false;
        }
    }
    if (ac->max_count) {
        uint64_t previous = STAT_LOAD(stats->hits);
        do {
            if (previous >= ac->max_count) return false;
            *hit = previous + 1;
        } while (!__atomic_compare_exchange_n(&stats->hits, &previous, *hit, true,
                                               __ATOMIC_RELAXED, __ATOMIC_RELAXED));
        if (*hit == ac->max_count) {
            uint32_t bit = UINT32_C(1) << ac->id;
            __atomic_fetch_and(&active_anchors, ~bit, __ATOMIC_RELAXED);
        }
    } else {
        *hit = __atomic_add_fetch(&stats->hits, 1, __ATOMIC_RELAXED);
    }
    return true;
}

static void append_registers(GString *json, const AnchorConfig *ac, uint64_t rip)
{
    if (!ac->dump_regs || !g_atomic_int_get(&regs_initialized)) return;
    g_string_append_printf(json, ",\"regs\":{\"rip\":\"0x%llx\"", (unsigned long long)rip);
    if (ac->selected_regs) {
        for (size_t i = 0; ac->selected_regs[i]; i++) {
            const char *name = ac->selected_regs[i];
            uint64_t val;
            if (!strcmp(name, "rip")) continue;
            if (!strcmp(name, "ip")) val = rip & UINT16_MAX;
            else if (!strcmp(name, "eip")) val = rip & UINT32_MAX;
            else if (!read_reg_u64(name, &val)) {
                g_string_append_printf(json, ",\"%s\":null", name);
                continue;
            }
            g_string_append_printf(json, ",\"%s\":\"0x%llx\"", name, (unsigned long long)val);
        }
    } else {
        for (guint i = 0; i < dump_reg_list->len; i++) {
            RegEntry *re = g_ptr_array_index(dump_reg_list, i);
            uint64_t val;
            if (!read_reg_entry_u64(re, &val)) continue;
            g_string_append(json, ",\"");
            append_json_escaped(json, re->name);
            g_string_append_printf(json, "\":\"0x%llx\"", (unsigned long long)val);
        }
    }
    g_string_append_c(json, '}');
}

static void append_stack(GString *json, uint64_t rsp, size_t len)
{
    static const char hex[] = "0123456789abcdef";
    g_string_append_printf(json, ",\"stack\":{\"va\":\"0x%llx\",\"req_len\":%zu,\"hex\":\"",
                           (unsigned long long)rsp, len);
    size_t done = 0;
    while (done < len && rsp <= UINT64_MAX - done) {
        uint64_t va = rsp + done;
        size_t left = PAGE_SIZE_FALLBACK - (va & (PAGE_SIZE_FALLBACK - 1));
        size_t n = MIN(left, len - done);
        GByteArray *buf = get_scratch_buffer();
        if (!qemu_plugin_read_memory_vaddr(va, buf, n) || buf->len < n) break;
        for (size_t i = 0; i < n; i++) {
            g_string_append_c(json, hex[buf->data[i] >> 4]);
            g_string_append_c(json, hex[buf->data[i] & 15]);
        }
        done += n;
    }
    g_string_append_printf(json, "\",\"read_len\":%zu}", done);
}

static void append_context(GString *json, const AnchorConfig *ac, const GuestContext *ctx)
{
    if (ctx->module) {
        json_string(json, "module", ctx->module);
        g_string_append_printf(json, ",\"module_base\":\"0x%llx\",\"rva\":\"0x%llx\","
                               "\"module_size\":%u,\"module_source\":\"peb_walk\",\"peb_walks\":%llu",
                               (unsigned long long)ctx->base, (unsigned long long)ctx->rva,
                               ctx->module_size, (unsigned long long)ctx->walks);
    }
    if (ctx->process) json_string(json, "process", ctx->process);
    if (ctx->image_base) g_string_append_printf(json, ",\"process_base\":\"0x%llx\"",
                                                (unsigned long long)ctx->image_base);
    if (ctx->pid) g_string_append_printf(json, ",\"pid\":%llu", (unsigned long long)ctx->pid);
    if (ctx->tid) g_string_append_printf(json, ",\"tid\":%llu", (unsigned long long)ctx->tid);
    if (ac->values) {
        g_string_append(json, ",\"values\":{");
        for (guint i = 0; i < ac->values->len; i++) {
            NamedValue *v = g_ptr_array_index(ac->values, i);
            uint64_t value;
            g_string_append_printf(json, "%s\"%s\":", i ? "," : "", v->name);
            if (eval_expr(v->expr, ctx, &value))
                g_string_append_printf(json, "\"0x%llx\"", (unsigned long long)value);
            else g_string_append(json, "null");
        }
        g_string_append_c(json, '}');
    }
}

static WriteJob *prepare_dump(AnchorConfig *ac, const GuestContext *ctx, GString *json,
                              unsigned int vcpu, uint64_t hit, gint64 ts)
{
    WriteJob job = { .ac = ac, .cr3 = ctx->cr3, .hit = hit, .pe = ac->mode == MODE_PE,
                     .notify = ac->pause_on_hit, .json = json };
    const char *error = NULL;
    uint64_t len = 0;
    if (!eval_expr(ac->dumpva, ctx, &job.va)) {
        error = "failed_eval_dumpva";
    } else {
        g_string_append_printf(json, ",\"dump_va\":\"0x%llx\"", (unsigned long long)job.va);
        if (job.pe) {
            uint32_t size;
            if (inspect_pe_header(job.va, &size, &job.magic, &job.machine,
                                  &job.sections, &job.subsystem)) len = size;
            else error = "invalid_pe_header";
        } else if (!eval_expr(ac->dumplen, ctx, &len)) {
            error = "failed_eval_dumplen";
        } else if (!len || len > MAX_PE_IMAGE_SIZE) {
            error = "invalid_dumplen";
        }
    }
    if (!error) {
        g_string_append_printf(json, ",\"req_len\":%llu", (unsigned long long)len);
        job.req_len = (size_t)len;
        if (!capture_guest_memory(job.va, job.req_len, ac->holes, &job.capture))
            error = "read_memory_failed";
    }
    if (error) {
        STAT_ADD(ac->stats.read_errors, 1);
        json_string(json, "dump_error", error);
        g_string_append(json, ",\"captured_len\":0,\"read_len\":0,\"dumped_len\":0,"
                              "\"stored_len\":0,\"stored\":false");
        return NULL;
    }
    STAT_ADD(ac->stats.bytes_read, job.capture.read_len);
    if (job.capture.read_len < len) STAT_ADD(ac->stats.partial_reads, 1);
    /* A linux-user child inherits both the hit counter and vCPU number.
     * Its first capture can have the same timestamp as the parent's. */
    char suffix[32] = "";
    if (fork_child) g_snprintf(suffix, sizeof(suffix), "-p%d", (int)host_pid);
    job.filepath = g_strdup_printf("%s/anchor%d-%04llu-vcpu%u-0x%llx-%lld%s.bin",
                                   dump_dir ? dump_dir : ".", ac->id, (unsigned long long)hit,
                                   vcpu, (unsigned long long)job.va, (long long)ts, suffix);
    WriteJob *result = g_new(WriteJob, 1);
    *result = job;
    return result;
}

static void unlink_control_socket(void);

static void execute_anchor(AnchorConfig *ac, const CallsiteData *cs, unsigned int vcpu)
{
    g_auto(GuestContext) ctx = { .rip = cs->insn_vaddr };
    uint64_t hit;
    if (!select_hit(ac, vcpu, &ctx, &hit)) return;
    gint64 ts = g_get_real_time();
    if (!ac->needs_context) resolve_guest_context(&ctx);
    uint64_t rsp = 0;
    if (!read_reg_u64("rsp", &rsp)) read_reg_u64("esp", &rsp);
    g_autoptr(GString) json = g_string_sized_new(ac->dump_regs ? 1024 : 384);
    g_string_append_printf(json,
        "{\"ts\":%lld,\"event\":\"anchor_hit\",\"schema_version\":2,\"anchor\":%u,"
        "\"hit\":%llu,\"vcpu\":%u,\"rip\":\"0x%llx\",\"tb_vaddr\":\"0x%llx\","
        "\"rsp\":\"0x%llx\",\"cr3\":\"0x%llx\"",
        (long long)ts, cs->anchor_id, (unsigned long long)hit, vcpu,
        (unsigned long long)ctx.rip, (unsigned long long)cs->tb_vaddr,
        (unsigned long long)rsp, (unsigned long long)ctx.cr3);
    if (ac->name) json_string(json, "name", ac->name);
    if (!system_emulation) g_string_append_printf(json, ",\"host_pid\":%d", (int)host_pid);
    if (control_path) g_string_append_printf(json, ",\"generation\":%llu",
                                             (unsigned long long)ac->generation);
    if (cs->disas) json_string(json, "disas", cs->disas);
    if (cs->symbol) json_string(json, "symbol", cs->symbol);
    append_context(json, ac, &ctx);
    if (ac->pause_on_hit) g_string_append(json, ",\"pause_requested\":true");
    append_registers(json, ac, ctx.rip);
    if (ac->stack_bytes) append_stack(json, rsp, ac->stack_bytes);

    WriteJob *job = ac->dumpva ? prepare_dump(ac, &ctx, json, vcpu, hit, ts) : NULL;
    bool sync = ac->pause_on_hit || ac->exit_on_hit;
    if (job) {
        job->json = g_steal_pointer(&json);
        submit_dump_write(job, sync || opt_fsync_every);
    } else {
        if (sync) flush_writer_queue();
        g_string_append_c(json, '}');
        log_json_line(json->str);
        if (ac->pause_on_hit) notify_external_orchestrator(json->str);
    }
    if (ac->exit_on_hit) {
        g_mutex_lock(&log_mutex);
        if (log_fd >= 0) fsync(log_fd);
        g_mutex_unlock(&log_mutex);
        unlink_control_socket();
        _exit(0);
    }
}

static void on_anchor_exec(unsigned int vcpu_index, void *udata)
{
    const CallsiteData *cs = udata;
    uint32_t bit = UINT32_C(1) << cs->anchor_id;
    if (!(STAT_LOAD(active_anchors) & bit)) return;
    AnchorConfig *ac = &anchors[cs->anchor_id];
    if (control_fd >= 0) g_rw_lock_reader_lock(&control_gate);
    if (ac->diff != DIFF_OFF) g_mutex_lock(&ac->diff_mutex);
    if (STAT_LOAD(active_anchors) & bit) {
        gint64 start = g_get_monotonic_time();
        execute_anchor(ac, cs, vcpu_index);
        STAT_ADD(ac->stats.exec_us, g_get_monotonic_time() - start);
    }
    if (ac->diff != DIFF_OFF) g_mutex_unlock(&ac->diff_mutex);
    if (control_fd >= 0) g_rw_lock_reader_unlock(&control_gate);
}

static void free_callsite_data(gpointer data)
{
    CallsiteData *cs = (CallsiteData *)data;
    if (!cs) return;
    g_free(cs->disas);
    g_free(cs->symbol);
    g_free(cs);
}

static bool match_masked(
    const uint8_t buf[],
    const uint8_t sig[],
    const uint8_t mask[],
    size_t len)
{
    for (size_t i = 1; i < len; i++) {
        if ((buf[i] & mask[i]) != sig[i]) {
            return false;
        }
    }
    return true;
}

static guint callsite_hash(gconstpointer key)
{
    const CallsiteData *site = key;
    return (guint)(site->insn_vaddr * 31 + site->tb_vaddr) ^ site->anchor_id;
}

static gboolean same_callsite(gconstpointer first, gconstpointer second)
{
    const CallsiteData *left = first, *right = second;
    return left->anchor_id == right->anchor_id && left->insn_vaddr == right->insn_vaddr &&
           left->tb_vaddr == right->tb_vaddr && left->size == right->size &&
           memcmp(left->bytes, right->bytes, left->size) == 0;
}

static void flush_callsites(void *userdata)
{
    (void)userdata;
    g_hash_table_remove_all(callsite_pool);
}

static void register_candidates(struct qemu_plugin_insn *insn, uint64_t addr, uint64_t tb_addr,
                                uint32_t active, const uint8_t *bytes, size_t available)
{
    uint32_t candidates = by_address[addr & 255];
    if (available) candidates |= by_first_byte[bytes[0]];
    candidates &= active;
    while (candidates) {
        unsigned index = (unsigned)__builtin_ctz(candidates);
        candidates &= candidates - 1;
        const AnchorConfig *anchor = &anchors[index];
        if (anchor->use_va) {
            if (anchor->target_va != addr) continue;
        } else if (anchor->use_rva) {
            /* Windows images are page aligned. Verify module, process and
             * the complete RVA in the execution callback, before sampling. */
            if ((addr & (PAGE_SIZE_FALLBACK - 1)) !=
                (anchor->target_rva & (PAGE_SIZE_FALLBACK - 1))) continue;
        } else if (available < anchor->sig_len ||
                   !match_masked(bytes, anchor->sig, anchor->mask, anchor->sig_len)) {
            continue;
        }

        CallsiteData key = { .anchor_id = index, .insn_vaddr = addr, .tb_vaddr = tb_addr };
        key.size = qemu_plugin_insn_data(insn, key.bytes, sizeof(key.bytes));
        g_mutex_lock(&callsite_mutex);
        CallsiteData *site = g_hash_table_lookup(callsite_pool, &key);
        if (!site) {
            site = g_new(CallsiteData, 1);
            *site = key;
            site->disas = qemu_plugin_insn_disas(insn);
            site->symbol = g_strdup(qemu_plugin_insn_symbol(insn));
            g_hash_table_insert(callsite_pool, site, site);
        }
        g_mutex_unlock(&callsite_mutex);
        qemu_plugin_register_vcpu_insn_exec_cb(insn, on_anchor_exec, QEMU_PLUGIN_CB_R_REGS, site);
    }
}

typedef struct {
    struct qemu_plugin_insn *insn;
    uint64_t addr;
    size_t offset;
} InsnInfo;

static void scan_signatures(struct qemu_plugin_tb *tb, size_t count, uint64_t tb_addr, uint32_t active)
{
    InsnInfo stack_info[STACK_TB_INSNS];
    uint8_t stack_bytes[STACK_TB_INSNS * 16];
    g_autofree InsnInfo *heap_info = count > STACK_TB_INSNS ? g_new(InsnInfo, count) : NULL;
    g_autofree uint8_t *heap_bytes = count > STACK_TB_INSNS ? g_malloc_n(count, 16) : NULL;
    InsnInfo *info = heap_info ? heap_info : stack_info;
    uint8_t *bytes = heap_bytes ? heap_bytes : stack_bytes;
    size_t first = 0, used = 0;
    for (size_t index = 0; index < count; index++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, index);
        uint64_t addr = qemu_plugin_insn_vaddr(insn);
        if (index > first && addr != info[first].addr + used) {
            for (size_t pos = first; pos < index; pos++) {
                register_candidates(info[pos].insn, info[pos].addr, tb_addr, active,
                                    bytes + info[pos].offset, used - info[pos].offset);
            }
            first = index;
            used = 0;
        }
        info[index] = (InsnInfo){ insn, addr, used };
        used += qemu_plugin_insn_data(insn, bytes + used, 16);
    }
    for (size_t pos = first; pos < count; pos++) {
        register_candidates(info[pos].insn, info[pos].addr, tb_addr, active,
                            bytes + info[pos].offset, used - info[pos].offset);
    }
}

static void vcpu_tb_trans_cb(struct qemu_plugin_tb *tb, void *userdata)
{
    (void)userdata;
    /* With live controls a disabled anchor may be rearmed while this TB
     * is already cached, so it must retain its execution callback. */
    uint32_t active = control_fd >= 0 ? configured_anchors : STAT_LOAD(active_anchors);
    if (!active) return;
    size_t count = qemu_plugin_tb_n_insns(tb);
    uint64_t tb_addr = qemu_plugin_tb_vaddr(tb);
    if (active & signature_anchors) {
        scan_signatures(tb, count, tb_addr, active);
        return;
    }
    for (size_t index = 0; index < count; index++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, index);
        uint64_t addr = qemu_plugin_insn_vaddr(insn);
        if (by_address[addr & 255] & active) {
            register_candidates(insn, addr, tb_addr, active, NULL, 0);
        }
    }
}

static void index_anchor(AnchorConfig *anchor)
{
    uint32_t bit = UINT32_C(1) << anchor->id;
    configured_anchors |= bit;
    if (anchor->enabled) active_anchors |= bit;
    if (anchor->use_va || anchor->use_rva) {
        uint64_t address = anchor->use_rva ? anchor->target_rva : anchor->target_va;
        by_address[address & 255] |= bit;
    } else {
        signature_anchors |= bit;
        if (anchor->mask[0]) {
            by_first_byte[anchor->sig[0]] |= bit;
        } else {
            for (size_t byte = 0; byte < G_N_ELEMENTS(by_first_byte); byte++) {
                by_first_byte[byte] |= bit;
            }
        }
    }
    if (anchor->every_per_vcpu && anchor->every_n > 1) {
        anchor->vcpu_attempt = qemu_plugin_scoreboard_new(sizeof(VcpuAttempts));
    }
}

static void append_statistics(GString *json, uint32_t mask)
{
    bool running = g_atomic_int_get(&writer_running);
    if (running) g_mutex_lock(&writer_mutex);
    uint64_t queued = writer_bytes, peak = writer_peak_bytes;
    if (running) g_mutex_unlock(&writer_mutex);
    g_string_append_printf(json, ",\"peb_walks\":%llu,\"queue_bytes\":%llu,"
                           "\"queue_peak_bytes\":%llu,\"anchors\":[",
                           (unsigned long long)STAT_LOAD(peb_walk_total),
                           (unsigned long long)queued, (unsigned long long)peak);
    bool comma = false;
    for (int i = 0; i < num_anchors; i++) {
        uint32_t bit = UINT32_C(1) << i;
        if (!(mask & bit)) continue;
        const AnchorConfig *ac = &anchors[i];
        g_string_append_printf(json, "%s{\"id\":%d,\"enabled\":%s,\"active\":%s,\"generation\":%llu",
                               comma ? "," : "", i, ac->enabled ? "true" : "false",
                               STAT_LOAD(active_anchors) & bit ? "true" : "false",
                               (unsigned long long)ac->generation);
        if (ac->name) json_string(json, "name", ac->name);
#define EMIT_STAT(field) g_string_append_printf(json, ",\"" #field "\":%llu", \
                                                (unsigned long long)STAT_LOAD(ac->stats.field))
        EMIT_STAT(candidates);
        EMIT_STAT(filtered);
        EMIT_STAT(cond_rejected);
        EMIT_STAT(cond_eval_errors);
        EMIT_STAT(eligible);
        EMIT_STAT(sampled_out);
        EMIT_STAT(hits);
        EMIT_STAT(read_errors);
        EMIT_STAT(write_errors);
        EMIT_STAT(write_retries);
        EMIT_STAT(partial_reads);
        EMIT_STAT(stored);
        EMIT_STAT(duplicates);
        EMIT_STAT(bytes_read);
        EMIT_STAT(bytes_stored);
        EMIT_STAT(exec_us);
        EMIT_STAT(processing_us);
#undef EMIT_STAT
        g_string_append_c(json, '}');
        comma = true;
    }
    g_string_append_c(json, ']');
}

static uint32_t control_mask(const char *target)
{
    if (!strcmp(target, "all") || !strcmp(target, "*")) return configured_anchors;
    for (int i = 0; i < num_anchors; i++) {
        char number[16];
        g_snprintf(number, sizeof(number), "%d", i);
        if (!strcmp(number, target) || !g_strcmp0(anchors[i].name, target))
            return UINT32_C(1) << i;
    }
    return 0;
}

/* The control thread never calls into QEMU. Scoreboard entries are reset
 * lazily by the owning vCPU when their generation changes. */
static char *run_control_command(char *line)
{
    char *command = g_strstrip(line);
    char *target = strpbrk(command, " \t");
    if (target) {
        *target++ = '\0';
        target = g_strstrip(target);
    }
    bool stats = !strcmp(command, "stats");
    bool reset = !strcmp(command, "reset");
    bool enable = !strcmp(command, "enable");
    if (!stats && !reset && !enable && strcmp(command, "disable"))
        return g_strdup("{\"ok\":false,\"error\":\"unknown_command\"}\n");
    if (!stats && !target)
        return g_strdup("{\"ok\":false,\"error\":\"missing_anchor\"}\n");
    uint32_t mask = target ? control_mask(target) : configured_anchors;
    if (!mask) return g_strdup("{\"ok\":false,\"error\":\"unknown_anchor\"}\n");

    GString *json = g_string_new("{\"ok\":true,\"schema_version\":2");
    if (!stats) {
        g_rw_lock_writer_lock(&control_gate);
        if (reset) flush_writer_queue();
        for (int i = 0; i < num_anchors; i++) {
            uint32_t bit = UINT32_C(1) << i;
            if (!(mask & bit)) continue;
            AnchorConfig *ac = &anchors[i];
            if (reset) {
                ac->generation++;
                ac->stats = (AnchorStats){ 0 };
                ac->match_attempt = 0;
                if (ac->seen) g_hash_table_remove_all(ac->seen);
                clear_snapshot(&ac->prev);
            } else {
                ac->enabled = enable;
            }
            if (ac->enabled && (!ac->max_count || STAT_LOAD(ac->stats.hits) < ac->max_count))
                __atomic_fetch_or(&active_anchors, bit, __ATOMIC_RELAXED);
            else
                __atomic_fetch_and(&active_anchors, ~bit, __ATOMIC_RELAXED);
        }
    }
    append_statistics(json, mask);
    if (!stats) g_rw_lock_writer_unlock(&control_gate);
    g_string_append(json, "}\n");
    return g_string_free(json, FALSE);
}

static void serve_control_client(int fd)
{
    char line[512];
    size_t used = 0;
    gint64 deadline = g_get_monotonic_time() + 500000;
    while (used < sizeof(line) - 1 && !g_atomic_int_get(&control_stopping)) {
        gint64 remaining = deadline - g_get_monotonic_time();
        if (remaining <= 0) return;
        if (!wait_fd_readable_or_hup(fd, (int)MIN(50, (remaining + 999) / 1000))) continue;
        ssize_t n = recv(fd, line + used, sizeof(line) - 1 - used, 0);
        if (n < 0 && (errno == EAGAIN || errno == EINTR)) continue;
        if (n <= 0 || memchr(line + used, '\0', (size_t)n)) return;
        char *end = memchr(line + used, '\n', (size_t)n);
        if (end) {
            *end = '\0';
            g_autofree char *reply = run_control_command(line);
            send_all_nonblock(fd, reply, strlen(reply), SOCK_TIMEOUT_MS);
            return;
        }
        used += (size_t)n;
    }
}

static gpointer control_main(gpointer unused)
{
    (void)unused;
    while (!g_atomic_int_get(&control_stopping)) {
        if (!wait_fd_readable_or_hup(control_fd, 250)) continue;
        int fd = accept4(control_fd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (fd < 0) continue;
        serve_control_client(fd);
        close(fd);
    }
    return NULL;
}

static void unlink_control_socket(void)
{
    struct stat current;
    if (control_path && control_fd >= 0 && !lstat(control_path, &current) &&
        S_ISSOCK(current.st_mode) && current.st_ino == control_stat.st_ino &&
        current.st_dev == control_stat.st_dev) unlink(control_path);
}

static void stop_control(void)
{
    if (control_fd < 0) return;
    if (control_thread) {
        g_atomic_int_set(&control_stopping, 1);
        shutdown(control_fd, SHUT_RDWR);
        g_thread_join(control_thread);
        control_thread = NULL;
    }
    unlink_control_socket();
    close(control_fd);
    control_fd = -1;
}

static bool bind_control(void)
{
    if (!control_path) return true;
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    g_strlcpy(addr.sun_path, control_path, sizeof(addr.sun_path));
    control_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (control_fd < 0 || bind(control_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
        lstat(control_path, &control_stat) || chmod(control_path, 0600) || listen(control_fd, 8)) {
        fprintf(stderr, "[anchor] Cannot open control socket %s: %s\n", control_path, g_strerror(errno));
        stop_control();
        return false;
    }
    return true;
}

/* QEMU linux-user stops the other vCPUs around fork(). Quiesce our own
 * writer and prevent a control reset while its process state is copied.
 * Only the parent keeps the listener and writer. The child writes inline,
 * and never touches their inherited locks or unlinks the parent's socket. */
static void before_user_fork(void)
{
    if (control_fd >= 0) g_rw_lock_writer_lock(&control_gate);
    flush_writer_queue();
}

static void after_user_fork_parent(void)
{
    if (control_fd >= 0) g_rw_lock_writer_unlock(&control_gate);
}

static void after_user_fork_child(void)
{
    host_pid = getpid();
    fork_child = true;
    if (control_fd >= 0) close(control_fd);
    control_fd = -1;
    control_thread = NULL;
    writer_thread = NULL;
    writer_running = 0;
}

static void free_config(void)
{
    for (int index = 0; index < num_anchors; index++) {
        AnchorConfig *anchor = &anchors[index];
        g_free(anchor->name);
        g_free(anchor->module);
        g_free(anchor->process);
        g_strfreev(anchor->selected_regs);
        g_clear_pointer(&anchor->values, g_ptr_array_unref);
        g_clear_pointer(&anchor->seen, g_hash_table_destroy);
        clear_snapshot(&anchor->prev);
        g_mutex_clear(&anchor->diff_mutex);
        g_free(anchor->dumpva_expr);
        g_free(anchor->dumplen_expr);
        g_free(anchor->cond_expr);
        free_expr(anchor->dumpva);
        free_expr(anchor->dumplen);
        free_expr(anchor->condition);
    }
    num_anchors = 0;
    g_clear_pointer(&dump_dir, g_free);
    g_clear_pointer(&log_path, g_free);
    g_clear_pointer(&notify_sock_path, g_free);
    g_clear_pointer(&control_path, g_free);
}

static void plugin_atexit_cb(void *userdata)
{
    (void)userdata;

    stop_control();

    if (g_atomic_int_get(&writer_running)) {
        flush_writer_queue();
        g_mutex_lock(&writer_mutex);
        g_queue_push_tail(&writer_queue, NULL);
        g_cond_signal(&writer_cond);
        g_mutex_unlock(&writer_mutex);
        g_thread_join(writer_thread);
        writer_thread = NULL;
        g_atomic_int_set(&writer_running, 0);
    }

    g_autoptr(GString) exit_json = g_string_new("{\"event\":\"plugin_exit\",\"schema_version\":2,"
                                               "\"status\":\"graceful\"");
    if (!system_emulation) g_string_append_printf(exit_json, ",\"host_pid\":%d", (int)host_pid);
    append_statistics(exit_json, configured_anchors);
    g_string_append_c(exit_json, '}');
    __atomic_store_n(&active_anchors, 0, __ATOMIC_RELAXED);
    for (int a = 0; a < num_anchors; a++) {
        if (anchors[a].vcpu_attempt) qemu_plugin_scoreboard_free(anchors[a].vcpu_attempt);
    }
    log_json_line(exit_json->str);

    g_mutex_lock(&log_mutex);
    if (log_fd >= 0) {
        fsync(log_fd);
        close(log_fd);
        log_fd = -1;
    }
    g_mutex_unlock(&log_mutex);

    if (callsite_pool) {
        g_hash_table_destroy(callsite_pool);
        callsite_pool = NULL;
    }
    for (size_t i = 0; i < G_N_ELEMENTS(peb_cache); i++)
        g_clear_pointer(&peb_cache[i].modules, g_ptr_array_unref);

    g_mutex_lock(&reg_init_mutex);
    g_atomic_int_set(&regs_initialized, 0);
    if (reg_by_name) {
        g_hash_table_destroy(reg_by_name);
        reg_by_name = NULL;
    }
    if (dump_reg_list) {
        g_ptr_array_free(dump_reg_list, TRUE);
        dump_reg_list = NULL;
    }
    g_mutex_unlock(&reg_init_mutex);

    free_config();
}

static bool parse_bool_opt(const char *val, bool out[1])
{
    if (!val) return false;
    if (g_strcmp0(val, "1") == 0 || g_ascii_strcasecmp(val, "on") == 0 ||
        g_ascii_strcasecmp(val, "true") == 0 || g_ascii_strcasecmp(val, "yes") == 0) {
        out[0] = true;
        return true;
    }
    if (g_strcmp0(val, "0") == 0 || g_ascii_strcasecmp(val, "off") == 0 ||
        g_ascii_strcasecmp(val, "false") == 0 || g_ascii_strcasecmp(val, "no") == 0) {
        out[0] = false;
        return true;
    }
    return false;
}

static bool parse_u64_opt(const char *val, uint64_t out[1])
{
    if (!val || !g_ascii_isdigit(val[0])) return false;
    char *endptr = NULL;
    errno = 0;
    uint64_t v = g_ascii_strtoull(val, &endptr, 0);
    if (errno != 0 || !endptr || endptr[0] != '\0') {
        return false;
    }
    out[0] = v;
    return true;
}

static bool parse_double_opt(const char *val, double out[1])
{
    if (!val || val[0] == '\0') return false;
    char *endptr = NULL;
    errno = 0;
    double v = g_ascii_strtod(val, &endptr);
    if (errno != 0 || !endptr || endptr == val || !isfinite(v) || v < 0.0) {
        return false;
    }
    if (endptr[0] == '\0' || g_ascii_strcasecmp(endptr, "s") == 0 ||
        g_ascii_strcasecmp(endptr, "sec") == 0) {
        out[0] = v;
        return true;
    }
    if (g_ascii_strcasecmp(endptr, "ms") == 0) {
        out[0] = v / 1000.0;
        return true;
    }
    if (g_ascii_strcasecmp(endptr, "m") == 0 || g_ascii_strcasecmp(endptr, "min") == 0) {
        out[0] = v * 60.0;
        return isfinite(out[0]);
    }
    if (g_ascii_strcasecmp(endptr, "h") == 0) {
        out[0] = v * 3600.0;
        return isfinite(out[0]);
    }
    return false;
}

static AnchorConfig *alloc_new_anchor(void)
{
    if (num_anchors >= MAX_ANCHORS) {
        return NULL;
    }
    AnchorConfig *ac = &anchors[num_anchors];
    memset(ac, 0, sizeof(*ac));
    ac->id        = num_anchors++;
    ac->enabled   = true;
    g_mutex_init(&ac->diff_mutex);
    ac->dump_regs = true;
    ac->max_count = 1;
    ac->every_n   = 1;
    return ac;
}

static AnchorConfig *current_or_new_anchor(bool is_trigger_key)
{
    if (num_anchors == 0) {
        return alloc_new_anchor();
    }
    AnchorConfig *cur = &anchors[num_anchors - 1];
    if (is_trigger_key && (cur->use_sig || cur->use_va || cur->use_rva)) {
        return alloc_new_anchor();
    }
    return cur;
}

static void apply_guest_bits_preset(int bits)
{
    if (bits == 32) {
        peb_cfg.guest_bits   = 32;
        peb_cfg.teb_peb_off  = 0x30;
        peb_cfg.teb_client_id_off = 0x20;
        peb_cfg.peb_image_off = 0x08;
        peb_cfg.peb_ldr_off  = 0x0c;
        peb_cfg.ldr_list_off = 0x0c;
        peb_cfg.ldr_base_off = 0x18;
        peb_cfg.ldr_size_off = 0x20;
        peb_cfg.ldr_name_off = 0x2c;
    } else {
        peb_cfg.guest_bits   = 64;
        peb_cfg.teb_peb_off  = 0x60;
        peb_cfg.teb_client_id_off = 0x40;
        peb_cfg.peb_image_off = 0x10;
        peb_cfg.peb_ldr_off  = 0x18;
        peb_cfg.ldr_list_off = 0x10;
        peb_cfg.ldr_base_off = 0x30;
        peb_cfg.ldr_size_off = 0x40;
        peb_cfg.ldr_name_off = 0x58;
    }
}

static bool valid_identifier(const char *name)
{
    if (!name || !*name || strlen(name) > 128 || !g_utf8_validate(name, -1, NULL) ||
        g_unichar_isdigit(g_utf8_get_char(name))) return false;
    for (const char *p = name; *p; p = g_utf8_next_char(p)) {
        gunichar c = g_utf8_get_char(p);
        if (!g_unichar_isalnum(c) && c != '_' && c != '-' && c != '.') return false;
    }
    return true;
}

static bool parse_size(const char *text, uint64_t *result)
{
    if (!text || !g_ascii_isdigit(text[0])) return false;
    char *end;
    errno = 0;
    uint64_t n = g_ascii_strtoull(text, &end, 0);
    if (errno) return false;
    unsigned shift;
    if (!*end || !g_ascii_strcasecmp(end, "B")) shift = 0;
    else if (!g_ascii_strcasecmp(end, "K") || !g_ascii_strcasecmp(end, "KiB")) shift = 10;
    else if (!g_ascii_strcasecmp(end, "M") || !g_ascii_strcasecmp(end, "MiB")) shift = 20;
    else if (!g_ascii_strcasecmp(end, "G") || !g_ascii_strcasecmp(end, "GiB")) shift = 30;
    else return false;
    if (n > (UINT64_MAX >> shift)) return false;
    *result = n << shift;
    return true;
}

static void replace_string(char **dest, const char *val)
{
    g_free(*dest);
    *dest = g_strdup(val);
}

static const struct { const char *key; bool *value; } global_flags[] = {
    { "dedup", &dedup_enabled }, { "entropy", &opt_entropy }, { "sha256", &opt_sha256 },
    { "fsync_every", &opt_fsync_every }, { "async_write", &opt_async_write },
    { "peb_walk", &peb_cfg.enabled }
};

static const struct { const char *key; uint64_t *value; } offsets[] = {
    { "teb_peb_off", &peb_cfg.teb_peb_off }, { "peb_ldr_off", &peb_cfg.peb_ldr_off },
    { "ldr_list_off", &peb_cfg.ldr_list_off }, { "ldr_base_off", &peb_cfg.ldr_base_off },
    { "ldr_size_off", &peb_cfg.ldr_size_off }, { "ldr_name_off", &peb_cfg.ldr_name_off },
    { "teb_client_id_off", &peb_cfg.teb_client_id_off }, { "peb_image_off", &peb_cfg.peb_image_off }
};

static bool global_key(const char *key)
{
    static const char *const other[] = {
        "out", "dumpdir", "sock", "control", "guest_bits", "peb_ttl", "queue_bytes",
        "history_bytes", "write_retries", "retry_ms", "zstd_level", NULL
    };
    for (size_t i = 0; i < G_N_ELEMENTS(global_flags); i++)
        if (!strcmp(key, global_flags[i].key)) return true;
    for (size_t i = 0; i < G_N_ELEMENTS(offsets); i++)
        if (!strcmp(key, offsets[i].key)) return true;
    return g_strv_contains(other, key);
}

/* Both formats feed the same validation, expression compiler and defaults.
 * An INI section always contributes exactly one named anchor. */
static bool load_config_file(const char *path, GPtrArray *options)
{
    g_autoptr(GKeyFile) file = g_key_file_new();
    g_autoptr(GError) error = NULL;
    if (!g_key_file_load_from_file(file, path, G_KEY_FILE_NONE, &error)) {
        fprintf(stderr, "[anchor] Cannot load config %s: %s\n", path, error->message);
        return false;
    }
    g_auto(GStrv) groups = g_key_file_get_groups(file, NULL);
    for (size_t i = 0; groups[i]; i++) {
        const char *group = groups[i];
        bool global = !strcmp(group, "global");
        if (!global) {
            if (!g_str_has_prefix(group, "anchor.") || !valid_identifier(group + 7)) {
                fprintf(stderr, "[anchor] %s: expected [global] or [anchor.NAME], got [%s]\n", path, group);
                return false;
            }
            g_ptr_array_add(options, g_strdup("anchor=new"));
            g_ptr_array_add(options, g_strdup_printf("name=%s", group + 7));
        }
        g_auto(GStrv) keys = g_key_file_get_keys(file, group, NULL, NULL);
        g_autoptr(GHashTable) used = g_hash_table_new(g_str_hash, g_str_equal);
        unsigned triggers = 0;
        for (size_t j = 0; keys && keys[j]; j++) {
            const char *key = keys[j];
            if (!strcmp(key, "anchor") || !strcmp(key, "name") || !strcmp(key, "config") ||
                global_key(key) != global || !g_hash_table_add(used, keys[j])) {
                fprintf(stderr, "[anchor] %s: misplaced or repeated key [%s] %s\n", path, group, key);
                return false;
            }
            if (!strcmp(key, "sig") || !strcmp(key, "va") || !strcmp(key, "rva")) triggers++;
            g_autofree char *value = g_key_file_get_value(file, group, key, &error);
            if (!value) {
                fprintf(stderr, "[anchor] %s: %s\n", path, error->message);
                return false;
            }
            g_ptr_array_add(options, g_strdup_printf("%s=%s", key, g_strstrip(value)));
        }
        if (!global && triggers != 1) {
            fprintf(stderr, "[anchor] %s: [%s] needs exactly one of sig, va, rva\n", path, group);
            return false;
        }
    }
    return true;
}

static bool parse_global(const char *key, const char *val)
{
    for (size_t i = 0; i < G_N_ELEMENTS(global_flags); i++)
        if (!strcmp(key, global_flags[i].key)) return parse_bool_opt(val, global_flags[i].value);
    for (size_t i = 0; i < G_N_ELEMENTS(offsets); i++) {
        if (!strcmp(key, offsets[i].key)) return parse_u64_opt(val, offsets[i].value);
    }
    if (!strcmp(key, "dumpdir")) replace_string(&dump_dir, val);
    else if (!strcmp(key, "out")) replace_string(&log_path, val);
    else if (!strcmp(key, "sock") || !strcmp(key, "control")) {
        bool control = !strcmp(key, "control");
        if (control && !*val) return false;
        g_autofree char *path = control ? g_canonicalize_filename(val, NULL) : g_strdup(val);
        if (strlen(path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
            fprintf(stderr, "[anchor] %s path too long\n", key);
            return false;
        }
        replace_string(control ? &control_path : &notify_sock_path, path);
    } else if (!strcmp(key, "guest_bits")) {
        return true; /* already applied before any explicit offsets */
    } else if (!strcmp(key, "peb_ttl")) {
        double seconds;
        if (!parse_double_opt(val, &seconds) || seconds * 1e6 >= 0x1p63) return false;
        peb_cfg.ttl_us = (gint64)(seconds * 1e6);
    } else if (!strcmp(key, "queue_bytes")) {
        return parse_size(val, &queue_bytes_limit);
    } else if (!strcmp(key, "history_bytes")) {
        return parse_size(val, &history_limit);
    } else if (!strcmp(key, "write_retries")) {
        return parse_u64_opt(val, &write_retries) && write_retries <= MAX_WRITE_RETRIES;
    } else if (!strcmp(key, "retry_ms")) {
        return parse_u64_opt(val, &retry_ms) && retry_ms <= 60000;
    } else if (!strcmp(key, "zstd_level")) {
        uint64_t level;
        if (!parse_u64_opt(val, &level) || !level || level > 19) return false;
#ifdef ANCHOR_WITH_ZSTD
        zstd_level = (int)level;
#else
        fprintf(stderr, "[anchor] zstd_level requires a build with libzstd\n");
        return false;
#endif
    } else return false;
    return true;
}

static bool parse_register_list(AnchorConfig *ac, const char *val)
{
    g_clear_pointer(&ac->selected_regs, g_strfreev);
    if (parse_bool_opt(val, &ac->dump_regs)) return true;
    g_autofree char *low = g_ascii_strdown(val, -1);
    g_auto(GStrv) regs = g_strsplit_set(low, ":|;,", -1);
    if (!regs[0]) return false;
    for (size_t i = 0; regs[i]; i++) {
        g_strstrip(regs[i]);
        if (!is_known_x86_reg_name(regs[i])) return false;
        for (size_t j = 0; j < i; j++)
            if (!strcmp(regs[i], regs[j])) return false;
    }
    ac->selected_regs = g_steal_pointer(&regs);
    ac->dump_regs = true;
    return true;
}

static bool parse_named_value(AnchorConfig *ac, const char *key, const char *val)
{
    const char *name = key + strlen("value.");
    if (!valid_identifier(name)) return false;
    if (!ac->values) ac->values = g_ptr_array_new_with_free_func(free_named_value);
    if (ac->values->len >= MAX_VALUES) return false;
    for (guint i = 0; i < ac->values->len; i++) {
        const NamedValue *existing = g_ptr_array_index(ac->values, i);
        if (!strcmp(existing->name, name)) return false;
    }
    Expr *expr = NULL;
    if (!compile_expr(ac->id, key, val, &expr)) return false;
    NamedValue *v = g_new(NamedValue, 1);
    *v = (NamedValue){ g_strdup(name), expr };
    g_ptr_array_add(ac->values, v);
    return true;
}

static bool parse_anchor_option(AnchorConfig *ac, const char *key, const char *val)
{
    if (!strcmp(key, "sig")) {
        if (!parse_sig_hex(val, ac->sig, ac->mask, &ac->sig_len)) return false;
        ac->use_sig = true;
        if (ac->sig_len > 15)
            fprintf(stderr, "[anchor] warn: anchor #%d sig is %zuB (>15B), matches only inside one TB\n",
                    ac->id, ac->sig_len);
    } else if (!strcmp(key, "va")) {
        ac->use_va = true;
        return parse_u64_opt(val, &ac->target_va);
    } else if (!strcmp(key, "rva")) {
        ac->use_rva = true;
        return parse_u64_opt(val, &ac->target_rva) && ac->target_rva <= UINT32_MAX;
    } else if (!strcmp(key, "name")) {
        if (!valid_identifier(val) || !strcmp(val, "all")) return false;
        replace_string(&ac->name, val);
    } else if (!strcmp(key, "module") || !strcmp(key, "process")) {
        if (!*val || !g_utf8_validate(val, -1, NULL)) return false;
        char **filter = !strcmp(key, "module") ? &ac->module : &ac->process;
        g_free(*filter);
        *filter = g_utf8_casefold(val, -1);
    } else if (!strcmp(key, "pid") || !strcmp(key, "tid")) {
        uint64_t *id = !strcmp(key, "pid") ? &ac->pid : &ac->tid;
        return parse_u64_opt(val, id) && *id && *id <= UINT32_MAX;
    } else if (!strcmp(key, "user_only")) return parse_bool_opt(val, &ac->user_only);
    else if (!strcmp(key, "enabled")) return parse_bool_opt(val, &ac->enabled);
    else if (!strcmp(key, "mode")) {
        if (!strcmp(val, "pe")) ac->mode = MODE_PE;
        else if (!strcmp(val, "raw")) ac->mode = MODE_RAW;
        else return false;
    } else if (!strcmp(key, "dumpva")) replace_string(&ac->dumpva_expr, val);
    else if (!strcmp(key, "dumplen")) replace_string(&ac->dumplen_expr, val);
    else if (!strcmp(key, "cond")) replace_string(&ac->cond_expr, val);
    else if (!strcmp(key, "regs")) return parse_register_list(ac, val);
    else if (g_str_has_prefix(key, "value.")) return parse_named_value(ac, key, val);
    else if (!strcmp(key, "stack")) {
        uint64_t bytes;
        if (!parse_size(val, &bytes) || bytes > MAX_STACK_BYTES) return false;
        ac->stack_bytes = (size_t)bytes;
    } else if (!strcmp(key, "once")) {
        bool once;
        if (!parse_bool_opt(val, &once)) return false;
        ac->max_count = once ? 1 : 0;
    } else if (!strcmp(key, "count")) return parse_u64_opt(val, &ac->max_count);
    else if (!strcmp(key, "every")) return parse_u64_opt(val, &ac->every_n) && ac->every_n;
    else if (!strcmp(key, "every_per_vcpu")) return parse_bool_opt(val, &ac->every_per_vcpu);
    else if (!strcmp(key, "after")) return parse_double_opt(val, &ac->after_sec);
    else if (!strcmp(key, "pause")) return parse_bool_opt(val, &ac->pause_on_hit);
    else if (!strcmp(key, "exit")) {
        if (!parse_bool_opt(val, &ac->exit_on_hit)) return false;
        if (ac->exit_on_hit)
            fprintf(stderr, "[anchor] warn: exit=1 cuts drcov/cflow/uftrace output, try pause=1\n");
    } else if (!strcmp(key, "diff")) {
        bool on;
        if (!strcmp(val, "pages")) ac->diff = DIFF_PAGES;
        else if (!strcmp(val, "ranges")) ac->diff = DIFF_RANGES;
        else if (parse_bool_opt(val, &on)) ac->diff = on ? DIFF_RANGES : DIFF_OFF;
        else return false;
    } else if (!strcmp(key, "holes")) {
        if (!strcmp(val, "zero")) ac->holes = HOLES_ZERO;
        else if (!strcmp(val, "trim")) ac->holes = HOLES_TRIM;
        else if (!strcmp(val, "legacy")) ac->holes = HOLES_LEGACY;
        else return false;
    } else if (!strcmp(key, "compress") || !strcmp(key, "compression")) {
        if (!strcmp(val, "zstd")) ac->compress = true;
        else if (!strcmp(val, "none")) ac->compress = false;
        else if (!parse_bool_opt(val, &ac->compress)) return false;
#ifndef ANCHOR_WITH_ZSTD
        if (ac->compress) {
            fprintf(stderr, "[anchor] zstd support requires a build with ANCHOR_WITH_ZSTD and libzstd\n");
            return false;
        }
#endif
    } else return false;
    return true;
}

static bool validate_anchor(AnchorConfig *ac)
{
    int id = ac->id;
    if (!ac->use_sig && !ac->use_va && !ac->use_rva) {
        fprintf(stderr, "[anchor] Anchor #%d has no trigger (sig=, va= or module= with rva=)\n", id);
        return false;
    }
    if (ac->use_rva && !ac->module) {
        fprintf(stderr, "[anchor] Anchor #%d: rva= requires module=\n", id);
        return false;
    }
    for (int i = 0; i < id; i++) {
        if (ac->name && !g_strcmp0(anchors[i].name, ac->name)) {
            fprintf(stderr, "[anchor] Duplicate anchor name: %s\n", ac->name);
            return false;
        }
    }
    if (ac->dumpva_expr && !ac->dumplen_expr && ac->mode != MODE_PE) {
        fprintf(stderr, "[anchor] Anchor #%d requires dumplen= or mode=pe with dumpva=\n", id);
        return false;
    }
    if ((ac->dumplen_expr || ac->mode == MODE_PE || ac->diff || ac->compress) && !ac->dumpva_expr) {
        fprintf(stderr, "[anchor] Anchor #%d specifies dump options without dumpva=\n", id);
        return false;
    }
    if (ac->mode == MODE_PE && ac->dumplen_expr)
        fprintf(stderr, "[anchor] warn: anchor #%d mode=pe uses SizeOfImage, ignoring dumplen=\n", id);
    if (!compile_expr(id, "dumpva", ac->dumpva_expr, &ac->dumpva) ||
        !compile_expr(id, "dumplen", ac->dumplen_expr, &ac->dumplen) ||
        !compile_expr(id, "cond", ac->cond_expr, &ac->condition)) return false;
    ac->needs_context = ac->module || ac->process || ac->pid || ac->tid || needs_guest_context(ac->condition);
    if (!peb_cfg.enabled) {
        bool needs_peb = ac->needs_context || needs_guest_context(ac->dumpva) ||
                         needs_guest_context(ac->dumplen);
        for (guint i = 0; ac->values && i < ac->values->len; i++) {
            NamedValue *v = g_ptr_array_index(ac->values, i);
            needs_peb |= needs_guest_context(v->expr);
        }
        if (needs_peb) {
            fprintf(stderr, "[anchor] Anchor #%d requires Windows context, incompatible with peb_walk=0\n", id);
            return false;
        }
    }
    return true;
}

static int parse_options(int argc, char **argv)
{
    g_autoptr(GPtrArray) opts = g_ptr_array_new_with_free_func(g_free);
    for (int i = 0; i < argc; i++) {
        if (g_str_has_prefix(argv[i], "config=")) {
            if (!load_config_file(argv[i] + 7, opts)) return -1;
        } else {
            g_ptr_array_add(opts, g_strdup(argv[i]));
        }
    }
    for (guint i = 0; i < opts->len; i++) {
        const char *opt = g_ptr_array_index(opts, i);
        if (!g_str_has_prefix(opt, "guest_bits=")) continue;
        uint64_t bits;
        if (!parse_u64_opt(opt + 11, &bits) || (bits != 32 && bits != 64)) {
            fprintf(stderr, "[anchor] guest_bits must be 32 or 64, got %s\n", opt + 11);
            return -1;
        }
        apply_guest_bits_preset((int)bits);
    }
    for (guint i = 0; i < opts->len; i++) {
        char *key = g_ptr_array_index(opts, i);
        char *eq = strchr(key, '=');
        if (!eq) {
            fprintf(stderr, "[anchor] Invalid option without '=': %s\n", key);
            return -1;
        }
        *eq = '\0';
        const char *val = eq + 1;
        if (!strcmp(key, "anchor")) {
            if (strcmp(val, "new")) {
                fprintf(stderr, "[anchor] Expected anchor=new, got anchor=%s\n", val);
                return -1;
            }
            if (num_anchors == 1 && !anchors[0].use_sig && !anchors[0].use_va &&
                !anchors[0].use_rva && !anchors[0].dumpva_expr && !anchors[0].cond_expr) continue;
            if (!alloc_new_anchor()) {
                fprintf(stderr, "[anchor] Exceeded MAX_ANCHORS (%d)\n", MAX_ANCHORS);
                return -1;
            }
        } else if (global_key(key)) {
            if (!parse_global(key, val)) {
                fprintf(stderr, "[anchor] Invalid option %s=%s\n", key, val);
                return -1;
            }
        } else {
            bool trigger = !strcmp(key, "va") || !strcmp(key, "sig") || !strcmp(key, "rva");
            AnchorConfig *ac = current_or_new_anchor(trigger);
            if (!ac) {
                fprintf(stderr, "[anchor] Exceeded MAX_ANCHORS (%d)\n", MAX_ANCHORS);
                return -1;
            }
            if (!parse_anchor_option(ac, key, val)) {
                fprintf(stderr, "[anchor] Anchor #%d: invalid or unknown option %s=%s\n", ac->id, key, val);
                return -1;
            }
        }
    }
    if (!num_anchors) {
        fprintf(stderr, "[anchor] No anchors configured (specify sig=, va= or module= with rva=)\n");
        return -1;
    }
    for (int i = 0; i < num_anchors; i++)
        if (!validate_anchor(&anchors[i])) return -1;
    if (log_path) {
        struct stat out, config;
        if (!stat(log_path, &out)) {
            for (int i = 0; i < argc; i++) {
                if (g_str_has_prefix(argv[i], "config=") && !stat(argv[i] + 7, &config) &&
                    config.st_dev == out.st_dev && config.st_ino == out.st_ino) {
                    fprintf(stderr, "[anchor] Refusing to overwrite config file %s with out=\n", log_path);
                    return -1;
                }
            }
        }
    }
    if (control_path) {
        g_autofree char *sock = notify_sock_path ? g_canonicalize_filename(notify_sock_path, NULL) : NULL;
        g_autofree char *out = log_path ? g_canonicalize_filename(log_path, NULL) : NULL;
        if (!g_strcmp0(control_path, sock) || !g_strcmp0(control_path, out)) {
            fprintf(stderr, "[anchor] control= needs a separate path from sock= and out=\n");
            return -1;
        }
        if (!bind_control()) return -1;
    }

    if (dump_dir && (!*dump_dir || g_mkdir_with_parents(dump_dir, 0700) != 0)) {
        fprintf(stderr, "[anchor] Cannot create dump directory '%s': %s\n", dump_dir,
                *dump_dir ? strerror(errno) : "empty path");
        return -1;
    }
    if (log_path) {
        g_autofree char *parent = g_path_get_dirname(log_path);
        if (g_mkdir_with_parents(parent, 0700) != 0) {
            fprintf(stderr, "[anchor] Cannot create log directory %s: %s\n", parent, strerror(errno));
            return -1;
        }
        log_fd = open(log_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (log_fd < 0) {
            fprintf(stderr, "[anchor] Cannot open log file %s: %s\n", log_path, strerror(errno));
            return -1;
        }
    }

    return 0;
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(
    qemu_plugin_id_t id,
    const qemu_info_t *info,
    int argc,
    char **argv)
{
    system_emulation = info->system_emulation;
    if (!strcmp(info->target_name, "i386")) {
        apply_guest_bits_preset(32);
    } else if (strcmp(info->target_name, "x86_64")) {
        fprintf(stderr, "[anchor] Unsupported target: %s\n", info->target_name);
        return -1;
    }
    if (parse_options(argc, argv) != 0) {
        stop_control();
        free_config();
        return -1;
    }
    host_pid = getpid();
    if (!system_emulation) {
        int error = pthread_atfork(before_user_fork, after_user_fork_parent, after_user_fork_child);
        if (error) {
            fprintf(stderr, "[anchor] Cannot register fork handlers: %s\n", g_strerror(error));
            stop_control();
            if (log_fd >= 0) close(log_fd);
            free_config();
            return -1;
        }
    }
    start_us = g_get_monotonic_time();
    callsite_pool = g_hash_table_new_full(callsite_hash, same_callsite, NULL, free_callsite_data);
    bool needs_writer = false;
    for (int index = 0; index < num_anchors; index++) {
        AnchorConfig *anchor = &anchors[index];
        index_anchor(anchor);
        if (anchor->dumpva && dedup_enabled)
            anchor->seen = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, free_stored_dump);
        if (anchor->dumpva && !anchor->pause_on_hit && !anchor->exit_on_hit) needs_writer = true;
    }
    if (opt_async_write && needs_writer && !opt_fsync_every && queue_bytes_limit) {
        g_atomic_int_set(&writer_running, 1);
        writer_thread = g_thread_new("anchor-writer", writer_thread_func, NULL);
    }

    g_autofree char *start_msg = g_strdup_printf(
        "{\"ts\":%lld,\"pid\":%d,\"event\":\"plugin_start\",\"status\":\"running\","
        "\"schema_version\":2,\"async_write\":%s,\"writer_active\":%s,\"entropy\":%s,\"sha256\":%s}",
        (long long)g_get_real_time(), (int)getpid(),
        opt_async_write ? "true" : "false",
        g_atomic_int_get(&writer_running) ? "true" : "false",
        opt_entropy ? "true" : "false",
        opt_sha256 ? "true" : "false");
    log_json_line(start_msg);
    if (control_path) control_thread = g_thread_new("anchor-control", control_main, NULL);

    qemu_plugin_register_vcpu_init_cb(id, vcpu_init_cb, NULL);
    qemu_plugin_register_vcpu_tb_trans_cb(id, vcpu_tb_trans_cb, NULL);
    qemu_plugin_register_flush_cb(id, flush_callsites, NULL);
    qemu_plugin_register_atexit_cb(id, plugin_atexit_cb, NULL);

    return 0;
}
