/* Optional inclusive wall-clock measurements. No timer reads or atomics
 * in an unprofiled run. Each scope may include work in a nested scope. */
#ifndef ANCHOR_PROFILE_H
#define ANCHOR_PROFILE_H

#include <sys/resource.h>
#include <time.h>

static bool profiler_enabled;
static uint64_t profile_cache_hits, profile_cache_misses;
static uint64_t profile_filter_checked, profile_filter_fast;
typedef enum {
    PROF_TRANSLATE, PROF_SCAN, PROF_CONTEXT, PROF_FILTER, PROF_CAPTURE,
    PROF_DUMP, PROF_WRITE, PROF_LOG, PROF_MAP, PROF_STAGES
} ProfileId;
static const char *const profile_names[PROF_STAGES] = {
    "translate", "crypto_scan", "context", "crypto_filter", "capture",
    "process_dump", "write_snapshot", "output", "exec_map"
};
typedef struct { uint64_t calls, ns; } ProfileTotal;
static ProfileTotal profile_totals[PROF_STAGES];

static inline uint64_t profile_clock(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

typedef struct { ProfileId id; uint64_t begin; } ProfileScope;
static inline void profile_stop(ProfileScope *scope)
{
    if (G_UNLIKELY(scope->begin)) {
        uint64_t elapsed = profile_clock() - scope->begin;
        STAT_ADD(profile_totals[scope->id].ns, elapsed);
        STAT_ADD(profile_totals[scope->id].calls, 1);
    }
}
G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC(ProfileScope, profile_stop)
#define PROFILE_SCOPE(id) g_auto(ProfileScope) profile_scope = { (id), \
    G_UNLIKELY(profiler_enabled) ? profile_clock() : 0 }

static void profile_reset(void)
{
    memset(profile_totals, 0, sizeof(profile_totals));
    profile_cache_hits = profile_cache_misses = 0;
    profile_filter_checked = profile_filter_fast = 0;
}

static void append_profile(GString *json)
{
    struct rusage usage = {0};
    getrusage(RUSAGE_SELF, &usage);
    g_string_append_printf(json, ",\"profile\":{\"wall_us\":%lld,\"qemu_peak_rss_kib\":%lld,"
                           "\"peb_hits\":%llu,\"peb_misses\":%llu,"
                           "\"filter_revalidated\":%llu,\"filter_fast\":%llu,\"stages\":{",
                           (long long)(g_get_monotonic_time() - start_us),
                           (long long)usage.ru_maxrss,
                           (unsigned long long)STAT_LOAD(profile_cache_hits),
                           (unsigned long long)STAT_LOAD(profile_cache_misses),
                           (unsigned long long)STAT_LOAD(profile_filter_checked),
                           (unsigned long long)STAT_LOAD(profile_filter_fast));
    for (unsigned i = 0; i < PROF_STAGES; i++) {
        g_string_append_printf(json, "%s\"%s\":{\"calls\":%llu,\"ns\":%llu}", i ? "," : "",
                               profile_names[i], (unsigned long long)STAT_LOAD(profile_totals[i].calls),
                               (unsigned long long)STAT_LOAD(profile_totals[i].ns));
    }
    g_string_append(json, "}}");
}

#endif
